"""macOS KDK arm64e MH_KEXT_BUNDLE -> iPadOS MH_FILESET kext relocator.

Ports unlinked macOS 27.3 (26C62) KDK kexts (e.g. IOBluetoothFamily,
AppleVPCredentialManager, AppleVPKeyStore, Quarantine) into a stripped
iPadOS 27.3 (24C69) arm64e MH_FILESET kernelcache without shifting any
existing kernel or kext virtual addresses.

Layout transformation (zero existing VAs moved):
  Stock ipad8b:
    [0] __TEXT          0xfffffff007004000 (0x8000, ~14 KB spare load-cmd space)
    [1] __PRELINK_TEXT  0xfffffff00700c000
    [2] __DATA_CONST    0xfffffff007be0000 (untouched -> preserves corecrypto FIPS)
    [3] __TEXT_EXEC     0xfffffff008194000..0xfffffff00aad4000
    [4] __PRELINK_INFO  0xfffffff00aad4000..0xfffffff00ad04000 (2.3 MB)
    [5] __DATA          0xfffffff00ad04000..0xfffffff00af60000
    [6] __LINKEDIT      0xfffffff00af60000..0xfffffff00b018000

  After kextport (ascending vmaddr & fileoff, vm - base_va == fileoff):
    [0] __TEXT          0xfffffff007004000 (+ LC_FILESET_ENTRY per ported kext)
    [1] __PRELINK_TEXT  0xfffffff00700c000 (untouched)
    [2] __DATA_CONST    0xfffffff007be0000 (untouched)
    [3] __TEXT_EXEC     0xfffffff008194000..0xfffffff00ad04000 (holds ported __TEXT+__TEXT_EXEC)
    [4] __DATA          0xfffffff00ad04000..0xfffffff00af60000+data_grow (holds ported __DATA+__DATA_CONST)
    [5] __LINKEDIT      shifted +data_grow (all inner LC_SEGMENT_64/SYMTAB/FUNC_STARTS updated)
    [6] __PRELINK_INFO  placed after __LINKEDIT (+ ported kext dicts; optional SEP neutering)

Opt-in via MACOSONIPAD_KEXTPORT (comma-separated kext names or "1" for default set).
"""

from __future__ import annotations

import json
import plistlib
import struct
import subprocess
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from patcher.macho_fileset import FilesetKernel
from patcher.symmap import (
    KDK_DEFAULT_ROOT,
    _parse_macho_arm64e,
    _parse_segs,
    parse_kext_chained_fixups,
    read_vt,
)

PAGE_SIZE = 0x4000  # 16 KB arm64e kernel page size

LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_BUILD_VERSION = 0x32
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_FILESET_ENTRY = 0x80000035

# Legacy KPI aliases on iPadOS 27.3 (verified identical KHEAP_DEFAULT allocator)
SYMBOL_ALIASES: dict[str, str] = {
    "_IOMalloc": "__ZN8OSObjectnwEm",
    "_IOFree": "__ZN8OSObjectdlEPvm",
}

# Shared KDK kexts whose vtables also contribute (mac_off, div) -> ipad_off shifts
VCALL_REF_KEXTS = (
    "AppleARMPlatform",
    "AppleHIDKeyboard",
    "AppleMultitouchDriver",
    "IOUSBHostFamily",
    "IOHIDFamily",
    "IOReportFamily",
    "AppleMobileFileIntegrity",
    "IOCryptoAcceleratorFamily",
)

# Stock iPadOS SEP kexts whose personalities should be neutered when VP replacements are loaded
SEP_REPLACEMENTS: dict[str, str] = {
    "AppleVPCredentialManager": "com.apple.driver.AppleSEPCredentialManager",
    "AppleVPKeyStore": "com.apple.driver.AppleSEPKeyStore",
}


def _align_up(val: int, align: int = PAGE_SIZE) -> int:
    return (val + align - 1) & ~(align - 1)


def _u64_to_s64(val: int) -> int:
    return val - (1 << 64) if val >= (1 << 63) else val


def _encode_adrp(pc: int, target_page: int, rd: int) -> int:
    delta = (target_page - (pc & ~0xFFF)) >> 12
    if not (-(1 << 20) <= delta < (1 << 20)):
        raise ValueError(f"ADRP out of range at {pc:#x} -> {target_page:#x} (delta={delta:#x} pages)")
    imm = delta & 0x1FFFFF
    immlo = imm & 3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _encode_pfmt8(base_va: int, target_va: int, auth: int, key: int, addr_div: int, div: int, nxt_words: int) -> int:
    """Encode DYLD_CHAINED_PTR_ARM64E_KERNEL (format 8)."""
    off = target_va - base_va
    if not (0 <= off < (1 << 30)):
        raise ValueError(f"pfmt8 target {target_va:#x} out of 30-bit range from base {base_va:#x}")
    if not (0 <= nxt_words <= 0xFFF):
        raise ValueError(f"pfmt8 next stride {nxt_words} overflows 12 bits")
    return (
        (off & 0x3FFFFFFF)
        | ((div & 0xFFFF) << 32)
        | ((addr_div & 1) << 48)
        | ((key & 3) << 49)
        | ((nxt_words & 0xFFF) << 51)
        | ((auth & 1) << 63)
    )


def _build_global_vcall_map(
    kdk_root: Path = KDK_DEFAULT_ROOT,
    kdk_kernel_name: str = "kernel.release.t8103",
) -> dict[tuple[int, int], set[int]]:
    """Build complete (mac_byte_off, div) -> {ipad_byte_off} from KDK kernel + shared kexts."""
    vmap: dict[tuple[int, int], set[int]] = defaultdict(set)
    kpath = kdk_root / "Kernels" / kdk_kernel_name
    kdsym = kdk_root / "Kernels" / f"{kdk_kernel_name}.dSYM/Contents/Resources/DWARF/{kdk_kernel_name}"
    kbuf = kpath.read_bytes()
    ksegs = _parse_segs(kbuf)
    kbase = ksegs["__TEXT"][0]
    ke, kdc = ksegs["__TEXT_EXEC"], ksegs["__DATA_CONST"]

    k_va_to_nm: dict[int, set[str]] = defaultdict(set)
    k_nm_to_va: dict[str, int] = {}
    for line in subprocess.check_output(["nm", "-arch", "arm64e", str(kdsym)]).decode().splitlines():
        parts = line.split()
        if len(parts) >= 3 and not parts[0].startswith("-"):
            va = int(parts[0], 16)
            k_va_to_nm[va].add(parts[2])
            k_nm_to_va[parts[2]] = va

    for nm, va in k_nm_to_va.items():
        if not nm.startswith("__ZTV"):
            continue
        sl = read_vt(kbuf, kdc[0], kdc[2], kdc[3], ke[0], ke[1], kbase, va)
        if not sl:
            continue
        nr = 0
        for idx, (div, fn) in enumerate(sl):
            if not any("_RESERVED" in n for n in k_va_to_nm.get(fn, ())):
                vmap[(idx * 8, div)].add(nr * 8)
                nr += 1

    for kn in VCALL_REF_KEXTS:
        kp = kdk_root / "Extensions" / f"{kn}.kext/Contents/MacOS/{kn}"
        if not kp.is_file():
            continue
        try:
            buf = _parse_macho_arm64e(kp)
            segs = _parse_segs(buf)
            _, binds, reb = parse_kext_chained_fixups(buf)
            nm_out = subprocess.check_output(["nm", "-arch", "arm64e", "-n", str(kp)], stderr=subprocess.DEVNULL).decode()
        except Exception:
            continue
        dc = segs.get("__DATA_CONST")
        if not dc:
            continue
        va_nm: dict[int, set[str]] = defaultdict(set)
        for line in nm_out.splitlines():
            p = line.split()
            if len(p) >= 3 and not p[0].startswith("-") and p[1] != "U":
                va_nm[int(p[0], 16)].add(p[2])
        for zva, nms in sorted(va_nm.items()):
            if not any(n.startswith("__ZTV") for n in nms):
                continue
            if not (dc[0] <= zva < dc[0] + dc[3] - 24):
                continue
            if struct.unpack_from("<QQ", buf, dc[2] + (zva - dc[0])) != (0, 0):
                continue
            s = 2
            nr = 0
            while True:
                sva = zva + s * 8
                if sva in binds:
                    bnm, auth, key, _, div, _ = binds[sva]
                    if not auth or key != 0:
                        break
                    if "_RESERVED" not in bnm:
                        vmap[((s - 2) * 8, div)].add(nr * 8)
                        nr += 1
                elif sva in reb:
                    tgt, auth, key, _, div = reb[sva]
                    if not auth or key != 0:
                        break
                    if not any("_RESERVED" in n for n in va_nm.get(tgt, ())):
                        vmap[((s - 2) * 8, div)].add(nr * 8)
                        nr += 1
                else:
                    break
                s += 1
    return vmap


@dataclass
class PreparedKext:
    name: str
    bundle_id: str
    kext_dir: Path
    info_plist: dict
    raw_buf: bytes
    segs: dict[str, tuple[int, int, int, int]]  # name -> (vm, vs, fo, fs)
    binds: dict[int, tuple[str, int, int, int, int, int]]
    rebases: dict[int, tuple[int, int, int, int, int]]
    exports: dict[str, int]  # name -> orig_va
    kmod_info_orig_va: int
    vtable_stripped_slots: set[int]  # orig_vas zeroed after stripping _RESERVED*
    vtable_remapped_fixups: dict[int, tuple]  # new_orig_va -> ('bind'|'rebase', payload)
    vcall_map: dict[tuple[int, int], int]  # unambiguous (mac_off, div) -> ipad_off
    text_exec_size: int  # 16KB aligned __TEXT + __TEXT_EXEC
    data_dc_size: int  # 16KB aligned __DATA + __DATA_CONST
    new_exec_va: int = 0
    new_data_va: int = 0


def _resolve_kext_dir(name: str, kdk_root: Path) -> Path:
    """Locate `name.kext` under KDK Extensions/ or one level deep in PlugIns/."""
    ext = kdk_root / "Extensions"
    direct = ext / f"{name}.kext"
    if direct.is_dir():
        return direct
    for parent in sorted(ext.glob("*.kext")):
        if parent.name.startswith("._"):
            continue
        cand = parent / "Contents/PlugIns" / f"{name}.kext"
        if cand.is_dir():
            return cand
    raise FileNotFoundError(f"Could not locate {name}.kext in {ext}")


def _prepare_kext(
    name: str,
    kdk_root: Path,
    global_vcall_map: dict[tuple[int, int], set[int]],
    ported_exports: set[str] | None = None,
) -> PreparedKext:
    kext_dir = _resolve_kext_dir(name, kdk_root)
    info_plist = plistlib.loads((kext_dir / "Contents/Info.plist").read_bytes())
    bundle_id = info_plist["CFBundleIdentifier"]
    exe = info_plist["CFBundleExecutable"]
    kp = kext_dir / "Contents/MacOS" / exe
    buf = _parse_macho_arm64e(kp)
    segs = _parse_segs(buf)
    _, binds, rebases = parse_kext_chained_fixups(buf)

    exports: dict[str, int] = {}
    va_nm: dict[int, set[str]] = defaultdict(set)
    for line in subprocess.check_output(["nm", "-arch", "arm64e", "-n", str(kp)]).decode().splitlines():
        p = line.split()
        if len(p) >= 3 and not p[0].startswith("-") and p[1] != "U":
            va = int(p[0], 16)
            nm = p[2]
            va_nm[va].add(nm)
            if p[1].isupper() or nm in (
                "_sealed_hashes_measure_cryptex",
                "_avp_late_init",
                "_sepos_get_xart_with_gigalocker",
                "_xart_is_disabled",
                "_xart_seed_call",
                "_xart_seed_storage_call",
                "_xart_seed_status_call",
                "_xart_locker_call",
                "_xart_locker_detect_anomaly",
                "_xart_get_mkey",
                "_escrow_stash_destroy_internal",
                "_system_key_get_seed",
                "_system_key_operate",
                "_syncbag_entropy_get",
                "_syncbag_entropy_bump",
                "_get_session_uid",
            ):  # exported / external (or targeted stub)
                exports[nm] = va

    if "_kmod_info" not in exports:
        raise LookupError(f"{name}: missing _kmod_info symbol")
    kmod_info_orig_va = exports["_kmod_info"]

    t_seg = segs["__TEXT"]
    e_seg = segs["__TEXT_EXEC"]
    d_seg = segs["__DATA"]
    dc_seg = segs["__DATA_CONST"]
    if t_seg[0] != 0 or e_seg[0] % PAGE_SIZE or d_seg[0] % PAGE_SIZE or dc_seg[0] % PAGE_SIZE:
        raise ValueError(f"{name}: expected 16KB-aligned segments starting at 0, got {segs}")
    if e_seg[0] != t_seg[1]:
        raise ValueError(f"{name}: expected contiguous __TEXT + __TEXT_EXEC")
    if dc_seg[0] != d_seg[0] + _align_up(d_seg[1]):
        raise ValueError(f"{name}: expected contiguous __DATA + __DATA_CONST")

    # Strip imported _RESERVED* slots from this kext's own vtables (in-place shrink, zero tail)
    vmap_sets: dict[tuple[int, int], set[int]] = defaultdict(set, {k: set(v) for k, v in global_vcall_map.items()})
    stripped_slots: set[int] = set()
    remapped_fixups: dict[int, tuple] = {}
    for zva, nms in sorted(va_nm.items()):
        if not any(n.startswith("__ZTV") for n in nms):
            continue
        if not (dc_seg[0] <= zva < dc_seg[0] + dc_seg[3] - 24):
            continue
        if struct.unpack_from("<QQ", buf, dc_seg[2] + (zva - dc_seg[0])) != (0, 0):
            continue
        s = 2
        kept: list[tuple[int, str, tuple]] = []
        all_svas: list[int] = []
        while True:
            sva = zva + s * 8
            if sva in binds:
                bnm, auth, key, adiv, div, add = binds[sva]
                if not auth or key != 0:
                    break
                all_svas.append(sva)
                # Strip _RESERVED* only when imported from host kernel/iPadOS kexts (which omit
                # them on embedded). Keep _RESERVED* exported by another ported kext in the same
                # batch so subclass vtables stay aligned with their ported base class (which keeps
                # its own defined _RESERVED* slots below).
                if "_RESERVED" not in bnm or (ported_exports and bnm in ported_exports):
                    kept.append(((s - 2) * 8, "bind", (bnm, auth, key, adiv, div, add)))
            elif sva in rebases:
                tgt, auth, key, adiv, div = rebases[sva]
                if not auth or key != 0:
                    break
                all_svas.append(sva)
                # Keep kext's own defined _RESERVED* slots so subclass layout stays unchanged
                kept.append(((s - 2) * 8, "rebase", (tgt, auth, key, adiv, div)))
            else:
                break
            s += 1
        if len(kept) != len(all_svas):
            for sva in all_svas:
                stripped_slots.add(sva)
            for new_idx, (old_off, kind, payload) in enumerate(kept):
                new_sva = zva + (new_idx + 2) * 8
                remapped_fixups[new_sva] = (kind, payload)
                div = payload[4]
                vmap_sets[(old_off, div)].add(new_idx * 8)
                global_vcall_map[(old_off, div)].add(new_idx * 8)
        else:
            for new_idx, (old_off, _kind, payload) in enumerate(kept):
                vmap_sets[(old_off, payload[4])].add(new_idx * 8)
                global_vcall_map[(old_off, payload[4])].add(new_idx * 8)

    unambig: dict[tuple[int, int], int] = {}
    for k, vs in vmap_sets.items():
        if len(vs) == 1:
            unambig[k] = next(iter(vs))

    text_exec_size = _align_up(e_seg[0] + e_seg[1])
    data_dc_size = _align_up((dc_seg[0] - d_seg[0]) + dc_seg[1])
    return PreparedKext(
        name=name,
        bundle_id=bundle_id,
        kext_dir=kext_dir,
        info_plist=info_plist,
        raw_buf=buf,
        segs=segs,
        binds=binds,
        rebases=rebases,
        exports=exports,
        kmod_info_orig_va=kmod_info_orig_va,
        vtable_stripped_slots=stripped_slots,
        vtable_remapped_fixups=remapped_fixups,
        vcall_map=unambig,
        text_exec_size=text_exec_size,
        data_dc_size=data_dc_size,
    )


def _rewrite_adrp_and_vcalls(
    code: bytearray,
    sect_orig_va: int,
    new_exec_va: int,
    d_orig_va: int,
    d_orig_end: int,
    new_data_va: int,
    vcall_map: dict[tuple[int, int], int],
    is_text: bool = True,
) -> tuple[int, int, int]:
    """Relocate ADRP instructions targeting __DATA/__DATA_CONST and rewrite shifted C++ vcalls.

    Returns (adrp_rewritten, vcalls_shifted, vcalls_same).
    """
    n_words = len(code) // 4
    words = list(struct.unpack_from(f"<{n_words}I", code, 0))
    adrp_cnt = 0
    for i, w in enumerate(words):
        orig_pc = sect_orig_va + i * 4
        if (w & 0x9F000000) == 0x90000000:  # adrp
            rd = w & 0x1F
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            tgt_page = (orig_pc & ~0xFFF) + (imm << 12)
            if d_orig_va <= tgt_page < d_orig_end:
                new_tgt_page = new_data_va + (tgt_page - d_orig_va)
                words[i] = _encode_adrp(new_exec_va + orig_pc, new_tgt_page, rd)
                adrp_cnt += 1
        elif (w & 0x9F000000) == 0x10000000:  # adr
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            tgt = orig_pc + imm
            if d_orig_va <= tgt < d_orig_end:
                raise ValueError(f"Cross-segment ADR at {orig_pc:#x} -> {tgt:#x} not supported")
        elif (w & 0x3B000000) == 0x18000000:  # ldr literal
            imm = (w >> 5) & 0x7FFFF
            if imm & (1 << 18):
                imm -= 1 << 19
            tgt = orig_pc + (imm << 2)
            if d_orig_va <= tgt < d_orig_end:
                raise ValueError(f"Cross-segment LDR-literal at {orig_pc:#x} -> {tgt:#x} not supported")

    if not is_text:
        struct.pack_into(f"<{n_words}I", code, 0, *words)
        return adrp_cnt, 0, 0

    shifted = 0
    same = 0
    patched_indices: dict[int, int] = {}

    def _patch_insn(idx: int, new_w: int) -> None:
        prev = patched_indices.get(idx)
        if prev is not None and prev != new_w:
            raise ValueError(
                f"Conflicting vcall rewrite at {sect_orig_va + idx * 4:#x}: {prev:#010x} vs {new_w:#010x}"
            )
        patched_indices[idx] = new_w
        words[idx] = new_w

    for i, w in enumerate(words):
        op = w & 0xFFFFFC00
        if op in (0xD73F0800, 0xD71F0800):  # blraa xn, xm / braa xn, xm
            xm = w & 0x1F
            is_autia = False
        elif op == 0xDAC11000:  # autia xd, xn (OSMemberFunctionCast / vtable fn ptr load)
            xm = (w >> 5) & 0x1F
            is_autia = True
        else:
            continue
        div = None
        div_idx = i
        for j in range(i - 1, max(-1, i - 6), -1):
            wj = words[j]
            if (wj & 0xFFE0001F) == (0xF2E00000 | xm):  # movk xm, #div, lsl #48
                div = (wj >> 5) & 0xFFFF
                div_idx = j
                break
            if (wj & 0x7F80001F) == (0x52800000 | xm):  # movz xm, #imm (non-vcall fn ptr)
                break
        if div is None:
            continue

        # Backward trace the address-discriminator register `cur` through `mov xD, xS`
        cur = xm
        mo = None
        edit_kind = None
        edit_idx = -1
        add_rm = None
        seen_zero_ldr = False
        base_reg = -1
        for j in range(div_idx - 1, max(-1, i - 30), -1):
            wj = words[j]
            rd = wj & 0x1F
            rn = (wj >> 5) & 0x1F
            rm = (wj >> 16) & 0x1F
            # Follow `mov xD, xS` (orr xD, xzr, xS)
            if (wj & 0xFFE0FFE0) == 0xAA0003E0 and rd == cur:
                cur = rm
                continue
            # A) `ldr Xt, [cur, #simm9]!` (pre-indexed)
            if (wj & 0xFFE00C00) == 0xF8400C00 and rn == cur:
                imm9 = (wj >> 12) & 0x1FF
                if imm9 < 256:
                    mo = imm9
                    edit_kind = "ldr_pre"
                    edit_idx = j
                    base_reg = cur
                    break
            # B) `add cur, xv, #imm12`
            if (wj & 0xFFC00000) == 0x91000000 and rd == cur:
                shift = (wj >> 22) & 1
                mo = ((wj >> 10) & 0xFFF) << (12 if shift else 0)
                edit_kind = "add_imm"
                edit_idx = j
                base_reg = rn
                break
            # C) `add cur, xv, xrm` (followed earlier by `mov w/xrm, #imm16`)
            if (wj & 0xFF200000) == 0x8B000000 and rd == cur:
                add_rm = rm
                base_reg = rn
                continue
            if add_rm is not None and (wj & 0x7F800000) == 0x52800000 and rd == add_rm:
                hw = (wj >> 21) & 3
                mo = ((wj >> 5) & 0xFFFF) << (16 * hw)
                edit_kind = "mov_imm"
                edit_idx = j
                break
            # D) `ldr Xt, [cur, #uimm*8]`
            if (wj & 0xFFC00000) == 0xF9400000 and rn == cur:
                uo = ((wj >> 10) & 0xFFF) * 8
                if uo == 0:
                    seen_zero_ldr = True
                else:
                    mo = uo
                    edit_kind = "ldr_uoff"
                    edit_idx = j
                    base_reg = cur
                    break
            # Stop at `autda cur, ...` (0xDAC11800)
            if (wj & 0xFFFFF800) == 0xDAC11800 and rd == cur:
                if seen_zero_ldr:
                    mo = 0
                    edit_kind = "zero"
                    base_reg = cur
                break
        if mo is None and seen_zero_ldr:
            mo = 0
            edit_kind = "zero"
        if mo is None or edit_kind is None:
            continue

        # Detect devirtualized `super::foo()` calls: base_reg is loaded directly from __ZTV
        # (via `adrp+ldr` GOT or `adrp+add` local __ZTV), which points 0x10 bytes BEFORE the
        # vtable address point (offset-to-top + RTTI header). Dynamic vcalls load from `autda`.
        is_ztv_base = False
        saw_autda = False
        if base_reg >= 0 and edit_idx > 0:
            bcur = base_reg
            for k in range(edit_idx - 1, max(-1, edit_idx - 10), -1):
                wk = words[k]
                krd = wk & 0x1F
                krn = (wk >> 5) & 0x1F
                if (wk & 0xFFE0FFE0) == 0xAA0003E0 and krd == bcur:
                    bcur = (wk >> 16) & 0x1F
                elif (wk & 0xFFFFF800) == 0xDAC11800 and krd == bcur:  # autda/autdb -> dynamic vcall
                    is_ztv_base = False
                    saw_autda = True
                    break
                elif (wk & 0xFFC00000) in (0xF9400000, 0x91000000) and krd == bcur:
                    # Check if krn was populated by `adrp` right above
                    if any((words[m] & 0x9F00001F) == (0x90000000 | krn) for m in range(max(0, k - 4), k)):
                        is_ztv_base = True
                        break
                    break
        if is_autia and not saw_autda and not is_ztv_base:
            continue

        if is_ztv_base and mo >= 0x10 and (mo - 0x10, div) in vcall_map:
            new_off = vcall_map[(mo - 0x10, div)] + 0x10
        else:
            new_off = vcall_map.get((mo, div))
            if new_off is None and mo >= 0x10 and (mo - 0x10, div) in vcall_map:
                new_off = vcall_map[(mo - 0x10, div)] + 0x10
        if new_off is None:
            continue
        if new_off == mo:
            same += 1
            continue
        if new_off > mo or (new_off & 7) != 0:
            raise ValueError(f"Invalid vcall shift {mo:#x} -> {new_off:#x} (div={div:#x}) at {sect_orig_va+i*4:#x}")

        if edit_kind == "ldr_pre":
            wj = words[edit_idx]
            _patch_insn(edit_idx, (wj & ~(0x1FF << 12)) | ((new_off & 0x1FF) << 12))
        elif edit_kind == "add_imm":
            if new_off >= 0x1000:
                raise ValueError(f"add_imm new_off {new_off:#x} >= 0x1000 at {sect_orig_va+i*4:#x}")
            wj = words[edit_idx]
            _patch_insn(edit_idx, (wj & ~(0x1FFF << 10)) | ((new_off & 0xFFF) << 10))
            # Also check for paired `ldr Xt, [base_reg, #mo]` right around edit_idx (split add+ldr pattern!)
            for k in range(max(0, edit_idx - 3), min(i, edit_idx + 6)):
                wk = words[k]
                if (wk & 0xFFC00000) == 0xF9400000 and ((wk >> 5) & 0x1F) == base_reg:
                    if ((wk >> 10) & 0xFFF) * 8 == mo:
                        _patch_insn(k, (wk & ~(0xFFF << 10)) | (((new_off // 8) & 0xFFF) << 10))
                        break
        elif edit_kind == "mov_imm":
            if new_off >= 0x10000:
                raise ValueError(f"mov_imm new_off {new_off:#x} >= 0x10000 at {sect_orig_va+i*4:#x}")
            wj = words[edit_idx]
            _patch_insn(edit_idx, (wj & ~(0x3FFFF << 5)) | ((new_off & 0xFFFF) << 5))
        elif edit_kind == "ldr_uoff":
            wj = words[edit_idx]
            _patch_insn(edit_idx, (wj & ~(0xFFF << 10)) | (((new_off // 8) & 0xFFF) << 10))
        shifted += 1

    struct.pack_into(f"<{n_words}I", code, 0, *words)
    return adrp_cnt, shifted, same


def _emit_stub_cave(cave_va: int, data_stub_va: int) -> tuple[bytes, dict[str, int]]:
    """Emit tiny ARM64e stub functions for macOS KPIs absent from iPadOS (CONFIG_CSR=0, AVP)."""
    insns: list[int] = []
    syms: dict[str, int] = {}

    def add_fn(name: str, words: list[int]) -> None:
        syms[name] = cave_va + len(insns) * 4
        insns.extend(words)

    # int csr_check(uint32_t mask): matches cave_csrctl cfg = 0x00000fef (EPERM=1 if disallowed)
    add_fn("_csr_check", [
        0x5281FDE8,  # mov w8, #0x0fef
        0x6A28001F,  # bics wzr, w0, w8
        0x1A9F07E0,  # cset w0, ne
        0xD65F03C0,  # ret
    ])
    # int csr_get_active_config(uint32_t *out): *out = 0x0fef; return 0
    add_fn("_csr_get_active_config", [
        0x5281FDE8,  # mov w8, #0x0fef
        0xB4000040,  # cbz x0, +8
        0xB9000008,  # str w8, [x0]
        0x52800000,  # mov w0, #0
        0xD65F03C0,  # ret
    ])
    # AppleVirtualPlatformIdentity stubs -> 0 (Encode/Send return OSSharedPtr<ProtocolMessage>,
    # GetMessage returns bool; returning 0xe00002c7 causes NULL-check bypass & data abort).
    ret_zero = [
        0xD2800000,  # mov x0, #0
        0xD65F03C0,  # ret
    ]
    for nm in (
        "__ZN28AppleVirtualPlatformIdentity19ProtocolMessageSendE11OSSharedPtrINS_15ProtocolMessageEERKNS_25ProtocolMessageDescriptorE",
        "__ZN28AppleVirtualPlatformIdentity21ProtocolMessageEncodeE36AppleVirtualPlatformMessageSubsystemjRKNS_25ProtocolMessageDescriptorEPKv",
        "__ZN28AppleVirtualPlatformIdentity25ProtocolMessageGetMessageE11OSSharedPtrINS_15ProtocolMessageEE36AppleVirtualPlatformMessageSubsystemjRKNS_25ProtocolMessageDescriptorEPPKv",
    ):
        add_fn(nm, ret_zero)
    # AppleVirtualPlatformSealedRegisters::sealedRegisterUpdate -> 0
    add_fn("__ZN35AppleVirtualPlatformSealedRegisters20sealedRegisterUpdateEPKhyS1_m", [
        0x52800000,  # mov w0, #0
        0xD65F03C0,  # ret
    ])
    # UInt32 _GetGlobalEventFlags(void) (macOS IOHIDFamily modifier query for AppleHIDMouse)
    add_fn("__GetGlobalEventFlags", [
        0x52800000,  # mov w0, #0
        0xD65F03C0,  # ret
    ])
    # AppleVirtualPlatformSealedRegisters::metaClassE -> zero slot in data_stub_va
    syms["__ZN35AppleVirtualPlatformSealedRegisters9metaClassE"] = data_stub_va
    # iPadOS AppleImage4 is compiled with IMAGE4_TARGET_EMBEDDED and omits these 3 descriptor
    # structs (only referenced by AppleVPKeyStore's _sealed_hashes_measure_cryptex, which we
    # stub to return 0 in-place so these slots are never dereferenced).
    syms["__image4_coprocessor_ap"] = data_stub_va + 0x40
    syms["__image4_coprocessor_cryptex1"] = data_stub_va + 0x80
    syms["__image4_trust_evaluation_sign"] = data_stub_va + 0xC0
    return struct.pack(f"<{len(insns)}I", *insns), syms


def _rewrite_inner_macho_header(
    raw_buf: bytes,
    new_exec_va: int,
    new_data_va: int,
    base_va: int,
    linkedit_vm: int,
    linkedit_vs: int,
    linkedit_fo: int,
    linkedit_fs: int,
    d_orig_va: int,
) -> bytes:
    """Build a relocated MH_KEXT_BUNDLE header compatible with MH_FILESET LC_FILESET_ENTRY."""
    magic, ct, cs, _ft, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<8I", raw_buf, 0)
    out_cmds = bytearray()
    new_ncmds = 0
    off = 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", raw_buf, off)
        chunk = bytearray(raw_buf[off : off + csz])
        if cmd == LC_SEGMENT_64:
            sn = bytes(chunk[8:24]).rstrip(b"\x00").decode()
            vm, vs, fo, fs, mp, ip, ns, sfl = struct.unpack_from("<QQQQIIII", chunk, 24)
            if sn == "__LINKEDIT":
                struct.pack_into("<QQQQIIII", chunk, 24, linkedit_vm, linkedit_vs, linkedit_fo, linkedit_fs, 1, 1, 0, 0)
                chunk = chunk[:72]
            else:
                if sn in ("__TEXT", "__TEXT_EXEC"):
                    delta = new_exec_va - 0
                    new_vm = vm + delta
                    new_fo = new_vm - base_va
                    new_fs = vs
                elif sn in ("__DATA", "__DATA_CONST"):
                    delta = new_data_va - d_orig_va
                    new_vm = vm + delta
                    new_fo = new_vm - base_va
                    new_fs = vs
                else:
                    raise ValueError(f"Unexpected segment {sn!r} in KDK kext")
                struct.pack_into("<QQQQ", chunk, 24, new_vm, vs, new_fo, new_fs)
                soff = 72
                for _s in range(ns):
                    s_addr, s_sz, s_off = struct.unpack_from("<QQI", chunk, soff + 32)
                    s_new_addr = s_addr + delta
                    s_new_off = (s_new_addr - base_va) if s_off != 0 else 0
                    struct.pack_into("<QQI", chunk, soff + 32, s_new_addr, s_sz, s_new_off)
                    soff += 80
            out_cmds.extend(chunk)
            new_ncmds += 1
        elif cmd in (LC_UUID, LC_BUILD_VERSION):
            out_cmds.extend(chunk)
            new_ncmds += 1
        # Strip LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_SYMTAB, LC_DYSYMTAB, LC_FUNCTION_STARTS
        off += csz

    # Match stock MH_FILESET entry header flags (MH_DYLIB_IN_CACHE = 0x80000000)
    new_flags = (flags | 0x80000085) & ~0x00200000
    hdr = struct.pack("<8I", magic, ct, cs, 0xB, new_ncmds, len(out_cmds), new_flags, 0)
    if len(hdr) + len(out_cmds) > 32 + sizeofcmds:
        raise ValueError(f"Rewritten header grew ({len(hdr)+len(out_cmds)} > {32+sizeofcmds})")
    return hdr + bytes(out_cmds)


def _rewrite_chained_fixups_segment(
    buf: bytearray,
    cf_off: int,
    new_seg_idx_map: dict[int, int],
    total_segs: int,
    data_seg_idx: int,
    data_new_fo: int,
    data_new_pages: list[int],  # uint16_t page starts for each appended 16KB page
) -> int:
    """Rewrite LC_DYLD_CHAINED_FIXUPS at cf_off with remapped segment indices and appended __DATA pages."""
    fv, so, io, syo, ic, ifmt, sp = struct.unpack_from("<7I", buf, cf_off)
    old_so = cf_off + so
    old_sc = struct.unpack_from("<I", buf, old_so)[0]
    old_soffs = struct.unpack_from(f"<{old_sc}I", buf, old_so + 4)

    new_seg_blobs: dict[int, bytes] = {}
    for old_si, rel in enumerate(old_soffs):
        if rel == 0:
            continue
        new_si = new_seg_idx_map[old_si]
        sp_off = old_so + rel
        sz, psz, pfmt, sfo, mp, pc = struct.unpack_from("<IHHQIH", buf, sp_off)
        if new_si == data_seg_idx:
            old_pstarts = list(struct.unpack_from(f"<{pc}H", buf, sp_off + 22))
            all_pstarts = old_pstarts + data_new_pages
            new_sz = 22 + len(all_pstarts) * 2
            # Align to 4 bytes
            pad = (4 - (new_sz % 4)) % 4
            blob = struct.pack("<IHHQIH", new_sz + pad, psz, pfmt, data_new_fo, mp, len(all_pstarts))
            blob += struct.pack(f"<{len(all_pstarts)}H", *all_pstarts) + b"\x00" * pad
            new_seg_blobs[new_si] = blob
        else:
            new_seg_blobs[new_si] = bytes(buf[sp_off : sp_off + sz])

    # Assemble dyld_chained_starts_in_image (8-byte align first segment table to match stock KC)
    hdr_sz = 4 + total_segs * 4
    cur_rel = hdr_sz
    while (0x1C + cur_rel) % 8 != 0:
        cur_rel += 4
    rel_pad = cur_rel - hdr_sz
    rel_table = [0] * total_segs
    body = bytearray()
    for si in range(total_segs):
        if si in new_seg_blobs:
            rel_table[si] = cur_rel
            b = new_seg_blobs[si]
            body.extend(b)
            cur_rel += len(b)

    starts_blob = struct.pack("<I", total_segs) + struct.pack(f"<{total_segs}I", *rel_table) + (b"\x00" * rel_pad) + bytes(body)
    new_cf_sz = 0x1C + len(starts_blob)
    if new_cf_sz > PAGE_SIZE:
        raise ValueError(f"Rebuilt LC_DYLD_CHAINED_FIXUPS ({new_cf_sz:#x}) exceeds 16KB")
    new_hdr = struct.pack("<7I", fv, 0x1C, new_cf_sz, new_cf_sz, 0, ifmt, sp)
    buf[cf_off : cf_off + new_cf_sz] = new_hdr + starts_blob
    return new_cf_sz


def port_kexts(
    fk: FilesetKernel,
    kext_names: list[str],
    symmap_path: Path | None = None,
    kdk_root: Path = KDK_DEFAULT_ROOT,
    verbose: bool = True,
) -> dict:
    """Relocate and link `kext_names` into `fk` in-place."""
    if not kext_names:
        return {"ported": []}

    if symmap_path and symmap_path.is_file():
        sm_data = json.loads(symmap_path.read_text())
        symbols: dict[str, int] = dict(sm_data["symbols"])
    else:
        from patcher.symmap import build_symbol_map
        if not fk.source_path:
            raise ValueError("symmap_path required when FilesetKernel has no source_path")
        sm_data = build_symbol_map(fk.source_path, kdk_root=kdk_root, verbose=verbose)
        if symmap_path is not None:
            symmap_path.parent.mkdir(parents=True, exist_ok=True)
            symmap_path.write_text(json.dumps(sm_data))
        symbols = dict(sm_data["symbols"])

    # Apply KPI aliases
    for alias, target in SYMBOL_ALIASES.items():
        if alias not in symbols and target in symbols:
            symbols[alias] = symbols[target]

    # Guard against call-graph symmap collision where 2-arg _IOFreeData(addr, size) gets
    # mapped to its 3-arg callee _kfree_ext(kheap, addr, size) (due to inlining in stock kexts).
    if symbols.get("_IOFreeData") == symbols.get("_kfree_ext") and "_kfree_ext" in symbols:
        kfree_ext_va = symbols["_kfree_ext"]
        fixed_iofd = None
        scan_anchor = symbols.get("_IOFreeDataShareable") or symbols.get("_IOMallocZeroData")
        if scan_anchor:
            for cand in range(scan_anchor - 0x200, scan_anchor + 0x200, 4):
                if cand == symbols.get("_IOFreeDataShareable"):
                    continue
                fo = cand - fk.base_va
                if fo < 0 or fo + 0x30 > len(fk.buf):
                    continue
                w0, w1, w_bl = (
                    struct.unpack_from("<I", fk.buf, fo)[0],
                    struct.unpack_from("<I", fk.buf, fo + 4)[0],
                    struct.unpack_from("<I", fk.buf, fo + 0x28)[0],
                )
                if (w0 & 0xFF00001F) == 0xB4000000 and w1 == 0xD503237F and (w_bl & 0xFC000000) == 0x94000000:
                    imm = w_bl & 0x03FFFFFF
                    if imm & (1 << 25):
                        imm -= 1 << 26
                    if cand + 0x28 + imm * 4 == kfree_ext_va:
                        fixed_iofd = cand
                        break
        if fixed_iofd is None:
            raise LookupError(f"_IOFreeData collided with _kfree_ext ({kfree_ext_va:#x}) and could not be re-anchored")
        if verbose:
            print(f"[kextport] corrected _IOFreeData: {kfree_ext_va:#x} (_kfree_ext) -> {fixed_iofd:#x}")
        symbols["_IOFreeData"] = fixed_iofd

    # Guard against symmap mapping _kOSBooleanTrue/_kOSBooleanFalse (OSBoolean * const &,
    # i.e. a pointer to gOSBooleanTrue/False in __DATA_CONST) directly to gOSBooleanTrue/False.
    # Kexts double-dereference kOSBooleanTrue (GOT -> &gOSBooleanTrue -> OSBoolean*).
    for kname, gname in (("_kOSBooleanTrue", "__ZL14gOSBooleanTrue"), ("_kOSBooleanFalse", "__ZL15gOSBooleanFalse")):
        g_va = symbols.get(gname)
        k_va = symbols.get(kname)
        if g_va and k_va == g_va:
            dc = fk.segments_by_name.get("__DATA_CONST")
            if dc:
                tgt_rel = g_va - fk.base_va
                hits = []
                for fo in range(dc.fileoff, dc.fileoff + dc.filesize, 8):
                    v = struct.unpack_from("<Q", fk.buf, fo)[0]
                    if (v >> 63) == 0 and (v & ((1 << 30) - 1)) == tgt_rel:
                        hits.append(fk.base_va + fo)
                if len(hits) != 1:
                    raise LookupError(f"{kname} collided with {gname} ({g_va:#x}); found {len(hits)} __DATA_CONST refs")
                if verbose:
                    print(f"[kextport] corrected {kname}: {g_va:#x} ({gname}) -> {hits[0]:#x}")
                symbols[kname] = hits[0]

    # Resolve the real typed __ZN9IOServicenwEm (IOService::operator new(size_t)) instead of
    # aliasing to __ZN8OSObjectnwEm (KHEAP_DEFAULT). Aliasing allocates from early.kalloc.192
    # while __ZN9IOServiceD0Ev frees to IOService's kalloc_type_view (early.kalloc.160),
    # panicking in zfree_ext @zalloc.c:782 whenever a ported kext destroys `new IOService()`.
    if "__ZN9IOServicenwEm" not in symbols:
        d0_va = symbols.get("__ZN9IOServiceD0Ev")
        c2_va = symbols.get("__ZN9IOServiceC2Ev")
        if d0_va and c2_va:
            # Extract IOService's kalloc_type_view VA from __ZN9IOServiceD0Ev+0x40 (adrp x0; add x0)
            def _decode_adrp_add_x(pc: int, reg: int) -> int | None:
                fo = fk.va_to_off(pc)
                w0, w1 = struct.unpack_from("<II", fk.buf, fo)
                if (w0 & 0x9F00001F) != (0x90000000 | reg):
                    return None
                if (w1 & 0xFFC003FF) != (0x91000000 | (reg << 5) | reg):
                    return None
                imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 0x3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                return (pc & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF)

            kt_va = _decode_adrp_add_x(d0_va + 0x40, 0)
            nw_hits: list[int] = []
            if kt_va is not None:
                for off in range(0, 0x200, 4):
                    cand = c2_va + off
                    fo = fk.va_to_off(cand)
                    w0, w1 = struct.unpack_from("<II", fk.buf, fo)
                    w_and, w_cmp = struct.unpack_from("<II", fk.buf, fo + 0x1C)
                    if (
                        w0 == 0xD503237F  # pacibsp
                        and w1 == 0xA9BE4FF4  # stp x20, x19, [sp, #-0x20]!
                        and w_and == 0x92405D08  # and x8, x8, #0xffffff
                        and w_cmp == 0xEB08001F  # cmp x0, x8
                        and _decode_adrp_add_x(cand + 0x48, 0) == kt_va
                    ):
                        nw_hits.append(cand)
            if len(nw_hits) != 1:
                raise LookupError(f"Could not uniquely locate __ZN9IOServicenwEm (kt_view={kt_va}, hits={nw_hits})")
            symbols["__ZN9IOServicenwEm"] = nw_hits[0]
            if verbose:
                print(f"[kextport] anchored __ZN9IOServicenwEm -> {nw_hits[0]:#x} (kt_view={kt_va:#x})")

            # Also separate complete-object __ZN9IOServiceC1Ev (which increments gMetaClass
            # instanceCount) from base-class __ZN9IOServiceC2Ev when symmap merges them.
            mc_va = symbols.get("__ZN9IOService10gMetaClassE")
            if mc_va and symbols.get("__ZN9IOServiceC1Ev") == c2_va:
                c1_hits: list[int] = []
                for off in range(0x40, 0x100, 4):
                    cand = nw_hits[0] + off
                    fo = fk.va_to_off(cand)
                    w0, w1 = struct.unpack_from("<II", fk.buf, fo)
                    if w0 == 0x52800028 and w1 == 0xB9000808 and _decode_adrp_add_x(cand + 0x24, 9) == mc_va:
                        c1_hits.append(cand)
                if len(c1_hits) == 1:
                    if verbose:
                        print(f"[kextport] corrected __ZN9IOServiceC1Ev: {c2_va:#x} (C2) -> {c1_hits[0]:#x}")
                    symbols["__ZN9IOServiceC1Ev"] = c1_hits[0]

    global_vcall_map = _build_global_vcall_map(kdk_root)
    # Pre-collect all exported symbols (including _RESERVED*) across the ported batch so
    # _prepare_kext keeps _RESERVED* vtable slots inherited from a ported base class.
    ported_exports: set[str] = set()
    for nm in kext_names:
        kd = _resolve_kext_dir(nm, kdk_root)
        pl = plistlib.loads((kd / "Contents/Info.plist").read_bytes())
        kp = kd / "Contents/MacOS" / pl["CFBundleExecutable"]
        for line in subprocess.check_output(["nm", "-arch", "arm64e", "-gU", str(kp)]).decode().splitlines():
            p = line.split()
            if len(p) >= 3:
                ported_exports.add(p[2])
    prepared = [_prepare_kext(nm, kdk_root, global_vcall_map, ported_exports=ported_exports) for nm in kext_names]
    # Share unambiguous vcall shifts across all prepared kexts (handles bidirectional subclass calls),
    # while letting each kext's own unambiguous vtable entry win if another kext collides on (mo, div).
    shared_unambig = {k: next(iter(vs)) for k, vs in global_vcall_map.items() if len(vs) == 1}
    for pk in prepared:
        merged = dict(shared_unambig)
        merged.update(pk.vcall_map)
        pk.vcall_map = merged

    # Inspect stock top-level segments
    segs_by_name = fk.segments_by_name
    s_text = segs_by_name["__TEXT"]
    s_exec = segs_by_name["__TEXT_EXEC"]
    s_pi = segs_by_name["__PRELINK_INFO"]
    s_data = segs_by_name["__DATA"]
    s_link = segs_by_name["__LINKEDIT"]
    base_va = fk.base_va

    if s_pi.vmaddr != s_exec.vmaddr + s_exec.vmsize or s_data.vmaddr != s_pi.vmaddr + s_pi.vmsize:
        raise ValueError("Unexpected stock segment layout (expected __TEXT_EXEC | __PRELINK_INFO | __DATA)")

    # Reserve 16 KB at the start of vacated __PRELINK_INFO for stub cave + 16 KB in __DATA for stub slots
    stub_exec_va = s_pi.vmaddr
    stub_exec_sz = PAGE_SIZE
    stub_data_va = s_link.vmaddr  # start of expanded __DATA
    stub_data_sz = PAGE_SIZE

    cur_exec_va = stub_exec_va + stub_exec_sz
    cur_data_va = stub_data_va + stub_data_sz
    for pk in prepared:
        pk.new_exec_va = cur_exec_va
        pk.new_data_va = cur_data_va
        cur_exec_va += pk.text_exec_size
        cur_data_va += pk.data_dc_size

    exec_used = cur_exec_va - s_pi.vmaddr
    if exec_used > s_pi.vmsize:
        raise ValueError(f"Ported kexts TEXT+EXEC ({exec_used:#x}) exceed vacated __PRELINK_INFO ({s_pi.vmsize:#x})")
    data_grow = cur_data_va - s_link.vmaddr

    # Emit stub cave & register stub symbols + cross-kext exports
    stub_code, stub_syms = _emit_stub_cave(stub_exec_va, stub_data_va)
    symbols.update(stub_syms)
    for pk in prepared:
        d_orig = pk.segs["__DATA"][0]
        for nm, orig_va in pk.exports.items():
            if orig_va < d_orig:
                symbols[nm] = pk.new_exec_va + orig_va
            else:
                symbols[nm] = pk.new_data_va + (orig_va - d_orig)

    # Check 100% symbol resolution BEFORE mutating fk.buf!
    all_missing: dict[str, list[str]] = {}
    for pk in prepared:
        miss = sorted({
            bnm for bnm, *_ in pk.binds.values()
            if "_RESERVED" not in bnm and bnm not in symbols
        })
        if miss:
            all_missing[pk.name] = miss
    if all_missing:
        lines = [f"Unresolved symbols in kextport:"]
        for kn, ms in all_missing.items():
            lines.append(f"  {kn} ({len(ms)}): {', '.join(ms)}")
        raise LookupError("\n".join(lines))

    # Build new __PRELINK_INFO XML first so we know its page-aligned size and can keep
    # __LINKEDIT as the final segment (matching stock MH_FILESET kernelcache layout).
    old_pi_bytes = bytes(fk.buf[s_pi.fileoff : s_pi.fileoff + s_pi.filesize])
    old_link_bytes = bytes(fk.buf[s_link.fileoff : s_link.fileoff + s_link.filesize])

    pl = plistlib.loads(old_pi_bytes.rstrip(b"\x00"))
    pl_list: list[dict] = pl["_PrelinkInfoDictionary"]
    # Drop competing SEP kexts from _PrelinkInfoDictionary when VP replacements are loaded.
    # On iPadOS (!XNU_TARGET_OS_OSX), OSMetaClass::postModLoad panics on duplicate class names
    # (e.g. AppleSEPKeyStore vs AppleVPKeyStore share all 5 AppleKeyStore* classes); neutering
    # IOProviderClass alone still runs the stock kext's __mod_init_func. Both have 0 dependents.
    neuter_bids = {SEP_REPLACEMENTS[pk.name] for pk in prepared if pk.name in SEP_REPLACEMENTS}
    if neuter_bids:
        kept = []
        for d in pl_list:
            bid = d.get("CFBundleIdentifier")
            if bid in neuter_bids:
                if verbose:
                    print(f"[kextport] removed competing {bid} from _PrelinkInfoDictionary")
                continue
            kept.append(d)
        pl["_PrelinkInfoDictionary"] = kept
        pl_list = kept

    present_bids = {d.get("CFBundleIdentifier") for d in pl_list if d.get("CFBundleIdentifier")}
    present_bids.update(pk.bundle_id for pk in prepared)

    for pk in prepared:
        d_orig = pk.segs["__DATA"][0]
        kmod_va = pk.new_data_va + (pk.kmod_info_orig_va - d_orig)
        entry_dict = dict(pk.info_plist)
        entry_dict["_PrelinkBundlePath"] = f"/System/Library/Extensions/{pk.name}.kext"
        entry_dict["_PrelinkExecutableLoadAddr"] = _u64_to_s64(pk.new_exec_va)
        entry_dict["_PrelinkExecutableSourceAddr"] = _u64_to_s64(pk.new_exec_va)
        entry_dict["_PrelinkExecutableRelativePath"] = pk.info_plist["CFBundleExecutable"]
        entry_dict["_PrelinkExecutableSize"] = int(pk.text_exec_size + pk.data_dc_size)
        entry_dict["_PrelinkKmodInfo"] = _u64_to_s64(kmod_va)
        entry_dict["CFBundleSupportedPlatforms"] = ["iPhoneOS"]
        # Strip stubbed-out dependencies (e.g. AppleVirtualPlatform, IOHIDSystem) absent from
        # stock __PRELINK_INFO so OSKext::resolveDependencies starts the kext cleanly.
        libs = entry_dict.get("OSBundleLibraries")
        if isinstance(libs, dict):
            entry_dict["OSBundleLibraries"] = {k: v for k, v in libs.items() if k in present_bids}
        pl_list.append(entry_dict)

    new_pi_xml = plistlib.dumps(pl, fmt=plistlib.FMT_XML, sort_keys=True) + b"\x00"
    new_pi_sz = _align_up(len(new_pi_xml))
    new_pi_padded = new_pi_xml + b"\x00" * (new_pi_sz - len(new_pi_xml))

    # Place __PRELINK_INFO immediately after expanded __DATA, keeping __LINKEDIT LAST.
    new_pi_fo = s_link.fileoff + data_grow
    new_pi_vm = s_link.vmaddr + data_grow
    link_shift = data_grow + new_pi_sz
    new_link_vm = s_link.vmaddr + link_shift
    new_link_fo = s_link.fileoff + link_shift

    # Update inner __LINKEDIT / __LINKINFO references across all existing entries
    old_link_end_fo = s_link.fileoff + s_link.filesize
    for entry in fk.entries.values():
        eoff = entry.fileoff
        encmds = struct.unpack_from("<I", fk.buf, eoff + 16)[0]
        p = eoff + 32
        for _ in range(encmds):
            cmd, csz = struct.unpack_from("<II", fk.buf, p)
            if cmd == LC_SEGMENT_64:
                vm, vs, fo, fs, mp, ip, ns, sfl = struct.unpack_from("<QQQQIIII", fk.buf, p + 24)
                if s_link.fileoff <= fo < old_link_end_fo:
                    struct.pack_into("<QQQQ", fk.buf, p + 24, vm + link_shift, vs, fo + link_shift, fs)
                    sp = p + 72
                    for _s in range(ns):
                        sa, ssz, so = struct.unpack_from("<QQI", fk.buf, sp + 32)
                        if s_link.fileoff <= so < old_link_end_fo:
                            struct.pack_into("<QQI", fk.buf, sp + 32, sa + link_shift, ssz, so + link_shift)
                        sp += 80
            elif cmd in (LC_FUNCTION_STARTS, LC_DATA_IN_CODE, LC_DYLD_EXPORTS_TRIE, LC_DYLD_CHAINED_FIXUPS):
                do, ds = struct.unpack_from("<II", fk.buf, p + 8)
                if s_link.fileoff <= do < old_link_end_fo:
                    struct.pack_into("<I", fk.buf, p + 8, do + link_shift)
            elif cmd == LC_SYMTAB:
                symo, nsym, stro, strs = struct.unpack_from("<4I", fk.buf, p + 8)
                if s_link.fileoff <= symo < old_link_end_fo:
                    symo += link_shift
                if s_link.fileoff <= stro < old_link_end_fo:
                    stro += link_shift
                struct.pack_into("<4I", fk.buf, p + 8, symo, nsym, stro, strs)
            p += csz

    # Allocate new buffer: [0..s_link.fileoff] + [data_grow] + [__PRELINK_INFO] + [__LINKEDIT]
    new_buf = bytearray(new_link_fo + s_link.filesize)
    new_buf[: s_link.fileoff] = fk.buf[: s_link.fileoff]
    # Zero vacated __PRELINK_INFO region (now tail of __TEXT_EXEC)
    new_buf[s_pi.fileoff : s_pi.fileoff + s_pi.filesize] = b"\x00" * s_pi.filesize
    # Write stub cave
    stub_fo = s_pi.fileoff
    new_buf[stub_fo : stub_fo + len(stub_code)] = stub_code
    # Copy __LINKEDIT & __PRELINK_INFO
    new_buf[new_link_fo : new_link_fo + s_link.filesize] = old_link_bytes
    new_buf[new_pi_fo : new_pi_fo + new_pi_sz] = new_pi_padded

    # Copy & relocate each ported kext
    # page_fixups[page_idx_in_new_data] -> list of (offset_in_page, target_va, auth, key, addr_div, div)
    page_fixups: dict[int, list[tuple[int, int, int, int, int, int]]] = defaultdict(list)
    stats = []
    for pk in prepared:
        t_vm, t_vs, t_fo, t_fs = pk.segs["__TEXT"]
        e_vm, e_vs, e_fo, e_fs = pk.segs["__TEXT_EXEC"]
        d_vm, d_vs, d_fo, d_fs = pk.segs["__DATA"]
        dc_vm, dc_vs, dc_fo, dc_fs = pk.segs["__DATA_CONST"]
        d_end = dc_vm + dc_vs

        dst_exec_fo = pk.new_exec_va - base_va
        dst_data_fo = pk.new_data_va - base_va

        # Copy __TEXT
        new_buf[dst_exec_fo : dst_exec_fo + t_fs] = pk.raw_buf[t_fo : t_fo + t_fs]
        # Overwrite inner Mach-O header
        rel_hdr = _rewrite_inner_macho_header(
            pk.raw_buf, pk.new_exec_va, pk.new_data_va, base_va,
            new_link_vm, s_link.vmsize, new_link_fo, s_link.filesize, d_vm,
        )
        new_buf[dst_exec_fo : dst_exec_fo + len(rel_hdr)] = rel_hdr

        # Copy & relocate __TEXT_EXEC section by section
        new_buf[dst_exec_fo + e_vm : dst_exec_fo + e_vm + e_fs] = pk.raw_buf[e_fo : e_fo + e_fs]
        ncmds = struct.unpack_from("<I", pk.raw_buf, 16)[0]
        off = 32
        tot_adrp = tot_sh = tot_same = 0
        for _ in range(ncmds):
            cmd, csz = struct.unpack_from("<II", pk.raw_buf, off)
            if cmd == LC_SEGMENT_64:
                sn = pk.raw_buf[off + 8 : off + 24].rstrip(b"\x00")
                ns = struct.unpack_from("<I", pk.raw_buf, off + 64)[0]
                if sn == b"__TEXT_EXEC":
                    sp = off + 72
                    for _s in range(ns):
                        scn, _, s_addr, s_sz, s_fo = struct.unpack_from("<16s16sQQI", pk.raw_buf, sp)
                        scn_s = scn.rstrip(b"\x00").decode()
                        if s_sz > 0 and s_fo > 0:
                            chunk = bytearray(pk.raw_buf[s_fo : s_fo + s_sz])
                            a, sh, sm = _rewrite_adrp_and_vcalls(
                                chunk, s_addr, pk.new_exec_va, d_vm, d_end, pk.new_data_va,
                                pk.vcall_map, is_text=(scn_s not in ("__auth_stubs", "__stubs")),
                            )
                            new_buf[dst_exec_fo + s_addr : dst_exec_fo + s_addr + s_sz] = chunk
                            tot_adrp += a
                            tot_sh += sh
                            tot_same += sm
                        sp += 80
            off += csz

        # AppleVPKeyStore targeted stubs for absent VirtualMac2,1 hardware/KPIs:
        #   1) _sealed_hashes_measure_cryptex: iPadOS AppleImage4 omits the 3 macOS descriptor
        #      structs (__image4_coprocessor_ap/cryptex1, __image4_trust_evaluation_sign) and
        #      this function asserts on NULL env. Keep `bti c` for indirect-branch safety.
        #   2) _avp_late_init: after running its 4 init helpers, it calls
        #      waitForMatchingService("AppleVirtualPlatformSealedRegisters", UINT64_MAX) and
        #      panics if NULL. Branch straight to its `ldp x29, x30; ...; retab` epilogue
        #      (_avp_sealed_register_update already checks `if (!_avpSealedRegisters) return`).
        #   3) xART (AppleVirtualPlatformXART is absent on bare-metal AP-only iPadOS):
        #      mark xART unsupported/disabled via Apple's own `_sepos_get_xart_with_gigalocker`
        #      and `_xart_is_disabled`, and return kIOReturnUnsupported from the 4 `_xart_*_call`
        #      wrappers (which otherwise call callPlatformFunction(..., waitForFunction=true)).
        if pk.name == "AppleVPKeyStore":
            if "_sealed_hashes_measure_cryptex" in pk.exports:
                shmc_fo = dst_exec_fo + pk.exports["_sealed_hashes_measure_cryptex"]
                struct.pack_into("<III", new_buf, shmc_fo, 0xD503245F, 0x52800000, 0xD65F03C0)  # bti c; mov w0, #0; ret
            if "_sepos_get_xart_with_gigalocker" in pk.exports:
                fo_x = dst_exec_fo + pk.exports["_sepos_get_xart_with_gigalocker"]
                struct.pack_into("<III", new_buf, fo_x, 0xD503245F, 0x52800000, 0xD65F03C0)  # bti c; mov w0, #0; ret
            if "_xart_is_disabled" in pk.exports:
                fo_x = dst_exec_fo + pk.exports["_xart_is_disabled"]
                struct.pack_into("<III", new_buf, fo_x, 0xD503245F, 0x52800020, 0xD65F03C0)  # bti c; mov w0, #1; ret
            for xnm in ("_xart_seed_call", "_xart_seed_storage_call", "_xart_seed_status_call", "_xart_locker_call"):
                if xnm in pk.exports:
                    fo_x = dst_exec_fo + pk.exports[xnm]
                    struct.pack_into("<IIII", new_buf, fo_x, 0xD503245F, 0x528058E0, 0x72BC0000, 0xD65F03C0)  # bti c; kIOReturnUnsupported; ret
            # _xart_locker_detect_anomaly (void) calls _xart_locker_call(MXART_LOCKER_GET_STATE)
            # and panics ("cant get state") on non-zero return before checking _xart_is_disabled().
            if "_xart_locker_detect_anomaly" in pk.exports:
                fo_x = dst_exec_fo + pk.exports["_xart_locker_detect_anomaly"]
                struct.pack_into("<II", new_buf, fo_x, 0xD503245F, 0xD65F03C0)  # bti c; ret
            # _xart_get_mkey: when diskarbitrationd probes an encrypted stock iPadOS volume,
            # _xart_get_mkey.cold.1 panics ("M key derive-from-D failed") instead of returning -1.
            if "_xart_get_mkey" in pk.exports:
                fo_x = dst_exec_fo + pk.exports["_xart_get_mkey"]
                struct.pack_into("<III", new_buf, fo_x, 0xD503245F, 0x12800000, 0xD65F03C0)  # bti c; mov w0, #-1; ret
            # _escrow_stash_destroy_internal (void): panics ("invalid configuration") when
            # _stash_is_subject_to_xart() returns 0 during applekeystored keybag unlock.
            if "_escrow_stash_destroy_internal" in pk.exports:
                fo_x = dst_exec_fo + pk.exports["_escrow_stash_destroy_internal"]
                struct.pack_into("<II", new_buf, fo_x, 0xD503245F, 0xD65F03C0)  # bti c; ret
            # Remaining 4 "invalid configuration" panic sites in AppleVPKeyStore when
            # _safe_xart_is_supported() == 0 (all xART-backed entropy/system-key paths):
            # - _system_key_get_seed / _system_key_operate return -12 (0xfffffff4, matching
            #   their existing non-panicking branches for other system key types).
            # - _syncbag_entropy_get / _syncbag_entropy_bump return -1 (matching their
            #   existing error paths).
            for xnm in ("_system_key_get_seed", "_system_key_operate"):
                if xnm in pk.exports:
                    fo_x = dst_exec_fo + pk.exports[xnm]
                    struct.pack_into("<III", new_buf, fo_x, 0xD503245F, 0x12800160, 0xD65F03C0)  # bti c; mov w0, #-12; ret
            for xnm in ("_syncbag_entropy_get", "_syncbag_entropy_bump"):
                if xnm in pk.exports:
                    fo_x = dst_exec_fo + pk.exports[xnm]
                    struct.pack_into("<III", new_buf, fo_x, 0xD503245F, 0x12800000, 0xD65F03C0)  # bti c; mov w0, #-1; ret
            # _get_session_uid: reads cred->cr_audit.as_aia_p->ai_auid ([x0, #0x80] -> [x8]),
            # which is always AU_DEFAUDITID (-1) on CONFIG_AUDIT=0 iPadOS. Read cred->cr_uid
            # ([x0, #0x18]) instead so user-session daemons (secd, transparencyd, coreauthd)
            # resolve their real UID (e.g. 501) instead of spamming unexpected session uid -1.
            if "_get_session_uid" in pk.exports:
                gsu_fo = dst_exec_fo + pk.exports["_get_session_uid"]
                patched_gsu = False
                for i in range(0x20):
                    w0, w1 = struct.unpack_from("<II", new_buf, gsu_fo + i * 4)
                    if w0 == 0xF9404008 and w1 == 0xB9400114:  # ldr x8, [x0, #0x80]; ldr w20, [x8]
                        struct.pack_into("<II", new_buf, gsu_fo + i * 4, 0xB9401814, 0xD503201F)  # ldr w20, [x0, #0x18]; nop
                        patched_gsu = True
                        if verbose:
                            print(f"[kextport] AppleVPKeyStore: patched _get_session_uid+{i*4:#x} (cr_audit.ai_auid -> cr_uid)")
                        break
                if not patched_gsu:
                    raise LookupError("AppleVPKeyStore: could not locate cr_audit load in _get_session_uid")
            if "_avp_late_init" in pk.exports:
                ali_fo = dst_exec_fo + pk.exports["_avp_late_init"]
                wait_idx = None
                epil_idx = None
                for i in range(0x10, 0x80):
                    w = struct.unpack_from("<I", new_buf, ali_fo + i * 4)[0]
                    if w == 0x92800001 and wait_idx is None:  # mov x1, #-1 (UINT64_MAX timeout)
                        # adrp x0, "AppleVirtualPlatformSealedRegisters" is 5 insns before mov x1, #-1
                        for back in range(1, 8):
                            wb = struct.unpack_from("<I", new_buf, ali_fo + (i - back) * 4)[0]
                            if (wb & 0x9F00001F) == 0x90000000:
                                wait_idx = i - back
                                break
                    elif w == 0xD65F0FFF and wait_idx is not None:  # retab
                        # epilogue is 4 ldp instructions immediately before retab
                        epil_idx = i - 4
                        break
                if wait_idx is not None and epil_idx is not None and epil_idx > wait_idx:
                    b_insn = 0x14000000 | ((epil_idx - wait_idx) & 0x03FFFFFF)
                    struct.pack_into("<I", new_buf, ali_fo + wait_idx * 4, b_insn)
                    if verbose:
                        print(f"[kextport] AppleVPKeyStore: patched _avp_late_init+{wait_idx*4:#x} -> +{epil_idx*4:#x} (skip AVPSealedRegisters wait)")
                else:
                    raise LookupError(f"AppleVPKeyStore: could not locate AVPSealedRegisters wait in _avp_late_init (wait={wait_idx}, epil={epil_idx})")

        # Copy __DATA & __DATA_CONST (BSS stays zeroed)
        new_buf[dst_data_fo : dst_data_fo + d_fs] = pk.raw_buf[d_fo : d_fo + d_fs]
        dc_rel = dc_vm - d_vm
        new_buf[dst_data_fo + dc_rel : dst_data_fo + dc_rel + dc_fs] = pk.raw_buf[dc_fo : dc_fo + dc_fs]
        # Populate kmod_info_t.address (+156, unslid VA) and .size (+164, __TEXT.vmsize) matching MH_FILESET
        kmod_fo = dst_data_fo + (pk.kmod_info_orig_va - d_vm)
        struct.pack_into("<QQ", new_buf, kmod_fo + 156, pk.new_exec_va, t_vs)
        # Zero stripped vtable slots
        for sva in pk.vtable_stripped_slots:
            fo = dst_data_fo + (sva - d_vm)
            struct.pack_into("<Q", new_buf, fo, 0)

        # Collect effective fixups (skipping stripped slots unless remapped)
        def _record_fixup(orig_va: int, target_va: int, auth: int, key: int, adiv: int, div: int) -> None:
            rel_in_grow = (pk.new_data_va - stub_data_va) + (orig_va - d_vm)
            pidx = rel_in_grow // PAGE_SIZE
            poff = rel_in_grow % PAGE_SIZE
            if poff & 3:
                raise ValueError(f"Unaligned fixup at {orig_va:#x} in {pk.name}")
            page_fixups[pidx].append((poff, target_va, auth, key, adiv, div))

        def _reloc_orig_target(orig_tgt: int) -> int:
            return (pk.new_exec_va + orig_tgt) if orig_tgt < d_vm else (pk.new_data_va + (orig_tgt - d_vm))

        fix_cnt = 0
        for ova, (bnm, auth, key, adiv, div, add) in pk.binds.items():
            if ova in pk.vtable_stripped_slots:
                continue
            tgt_va = symbols[bnm] + add
            _record_fixup(ova, tgt_va, auth, key, adiv, div)
            fix_cnt += 1
        for ova, (tgt, auth, key, adiv, div) in pk.rebases.items():
            if ova in pk.vtable_stripped_slots:
                continue
            _record_fixup(ova, _reloc_orig_target(tgt), auth, key, adiv, div)
            fix_cnt += 1
        for ova, (kind, payload) in pk.vtable_remapped_fixups.items():
            if kind == "bind":
                bnm, auth, key, adiv, div, add = payload
                _record_fixup(ova, symbols[bnm] + add, auth, key, adiv, div)
            else:
                tgt, auth, key, adiv, div = payload
                _record_fixup(ova, _reloc_orig_target(tgt), auth, key, adiv, div)
            fix_cnt += 1

        stats.append(f"{pk.name}: adrp={tot_adrp}, vcalls={tot_sh} shifted/{tot_same} same, fixups={fix_cnt}")
        if verbose:
            print(f"[kextport] {stats[-1]} (exec={pk.new_exec_va:#x}, data={pk.new_data_va:#x})")

    # Write chained ptr_fmt=8 pointers for each appended 16KB page
    n_new_pages = data_grow // PAGE_SIZE
    data_new_pstarts: list[int] = []
    for pidx in range(n_new_pages):
        entries = sorted(page_fixups.get(pidx, ()))
        if not entries:
            data_new_pstarts.append(0xFFFF)
            continue
        data_new_pstarts.append(entries[0][0])
        page_base_fo = s_link.fileoff + pidx * PAGE_SIZE
        for i, (poff, tgt_va, auth, key, adiv, div) in enumerate(entries):
            if i + 1 < len(entries):
                nxt_words = (entries[i + 1][0] - poff) // 4
            else:
                nxt_words = 0
            raw = _encode_pfmt8(base_va, tgt_va, auth, key, adiv, div, nxt_words)
            struct.pack_into("<Q", new_buf, page_base_fo + poff, raw)

    # Rebuild outer Mach-O header: reorder LC_SEGMENT_64 into ascending vmaddr & append LC_FILESET_ENTRY
    ncmds = struct.unpack_from("<I", new_buf, 16)[0]
    sizeofcmds = struct.unpack_from("<I", new_buf, 20)[0]
    off = 32
    seg_chunks: list[tuple[int, str, bytearray]] = []
    other_chunks: list[tuple[int, bytearray]] = []
    cf_old_off = 0
    seg_i = 0
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", new_buf, off)
        chunk = bytearray(new_buf[off : off + csz])
        if cmd == LC_SEGMENT_64:
            sn = bytes(chunk[8:24]).rstrip(b"\x00").decode()
            if sn == "__TEXT_EXEC":
                struct.pack_into("<Q", chunk, 32, s_exec.vmsize + s_pi.vmsize)
                struct.pack_into("<Q", chunk, 48, s_exec.filesize + s_pi.filesize)
            elif sn == "__DATA":
                struct.pack_into("<Q", chunk, 32, s_data.vmsize + data_grow)
                struct.pack_into("<Q", chunk, 48, s_data.filesize + data_grow)
            elif sn == "__LINKEDIT":
                struct.pack_into("<QQQQ", chunk, 24, new_link_vm, s_link.vmsize, new_link_fo, s_link.filesize)
            elif sn == "__PRELINK_INFO":
                struct.pack_into("<QQQQ", chunk, 24, new_pi_vm, new_pi_sz, new_pi_fo, new_pi_sz)
                if struct.unpack_from("<I", chunk, 64)[0] >= 1:
                    struct.pack_into("<QQI", chunk, 72 + 32, new_pi_vm, new_pi_sz, new_pi_fo)
            seg_chunks.append((seg_i, sn, chunk))
            seg_i += 1
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            cf_old_off = struct.unpack_from("<I", chunk, 8)[0]
            other_chunks.append((cmd, chunk))
        else:
            other_chunks.append((cmd, chunk))
        off += csz

    # Sort segments by new vmaddr (keeps __LINKEDIT last, matching stock MH_FILESET layout)
    seg_chunks.sort(key=lambda t: struct.unpack_from("<Q", t[2], 24)[0])
    new_seg_idx_map = {old_i: new_i for new_i, (old_i, _sn, _c) in enumerate(seg_chunks)}
    data_new_si = next(new_i for new_i, (_oi, sn, _c) in enumerate(seg_chunks) if sn == "__DATA")

    # Update LC_DYLD_CHAINED_FIXUPS table inside shifted __LINKEDIT
    new_cf_off = cf_old_off + link_shift
    new_cf_sz = _rewrite_chained_fixups_segment(
        new_buf, new_cf_off, new_seg_idx_map, len(seg_chunks), data_new_si, s_data.fileoff, data_new_pstarts
    )

    # Preserve stock load-command order: header metadata (UUID/BUILD_VERSION/UNIXTHREAD/CHAINED_FIXUPS),
    # then LC_SEGMENT_64 in ascending vmaddr (__LINKEDIT last), then LC_FILESET_ENTRY.
    rebuilt_cmds = bytearray()
    for cmd, c in other_chunks:
        if cmd != LC_FILESET_ENTRY:
            if cmd == LC_DYLD_CHAINED_FIXUPS:
                struct.pack_into("<II", c, 8, new_cf_off, new_cf_sz)
            rebuilt_cmds.extend(c)
    for _, _, c in seg_chunks:
        rebuilt_cmds.extend(c)
    for cmd, c in other_chunks:
        if cmd == LC_FILESET_ENTRY:
            rebuilt_cmds.extend(c)

    # Append LC_FILESET_ENTRY for each ported kext
    for pk in prepared:
        bid_bytes = pk.bundle_id.encode("ascii") + b"\x00"
        csz = _align_up(32 + len(bid_bytes), 8)
        entry_cmd = struct.pack("<IIQQII", LC_FILESET_ENTRY, csz, pk.new_exec_va, pk.new_exec_va - base_va, 32, 0)
        entry_cmd += bid_bytes + b"\x00" * (csz - 32 - len(bid_bytes))
        rebuilt_cmds.extend(entry_cmd)

    if 32 + len(rebuilt_cmds) > s_text.filesize:
        raise ValueError(f"Outer Mach-O load commands ({32+len(rebuilt_cmds):#x}) overflow __TEXT ({s_text.filesize:#x})")

    new_buf[32 : 32 + len(rebuilt_cmds)] = rebuilt_cmds
    new_ncmds = len(seg_chunks) + len(other_chunks) + len(prepared)
    struct.pack_into("<II", new_buf, 16, new_ncmds, len(rebuilt_cmds))

    # Replace fk.buf and re-parse metadata
    fk.buf = new_buf
    fk.segments.clear()
    fk.segments_by_name.clear()
    fk.entries.clear()
    fk._parse()

    # On iPadOS 27.x (where stock kext __TEXT_EXEC precedes kernel.__TEXT_EXEC, so
    # segTEXTEXECB != segKCTEXTEXECB), arm_vm_init sets segPLKTEXTEXEC = [segKCTEXTEXECB,
    # segTEXTEXECB) and never maps [segLASTB + segSizeLAST, segKCTEXTEXECB + segSizeKCTEXTEXEC).
    # Expand the ROX mapping size passed to arm_vm_page_granular_prot for segLAST inside
    # arm_vm_prot_init (leaving segSizeLAST itself untouched so arm_vm_prot_finalize still
    # only strips execute from kernel.__LAST, keeping ported kexts ROX).
    _patch_arm_vm_prot_init_kext_tail(fk, s_pi.vmaddr, s_pi.vmsize, verbose=verbose)

    return {"ported": [pk.name for pk in prepared], "data_grow": data_grow, "exec_used": exec_used, "stats": stats}


def _patch_arm_vm_prot_init_kext_tail(fk: FilesetKernel, tail_vm: int, tail_sz: int, verbose: bool = True) -> None:
    """Map the expanded __TEXT_EXEC tail [tail_vm, tail_vm+tail_sz) ROX in arm_vm_prot_init."""
    kern = fk.entries.get("com.apple.kernel")
    if kern is None:
        raise LookupError("Missing com.apple.kernel entry")
    buf = fk.buf
    k_exec_fo = k_exec_sz = 0
    k_exec_vm = 0
    last_vm = last_sz = 0
    ncmds = struct.unpack_from("<I", buf, kern.fileoff + 16)[0]
    p = kern.fileoff + 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", buf, p)
        if cmd == LC_SEGMENT_64:
            sn = buf[p + 8 : p + 24].rstrip(b"\x00").decode("ascii", errors="replace")
            vm, vs, fo, fs = struct.unpack_from("<QQQQ", buf, p + 24)
            if sn == "__TEXT_EXEC":
                k_exec_vm, k_exec_fo, k_exec_sz = vm, fo, fs
            elif sn == "__LAST":
                last_vm, last_sz = vm, vs
        p += csz

    outer_exec = fk.segments_by_name["__TEXT_EXEC"]
    if k_exec_vm == outer_exec.vmaddr:
        # Standard layout where arm_vm_init already sets segPLKTEXTEXEC = segLAST_end..outer_exec_end
        return
    if last_vm + last_sz != tail_vm:
        raise ValueError(
            f"Expected kernel.__LAST end ({last_vm + last_sz:#x}) == kext tail ({tail_vm:#x})"
        )

    # Unique ROX call for segLAST in arm_vm_prot_init:
    #   mov x2, #0; mov w3, #0; mov w4, #2 (AP_RONA); mov w5, #0; mov w6, #1 (ALLOW_BLOCK); bl ...
    pat = struct.pack("<5I", 0xD2800002, 0x52800003, 0x52800044, 0x52800005, 0x52800026)
    hits: list[int] = []
    pos = k_exec_fo
    end = k_exec_fo + k_exec_sz
    while True:
        idx = buf.find(pat, pos, end)
        if idx < 0:
            break
        hits.append(idx)
        pos = idx + 4
    if len(hits) != 1:
        raise LookupError(f"Expected 1 segLAST ROX prot_init site in kernel.__TEXT_EXEC, found {len(hits)}")

    hit = hits[0]
    # Preceding 2 insns must be: adrp x8, ... ; ldr x1, [x8, #...]
    w_adrp = struct.unpack_from("<I", buf, hit - 8)[0]
    w_ldr = struct.unpack_from("<I", buf, hit - 4)[0]
    w_bl = struct.unpack_from("<I", buf, hit + 20)[0]
    if (w_adrp & 0x9F00001F) != 0x90000008 or (w_ldr & 0xFFC003FF) != 0xF9400101 or (w_bl & 0xFC000000) != 0x94000000:
        raise LookupError(
            f"Unexpected segLAST prot_init insns at {fk.base_va + hit - 8:#x}: "
            f"{w_adrp:#010x} {w_ldr:#010x} ... {w_bl:#010x}"
        )

    new_map_sz = last_sz + tail_sz
    if new_map_sz >= (1 << 32):
        raise ValueError(f"segLAST + kext tail size {new_map_sz:#x} exceeds 32-bit immediate")
    w_movz = 0xD2A00001 | (((new_map_sz >> 16) & 0xFFFF) << 5)  # movz x1, #hi16, lsl #16
    w_movk = 0xF2800001 | ((new_map_sz & 0xFFFF) << 5)          # movk x1, #lo16
    struct.pack_into("<II", buf, hit - 8, w_movz, w_movk)
    if verbose:
        print(
            f"[kextport] patched arm_vm_prot_init segLAST map size at {fk.base_va + hit - 8:#x}: "
            f"{last_sz:#x} -> {new_map_sz:#x} (covers {last_vm:#x}..{tail_vm + tail_sz:#x} ROX)"
        )


def verify_kextport(fk: FilesetKernel, ported_names: list[str] | None = None) -> dict:
    """Offline structural verifier for a kextport-modified MH_FILESET kernelcache."""
    buf = fk.buf
    base_va = fk.base_va
    # 1. Segments ascending & non-overlapping, vm - base_va == fileoff
    prev_end_vm = 0
    prev_end_fo = 0
    for s in fk.segments:
        if s.vmaddr < prev_end_vm or s.fileoff < prev_end_fo:
            raise AssertionError(f"Overlapping/unsorted segment {s.name}: vm={s.vmaddr:#x} fo={s.fileoff:#x}")
        if s.vmaddr - base_va != s.fileoff:
            raise AssertionError(f"Segment {s.name} vm-base ({s.vmaddr-base_va:#x}) != fo ({s.fileoff:#x})")
        prev_end_vm = s.vmaddr + s.vmsize
        prev_end_fo = s.fileoff + s.filesize
    if prev_end_fo != len(buf):
        raise AssertionError(f"Last segment ends at {prev_end_fo:#x} != file size {len(buf):#x}")

    # 2. Walk every pfmt8 chained fixup across all segments
    ncmds = struct.unpack_from("<I", buf, 16)[0]
    off = 32
    cf_off = 0
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", buf, off)
        if cmd == LC_DYLD_CHAINED_FIXUPS:
            cf_off = struct.unpack_from("<I", buf, off + 8)[0]
        off += csz
    assert cf_off, "Missing LC_DYLD_CHAINED_FIXUPS"
    so = cf_off + struct.unpack_from("<I", buf, cf_off + 4)[0]
    sc = struct.unpack_from("<I", buf, so)[0]
    assert sc == len(fk.segments), f"Fixup seg_count {sc} != {len(fk.segments)}"
    soffs = struct.unpack_from(f"<{sc}I", buf, so + 4)
    total_fixups = 0
    seg_ranges = [(s.vmaddr, s.vmaddr + s.vmsize) for s in fk.segments]
    for si, rel in enumerate(soffs):
        if not rel:
            continue
        sp = so + rel
        _, psz, pfmt, sfo, _, pc = struct.unpack_from("<IHHQIH", buf, sp)
        assert pfmt == 8, f"Expected pfmt=8 on seg[{si}], got {pfmt}"
        assert sfo == fk.segments[si].fileoff, f"seg[{si}] sfo mismatch {sfo:#x} != {fk.segments[si].fileoff:#x}"
        for pi in range(pc):
            ps = struct.unpack_from("<H", buf, sp + 22 + pi * 2)[0]
            if ps == 0xFFFF:
                continue
            cur = sfo + pi * psz + ps
            page_end = sfo + (pi + 1) * psz
            while True:
                r = struct.unpack_from("<Q", buf, cur)[0]
                tgt = base_va + (r & 0x3FFFFFFF)
                if not any(lo <= tgt <= hi for lo, hi in seg_ranges):
                    raise AssertionError(f"Fixup seg[{si}] page {pi} @ {cur:#x} -> OOB target {tgt:#x}")
                total_fixups += 1
                nxt = (r >> 51) & 0xFFF
                if nxt == 0:
                    break
                cur += nxt * 4
                if cur >= page_end:
                    raise AssertionError(f"Fixup chain escaped page {pi} at {cur:#x}")

    # 3. Validate __PRELINK_INFO XML
    s_pi = fk.segments_by_name["__PRELINK_INFO"]
    pl = plistlib.loads(bytes(buf[s_pi.fileoff : s_pi.fileoff + s_pi.filesize]).rstrip(b"\x00"))
    bids = {d.get("CFBundleIdentifier") for d in pl["_PrelinkInfoDictionary"]}
    if ported_names:
        for nm in ported_names:
            assert any(nm in b for b in bids if b), f"Missing {nm} in __PRELINK_INFO"

    return {"segments": len(fk.segments), "entries": len(fk.entries), "fixups_verified": total_fixups, "file_size": len(buf)}


if __name__ == "__main__":
    import os
    import sys
    from patcher.config import get_scratch_dir

    scratch = get_scratch_dir()
    kc_in = Path(sys.argv[1]) if len(sys.argv) > 1 else scratch / "fw/dec/ipad_24C69/kernelcache.release.ipad8b.decompressed"
    names = sys.argv[2].split(",") if len(sys.argv) > 2 else ["IOBluetoothFamily", "AppleVPCredentialManager"]
    sym_p = Path(os.environ.get("MACOSONIPAD_SYMMAP") or (scratch / "symmap_24C69_ipad8b.json"))
    fk = FilesetKernel.from_file(kc_in)
    res = port_kexts(fk, names, symmap_path=sym_p, verbose=True)
    ver = verify_kextport(fk, names)
    print(f"[kextport] VERIFIED: {ver}")
    out_p = Path(sys.argv[3]) if len(sys.argv) > 3 else scratch / "test_kextport.kc"
    out_p.write_bytes(fk.buf)
    print(f"[kextport] Wrote {out_p} ({len(fk.buf) // 1024} KB)")
