"""Pattern-verified binary patches for iPadOS 27.3 (24C65, Darwin 27.3.0, T8027) kernelcache.

Every patch locates its target dynamically via string/code anchors and strictly asserts the
expected ARM64 instruction before writing, so mismatched builds fail loudly instead of corrupting
the kernelcache.
"""

from __future__ import annotations

import struct
from pathlib import Path

from .kcc import compile_cave
from .macho_fileset import FilesetKernel

NOP = 0xD503201F
MOV_W0_0 = 0x52800000
RET = 0xD65F03C0


def _find_bsd_syscall_table(fk: FilesetKernel) -> tuple[int, list[tuple[int, int]]]:
    """Locate `sysent` table in com.apple.kernel.__DATA_CONST by matching known syscall pattern.

    Returns `(table_va, [(syscall_num, target_va), ...])` for 558 entries.
    """
    dc = fk.entries["com.apple.kernel"].segments["__DATA_CONST"]
    # Identify `sysent`: entry 0 has narg=0, entry 1 (exit) narg=1, entry 2 (fork) narg=0,
    # entry 3 (read) narg=3, entry 4 (write) narg=3, entry 5 (open) narg=3, entry 6 (close) narg=1,
    # entry 7 (wait4) narg=4; each entry is 24 bytes: sy_call(8), sy_arg_munge32(8), sy_return_type(4)+narg(2)+arg_bytes(2)
    # Specifically check `narg` (u16 at +20) sequence [0, 1, 0, 3, 3, 3, 1, 4, 0, 2, 1]
    want_nargs = [0, 1, 0, 3, 3, 3, 1, 4, 0, 2, 1]
    fo_lo, fo_hi = dc.fileoff, dc.fileoff + dc.filesize
    for fo in range(fo_lo, fo_hi - 24 * 500, 8):
        ok = True
        for idx, wn in enumerate(want_nargs):
            narg = struct.unpack_from("<H", fk.buf, fo + idx * 24 + 20)[0]
            if narg != wn:
                ok = False
                break
        if not ok:
            continue
        # Double-check entries 0..7 have authenticated chained fixups (bit 63 == 1)
        q0 = struct.unpack_from("<Q", fk.buf, fo)[0]
        q1 = struct.unpack_from("<Q", fk.buf, fo + 24)[0]
        if (q0 >> 63) == 1 and (q1 >> 63) == 1:
            tbl_va = fk.off_to_va(fo)
            entries = []
            for n in range(558):
                q = struct.unpack_from("<Q", fk.buf, fo + n * 24)[0]
                entries.append((n, fk.base_va + (q & 0x3FFFFFFF)))
            return tbl_va, entries
    raise LookupError("Could not locate BSD sysent table in com.apple.kernel.__DATA_CONST")


def _extract_bl_target(insn: int, pc: int) -> int:
    if (insn & 0xFC000000) != 0x94000000:
        raise AssertionError(f"Expected BL at {pc:#x}, got {insn:#010x}")
    imm26 = insn & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    return pc + imm26 * 4


def _find_copyin_copyout(fk: FilesetKernel, sc_map: dict[int, int]) -> tuple[int, int]:
    """Locate `copyin` via settimeofday (#122) and `copyout` via gettimeofday (#116)."""
    # copyout: inside gettimeofday (#116), first `mov w2, #8; bl <copyout>`
    gtod = sc_map[116]
    copyout_va = None
    for off in range(0, 0xA0, 4):
        w0 = fk.read_u32(gtod + off)
        w1 = fk.read_u32(gtod + off + 4)
        if w0 == 0x52800102 and (w1 & 0xFC000000) == 0x94000000:  # mov w2, #8 ; bl copyout
            copyout_va = _extract_bl_target(w1, gtod + off + 4)
            break

    # copyin: inside settimeofday (#122), first `mov w2, #8; bl <copyin>`
    stod = sc_map[122]
    copyin_va = None
    for off in range(0, 0xD0, 4):
        w0 = fk.read_u32(stod + off)
        w1 = fk.read_u32(stod + off + 4)
        if w0 == 0x52800102 and (w1 & 0xFC000000) == 0x94000000:  # mov w2, #8 ; bl copyin
            copyin_va = _extract_bl_target(w1, stod + off + 4)
            break

    if copyin_va is None or copyout_va is None:
        raise LookupError(f"Failed to resolve copyin ({copyin_va}) / copyout ({copyout_va})")
    return copyin_va, copyout_va


def patch_amfi_cs_enforcement_disable(fk: FilesetKernel) -> None:
    """Allow `cs_enforcement_disable=1` boot-arg on release kernel without panicking."""
    sva = fk.find_cstring(b"cs_enforcement_disable\x00", "com.apple.driver.AppleMobileFileIntegrity")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.driver.AppleMobileFileIntegrity")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to cs_enforcement_disable, got {len(xrefs)}")
    base = xrefs[0]
    # Walk forward up to +0x60 for: mov x0, #0 ; bl PE_i_can_has_debugger ; cbz w0, panic
    for off in range(0x10, 0x60, 4):
        va = base + off
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0xD2800000 and (w1 & 0xFC000000) == 0x94000000 and (w2 & 0xFF00001F) == 0x34000000:
            fk.patch_u32(
                "amfi.cs_enforcement_disable",
                va + 8,
                NOP,
                expected_insn=w2,
                note="Bypass PE_i_can_has_debugger panic when cs_enforcement_disable=1 is set",
            )
            return
    raise LookupError(f"Could not find PE_i_can_has_debugger cbz after {base:#x}")


def patch_amfi_research_mode(fk: FilesetKernel) -> None:
    """Re-enable compiled-out AMFI research mode helper (`AMFI booted with research mode`)."""
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"AMFI booted with research mode\n\x00", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to research mode string, got {len(xrefs)}")
    # Walk back up to -0x20 for `bl <amfi_research_mode>; mov x20, x0; cbz w0, ...`
    for off in range(4, 0x24, 4):
        bl_va = xrefs[0] - off
        w = fk.read_u32(bl_va)
        if (w & 0xFC000000) == 0x94000000:
            fn = _extract_bl_target(w, bl_va)
            # Expect: bti c (d503245f); mov w8, #0 (52800008); and w0, w8, #1 (12000100); ret (d65f03c0)
            if (
                fk.read_u32(fn) == 0xD503245F
                and fk.read_u32(fn + 4) == 0x52800008
                and fk.read_u32(fn + 8) == 0x12000100
                and fk.read_u32(fn + 12) == RET
            ):
                fk.patch_u32(
                    "amfi.research_mode",
                    fn + 4,
                    0x52800028,  # mov w8, #1
                    expected_insn=0x52800008,
                    note="Return true from amfi_booted_with_research_mode() (unrestricts TFP/trustcache)",
                )
                return
    raise LookupError("Could not locate amfi_booted_with_research_mode stub")


def patch_amfi_dyld_policy(fk: FilesetKernel) -> None:
    """Return full Darwin 27.3 dyld policy allow mask (0x3ff) from AMFI op 0x5a.

    Allows DYLD_INSERT_LIBRARIES=/usr/lib/libmacos_compat.dylib, custom shared cache,
    fallback paths, and library interposing on Apple platform binaries (launchd, WindowServer).
    """
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    te = fk.entries[amfi].segments["__TEXT_EXEC"]
    # Find `sub w16, w1, #0x5a` (0x51016830) in mpo_policy_syscall
    sub_va = None
    for sec in te.sections:
        for off in range(0, sec.size, 4):
            if fk.read_u32(sec.addr + off) == 0x51016830:
                sub_va = sec.addr + off
                break
        if sub_va is not None:
            break
    if sub_va is None:
        raise LookupError("Could not locate `sub w16, w1, #0x5a` in AMFI mpo_policy_syscall")

    # Case 0 (op 0x5a) immediately follows the jump table dispatch (`br x16`); find 2nd `bl`
    # (1st bl = copyin, 2nd bl = amfi_dyld_policy, 3rd bl = copyout)
    bls = []
    for off in range(0x30, 0x90, 4):
        va = sub_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            bls.append((va, _extract_bl_target(w, va)))
            if len(bls) == 3:
                break
    if len(bls) < 2:
        raise LookupError(f"Could not find amfi_dyld_policy call after {sub_va:#x}")
    dyld_pol_va = bls[1][1]

    # Inside amfi_dyld_policy, locate `orr x9, x21, x22 ; orr x8, x9, x8 ; str x8, [x19]`
    for off in range(0x60, 0xE0, 4):
        va = dyld_pol_va + off
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0xAA1602A9 and w1 == 0xAA080128 and w2 == 0xF9000268:
            fk.patch_u32(
                "amfi.dyld_policy",
                va + 4,
                0xD2807FE8,  # mov x8, #0x3ff
                expected_insn=w1,
                note="Return full Darwin 27.3 AMFI_DYLD_OUTPUT allow mask (0x3ff) for DYLD_INSERT_LIBRARIES",
            )
            return
    raise LookupError(f"Could not locate flag store inside amfi_dyld_policy @ {dyld_pol_va:#x}")


def patch_amfi_map_jit(fk: FilesetKernel) -> None:
    """Permit MAP_JIT (0x800) in AMFI mpo_proc_check_map_anon for macOS JIT runtimes."""
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"attempted to use MAP_JIT", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to MAP_JIT log string, got {len(xrefs)}")
    # Walk back from xref to find `bti c; tbnz w5, #0xb, ...; mov w0, #0; ret`
    for off in range(4, 0x100, 4):
        va = xrefs[0] - off
        w0, w1, w2, w3 = (
            fk.read_u32(va),
            fk.read_u32(va + 4),
            fk.read_u32(va + 8),
            fk.read_u32(va + 12),
        )
        # tbnz w5, #0xb -> 0x3758xxxx
        if w0 == 0xD503245F and (w1 & 0xFFF8001F) == 0x37580005 and w2 == MOV_W0_0 and w3 == RET:
            fk.patch_u32(
                "amfi.map_jit",
                va + 4,
                NOP,
                expected_insn=w1,
                note="Allow MAP_JIT anonymous executable mappings (JSC/Safari/Electron)",
            )
            return
    raise LookupError(f"Could not find MAP_JIT tbnz prologue before {xrefs[0]:#x}")


def patch_amfi_launch_constraints(fk: FilesetKernel) -> None:
    """Allow macOS daemons/shims through AMFI mpo_proc_check_launch_constraints."""
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"AMFI: Failed to allocate ProcessAccessor objects\n\x00", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to ProcessAccessor string, got {len(xrefs)}")
    # Walk back up to 0x400 to function prologue (`bti c; pacibsp; sub sp` on 24C65,
    # or `pacibsp; sub sp` without BTI on 23H131)
    for off in range(4, 0x400, 4):
        va = xrefs[0] - off
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0xD503245F and w1 == 0xD503237F and (w2 & 0xFF0003FF) == 0xD10003FF:
            fk.patch_bytes(
                "amfi.launch_constraints",
                va + 4,
                struct.pack("<II", MOV_W0_0, RET),
                expected=struct.pack("<II", w1, w2),
                note="Return 0 (allow) from mpo_proc_check_launch_constraints for macOS daemons/shims",
            )
            return
        if w0 == 0xD503237F and (w1 & 0xFF0003FF) == 0xD10003FF and fk.read_u32(va - 4) != 0xD503245F:
            fk.patch_bytes(
                "amfi.launch_constraints",
                va,
                struct.pack("<II", MOV_W0_0, RET),
                expected=struct.pack("<II", w0, w1),
                note="Return 0 (allow) from mpo_proc_check_launch_constraints (non-BTI prologue)",
            )
            return
    raise LookupError(f"Could not find mpo_proc_check_launch_constraints prologue before {xrefs[0]:#x}")


def patch_amfi_vnode_check_signature(fk: FilesetKernel) -> None:
    """Permit PLATFORM_MACOS & ad-hoc signed binaries through AMFI mpo_vnode_check_signature."""
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"AMFI: vnode_check_signature called with platform %d\n\x00", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to vnode_check_signature string, got {len(xrefs)}")
    start = xrefs[0]
    # Walk forward to `cbz wN, <ok_va> ; mov wM, #1` where ok_va starts with:
    #   ldr w8, [xR] ; tbnz w8, #0x1a, ... ; bl dev_mode ; cbz w0, fail
    for off in range(0x100, 0x1600, 4):
        va = start + off
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if (w0 & 0xFF000000) == 0x34000000 and (w1 & 0xFFFFFFE0) == 0x52800020:
            imm19 = (w0 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            ok_va = va + imm19 * 4
            ok0 = fk.read_u32(ok_va)
            ok1 = fk.read_u32(ok_va + 4)
            ok2 = fk.read_u32(ok_va + 8)
            ok3 = fk.read_u32(ok_va + 12)
            if (
                (ok0 & 0xFFC0001F) == 0xB9400008  # ldr w8, [xR]
                and (ok1 & 0xFFF8001F) == 0x37D00008  # tbnz w8, #0x1a, ...
                and (ok2 & 0xFC000000) == 0x94000000
                and (ok3 & 0xFF00001F) == 0x34000000
            ):
                fk.patch_u32(
                    "amfi.vnode_check_sig_accept",
                    va,
                    fk.encode_b(va, ok_va),
                    expected_insn=w0,
                    note=f"Accept PLATFORM_MACOS & ad-hoc signatures via normal success path ({ok_va:#x})",
                )
                fk.patch_u32(
                    "amfi.vnode_check_sig_devmode",
                    ok_va + 12,
                    NOP,
                    expected_insn=ok3,
                    note="Bypass developer-mode gate for non-platform ad-hoc signed binaries",
                )
                return
    raise LookupError(f"Could not find vnode_check_signature accept branch after {start:#x}")


def patch_apfs_ssv_livefs(fk: FilesetKernel) -> None:
    """Bypass 'Rooting from the live fs of a sealed volume is not allowed' panic."""
    sva = fk.find_cstring(
        b"Rooting from the live fs of a sealed volume", "com.apple.filesystems.apfs"
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.filesystems.apfs")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to ssv_livefs panic string, got {len(xrefs)}")
    panic_va = xrefs[0]
    branches = fk.find_branches_to_range(panic_va - 0x18, panic_va, "com.apple.filesystems.apfs")
    if len(branches) != 1:
        raise LookupError(f"Expected 1 branch to ssv_livefs panic block, got {branches}")
    br_va, _ = branches[0]
    insn = fk.read_u32(br_va)
    # Expect `tbnz wN, #5, ...`
    if (insn & 0xFF000000) != 0x37000000:
        raise AssertionError(f"Expected TBNZ at {br_va:#x}, got {insn:#010x}")
    fk.patch_u32(
        "apfs.ssv_livefs",
        br_va,
        NOP,
        expected_insn=insn,
        note="Allow booting from live unsealed APFS root volume",
    )


def patch_apfs_unencrypted_data(fk: FilesetKernel) -> None:
    """Bypass 'unencrypted data volume is not allowed' panic."""
    sva = fk.find_cstring(
        b"unencrypted data volume is not allowed", "com.apple.filesystems.apfs"
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.filesystems.apfs")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to apfs_unenc panic string, got {len(xrefs)}")
    panic_va = xrefs[0]
    branches = fk.find_branches_to_range(panic_va - 0x18, panic_va, "com.apple.filesystems.apfs")
    if len(branches) != 1:
        raise LookupError(f"Expected 1 branch to apfs_unenc panic block, got {branches}")
    br_va, _ = branches[0]
    insn = fk.read_u32(br_va)
    if (insn & 0xFF000000) != 0x37000000:
        raise AssertionError(f"Expected TBNZ at {br_va:#x}, got {insn:#010x}")
    fk.patch_u32(
        "apfs.unencrypted_data",
        br_va,
        NOP,
        expected_insn=insn,
        note="Allow mounting unencrypted APFS Data volume",
    )


def patch_apfs_mount_upgrade_rw(fk: FilesetKernel) -> None:
    """Allow APFS MNT_UPDATE ro->rw on MNT_ROOTFS in apfs_mount_upgrade_checks."""
    apfs = "com.apple.filesystems.apfs"
    sva = fk.find_cstring(b"Updating mount to read/write mode is not allowed", apfs)
    off = fk.va_to_off(sva)
    while fk.buf[off - 1] != 0:
        off -= 1
    sva = fk.off_to_va(off)
    xrefs = fk.find_adrp_add_xrefs(sva, apfs)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to apfs_mount_upgrade_checks string, got {len(xrefs)}")
    ref_va = xrefs[0]
    # Scan backwards within 0x40 bytes for `tbnz w0, #0xe, <err_block>` (MNT_ROOTFS = 0x4000)
    matches = []
    for va in range(ref_va - 0x40, ref_va, 4):
        w = fk.read_u32(va)
        if (w & 0xFFF8001F) == 0x37700000:
            matches.append((va, w))
    if len(matches) != 1:
        raise LookupError(f"Expected 1 MNT_ROOTFS tbnz before {ref_va:#x}, got {matches}")
    va, orig = matches[0]
    fk.patch_u32(
        "apfs.mount_upgrade_rw",
        va,
        NOP,
        expected_insn=orig,
        note="Allow MNT_UPDATE ro->rw on MNT_ROOTFS in apfs_mount_upgrade_checks",
    )


def patch_bsd_rootvp_unsealed(fk: FilesetKernel) -> None:
    """Allow booting an unsealed live APFS root volume past bsd_init rootvp ARV check."""
    sva = fk.find_cstring(
        b"rootvp not authenticated after mounting", "com.apple.kernel"
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to rootvp panic string, got {len(xrefs)}")
    panic_va = xrefs[0]
    branches = fk.find_branches_to_range(panic_va - 0x18, panic_va, "com.apple.kernel")
    if len(branches) != 1:
        raise LookupError(f"Expected 1 branch to rootvp panic block, got {branches}")
    br_va, _ = branches[0]
    insn = fk.read_u32(br_va)
    # Expect `cbnz w0, ...` (0x35000000)
    if (insn & 0xFF00001F) != 0x35000000:
        raise AssertionError(f"Expected CBNZ W0 at {br_va:#x}, got {insn:#010x}")
    fk.patch_u32(
        "bsd.rootvp_unsealed",
        br_va,
        NOP,
        expected_insn=insn,
        note="Allow live unsealed APFS root volume in bsd_init",
    )


def patch_bsd_allow_root_rw_remount(fk: FilesetKernel) -> None:
    """Allow MNT_UPDATE ro->rw remount on `/` (bypass MNTK_LOCKED_RDONLY EPERM in mount_common)."""
    sva = fk.find_cstring(
        b"mount_common(): mount of %s filesystem failed", "com.apple.kernel"
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to mount_common error string, got {len(xrefs)}")
    ref_va = xrefs[0]
    # Scan backwards within mount_common for:
    #   tbnz wR, #0xb, <EPERM_block>   ; MNTK_LOCKED_RDONLY (0x800) check
    #   orr  wR, wR, #0x4000000        ; MNTK_WANTRDWR (0x04000000 -> immr=6, imms=0)
    hits = []
    for va in range(ref_va - 0x2000, ref_va, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        # tbnz wR, #0xb: (w0 & 0xfff80000) == 0x37580000
        # orr  wR, wR, #0x4000000: (w1 & 0xfffffc00) == 0x32060000 and Rd == Rn == Rt
        if (w0 & 0xFFF80000) == 0x37580000 and (w1 & 0xFFFFFC00) == 0x32060000:
            rt = w0 & 0x1F
            rn = (w1 >> 5) & 0x1F
            rd = w1 & 0x1F
            if rt == rn == rd:
                imm14 = (w0 >> 5) & 0x3FFF
                if imm14 & (1 << 13):
                    imm14 -= 1 << 14
                tgt = va + imm14 * 4
                tgt_w = fk.read_u32(tgt)
                # Expect `mov wX, #1` (EPERM = 0x52800020 | X)
                if (tgt_w & 0xFFFFFFE0) == 0x52800020:
                    hits.append((va, w0, tgt))
    if len(hits) != 1:
        raise LookupError(f"Expected 1 MNTK_LOCKED_RDONLY gate in mount_common, got {len(hits)}")
    va, orig, tgt = hits[0]
    fk.patch_u32(
        "bsd.allow_root_rw_remount",
        va,
        NOP,
        expected_insn=orig,
        note=f"Allow MNT_UPDATE ro->rw remount of / (skip MNTK_LOCKED_RDONLY EPERM -> {tgt:#x})",
    )

    # Also stop mount_common() from unconditionally forcing MNT_NOSUID (0x8) on every mount
    # (TARGET_OS_IPHONE `mp->mnt_flag |= MNT_NOSUID`), so /usr/bin/login (Terminal) and sudo work.
    # Callers that explicitly pass MNT_NOSUID still retain it (bit 3 stays in the user mask).
    nosuid_hits = []
    for nva in range(va, min(ref_va, va + 0x100), 4):
        w0 = fk.read_u32(nva)
        w1 = fk.read_u32(nva + 4)
        # orr wD, wN, #8 (0x321d0000) ; str wD, [xB, #0x70] (0xb9007000)
        if (w0 & 0xFFFFFC00) == 0x321D0000 and (w1 & 0xFFFFFC00) == 0xB9007000:
            rd = w0 & 0x1F
            rn = (w0 >> 5) & 0x1F
            if (w1 & 0x1F) == rd:
                nosuid_hits.append((nva, w0, rd, rn))
    if len(nosuid_hits) != 1:
        raise LookupError(f"Expected 1 forced MNT_NOSUID in mount_common, got {len(nosuid_hits)}")
    nva, norig, nrd, nrn = nosuid_hits[0]
    mov_insn = 0x2A0003E0 | (nrn << 16) | nrd  # mov wD, wN
    fk.patch_u32(
        "bsd.mount_allow_suid",
        nva,
        mov_insn,
        expected_insn=norig,
        note=f"Stop forcing MNT_NOSUID on mounts (orr w{nrd}, w{nrn}, #8 -> mov w{nrd}, w{nrn})",
    )

    # Also bypass the iOS/iPadOS TARGET_OS_IPHONE gate in sys___mount():
    #   if (vp->v_mount->mnt_flag & MNT_ROOTFS) { flags |= MNT_UPDATE; if (!(flags & MNT_RDONLY)) return EPERM; }
    # Pattern: orr wD, wN, #0x10000 ; tbnz wN, #0, <ok> ; mov wX, #1 (EPERM)
    k_exec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    sys_hits = []
    for o in range(k_exec.fileoff, k_exec.fileoff + k_exec.filesize - 12, 4):
        w0, w1, w2 = struct.unpack_from("<III", fk.buf, o)
        if (
            (w0 & 0xFFFFFC00) == 0x32100000
            and (w1 & 0xFFF80000) == 0x37000000
            and (w2 & 0xFFFFFFE0) == 0x52800020
        ):
            rn = (w0 >> 5) & 0x1F
            rt = w1 & 0x1F
            if rn == rt:
                h_va = k_exec.vmaddr + (o - k_exec.fileoff) + 4
                imm14 = (w1 >> 5) & 0x3FFF
                if imm14 & (1 << 13):
                    imm14 -= 1 << 14
                sys_hits.append((h_va, w1, h_va + imm14 * 4))
    if len(sys_hits) != 1:
        raise LookupError(f"Expected 1 sys___mount MNT_ROOTFS rw EPERM gate, got {len(sys_hits)}")
    s_va, s_orig, s_ok = sys_hits[0]
    fk.patch_u32(
        "bsd.sys_mount_rootfs_rw",
        s_va,
        fk.encode_b(s_va, s_ok),
        expected_insn=s_orig,
        note=f"Allow sys___mount MNT_UPDATE rw on MNT_ROOTFS (branch -> {s_ok:#x})",
    )


def patch_bsd_arm64e_preview_abi(fk: FilesetKernel) -> None:
    """Allow arm64e USR01 (Xcode preview ABI) executables, matching macOS -arm64e_preview_abi."""
    k_exec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    hits = []
    for o in range(k_exec.fileoff, k_exec.fileoff + k_exec.filesize - 16, 4):
        w0, w1, w2 = struct.unpack_from("<III", fk.buf, o)
        # tst w8, #0xf000000 (0x72080d1f) ; b.eq target (0x54xxxx00) ; mov w0, #0x56 (EBADARCH = 0x52800ac0)
        if (w0 & 0xFFFFFC1F) == 0x72080C1F and (w1 & 0xFF00001F) == 0x54000000 and w2 == 0x52800AC0:
            va = k_exec.vmaddr + (o - k_exec.fileoff) + 4
            imm19 = (w1 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            hits.append((va, w1, va + imm19 * 4))
    if len(hits) != 1:
        raise LookupError(f"Expected 1 arm64e PTRAUTH_VERSION EBADARCH gate, got {len(hits)}")
    va, w_beq, target = hits[0]
    fk.patch_u32(
        "bsd.arm64e_preview_abi",
        va,
        fk.encode_b(va, target),
        expected_insn=w_beq,
        note=f"Allow arm64e USR01 executables (bypass EBADARCH -> {target:#x})",
    )


def patch_sandbox_missing_builtin(fk: FilesetKernel) -> None:
    """Allow macOS daemons whose builtin Seatbelt profile is absent in iPadOS Sandbox."""
    sva = fk.find_cstring(b"failed to assign builtin profile", "com.apple.security.sandbox")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.security.sandbox")
    matches = []
    for adrp_va in xrefs:
        b_allow = fk.read_u32(adrp_va - 8)
        mov_einval = fk.read_u32(adrp_va - 4)
        if (b_allow & 0xFC000000) == 0x14000000 and (mov_einval & 0xFFFFFFE0) == 0x528002C0:
            matches.append((adrp_va, b_allow, mov_einval))
    if len(matches) != 1:
        raise LookupError(f"Expected 1 builtin-profile EINVAL xref, got {len(matches)} (from {len(xrefs)} xrefs)")
    adrp_va, b_allow, mov_einval = matches[0]

    imm26 = b_allow & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    allow_va = (adrp_va - 8) + imm26 * 4

    new_b = fk.encode_b(adrp_va - 4, allow_va)
    fk.patch_u32(
        "sandbox.missing_builtin",
        adrp_va - 4,
        new_b,
        expected_insn=mov_einval,
        note=f"Redirect missing builtin Sandbox profile to allow branch ({allow_va:#x})",
    )


def patch_sandbox_disable_ios_platform(fk: FilesetKernel) -> None:
    """Bypass iPadOS's hardcoded iOS `platform` Seatbelt profile in sb_evaluate().

    iPadOS Sandbox.kext evaluates an embedded iOS `platform.sb` profile on every
    process (denying macOS fsck_apfs /dev/rdisk*, macOS daemons, and paths lacking
    iOS-specific entitlements). Replacing the `platform_sandbox` eval call with
    `mov x0, #0` (SB_RESULT_ALLOW) matches macOS Sandbox semantics while still
    evaluating explicit per-process sandbox profiles.
    """
    sb = "com.apple.security.sandbox"
    sva = fk.find_cstring(b"failed to initialize platform sandbox", sb)
    xrefs = fk.find_adrp_add_xrefs(sva, sb)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to platform sandbox init panic, got {len(xrefs)}")
    # Find branches to the cold panic block containing that xref
    brs = fk.find_branches_to_range(xrefs[0] - 0x40, xrefs[0] + 4, sb)
    if not brs:
        raise LookupError(f"Could not find branch to platform sandbox init panic @ {xrefs[0]:#x}")
    init_va = brs[0][0]
    # Locate `&platform_sandbox` loaded right after the first branch via `adrp x0; add x0`
    plat_va = None
    for va in range(init_va, init_va + 0x40, 4):
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if (w0 & 0x9F00001F) == 0x90000000 and (w1 & 0xFFC003FF) == 0x91000000:
            immlo = (w0 >> 29) & 3
            immhi = (w0 >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            plat_va = (va & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF)
            break
    if plat_va is None:
        raise LookupError(f"Could not resolve platform_sandbox global near {init_va:#x}")

    # Find `adrp x1, plat_va; add x1, ...; mov x0, x22; blraa x8, x24` inside sb_evaluate()
    matches = []
    for xr in fk.find_adrp_add_xrefs(plat_va, sb):
        w_blraa = fk.read_u32(xr + 12)
        if w_blraa == 0xD73F0918:  # blraa x8, x24
            matches.append(xr + 12)
    if len(matches) != 1:
        raise LookupError(f"Expected 1 platform_sandbox blraa eval site for {plat_va:#x}, got {matches}")

    site = matches[0]
    fk.patch_u32(
        "sandbox.disable_ios_platform",
        site,
        0xD2800000,  # mov x0, #0 (SB_RESULT_ALLOW)
        expected_insn=0xD73F0918,
        note=f"Return ALLOW from iOS platform_sandbox ({plat_va:#x}) eval in sb_evaluate",
    )

    # Also skip evaluating per-process compiled macOS sandbox profiles in sb_evaluate().
    # macOS 27.3 libsandbox.1.dylib compiles profiles using macOS operation indices that
    # do not match iPadOS 24C69 Sandbox.kext, causing launchd to deny mach-lookup with
    # error 159 (Sandbox restriction) for processes launched via xpcproxy.
    per_proc_patched = False
    for va in range(site + 4, site + 0x80, 4):
        w = fk.read_u32(va)
        # cbz x21, allow_va (0xB4000015 | imm19<<5)
        if (w & 0xFF00001F) == 0xB4000015:
            imm19 = (w >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            allow_va = va + imm19 * 4
            fk.patch_u32(
                "sandbox.disable_per_proc_profile",
                va,
                fk.encode_b(va, allow_va),
                expected_insn=w,
                note=f"Skip mismatched macOS per-process sandbox profile in sb_evaluate -> {allow_va:#x}",
            )
            per_proc_patched = True
            break
    if not per_proc_patched:
        raise LookupError(f"Could not find `cbz x21, allow_va` after sb_evaluate platform site {site:#x}")

    # Also skip publishing iOS platform_sandbox's 4 syscall/mach/kmsg/mig filter mask
    # globals (unix_syscall, mach_trap, kmsg, mig) right after the last init panic branch.
    # Otherwise Sandbox still installs iOS's restrictive syscall/MIG bitmasks on every
    # macOS process (blocking macOS MIG calls like mach_vm_deferred_reclamation and syscalls
    # like shm_open before sb_evaluate even runs). Every consumer checks for NULL safely.
    mask_scan_start = brs[-1][0] + 4
    mask_stores: list[tuple[int, int]] = []
    for va in range(mask_scan_start, mask_scan_start + 0x50, 4):
        w_ldur = fk.read_u32(va)
        w_adrp = fk.read_u32(va + 4)
        w_str = fk.read_u32(va + 8)
        # Match: ldur xRt, [xRn, #imm9]; adrp xRm, page; str xRt, [xRm, #imm12]
        if (w_ldur & 0xFFE00C00) == 0xF8400000 and (w_adrp & 0x9F000000) == 0x90000000:
            rt = w_ldur & 0x1F
            rm = w_adrp & 0x1F
            if (w_str & 0xFFC00000) == 0xF9000000 and (w_str & 0x1F) == rt and ((w_str >> 5) & 0x1F) == rm:
                mask_stores.append((va + 8, w_str))
    if len(mask_stores) != 4:
        raise LookupError(
            f"Expected 4 platform_sandbox syscall/mach/kmsg/mig mask stores after {mask_scan_start:#x}, "
            f"got {len(mask_stores)}"
        )
    mask_names = ("unix_syscall", "mach_trap", "kmsg", "mig")
    for name, (sva_store, orig_w) in zip(mask_names, mask_stores):
        fk.patch_u32(
            f"sandbox.disable_ios_platform_mask_{name}",
            sva_store,
            NOP,
            expected_insn=orig_w,
            note=f"Keep iOS platform_sandbox {name} filter mask NULL (macOS allows all syscalls/MIG)",
        )


def patch_vm_global_extended_va(fk: FilesetKernel) -> None:
    """Grant extended-virtual-addressing (43-bit / 8 TiB jumbo VA) to all processes.

    macOS 27.3 libsystem_malloc (xzone_malloc) maps range groups at 0x71_8000_0000..0x80_0000_0000
    (454..512 GiB). ipad8b 24C65 already runs hardware TCR_EL1.T0SZ=21 (43-bit = 8 TiB) and 128-entry
    L1 pmap tables, gated solely by the extended-virtual-addressing entitlement check in exec_mach_imgact.
    """
    sva = fk.find_cstring(
        b"com.apple.developer.kernel.extended-virtual-addressing\x00", "com.apple.kernel"
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to extended-virtual-addressing, got {len(xrefs)}")
    base = xrefs[0]
    # Sequence: adrp x1 ; add x1 ; mov x0, x20 ; bl has_entitlement ; cbz w0, skip_jumbo
    w_bl = fk.read_u32(base + 12)
    w_cbz = fk.read_u32(base + 16)
    if (w_bl & 0xFC000000) != 0x94000000 or (w_cbz & 0xFF00001F) != 0x34000000:
        raise AssertionError(
            f"Unexpected extended-va sequence at {base:#x}: {w_bl:#x} {w_cbz:#x}"
        )
    fk.patch_u32(
        "vm.global_extended_va",
        base + 16,
        NOP,
        expected_insn=w_cbz,
        note="Always enable extended-virtual-addressing (jumbo VA) for macOS xzone_malloc",
    )


def patch_nosys_no_sigsys(fk: FilesetKernel, sc_map: dict[int, int]) -> None:
    """Stop `nosys` from killing callers with SIGSYS (return ENOSYS cleanly instead).

    Prevents macOS-only syscalls (identitysvc #293, sendfile #337, SysV IPC #251..265)
    from raising fatal SIGSYS; libmacos_compat.dylib handles sendfile/SysV in userspace.
    """
    nosys_va = sc_map[293]  # identitysvc -> nosys in iPadOS 27.3
    # Verify `mov w4, #0xc (SIGSYS) ; mov x5, #0 ; bl psignal_with_reason ; mov w0, #0x4e (ENOSYS)`
    for off in range(0, 0x40, 4):
        va = nosys_va + off
        w0, w1, w2, w3 = (
            fk.read_u32(va),
            fk.read_u32(va + 4),
            fk.read_u32(va + 8),
            fk.read_u32(va + 12),
        )
        if w0 == 0x52800184 and (w2 & 0xFC000000) == 0x94000000 and w3 == 0x528009C0:
            fk.patch_u32(
                "bsd.nosys_no_sigsys",
                va + 8,
                NOP,
                expected_insn=w2,
                note="Return ENOSYS without raising SIGSYS on unimplemented macOS syscalls",
            )
            return
    raise LookupError(f"Could not find SIGSYS psignal call inside nosys @ {nosys_va:#x}")


def _find_exec_sugid_sites(fk: FilesetKernel) -> dict[str, int]:
    """Locate exec_handle_sugid hook point and kauth_cred_proc_update in com.apple.kernel."""
    # Anchor via `pfz=0x%llx` in kern_exec.c, scan nearby [-0x1200..0] for:
    #   ldrh w8, [x9, #0x4c] ; [optional adrp] ; tbz w8, #0xb, ...
    sva = fk.find_cstring(b"pfz=0x%llx\x00", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to 'pfz=0x%llx', got {len(xrefs)}")
    anchor = xrefs[0]
    sugid_tbz = None
    for va in range(anchor - 0x1200, anchor, 4):
        if fk.read_u32(va) == 0x79409928:  # ldrh w8, [x9, #0x4c]
            for delta in (4, 8):
                if (fk.read_u32(va + delta) & 0xFFF8001F) == 0x36580008:  # tbz w8, #0xb, ...
                    sugid_tbz = va + delta
                    break
            if sugid_tbz is not None:
                break
    if sugid_tbz is None:
        raise LookupError(f"Could not find exec_handle_sugid S_ISUID check before {anchor:#x}")

    # Walk forward from sugid_tbz up to +0x80 for `mov w22, #0 ; cbz w0, <ret_zero>`
    hook_va = None
    ret_zero_va = None
    for off in range(0x20, 0x80, 4):
        va = sugid_tbz + off
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if w0 == 0x52800016 and (w1 & 0xFF00001F) == 0x34000000:
            hook_va = va + 4
            imm19 = (w1 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            ret_zero_va = hook_va + imm19 * 4
            break
    if hook_va is None or ret_zero_va is None:
        raise LookupError(f"Could not find exec_handle_sugid cbz after {sugid_tbz:#x}")

    # Inside the nonzero body (hook_va..ret_zero_va), locate `mov x0, x19; mov w1, #0; bl kauth_cred_proc_update`
    kauth_update_va = None
    for va in range(hook_va + 4, ret_zero_va, 4):
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0xAA1303E0 and w1 == 0x52800001 and (w2 & 0xFC000000) == 0x94000000:
            kauth_update_va = _extract_bl_target(w2, va + 8)
            break
    if kauth_update_va is None:
        raise LookupError(f"Could not locate kauth_cred_proc_update between {hook_va:#x} and {ret_zero_va:#x}")

    return {
        "hook_va": hook_va,
        "ret_zero_va": ret_zero_va,
        "ret_nonzero_va": hook_va + 4,
        "kauth_update_va": kauth_update_va,
    }


def _find_apfs_fstab_sites(fk: FilesetKernel) -> dict[str, int]:
    """Locate APFS DT_get_fstab_entries vol.fs_role lookup and ready exit."""
    apfs = "com.apple.filesystems.apfs"
    sva = fk.find_cstring(b"vol.fs_role\x00", apfs)
    xrefs = fk.find_adrp_add_xrefs(sva, apfs)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to 'vol.fs_role', got {len(xrefs)}")
    role_adrp = xrefs[0]
    # Sequence at role_adrp:
    #   +0:  adrp x1, ...
    #   +4:  add  x1, x1, ...
    #   +8:  mov  w3, #2
    #   +12: bl   apfs_dt_get_property
    #   +16: cbnz w0, err
    #   +20: mov  x27, #0         <-- hook site (x27 still holds DT node!)
    #   +24: ldrh w25, [sp, #0x56]
    w_bl = fk.read_u32(role_adrp + 12)
    w_cbnz = fk.read_u32(role_adrp + 16)
    w_mov27 = fk.read_u32(role_adrp + 20)
    w_ldrh = fk.read_u32(role_adrp + 24)
    if (
        (w_bl & 0xFC000000) != 0x94000000
        or (w_cbnz & 0xFF00001F) != 0x35000000
        or w_mov27 != 0xD280001B  # mov x27, #0
        or (w_ldrh & 0xFFC003FF) != 0x794003F9  # ldrh w25, [sp, #imm]
    ):
        raise AssertionError(
            f"Unexpected APFS vol.fs_role sequence at {role_adrp:#x}: "
            f"{w_bl:#x} {w_cbnz:#x} {w_mov27:#x} {w_ldrh:#x}"
        )
    get_prop_va = _extract_bl_target(w_bl, role_adrp + 12)
    hook_va = role_adrp + 20

    # Walk forward from hook_va for ready exit:
    #   24C65: `ldr w26, [sp, #0x2c] ; add x0, x28, #0x80`
    #   23H131: `bl snprintf ; add x0, x28, #0x80 ; bl strlen`
    ready_va = None
    for off in range(0x80, 0x180, 4):
        va = hook_va + off
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if w0 == 0xB9402FFA and w1 == 0x91020380:
            ready_va = va
            break
    if ready_va is None:
        for off in range(0x80, 0x180, 4):
            va = hook_va + off
            w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
            if w0 == 0x91020380 and (w1 & 0xFC000000) == 0x94000000 and (w2 & 0xFF00001F) == 0xB4000000:
                ready_va = va
                break
    if ready_va is None:
        raise LookupError(f"Could not find APFS DT_get_fstab_entries ready exit after {hook_va:#x}")

    return {
        "hook_va": hook_va,
        "fallback_va": hook_va + 4,
        "get_prop_va": get_prop_va,
        "ready_va": ready_va,
    }


def _find_iokit_metacast_sites(fk: FilesetKernel) -> dict[str, int]:
    """Locate IOAcceleratorES::gMetaClass and BOTH OSMetaClassBase::metaCast miss branches."""
    # 1. Find IOAcceleratorES::gMetaClass from IOGPUFamily's OSMetaClass constructor
    s_va = fk.find_cstring(b"IOAcceleratorES\x00", kext_id="com.apple.iokit.IOGPUFamily")

    es_meta_va = None
    for xref in fk.find_adrp_add_xrefs(s_va, kext_id="com.apple.iokit.IOGPUFamily"):
        # Look backwards 1..3 instructions for `adrp x19, page; add x19, x19, #off` (gMetaClass static global)
        for back in (8, 12):
            w0, w1 = fk.read_u32(xref - back), fk.read_u32(xref - back + 4)
            if (w0 & 0x9F00001F) == 0x90000013 and (w1 & 0xFFC003FF) == 0x91000273:
                immlo = (w0 >> 29) & 3
                immhi = (w0 >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = ((xref - back) & ~0xFFF) + (imm << 12)
                es_meta_va = page + ((w1 >> 10) & 0xFFF)
                break
        if es_meta_va is not None:
            break
    if es_meta_va is None:
        raise LookupError("Could not resolve IOAcceleratorES::gMetaClass in IOGPUFamily")

    # 2. Find OSMetaClassBase::metaCast(const OSString *) via IOService::matchPassive (IOProviderClass)
    k = fk.entries["com.apple.kernel"]
    k_exec = k.segments["__TEXT_EXEC"]
    # Pattern inside BOTH metaCast(OSString*) and metaCast(const char*):
    #   blraa x8, x16           (0xD73F0910)
    #   mov x22, x0             (0xAA0003F6)
    #   ... unlock sAllClassesLock (6 insns) ...
    #   cbz x22, miss           (0xB4xxxxxx with rt=22)
    #   ldr x16, [x20]          (0xF9400290)
    hits: list[tuple[int, int]] = []
    start_off = k_exec.fileoff
    end_off = start_off + k_exec.filesize - 48
    buf = fk.buf
    for o in range(start_off, end_off, 4):
        if struct.unpack_from("<I", buf, o)[0] != 0xD73F0910:
            continue
        if struct.unpack_from("<I", buf, o + 4)[0] != 0xAA0003F6:
            continue
        w_cbz = struct.unpack_from("<I", buf, o + 36)[0]
        w_ldr = struct.unpack_from("<I", buf, o + 40)[0]
        if (w_cbz & 0xFF00001F) == 0xB4000016 and w_ldr == 0xF9400290:
            cbz_va = k_exec.vmaddr + (o + 36 - start_off)
            imm19 = (w_cbz >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            miss_va = cbz_va + (imm19 << 2)
            hits.append((cbz_va, miss_va))
    if len(hits) != 4:
        raise LookupError(f"Expected 4 OSMetaClassBase::metaCast miss sites, found {len(hits)}: {hits}")

    # 3. Find OSMetaClass::applyToInstancesOfClassName(const OSSymbol *, ...) miss branch:
    #   mov x1, x22               (0xAA1603E1)
    #   movk x16, #0x5837, lsl 48 (0xF2EB06F0)
    #   blraa x8, x16             (0xD73F0910)
    #   cbz x0, miss              (0xB4xxxxxx with rt=0)
    #   ldr x8, [x0, #8]          (0xF9400408)
    #   ldr x23, [x8]             (0xF9400117)
    apply_site: tuple[int, int] | None = None
    get_mc_va: int | None = None
    for o in range(start_off, end_off - 24, 4):
        w0 = struct.unpack_from("<I", buf, o)[0]
        if w0 == 0xAA1603E1:
            if (struct.unpack_from("<I", buf, o + 4)[0] == 0xF2EB06F0
                    and struct.unpack_from("<I", buf, o + 8)[0] == 0xD73F0910
                    and struct.unpack_from("<I", buf, o + 16)[0] == 0xF9400408
                    and struct.unpack_from("<I", buf, o + 20)[0] == 0xF9400117):
                w_cbz = struct.unpack_from("<I", buf, o + 12)[0]
                if (w_cbz & 0xFF00001F) == 0xB4000000:
                    cbz_va = k_exec.vmaddr + (o + 12 - start_off)
                    imm19 = (w_cbz >> 5) & 0x7FFFF
                    if imm19 & (1 << 18):
                        imm19 -= 1 << 19
                    apply_site = (cbz_va, cbz_va + (imm19 << 2))
        elif w0 == 0xAA1403E1:
            # OSMetaClass::getMetaClassWithName(const OSSymbol *):
            #   mov x1, x20               (0xAA1403E1)
            #   movk x16, #0x5837, lsl 48 (0xF2EB06F0)
            #   blraa x8, x16             (0xD73F0910)
            #   ldr x8, [x21, #0xbd0]     (0xF945EAB8 -> (w & 0xFFC003FF) == 0xF94002A8)
            #   add x9, x8, #8            (0x91002109)
            if (struct.unpack_from("<I", buf, o + 4)[0] == 0xF2EB06F0
                    and struct.unpack_from("<I", buf, o + 8)[0] == 0xD73F0910
                    and (struct.unpack_from("<I", buf, o + 12)[0] & 0xFFC003FF) == 0xF94002A8
                    and struct.unpack_from("<I", buf, o + 16)[0] == 0x91002109):
                get_mc_va = k_exec.vmaddr + (o + 12 - start_off)
    if apply_site is None:
        raise LookupError("Could not locate OSMetaClass::applyToInstancesOfClassName miss site")
    if get_mc_va is None:
        raise LookupError("Could not locate OSMetaClass::getMetaClassWithName site")

    return {
        "es_meta_va": es_meta_va,
        "sites": hits,
        "apply_site": apply_site,
        "get_mc_va": get_mc_va,
    }


def _find_sandbox_syscall_sites(fk: FilesetKernel) -> dict[str, int]:
    """Locate Sandbox mac_policy_ops[113] (policy_check_syscall) and ops[117] (policy_syscall)."""
    sb = "com.apple.security.sandbox"
    desc_va = fk.find_cstring(b"Seatbelt sandbox policy\x00", sb)
    desc_rel = (desc_va - fk.base_va) & 0xFFFFFFFF
    # Find all "Sandbox\0" cstrings in Sandbox.kext
    sb_entry = fk.entries[sb]
    sb_rels: set[int] = set()
    for sname, seg in sb_entry.segments.items():
        if not sname.startswith("__TEXT"):
            continue
        start = seg.fileoff
        end = start + seg.filesize
        pos = start
        while True:
            idx = fk.buf.find(b"Sandbox\x00", pos, end)
            if idx == -1:
                break
            va = seg.vmaddr + (idx - start)
            sb_rels.add((va - fk.base_va) & 0xFFFFFFFF)
            pos = idx + 1

    conf_matches = []
    for sname, seg in sb_entry.segments.items():
        if not sname.startswith("__DATA"):
            continue
        for o in range(seg.fileoff, seg.fileoff + seg.filesize - 0x28, 8):
            w0, w1 = struct.unpack_from("<QQ", fk.buf, o)
            if (w0 & 0xFFFFFFFF) in sb_rels and (w1 & 0xFFFFFFFF) == desc_rel:
                ops_ptr = struct.unpack_from("<Q", fk.buf, o + 0x20)[0]
                ops_va = fk.base_va + (ops_ptr & 0xFFFFFFFF)
                conf_matches.append(ops_va)
    if len(conf_matches) != 1:
        raise LookupError(f"Expected 1 Sandbox mac_policy_conf, got {len(conf_matches)}")
    ops_va = conf_matches[0]
    check_va = fk.base_va + (fk.read_u64(ops_va + 113 * 8) & 0xFFFFFFFF)
    sys_va = fk.base_va + (fk.read_u64(ops_va + 117 * 8) & 0xFFFFFFFF)

    def _entry_after_bti(va: int) -> int:
        # Preserve BTI C (0xd503245f) landing pad for indirect blraa callers
        if fk.read_u32(va) == 0xD503245F:
            va += 4
        if fk.read_u32(va) != 0xD503237F:  # pacibsp
            raise AssertionError(f"Expected PACIBSP at {va:#x}, got {fk.read_u32(va):#010x}")
        return va

    return {
        "check_va": _entry_after_bti(check_va),
        "syscall_va": _entry_after_bti(sys_va),
    }


def _find_mac_proc_check_syscall_unix(fk: FilesetKernel, tbl_va: int) -> int:
    """Dynamically locate mac_proc_check_syscall_unix() via unix_syscall -> sysent xref."""
    xrefs = fk.find_adrp_add_xrefs(tbl_va, "com.apple.kernel")
    if not xrefs:
        raise LookupError(f"No sysent xrefs found for {tbl_va:#x}")
    # unix_syscall is the first xref; scan forward for `tbz w8, #0, <slow_path>` -> `bl mac_proc_check_syscall_unix`
    for xr in xrefs[:2]:
        for off in range(0x100, 0x240, 4):
            va = xr + off
            w = fk.read_u32(va)
            # tbz w8, #0, imm14: op=0x36, b5=0, b40=0, rt=8 => (w & 0xfff8001f) == 0x36000008
            if (w & 0xFFF8001F) == 0x36000008:
                imm14 = (w >> 5) & 0x3FFF
                if imm14 & 0x2000:
                    imm14 -= 0x4000
                slow_va = va + (imm14 << 2)
                for j in range(0, 24, 4):
                    bw = fk.read_u32(slow_va + j)
                    if (bw & 0xFC000000) == 0x94000000:
                        tgt = _extract_bl_target(bw, slow_va + j)
                        if fk.read_u32(tgt) == 0xD503237F:  # pacibsp
                            # Confirm `mov x17, #0x50c7` (0xd28a18f1) inside target
                            for k in range(0, 0xC0, 4):
                                if fk.read_u32(tgt + k) == 0xD28A18F1:
                                    return tgt
    raise LookupError("Could not locate mac_proc_check_syscall_unix() from unix_syscall")


def _find_sleep_wakeup_and_io(fk: FilesetKernel, sc_map: dict[int, int]) -> dict[str, int]:
    """Derive bsd_sleep0, bsd_wakeup, uio_addiov, dofileread, and dofilewrite from BSD syscalls."""
    # 1. bsd_sleep0 from sys_sigsuspend (#111): first BL after `mov w1, #0x128`
    sig_va = sc_map[111]
    sleep0_va = None
    for off in range(0, 0xA0, 4):
        va = sig_va + off
        if fk.read_u32(va) == 0x52802501:  # mov w1, #0x128
            for j in range(4, 24, 4):
                w = fk.read_u32(va + j)
                if (w & 0xFC000000) == 0x94000000:
                    sleep0_va = _extract_bl_target(w, va + j)
                    break
            break
    if sleep0_va is None:
        raise LookupError("Could not locate bsd_sleep0 from sys_sigsuspend")

    # 2. bsd_wakeup right after _sleep/msleep helpers: `mov w1, #0; mov w2, #0; b thread_wakeup_prim`
    wakeup_va = None
    for off in range(0x400, 0xC00, 4):
        va = sleep0_va + off
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        w3, w4, w5 = fk.read_u32(va + 12), fk.read_u32(va + 16), fk.read_u32(va + 20)
        if (
            w0 == 0x52800001  # mov w1, #0
            and w1 == 0x52800002  # mov w2, #0
            and (w2 & 0xFC000000) == 0x14000000  # b target
            and w3 == 0x52800021  # mov w1, #1 (wakeup_one!)
            and w4 == 0x52800002  # mov w2, #0
            and (w5 & 0xFC000000) == 0x14000000  # b same target
        ):
            wakeup_va = va
            break
    if wakeup_va is None:
        raise LookupError(f"Could not locate bsd_wakeup after bsd_sleep0 ({sleep0_va:#x})")

    # 3. uio_addiov + dofileread from sys_pread (#153)
    pread_va = sc_map[153]
    pread_bls = []
    for off in range(0, 0x140, 4):
        w = fk.read_u32(pread_va + off)
        if (w & 0xFC000000) == 0x94000000:
            pread_bls.append((pread_va + off, _extract_bl_target(w, pread_va + off)))
    if len(pread_bls) < 2:
        raise LookupError(f"Unexpected BL count in sys_pread: {pread_bls}")
    uio_addiov_va = pread_bls[0][1]
    dofileread_va = pread_bls[1][1]

    # 4. dofilewrite from sys_write (#4)
    write_va = sc_map[4]
    write_bls = []
    for off in range(0, 0x140, 4):
        w = fk.read_u32(write_va + off)
        if (w & 0xFC000000) == 0x94000000:
            write_bls.append((write_va + off, _extract_bl_target(w, write_va + off)))
    if len(write_bls) < 2 or write_bls[0][1] != uio_addiov_va:
        raise LookupError(f"Unexpected BL sequence in sys_write: {write_bls}")
    dofilewrite_va = write_bls[1][1]

    return {
        "sleep0_va": sleep0_va,
        "wakeup_va": wakeup_va,
        "uio_addiov_va": uio_addiov_va,
        "dofileread_va": dofileread_va,
        "dofilewrite_va": dofilewrite_va,
    }


def _retarget_sysent(
    fk: FilesetKernel,
    tbl_va: int,
    sc_num: int,
    target_va: int,
    narg: int,
    arg_bytes: int,
    name: str,
) -> None:
    """Retarget a BSD sysent[] entry via PAC-preserving chained-fixup 30-bit offset."""
    entry_va = tbl_va + sc_num * 24
    raw_q = fk.read_u64(entry_va)
    if (raw_q >> 63) != 1:
        raise AssertionError(f"Expected authenticated chained fixup at sysent[{sc_num}] ({entry_va:#x})")
    new_rel = target_va - fk.base_va
    if not (0 <= new_rel < (1 << 30)):
        raise ValueError(f"{name} offset {new_rel:#x} exceeds 30-bit chained fixup range")
    new_q = (raw_q & ~0x3FFFFFFF) | new_rel
    fk.patch_bytes(
        f"bsd.sys_{name}",
        entry_va,
        struct.pack("<Q", new_q),
        expected=struct.pack("<Q", raw_q),
        note=f"sysent[{sc_num}] chained-fixup -> {name} ({target_va:#x}), preserving PAC key/div",
    )
    meta_va = entry_va + 20
    old_meta = fk.read_bytes(meta_va, 4)
    new_meta = struct.pack("<HH", narg, arg_bytes)
    if new_meta != old_meta:
        fk.patch_bytes(
            f"bsd.sys_{name}_narg",
            meta_va,
            new_meta,
            expected=old_meta,
            note=f"sysent[{sc_num}] narg={narg}, arg_bytes={arg_bytes}",
        )


def _find_sleh_synchronous_sites(fk: FilesetKernel) -> dict[str, int]:
    """Locate EL0 EC=0x00 (UNCATEGORIZED), EC=0x18 (MSR_TRAP), EC=0x3c (BRK_AARCH64)
    handlers and clean exit epilogue inside sleh_synchronous()."""
    kern = "com.apple.kernel"
    sva = fk.find_cstring(b"ESR (0x%llx) for SIMD trap from userland", kern)
    xrefs = fk.find_adrp_add_xrefs(sva, kern)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to SIMD trap panic string, got {len(xrefs)}")
    # Walk back from SIMD panic xref to handle_simd prologue, then find its caller inside sleh_synchronous
    simd_fn = xrefs[0]
    while simd_fn > xrefs[0] - 0x200:
        if fk.read_u32(simd_fn) == 0xD503237F:  # pacibsp
            break
        simd_fn -= 4
    else:
        raise LookupError(f"Could not find handle_simd prologue before {xrefs[0]:#x}")

    te = fk.entries[kern].segments["__TEXT_EXEC"]
    simd_callers: list[int] = []
    for va in range(te.vmaddr, te.vmaddr + te.vmsize, 4):
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            if va + imm26 * 4 == simd_fn:
                simd_callers.append(va)
    if len(simd_callers) != 1:
        raise LookupError(f"Expected 1 caller of handle_simd ({simd_fn:#x}), got {simd_callers}")

    # Walk back to sleh_synchronous prologue
    sleh_pro = simd_callers[0]
    while sleh_pro > simd_callers[0] - 0x2000:
        if fk.read_u32(sleh_pro) == 0xD503237F:  # pacibsp
            break
        sleh_pro -= 4
    else:
        raise LookupError(f"Could not find sleh_synchronous prologue before {simd_callers[0]:#x}")

    # Find EC jump table: `adrp x17; add x17; ldrsw x16, [x17, x16, lsl #2]; adr x17, .; add x16, x17, x16; br x16`
    tbl_va = None
    tbl_base = None
    for va in range(sleh_pro, sleh_pro + 0x400, 4):
        w0, w1, w2, w3, w4, w5 = (
            fk.read_u32(va),
            fk.read_u32(va + 4),
            fk.read_u32(va + 8),
            fk.read_u32(va + 12),
            fk.read_u32(va + 16),
            fk.read_u32(va + 20),
        )
        if (
            (w0 & 0x9F00001F) == 0x90000011  # adrp x17, ...
            and (w1 & 0xFFC003FF) == 0x91000231  # add x17, x17, #imm
            and w2 == 0xB8B07A30  # ldrsw x16, [x17, x16, lsl #2]
            and w3 == 0x10000011  # adr x17, .
            and w4 == 0x8B100230  # add x16, x17, x16
            and w5 == 0xD61F0200  # br x16
        ):
            immlo = (w0 >> 29) & 3
            immhi = (w0 >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            tbl_va = (va & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF)
            tbl_base = va + 12
            break
    if tbl_va is None or tbl_base is None:
        raise LookupError(f"Could not locate sleh_synchronous EC jump table after {sleh_pro:#x}")

    def ec_target(ec: int) -> int:
        rel = struct.unpack("<i", fk.read_bytes(tbl_va + ec * 4, 4))[0]
        return tbl_base + rel

    # 1. EC=0x00 (UNCATEGORIZED): `mov x0, x19; bl handle_uncat; cbnz w26, ...; b clean_exit`
    ec0 = ec_target(0x00)
    w_bl0 = fk.read_u32(ec0 + 4)
    w_b_exit = fk.read_u32(ec0 + 12)
    if (w_bl0 & 0xFC000000) != 0x94000000 or (w_b_exit & 0xFC000000) != 0x14000000:
        raise AssertionError(f"Unexpected EC=0x00 layout @ {ec0:#x}: {w_bl0:#x} {w_b_exit:#x}")
    imm26 = w_bl0 & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    undef_orig = (ec0 + 4) + imm26 * 4
    imm26_e = w_b_exit & 0x03FFFFFF
    if imm26_e & (1 << 25):
        imm26_e -= 1 << 26
    clean_exit = (ec0 + 12) + imm26_e * 4

    # 2. EC=0x18 (MSR_TRAP): scan for `tst w8, #0xc; b.eq <el0_msr_va>` where el0_msr_va starts with `ldr x0, [x19, #0x108]`
    ec18 = ec_target(0x18)
    msr_el0 = None
    for va in range(ec18, ec18 + 0x40, 4):
        w = fk.read_u32(va)
        if (w & 0xFF00001F) == 0x54000000:  # b.eq
            imm19 = (w >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            tgt = va + imm19 * 4
            if fk.read_u32(tgt) == 0xF9408660:  # ldr x0, [x19, #0x108]
                msr_el0 = tgt
                break
    if msr_el0 is None:
        raise LookupError(f"Could not locate EC=0x18 EL0 MSR trap block from {ec18:#x}")

    # 3. EC=0x3c (BRK_AARCH64): scan for `tst w8, #0xc; b.eq <el0_brk_va>` where el0_brk_va+8 is `bl handle_brk`
    ec3c = ec_target(0x3C)
    brk_bl_va = None
    brk_orig = None
    for va in range(ec3c, ec3c + 0x40, 4):
        w = fk.read_u32(va)
        if (w & 0xFF00001F) == 0x54000000:  # b.eq
            imm19 = (w >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            tgt = va + imm19 * 4
            w_bl = fk.read_u32(tgt + 8)
            if fk.read_u32(tgt) == 0xAA1303E0 and (w_bl & 0xFC000000) == 0x94000000:
                imm26 = w_bl & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                brk_bl_va = tgt + 8
                brk_orig = brk_bl_va + imm26 * 4
                break
    if brk_bl_va is None or brk_orig is None:
        raise LookupError(f"Could not locate EC=0x3c EL0 breakpoint handler from {ec3c:#x}")

    # 4. Locate ml_sign_thread_state(ss, pc, cpsr, lr, x16, x17):
    #    starts with `tst x2, #0xc; b.ne +8; and x2, x2, #~0x20000000; lsl x17, x0, #4; orr x17, x17, #2; pacga x17, x17, x1`
    sign_va = None
    for va in range(te.vmaddr, te.vmaddr + te.vmsize - 0x50, 4):
        if (
            fk.read_u32(va) == 0xF27E045F  # tst x2, #0xc
            and fk.read_u32(va + 0x14) == 0x9AC13231  # pacga x17, x17, x1
            and fk.read_u32(va + 0x48) == 0xF9009401  # str x1, [x0, #0x128]
            and fk.read_u32(va + 0x4C) == RET
        ):
            sign_va = va
            break
    if sign_va is None:
        raise LookupError("Could not locate ml_sign_thread_state in com.apple.kernel.__TEXT_EXEC")

    return {
        "undef_bl_va": ec0 + 4,
        "undef_orig": undef_orig,
        "msr_el0_va": msr_el0,
        "clean_exit_va": clean_exit,
        "brk_bl_va": brk_bl_va,
        "brk_orig": brk_orig,
        "sign_state_va": sign_va,
    }


def patch_watchdog_disable_timeout(fk: FilesetKernel) -> None:
    """Prevent AppleARMWatchdogTimer from panicking on missing watchdogd checkins (600s timeout)."""
    wdt = "com.apple.driver.AppleARMWatchdogTimer"
    sva = fk.find_cstring(b"no checkins from %s since %s", wdt)
    xrefs = fk.find_adrp_add_xrefs(sva, wdt)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to watchdog timeout string, got {len(xrefs)}")
    # Walk back to panic helper prologue (pacibsp, optionally preceded by bti c)
    panic_fn = xrefs[0]
    while panic_fn > xrefs[0] - 0x200:
        if fk.read_u32(panic_fn) == 0xD503237F:
            if fk.read_u32(panic_fn - 4) == 0xD503245F:  # bti c
                panic_fn -= 4
            break
        panic_fn -= 4
    else:
        raise LookupError(f"Could not find watchdog panic helper prologue before {xrefs[0]:#x}")

    te = fk.entries[wdt].segments["__TEXT_EXEC"]
    callers: list[int] = []
    for va in range(te.vmaddr, te.vmaddr + te.vmsize, 4):
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            if va + imm26 * 4 == panic_fn:
                callers.append(va)
    if len(callers) != 1:
        raise LookupError(f"Expected 1 caller of watchdog panic helper ({panic_fn:#x}), got {callers}")

    # Walk back up to 0x100 bytes for `cmp x0, x8 (0xeb08001f); b.ls clean_va (0x54000009)`
    caller = callers[0]
    for va in range(caller - 0x100, caller, 4):
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if w0 == 0xEB08001F and (w1 & 0xFF00001F) == 0x54000009:
            imm19 = (w1 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            clean_va = (va + 4) + imm19 * 4
            fk.patch_u32(
                "watchdog.disable_timeout_panic",
                va + 4,
                fk.encode_b(va + 4, clean_va),
                expected_insn=w1,
                note=f"Bypass 600s AppleARMWatchdogTimer checkin timeout panic -> {clean_va:#x}",
            )
            return
    raise LookupError(f"Could not find `cmp x0, x8; b.ls` before watchdog panic call {caller:#x}")


def patch_bsd_iopolicy_darwin_bg(fk: FilesetKernel, sc_map: dict[int, int]) -> None:
    """Allow IOPOL_SCOPE_DARWIN_BG (scope=2) in sys_iopolicysys (#322).

    macOS xpcproxy calls setiopolicy_np(IOPOL_TYPE_DISK=0, IOPOL_SCOPE_DARWIN_BG=2,
    IOPOL_THROTTLE=3) for Background/Utility daemons (warmd, etc.). iPadOS XNU returns
    ENOTSUP (0x2d), causing xpcproxy to abort on assertion failure. Returning 0 matches
    macOS behavior cleanly.
    """
    iop_va = sc_map[322]
    # Find disk-policy helper called from sys_iopolicysys (after mac_proc_check_iopolicy)
    helper_candidates: list[int] = []
    for off in range(0x60, 0x380, 4):
        va = iop_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            tgt = va + imm26 * 4
            if abs(tgt - iop_va) < 0x1000:
                helper_candidates.append(tgt)

    for helper in helper_candidates:
        for off in range(0, 0x100, 4):
            va = helper + off
            w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
            # cmp w1, #2 (0x7100083f); b.eq enotsup_va (0x54000000)
            if w0 == 0x7100083F and (w1 & 0xFF00001F) == 0x54000000:
                imm19 = (w1 >> 5) & 0x7FFFF
                if imm19 & (1 << 18):
                    imm19 -= 1 << 19
                enotsup_va = (va + 4) + imm19 * 4
                if fk.read_u32(enotsup_va) == 0x528005A0:  # mov w0, #0x2d (ENOTSUP)
                    fk.patch_u32(
                        "bsd.iopolicy_darwin_bg",
                        enotsup_va,
                        MOV_W0_0,
                        expected_insn=0x528005A0,
                        note=f"Return 0 instead of ENOTSUP for IOPOL_SCOPE_DARWIN_BG in sys_iopolicysys ({enotsup_va:#x})",
                    )
                    return
    raise LookupError(f"Could not locate IOPOL_SCOPE_DARWIN_BG ENOTSUP site from sys_iopolicysys @ {iop_va:#x}")


def patch_audit_and_csrctl_cave(
    fk: FilesetKernel,
    tbl_va: int,
    sc_map: dict[int, int],
    cave_src: Path,
) -> dict[str, int]:
    """Compile and inject BSM audit, csrctl, S_ISUID/S_ISGID, APFS vol.fs_spec,
    IOKit IOAccelerator alias, in-kernel SysV semaphores, and in-kernel sendfile cave."""
    copyin_va, copyout_va = _find_copyin_copyout(fk, sc_map)
    sugid = _find_exec_sugid_sites(fk)
    apfs_ft = _find_apfs_fstab_sites(fk)
    metacast = _find_iokit_metacast_sites(fk)
    io_syms = _find_sleep_wakeup_and_io(fk, sc_map)
    sb_sys = _find_sandbox_syscall_sites(fk)
    sleh = _find_sleh_synchronous_sites(fk)

    # Locate kernel console printf via `adrp/add "BSD root: "; bl printf`
    bsd_root_sva = fk.find_cstring(b"BSD root: ", "com.apple.kernel")
    bsd_root_xrefs = fk.find_adrp_add_xrefs(bsd_root_sva, "com.apple.kernel")
    k_printf_va = None
    for xr in bsd_root_xrefs:
        w_bl = fk.read_u32(xr + 8)
        if (w_bl & 0xFC000000) == 0x94000000:
            imm26 = w_bl & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            k_printf_va = (xr + 8) + imm26 * 4
            break
    if k_printf_va is None:
        raise LookupError("Could not resolve kernel printf via 'BSD root: '")

    # 3b. Locate proc_ucred, set_security_token_task_internal, and its audit_token.val[6] write
    #     from kauth_cred_proc_update (`sugid["kauth_update_va"]`).
    ku_va = sugid["kauth_update_va"]
    proc_ucred_va = None
    set_sec_tok_va = None
    for off in range(0, 0x380, 4):
        w0 = fk.read_u32(ku_va + off)
        w1 = fk.read_u32(ku_va + off + 4)
        w2 = fk.read_u32(ku_va + off + 8)
        # mov x0, x20 (0xAA1403E0) ; bl proc_ucred ; cmp x0, x19 (0xEB13001F)
        if proc_ucred_va is None and w0 == 0xAA1403E0 and (w1 & 0xFC000000) == 0x94000000 and w2 == 0xEB13001F:
            imm26 = w1 & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            proc_ucred_va = (ku_va + off + 4) + (imm26 << 2)
        # mov x0, x20 (0xAA1403E0) ; mov x1, x22 (0xAA1603E1) ; bl set_security_token_task_internal
        if set_sec_tok_va is None and w0 == 0xAA1403E0 and w1 == 0xAA1603E1 and (w2 & 0xFC000000) == 0x94000000:
            imm26 = w2 & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            set_sec_tok_va = (ku_va + off + 8) + (imm26 << 2)
    if proc_ucred_va is None or set_sec_tok_va is None:
        raise LookupError(f"Could not resolve proc_ucred ({proc_ucred_va}) / set_security_token ({set_sec_tok_va})")
    audit_tok_hook_va = None
    for off in range(0, 0x100, 4):
        if fk.read_u32(set_sec_tok_va + off) == 0xB94007E8 and fk.read_u32(set_sec_tok_va + off + 4) == 0x290557E8:
            audit_tok_hook_va = set_sec_tok_va + off
            break
    if audit_tok_hook_va is None:
        raise LookupError(f"Could not locate audit_token.val[6] write in set_security_token ({set_sec_tok_va:#x})")

    # Resolve proc_pidversion from set_security_token_task_internal (`mov x0, x19; bl proc_pidversion; mov x21, x0`)
    proc_pidver_va = None
    for off in range(0, 0x100, 4):
        w0 = fk.read_u32(set_sec_tok_va + off)
        w1 = fk.read_u32(set_sec_tok_va + off + 4)
        w2 = fk.read_u32(set_sec_tok_va + off + 8)
        if w0 == 0xAA1303E0 and (w1 & 0xFC000000) == 0x94000000 and w2 == 0xAA0003F5:
            imm26 = w1 & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            proc_pidver_va = (set_sec_tok_va + off + 4) + (imm26 << 2)
            break
    if proc_pidver_va is None:
        raise LookupError(f"Could not locate proc_pidversion call in set_security_token ({set_sec_tok_va:#x})")

    # Resolve proc_find and proc_rele from sys_getpgid (#151): first BL is proc_find, second is proc_rele
    getpgid_va = sc_map[151]
    getpgid_bls: list[int] = []
    for off in range(0, 0x60, 4):
        w = fk.read_u32(getpgid_va + off)
        if (w & 0xFC000000) == 0x94000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            getpgid_bls.append((getpgid_va + off) + (imm26 << 2))
            if len(getpgid_bls) == 2:
                break
    if len(getpgid_bls) != 2:
        raise LookupError(f"Could not locate proc_find/proc_rele in sys_getpgid ({getpgid_va:#x})")
    proc_find_va, proc_rele_va = getpgid_bls

    # 3c. Resolve real kernel Mach port IPC helpers from sys_fileport_makeport (#430) and sys_fileport_makefd (#431)
    fp_makeport_va = sc_map[430]
    fp_makefd_va = sc_map[431]
    ipc_kobj_alloc_va = None
    ipc_copyout_send_va = None
    for off in range(0, 0x400, 4):
        va = fp_makeport_va + off
        # mov w1, #0x11f (0x528023E1); mov x2, #0 (0xD2800002); mov w3, #1 (0x52800023); bl ipc_kobject_alloc_port
        if (
            ipc_kobj_alloc_va is None
            and fk.read_u32(va) == 0x528023E1
            and fk.read_u32(va + 4) == 0xD2800002
            and fk.read_u32(va + 8) == 0x52800023
            and (fk.read_u32(va + 12) & 0xFC000000) == 0x94000000
        ):
            imm26 = fk.read_u32(va + 12) & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            ipc_kobj_alloc_va = (va + 12) + (imm26 << 2)
        # mov x1, #0 (0xD2800001); bl ipc_port_copyout_send; str w0, [sp, #0xc] (0xB9000FE0)
        if (
            ipc_copyout_send_va is None
            and fk.read_u32(va) == 0xD2800001
            and (fk.read_u32(va + 4) & 0xFC000000) == 0x94000000
            and fk.read_u32(va + 8) == 0xB9000FE0
        ):
            imm26 = fk.read_u32(va + 4) & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            ipc_copyout_send_va = (va + 4) + (imm26 << 2)
    if ipc_kobj_alloc_va is None or ipc_copyout_send_va is None:
        raise LookupError(f"Could not resolve ipc_kobject_alloc_port/ipc_port_copyout_send from #430 ({fp_makeport_va:#x})")

    # Inside ipc_kobject_alloc_port: `tbz w22, #0, ...; mov x0, x19 (0xAA1303E0); bl ipc_port_make_send_locked`
    ipc_make_send_locked_va = None
    for off in range(0x40, 0x90, 4):
        va = ipc_kobj_alloc_va + off
        if (
            (fk.read_u32(va) & 0xFFF8001F) == 0x36000016
            and fk.read_u32(va + 4) == 0xAA1303E0
            and (fk.read_u32(va + 8) & 0xFC000000) == 0x94000000
        ):
            imm26 = fk.read_u32(va + 8) & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            ipc_make_send_locked_va = (va + 8) + (imm26 << 2)
            break
    if ipc_make_send_locked_va is None:
        raise LookupError(f"Could not resolve ipc_port_make_send_locked from {ipc_kobj_alloc_va:#x}")
    # ipc_port_make_send_any is the next pacibsp function immediately following ipc_port_make_send_locked
    ipc_make_send_any_va = None
    for off in range(0x40, 0x100, 4):
        cand = ipc_make_send_locked_va + off
        if fk.read_u32(cand) == 0xD503237F:
            ipc_make_send_any_va = cand
            break
    if ipc_make_send_any_va is None:
        raise LookupError(f"Could not locate ipc_port_make_send_any after {ipc_make_send_locked_va:#x}")

    # From sys_fileport_makefd (#431): verify proc->task->itk_space offsets (+0x768, +0x448, +0x310, PAC 0x8280)
    # and resolve ipc_kobject_copyin + ipc_port_release_send
    ipc_kobj_copyin_va = None
    ipc_release_send_va = None
    saw_space_pac = False
    for off in range(0, 0x100, 4):
        va = fp_makefd_va + off
        w0 = fk.read_u32(va)
        if w0 == 0xF2F05011:  # movk x17, #0x8280, lsl #48
            saw_space_pac = True
        # mov w2, #0x1f (0x528003E2); bl ipc_kobject_copyin
        if ipc_kobj_copyin_va is None and w0 == 0x528003E2 and (fk.read_u32(va + 4) & 0xFC000000) == 0x94000000:
            imm26 = fk.read_u32(va + 4) & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            ipc_kobj_copyin_va = (va + 4) + (imm26 << 2)
        # cmp w8, #0x1f (0x71007D1F); b.ne ...; mov x0, x21 (0xAA1503E0); bl ipc_port_release_send
        if (
            ipc_release_send_va is None
            and w0 == 0x71007D1F
            and fk.read_u32(va + 8) == 0xAA1503E0
            and (fk.read_u32(va + 12) & 0xFC000000) == 0x94000000
        ):
            imm26 = fk.read_u32(va + 12) & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            ipc_release_send_va = (va + 12) + (imm26 << 2)
    if not saw_space_pac or ipc_kobj_copyin_va is None or ipc_release_send_va is None:
        raise LookupError(f"Could not resolve IPC copyin/release or itk_space PAC from #431 ({fp_makefd_va:#x})")

    # Locate exec_handle_port_actions from posix_spawn (#244) to support PSPA_AU_SESSION (type 2)
    pspa = _find_exec_handle_port_actions(fk, sc_map[244])
    proc_helpers = _find_current_proc_helpers(fk)
    ioacc_sites = _find_ioacc_ext_configure_power(fk)

    code_budget = 0x2FC0
    data_budget = 0x2300
    code_va = fk.allocate_exec_cave(code_budget, align=16, near_va=sc_map[428])
    k_exec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    if not (k_exec.vmaddr <= code_va and code_va + code_budget <= k_exec.vmaddr + k_exec.vmsize):
        raise RuntimeError(f"Exec cave {code_va:#x} fell outside com.apple.kernel.__TEXT_EXEC")
    data_va = fk.allocate_data_cave(data_budget, align=16)

    externals = {
        "copyin": copyin_va,
        "copyout": copyout_va,
        "kauth_cred_proc_update": sugid["kauth_update_va"],
        "exec_sugid_ret_zero": sugid["ret_zero_va"],
        "exec_sugid_ret_nonzero": sugid["ret_nonzero_va"],
        "apfs_dt_get_property": apfs_ft["get_prop_va"],
        "apfs_fstab_ready": apfs_ft["ready_va"],
        "apfs_fstab_role_fallback": apfs_ft["fallback_va"],
        "ioaccelerator_es_metaclass": metacast["es_meta_va"],
        "bsd_sleep0": io_syms["sleep0_va"],
        "bsd_wakeup": io_syms["wakeup_va"],
        "uio_addiov": io_syms["uio_addiov_va"],
        "dofileread": io_syms["dofileread_va"],
        "dofilewrite": io_syms["dofilewrite_va"],
        "sandbox_policy_syscall_resume": sb_sys["syscall_va"] + 4,
        "k_printf": k_printf_va,
        "statfs64_resume": sc_map[345] + 4,
        "pthread_kill_resume": sc_map[328] + 4,
        "sleh_undef_orig": sleh["undef_orig"],
        "sleh_msr_trap_resume": sleh["msr_el0_va"] + 4,
        "sleh_sync_clean_exit": sleh["clean_exit_va"],
        "sleh_brk_orig": sleh["brk_orig"],
        "ml_sign_thread_state": sleh["sign_state_va"],
        "reboot_resume": sc_map[55] + 4,
        "mac_syscall_resume": sc_map[381] + 4,
        "proc_ucred": proc_ucred_va,
        "set_security_token_task_internal": set_sec_tok_va,
        "audit_token_asid_resume": audit_tok_hook_va + 4,
        "ipc_kobject_alloc_port": ipc_kobj_alloc_va,
        "ipc_port_make_send_any": ipc_make_send_any_va,
        "ipc_port_copyout_send": ipc_copyout_send_va,
        "ipc_kobject_copyin": ipc_kobj_copyin_va,
        "ipc_port_release_send": ipc_release_send_va,
        "pspa_validate_3": pspa["val_3_va"],
        "pspa_validate_next": pspa["val_next_va"],
        "pspa_validate_err": pspa["val_err_va"],
        "pspa_apply_3": pspa["app_3_va"],
        "pspa_apply_next": pspa["app_next_va"],
        "pspa_apply_err": pspa["app_err_va"],
        "k_get_threadtask": proc_helpers["get_threadtask_va"],
        "k_get_bsdtask_info": proc_helpers["get_bsdtask_info_va"],
        "k_kernel_task_ptr": proc_helpers["kernel_task_ptr_va"],
        "k_proc_find": proc_find_va,
        "k_proc_rele": proc_rele_va,
        "k_proc_pidversion": proc_pidver_va,
        "ioacc_configure_power_orig": ioacc_sites["orig_va"] if ioacc_sites else 0,
    }
    for idx, (cbz_va, miss_va) in enumerate(metacast["sites"]):
        externals[f"metacast_{idx}_found"] = cbz_va + 4
        externals[f"metacast_{idx}_miss"] = miss_va
    apply_cbz_va, apply_miss_va = metacast["apply_site"]
    externals["apply_instances_found"] = apply_cbz_va + 4
    externals["apply_instances_miss"] = apply_miss_va
    externals["get_metaclass_resume"] = metacast["get_mc_va"] + 4

    machine_code, syms, bss_sz = compile_cave(
        cave_src,
        code_va=code_va,
        data_va=data_va,
        externals=externals,
    )
    if len(machine_code) > code_budget or bss_sz > data_budget:
        raise RuntimeError(f"Cave exceeded budget: code={len(machine_code):#x}, bss={bss_sz:#x}")

    fk.patch_bytes(
        "cave.macos_compat_code",
        code_va,
        machine_code,
        expected=b"\x00" * len(machine_code),
        note=f"Compiled {cave_src.name} ({len(machine_code)} B code, {bss_sz} B bss @ {data_va:#x})",
    )

    # 1. Redirect each dedicated 8-byte audit enosys stub via single B instruction (no sysent PAC edit!)
    audit_bindings = [
        (350, "cave_audit"),
        (351, "cave_auditon"),
        (353, "cave_getauid"),
        (354, "cave_setauid"),
        (357, "cave_getaudit_addr"),
        (358, "cave_setaudit_addr"),
        (359, "cave_auditctl"),
        (428, "cave_audit_session_self"),
        (429, "cave_audit_session_join"),
        (432, "cave_audit_session_port"),
    ]
    for sc_num, sym in audit_bindings:
        stub_va = sc_map[sc_num]
        w0, w1 = fk.read_u32(stub_va), fk.read_u32(stub_va + 4)
        if w0 != 0x528009C0 or w1 != RET:  # mov w0, #0x4e ; ret
            raise AssertionError(
                f"Expected `mov w0, #0x4e; ret` at syscall #{sc_num} ({stub_va:#x}), got {w0:#x} {w1:#x}"
            )
        fk.patch_u32(
            f"bsd.sys_{sym}",
            stub_va,
            fk.encode_b(stub_va, syms[sym]),
            expected_insn=w0,
            note=f"syscall #{sc_num} -> {sym} ({syms[sym]:#x})",
        )

    # 2. Retarget sysent[] for csrctl (#483), SysV semaphores (#254-256), and sendfile (#337)
    _retarget_sysent(fk, tbl_va, 483, syms["cave_csrctl"], 3, 12, "csrctl")
    _retarget_sysent(fk, tbl_va, 254, syms["cave_semctl"], 4, 16, "semctl")
    _retarget_sysent(fk, tbl_va, 255, syms["cave_semget"], 3, 12, "semget")
    _retarget_sysent(fk, tbl_va, 256, syms["cave_semop"], 3, 12, "semop")
    _retarget_sysent(fk, tbl_va, 337, syms["cave_sendfile"], 6, 28, "sendfile")
    if sc_map.get(293) == sc_map.get(0):
        _retarget_sysent(fk, tbl_va, 293, syms["cave_identitysvc"], 2, 12, "identitysvc")

    # 3. Hook exec_handle_sugid to restore S_ISUID / S_ISGID credential elevation
    sugid_hook = sugid["hook_va"]
    fk.patch_u32(
        "bsd.exec_apply_sugid",
        sugid_hook,
        fk.encode_b(sugid_hook, syms["exec_apply_sugid_trampoline"]),
        expected_insn=fk.read_u32(sugid_hook),
        note=f"Restore S_ISUID/S_ISGID credential elevation -> {syms['exec_apply_sugid_trampoline']:#x}",
    )

    # 4. Hook APFS DT_get_fstab_entries to honor DeviceTree `vol.fs_spec` for internal dual-boot
    apfs_hook = apfs_ft["hook_va"]
    fk.patch_u32(
        "apfs.boot_volumes",
        apfs_hook,
        fk.encode_b(apfs_hook, syms["apfs_fstab_fs_spec_trampoline"]),
        expected_insn=0xD280001B,  # mov x27, #0
        note=f"Honor DT vol.fs_spec before vol.fs_role -> {syms['apfs_fstab_fs_spec_trampoline']:#x}",
    )

    # 5. Hook ALL 4 OSMetaClassBase::metaCast miss paths + applyToInstancesOfClassName +
    #    getMetaClassWithName to alias "IOAccelerator" -> IOAcceleratorES::gMetaClass
    for idx, (cbz_va, _miss_va) in enumerate(metacast["sites"]):
        tramp = f"metacast_{idx}_trampoline"
        fk.patch_u32(
            f"iokit.metacast_{idx}_alias",
            cbz_va,
            fk.encode_b(cbz_va, syms[tramp]),
            expected_insn=fk.read_u32(cbz_va),
            note=f"Alias 'IOAccelerator' -> IOAcceleratorES::gMetaClass ({metacast['es_meta_va']:#x})",
        )
    fk.patch_u32(
        "iokit.apply_instances_alias",
        apply_cbz_va,
        fk.encode_b(apply_cbz_va, syms["apply_instances_alias_trampoline"]),
        expected_insn=fk.read_u32(apply_cbz_va),
        note=f"IOServiceMatching('IOAccelerator') -> IOAcceleratorES ({metacast['es_meta_va']:#x})",
    )
    get_mc_va = metacast["get_mc_va"]
    fk.patch_u32(
        "iokit.get_metaclass_alias",
        get_mc_va,
        fk.encode_b(get_mc_va, syms["get_metaclass_alias_trampoline"]),
        expected_insn=fk.read_u32(get_mc_va),
        note=f"OSMetaClass::getMetaClassWithName('IOAccelerator') -> IOAcceleratorES ({metacast['es_meta_va']:#x})",
    )

    # 6. Allow macOS sandbox_init() / sandbox_apply() (Sandbox policy_syscall 0 & 1) and policy_check_syscall
    fk.patch_u32(
        "sandbox.policy_check_syscall_allow_0",
        sb_sys["check_va"],
        MOV_W0_0,
        expected_insn=0xD503237F,  # pacibsp (after BTI C)
        note="Allow Sandbox mpo_policy_check_syscall (return 0)",
    )
    fk.patch_u32(
        "sandbox.policy_check_syscall_allow_1",
        sb_sys["check_va"] + 4,
        RET,
        expected_insn=fk.read_u32(sb_sys["check_va"] + 4),
        note="Return 0 from Sandbox mpo_policy_check_syscall",
    )
    fk.patch_u32(
        "sandbox.policy_syscall_set_profile_noop",
        sb_sys["syscall_va"],
        fk.encode_b(sb_sys["syscall_va"], syms["sandbox_policy_syscall_trampoline"]),
        expected_insn=0xD503237F,  # pacibsp (after BTI C)
        note=f"Return 0 for Sandbox SET_PROFILE (call 0/1) -> {syms['sandbox_policy_syscall_trampoline']:#x}",
    )
    mac_sc_unix_va = _find_mac_proc_check_syscall_unix(fk, tbl_va)
    fk.patch_u32(
        "bsd.mac_proc_check_syscall_unix_allow_0",
        mac_sc_unix_va,
        MOV_W0_0,
        expected_insn=0xD503237F,  # pacibsp
        note="Allow all unix syscalls (fixes macOS SyscallFilter getentropy EPERM)",
    )
    fk.patch_u32(
        "bsd.mac_proc_check_syscall_unix_allow_1",
        mac_sc_unix_va + 4,
        RET,
        expected_insn=fk.read_u32(mac_sc_unix_va + 4),
        note="Return 0 from mac_proc_check_syscall_unix",
    )

    # 7. Single-volume CarbonCore PreWarmVolumeCache fix on statfs64 (#345)
    fk.patch_u32(
        "bsd.statfs64_preboot_single_vol",
        sc_map[345],
        fk.encode_b(sc_map[345], syms["statfs64_preboot_trampoline"]),
        expected_insn=0xD503237F,  # pacibsp
        note=f"Return ENOENT for exact statfs64('/System/Volumes/Preboot/') on single-volume rootfs -> {syms['statfs64_preboot_trampoline']:#x}",
    )

    # 8. Early-boot SIGABRT user-space backtrace mirror on pthread_kill (#328)
    fk.patch_u32(
        "diag.pthread_kill_sigabrt_bt",
        sc_map[328],
        fk.encode_b(sc_map[328], syms["pthread_kill_diag_trampoline"]),
        expected_insn=0xD503237F,  # pacibsp
        note=f"Dump user-space backtrace on early-boot SIGABRT (pid<=120) -> {syms['pthread_kill_diag_trampoline']:#x}",
    )

    # 9. EL0 ARMv8.4/v8.5/v8.6 instruction emulator (FEAT_DIT, FEAT_SB, FEAT_ECV, FlagM, LRCPC2)
    #    + rate-limited UART logger for unhandled SIGILL / SIGTRAP
    fk.patch_u32(
        "arm64.emulate_armv84_ec0",
        sleh["undef_bl_va"],
        fk.encode_b(sleh["undef_bl_va"], syms["sleh_undef_emulate_trampoline"], link=True),
        expected_insn=fk.read_u32(sleh["undef_bl_va"]),
        note=f"Emulate ARMv8.4/v8.5/v8.6 EL0 EC=0x00 traps + log unhandled SIGILL -> {syms['sleh_undef_emulate_trampoline']:#x}",
    )
    fk.patch_u32(
        "arm64.emulate_armv84_ec18",
        sleh["msr_el0_va"],
        fk.encode_b(sleh["msr_el0_va"], syms["sleh_msr_trap_trampoline"]),
        expected_insn=0xF9408660,  # ldr x0, [x19, #0x108]
        note=f"Emulate ARMv8.4/v8.5/v8.6 EL0 EC=0x18 MSR/MRS traps + log unhandled SIGILL -> {syms['sleh_msr_trap_trampoline']:#x}",
    )
    fk.patch_u32(
        "diag.sleh_sigtrap_log",
        sleh["brk_bl_va"],
        fk.encode_b(sleh["brk_bl_va"], syms["sleh_brk_diag_trampoline"], link=True),
        expected_insn=fk.read_u32(sleh["brk_bl_va"]),
        note=f"Log early EL0 SIGTRAP PC/LR/ESR to UART -> {syms['sleh_brk_diag_trampoline']:#x}",
    )

    # 10. Block userspace RB_PANIC (0x0800) in sys_reboot (#55) so daemons cannot halt the live kernel
    fk.patch_u32(
        "bsd.block_userspace_panic",
        sc_map[55],
        fk.encode_b(sc_map[55], syms["reboot_block_panic_trampoline"]),
        expected_insn=0xD503237F,  # pacibsp
        note=f"Return EPERM for RB_PANIC userspace panics in sys_reboot (#55) -> {syms['reboot_block_panic_trampoline']:#x}",
    )

    # 11. Minimal "Quarantine" MAC policy shim on __mac_syscall (#381) for cfprefsd & responsibility_init
    fk.patch_u32(
        "bsd.mac_syscall_quarantine",
        sc_map[381],
        fk.encode_b(sc_map[381], syms["mac_syscall_quarantine_trampoline"]),
        expected_insn=0xD503237F,  # pacibsp
        note=f"Handle macOS Quarantine policy in __mac_syscall (#381) -> {syms['mac_syscall_quarantine_trampoline']:#x}",
    )

    # 13. Sync task->audit_token.val[6] with BSM audit cave ASID (fixes launchservicesd LSSessionsDictionary)
    fk.patch_u32(
        "bsd.audit_token_asid",
        audit_tok_hook_va,
        fk.encode_b(audit_tok_hook_va, syms["audit_token_asid_trampoline"]),
        expected_insn=0xB94007E8,  # ldr w8, [sp, #4]
        note=f"Sync task->audit_token.val[6] with BSM audit ASID -> {syms['audit_token_asid_trampoline']:#x}",
    )

    # 14. Support PSPA_AU_SESSION (port_type == 2) in exec_handle_port_actions (launchctl asuser / posix_spawnattr_setauditsessionport_np)
    fk.patch_u32(
        "bsd.pspa_validate_au_session",
        pspa["val_cmp_va"],
        fk.encode_b(pspa["val_cmp_va"], syms["pspa_validate_2_trampoline"]),
        expected_insn=0x71000D9F,  # cmp w12, #3
        note=f"Allow PSPA_AU_SESSION (2) in exec_handle_port_actions validate loop -> {syms['pspa_validate_2_trampoline']:#x}",
    )
    fk.patch_u32(
        "bsd.pspa_apply_au_session",
        pspa["app_cmp_va"],
        fk.encode_b(pspa["app_cmp_va"], syms["pspa_apply_2_trampoline"]),
        expected_insn=0x71000D1F,  # cmp w8, #3
        note=f"Apply PSPA_AU_SESSION (2) audit session join in exec_handle_port_actions -> {syms['pspa_apply_2_trampoline']:#x}",
    )

    # 15. Resolve AppleSEPKeyStore session keybag handle (-3) via BSM auid (device bag 0 for root/daemons)
    #     instead of iOS education persona_id (which returns -1 / 0xe00002c2 on macOS).
    aks_site = _find_aks_session_persona_site(fk)
    if aks_site is not None:
        bl_va, bhi_va, reg_r = aks_site
        csel_insn = 0x1A800000 | (reg_r << 16) | (8 << 12) | (31 << 5) | reg_r  # csel wR, wzr, wR, hi
        fk.patch_u32(
            "aks.session_get_auid",
            bl_va,
            fk.encode_b(bl_va, syms["aks_get_session_auid"], link=True),
            expected_insn=fk.read_u32(bl_va),
            note=f"Use BSM auid instead of persona_id for AKS session handle -3 -> {syms['aks_get_session_auid']:#x}",
        )
        fk.patch_u32(
            "aks.session_fallback_device_bag",
            bhi_va,
            csel_insn,
            expected_insn=fk.read_u32(bhi_va),
            note=f"Fallback to device keybag (0) when auid is root/unset in AKS session resolver (w{reg_r})",
        )

    if ioacc_sites is not None:
        fk.patch_u32(
            "ioacc.ext_configure_power_wrap",
            ioacc_sites["bl_va"],
            fk.encode_b(ioacc_sites["bl_va"], syms["ioacc_configure_power_wrap"], link=True),
            expected_insn=ioacc_sites["bl_orig"],
            note=f"Skip configureAccessoryPower on Port-USB-C@1 (0x4003) -> {syms['ioacc_configure_power_wrap']:#x}",
        )

    return syms


def patch_amfi_allow_adhoc(fk: FilesetKernel) -> None:
    """Allow ad-hoc signed arm64e binaries/dylibs outside TrustCache (macOS parity).

    In AMFI's CoreTrust policy check, ad-hoc signatures yield CT policy 0, which iOS/iPadOS
    rejects with "unsuitable CT policy 0 for this platform/device, rejecting signature."
    Turning the preceding `tbnz w23, #0, allow_va` into an unconditional `b allow_va` lets
    ad-hoc signed tools, shims, and apps run directly on the live system (matching macOS).
    """
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"unsuitable CT policy", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to 'unsuitable CT policy', got {len(xrefs)}")
    xr = xrefs[0]
    tbnz_va = xr - 12
    w = fk.read_u32(tbnz_va)
    # Match `tbnz wR, #0, target` (0x37000000 | imm14<<5 | Rt)
    if (w & 0xFFF80000) != 0x37000000:
        raise AssertionError(f"Expected `tbnz wR, #0, ...` at {tbnz_va:#x}, got {w:#010x}")
    imm14 = (w >> 5) & 0x3FFF
    if imm14 & (1 << 13):
        imm14 -= 1 << 14
    target = tbnz_va + imm14 * 4
    fk.patch_u32(
        "amfi.allow_adhoc_ct_policy",
        tbnz_va,
        fk.encode_b(tbnz_va, target),
        expected_insn=w,
        note=f"Allow ad-hoc signed binaries (CT policy 0) in AMFI -> {target:#x}",
    )

    # Also skip the amfid Mach IPC (`verify_code_directory`) for ad-hoc signed binaries so
    # they are accepted immediately in-kernel via amfi.vnode_check_sig_accept without stalling
    # if amfid is busy or not yet checked in.
    bail_sva = fk.find_cstring(b"does not pass kernel-side policy for this model", amfi)
    bail_xrefs = fk.find_adrp_add_xrefs(bail_sva, amfi)
    if len(bail_xrefs) != 1:
        raise LookupError(f"Expected 1 xref to AMFI kernel-side policy bail string, got {len(bail_xrefs)}")
    bail_block = bail_xrefs[0] - 8  # `ldr x8, [sp, #0x88]; str x8, [sp]; adrp x0, ...`
    adhoc_skip_patched = False
    for va in range(bail_block - 0x100, bail_block, 4):
        w_tbz = fk.read_u32(va)
        # Match `tbz w8, #0, bail_block` (0x36000008 | imm14<<5)
        if (w_tbz & 0xFFF8001F) == 0x36000008:
            imm14 = (w_tbz >> 5) & 0x3FFF
            if imm14 & (1 << 13):
                imm14 -= 1 << 14
            if va + imm14 * 4 == bail_block:
                fk.patch_u32(
                    "amfi.adhoc_skip_amfid",
                    va,
                    fk.encode_b(va, bail_block),
                    expected_insn=w_tbz,
                    note=f"Skip amfid IPC for ad-hoc signed binaries -> {bail_block:#x}",
                )
                # In bail_block (`mov w23, #0; mov w19, #0; b exit`), set w19 = 1 so AMFI takes
                # the normal valid-signature completion path instead of failing code signature validation.
                w19_patched = False
                for bva in range(bail_block, bail_block + 0x30, 4):
                    if fk.read_u32(bva) == 0x52800013:  # mov w19, #0
                        fk.patch_u32(
                            "amfi.adhoc_accept_w19",
                            bva,
                            0x52800033,  # mov w19, #1
                            expected_insn=0x52800013,
                            note=f"Mark ad-hoc binary valid (w19=1) on kernel-side policy path @ {bva:#x}",
                        )
                        w19_patched = True
                        break
                if not w19_patched:
                    raise LookupError(f"Could not find `mov w19, #0` inside AMFI bail_block {bail_block:#x}")
                adhoc_skip_patched = True
                break
    if not adhoc_skip_patched:
        raise LookupError(f"Could not locate `tbz w8, #0, {bail_block:#x}` for ad-hoc AMFI bypass")


def patch_disable_child_panic_on_crash(fk: FilesetKernel) -> None:
    """Do not kernel-panic when non-PID-1 child processes (e.g. optional boot tasks) crash.

    PID 1 (launchd) still panics normally; child processes with POSIX_SPAWN_PANIC_ON_CRASH
    or PANIC_ON_NON_ZERO_EXIT cleanly exit back to launchd so boot continues.
    """
    sva = fk.find_cstring(
        b"%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s\x00",
        "com.apple.kernel",
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to exit-reason panic format, got {len(xrefs)}")
    anchor = xrefs[0]

    # 1. In proc_exit: right after `cmp x19, x16; b.eq panic_initproc`, force `tbnz w8, #0, skip` -> `b skip`
    proc_exit_patched = False
    for va in range(anchor - 0xC00, anchor - 0x400, 4):
        w0, w1, w2, w3, w4 = (
            fk.read_u32(va),
            fk.read_u32(va + 4),
            fk.read_u32(va + 8),
            fk.read_u32(va + 12),
            fk.read_u32(va + 16),
        )
        # cmp x19, x16 (0xeb10027f); b.eq ...; adrp x8; ldrb w8, [x8, ...]; tbnz w8, #0, skip
        if (
            w0 == 0xEB10027F
            and (w1 & 0xFF00001F) == 0x54000000
            and (w2 & 0x9F00001F) == 0x90000008
            and (w3 & 0xFFC003FF) == 0x39400108
            and (w4 & 0xFFF8001F) == 0x37000008
        ):
            imm14 = (w4 >> 5) & 0x3FFF
            if imm14 & (1 << 13):
                imm14 -= 1 << 14
            skip_va = (va + 16) + imm14 * 4
            fk.patch_u32(
                "bsd.no_child_panic_on_exit",
                va + 16,
                fk.encode_b(va + 16, skip_va),
                expected_insn=w4,
                note=f"Skip non-PID-1 panic-on-crash/exit in proc_exit -> {skip_va:#x}",
            )
            proc_exit_patched = True
            break
    if not proc_exit_patched:
        raise LookupError(f"Could not locate proc_exit non-PID-1 panic guard before {anchor:#x}")

    # 2. In proc_should_panic_on_guard & proc_should_panic_on_signal (after `cmp x0, x16; b.eq`):
    #    replace `ldrb wR, [x0, #0x6ca]` (followed by `tbz wR, #0, ret0`) with `mov wR, #0`.
    guard_hits: list[tuple[int, int, int]] = []
    for va in range(anchor, anchor + 0x300, 4):
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        # ldrb wRt, [x0, #0x6ca] -> (w0 & 0xFFFFFFE0) == (0x39400000 | (0x6ca << 10))
        if (w0 & 0xFFFFFFE0) == (0x39400000 | (0x6CA << 10)):
            rt = w0 & 0x1F
            if (w1 & 0xFFF8001F) == (0x36000000 | rt):  # tbz wRt, #0, ...
                guard_hits.append((va, w0, rt))
    if len(guard_hits) != 2:
        raise LookupError(f"Expected 2 non-PID-1 p_crash_behavior checks after {anchor:#x}, got {len(guard_hits)}")
    for idx, (va, orig_w, rt) in enumerate(guard_hits):
        fk.patch_u32(
            f"bsd.no_child_panic_on_sig_{idx}",
            va,
            0x52800000 | rt,  # mov wRt, #0
            expected_insn=orig_w,
            note=f"Return 0 from non-PID-1 panic-on-signal/guard check @ {va:#x}",
        )


def patch_debug_exception_triage(fk: FilesetKernel) -> None:
    """Opt-in diagnostic (MACOSONIPAD_DEBUG_EXC=1): panic inside exception_triage
    printing thread/task/map/exception/codes[0]/codes[1] (exact FAR_EL1) on first user fault."""
    sva = fk.find_cstring(
        b"DEBUG4K thread %p task %p map %p exception %d codes 0x%llx 0x%llx",
        "com.apple.kernel",
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to DEBUG4K panic string, got {len(xrefs)}")
    # Walk backwards up to 0x200 bytes for `cmp w10, #0xd ; ccmp w11, #0, #4, ls ; b.ne target`
    panic_va = xrefs[0]
    for va in range(panic_va - 0x200, panic_va - 0x40, 4):
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0x7100355F and (w1 & 0xFFE0FFFF) == 0x7A409964 and (w2 & 0xFF00001F) == 0x54000001:
            imm19 = (w2 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            target = (va + 8) + imm19 * 4
            fk.patch_u32(
                "debug.exception_triage_dump",
                va + 8,
                fk.encode_b(va + 8, target),
                expected_insn=w2,
                note=f"Force DEBUG4K exception+FAR dump on first user fault -> {target:#x}",
            )
            return
    raise LookupError(f"Could not find DEBUG4K b.ne guard before {panic_va:#x}")


def patch_iokit_iosurface_root_name(fk: FilesetKernel) -> None:
    """Expose IOSurfaceRoot under its macOS IORegistry node name ("IOSurfaceRoot").

    iPadOS's com.apple.iokit.IOSurface names the singleton IORegistry entry
    "IOCoreSurfaceRoot", whereas macOS IOSurface.framework looks up
    IOServiceNameMatching("IOSurfaceRoot") in an infinite sleep(1) retry loop
    (blocking WindowServer CGXSetStaticCursors / Metal / QuartzCore).
    Renaming "IOCoreSurfaceRoot\\0" -> "IOSurfaceRoot\\0..." consistently across
    IOSurface and every iPadOS consumer kext lets both macOS userspace and all
    in-kernel hardware drivers (GPU, Display, Camera, AVD, AVE2, JPEG, ANE)
    match the exact same singleton node.
    """
    old = b"IOCoreSurfaceRoot\x00"
    new = b"IOSurfaceRoot\x00\x00\x00\x00\x00"
    patched = 0
    for bid in sorted(fk.entries.keys()):
        try:
            va = fk.find_cstring(old, bid)
        except LookupError:
            continue
        short = bid.rsplit(".", 1)[-1]
        fk.patch_bytes(
            f"iokit.iosurface_name_{short}",
            va,
            new,
            expected=old,
            note=f"Rename IOCoreSurfaceRoot -> IOSurfaceRoot in {bid}",
        )
        patched += 1
    if patched == 0:
        raise LookupError("Could not find IOCoreSurfaceRoot in any kernelcache kext")


def patch_iokit_disable_dext_crash_panic(fk: FilesetKernel) -> None:
    """Prevent IOUserServer from panicking the kernel when a DriverKit dext crashes 3+ times.

    In IOUserServer::exit(), NOP the `tbnz w8, #0, panic_block` before calling
    panic("Driver IOUserServer(%s) has crashed too many times") so the kernel falls through
    to the normal non-panic dext termination path and stays live for DriverKit bring-up.
    """
    sva = fk.find_cstring(b"has crashed too many times", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to IOUserServer dext crash panic string, got {len(xrefs)}")
    xr = xrefs[0]
    # Panic block starts ~0x50 bytes before adrp x0, panic_str; locate `tbnz w8, #0, panic_block`
    brs = fk.find_branches_to_range(xr - 0x60, xr, "com.apple.kernel")
    for br_va, target in brs:
        w = fk.read_u32(br_va)
        if (w & 0xFFF8001F) == 0x37000008 and target > br_va:  # tbnz w8, #0, forward_panic
            fk.patch_u32(
                "iokit.disable_dext_crash_panic",
                br_va,
                NOP,
                expected_insn=w,
                note=f"Bypass IOUserServer dext-crash panic ({target:#x}) and fall through to clean termination",
            )
            return
    raise LookupError(f"Could not find `tbnz w8, #0, panic` branch to IOUserServer panic block near {xr:#x}")


def patch_acm_no_sep_stall(fk: FilesetKernel) -> None:
    """Eliminate 30s x 7 AppleCredentialManager SEP wait stalls when booting AP-only.

    Without SEP, every daemon (loginwindow, WindowServer, securityd, syspolicyd, airportd)
    calling AppleCredentialManagerUserClient blocks for 30s per retry waiting for
    `sep-endpoint,scrd` and floods the serial console. Return offline immediately instead:
      1. ACMTRM::waitForSEPEndpoint -> `mov w0, #0; ret` (immediate false, no 5s sleep/log)
      2. AppleCredentialManager::waitForSEPEndpointOutsideACMCommandGate -> jump straight
         to the silent kIOReturnOffline (0xe00002d7) return path once SEP is required.
    """
    acm = "com.apple.driver.AppleSEPCredentialManager"
    # 1. ACMTRM::waitForSEPEndpoint
    sva = fk.find_cstring(b"waitForSEPEndpoint\x00", acm)
    xrefs = fk.find_adrp_add_xrefs(sva, acm)
    if not xrefs:
        raise LookupError("Could not locate ACMTRM::waitForSEPEndpoint xref")
    fn_start = None
    for d in range(4, 0x300, 4):
        if fk.read_u32(xrefs[0] - d) == 0xD503237F:  # pacibsp
            fn_start = xrefs[0] - d
            break
    if fn_start is None:
        raise LookupError(f"Could not find pacibsp prologue for ACMTRM::waitForSEPEndpoint near {xrefs[0]:#x}")
    fk.patch_u32(
        "acm.wait_for_sep_fast_fail",
        fn_start,
        MOV_W0_0,
        expected_insn=0xD503237F,
        note="ACMTRM::waitForSEPEndpoint -> immediate false (no 5s wait/log)",
    )
    fk.patch_u32(
        "acm.wait_for_sep_fast_fail",
        fn_start + 4,
        RET,
        expected_insn=fk.read_u32(fn_start + 4),
        note="ACMTRM::waitForSEPEndpoint -> ret",
    )

    # 2. AppleCredentialManager::waitForSEPEndpointOutsideACMCommandGate
    # Anchor on `lsr x9, x26, #4; cmp x9, #0x753; b.hs <giveup>` (30000ms loop bound)
    te = fk.entries[acm].segments["__TEXT_EXEC"]
    b_giveup_va = None
    for off in range(0, te.filesize - 12, 4):
        va = te.vmaddr + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        # cmp x9, #0x753 == 0xF11D4D3F; b.hs == 0x54000002 mask 0xFF00001F
        if w1 == 0xF11D4D3F and (w2 & 0xFF00001F) == 0x54000002:
            b_giveup_va = va + 8
            imm19 = (w2 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            giveup_va = b_giveup_va + imm19 * 4
            break
    if b_giveup_va is None:
        raise LookupError("Could not locate 30000ms cmp/b.hs in waitForSEPEndpointOutsideACMCommandGate")
    # Convert `b.hs giveup_va` -> unconditional `b giveup_va`
    b_delta = (giveup_va - b_giveup_va) // 4
    b_insn = 0x14000000 | (b_delta & 0x03FFFFFF)
    fk.patch_u32(
        "acm.outside_gate_fast_offline",
        b_giveup_va,
        b_insn,
        expected_insn=fk.read_u32(b_giveup_va),
        note=f"Skip 30s SEP wait loop -> b {giveup_va:#x} (kIOReturnOffline immediately)",
    )
    # Also silence the "giving up" log at giveup_va+0x0c (`b.hi <epilogue>` -> unconditional `b <epilogue>`)
    w_log_br = fk.read_u32(giveup_va + 0x0C)
    if (w_log_br & 0xFF00001F) == 0x54000008:  # b.hi
        imm19 = (w_log_br >> 5) & 0x7FFFF
        if imm19 & (1 << 18):
            imm19 -= 1 << 19
        epilogue_va = (giveup_va + 0x0C) + imm19 * 4
        ep_delta = (epilogue_va - (giveup_va + 0x0C)) // 4
        fk.patch_u32(
            "acm.outside_gate_quiet",
            giveup_va + 0x0C,
            0x14000000 | (ep_delta & 0x03FFFFFF),
            expected_insn=w_log_br,
            note=f"Skip ACM 'giving up' console spam -> b {epilogue_va:#x}",
        )

    # 3. AppleCredentialManagerUserClient::extPerformCommand: skip 7x150ms DEVICE OFFLINE retry loop
    off_sva = fk.find_cstring(b"DEVICE OFFLINE", acm)
    off_xrefs = fk.find_adrp_add_xrefs(off_sva, acm)
    if off_xrefs:
        xr = off_xrefs[0]
        # Scan forward up to +0x60 for `cmp w9, #0x271; b.lo <retry>` (`7109c53f` / `54....3`)
        for d in range(4, 0x60, 4):
            w_cmp = fk.read_u32(xr + d)
            w_blo = fk.read_u32(xr + d + 4)
            if w_cmp == 0x7109C53F and (w_blo & 0xFF00001F) == 0x54000003:
                fk.patch_u32(
                    "acm.ext_perform_no_retry",
                    xr + d + 4,
                    NOP,
                    expected_insn=w_blo,
                    note="Skip 7x150ms ACM extPerformCommand DEVICE OFFLINE retry loop",
                )
                break


def patch_bsd_allow_chroot(fk: FilesetKernel, sc_map: dict[int, int]) -> None:
    """Bypass the iOS/iPadOS-only com.apple.private.vfs.chroot entitlement gate in sys_chroot.

    macOS OpenSSH (`sshd-auth`) calls chroot("/var/empty") as root without that iOS
    private entitlement. Root UID (suser) is still enforced before this check.
    """
    chroot_va = sc_map[61]
    ent_va = fk.find_cstring(b"com.apple.private.vfs.chroot\x00", "com.apple.kernel")
    for off in range(0, 0x140, 4):
        va = chroot_va + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        w3 = fk.read_u32(va + 12)
        # adrp x1, ...; add x1, x1, #imm; bl IOTaskHasEntitlement; cbz w0, <eperm>
        if (w0 & 0x9F00001F) != 0x90000001:
            continue
        if (w1 & 0xFFC003FF) != 0x91000021:
            continue
        immlo = (w0 >> 29) & 3
        immhi = (w0 >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        page = (va & ~0xFFF) + (imm << 12)
        add_imm = (w1 >> 10) & 0xFFF
        if page + add_imm != ent_va:
            continue
        if (w2 & 0xFC000000) != 0x94000000:  # bl
            continue
        if (w3 & 0xFF00001F) != 0x34000000:  # cbz w0, ...
            continue
        fk.patch_u32(
            "bsd.allow_chroot",
            va + 12,
            NOP,
            expected_insn=w3,
            note="Bypass iOS-only com.apple.private.vfs.chroot entitlement check in sys_chroot",
        )
        return
    raise LookupError(f"Could not locate com.apple.private.vfs.chroot cbz in sys_chroot @ {chroot_va:#x}")


def patch_cs_preserve_cms_blob(fk: FilesetKernel) -> None:
    """Keep the full CS_SuperBlob (including CMS signature) in PPL unlock_unneeded_blobs.

    iOS/iPadOS PPL (`pmap_cs_cd_entry_unlock_unneeded_blobs`, PPL call 0x53)
    shrinks validated in-kernel CS_SuperBlobs in-place, rewriting length/count
    and zeroing/freeing CSSLOT_SIGNATURESLOT (0x10000, CMS signature) and
    CSSLOT_ENTITLEMENTS (0x5) to save wired kernel memory, then sets
    `cd_entry->ce_unlocked` (+0x2e0) = 1.

    macOS `XPCSupport` (`xpc_support_check_token`, used by `authd` to verify
    `SecurityAgent` and `authorizationhost`) calls `SecCodeCopyGuestWithAttributes`
    with `kSecGuestAttributeDynamicCode = true`, which reads the in-kernel blob
    via `csops_audittoken(CS_OPS_BLOB=10)` and validates its CMS signature against
    `anchor apple` — failing with -67062 (`errSecCSUnsigned`) if CMS was stripped.

    We CANNOT skip the whole PPL call because `pmap_cs_associate` requires
    `cd_entry->ce_unlocked == 1`. Instead, inside PPL handler 0x53:
      1. After the verified & !ce_unlocked checks, branch directly to the
         `freed_addr = 0; freed_size = 0` zero-reclaim copyout path (leaving
         `cd_entry->blob_size` and all backing pages untouched).
      2. After writing `*freed_addr = 0; *freed_size = 0`, branch past the
         in-place SuperBlob header rewrite & bzero straight to `ce_unlocked = 1`,
         lock release, and `return 0`.
    """
    str_va = fk.find_cstring(
        b"PMAP_CS: attempted to unlock a code directory which has already unlocked unneeded code signature blobs @%s:%d\x00",
        "com.apple.kernel",
    )
    # Scan com.apple.kernel.__PPLTEXT for the unique adrp+add xref to str_va
    ppl_seg = fk.entries["com.apple.kernel"].segments["__PPLTEXT"]
    xrefs: list[int] = []
    for off in range(0, ppl_seg.filesize - 4, 4):
        va = ppl_seg.vmaddr + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        if (w0 & 0x9F000000) != 0x90000000:  # adrp
            continue
        rd = w0 & 0x1F
        if (w1 & 0xFFC00000) != 0x91000000:  # add imm12
            continue
        if ((w1 >> 5) & 0x1F) != rd:
            continue
        immlo = (w0 >> 29) & 3
        immhi = (w0 >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        page = (va & ~0xFFF) + (imm << 12)
        if page + ((w1 >> 10) & 0xFFF) == str_va:
            xrefs.append(va)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 __PPLTEXT xref to PMAP_CS unlock_unneeded_blobs panic, found {len(xrefs)}")
    xr = xrefs[0]

    # Walk backward from xref to function prologue `pacibsp` (0xD503237F)
    fn_va = None
    for d in range(4, 0x600, 4):
        cand = xr - d
        if fk.read_u32(cand) == 0xD503237F:
            fn_va = cand
            break
    if fn_va is None:
        raise LookupError(f"Could not locate pacibsp prologue before PPL xref @ {xr:#x}")

    # Locate the guard sequence: `ldrb w8, [x19, #imm]; tbnz w8, #0, <panic>` followed by `ldr x20, [x19, #0x28]`
    guard_next_va = None
    unlocked_off = None
    for off in range(0x28, 0x60, 4):
        va = fn_va + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        # ldrb w8, [x19, #imm]: 0x39400268 | (imm << 10)
        # tbnz w8, #0, ...:     0x37000008 (mask 0xFFF8001F)
        # ldr x20, [x19, #imm]: 0xF9400274 (mask 0xFFC003FF)
        if (w0 & 0xFFC003FF) == 0x39400268 and (w1 & 0xFFF8001F) == 0x37000008 and (w2 & 0xFFC003FF) == 0xF9400274:
            unlocked_off = (w0 >> 10) & 0xFFF
            guard_next_va = va + 8
            break
    if guard_next_va is None or unlocked_off is None:
        raise LookupError(f"Could not locate ce_unlocked guard in PPL handler @ {fn_va:#x}")

    # Locate zero-reclaim block: `mov x24, #0` (0xD2800018); `mov x23, #0` (0xD2800017); `b <copyout>`
    zero_reclaim_va = None
    copyout_va = None
    for off in range(0x200, 0x380, 4):
        va = fn_va + off
        if fk.read_u32(va) == 0xD2800018 and fk.read_u32(va + 4) == 0xD2800017:
            wb = fk.read_u32(va + 8)
            if (wb & 0xFC000000) == 0x14000000:
                imm26 = wb & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                zero_reclaim_va = va
                copyout_va = va + 8 + (imm26 << 2)
                break
    if zero_reclaim_va is None or copyout_va is None:
        raise LookupError(f"Could not locate zero-reclaim block in PPL handler @ {fn_va:#x}")

    # Locate post-copyout SuperBlob rewrite start (`ldrb w8, [x19, #0x20]; tbz w8, #0, ...`)
    # and finalize block (`mov w23, #0` (0x52800017); `mov w8, #1` (0x52800028); `strb w8, [x19, #unlocked_off]`)
    rewrite_va = None
    finalize_va = None
    want_strb = 0x39000268 | (unlocked_off << 10)
    for off in range(0, 0x100, 4):
        va = copyout_va + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        if rewrite_va is None and (w0 & 0xFFC003FF) == 0x39400268 and (w1 & 0xFFF8001F) == 0x36000008:
            rewrite_va = va
        if w0 == 0x52800017 and w1 == 0x52800028 and w2 == want_strb:
            finalize_va = va
            break
    if rewrite_va is None or finalize_va is None or rewrite_va >= finalize_va:
        raise LookupError(f"Could not locate SuperBlob rewrite/finalize sites after copyout @ {copyout_va:#x}")

    b1 = 0x14000000 | (((zero_reclaim_va - guard_next_va) >> 2) & 0x03FFFFFF)
    b2 = 0x14000000 | (((finalize_va - rewrite_va) >> 2) & 0x03FFFFFF)
    fk.patch_u32(
        "ppl.cs_preserve_cms_no_shrink",
        guard_next_va,
        b1,
        expected_insn=fk.read_u32(guard_next_va),
        note=f"Skip PPL CS_SuperBlob page shrink -> zero-reclaim copyout ({zero_reclaim_va:#x})",
    )
    fk.patch_u32(
        "ppl.cs_preserve_cms_no_strip",
        rewrite_va,
        b2,
        expected_insn=fk.read_u32(rewrite_va),
        note=f"Skip PPL CS_SuperBlob CMS header strip/bzero -> set ce_unlocked=1 ({finalize_va:#x})",
    )

    # Part 2: Skip ubc_cs_blob_add's iOS SuperBlob repacking so CSSLOT_REQUIREMENTS (slot 2)
    # is preserved verbatim alongside CodeDirectory, Entitlements, and CMS Signature.
    # Without slot 2, macOS ProcessDynamicCode::validateComponent(2) throws -67061
    # (errSecCSSignatureFailed) whenever CodeDirectory hashes an internal requirements blob.
    te = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    repack_start = None
    post_repack = None
    for off in range(0, te.filesize - 0x20, 4):
        va = te.vmaddr + off
        # Anchor: `ldr x25, [sp, #0x160]; cbz x25, ...; str w22, [sp, #0x34]; ldr w8, [x25, #4]; rev w8, w8`
        if (
            fk.read_u32(va) == 0xF940B3F9
            and (fk.read_u32(va + 4) & 0xFF00001F) == 0xB4000019
            and fk.read_u32(va + 8) == 0xB90037F6
            and fk.read_u32(va + 12) == 0xB9400728
            and fk.read_u32(va + 16) == 0x5AC00908
        ):
            # Find `ldr w19, [x29, #0x10]; ldrb w26, [x29, #0x20]` ... `mov w8, #1; str w8, [sp, #0x188]`
            for d in range(0x600, 0xA00, 4):
                p = va + d
                if (
                    fk.read_u32(p) == 0xB94013B3
                    and fk.read_u32(p + 4) == 0x394083BA
                    and fk.read_u32(p + 0x1C) == 0x52800028
                    and fk.read_u32(p + 0x20) == 0xB9018BE8
                ):
                    repack_start = va + 12
                    post_repack = p + 0x24
                    break
            if repack_start is not None:
                break
    if repack_start is None or post_repack is None:
        raise LookupError("Could not locate ubc_cs_blob_add SuperBlob repack block")

    # Preserve the 4 stack spills + 2 frame loads, round csb_mem_size (>0x1ff8) to 16KB
    # page alignment (matching ubc_cs_blob_allocate & PPL region lockdown), set csb_reclaimable=1,
    # and branch directly past the iOS SuperBlob repack block.
    skip_insns = [
        0xF9001FF5,  # +00: str x21, [sp, #0x38]
        0xB90033F8,  # +04: str w24, [sp, #0x30]
        0xA9025FFA,  # +08: stp x26, x23, [sp, #0x20]
        0xB94013B3,  # +0c: ldr w19, [x29, #0x10]
        0x394083BA,  # +10: ldrb w26, [x29, #0x20]
        0xF9407BE8,  # +14: ldr x8, [sp, #0xf0] (csb_mem_size)
        0x5283FF09,  # +18: mov w9, #0x1ff8
        0xEB09011F,  # +1c: cmp x8, x9
        0x540000A9,  # +20: b.ls +20 (+0x34)
        0x5287FFE9,  # +24: mov w9, #0x3fff
        0x8B090108,  # +28: add x8, x8, x9
        0x9272C508,  # +2c: and x8, x8, #0xffffffffffffc000
        0xF9007BE8,  # +30: str x8, [sp, #0xf0]
        0x52800028,  # +34: mov w8, #1
        0xB9018BE8,  # +38: str w8, [sp, #0x188] (csb_reclaimable = 1)
        0x14000000 | (((post_repack - (repack_start + 0x3C)) >> 2) & 0x03FFFFFF),  # +3c: b post_repack
    ]
    for i, insn in enumerate(skip_insns):
        fk.patch_u32(
            f"bsd.cs_keep_verbatim_superblob_{i}",
            repack_start + i * 4,
            insn,
            expected_insn=fk.read_u32(repack_start + i * 4),
            note=f"Skip iOS SuperBlob repack in ubc_cs_blob_add -> {post_repack:#x} (preserves CSSLOT_REQUIREMENTS)",
        )


def _decode_cond_b_target(va: int, insn: int) -> int:
    """Decode B.cond / CBZ / CBNZ 19-bit signed PC-relative branch target."""
    imm19 = (insn >> 5) & 0x7FFFF
    if imm19 & (1 << 18):
        imm19 -= 1 << 19
    return va + (imm19 << 2)


def _decode_b_target(va: int, insn: int) -> int:
    """Decode B / BL 26-bit signed PC-relative branch target."""
    imm26 = insn & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    return va + (imm26 << 2)


def _find_exec_handle_port_actions(fk: FilesetKernel, posix_spawn_va: int) -> dict[str, int]:
    """Locate exec_handle_port_actions Loop 1 & Loop 2 PSPA_AU_SESSION (2) rejection sites."""
    seen: set[int] = set()
    for off in range(0, 0x2200, 4):
        va = posix_spawn_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) != 0x94000000:
            continue
        fn_va = _decode_b_target(va, w)
        if fn_va in seen:
            continue
        seen.add(fn_va)
        try:
            if fk.read_u32(fn_va) != 0xD503237F:  # pacibsp
                continue
        except KeyError:
            continue
        # Search fn_va..+0x380 for Loop 1 (w12) & Loop 2 (w8) switch pattern:
        #   cmp wR, #3; b.gt ...; cbz wR, ...; cmp wR, #1; b.eq ...; cmp wR, #3; b.ne err
        val_site = None
        app_site = None
        for foff in range(0, 0x360, 4):
            cur = fn_va + foff
            w0 = fk.read_u32(cur)
            w1 = fk.read_u32(cur + 4)
            w2 = fk.read_u32(cur + 8)
            w3 = fk.read_u32(cur + 12)
            w4 = fk.read_u32(cur + 16)
            w5 = fk.read_u32(cur + 20)
            w6 = fk.read_u32(cur + 24)
            # Loop 1: w12 (cmp w12, #3 = 0x71000D9F; cmp w12, #1 = 0x7100059F; cbz w12 = 0x34...c)
            if (
                val_site is None
                and w0 == 0x71000D9F
                and (w1 & 0xFF00001F) == 0x5400000C  # b.gt
                and (w2 & 0xFF00001F) == 0x3400000C  # cbz w12
                and w3 == 0x7100059F
                and (w4 & 0xFF00001F) == 0x54000000  # b.eq
                and w5 == 0x71000D9F
                and (w6 & 0xFF00001F) == 0x54000001  # b.ne
            ):
                val_site = {
                    "val_cmp_va": cur + 20,
                    "val_3_va": cur + 28,
                    "val_next_va": _decode_cond_b_target(cur + 8, w2),
                    "val_err_va": _decode_cond_b_target(cur + 24, w6),
                }
            # Loop 2: w8 (cmp w8, #3 = 0x71000D1F; cmp w8, #1 = 0x7100051F; cbz w8 = 0x34...8)
            if (
                app_site is None
                and w0 == 0x71000D1F
                and (w1 & 0xFF00001F) == 0x5400000C  # b.gt
                and (w2 & 0xFF00001F) == 0x34000008  # cbz w8
                and w3 == 0x7100051F
                and (w4 & 0xFF00001F) == 0x54000000  # b.eq
                and w5 == 0x71000D1F
                and (w6 & 0xFF00001F) == 0x54000001  # b.ne
            ):
                # Find unconditional `b app_next` at end of case 3 (within +28..+56 bytes)
                app_next_va = None
                for k in range(28, 60, 4):
                    wk = fk.read_u32(cur + k)
                    if (wk & 0xFC000000) == 0x14000000:
                        app_next_va = _decode_b_target(cur + k, wk)
                        break
                if app_next_va is not None:
                    app_site = {
                        "app_cmp_va": cur + 20,
                        "app_3_va": cur + 28,
                        "app_next_va": app_next_va,
                        "app_err_va": _decode_cond_b_target(cur + 24, w6),
                    }
        if val_site and app_site:
            return {**val_site, **app_site}
    raise LookupError(f"Could not locate exec_handle_port_actions from posix_spawn ({posix_spawn_va:#x})")


def patch_multitouch_hid_plugin(
    fk: FilesetKernel,
    display_uuid: str = "3392590C-5638-DAF1-9E60-A5D6D0203E8F",
) -> None:
    """Bind AppleMultitouchHIDService (0x0D,0x04) to macOS MultitouchHID.plugin.

    macOS 27.3 ships the 649 KB MultitouchHID.plugin binary inside the dyld shared cache
    at AppleMultitouchDriver.kext/Contents/PlugIns/MultitouchHID.plugin (its on-disk
    Contents/MacOS directory is empty only because of DSC extraction). Unlike
    HSTouchHIDService.plugin — which drops report ID 0x76 (MTParse_PrecisePathPayload)
    used by iPad Pro K1F19,7 — MultitouchHID.plugin's MTSimpleEmbeddedHIDManager handles
    parser-type=1 via MultitouchSupport.framework, which natively parses 0x75/0x76/0x77.

    Compacts whitespace inside the 0x0D,0x04 personality in-place (preserving exact
    PRELINK_INFO length) to also attach `displayUUID`, `DisplayIntegrated`, and `Built-In`
    so SkyLight's handle_digitizer_added binds the digitizer to the internal display.
    Leaves the stylus subdevice (0x0D,0x20 / firefly) untouched for now so it cannot
    compete for the main display digitizer slot.
    """
    import re as _re

    tag = b"<key>AppleMultitouchHIDService (0x0D,0x04)</key>"
    pos = fk.buf.find(tag)
    if pos < 0:
        raise LookupError("Could not locate AppleMultitouchHIDService (0x0D,0x04) in PRELINK_INFO")
    dict_s = fk.buf.find(b"<dict>", pos, pos + 128)
    if dict_s < 0:
        raise LookupError("Could not locate opening <dict> for AppleMultitouchHIDService (0x0D,0x04)")
    # Walk nested <dict>/<\/dict> tags to find the exact end of this personality dict
    depth = 0
    dict_e = -1
    for m in _re.finditer(rb"</?dict>", fk.buf[dict_s : dict_s + 2048]):
        depth += 1 if m.group(0) == b"<dict>" else -1
        if depth == 0:
            dict_e = dict_s + m.end()
            break
    if dict_e < 0:
        raise LookupError("Could not locate closing </dict> for AppleMultitouchHIDService (0x0D,0x04)")

    orig = bytes(fk.buf[pos:dict_e])
    uuid_b = display_uuid.encode("ascii")
    compact = _re.sub(rb">\s+<", b"><", orig)

    old_plugin_block = _re.search(
        rb"<key>IOCFPlugInTypes</key><dict><key>0516B563-B15B-11DA-96EB-0014519758EF</key>"
        rb"<string>AppleMultitouchSPI\.kext/PlugIns/MultitouchHID\.plugin</string></dict>",
        compact,
    )
    if not old_plugin_block:
        raise LookupError("Could not locate IOCFPlugInTypes in AppleMultitouchHIDService (0x0D,0x04)")

    new_plugin_block = (
        b"<key>Built-In</key><true/>"
        b"<key>DisplayIntegrated</key><true/>"
        b"<key>IOCFPlugInTypes</key><dict><key>0516B563-B15B-11DA-96EB-0014519758EF</key>"
        b"<string>AppleMultitouchDriver.kext/Contents/PlugIns/MultitouchHID.plugin</string></dict>"
        b"<key>displayUUID</key><string>" + uuid_b + b"</string>"
    )
    repl_core = compact[: old_plugin_block.start()] + new_plugin_block + compact[old_plugin_block.end() :]
    if len(repl_core) > len(orig):
        raise RuntimeError(
            f"Replacement 0x0D,0x04 personality ({len(repl_core)}B) exceeds original ({len(orig)}B)"
        )
    repl = repl_core + b" " * (len(orig) - len(repl_core))
    fk.patch_bytes(
        "iokit.multitouch_hid_plugin",
        fk.off_to_va(pos),
        repl,
        expected=orig,
        note="Route 0x0D,0x04 touchscreen to MultitouchHID.plugin with displayUUID & DisplayIntegrated",
    )


def patch_display_iomfbuuid(fk: FilesetKernel, display_uuid: str = "3392590C-5638-DAF1-9E60-A5D6D0203E8F") -> None:
    """Publish IOMFBUUID on the internal disp0 AppleCLCD personality in PRELINK_INFO.

    Internal iPad panels lack an EDID, so iPadOS IOMobileFramebuffer leaves `IOMFBUUID`
    unset on AppleCLCD. macOS 27.3's HSTouchHIDService follows `service-display` from
    `multi-touch@0` to `disp0` and calls `IORegistryEntrySearchCFProperty(..., "IOMFBUUID")`;
    without it, SkyLight's `handle_digitizer_added` logs "no usable displayUUID property"
    and drops the touchscreen digitizer. Splits `disp0` (with `IOMFBUUID`) from `dispext0`
    (without `IOMFBUUID`) so external displays never collide, reclaiming the unused
    Xcode `DTCompiler..DTXcodeBuild` block in-place to preserve PRELINK_INFO length.
    """
    import re as _re

    m = _re.search(rb"<string>(com\.apple\.driver\.AppleMobileDispH\w+)</string>", fk.buf)
    if not m:
        raise LookupError("Could not locate AppleMobileDispH* bundle ID in PRELINK_INFO")
    bid = m.group(1)
    dt_s = fk.buf.find(b"<key>DTCompiler</key>", m.start(), m.start() + 1200)
    io_s = fk.buf.find(b"<key>IOKitPersonalities</key>", m.start(), m.start() + 2000)
    end_s = fk.buf.find(b"<key>MinimumOSVersion</key>", io_s, io_s + 2000) if io_s >= 0 else -1
    if dt_s < 0 or io_s < 0 or end_s < 0:
        raise LookupError(f"Could not locate IOKitPersonalities span for {bid.decode()}")
    orig_io = bytes(fk.buf[io_s:end_s])
    disp0_m = _re.search(rb"<string>(disp0,[^<]+)</string>", orig_io)
    dispext_m = _re.search(rb"<string>(dispext0,[^<]+)</string>", orig_io)
    if not disp0_m or not dispext_m:
        raise LookupError(f"Could not locate disp0/dispext0 IONameMatch in {bid.decode()}")
    disp0 = disp0_m.group(1)
    dispext = dispext_m.group(1)
    uuid_b = display_uuid.encode("ascii")

    split_xml = (
        b"<key>IOKitPersonalities</key><dict>"
        b"<key>AppleADBE0-8970X</key><dict>"
        b"<key>BacklightMatching</key><dict><key>IOPropertyMatch</key><dict><key>backlight-control</key><true/></dict></dict>"
        b"<key>CFBundleIdentifier</key><string>" + bid + b"</string>"
        b"<key>IOClass</key><string>AppleCLCD</string>"
        b"<key>IOMFBUUID</key><string>" + uuid_b + b"</string>"
        b"<key>IONameMatch</key><string>" + disp0 + b"</string>"
        b"<key>IOPersonalityPublisher</key><string>" + bid + b"</string>"
        b"<key>IOProviderClass</key><string>AppleARMIODevice</string>"
        b"</dict>"
        b"<key>AppleADBE0-ext</key><dict>"
        b"<key>CFBundleIdentifier</key><string>" + bid + b"</string>"
        b"<key>IOClass</key><string>AppleCLCD</string>"
        b"<key>IONameMatch</key><string>" + dispext + b"</string>"
        b"<key>IOPersonalityPublisher</key><string>" + bid + b"</string>"
        b"<key>IOProviderClass</key><string>AppleARMIODevice</string>"
        b"</dict></dict>\n"
    )
    orig_span = bytes(fk.buf[dt_s:end_s])
    if len(split_xml) > len(orig_span):
        raise RuntimeError(f"Split {bid.decode()} personality ({len(split_xml)}B) exceeds DT..MinimumOS span ({len(orig_span)}B)")
    repl = split_xml + b" " * (len(orig_span) - len(split_xml))
    fk.patch_bytes(
        "iokit.display_iomfbuuid",
        fk.off_to_va(dt_s),
        repl,
        expected=orig_span,
        note=f"Set IOMFBUUID={display_uuid} on {disp0.decode()} (split from {dispext.decode()})",
    )


def patch_m68_buttons_consumer(fk: FilesetKernel) -> None:
    """Advertise Consumer Control (0x0C) usage page on AppleM68Buttons.

    iPadOS AppleM68Buttons reports PrimaryUsagePage=0x0B (Telephony), so macOS HID
    event translation skips it for hardware volume up/down (0x0C/0xE9, 0x0C/0xEA) and
    power (0x0C/0x30) keys. Patches AppleM68Buttons::getPrimaryUsagePage (vtable PAC
    diversity 0x7ECA) to return 0x0C (Consumer Control).
    """
    entry = fk.entries.get("com.apple.driver.AppleM68Buttons")
    if entry is None:
        return
    text_exec = entry.segments.get("__TEXT_EXEC")
    data_const = entry.segments.get("__DATA_CONST")
    if text_exec is None or data_const is None:
        return

    tx_s, tx_e = text_exec.vmaddr, text_exec.vmaddr + text_exec.vmsize
    dc_s, dc_e = data_const.vmaddr, data_const.vmaddr + data_const.vmsize
    hits: list[int] = []
    for va in range(dc_s, dc_e, 8):
        q = fk.read_u64(va)
        if (q >> 63) == 1 and ((q >> 32) & 0xFFFF) == 0x7ECA:
            tva = fk.base_va + (q & 0x3FFFFFFF)
            if tx_s <= tva < tx_e:
                hits.append(tva)
    if len(hits) != 1:
        raise LookupError(f"Expected 1 AppleM68Buttons::getPrimaryUsagePage (div 0x7eca), found {len(hits)}")
    fn_va = hits[0]
    w0 = fk.read_u32(fn_va)
    if w0 == 0xD503245F:  # bti c
        ldr_va = fn_va + 4
    else:
        ldr_va = fn_va
    w_ldr = fk.read_u32(ldr_va)
    w_ret = fk.read_u32(ldr_va + 4)
    # ldr w0, [x0, #imm12*4] (top 10 bits 0b1011100101, Rn=0, Rt=0) followed by ret
    if (w_ldr & 0xFFC003FF) != 0xB9400000 or w_ret != RET:
        raise LookupError(
            f"Unexpected AppleM68Buttons::getPrimaryUsagePage at {fn_va:#x}: {w_ldr:#x} {w_ret:#x}"
        )
    fk.patch_u32(
        "iokit.m68_buttons_consumer_page",
        ldr_va,
        0x52800180,  # mov w0, #0xc
        expected_insn=w_ldr,
        note="Return HID Consumer Control usage page (0x0C) from AppleM68Buttons::getPrimaryUsagePage",
    )


def patch_audio_hide_aux_devices(fk: FilesetKernel) -> None:
    """Mark internal auxiliary AppleEmbeddedAudio personalities private for CoreAudio HAL.

    HALS_IOA2Manager skips IOAudio2Device nodes carrying `<key>is private</key><true/>`.
    Hides Loopback, debug, reference, and tap devices while keeping Speaker (CS35L91)
    and Hawking (mic) visible. Compacts whitespace in-place to preserve PRELINK_INFO size.
    """
    import re as _re

    aux_names = (
        b"AppleLoopbackAudio",
        b"AppleAOPMCALoopbackAudio",
        b"AppleMaggieDebugAudio",
        b"AppleReferenceAudio",
        b"AppleTapAudio",
        b"AppleVoiceAudio",
        b"AppleBasebandAudio",
        b"AppleActuatorAudio",
    )
    marker = b"<key>is private</key><true/>"
    patched = 0
    for name in aux_names:
        tag = b"<key>" + name + b"</key>"
        pos = fk.buf.find(tag)
        if pos < 0:
            continue
        end = fk.buf.find(b"</dict>", pos, pos + 1500)
        if end < 0:
            continue
        end += len(b"</dict>")
        orig = bytes(fk.buf[pos:end])
        if b"is private" in orig:
            continue
        compact = _re.sub(rb">\s+<", b"><", orig)
        if not compact.endswith(b"</dict>"):
            continue
        repl_core = compact[:-7] + marker + b"</dict>"
        if len(repl_core) > len(orig):
            continue
        repl = repl_core + b" " * (len(orig) - len(repl_core))
        fk.patch_bytes(
            f"iokit.audio_private_{name.decode().lower()}",
            fk.off_to_va(pos),
            repl,
            expected=orig,
            note=f"Hide auxiliary audio device {name.decode()} from CoreAudio HAL",
        )
        patched += 1
    if patched == 0:
        raise LookupError("Could not locate any auxiliary AppleEmbeddedAudio personalities in PRELINK_INFO")


def patch_nvram_block_mac_vars(fk: FilesetKernel) -> None:
    """Block macOS-only userspace daemon writes to iPad NVRAM common partition.

    Hooks IODTNVRAM::verifyPermission right after the gOFVariablesPerm lookup loop,
    promoting writes/deletes of default-permission Mac firmware variables to KernelOnly
    (0x04) so macOS daemons cannot exhaust the small NVRAM partition and prevent sleep
    ART (`com.apple.System.sep.art`) capture. Reads and kernel_task writes remain allowed.
    """
    sep_off = fk.buf.find(b"com.apple.System.sep.art\x00")
    if sep_off < 0:
        raise LookupError("Could not locate com.apple.System.sep.art string in kernelcache")
    sep_rel = fk.off_to_va(sep_off) - fk.base_va
    pat = struct.pack("<I", sep_rel & 0xFFFFFFFF)
    entry_off = -1
    search = fk.buf.find(pat)
    while search >= 0:
        if search % 8 == 0:
            q0 = struct.unpack_from("<Q", fk.buf, search)[0]
            if (q0 & 0xFFFFFFFF) == (sep_rel & 0xFFFFFFFF) and (q0 >> 51) != 0:
                q1 = struct.unpack_from("<Q", fk.buf, search + 8)[0]
                if q1 == 0x4:
                    entry_off = search
                    break
        search = fk.buf.find(pat, search + 4)
    if entry_off < 0:
        raise LookupError("Could not locate com.apple.System.sep.art entry in gOFVariablesPerm")

    # Walk backwards by 24-byte gOFVariablesPermEntry records to find the table start
    def _is_cstr_ptr(q: int) -> bool:
        if q == 0:
            return False
        rel = q & 0x3FFFFFFF
        if rel >= len(fk.buf):
            return False
        end = fk.buf.find(b"\x00", rel, rel + 128)
        if end <= rel:
            return False
        return all(0x20 <= b < 0x7F for b in fk.buf[rel:end])

    tbl_off = entry_off
    while tbl_off >= 24 and _is_cstr_ptr(struct.unpack_from("<Q", fk.buf, tbl_off - 24)[0]):
        tbl_off -= 24
    tbl_va = fk.off_to_va(tbl_off)

    xrefs = fk.find_adrp_add_xrefs(tbl_va)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to gOFVariablesPerm ({tbl_va:#x}), found {len(xrefs)}")
    xr = xrefs[0]
    hook_va = None
    for delta in range(0, 0x40, 4):
        va = xr + delta
        if fk.read_u32(va) == 0xF9400698 and fk.read_u32(va + 4) == 0xD538D080:
            # ldr x24, [x20, #8] ; mrs x0, tpidr_el1
            hook_va = va
            break
    if hook_va is None:
        raise LookupError(f"Could not locate ldr x24, [x20, #8] hook in IODTNVRAM::verifyPermission near {xr:#x}")

    cave_budget = 0x200
    cave_va = fk.allocate_exec_cave(cave_budget, align=16, near_va=hook_va)
    k_exec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    if not (k_exec.vmaddr <= cave_va and cave_va + cave_budget <= k_exec.vmaddr + k_exec.vmsize):
        raise RuntimeError(f"NVRAM filter cave {cave_va:#x} fell outside com.apple.kernel.__TEXT_EXEC")

    asm_src = Path(__file__).resolve().parent.parent / "kernel_caves" / "nvram_filter.S"
    code, syms, _ = compile_cave(
        asm_src,
        code_va=cave_va,
        data_va=0,
        externals={"nvram_perm_resume": hook_va + 4},
    )
    if len(code) > cave_budget:
        raise RuntimeError(f"NVRAM filter cave ({len(code):#x}) exceeds budget ({cave_budget:#x})")
    fk.patch_bytes(
        "nvram.mac_var_filter_cave",
        cave_va,
        code,
        expected=b"\x00" * len(code),
        note=f"Install IODTNVRAM Mac-var write filter cave ({len(code)} bytes)",
    )
    fk.patch_u32(
        "nvram.mac_var_filter_hook",
        hook_va,
        fk.encode_b(hook_va, syms["nvram_perm_filter"]),
        expected_insn=0xF9400698,
        note="Hook IODTNVRAM::verifyPermission to block Mac-only daemon writes",
    )


def patch_amfi_ce_linear_scan(fk: FilesetKernel) -> None:
    """Bypass CoreEntitlements accelerated index (CEBuildIndexForContext / CEQueryContext).

    On iPadOS 27.3 running macOS 27.3 userland, macOS system apps with 100+ entitlements
    (Dock, Finder, WindowServer, etc.) overflow CEBuildIndexForContext's index buffer,
    triggering a fatal `-fbounds-safety` trap (`brk #0x5519`) during `get-task-allow`
    lookups (e.g. `ps` / `sysctl` / `task_for_pid`).

    Patching:
      1) CEIndexSizeForContext: return `0x12` (not-accelerated/skip code that `pmap_cs`
         explicitly accepts as `KERN_SUCCESS` without allocating an index or requiring
         `CEContextIsAccelerated`).
      2) CEBuildIndexForContext: clear `ctx->index_ptr`/`index_count` and return `CE_OK (0)`
         for AMFI's direct caller.
      3) CEQueryContext: unconditionally branch to the built-in linear DER scan fallback
         (`cbz x22, linear_scan` -> `b linear_scan`), preserving exact entitlement semantics.
    """
    amfi_te = fk.entries["com.apple.driver.AppleMobileFileIntegrity"].segments["__TEXT_EXEC"]
    build_hook = None
    build_epilogue = None
    index_size_va = None
    query_cbz = None
    query_linear = None

    for off in range(0, amfi_te.filesize - 0x40, 4):
        va = amfi_te.vmaddr + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        w3 = fk.read_u32(va + 12)

        # CEQueryContext:
        #   ldr x22, [x0, #0x30]   (0xF9401816)
        #   cbz x22, linear_scan   (0xB4....16)
        #   ldr x8, [x20, #0x38]   (0xF9401E88)
        #   cbz x8, not_found      (0xB4....08)
        if (
            query_cbz is None
            and w0 == 0xF9401816
            and (w1 & 0xFF00001F) == 0xB4000016
            and w2 == 0xF9401E88
            and (w3 & 0xFF00001F) == 0xB4000008
        ):
            query_cbz = va + 4
            query_linear = _decode_cond_b_target(va + 4, w1)

        # CEBuildIndexForContext:
        #   str xzr, [sp, #0x38]   (0xF9001FFF)
        #   cbz x0, null_err       (0xB4....00)
        #   mov x19, x0            (0xAA0003F3)
        #   add x1, sp, #0x38      (0x9100E3E1)
        #   bl  CEIndexSizeForContext
        if (
            build_hook is None
            and w0 == 0xF9001FFF
            and (w1 & 0xFF00001F) == 0xB4000000
            and w2 == 0xAA0003F3
            and w3 == 0x9100E3E1
        ):
            # Find epilogue `mov x0, x22` (0xAA1603E0) preceded by `stp x20, x23, [x19, #0x30]` (0xA9035E74)
            for d in range(0x100, 0x220, 4):
                p = va + d
                if fk.read_u32(p) == 0xA9035E74 and fk.read_u32(p + 4) == 0xAA1603E0:
                    build_hook = va + 8  # right after `cbz x0, null_err`
                    build_epilogue = p + 4
                    bl_w = fk.read_u32(build_hook + 8)
                    if (bl_w & 0xFC000000) == 0x94000000:
                        index_size_va = _extract_bl_target(bl_w, build_hook + 8)
                    break

    if query_cbz is None or query_linear is None:
        raise LookupError("Could not locate CEQueryContext index check in AMFI")
    if build_hook is None or build_epilogue is None or index_size_va is None:
        raise LookupError("Could not locate CEBuildIndexForContext / CEIndexSizeForContext in AMFI")
    if fk.read_u32(index_size_va) != 0xD503245F or fk.read_u32(index_size_va + 8) != 0xD503237F:
        raise AssertionError(
            f"Unexpected CEIndexSizeForContext prologue at {index_size_va:#x}: "
            f"{fk.read_u32(index_size_va):#010x}, {fk.read_u32(index_size_va + 8):#010x}"
        )

    fk.patch_u32(
        "amfi.ce_index_size_skip",
        index_size_va + 8,
        0x52800240,  # mov w0, #0x12 (CEErrorNotSupported -> pmap_cs cleanly skips acceleration)
        expected_insn=0xD503237F,  # pacibsp
        note="Return 0x12 from CEIndexSizeForContext so pmap_cs skips index acceleration",
    )
    fk.patch_u32(
        "amfi.ce_index_size_ret",
        index_size_va + 12,
        0xD65F03C0,  # ret
        expected_insn=fk.read_u32(index_size_va + 12),
        note="Return cleanly from CEIndexSizeForContext",
    )
    fk.patch_u32(
        "amfi.ce_query_linear_scan",
        query_cbz,
        fk.encode_b(query_cbz, query_linear),
        expected_insn=fk.read_u32(query_cbz),
        note=f"Use linear DER scan in CEQueryContext -> {query_linear:#x}",
    )
    # At build_hook (x0 != NULL): stp xzr, xzr, [x0, #0x30]; mov w22, #0; b build_epilogue
    fk.patch_u32(
        "amfi.ce_build_index_zero",
        build_hook,
        0xA9037C1F,  # stp xzr, xzr, [x0, #0x30]
        expected_insn=0xAA0003F3,  # mov x19, x0
        note="Clear CEQueryContext index_ptr/index_count in CEBuildIndexForContext",
    )
    fk.patch_u32(
        "amfi.ce_build_index_ok",
        build_hook + 4,
        0x52800016,  # mov w22, #0
        expected_insn=0x9100E3E1,  # add x1, sp, #0x38
        note="Set CE_OK (0) in CEBuildIndexForContext",
    )
    fk.patch_u32(
        "amfi.ce_build_index_ret",
        build_hook + 8,
        fk.encode_b(build_hook + 8, build_epilogue),
        expected_insn=fk.read_u32(build_hook + 8),
        note=f"Skip CE acceleration index allocation -> {build_epilogue:#x}",
    )


def patch_bsd_work_interval_allow(fk: FilesetKernel, sc_map: dict[int, int]) -> None:
    """Allow CoreAudio & WindowServer work_interval_ctl (#499) creation on iPadOS kernel.

    iPadOS `sys_work_interval_ctl` rejects macOS `coreaudiod` (_coreaudiod) and
    `WindowServer` (_windowserver) work-interval / os_workgroup creation in two places:
      1) `priv_check_cred(cred, PRIV_WORK_INTERVAL (0x3f0), 0)` -> EPERM
      2) `WORK_INTERVAL_FLAG_JOINABLE` type check requiring `0x30000000` (CA_CLIENT),
         rejecting `WORK_INTERVAL_TYPE_COREAUDIO (0x20000000)` -> EINVAL (causes
         `afplay` Error 89: "Workgroup is not allocated when it should be").
    """
    wi_va = sc_map.get(499)
    if wi_va is None:
        raise LookupError("sys_work_interval_ctl (#499) not found in sysent")

    priv_cbnz = None
    join_bne = None
    for off in range(0, 0x520, 4):
        va = wi_va + off
        w0 = fk.read_u32(va)
        # 1) mov w1, #0x3f0 (0x52807E01); mov w2, #0 (0x52800002); bl priv_check_cred; cbnz w0, fail
        if (
            priv_cbnz is None
            and w0 == 0x52807E01
            and fk.read_u32(va + 4) == 0x52800002
            and (fk.read_u32(va + 8) & 0xFC000000) == 0x94000000
            and (fk.read_u32(va + 12) & 0xFF00001F) == 0x35000000
        ):
            priv_cbnz = va + 12

        # 2) tbz w8, #1, ... -> ... mov w9, #0x30000000 (0x52A60009); cmp w20, w9 (0x6B09029F); b.ne fail
        if (
            join_bne is None
            and w0 == 0x52A60009
            and fk.read_u32(va + 4) == 0x6B09029F
            and (fk.read_u32(va + 8) & 0xFF00001F) == 0x54000001
        ):
            join_bne = va + 8

    if priv_cbnz is None:
        raise LookupError("Could not locate PRIV_WORK_INTERVAL check in sys_work_interval_ctl")
    if join_bne is None:
        raise LookupError("Could not locate JOINABLE type check in sys_work_interval_ctl")

    fk.patch_u32(
        "bsd.work_interval_priv_allow",
        priv_cbnz,
        NOP,
        expected_insn=fk.read_u32(priv_cbnz),
        note="Allow non-entitled macOS daemons (coreaudiod/WindowServer) to create work intervals",
    )
    fk.patch_u32(
        "bsd.work_interval_joinable_allow",
        join_bne,
        NOP,
        expected_insn=fk.read_u32(join_bne),
        note="Allow joinable CoreAudio workgroups (WORK_INTERVAL_TYPE_COREAUDIO) in sys_work_interval_ctl",
    )


def _find_current_proc_helpers(fk: FilesetKernel) -> dict[str, int]:
    """Locate get_threadtask and get_bsdtask_info from gethostuuid's entitlement preamble."""
    hw_va = fk.find_cstring(b"hw.uuid\x00", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(hw_va, "com.apple.kernel")
    if not xrefs:
        raise LookupError("Could not locate hw.uuid xref for get_threadtask/get_bsdtask_info")
    base = xrefs[0]
    tt_va = None
    kt_ptr_va = None
    bt_va = None
    for off in range(-0x60, 0, 4):
        va = base + off
        w = fk.read_u32(va)
        if tt_va is None and (w & 0xFFFFFFE0) == 0xD538D080:  # mrs x*, tpidr_el1
            w1 = fk.read_u32(va + 4)
            if (w1 & 0xFC000000) == 0x94000000:
                imm26 = w1 & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                tt_va = (va + 4) + (imm26 << 2)
        elif tt_va is not None and kt_ptr_va is None and (w & 0x9F000000) == 0x90000000:
            # adrp x8, kernel_task@PAGE ; ldr x8, [x8, #off] ; cmp x0, x8
            w1 = fk.read_u32(va + 4)
            w2 = fk.read_u32(va + 8)
            rd = w & 0x1F
            if (w1 & 0xFFC00000) == 0xF9400000 and ((w1 >> 5) & 0x1F) == rd and (w2 & 0xFFE0FC1F) == 0xEB00001F:
                immhi = (w >> 5) & 0x7FFFF
                immlo = (w >> 29) & 0x3
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (va & ~0xFFF) + (imm << 12)
                kt_ptr_va = page + (((w1 >> 10) & 0xFFF) << 3)
        elif tt_va is not None and bt_va is None and (w & 0xFC000000) == 0x94000000:
            # First bl after kernel_task b.eq check is get_bsdtask_info(task)
            prev = fk.read_u32(va - 4)
            nxt = fk.read_u32(va + 4)
            if (prev & 0xFF00001F) == 0x54000000 and (nxt & 0xFF00001F) == 0xB4000000:
                imm26 = w & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                bt_va = va + (imm26 << 2)
    if tt_va is None or kt_ptr_va is None or bt_va is None:
        raise LookupError(f"Could not resolve get_threadtask ({tt_va}) / kernel_task ({kt_ptr_va}) / get_bsdtask_info ({bt_va})")
    return {"get_threadtask_va": tt_va, "kernel_task_ptr_va": kt_ptr_va, "get_bsdtask_info_va": bt_va}


def _find_aks_session_persona_site(fk: FilesetKernel) -> tuple[int, int, int] | None:
    """Locate AppleSEPKeyStore's session keybag (-3) persona_id resolver via 'unexpected session'."""
    try:
        s_va = fk.find_cstring(b"unexpected session", "com.apple.driver.AppleSEPKeyStore")
    except LookupError:
        return None
    xrefs = fk.find_adrp_add_xrefs(s_va, "com.apple.driver.AppleSEPKeyStore")
    if not xrefs:
        return None
    xr = xrefs[0]
    for off in range(-0x140, -0x40, 4):
        va = xr + off
        w_bl = fk.read_u32(va)
        w_mov = fk.read_u32(va + 4)
        w_sub = fk.read_u32(va + 8)
        # bl persona_id ; mov xR, x0 (orr xR, xzr, x0 = 0xAA0003E0|R) ; sub w*, w0, #0xa (0x51002800)
        if (
            (w_bl & 0xFC000000) == 0x94000000
            and (w_mov & 0xFFFFFFE0) == 0xAA0003E0
            and (w_sub & 0xFFFFFFE0) == 0x51002800
        ):
            reg_r = w_mov & 0x1F
            # Find b.hi (cond=8 -> 0x54000008) followed within 12 bytes by mov w0, #0 ; neg w*, wR
            for d in range(12, 36, 4):
                wb = fk.read_u32(va + d)
                if (wb & 0xFF00001F) == 0x54000008:
                    wn = fk.read_u32(va + d + 8)
                    # neg wD, wR == sub wD, wzr, wR == 0x4B0003E0 | (R << 16) | D
                    if (wn & 0xFFFFFFE0) == (0x4B0003E0 | (reg_r << 16)):
                        return (va, va + d, reg_r)
    return None


def patch_task_role_allow(fk: FilesetKernel) -> None:
    """Allow task_policy_set(TASK_CATEGORY_POLICY) self-role & TASK_GRAPHICS_SERVER (0x86 -> 0x9e).

    iPadOS kernels reject TASK_CATEGORY_POLICY on current_task() with KERN_INVALID_ARGUMENT (4)
    and restrict the allowed role bitmask to 0x86 (omitting TASK_CONTROL_APPLICATION=3 and
    TASK_GRAPHICS_SERVER=4). macOS WindowServer requires TASK_GRAPHICS_SERVER so
    mach_port_construct(..., MPO_TG_BLOCK_TRACKING) succeeds when creating display sessions.
    """
    tseg = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    mask_va = None
    beq_va = None
    for va in range(tseg.vmaddr, tseg.vmaddr + tseg.vmsize - 4, 4):
        w = fk.read_u32(va)
        if (w & 0xFFFFFFE0) == 0x528010C0:  # mov wR, #0x86
            # Verify cmp w*, #7 immediately precedes the shift+mask test
            if not any((fk.read_u32(va + d) & 0xFFFFFC1F) == 0x71001C1F for d in range(-28, 0, 4)):
                continue
            # Find mrs x*, tpidr_el1 ; ... ; cmp x0, x* ; b.eq reject within -112..0
            found_mrs = False
            cand_beq = None
            for d in range(-112, -16, 4):
                wi = fk.read_u32(va + d)
                if (wi & 0xFFFFFFE0) == 0xD538D080:
                    found_mrs = True
                elif found_mrs and (wi & 0xFF00001F) == 0x54000000:
                    prev = fk.read_u32(va + d - 4)
                    if (prev & 0xFFE0FC1F) == 0xEB00001F:  # cmp x0, xM
                        cand_beq = va + d
                        break
            if cand_beq is not None:
                if mask_va is not None:
                    raise LookupError(f"Ambiguous task_policy_set 0x86 role mask ({mask_va:#x}, {va:#x})")
                mask_va = va
                beq_va = cand_beq

    if mask_va is None or beq_va is None:
        raise LookupError("Could not locate task_policy_set TASK_CATEGORY_POLICY role check")

    rd = fk.read_u32(mask_va) & 0x1F
    fk.patch_u32(
        "mach.task_policy_allow_self_role",
        beq_va,
        NOP,
        expected_insn=fk.read_u32(beq_va),
        note="Allow task_policy_set(TASK_CATEGORY_POLICY) on current_task() (fixes WindowServer error 4)",
    )
    fk.patch_u32(
        "mach.task_policy_role_mask",
        mask_va,
        0x528013C0 | rd,  # mov wR, #0x9e
        expected_insn=fk.read_u32(mask_va),
        note="Widen allowed TASK_CATEGORY_POLICY role mask 0x86 -> 0x9e (CONTROL + GRAPHICS_SERVER)",
    )


def patch_gethostuuid_open(fk: FilesetKernel) -> None:
    """Bypass iOS-only mac_system_check_info('hw.uuid') sandbox check in gethostuuid.

    macOS XNU allows gethostuuid without a sandbox system-info check; macOS daemons such as
    apsd run with deny-default profiles lacking system-info for hw.uuid and crash with nil UDID.
    """
    hw_va = fk.find_cstring(b"hw.uuid\x00", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(hw_va, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to hw.uuid in kernel, found {len(xrefs)}")
    xr = xrefs[0]
    cbnz_va = None
    for d in range(8, 24, 4):
        w0 = fk.read_u32(xr + d)
        w1 = fk.read_u32(xr + d + 4)
        if (w0 & 0xFC000000) == 0x94000000 and (w1 & 0xFF00001F) == 0x35000000:
            cbnz_va = xr + d + 4
            break
    if cbnz_va is None:
        raise LookupError(f"Could not locate mac_system_check_info cbnz after hw.uuid @ {xr:#x}")
    fk.patch_u32(
        "bsd.gethostuuid_no_sandbox",
        cbnz_va,
        NOP,
        expected_insn=fk.read_u32(cbnz_va),
        note="Skip iOS-only mac_system_check_info('hw.uuid') check in gethostuuid (matches macOS)",
    )


def _find_ioacc_ext_configure_power(fk: FilesetKernel) -> dict[str, int] | None:
    """Locate `bl IOAccessoryManager::configureAccessoryPower` inside extConfigurePower."""
    kid = "com.apple.iokit.IOAccessoryManager"
    if kid not in fk.entries:
        return None
    sva = fk.find_cstring(b"extConfigurePower", kid)
    xrefs = fk.find_adrp_add_xrefs(sva, kid)
    if len(xrefs) != 1:
        return None
    xva = xrefs[0]
    # Look for `mov x0, x19 ; mov x1, x20 ; bl <configureAccessoryPower>` right after the log block
    for va in range(xva + 8, xva + 0x40, 4):
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0xAA1303E0 and w1 == 0xAA1403E1 and (w2 & 0xFC000000) == 0x94000000:
            bl_va = va + 8
            imm26 = w2 & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            orig_va = bl_va + (imm26 << 2)
            return {"bl_va": bl_va, "bl_orig": w2, "orig_va": orig_va}
    return None


def patch_bsd_disable_pac_shared_region_id(fk: FilesetKernel) -> None:
    """Ignore com.apple.pac.shared_region_id so WebContent shares the default dyld shared region."""
    sva = fk.find_cstring(b"com.apple.pac.shared_region_id\x00", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to com.apple.pac.shared_region_id, got {len(xrefs)}")
    xva = xrefs[0]
    # Expect `adrp x2; add x2; bl IOCopyEntitlementForVnode; cbz x0, <default_region>`
    bl_va = xva + 8
    w_bl = fk.read_u32(bl_va)
    w_cbz = fk.read_u32(bl_va + 4)
    if (w_bl & 0xFC000000) != 0x94000000 or (w_cbz & 0xFF00001F) != 0xB4000000:
        raise AssertionError(f"Unexpected pac.shared_region_id site @ {xva:#x}: {w_bl:#x} {w_cbz:#x}")
    fk.patch_u32(
        "bsd.disable_pac_shared_region_id",
        bl_va,
        0xD2800000,  # mov x0, #0
        expected_insn=w_bl,
        note="Ignore com.apple.pac.shared_region_id entitlement (WebContent uses default shared region)",
    )


def patch_bsd_disable_jit_fatal_exceptions(fk: FilesetKernel) -> None:
    """Ignore com.apple.security.fatal-exceptions='jit' so WebContent isn't silently killed without a crash report."""
    sva = fk.find_cstring(b"com.apple.security.fatal-exceptions\x00", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to com.apple.security.fatal-exceptions, got {len(xrefs)}")
    xva = xrefs[0]
    # Expect `bl IOTaskHasEntitlement ; cbz w0, <ret_va>` within +0x20
    for va in range(xva + 8, xva + 0x24, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        if (w0 & 0xFC000000) == 0x94000000 and (w1 & 0xFF00001F) == 0x34000000:
            imm19 = (w1 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            ret_va = va + 4 + imm19 * 4
            fk.patch_u32(
                "bsd.disable_jit_fatal_exceptions",
                va + 4,
                fk.encode_b(va + 4, ret_va),
                expected_insn=w1,
                note=f"Skip fatal-exceptions=jit enforcement (-> {ret_va:#x})",
            )
            return
    raise LookupError(f"Could not find cbz after fatal-exceptions check @ {xva:#x}")


def apply_all_kernel_patches(
    in_kc: str | Path,
    out_kc: str | Path,
    cave_src: str | Path | None = None,
) -> FilesetKernel:
    import os

    fk = FilesetKernel.from_file(in_kc)
    if not fk.verify_corecrypto_fips():
        raise AssertionError("Input kernelcache failed corecrypto FIPS HMAC check")

    tbl_va, sc_list = _find_bsd_syscall_table(fk)
    sc_map = dict(sc_list)

    if cave_src is None:
        cave_src = Path(__file__).resolve().parent.parent / "kernel_caves" / "macos_compat_cave.c"

    patch_amfi_cs_enforcement_disable(fk)
    patch_amfi_research_mode(fk)
    patch_amfi_dyld_policy(fk)
    patch_amfi_map_jit(fk)
    patch_amfi_launch_constraints(fk)
    patch_amfi_vnode_check_signature(fk)
    patch_amfi_allow_adhoc(fk)
    patch_amfi_ce_linear_scan(fk)
    patch_apfs_ssv_livefs(fk)
    patch_apfs_unencrypted_data(fk)
    patch_apfs_mount_upgrade_rw(fk)
    patch_bsd_rootvp_unsealed(fk)
    patch_bsd_allow_root_rw_remount(fk)
    patch_bsd_allow_chroot(fk, sc_map)
    patch_cs_preserve_cms_blob(fk)
    patch_bsd_arm64e_preview_abi(fk)
    patch_bsd_iopolicy_darwin_bg(fk, sc_map)
    patch_bsd_work_interval_allow(fk, sc_map)
    patch_task_role_allow(fk)
    patch_gethostuuid_open(fk)
    patch_disable_child_panic_on_crash(fk)
    patch_iokit_iosurface_root_name(fk)
    patch_iokit_disable_dext_crash_panic(fk)
    patch_multitouch_hid_plugin(fk)
    patch_display_iomfbuuid(fk)
    patch_m68_buttons_consumer(fk)
    patch_audio_hide_aux_devices(fk)
    patch_bsd_disable_pac_shared_region_id(fk)
    patch_bsd_disable_jit_fatal_exceptions(fk)
    patch_acm_no_sep_stall(fk)
    patch_watchdog_disable_timeout(fk)
    patch_sandbox_missing_builtin(fk)
    patch_sandbox_disable_ios_platform(fk)
    patch_vm_global_extended_va(fk)
    patch_nosys_no_sigsys(fk, sc_map)
    patch_audit_and_csrctl_cave(fk, tbl_va, sc_map, Path(cave_src))
    patch_nvram_block_mac_vars(fk)
    if os.environ.get("MACOSONIPAD_DEBUG_EXC") == "1":
        patch_debug_exception_triage(fk)

    if not fk.verify_corecrypto_fips():
        raise AssertionError("Patched kernelcache corrupted corecrypto FIPS HMAC!")

    fk.write(out_kc)
    return fk
