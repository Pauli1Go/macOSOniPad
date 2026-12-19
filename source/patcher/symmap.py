"""KDK -> stripped iPadOS MH_FILESET symbol & vtable resolver.

Matches unstripped macOS KDK (e.g. 26C62 kernel.release.t8103 + .dSYM + .kext)
symbols against a stripped iPadOS 27.3 (24C69) arm64e MH_FILESET kernelcache using:
  1. Normalized ARM64 instruction-stream hashing (masking PC-rel & offset fields)
  2. Unique cstring-reference tuples and single long strings (>= 12 chars)
  3. PAC-diversity C++ vtable matching (stripping macOS-only _RESERVED* slots)
  4. Interleaved call-graph propagation (equal-length + anchored 1-gap alignment)
  5. Data-global propagation (adrp+add/ldr/str)
  6. OSMetaClass constructor & metaClassE pointer-slot recovery
  7. Same pipeline applied across shared KDK <-> iPadOS kexts (corecrypto, etc.)
"""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import time
from collections import defaultdict
from pathlib import Path
from typing import Callable

import os
from patcher.config import get_scratch_dir
from patcher.macho_fileset import FilesetKernel

def _discover_kdk_root() -> Path:
    env = os.environ.get("MACOSONIPAD_KDK_ROOT", "").strip()
    if env:
        return Path(env)
    scratch_kdk = get_scratch_dir() / "kdk_26C62/KDK.pkg/Payload/System/Library"
    if (scratch_kdk / "Extensions").is_dir():
        return scratch_kdk
    sys_kdks = Path("/Library/Developer/KDKs")
    if sys_kdks.is_dir():
        for cand in sorted(sys_kdks.glob("KDK_*26C62*.kdk/System/Library"), reverse=True):
            if (cand / "Extensions").is_dir():
                return cand
    return scratch_kdk


KDK_DEFAULT_ROOT = _discover_kdk_root()


def decode_uleb128_starts(buf: bytes | bytearray, off: int, size: int, base_va: int) -> list[int]:
    starts: list[int] = []
    cur = 0
    p = off
    end = off + size
    while p < end:
        shift = 0
        val = 0
        while p < end:
            b = buf[p]
            p += 1
            val |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        if val == 0:
            break
        cur += val
        starts.append(base_va + cur)
    return starts


def decode_pac_ptr(raw: int, base_va: int) -> tuple[int, int, int, int, int] | None:
    """Decode DYLD_CHAINED_PTR_ARM64E_KERNEL (format 8) -> (va, auth, key, addr_div, div)."""
    if raw == 0:
        return None
    if (raw >> 62) & 1:  # bind
        return None
    auth = (raw >> 63) & 1
    key = (raw >> 49) & 3
    addr_div = (raw >> 48) & 1
    div = (raw >> 32) & 0xFFFF
    va = base_va + (raw & 0x3FFFFFFF)
    return (va, auth, key, addr_div, div)


def norm_insn(w: int) -> int:
    if (w & 0x7C000000) == 0x14000000:
        return w & 0xFC000000  # b / bl
    if (w & 0x1F000000) == 0x10000000:
        return w & 0x9F00001F  # adr / adrp
    if (w & 0xFF000010) == 0x54000000:
        return w & 0xFF00001F  # b.cond
    if (w & 0x7E000000) == 0x34000000:
        return w & 0xFF00001F  # cbz / cbnz
    if (w & 0x7E000000) == 0x36000000:
        return w & 0xFFF8001F  # tbz / tbnz
    if (w & 0x7FC00000) == 0x11000000:
        return w & 0xFFC003FF  # add/sub imm (shift=0)
    if (w & 0x3B000000) == 0x39000000:
        return w & 0xFFC003FF  # ldr/str unsigned offset
    return w


def extract_bl(words: tuple[int, ...], start_va: int) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for i, w in enumerate(words):
        if (w & 0x7C000000) == 0x14000000:
            imm = w & 0x3FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            out.append(((w >> 31) & 1, start_va + i * 4 + (imm << 2)))
    return out


def extract_data_refs(words: tuple[int, ...], start_va: int) -> list[tuple[int, int]]:
    """Return list of (kind, target_va) for adrp+add / adrp+ldr / adrp+str."""
    out: list[tuple[int, int]] = []
    pages: dict[int, int] = {}
    for i, w in enumerate(words):
        if (w & 0x9F000000) == 0x90000000:
            rd = w & 0x1F
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            pages[rd] = ((start_va + i * 4) & ~0xFFF) + (imm << 12)
        elif (w & 0xFFC00000) == 0x91000000:
            rn = (w >> 5) & 0x1F
            if rn in pages:
                out.append((0, pages[rn] + ((w >> 10) & 0xFFF)))
                if (w & 0x1F) == rn:
                    pages.pop(rn, None)
        elif (w & 0x3B000000) == 0x39000000:
            rn = (w >> 5) & 0x1F
            if rn in pages:
                size = (w >> 30) & 3
                out.append((1 + size, pages[rn] + (((w >> 10) & 0xFFF) << size)))
        else:
            pages.pop(w & 0x1F, None)
    return out


def get_cstr(buf: bytes | bytearray, segs: list[tuple[int, int, int]], va: int, minlen: int = 3) -> bytes | None:
    for s_va, s_sz, s_fo in segs:
        if s_va <= va < s_va + s_sz:
            fo = s_fo + (va - s_va)
            end = buf.find(b"\x00", fo, fo + 180)
            if end != -1 and end - fo >= minlen:
                b = bytes(buf[fo:end])
                if all(32 <= c < 127 or c in (9, 10) for c in b):
                    return b
            return None
    return None


def _hash_words(ws: tuple[int, ...]) -> bytes:
    return hashlib.blake2b(struct.pack(f"<{len(ws)}I", *(norm_insn(w) for w in ws)), digest_size=12).digest()


def _parse_macho_arm64e(path: Path) -> bytes:
    raw = path.read_bytes()
    magic = struct.unpack_from(">I", raw, 0)[0]
    if magic == 0xCAFEBABE:
        nfat = struct.unpack_from(">I", raw, 4)[0]
        for i in range(nfat):
            ct, cs, fo, sz, _ = struct.unpack_from(">5I", raw, 8 + i * 20)
            if ct == 0x0100000C and (cs & 0xFF) == 2:
                return raw[fo : fo + sz]
        raise ValueError(f"No arm64e slice in {path}")
    return raw


def _parse_segs(buf: bytes | bytearray, hdr_off: int = 0) -> dict[str, tuple[int, int, int, int]]:
    ncmds = struct.unpack_from("<I", buf, hdr_off + 16)[0]
    off = hdr_off + 32
    segs: dict[str, tuple[int, int, int, int]] = {}
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", buf, off)
        if cmd == 0x19:
            sn, vm, vs, fo, fs = struct.unpack_from("<16sQQQQ", buf, off + 8)
            segs[sn.rstrip(b"\x00").decode()] = (vm, vs, fo, fs)
        off += csz
    return segs


def _get_func_starts(buf: bytes | bytearray, hdr_off: int, base_va: int) -> list[int]:
    ncmds = struct.unpack_from("<I", buf, hdr_off + 16)[0]
    off = hdr_off + 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", buf, off)
        if cmd == 0x26:
            fs_off, fs_sz = struct.unpack_from("<II", buf, off + 8)
            return decode_uleb128_starts(buf, fs_off, fs_sz, base_va)
        off += csz
    return []


def parse_kext_chained_fixups(
    buf: bytes | bytearray,
) -> tuple[list[tuple[str, int]], dict[int, tuple[str, int, int, int, int, int]], dict[int, tuple[int, int, int, int, int]]]:
    """Parse LC_DYLD_CHAINED_FIXUPS in an unlinked arm64e MH_KEXT_BUNDLE.

    Returns:
      imports: [(name, imp_addend), ...]
      binds:   {va: (name, auth, key, addr_div, div, addend)}
      rebases: {va: (target_off, auth, key, addr_div, div)}
    """
    ncmds = struct.unpack_from("<I", buf, 16)[0]
    off = 32
    cf_off = 0
    segs_list: list[tuple[str, int, int, int]] = []
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", buf, off)
        if cmd == 0x19:
            sn, vm, _, fo, fs = struct.unpack_from("<16sQQQQ", buf, off + 8)
            segs_list.append((sn.rstrip(b"\x00").decode(), vm, fo, fs))
        elif cmd == 0x80000034:
            cf_off, _ = struct.unpack_from("<II", buf, off + 8)
        off += csz
    if not cf_off:
        return [], {}, {}

    _, starts_off, imports_off, syms_off, imports_cnt, imports_fmt, _ = struct.unpack_from("<7I", buf, cf_off)
    imports: list[tuple[str, int]] = []
    p = cf_off + imports_off
    sbase = cf_off + syms_off
    for _ in range(imports_cnt):
        if imports_fmt == 1:
            val = struct.unpack_from("<I", buf, p)[0]
            p += 4
            name_off, iadd = (val >> 9) & 0x7FFFFF, 0
        elif imports_fmt == 2:
            val, iadd = struct.unpack_from("<Ii", buf, p)
            p += 8
            name_off = (val >> 9) & 0x7FFFFF
        elif imports_fmt == 3:
            val, iadd = struct.unpack_from("<Qq", buf, p)
            p += 16
            name_off = (val >> 32) & 0xFFFFFFFF
        else:
            raise ValueError(f"Unsupported imports_fmt {imports_fmt}")
        end = buf.find(b"\x00", sbase + name_off)
        imports.append((bytes(buf[sbase + name_off : end]).decode(), iadd))

    so = cf_off + starts_off
    seg_cnt = struct.unpack_from("<I", buf, so)[0]
    seg_offs = struct.unpack_from(f"<{seg_cnt}I", buf, so + 4)
    binds: dict[int, tuple[str, int, int, int, int, int]] = {}
    rebases: dict[int, tuple[int, int, int, int, int]] = {}
    for si, rel in enumerate(seg_offs):
        if rel == 0:
            continue
        sp = so + rel
        _, psz, pfmt, _seg_vm_off, _, pcnt = struct.unpack_from("<IHHQIH", buf, sp)
        seg_vm = segs_list[si][1]
        seg_fo = segs_list[si][2]
        stride = 8 if pfmt in (1, 12) else 4
        for pi in range(pcnt):
            pstart = struct.unpack_from("<H", buf, sp + 22 + pi * 2)[0]
            if pstart == 0xFFFF:
                continue
            cur = seg_fo + pi * psz + pstart
            while True:
                raw = struct.unpack_from("<Q", buf, cur)[0]
                va = seg_vm + (cur - seg_fo)
                auth = (raw >> 63) & 1
                bind = (raw >> 62) & 1
                if pfmt in (1, 7, 9):
                    nxt = (raw >> 51) & 0x7FF
                    ord_mask = 0xFFFFFF if pfmt == 9 else 0xFFFF
                    if auth:
                        key, adiv, div = (raw >> 49) & 3, (raw >> 48) & 1, (raw >> 32) & 0xFFFF
                        if bind:
                            nm, iadd = imports[raw & ord_mask]
                            binds[va] = (nm, 1, key, adiv, div, iadd)
                        else:
                            rebases[va] = (raw & 0xFFFFFFFF, 1, key, adiv, div)
                    else:
                        if bind:
                            nm, iadd = imports[raw & ord_mask]
                            add = (raw >> 32) & 0x7FFFF
                            if add & (1 << 18):
                                add -= 1 << 19
                            binds[va] = (nm, 0, 0, 0, 0, iadd + add)
                        else:
                            rebases[va] = (raw & 0x7FFFFFFFFFF, 0, 0, 0, 0)
                elif pfmt == 8:
                    nxt = (raw >> 51) & 0xFFF
                    key, adiv, div = (raw >> 49) & 3, (raw >> 48) & 1, (raw >> 32) & 0xFFFF
                    if bind:
                        nm, iadd = imports[raw & 0xFFFF]
                        binds[va] = (nm, auth, key, adiv, div, iadd)
                    else:
                        rebases[va] = (raw & 0x3FFFFFFF, auth, key, adiv, div)
                else:
                    raise ValueError(f"Unsupported chained pointer format {pfmt}")
                if nxt == 0:
                    break
                cur += nxt * stride
    return imports, binds, rebases


def _map_auth_stubs(buf: bytes | bytearray, binds: dict[int, tuple[str, int, int, int, int, int]]) -> dict[int, str]:
    """Map __TEXT_EXEC.__auth_stubs VA -> imported symbol name."""
    ncmds = struct.unpack_from("<I", buf, 16)[0]
    off = 32
    stubs: dict[int, str] = {}
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", buf, off)
        if cmd == 0x19:
            sn = struct.unpack_from("<16s", buf, off + 8)[0].rstrip(b"\x00")
            ns = struct.unpack_from("<I", buf, off + 64)[0]
            if sn == b"__TEXT_EXEC":
                so = off + 72
                for _s in range(ns):
                    scn, _, addr, size, sfo = struct.unpack_from("<16s16sQQI", buf, so)
                    if scn.rstrip(b"\x00") == b"__auth_stubs":
                        for o in range(0, size - 15, 16):
                            w0, w1 = struct.unpack_from("<II", buf, sfo + o)
                            if (w0 & 0x9F000000) == 0x90000000 and (w1 & 0xFFC00000) == 0x91000000:
                                imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
                                if imm & (1 << 20):
                                    imm -= 1 << 21
                                got_va = ((addr + o) & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF)
                                binfo = binds.get(got_va)
                                if binfo:
                                    stubs[addr + o] = binfo[0]
                    so += 80
        off += csz
    return stubs


def _anchored_gap_votes(
    kb: list[tuple[int, int]],
    ib: list[tuple[int, int]],
    k_valid: set[int] | dict[int, object],
    i_valid: set[int] | dict[int, object],
    matched: dict[int, int],
    votes: dict[int, dict[int, int]],
) -> None:
    """Match single-slot gaps flanked by identical already-matched anchors or list ends."""
    if not kb or not ib:
        return
    if len(kb) == len(ib):
        for (ki, kt), (ii, it) in zip(kb, ib):
            if ki == ii and kt in k_valid and it in i_valid and kt not in matched:
                votes[kt][it] += 1
        return
    if abs(len(kb) - len(ib)) > 8:
        return
    # Build monotone anchor pairs (k_idx, i_idx) where matched[kt] == it
    i_pos: dict[int, list[int]] = defaultdict(list)
    for ii, (_, it) in enumerate(ib):
        i_pos[it].append(ii)
    anchors: list[tuple[int, int]] = [(-1, -1)]
    last_i = -1
    for ki, (k_is, kt) in enumerate(kb):
        it = matched.get(kt)
        if it is None:
            continue
        cands = [p for p in i_pos.get(it, ()) if p > last_i and ib[p][0] == k_is]
        if cands and len(i_pos[it]) <= 3:
            anchors.append((ki, cands[0]))
            last_i = cands[0]
    anchors.append((len(kb), len(ib)))
    for (k0, i0), (k1, i1) in zip(anchors, anchors[1:]):
        if k1 - k0 == 2 and i1 - i0 == 2:
            k_is, kt = kb[k0 + 1]
            i_is, it = ib[i0 + 1]
            if k_is == i_is and kt in k_valid and it in i_valid and kt not in matched:
                votes[kt][it] += 2
        elif k1 - k0 == i1 - i0 and k1 - k0 > 2 and k1 - k0 <= 5:
            for d in range(1, k1 - k0):
                k_is, kt = kb[k0 + d]
                i_is, it = ib[i0 + d]
                if k_is == i_is and kt in k_valid and it in i_valid and kt not in matched:
                    votes[kt][it] += 1


def match_module(
    kbuf: bytes | bytearray,
    k_exec: tuple[int, int, int, int],
    k_text: tuple[int, int, int, int],
    k_va_to_names: dict[int, set[str]],
    ibuf: bytes | bytearray,
    i_exec: tuple[int, int, int, int],
    i_text: tuple[int, int, int, int],
    i_starts: list[int],
    seed_code: dict[int, int] | None = None,
    seed_data: dict[int, int] | None = None,
    extra_round_cb: Callable[[dict[int, int], dict[int, int]], int] | None = None,
) -> tuple[dict[int, int], dict[int, int]]:
    """Match code functions and data globals between a KDK binary and an iPadOS binary."""
    ke_vm, ke_vs, ke_fo, ke_fs = k_exec
    kt_vm, _, kt_fo, kt_fs = k_text
    ie_vm, ie_vs, ie_fo, ie_fs = i_exec
    it_vm, _, it_fo, it_fs = i_text
    kt_regs = [(kt_vm, kt_fs, kt_fo)]
    it_regs = [(it_vm, it_fs, it_fo)]

    k_code_vas = sorted(va for va in k_va_to_names if ke_vm <= va < ke_vm + ke_vs)
    i_code_vas = sorted(a for a in i_starts if ie_vm <= a < ie_vm + ie_vs)

    k_words: dict[int, tuple[int, ...]] = {}
    k_by_h: dict[bytes, list[int]] = defaultdict(list)
    k_by_st: dict[tuple[bytes, ...], list[int]] = defaultdict(list)
    k_strs: dict[int, tuple[bytes, ...]] = {}
    for idx, a in enumerate(k_code_vas):
        b = k_code_vas[idx + 1] if idx + 1 < len(k_code_vas) else ke_vm + ke_vs
        n = min((b - a) // 4, 2500)
        if n <= 0 or (a - ke_vm) + n * 4 > ke_fs:
            continue
        ws = struct.unpack_from(f"<{n}I", kbuf, ke_fo + (a - ke_vm))
        while len(ws) > 1 and ws[-1] in (0, 0xD503201F):
            ws = ws[:-1]
        k_words[a] = ws
        k_by_h[_hash_words(ws)].append(a)
        st = tuple(s for k, va in extract_data_refs(ws, a) if k == 0 for s in (get_cstr(kbuf, kt_regs, va),) if s)
        if st:
            k_strs[a] = st
            k_by_st[st].append(a)

    i_words: dict[int, tuple[int, ...]] = {}
    i_by_h: dict[bytes, list[int]] = defaultdict(list)
    i_by_st: dict[tuple[bytes, ...], list[int]] = defaultdict(list)
    i_strs: dict[int, tuple[bytes, ...]] = {}
    for idx, a in enumerate(i_code_vas):
        b = i_code_vas[idx + 1] if idx + 1 < len(i_code_vas) else ie_vm + ie_vs
        n = min((b - a) // 4, 2500)
        if n <= 0 or (a - ie_vm) + n * 4 > ie_fs:
            continue
        ws = struct.unpack_from(f"<{n}I", ibuf, ie_fo + (a - ie_vm))
        while len(ws) > 1 and ws[-1] in (0, 0xD503201F):
            ws = ws[:-1]
        i_words[a] = ws
        i_by_h[_hash_words(ws)].append(a)
        st = tuple(s for k, va in extract_data_refs(ws, a) if k == 0 for s in (get_cstr(ibuf, it_regs, va),) if s)
        if st:
            i_strs[a] = st
            i_by_st[st].append(a)

    matched: dict[int, int] = dict(seed_code or {})
    rev: dict[int, int] = {iv: kv for kv, iv in matched.items()}
    data_matched: dict[int, int] = dict(seed_data or {})

    def add_m(kv: int, iv: int, allow_alias: bool = False) -> bool:
        if kv in matched:
            return False
        if not allow_alias and iv in rev:
            return False
        matched[kv] = iv
        if iv not in rev:
            rev[iv] = kv
        return True

    # P1: unique normalized hash
    for h, kl in k_by_h.items():
        if len(kl) == 1 and len(i_by_h.get(h, ())) == 1:
            add_m(kl[0], i_by_h[h][0])

    # P2: unique string tuple
    for st, kl in k_by_st.items():
        if len(kl) == 1 and len(i_by_st.get(st, ())) == 1:
            kv, iv = kl[0], i_by_st[st][0]
            if min(len(k_words[kv]), len(i_words[iv])) * 4 >= max(len(k_words[kv]), len(i_words[iv])):
                add_m(kv, iv)

    # P2b: unique single string >= 12 chars
    ks1: dict[bytes, list[int]] = defaultdict(list)
    is1: dict[bytes, list[int]] = defaultdict(list)
    for kv, st in k_strs.items():
        for s in set(st):
            if len(s) >= 12:
                ks1[s].append(kv)
    for iv, st in i_strs.items():
        for s in set(st):
            if len(s) >= 12:
                is1[s].append(iv)
    for s, kl in ks1.items():
        if len(kl) == 1 and len(is1.get(s, ())) == 1:
            kv, iv = kl[0], is1[s][0]
            if min(len(k_words[kv]), len(i_words[iv])) * 4 >= max(len(k_words[kv]), len(i_words[iv])):
                add_m(kv, iv)

    # P3: initial callback (e.g. vtable matching)
    if extra_round_cb:
        extra_round_cb(matched, data_matched)
        for kv, iv in matched.items():
            if iv not in rev:
                rev[iv] = kv

    # P4: iterative call-graph propagation (exact + anchored gap alignment)
    k_bl = {kv: extract_bl(ws, kv) for kv, ws in k_words.items()}
    i_bl = {iv: extract_bl(ws, iv) for iv, ws in i_words.items()}
    for _ in range(10):
        votes: dict[int, dict[int, int]] = defaultdict(lambda: defaultdict(int))
        for kv, iv in list(matched.items()):
            _anchored_gap_votes(k_bl[kv], i_bl[iv], k_words, i_words, matched, votes)
        added = 0
        for kt, ivm in votes.items():
            items = sorted(ivm.items(), key=lambda x: -x[1])
            top_iv, top_c = items[0]
            sec_c = items[1][1] if len(items) > 1 else 0
            if sec_c == 0 or top_c >= 3 * sec_c:
                if add_m(kt, top_iv, allow_alias=(top_c >= 2)):
                    added += 1
        cb_added = 0
        if extra_round_cb:
            cb_added = extra_round_cb(matched, data_matched)
            for kv, iv in matched.items():
                if iv not in rev:
                    rev[iv] = kv
        if not added and not cb_added:
            break

    # P4b: monotone linear anchor gap matching (for near-identical binaries like corecrypto)
    # Between two consecutive matched functions (k0, i0) and (k1, i1) with equal gap size,
    # match interior functions whose normalized instruction streams match identically.
    k_idx_map = {a: idx for idx, a in enumerate(k_code_vas) if a in k_words}
    i_idx_map = {a: idx for idx, a in enumerate(i_code_vas) if a in i_words}
    pairs = sorted((k_idx_map[kv], i_idx_map[iv]) for kv, iv in matched.items() if kv in k_idx_map and iv in i_idx_map)
    if len(pairs) >= 10:
        inversions = sum(1 for a, b in zip(pairs, pairs[1:]) if b[1] <= a[1])
        if inversions * 20 <= len(pairs):  # <= 5% inversions -> monotone layout
            k_nw_cache = {a: tuple(norm_insn(w) for w in ws) for a, ws in k_words.items()}
            i_nw_cache = {a: tuple(norm_insn(w) for w in ws) for a, ws in i_words.items()}
            for (k0, i0), (k1, i1) in zip(pairs, pairs[1:]):
                gap = k1 - k0
                if 1 < gap <= 32 and gap == (i1 - i0):
                    for d in range(1, gap):
                        kv = k_code_vas[k0 + d]
                        iv = i_code_vas[i0 + d]
                        knw = k_nw_cache.get(kv)
                        inw = i_nw_cache.get(iv)
                        if not knw or not inw:
                            continue
                        if knw == inw:
                            add_m(kv, iv)
                        elif len(knw) == len(inw) and len(knw) >= 8:
                            eq = sum(1 for a, b in zip(knw, inw) if a == b)
                            thresh = 70 if (gap <= 8 and len(knw) >= 20) else 85
                            if eq * 100 >= len(knw) * thresh:
                                add_m(kv, iv)
            # Re-run 2 quick call-graph rounds after gap fills
            for _ in range(2):
                votes = defaultdict(lambda: defaultdict(int))
                for kv, iv in list(matched.items()):
                    _anchored_gap_votes(k_bl[kv], i_bl[iv], k_words, i_words, matched, votes)
                added = 0
                for kt, ivm in votes.items():
                    items = sorted(ivm.items(), key=lambda x: -x[1])
                    top_iv, top_c = items[0]
                    sec_c = items[1][1] if len(items) > 1 else 0
                    if (sec_c == 0 or top_c >= 3 * sec_c) and add_m(kt, top_iv, allow_alias=(top_c >= 2)):
                        added += 1
                if not added:
                    break

    # P5: data-global propagation (exact + anchored gap alignment on adrp+add/ldr/str)
    dvotes: dict[int, dict[int, int]] = defaultdict(lambda: defaultdict(int))
    for kv, iv in matched.items():
        kd = extract_data_refs(k_words[kv], kv)
        id_ = extract_data_refs(i_words[iv], iv)
        if len(kd) == len(id_) and kd:
            for (kk, kva), (ik, iva) in zip(kd, id_):
                if kk == ik and kva not in data_matched:
                    dvotes[kva][iva] += 1
    for kva, ivm in dvotes.items():
        items = sorted(ivm.items(), key=lambda x: -x[1])
        top_iv, top_c = items[0]
        sec_c = items[1][1] if len(items) > 1 else 0
        if (sec_c == 0 or top_c >= 3 * sec_c) and kva not in data_matched:
            data_matched[kva] = top_iv

    return matched, data_matched


def read_vt(
    buf: bytes | bytearray,
    seg_vm: int,
    seg_fo: int,
    seg_fs: int,
    exec_vm: int,
    exec_vs: int,
    base_va: int,
    va: int,
) -> list[tuple[int, int]]:
    if not (seg_vm <= va < seg_vm + seg_fs - 24):
        return []
    fo = seg_fo + (va - seg_vm)
    q0, q1 = struct.unpack_from("<QQ", buf, fo)
    if q0 != 0 or q1 != 0:
        return []
    sl: list[tuple[int, int]] = []
    s = 2
    while fo + s * 8 + 8 <= seg_fo + seg_fs:
        r = struct.unpack_from("<Q", buf, fo + s * 8)[0]
        d = decode_pac_ptr(r, base_va)
        if not d or d[1] != 1 or d[2] != 0 or not (exec_vm <= d[0] < exec_vm + exec_vs):
            break
        sl.append((d[4], d[0]))
        s += 1
    return sl


def build_symbol_map(
    ipad_kc_path: Path,
    kdk_root: Path = KDK_DEFAULT_ROOT,
    kdk_kernel_name: str = "kernel.release.t8103",
    verbose: bool = True,
) -> dict:
    """Build complete symbol map and vtable shift map from KDK -> stripped iPadOS KC."""
    t0 = time.time()
    fk = FilesetKernel(ipad_kc_path.read_bytes())

    kpath = kdk_root / "Kernels" / kdk_kernel_name
    kdsym = kdk_root / "Kernels" / f"{kdk_kernel_name}.dSYM/Contents/Resources/DWARF/{kdk_kernel_name}"
    kbuf = kpath.read_bytes()
    ksegs = _parse_segs(kbuf)
    kbase = ksegs["__TEXT"][0]
    ke = ksegs["__TEXT_EXEC"]
    kt = ksegs["__TEXT"]
    kdc = ksegs["__DATA_CONST"]

    k_va_to_names: dict[int, set[str]] = defaultdict(set)
    k_name_to_va: dict[str, int] = {}
    for p, flag in ((kdsym, []), (kpath, ["-g"])):
        if not p.is_file():
            continue
        for l in subprocess.check_output(["nm", "-arch", "arm64e", *flag, str(p)]).decode().splitlines():
            parts = l.split()
            if len(parts) >= 3 and not parts[0].startswith("-"):
                va = int(parts[0], 16)
                k_name_to_va[parts[2]] = va
                k_va_to_names[va].add(parts[2])

    ike = fk.entries["com.apple.kernel"]
    ie_seg = ike.segments["__TEXT_EXEC"]
    it_seg = ike.segments["__TEXT"]
    idc_seg = ike.segments["__DATA_CONST"]
    ie = (ie_seg.vmaddr, ie_seg.vmsize, ie_seg.fileoff, ie_seg.filesize)
    it = (it_seg.vmaddr, it_seg.vmsize, it_seg.fileoff, it_seg.filesize)
    i_starts = _get_func_starts(fk.buf, ike.fileoff, ike.vmaddr)

    # Pre-index KDK & iPadOS vtables
    ipad_vts_by_divs: dict[tuple[int, ...], list[tuple[int, list[tuple[int, int]]]]] = defaultdict(list)
    for o in range(0, idc_seg.filesize - 24, 8):
        q0, q1, q2 = struct.unpack_from("<QQQ", fk.buf, idc_seg.fileoff + o)
        if q0 == 0 and q1 == 0 and (q2 >> 63) == 1 and ((q2 >> 49) & 3) == 0:
            va = idc_seg.vmaddr + o
            sl = read_vt(fk.buf, idc_seg.vmaddr, idc_seg.fileoff, idc_seg.filesize, ie[0], ie[1], fk.base_va, va)
            if len(sl) >= 2:
                ipad_vts_by_divs[tuple(d for d, _ in sl)].append((va, sl))

    kdk_vts: dict[str, tuple[int, list[tuple[int, int, int]]]] = {}
    for nm_s, va in k_name_to_va.items():
        if nm_s.startswith("__ZTV"):
            sl = read_vt(kbuf, kdc[0], kdc[2], kdc[3], ke[0], ke[1], kbase, va)
            if len(sl) >= 2:
                nr = [
                    (idx, d, fn)
                    for idx, (d, fn) in enumerate(sl)
                    if not any("_RESERVED" in n for n in k_va_to_names.get(fn, ()))
                ]
                kdk_vts[nm_s] = (va, nr)

    vt_matched: dict[str, tuple[int, list[tuple[int, int, int]], int, list[tuple[int, int]]]] = {}
    vcall_shifts: dict[tuple[int, int], set[int]] = defaultdict(set)  # (mac_byte_off, div) -> {ipad_byte_off}

    def match_vtables_cb(matched: dict[int, int], data_matched: dict[int, int]) -> int:
        added = 0
        for nm_s, (kva, ksl_nr) in kdk_vts.items():
            if nm_s in vt_matched:
                continue
            kdivs = tuple(d for _, d, _ in ksl_nr)
            cands = ipad_vts_by_divs.get(kdivs, ())
            chosen = None
            if len(cands) == 1:
                chosen = cands[0]
            elif len(cands) > 1:
                # Prefer already-matched __ZTV or highest method overlap
                if kva in data_matched:
                    for c in cands:
                        if c[0] == data_matched[kva]:
                            chosen = c
                            break
                if chosen is None and (kva + 0x10) in data_matched:
                    for c in cands:
                        if c[0] + 0x10 == data_matched[kva + 0x10]:
                            chosen = c
                            break
                if chosen is None:
                    scored = sorted(
                        (
                            (sum(1 for (_, _, kfn), (_, ifn) in zip(ksl_nr, isl) if matched.get(kfn) == ifn), iva, isl)
                            for iva, isl in cands
                        ),
                        reverse=True,
                    )
                    if scored[0][0] > scored[1][0] and scored[0][0] >= 1:
                        chosen = (scored[0][1], scored[0][2])
            if chosen is not None:
                iva, isl = chosen
                vt_matched[nm_s] = (kva, ksl_nr, iva, isl)
                data_matched[kva] = iva
                for i_idx, ((k_idx, div, kfn), (_, ifn)) in enumerate(zip(ksl_nr, isl)):
                    vcall_shifts[(k_idx * 8, div)].add(i_idx * 8)
                    if kfn not in matched:
                        matched[kfn] = ifn
                        added += 1
        return added

    matched, data_matched = match_module(
        kbuf, ke, kt, k_va_to_names, fk.buf, ie, it, i_starts, extra_round_cb=match_vtables_cb
    )

    # Record OSMetaClass::gMetaClass & metaClassE pointer slots
    kt_regs = [(kt[0], kt[3], kt[2])]
    it_regs = [(it[0], it[3], it[2])]
    osm_ctor = k_name_to_va.get("__ZN11OSMetaClassC2EPKcPKS_j")
    if osm_ctor and osm_ctor in matched:
        def scan_osm(buf, ex, tregs, tgt):
            res = {}
            words = struct.unpack_from(f"<{ex[3]//4}I", buf, ex[2])
            for i, w in enumerate(words):
                if (w & 0x7C000000) == 0x14000000:
                    imm = w & 0x3FFFFFF
                    if imm & (1 << 25):
                        imm -= 1 << 26
                    if ex[0] + i * 4 + (imm << 2) == tgt:
                        pages = {}
                        x0 = x1 = None
                        for j in range(max(0, i - 14), i):
                            wj = words[j]
                            pcj = ex[0] + j * 4
                            if (wj & 0x9F000000) == 0x90000000:
                                rd = wj & 0x1F
                                im = (((wj >> 5) & 0x7FFFF) << 2) | ((wj >> 29) & 3)
                                if im & (1 << 20):
                                    im -= 1 << 21
                                pages[rd] = (pcj & ~0xFFF) + (im << 12)
                            elif (wj & 0xFFC00000) == 0x91000000:
                                rd, rn = wj & 0x1F, (wj >> 5) & 0x1F
                                if rn in pages:
                                    val = pages[rn] + ((wj >> 10) & 0xFFF)
                                    if rd == 0:
                                        x0 = val
                                    elif rd == 1:
                                        x1 = val
                        if x0 and x1:
                            nm = get_cstr(buf, tregs, x1, 2)
                            if nm:
                                res[nm.decode()] = x0
            return res

        k_osm = scan_osm(kbuf, ke, kt_regs, osm_ctor)
        i_osm = scan_osm(fk.buf, ie, it_regs, matched[osm_ctor])
        for cn, kg in k_osm.items():
            if cn in i_osm:
                data_matched.setdefault(kg, i_osm[cn])

    # Tie-break remaining kernel vtables using slot 7 getMetaClass() (div=0xfffc) -> gMetaClass,
    # and resolve OSObject::getMetaClass() -> exact __ZTV9IOService etc.
    def _read_getmetaclass_target(buf: bytes | bytearray, ex: tuple[int, int, int, int], fn_va: int) -> int | None:
        if not (ex[0] <= fn_va < ex[0] + ex[3] - 12):
            return None
        ws = struct.unpack_from("<4I", buf, ex[2] + (fn_va - ex[0]))
        refs = extract_data_refs(ws, fn_va)
        for kind, tgt in refs:
            if kind == 0:
                return tgt
        return None

    for _ in range(2):
        # Also seed gMetaClass from MetaClass::MetaClass callers where x0 is passed directly
        for nm_s, (kva, ksl_nr) in kdk_vts.items():
            if nm_s in vt_matched:
                continue
            kdivs = tuple(d for _, d, _ in ksl_nr)
            cands = ipad_vts_by_divs.get(kdivs, ())
            if len(cands) <= 1:
                continue
            # Find getMetaClass slot (div == 0xfffc)
            gm_pos = next((p for p, (_, d, _) in enumerate(ksl_nr) if d == 0xFFFC), None)
            if gm_pos is None:
                continue
            k_gmc = _read_getmetaclass_target(kbuf, ke, ksl_nr[gm_pos][2])
            if k_gmc is None:
                continue
            want_i_gmc = data_matched.get(k_gmc)
            if want_i_gmc is None:
                continue
            hits = [c for c in cands if _read_getmetaclass_target(fk.buf, ie, c[1][gm_pos][1]) == want_i_gmc]
            if len(hits) == 1:
                iva, isl = hits[0]
                vt_matched[nm_s] = (kva, ksl_nr, iva, isl)
                data_matched[kva] = iva
                for i_idx, ((k_idx, div, kfn), (_, ifn)) in enumerate(zip(ksl_nr, isl)):
                    vcall_shifts[(k_idx * 8, div)].add(i_idx * 8)
                    matched.setdefault(kfn, ifn)
        if not match_vtables_cb(matched, data_matched):
            break

    # Resolve __ZTV9IOService & __ZN9IOServiceC1Ev directly from __ZN9IOServiceC2EPK11OSMetaClass
    # (verifying pacda #0xcda1 against the loaded vtable + 0x10).
    k_ios_c2 = k_name_to_va.get("__ZN9IOServiceC2EPK11OSMetaClass")
    if k_ios_c2 and k_ios_c2 in matched:
        i_ios_c2 = matched[k_ios_c2]
        ws = struct.unpack_from("<10I", fk.buf, ie[2] + (i_ios_c2 - ie[0]))
        if ws[0] == 0x52800028 and ws[1] == 0xB9000808:  # mov w8, #1; str w8, [x0, #8]
            for kind, tgt in extract_data_refs(ws[:6], i_ios_c2):
                if kind == 0 and idc_seg.vmaddr <= tgt < idc_seg.vmaddr + idc_seg.filesize:
                    k_ztv = k_name_to_va.get("__ZTV9IOService")
                    if k_ztv:
                        data_matched[k_ztv] = tgt
                    break
        # Check immediately adjacent __ZN9IOServiceC1Ev (identical 10-insn body)
        i_ios_c1 = i_ios_c2 + 0x28
        ws1 = struct.unpack_from("<10I", fk.buf, ie[2] + (i_ios_c1 - ie[0]))
        if ws1[0] == 0x52800028 and ws1[1] == 0xB9000808:
            for nm_c in ("__ZN9IOServiceC1Ev", "__ZN9IOServiceC2Ev"):
                if nm_c in k_name_to_va:
                    matched.setdefault(k_name_to_va[nm_c], i_ios_c1)

    # Resolve _kOSBooleanTrue / _kOSBooleanFalse from OSBoolean::withBoolean
    k_osb = k_name_to_va.get("__ZN9OSBoolean11withBooleanEb")
    if k_osb and k_osb in matched:
        i_osb = matched[k_osb]
        ws = struct.unpack_from("<8I", fk.buf, ie[2] + (i_osb - ie[0]))
        refs = [tgt for kind, tgt in extract_data_refs(ws[:4], i_osb) if kind == 0]
        if len(refs) == 2:
            if "_kOSBooleanTrue" in k_name_to_va:
                data_matched[k_name_to_va["_kOSBooleanTrue"]] = refs[0]
            if "_kOSBooleanFalse" in k_name_to_va:
                data_matched[k_name_to_va["_kOSBooleanFalse"]] = refs[1]

    # Assemble kernel symbol map
    symbols: dict[str, int] = {}
    for kv, iv in matched.items():
        for nm in k_va_to_names[kv]:
            symbols[nm] = iv
    for kv, iv in data_matched.items():
        for nm in k_va_to_names[kv]:
            symbols[nm] = iv

    # metaClassE pointers in __DATA_CONST
    i_ptr_to_slot: dict[int, int] = {}
    for o in range(0, idc_seg.filesize - 8, 8):
        r = struct.unpack_from("<Q", fk.buf, idc_seg.fileoff + o)[0]
        if r and ((r >> 62) & 1) == 0 and (r >> 63) == 0:
            tgt = fk.base_va + (r & 0x3FFFFFFF)
            i_ptr_to_slot.setdefault(tgt, idc_seg.vmaddr + o)
    for nm, kva in k_name_to_va.items():
        if nm.endswith("9metaClassE") and nm not in symbols:
            if kdc[0] <= kva < kdc[0] + kdc[3] - 8:
                r = struct.unpack_from("<Q", kbuf, kdc[2] + (kva - kdc[0]))[0]
                if r and ((r >> 62) & 1) == 0:
                    ktgt = kbase + (r & 0x3FFFFFFF)
                    if ktgt in data_matched and data_matched[ktgt] in i_ptr_to_slot:
                        symbols[nm] = i_ptr_to_slot[data_matched[ktgt]]

    # Also set __ZN9IOServiceC1Ev / C2Ev directly in symbols if resolved
    if "__ZN9IOServiceC2EPK11OSMetaClass" in symbols and "__ZN9IOServiceC1Ev" not in symbols:
        i_ios_c1 = symbols["__ZN9IOServiceC2EPK11OSMetaClass"] + 0x28
        ws1 = struct.unpack_from("<2I", fk.buf, ie[2] + (i_ios_c1 - ie[0]))
        if ws1 == (0x52800028, 0xB9000808):
            symbols["__ZN9IOServiceC1Ev"] = i_ios_c1
            symbols.setdefault("__ZN9IOServiceC2Ev", i_ios_c1)

    # Resolve _enable_lockdown_mode right before _disable_lockdown_mode (if verified)
    if "_disable_lockdown_mode" in symbols and "_enable_lockdown_mode" not in symbols:
        cand = symbols["_disable_lockdown_mode"] - 0x1C
        if ie[0] <= cand < ie[0] + ie[3] - 12:
            w0, w1, w2 = struct.unpack_from("<3I", fk.buf, ie[2] + (cand - ie[0]))
            if (w0 & 0x9F00001F) == 0x90000008 and w1 == 0x52800029 and (w2 & 0xFFC003FF) == 0xB9000109:
                symbols["_enable_lockdown_mode"] = cand

    if verbose:
        print(
            f"[{time.time()-t0:.2f}s] kernel: {len(matched)} funcs, {len(data_matched)} data, "
            f"{len(vt_matched)}/{len(kdk_vts)} vtables, {len(symbols)} named syms"
        )

    # Also match ALL shared KDK kexts -> ipad8b kexts and propagate their __auth_stubs & __got binds
    # back into the global symbol map (auto-discovered from KDK Extensions/).
    import plistlib as _plistlib

    kext_pairs: list[tuple[str, str, Path]] = []
    ext_dir = kdk_root / "Extensions"
    for kdir in sorted(ext_dir.glob("*.kext")):
        ip = kdir / "Contents/Info.plist"
        if not ip.is_file():
            continue
        try:
            pl = _plistlib.loads(ip.read_bytes())
        except Exception:
            continue
        bid = pl.get("CFBundleIdentifier", "")
        exe = pl.get("CFBundleExecutable", "")
        if bid in fk.entries and exe:
            kp_bin = kdir / "Contents/MacOS" / exe
            if kp_bin.is_file():
                kext_pairs.append((kdir.stem, bid, kp_bin))
        # Also PlugIns/*.kext
        pdir = kdir / "Contents/PlugIns"
        if pdir.is_dir():
            for pk in sorted(pdir.glob("*.kext")):
                pip = pk / "Contents/Info.plist"
                if not pip.is_file():
                    continue
                try:
                    ppl = _plistlib.loads(pip.read_bytes())
                except Exception:
                    continue
                pbid = ppl.get("CFBundleIdentifier", "")
                pexe = ppl.get("CFBundleExecutable", "")
                if pbid in fk.entries and pexe:
                    pkp = pk / "Contents/MacOS" / pexe
                    if pkp.is_file():
                        kext_pairs.append((pk.stem, pbid, pkp))

    def _follow_b(va: int) -> int:
        for _ in range(3):
            try:
                w0 = fk.read_u32(va)
            except Exception:
                return va
            if (w0 & 0xFC000000) == 0x14000000:
                imm = w0 & 0x3FFFFFF
                if imm & (1 << 25):
                    imm -= 1 << 26
                va = va + (imm << 2)
                continue
            # __auth_stubs: adrp x17, page; add x17, x17, #off; ldr x16, [x17]; braa x16, x17
            if (w0 & 0x9F00001F) == 0x90000011:
                try:
                    w1 = fk.read_u32(va + 4)
                    w2 = fk.read_u32(va + 8)
                except Exception:
                    return va
                if (w1 & 0xFFC003FF) == 0x91000231 and w2 == 0xF9400230:
                    imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
                    if imm & (1 << 20):
                        imm -= 1 << 21
                    slot = (va & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF)
                    try:
                        raw = struct.unpack_from("<Q", fk.buf, fk.va_to_off(slot))[0]
                        if raw and ((raw >> 62) & 1) == 0:
                            va = fk.base_va + (raw & 0x3FFFFFFF)
                            continue
                    except Exception:
                        pass
            break
        return va

    stub_votes: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))
    got_votes: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))
    total_kext_funcs = 0
    # Track which kext exports each non-kernel symbol (for range validation)
    sym_owner_exec: dict[str, tuple[int, int]] = {}
    for kdk_kn, bundle_id, kp_bin in kext_pairs:
        kb = _parse_macho_arm64e(kp_bin)
        ks = _parse_segs(kb)
        if "__TEXT_EXEC" not in ks or "__TEXT" not in ks:
            continue
        kva_nm: dict[int, set[str]] = defaultdict(set)
        try:
            nm_lines = subprocess.check_output(["nm", "-arch", "arm64e", str(kp_bin)], stderr=subprocess.DEVNULL).decode().splitlines()
        except Exception:
            continue
        for l in nm_lines:
            parts = l.split()
            if len(parts) >= 3 and not parts[0].startswith("-") and parts[1] != "U":
                kva_nm[int(parts[0], 16)].add(parts[2])
        fe = fk.entries[bundle_id]
        if "__TEXT_EXEC" not in fe.segments or "__TEXT" not in fe.segments:
            continue
        fes = fe.segments["__TEXT_EXEC"]
        fts = fe.segments["__TEXT"]
        fs_list = _get_func_starts(fk.buf, fe.fileoff, fe.vmaddr)
        if not fs_list:
            continue
        ke_seg = ks["__TEXT_EXEC"]
        for kv, nms in kva_nm.items():
            if ke_seg[0] <= kv < ke_seg[0] + ke_seg[1]:
                for nm in nms:
                    if nm not in k_name_to_va:
                        sym_owner_exec.setdefault(nm, (fes.vmaddr, fes.vmaddr + fes.vmsize))
        km, kd = match_module(
            kb, ks["__TEXT_EXEC"], ks["__TEXT"], kva_nm,
            fk.buf, (fes.vmaddr, fes.vmsize, fes.fileoff, fes.filesize),
            (fts.vmaddr, fts.vmsize, fts.fileoff, fts.filesize), fs_list,
        )
        total_kext_funcs += len(km)
        for kv, iv in km.items():
            for nm in kva_nm[kv]:
                if nm not in k_name_to_va:
                    symbols.setdefault(nm, iv)
        for kv, iv in kd.items():
            for nm in kva_nm.get(kv, ()):
                if nm not in k_name_to_va:
                    symbols.setdefault(nm, iv)

        # Propagate external stub calls from matched kext functions (with strict target-segment check!)
        try:
            _, kbinds, kreb = parse_kext_chained_fixups(kb)
            kstubs = _map_auth_stubs(kb, kbinds)
        except Exception:
            kbinds, kreb, kstubs = {}, {}, {}

        # Match shared-kext C++ vtables by non-reserved PAC-diversity sequence (e.g. IOHIDDevice)
        if (kbinds or kreb) and "__DATA_CONST" in ks and "__DATA_CONST" in fe.segments:
            kdc_s = ks["__DATA_CONST"]
            fdc_s = fe.segments["__DATA_CONST"]
            top_ex = fk.segments_by_name["__TEXT_EXEC"]
            k_zts = [
                (zva, nm)
                for zva, nms in kva_nm.items()
                for nm in nms
                if nm.startswith("__ZTV") and kdc_s[0] <= zva < kdc_s[0] + kdc_s[3] - 24
            ]
            if k_zts:
                i_vts_by_div: dict[tuple[int, ...], list[tuple[int, list[tuple[int, int]]]]] = defaultdict(list)
                for o in range(0, fdc_s.filesize - 24, 8):
                    q0, q1, q2 = struct.unpack_from("<QQQ", fk.buf, fdc_s.fileoff + o)
                    if q0 == 0 and q1 == 0 and (q2 >> 63) == 1 and ((q2 >> 49) & 3) == 0:
                        va_i = fdc_s.vmaddr + o
                        sl_i = read_vt(
                            fk.buf, fdc_s.vmaddr, fdc_s.fileoff, fdc_s.filesize,
                            top_ex.vmaddr, top_ex.vmsize, fk.base_va, va_i,
                        )
                        if len(sl_i) >= 4:
                            i_vts_by_div[tuple(d for d, _ in sl_i)].append((va_i, sl_i))
                for zva, znm in k_zts:
                    if struct.unpack_from("<QQ", kb, kdc_s[2] + (zva - kdc_s[0])) != (0, 0):
                        continue
                    s_i = 2
                    k_nr: list[tuple[int, int | None]] = []  # (div, k_reb_va_or_None)
                    while True:
                        sva = zva + s_i * 8
                        if sva in kbinds:
                            bnm, auth, key, _, div, _ = kbinds[sva]
                            if not auth or key != 0:
                                break
                            if "_RESERVED" not in bnm:
                                k_nr.append((div, None))
                        elif sva in kreb:
                            tgt, auth, key, _, div = kreb[sva]
                            if not auth or key != 0:
                                break
                            if not any("_RESERVED" in n for n in kva_nm.get(tgt, ())):
                                k_nr.append((div, tgt))
                        else:
                            break
                        s_i += 1
                    cands = i_vts_by_div.get(tuple(d for d, _ in k_nr), ())
                    chosen = None
                    if len(cands) == 1:
                        chosen = cands[0]
                    elif len(cands) > 1:
                        scored = sorted(
                            (
                                (sum(1 for (_, kt), (_, it) in zip(k_nr, sl_i) if kt is not None and km.get(kt) == it), va_i, sl_i)
                                for va_i, sl_i in cands
                            ),
                            reverse=True,
                        )
                        if scored[0][0] > scored[1][0] and scored[0][0] >= 2:
                            chosen = (scored[0][1], scored[0][2])
                    if chosen is not None:
                        va_i, sl_i = chosen
                        symbols.setdefault(znm, va_i)
                        for (_, kt), (_, it) in zip(k_nr, sl_i):
                            if kt is not None:
                                for nm in kva_nm.get(kt, ()):
                                    if nm not in k_name_to_va:
                                        symbols.setdefault(nm, it)
        if kstubs:
            ke_vm, ke_vs, ke_fo, ke_fs = ks["__TEXT_EXEC"]
            k_sorted = sorted(va for va in kva_nm if ke_vm <= va < ke_vm + ke_vs)
            k_next = {k_sorted[i]: (k_sorted[i + 1] if i + 1 < len(k_sorted) else ke_vm + ke_vs) for i in range(len(k_sorted))}
            i_sorted = sorted(a for a in fs_list if fes.vmaddr <= a < fes.vmaddr + fes.vmsize)
            i_next = {i_sorted[i]: (i_sorted[i + 1] if i + 1 < len(i_sorted) else fes.vmaddr + fes.vmsize) for i in range(len(i_sorted))}
            for kv, iv in km.items():
                if kv not in k_next or iv not in i_next:
                    continue
                kn_w = min((k_next[kv] - kv) // 4, 2500)
                in_w = min((i_next[iv] - iv) // 4, 2500)
                if kn_w <= 0 or in_w <= 0 or (kv - ke_vm) + kn_w * 4 > ke_fs or (iv - fes.vmaddr) + in_w * 4 > fes.filesize:
                    continue
                kws = struct.unpack_from(f"<{kn_w}I", kb, ke_fo + (kv - ke_vm))
                iws = struct.unpack_from(f"<{in_w}I", fk.buf, fes.fileoff + (iv - fes.vmaddr))
                kbl = extract_bl(kws, kv)
                ibl = extract_bl(iws, iv)
                if len(kbl) == len(ibl):
                    for (ki, kt), (ii, it) in zip(kbl, ibl):
                        if ki == ii and kt in kstubs:
                            sym_nm = kstubs[kt]
                            if sym_nm in symbols:
                                continue
                            tgt = _follow_b(it)
                            if sym_nm in k_name_to_va:
                                if not (ie[0] <= tgt < ie[0] + ie[1]):
                                    continue
                            elif sym_nm in sym_owner_exec:
                                lo, hi = sym_owner_exec[sym_nm]
                                if not (lo <= tgt < hi):
                                    continue
                            stub_votes[sym_nm][tgt] += 1

    stub_added = 0
    for nm, ivm in stub_votes.items():
        if nm in symbols:
            continue
        items = sorted(ivm.items(), key=lambda x: -x[1])
        top_iv, top_c = items[0]
        sec_c = items[1][1] if len(items) > 1 else 0
        if top_c >= 2 and (sec_c == 0 or top_c >= 3 * sec_c):
            symbols[nm] = top_iv
            stub_added += 1
    if verbose:
        print(
            f"[{time.time()-t0:.2f}s] {len(kext_pairs)} shared kexts: {total_kext_funcs} funcs, "
            f"stub propagation +{stub_added} syms (total {len(symbols)})"
        )

    # Follow oid_parent of matched _sysctl__security_mac_* OIDs to recover _sysctl__security_mac_children
    if "_sysctl__security_mac_children" not in symbols:
        for nm, iva in list(symbols.items()):
            if nm.startswith("_sysctl__security_mac_") and not nm.endswith("_children"):
                try:
                    raw = struct.unpack_from("<Q", fk.buf, fk.va_to_off(iva))[0]
                except Exception:
                    continue
                d = decode_pac_ptr(raw, fk.base_va)
                if d and d[0] != 0:
                    symbols["_sysctl__security_mac_children"] = d[0]
                    break

    # Recover kext metaClassE pointer slots in top-level __DATA_CONST for matched gMetaClassE globals
    dc_top = fk.segments_by_name["__DATA_CONST"]
    gmc_targets = {iva: nm[:-13] + "9metaClassE" for nm, iva in symbols.items() if nm.endswith("10gMetaClassE")}
    gmc_needed = {iva: mnm for iva, mnm in gmc_targets.items() if mnm not in symbols}
    if gmc_needed:
        for o in range(0, dc_top.filesize - 8, 8):
            r = struct.unpack_from("<Q", fk.buf, dc_top.fileoff + o)[0]
            if r and ((r >> 62) & 1) == 0:
                tgt = fk.base_va + (r & 0x3FFFFFFF)
                mnm = gmc_needed.pop(tgt, None)
                if mnm is not None:
                    symbols[mnm] = dc_top.vmaddr + o
                    if not gmc_needed:
                        break

    # iPadOS compiles with CONFIG_CSR=0; drop any spurious _csr_check / _csr_get_active_config matches
    # so callers (e.g. kextport) emit a proper stub matching cave_csrctl (0x00000fef).
    symbols.pop("_csr_check", None)
    symbols.pop("_csr_get_active_config", None)

    # Set __ZN9IOServiceC1Ev / C2Ev directly after __ZN9IOServiceC2EPK11OSMetaClass (may arrive via stub_votes)
    if "__ZN9IOServiceC2EPK11OSMetaClass" in symbols and "__ZN9IOServiceC1Ev" not in symbols:
        i_ios_c1 = symbols["__ZN9IOServiceC2EPK11OSMetaClass"] + 0x28
        if ie[0] <= i_ios_c1 < ie[0] + ie[3] - 8:
            if struct.unpack_from("<2I", fk.buf, ie[2] + (i_ios_c1 - ie[0])) == (0x52800028, 0xB9000808):
                symbols["__ZN9IOServiceC1Ev"] = i_ios_c1
                symbols.setdefault("__ZN9IOServiceC2Ev", i_ios_c1)

    # Resolve OSMetaClass::checkMetaCastWithName(const char*, const OSMetaClassBase*)
    cmcn = "__ZN11OSMetaClass21checkMetaCastWithNameEPKcPK15OSMetaClassBase"
    wcn = "__ZN8OSSymbol17withCStringNoCopyEPKc"
    if cmcn not in symbols and cmcn in k_name_to_va and wcn in symbols:
        k_cmcn = k_name_to_va[cmcn]
        k_h10 = _hash_words(struct.unpack_from("<10I", kbuf, ke[2] + (k_cmcn - ke[0])))
        want_wcn = symbols[wcn]
        for iv in i_starts:
            if ie[0] <= iv < ie[0] + ie[3] - 40:
                ws10 = struct.unpack_from("<10I", fk.buf, ie[2] + (iv - ie[0]))
                if _hash_words(ws10) == k_h10:
                    if any(t == want_wcn for _, t in extract_bl(ws10, iv)):
                        symbols[cmcn] = iv
                        break

    # Collapse unambiguous vcall_shifts: (mac_off, div) -> ipad_off
    unambig_shifts = {}
    ambig_shifts = 0
    for (mo, div), iset in vcall_shifts.items():
        if len(iset) == 1:
            unambig_shifts[f"{mo:#x}:{div:#x}"] = next(iter(iset))
        else:
            ambig_shifts += 1
    if verbose:
        print(f"[{time.time()-t0:.2f}s] vcall shifts: {len(unambig_shifts)} unambiguous, {ambig_shifts} ambiguous")

    return {
        "base_va": fk.base_va,
        "symbols": symbols,
        "vcall_shifts": unambig_shifts,
        "vtables": {nm: {"kdk": kva, "ipad": iva} for nm, (kva, _, iva, _) in vt_matched.items()},
    }


if __name__ == "__main__":
    import sys
    scratch = get_scratch_dir()
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(os.environ.get("MACOSONIPAD_SYMMAP") or (scratch / "symmap_24C69_ipad8b.json"))
    ipad_kc = Path(sys.argv[2]) if len(sys.argv) > 2 else scratch / "fw/dec/ipad_24C69/kernelcache.release.ipad8b.decompressed"
    res = build_symbol_map(ipad_kc)
    out_path.write_text(json.dumps(res))
    print(f"Wrote {out_path} ({out_path.stat().st_size // 1024} KB)")

    syms = res["symbols"]
    for kn in ("Quarantine", "AppleVPCredentialManager", "IOBluetoothFamily", "AppleVPKeyStore", "Sandbox"):
        p = KDK_DEFAULT_ROOT / "Extensions" / f"{kn}.kext/Contents/MacOS/{kn}"
        undefs = [
            u.strip()
            for u in subprocess.check_output(["nm", "-arch", "arm64e", "-u", str(p)]).decode().splitlines()
            if u.strip() and "_RESERVED" not in u
        ]
        hit = [u for u in undefs if u in syms]
        miss = [u for u in undefs if u not in syms]
        print(f"  {kn:26s}: {len(hit):3d}/{len(undefs):3d} ({100*len(hit)/max(1,len(undefs)):5.1f}%) | miss={len(miss)}")
