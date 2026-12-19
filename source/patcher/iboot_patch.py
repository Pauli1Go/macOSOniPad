"""iBSS / iBEC binary patcher for Apple T8027 (A12Z) mBoot-20457 (iPadOS 27.3 24C65) & iBoot-11881 (22G100).

Patches:
  1. image4_validate_property_callback -> `mov w0, #0; ret` (accepts modified DT/TC/KC/FW IMG4s
     while keeping real IM4M structural validation intact).
  2. (iBEC mode) Bounds-safe boot-args injection into the non-ramdisk default boot-args path
     (`x21 = start`, `x24 = x21 + len + 1`), bypassing NVRAM and allowed-boot-args filtering.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

PACIBSP = 0xD503237F
MOV_W0_0 = 0x52800000
RET = 0xD65F03C0


@dataclass
class IBootPatchReport:
    img4_cb_off: int
    bootargs_site_off: int | None
    bootargs_cave_off: int | None
    bootargs: str | None


def _find_ekey_callback(buf: bytearray) -> int:
    """Locate image4_validate_property_callback via the 'EKEY' (0x454B4559) anchor."""
    n = len(buf) // 4
    words = struct.unpack_from(f"<{n}I", buf, 0)
    ekey_off = None
    for i in range(n - 1):
        w0, w1 = words[i], words[i + 1]
        # movz wN, #0x4559 ; movk wN, #0x454b, lsl #16
        if (w0 & 0xFFFFFFE0) == 0x5288AB20 and (w1 & 0xFFFFFFE0) == 0x72A8A960:
            if (w0 & 0x1F) == (w1 & 0x1F):
                ekey_off = i * 4
                break
    if ekey_off is None:
        raise LookupError("Could not find 'EKEY' immediate sequence in iBoot binary")

    # Walk back up to 0x400 instructions to the enclosing pacibsp prologue
    for back in range(1, 0x400):
        idx = (ekey_off // 4) - back
        if idx < 0:
            break
        if words[idx] == PACIBSP:
            return idx * 4
    raise LookupError(f"Found EKEY at {ekey_off:#x} but no preceding pacibsp prologue")


def _find_zero_cave(buf: bytearray, size: int, min_off: int = 0x100000, max_off: int | None = 0x150000) -> int:
    need = ((size + 15) // 16) * 16
    guard = 0x20
    # Strictly prefer mapped .rodata/.cstring region (0x100000..0x150000) rather than
    # trailing metadata/BSS/signature padding near EOF (which breaks iBoot startup on T8027).
    ranges = [(min_off, min(len(buf), max_off))] if max_off is not None else []
    ranges.append((min_off, len(buf)))
    for lo, hi in ranges:
        pos = ((hi - 16) // 16) * 16
        while pos > lo:
            if buf[pos : pos + 16] == b"\x00" * 16:
                end = pos + 16
                while pos > lo and buf[pos - 16 : pos] == b"\x00" * 16:
                    pos -= 16
                if end - pos >= need + 2 * guard:
                    return ((pos + guard + 15) // 16) * 16
            pos -= 16
    raise RuntimeError(f"No {size}-byte zero cave found in iBoot image")


def _encode_adrp(pc: int, target: int, rd: int) -> int:
    delta_pages = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    if not (-(1 << 20) <= delta_pages < (1 << 20)):
        raise ValueError(f"ADRP target {target:#x} out of range from {pc:#x}")
    immlo = delta_pages & 0x3
    immhi = (delta_pages >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _encode_add_imm(rd: int, rn: int, imm12: int) -> int:
    if not (0 <= imm12 < 0x1000):
        raise ValueError(f"ADD imm12 {imm12:#x} out of range")
    return 0x91000000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _find_mboot_default_bootargs_site(buf: bytearray) -> tuple[int, int, int]:
    """Locate the non-ramdisk default boot-args load in mBoot:
        adrp xR, #empty_str_page
        add  xR, xR, #empty_str_off   (pointing to NUL byte "")
        add  xE, xR, #1
        b    #snprintf_target
    Register-agnostic across T8020/T8027/T8030 (e.g. x21/x24 on A12Z, x25/x22 on A13).
    Returns (site_off, str_reg, end_reg).
    """
    rd_off = buf.find(b"rd=md0\x00")
    if rd_off == -1:
        raise LookupError("'rd=md0' string not found in iBEC")

    n = len(buf) // 4
    words = struct.unpack_from(f"<{n}I", buf, 0)

    # Locate the ADRP+ADD referencing rd=md0
    rd_page, rd_lo = rd_off & ~0xFFF, rd_off & 0xFFF
    rd_xref = None
    for i in range(n - 4):
        w = words[i]
        if (w & 0x9F000000) == 0x90000000:
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            pc = i * 4
            if (pc & ~0xFFF) + (imm << 12) == rd_page:
                reg = w & 0x1F
                w2 = words[i + 1]
                if (w2 & 0xFFC003E0) == (0x91000000 | (reg << 5)) and ((w2 >> 10) & 0xFFF) == rd_lo:
                    rd_xref = pc
                    break
    if rd_xref is None:
        raise LookupError("Could not locate ADRP+ADD xref to 'rd=md0' in iBEC")

    # Search forward up to +0x200 bytes for: adrp xR, ... ; add xR, xR, #... ; add xE, xR, #1 ; b ...
    start_idx = rd_xref // 4
    for i in range(start_idx, min(n - 4, start_idx + 0x100)):
        w0, w1, w2, w3 = words[i : i + 4]
        if (w0 & 0x9F000000) != 0x90000000:
            continue
        r_str = w0 & 0x1F
        if (w1 & 0xFFC003FF) != (0x91000000 | (r_str << 5) | r_str):
            continue
        if (w2 & 0xFFFFFFE0) != (0x91000400 | (r_str << 5)):
            continue
        r_end = w2 & 0x1F
        is_b = (w3 & 0xFC000000) == 0x14000000
        if is_b and r_str >= 19 and r_end >= 19:
            imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            pc = i * 4
            target = (pc & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF)
            if target < len(buf) and buf[target] == 0:
                return pc, r_str, r_end
    raise LookupError(f"Could not find bounds-safe default boot-args site after rd=md0 ({rd_xref:#x})")


def patch_iboot(
    in_path: str | Path,
    out_path: str | Path,
    bootargs: str | None = None,
    redirect_ramdisk: bool = False,
) -> IBootPatchReport:
    buf = bytearray(Path(in_path).read_bytes())

    cb_off = _find_ekey_callback(buf)
    struct.pack_into("<II", buf, cb_off, MOV_W0_0, RET)

    ba_site = None
    ba_cave = None
    if bootargs is not None:
        raw_ba = bootargs.encode("ascii") + b"\x00"
        if len(raw_ba) >= 0x3F0:
            raise ValueError(f"boot-args too long ({len(raw_ba)} bytes; max < 0x3F0)")
        ba_site, r_str, r_end = _find_mboot_default_bootargs_site(buf)
        ba_cave = _find_zero_cave(buf, len(raw_ba))
        buf[ba_cave : ba_cave + len(raw_ba)] = raw_ba

        w0 = _encode_adrp(ba_site, ba_cave, r_str)
        w1 = _encode_add_imm(r_str, r_str, ba_cave & 0xFFF)
        w2 = _encode_add_imm(r_end, r_str, len(raw_ba))
        struct.pack_into("<III", buf, ba_site, w0, w1, w2)

        if redirect_ramdisk:
            # Redirect the preceding ramdisk boot-args branches (b #merge / cbz w0, #rd_buf)
            # directly to ba_site so ramdisk boots also receive our custom boot-args.
            b_insn = struct.unpack_from("<I", buf, ba_site + 12)[0]
            imm26 = b_insn & 0x3FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            merge_pc = (ba_site + 12) + imm26 * 4
            for scan in range(max(0, ba_site - 0x80), ba_site, 4):
                w = struct.unpack_from("<I", buf, scan)[0]
                if (w & 0xFC000000) == 0x14000000:
                    d = w & 0x3FFFFFF
                    if d & (1 << 25):
                        d -= 1 << 26
                    if scan + d * 4 == merge_pc:
                        nd = (ba_site - scan) // 4
                        struct.pack_into("<I", buf, scan, 0x14000000 | (nd & 0x3FFFFFF))
                elif (w & 0xFF00001F) == 0x34000000:
                    d = (w >> 5) & 0x7FFFF
                    if d & (1 << 18):
                        d -= 1 << 19
                    tgt = scan + d * 4
                    if ba_site < tgt <= merge_pc:
                        nd = (ba_site - scan) // 4
                        struct.pack_into("<I", buf, scan, 0x34000000 | ((nd & 0x7FFFF) << 5))

    Path(out_path).write_bytes(buf)
    return IBootPatchReport(
        img4_cb_off=cb_off,
        bootargs_site_off=ba_site,
        bootargs_cave_off=ba_cave,
        bootargs=bootargs,
    )
