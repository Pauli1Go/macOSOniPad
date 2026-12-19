#!/usr/bin/env python3
"""Rewrite LC_BUILD_VERSION platform from PLATFORM_IOS (2) to PLATFORM_MACOS (1) and ad-hoc resign.

Used when transplanting iPadOS 27.3 (24C65) AGXMetalA12 / AGXCompilerCore / GPUCompiler
binaries into macOS 27.3 (26C60) so macOS dyld accepts them natively.
"""

from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_SOURCE_VERSION = 0x2A
LC_BUILD_VERSION = 0x32
PLATFORM_MACOS = 1


def _rewrite_load_commands(
    buf: bytearray,
    base: int,
    dylib_map: dict[str, str],
    add_dylibs: list[str],
    weaken_dylibs: set[str],
) -> tuple[int, int]:
    """Rewrite LC_LOAD_DYLIB paths, weaken optional deps, and append new LC_LOAD_DYLIBs in pure Python.

    Does not invoke `install_name_tool`, which rejects uncached Mach-Os whose appended
    LC_DYLD_CHAINED_FIXUPS blob sits after LC_SYMTAB inside __LINKEDIT.
    """
    magic, _cputype, _cpusub, _ftype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
        "<IIIIIIII", buf, base
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"Expected 64-bit Mach-O at {base:#x}, got {magic:#x}")

    pos = base + 32
    min_sect_off = 1 << 60
    cmds: list[bytes] = []
    present_dylibs: set[str] = set()
    rewritten = 0
    has_codesig = False

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, pos)
        raw_cmd = bytes(buf[pos : pos + cmdsize])
        if cmd == LC_CODE_SIGNATURE:
            has_codesig = True
        elif cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", buf, pos + 64)[0]
            sp = pos + 72
            for _ in range(nsects):
                foff = struct.unpack_from("<I", buf, sp + 48)[0]
                if 0 < foff < min_sect_off:
                    min_sect_off = foff
                sp += 80
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB):
            name_off, ts, cur_ver, compat_ver = struct.unpack_from("<IIII", raw_cmd, 8)
            dep = raw_cmd[name_off:].split(b"\x00", 1)[0].decode("utf-8")
            new_dep = dylib_map.get(dep, dep)
            new_cmd = LC_LOAD_WEAK_DYLIB if (dep in weaken_dylibs or new_dep in weaken_dylibs) else cmd
            if new_dep != dep or new_cmd != cmd:
                dep_bytes = new_dep.encode("utf-8")
                new_size = (24 + len(dep_bytes) + 1 + 7) & ~7
                entry = bytearray(new_size)
                struct.pack_into("<IIIIII", entry, 0, new_cmd, new_size, 24, ts, cur_ver, compat_ver)
                entry[24 : 24 + len(dep_bytes)] = dep_bytes
                raw_cmd = bytes(entry)
                rewritten += 1
            present_dylibs.add(new_dep)
        cmds.append(raw_cmd)
        pos += cmdsize

    added = 0
    for install_name in add_dylibs:
        if install_name in present_dylibs:
            continue
        dep_bytes = install_name.encode("utf-8")
        new_size = (24 + len(dep_bytes) + 1 + 7) & ~7
        entry = bytearray(new_size)
        struct.pack_into("<IIIIII", entry, 0, LC_LOAD_DYLIB, new_size, 24, 2, 0x00010000, 0x00010000)
        entry[24 : 24 + len(dep_bytes)] = dep_bytes
        cmds.append(bytes(entry))
        present_dylibs.add(install_name)
        added += 1
        print(f"  Appended LC_LOAD_DYLIB: {install_name} (+{new_size} B)")

    blob = b"".join(cmds)
    codesig_reserve = 0 if has_codesig else 16
    if 32 + len(blob) + codesig_reserve > min_sect_off:
        # Drop purely informational/optional load commands if header padding is tight
        for droppable in (LC_FUNCTION_STARTS, LC_DATA_IN_CODE, LC_SOURCE_VERSION):
            if 32 + len(blob) + codesig_reserve <= min_sect_off:
                break
            new_cmds = [c for c in cmds if struct.unpack_from("<I", c, 0)[0] != droppable]
            if len(new_cmds) != len(cmds):
                cmds = new_cmds
                blob = b"".join(cmds)
    if 32 + len(blob) + codesig_reserve > min_sect_off:
        raise RuntimeError(
            f"Not enough Mach-O header padding for rewritten load commands "
            f"({32 + len(blob) + codesig_reserve} B needed, first section @ {min_sect_off:#x})"
        )

    old_end = base + 32 + sizeofcmds
    new_end = base + 32 + len(blob)
    buf[base + 32 : new_end] = blob
    if new_end < old_end:
        buf[new_end:old_end] = b"\x00" * (old_end - new_end)
    struct.pack_into("<II", buf, base + 16, len(cmds), len(blob))
    if rewritten:
        print(f"  Rewrote {rewritten} LC_LOAD_DYLIB entries in-place")
    return rewritten, added


def _patch_slice(buf: bytearray, base: int, minos: int, sdk: int) -> int:
    magic, _cputype, _cpusub, _ftype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from(
        "<IIIIIIII", buf, base
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"Expected 64-bit Mach-O at {base:#x}, got {magic:#x}")
    off = base + 32
    patched = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmd == LC_BUILD_VERSION:
            old_plat, old_min, old_sdk, ntools = struct.unpack_from("<IIII", buf, off + 8)
            struct.pack_into("<IIII", buf, off + 8, PLATFORM_MACOS, minos, sdk, ntools)
            print(
                f"  LC_BUILD_VERSION @ {off:#x}: platform {old_plat} -> {PLATFORM_MACOS}, "
                f"minos {old_min:#x} -> {minos:#x}, sdk {old_sdk:#x} -> {sdk:#x}"
            )
            patched += 1
        off += cmdsize
    return patched


# Verified 24C65 iOS flat framework path -> 26C60 macOS DSC versioned install name map
IOS_TO_MACOS_DYLIB_MAP: dict[str, str] = {
    "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation":
        "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
    "/System/Library/Frameworks/Foundation.framework/Foundation":
        "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation",
    "/System/Library/Frameworks/IOSurface.framework/IOSurface":
        "/System/Library/Frameworks/IOSurface.framework/Versions/A/IOSurface",
    "/System/Library/Frameworks/Metal.framework/Metal":
        "/System/Library/Frameworks/Metal.framework/Versions/A/Metal",
    "/System/Library/PrivateFrameworks/AggregateDictionary.framework/AggregateDictionary":
        "/System/Library/PrivateFrameworks/AggregateDictionary.framework/Versions/A/AggregateDictionary",
    "/System/Library/PrivateFrameworks/CoreAnalytics.framework/CoreAnalytics":
        "/System/Library/PrivateFrameworks/CoreAnalytics.framework/Versions/A/CoreAnalytics",
    "/System/Library/PrivateFrameworks/GPURawCounter.framework/GPURawCounter":
        "/System/Library/PrivateFrameworks/GPURawCounter.framework/Versions/A/GPURawCounter",
    "/System/Library/PrivateFrameworks/IOAccelerator.framework/IOAccelerator":
        "/System/Library/PrivateFrameworks/IOAccelerator.framework/Versions/A/IOAccelerator",
    "/System/Library/PrivateFrameworks/IOGPU.framework/IOGPU":
        "/System/Library/PrivateFrameworks/IOGPU.framework/Versions/A/IOGPU",
}


def retag_macho(
    path: Path,
    minos: int = 0x001B0300,
    sdk: int = 0x001B0300,
    resign: bool = True,
    add_dylibs: list[str] | None = None,
    weaken_dylibs: set[str] | None = None,
    replace_dylibs: dict[str, str] | None = None,
) -> None:
    buf = bytearray(path.read_bytes())
    magic_be = struct.unpack_from(">I", buf, 0)[0]
    count = 0
    slices: list[int] = []
    if magic_be == FAT_MAGIC:
        nfat = struct.unpack_from(">I", buf, 4)[0]
        for i in range(nfat):
            _ct, _cs, foff, _sz, _al = struct.unpack_from(">IIIII", buf, 8 + i * 20)
            slices.append(foff)
    else:
        slices.append(0)
    merged_map = dict(IOS_TO_MACOS_DYLIB_MAP)
    if replace_dylibs:
        merged_map.update(replace_dylibs)
    for foff in slices:
        count += _patch_slice(buf, foff, minos, sdk)
        _rewrite_load_commands(
            buf,
            foff,
            merged_map,
            add_dylibs=add_dylibs or [],
            weaken_dylibs=weaken_dylibs or set(),
        )
    if count == 0:
        raise RuntimeError(f"No LC_BUILD_VERSION load command found in {path}")
    path.write_bytes(buf)
    if resign:
        subprocess.run(["/usr/bin/codesign", "-f", "-s", "-", "--timestamp=none", str(path)], check=True)


if __name__ == "__main__":
    import argparse
    import shutil

    ap = argparse.ArgumentParser(description="Retag iOS Mach-O binaries to PLATFORM_MACOS (27.3)")
    ap.add_argument("--add-dylib", action="append", default=[], help="Append LC_LOAD_DYLIB install name")
    ap.add_argument("--weaken-dylib", action="append", default=[], help="Convert matching LC_LOAD_DYLIB to LC_LOAD_WEAK_DYLIB")
    ap.add_argument("--replace-dylib", action="append", default=[], help="Rewrite LC_LOAD_DYLIB OLD=NEW in place")
    ap.add_argument("-o", "--output", default=None, help="Output path (only with single input Mach-O)")
    ap.add_argument("machos", nargs="+", help="Target Mach-O file(s)")
    args = ap.parse_args()
    replace_map: dict[str, str] = {}
    for item in args.replace_dylib:
        if "=" not in item:
            raise SystemExit(f"--replace-dylib must be OLD=NEW, got {item!r}")
        old, new = item.split("=", 1)
        replace_map[old] = new
    if args.output and len(args.machos) != 1:
        raise SystemExit("--output requires exactly one input Mach-O")
    for arg in args.machos:
        p = Path(arg)
        dst = Path(args.output) if args.output else p
        if dst != p:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dst)
        print(f"Retagging {dst} -> PLATFORM_MACOS (27.3)...")
        retag_macho(dst, add_dylibs=args.add_dylib, weaken_dylibs=set(args.weaken_dylib), replace_dylibs=replace_map)
