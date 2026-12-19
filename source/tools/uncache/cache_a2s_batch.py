#!/usr/bin/env python3
"""Fast, exact Darwin 27 a2sb adapter for uncache.py.

Based on VirtualMacOniPad's cache-a2s-batch.py (MIT), extended to also decode
direct ARM64 cache branch-island stubs (`adrp x16; add x16; br x16`) and
batch-resolve any remaining non-exported symbols via `ipsw-a2sb` DirectLookup
(avoiding `ipsw`'s Darwin 27 `.a2s` ObjC-v4 corruption).
"""
import argparse
import json
import logging
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

from DyldExtractor.converter import slide_info
from DyldExtractor.dyld.dyld_context import DyldContext
from DyldExtractor.dyld.dyld_structs import dyld_cache_header
from DyldExtractor.dyld.dyld_trie import ReadExports


def resolve_stub_hops(cache, address, depth=0):
    """Recognize cache branch-island stubs and return all candidate hops in order.

    Returns a list of ("slot", got_va) or ("direct", target_va) tuples (nearest first),
    so callers match the first exported symbol without overshooting into an internal tail call.
    """
    converted = cache.convertAddr(address)
    if not converted or depth > 6:
        return []
    offset, context = converted
    words = context.readFormat("<IIII", offset)
    # Direct unconditional B
    if words[0] & 0xFC000000 == 0x14000000:
        displacement = words[0] & 0x3FFFFFF
        if displacement & 0x2000000:
            displacement -= 0x4000000
        target = address + displacement * 4
        return [("direct", target)] + resolve_stub_hops(cache, target, depth + 1)
    registers, loads = {}, {}
    for i, word in enumerate(words):
        pc = address + i * 4
        if word & 0x9F000000 == 0x90000000:  # ADRP
            immediate = ((word >> 29) & 3) | (((word >> 5) & 0x7FFFF) << 2)
            if immediate & 0x100000:
                immediate -= 0x200000
            registers[word & 31] = (pc & ~0xFFF) + immediate * 4096
        elif word & 0x9F000000 == 0x10000000:  # ADR
            immediate = ((word >> 29) & 3) | (((word >> 5) & 0x7FFFF) << 2)
            if immediate & 0x100000:
                immediate -= 0x200000
            registers[word & 31] = pc + immediate
        elif word & 0xFF800000 == 0xD2800000:  # MOVZ Xd, #imm16, lsl #shift
            hw = (word >> 21) & 3
            registers[word & 31] = ((word >> 5) & 0xFFFF) << (hw * 16)
        elif word & 0xFF800000 == 0xF2800000:  # MOVK Xd, #imm16, lsl #shift
            hw = (word >> 21) & 3
            rd = word & 31
            cur = registers.get(rd, 0) & ~(0xFFFF << (hw * 16))
            registers[rd] = cur | (((word >> 5) & 0xFFFF) << (hw * 16))
        elif word & 0xFFC00000 == 0x91000000 and (word >> 5) & 31 in registers:  # ADD imm
            registers[word & 31] = registers[(word >> 5) & 31] + ((word >> 10) & 0xFFF)
        elif word & 0x3F200000 == 0x0B000000 and (word & 0x80000000):  # ADD/SUB shifted reg (64-bit)
            rn, rm = (word >> 5) & 31, (word >> 16) & 31
            if rn in registers and rm in registers:
                shift_type = (word >> 22) & 3
                imm6 = (word >> 10) & 0x3F
                val = registers[rm]
                if shift_type == 0:
                    val <<= imm6
                elif shift_type == 1:
                    val >>= imm6
                if word & 0x40000000:  # SUB
                    registers[word & 31] = (registers[rn] - val) & 0xFFFFFFFFFFFFFFFF
                else:  # ADD
                    registers[word & 31] = (registers[rn] + val) & 0xFFFFFFFFFFFFFFFF
        elif word & 0xFFC00000 == 0xF9400000 and (word >> 5) & 31 in registers:  # LDR Xd, [Xn, #uimm*8]
            loads[word & 31] = registers[(word >> 5) & 31] + ((word >> 10) & 0xFFF) * 8
        elif word & 0xFFFFFC00 == 0xD71F0800:  # BRAA / BRAB
            rn = (word >> 5) & 31
            if rn in loads:
                return [("slot", loads[rn])]
        elif word & 0xFFFFFC1F == 0xD61F0000:  # BR Xn
            rn = (word >> 5) & 31
            if rn in loads:
                return [("slot", loads[rn])]
            if rn in registers:
                target = registers[rn]
                return [("direct", target)] + resolve_stub_hops(cache, target, depth + 1)
    return []


def selector_stub(cache, address):
    converted = cache.convertAddr(address)
    if not converted:
        return None
    offset, context = converted
    adrp, add, branch = context.readFormat("<III", offset)
    if adrp & 0x9F00001F != 0x90000001 or add & 0xFFC003FF != 0x91000021:
        return None
    if branch & 0xFC000000 != 0x14000000:
        return None
    immediate = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7FFFF) << 2)
    if immediate & 0x100000:
        immediate -= 0x200000
    name_address = (address & ~0xFFF) + immediate * 4096 + ((add >> 10) & 0xFFF)
    converted_name = cache.convertAddr(name_address)
    if not converted_name:
        return None
    name_offset, name_context = converted_name
    name_data = bytes(name_context.getBytes(name_offset, 256))
    if b"\0" not in name_data:
        return None
    name_bytes = name_data.split(b"\0", 1)[0]
    if not name_bytes or not all(32 <= byte < 127 for byte in name_bytes):
        return None
    displacement = branch & 0x3FFFFFF
    if displacement & 0x2000000:
        displacement -= 0x4000000
    return address + 8 + displacement * 4, name_bytes.decode()


def exported_symbols(cache_path, wanted):
    result = {}
    with cache_path.open("rb") as stream:
        cache = DyldContext(stream)
        subfiles = cache.addSubCaches(cache_path)
        try:
            mappings = slide_info._getMappingInfo(SimpleNamespace(
                dyldCtx=cache, logger=logging.getLogger(__name__)))
            destinations = {}
            stub_destinations = {}
            selector_stubs = {}
            strings = set()
            for address in wanted:
                converted = cache.convertAddr(address)
                if not converted:
                    continue
                offset, context = converted
                for info in mappings:
                    if info.mapping.address <= address < info.mapping.address + info.mapping.size:
                        raw = context.readFormat("<Q", offset)[0]
                        if info.slideInfo.version == 5 and address % 8 == 0:
                            destinations[address] = slide_info.decodeV5Pointer(raw, info.slideInfo.value_add)[0]
                        break
                else:
                    # Check stub/selector before ASCII string heuristic, because
                    # some ARM64 instructions happen to contain printable bytes.
                    selector = selector_stub(cache, address)
                    if selector:
                        selector_stubs[address] = selector
                        continue
                    hops = resolve_stub_hops(cache, address)
                    if hops:
                        resolved_hops = []
                        for kind, target in hops:
                            if kind == "direct":
                                resolved_hops.append(target)
                            else:
                                conv_slot = cache.convertAddr(target)
                                if conv_slot:
                                    slot_offset, slot_context = conv_slot
                                    for info in mappings:
                                        if info.mapping.address <= target < info.mapping.address + info.mapping.size:
                                            if info.slideInfo.version == 5 and target % 8 == 0:
                                                raw = slot_context.readFormat("<Q", slot_offset)[0]
                                                resolved_hops.append(slide_info.decodeV5Pointer(raw, info.slideInfo.value_add)[0])
                                            break
                        if resolved_hops:
                            stub_destinations[address] = resolved_hops
                        continue
                    raw_string = bytes(context.getBytes(offset, 256)).split(b"\0")[0]
                    if raw_string and all(32 <= byte < 127 for byte in raw_string):
                        strings.add(address)
            interesting = (wanted | set(destinations.values())
                           | {t for ts in stub_destinations.values() for t in ts}
                           | {target for target, _ in selector_stubs.values()})
            names = {}
            for image in cache.images:
                offset, context = cache.convertAddr(image.address)
                ncmds = struct.unpack_from("<I", context.file, offset + 16)[0]
                command_offset = offset + 32
                export = linkedit = None
                image_path = cache.readString(image.pathFileOffset)[:-1].decode()
                for _ in range(ncmds):
                    cmd, size = struct.unpack_from("<II", context.file, command_offset)
                    if size < 8:
                        raise ValueError("Invalid Mach-O load command")
                    if cmd == 0x19:
                        name = bytes(context.file[command_offset + 8:command_offset + 24]).split(b"\0")[0]
                        if name == b"__LINKEDIT":
                            linkedit = struct.unpack_from("<Q", context.file, command_offset + 24)[0]
                    elif cmd == 0x80000033:
                        export = struct.unpack_from("<II", context.file, command_offset + 8)
                    elif cmd in (0x22, 0x80000022):
                        old_export = struct.unpack_from("<II", context.file, command_offset + 40)
                        if old_export[1]:
                            export = old_export
                    command_offset += size
                if not export or not export[1] or linkedit is None:
                    continue
                link_context = cache.convertAddr(linkedit)[1]
                for symbol in ReadExports(link_context.file, *export):
                    if symbol.flags & 0x08:  # re-export
                        continue
                    address = symbol.address if symbol.flags & 3 == 2 else image.address + symbol.address
                    if address in interesting:
                        name = symbol.name.rstrip(b"\0").decode()
                        previous = names.get(address)
                        if previous is None or previous[0].startswith(("__got.", "_ptr.")):
                            names[address] = name, image_path
            for address in wanted:
                if address in names:
                    result[address] = names[address]
                elif destinations.get(address) in names:
                    name, image_path = names[destinations[address]]
                    if name != "_OBJC_CLASS_$_Protocol":
                        name = "__got." + name
                    result[address] = name, image_path
                elif address in stub_destinations:
                    for t in stub_destinations[address]:
                        if t in names:
                            result[address] = names[t]
                            break
                elif address in selector_stubs:
                    target, selector = selector_stubs[address]
                    if names.get(target, (None,))[0] == "_objc_msgSend":
                        result[address] = "_objc_msgSend$" + selector, names[target][1]
                elif address in strings:
                    result[address] = None, None
        finally:
            for subfile in subfiles:
                subfile.close()
    return result, stub_destinations, destinations


def batch_resolve_direct(a2sb_binary, cache_path, addresses):
    """Single-invocation DirectLookupSymbol via ipsw-a2sb (no .a2s cache)."""
    if not addresses or not a2sb_binary:
        return {}
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".addrs") as tf:
        for addr in sorted(addresses):
            tf.write(hex(addr) + "\n")
        tf_path = tf.name
    try:
        res = subprocess.run(
            [a2sb_binary, "--no-color", "dyld", "a2sb", str(cache_path), tf_path],
            text=True, capture_output=True, check=True)
    finally:
        os.unlink(tf_path)
    out = re.sub(r"\x1b\[[0-9;]*m", "", res.stdout)
    found = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0].startswith("0x"):
            addr = int(parts[0], 16)
            sym = parts[1].strip()
            img = parts[2].strip() if len(parts) > 2 else ""
            if sym and sym != "?" and " + " not in sym:
                found[addr] = (sym, img or None)
    return found


def main():
    arguments = sys.argv[1:]
    if arguments[:3] != ["--no-color", "dyld", "a2sb"]:
        raise SystemExit("This adapter only implements dyld a2sb")
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", required=True)
    parser.add_argument("dsc", type=Path)
    parser.add_argument("addresses", type=Path)
    args = parser.parse_args(arguments[3:])
    a2sb_bin = os.environ.get("VZ_A2SB_BIN", "")
    wanted = {int(line, 0) for line in args.addresses.read_text().split()}
    memo_path = Path(args.cache + ".v2.batch.json")
    with args.dsc.open("rb") as stream:
        stream.seek(dyld_cache_header.uuid.offset)
        cache_uuid = stream.read(16).hex()
    memo = {}
    if memo_path.exists():
        saved = json.loads(memo_path.read_text())
        if saved.get("uuid") == cache_uuid:
            memo = saved.get("symbols", {})
    missing = {address for address in wanted
               if hex(address) not in memo or memo[hex(address)][0] == "?"}
    symbols, stub_dests, got_dests = ({}, {}, {})
    if missing:
        symbols, stub_dests, got_dests = exported_symbols(args.dsc, missing)
        # Any still-unresolved addresses (or their decoded stub/GOT targets): batch direct lookup!
        still_missing = [a for a in missing if a not in symbols]
        if still_missing and a2sb_bin:
            query_addrs = set()
            for a in still_missing:
                if a in stub_dests:
                    query_addrs.update(stub_dests[a])
                elif a in got_dests:
                    query_addrs.add(got_dests[a])
                else:
                    query_addrs.add(a)
            direct = batch_resolve_direct(a2sb_bin, args.dsc, query_addrs)
            for a in still_missing:
                if a in stub_dests:
                    for t in stub_dests[a]:
                        if t in direct:
                            symbols[a] = direct[t]
                            break
                elif a in got_dests and got_dests[a] in direct:
                    nm, img = direct[got_dests[a]]
                    if nm != "_OBJC_CLASS_$_Protocol":
                        nm = "__got." + nm
                    symbols[a] = (nm, img)
                elif a in direct:
                    symbols[a] = direct[a]
    for address in sorted(wanted):
        name, image_path = symbols.get(address, memo.get(hex(address), (None, None)))
        memo[hex(address)] = [name, image_path]
        print(f"{address:#x}\t{name or ''}\t{image_path or ''}", flush=True)
    temporary = memo_path.with_suffix(memo_path.suffix + ".tmp")
    temporary.write_text(json.dumps({"uuid": cache_uuid, "symbols": memo}))
    temporary.replace(memo_path)


if __name__ == "__main__":
    main()
