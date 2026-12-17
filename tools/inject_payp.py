#!/usr/bin/env python3
"""Inject stock PAYP kernelcache properties (kcrf/kcrz/kcwf/kcwz/kcep/kclf/kclo/kclz)
and version string from a donor IPSW kernelcache IM4P into a generated IM4P.

Usage:
    tools/inject_payp.py <donor.ipsw> <kernelcache.im4p> [kernelcache-entry-name]
"""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path


def _parse_der(buf: bytes, pos: int = 0) -> tuple[int, bytes, int, bytes]:
    start = pos
    tag = buf[pos]
    pos += 1
    length = buf[pos]
    pos += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[pos : pos + n], "big")
        pos += n
    end = pos + length
    return tag, buf[pos:end], end, buf[start:end]


def _encode_der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _split_seq(im4p_bytes: bytes) -> list[tuple[int, bytes, bytes]]:
    tag, seq, _, _ = _parse_der(im4p_bytes, 0)
    if tag != 0x30:
        raise ValueError(f"Expected ASN.1 SEQUENCE (0x30), got {tag:#x}")
    elems: list[tuple[int, bytes, bytes]] = []
    pos = 0
    while pos < len(seq):
        t, v, pos, raw = _parse_der(seq, pos)
        elems.append((t, v, raw))
    return elems


def inject_payp(donor_ipsw: Path, im4p_path: Path, kc_member: str | None = None) -> bool:
    with zipfile.ZipFile(donor_ipsw) as z:
        if kc_member is None:
            cands = [n for n in z.namelist() if n.startswith("kernelcache.release.") and "/" not in n]
            if not cands:
                raise LookupError(f"No kernelcache.release.* found in {donor_ipsw}")
            kc_member = cands[0]
        donor_bytes = z.read(kc_member)

    donor_elems = _split_seq(donor_bytes)
    payp = next((raw for t, v, raw in donor_elems if t == 0xA0 and b"PAYP" in v), None)
    if payp is None:
        return False

    our_elems = _split_seq(im4p_path.read_bytes())
    # Strip any existing PAYP tag 0xA0 so repeated runs are idempotent
    base_elems = [raw for t, _, raw in our_elems if t != 0xA0]
    # Preserve donor version string (element [2]) if ours is empty
    if len(base_elems) >= 3 and our_elems[2][1] == b"" and len(donor_elems) >= 3:
        base_elems[2] = donor_elems[2][2]
    new_seq = b"".join(base_elems) + payp
    im4p_path.write_bytes(b"\x30" + _encode_der_len(len(new_seq)) + new_seq)
    return True


def main() -> int:
    if len(sys.argv) < 3:
        print(f"usage: {sys.argv[0]} <donor.ipsw> <kernelcache.im4p> [kc_member]", file=sys.stderr)
        return 2
    ok = inject_payp(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else None)
    print(f"PAYP {'injected' if ok else 'not present in donor'}: {sys.argv[2]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
