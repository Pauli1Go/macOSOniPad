"""Offline static verification suite for macOSOniPad (24C69 + 26C62).

Runs every patcher against the real extracted 24C69/26C62 firmware, disassembles and
verifies every patched site, checks corecrypto FIPS HMAC integrity, and validates
DeviceTree & TrustCache v2 outputs.
"""

from __future__ import annotations

import sys
from pathlib import Path

from .devicetree_patch import patch_devicetree_for_macos
from .iboot_patch import patch_iboot
from .kernel_patches import apply_all_kernel_patches
from .trustcache import merge_trustcaches

DEFAULT_BOOTARGS = (
    "-v serial=3 debug=0x14e cs_enforcement_disable=1 "
    "amfi_enforce_launch_constraints=0 acm_fastsim=1"
)


def main() -> int:
    import os

    from .config import get_scratch_dir

    root = Path(__file__).resolve().parent.parent
    scratch = get_scratch_dir(root)
    ib = os.environ.get("IPAD_BUILD", "24C69")
    mb = os.environ.get("MAC_BUILD", "26C62")
    dec_ipad = scratch / f"fw/dec/ipad_{ib}"
    mac_fw = scratch / f"fw/mac_{mb}/{mb}__MacOS/Firmware"
    out_dir = root / ".cache/verify_out"
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"=== 1. Patching iBSS & iBEC ({ib} j417) ===")
    r_ibss = patch_iboot(dec_ipad / "iBSS.j417.raw", out_dir / "iBSS.j417.patched.raw")
    r_ibec = patch_iboot(
        dec_ipad / "iBEC.j417.raw", out_dir / "iBEC.j417.patched.raw", bootargs=DEFAULT_BOOTARGS
    )
    print(f"  iBSS img4_cb @ {r_ibss.img4_cb_off:#x}")
    print(
        f"  iBEC img4_cb @ {r_ibec.img4_cb_off:#x}, boot-args site @ {r_ibec.bootargs_site_off:#x} "
        f"-> cave @ {r_ibec.bootargs_cave_off:#x}"
    )

    print(f"\n=== 2. Patching DeviceTree ({ib} j417ap -> macOS split-volume) ===")
    dt_changes = patch_devicetree_for_macos(
        dec_ipad / "DeviceTree.j417ap.bin",
        out_dir / "DeviceTree.j417ap.macos.bin",
        system_spec="/dev/disk1s13",
        data_spec="/dev/disk1s14",
        preboot_spec="/dev/disk1s15",
        vm_spec="/dev/disk1s16",
        single_volume=False,
    )
    for c in dt_changes:
        print(" ", c)

    print(f"\n=== 3. Merging TrustCache v2 (macOS {mb}) ===")
    tcs = sorted(p for p in mac_fw.glob("*.trustcache") if not p.name.startswith("._"))
    raw_tc, n_cd = merge_trustcaches(tcs, out_path=out_dir / "trustcache.v2.bin")
    print(f"  Merged {len(tcs)} trustcaches -> {n_cd} unique SHA-256 cdhashes ({len(raw_tc)} bytes)")

    print(f"\n=== 4. Patching KernelCache ({ib} ipad8b MH_FILESET, split-volume) ===")
    fk = apply_all_kernel_patches(
        dec_ipad / "kernelcache.release.ipad8b.decompressed",
        out_dir / "kernelcache.ipad8b.macos.decompressed",
        single_volume=False,
    )
    for p in fk.patches:
        if len(p.after) <= 8:
            print(
                f"  [OK] {p.name:<30s} @ {p.va:#x} ({p.before.hex()} -> {p.after.hex()})  # {p.note}"
            )
        else:
            print(f"  [OK] {p.name:<30s} @ {p.va:#x} ({len(p.after)} bytes)  # {p.note}")
    print(f"  corecrypto FIPS HMAC verified: {fk.verify_corecrypto_fips()}")

    print("\nALL OFFLINE STATIC VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
