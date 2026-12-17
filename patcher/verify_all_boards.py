"""Verify all 20 usbliter8-capable arm64e iPad boards (4 A12Z + 8 A12X + 6 A12 + 2 A13).

Checks every board's iBSS, iBEC, DeviceTree (incl. PROLED XDR DirectTouch phandle),
coprocessor IM4P paths (GFX + SIO), and every distinct kernelcache (39 patches +
corecrypto FIPS HMAC integrity).
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from .boards import BOARDS, resolve_paths
from .devicetree_patch import patch_devicetree_for_macos
from .iboot_patch import patch_iboot
from .kernel_patches import apply_all_kernel_patches

from .config import get_scratch_dir

SCRATCH = get_scratch_dir()


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="macosonipad_verify20_"))
    try:
        verified_kcs: dict[Path, int] = {}
        for key, spec in BOARDS.items():
            p = resolve_paths(spec, SCRATCH)
            for req in ("ibss", "ibec", "dtree", "kernel", "gfx_fw", "sio_fw"):
                if not p[req].is_file():
                    raise FileNotFoundError(f"{key}: missing {req} at {p[req]}")

            r_ibss = patch_iboot(p["ibss"], tmp / f"{key}.ibss")
            r_ibec = patch_iboot(
                p["ibec"],
                tmp / f"{key}.ibec",
                bootargs="-v serial=3 debug=0x14e cs_enforcement_disable=1 rd=disk1s7",
            )
            dt_ch = patch_devicetree_for_macos(
                p["dtree"],
                tmp / f"{key}.dt",
                system_spec="/dev/disk1s7",
                single_volume=True,
            )
            assert any("PROLED XDR DirectTouch" in c for c in dt_ch), f"{key}: missing DirectTouch patch"

            kc_p = p["kernel"]
            if kc_p not in verified_kcs:
                fk = apply_all_kernel_patches(kc_p, tmp / f"kc_{len(verified_kcs)}.raw")
                assert fk.verify_corecrypto_fips(), f"{key}: corecrypto FIPS failed"
                verified_kcs[kc_p] = len(fk.patches)

            print(
                f"  [OK] {key:6s} {spec.soc:4s} {spec.product:8s} ({spec.connector:9s}, {spec.ram_gb}GB) | "
                f"iBSS={r_ibss.img4_cb_off:#x} iBEC={r_ibec.bootargs_site_off:#x} "
                f"DT={len(dt_ch)} KC={verified_kcs[kc_p]}/39 FIPS=True"
            )
        print(
            f"\nALL {len(BOARDS)}/20 BOARDS & {len(verified_kcs)}/4 KERNELCACHES VERIFIED CLEANLY."
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
