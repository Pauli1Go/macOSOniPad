#!/usr/bin/env bash
# build-rootfs-tar.sh - Pre-stage a complete macOS 27.3 (26C62) + A12Z/A12X/A12 G9G12
# rootfs PAX tarball on SCRATCH_DIR ready for one-command USB streaming via install-ramdisk.sh.
#
# Usage:
#   scripts/build-rootfs-tar.sh [output.tar]
#   sudo scripts/build-rootfs-tar.sh [output.tar]   # preserves exact non-root daemon uid/gid
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

OUT_TAR="${1:-$SCRATCH_DIR/macos27.3-${MAC_BUILD:-26C62}-ipad.tar}"
IMG="$SCRATCH_DIR/.tmp_full_stage_$$.sparseimage"
MNT="/tmp/macosonipad_full_stage_mnt_$$"
mkdir -p "$MNT" "$(dirname "$OUT_TAR")"

cleanup() {
    hdiutil detach "$MNT" -force >/dev/null 2>&1 || true
    rm -rf "$IMG" "$MNT"
}
trap cleanup EXIT

echo "[1/3] Creating temporary 32 GiB APFS sparseimage for full macOS 27.3 staging..."
hdiutil create -size 32g -type SPARSE -fs APFS -volname macOS-iPad-Stage "$IMG" >/dev/null
if [ "$(id -u)" -eq 0 ]; then
    hdiutil attach "$IMG" -mountpoint "$MNT" -owners on -nobrowse >/dev/null
    STAGE_ARGS=()
    TAR_OWN_ARGS=()
else
    hdiutil attach "$IMG" -mountpoint "$MNT" -nobrowse >/dev/null
    STAGE_ARGS=(--no-sudo-check)
    TAR_OWN_ARGS=(--uid 0 --gid 0 --uname root --gname wheel)
fi

echo "[2/3] Running full scripts/stage-rootfs.sh into $MNT..."
"$REPO/scripts/stage-rootfs.sh" "$MNT" "${STAGE_ARGS[@]}"

echo "[3/3] Packing PAX tarball -> $OUT_TAR ..."
TMP_TAR="${OUT_TAR}.tmp"
rm -f "$TMP_TAR"
tar --format pax "${TAR_OWN_ARGS[@]}" -cf "$TMP_TAR" -C "$MNT" .
mv "$TMP_TAR" "$OUT_TAR"

echo "[OK] Pre-staged macOS 27.3 rootfs archive ready:"
ls -lh "$OUT_TAR"
echo "Stream onto iPad in ramdisk mode with:"
echo "  scripts/install-ramdisk.sh install \"$OUT_TAR\""
