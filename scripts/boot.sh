#!/usr/bin/env bash
# boot.sh - Tethered boot of macOS on iPad via Waveshare RP2350-USB-A (usbliter8 passthrough).
#
#   scripts/boot.sh <bootset-name>
#
# Preconditions:
#   1. Target iPad in DFU (via macvdmtool dfu / Tamarin-C / a12z-autodfu) attached to RP2350-USB-A.
#   2. RP2350-USB-A running usbliter8-t8027 passthrough firmware (optionally with CUSTOM_DEMOTE=1).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

SET="${1:?usage: $0 <bootset-name> [--ramdisk <ramdisk.img4>]}"
shift
RAMDISK_IMG4=""
while [ $# -gt 0 ]; do
    case "$1" in
        --ramdisk) RAMDISK_IMG4="${2:?--ramdisk requires path to ramdisk.img4}"; shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done
BD="$REPO/out/boot/$SET"
if [ -z "$RAMDISK_IMG4" ] && [ -f "$BD/ramdisk.img4" ]; then
    RAMDISK_IMG4="$BD/ramdisk.img4"
fi
IB="${IPAD_BUILD:-24C69}"
IPAD_FW="$SCRATCH_DIR/fw/ipad_${IB}/${IB}__iPad8,9_10_11_12"
SEND_IBSS="${SEND_IBSS:-$REPO/tools/send_ibss.py}"

[ -f "$BD/iBSS.patched.raw" ] || { echo "Missing $BD/iBSS.patched.raw — run scripts/build-bootset.sh"; exit 1; }
[ -f "$SEND_IBSS" ] || { echo "Missing send-ibss.py at $SEND_IBSS"; exit 1; }

wait_mode() {
    local want="$1" secs="$2" i=0 m=""
    while [ "$i" -lt "$secs" ]; do
        m="$("$IRECOVERY" -q 2>/dev/null | sed -n 's/^MODE: *//p' | head -1 || true)"
        [ "$m" = "$want" ] && return 0
        sleep 1; i=$((i + 1))
    done
    echo "ERROR: timed out waiting for mode $want (last: ${m:-none})" >&2
    return 1
}

echo "[1/6] Uploading patched iBSS to pwned DFU..."
"$PYTHON" "$SEND_IBSS" "$BD/iBSS.patched.raw" --pwned-timeout 120
wait_mode Recovery 45

if [ ! -s "$APTICKET" ]; then
    echo "[1.5/6] First boot on this iPad: fetching per-device APTicket in iBSS..."
    "$REPO/scripts/make-ticket.sh" fetch
    echo "[*] Wrapping IMG4s (including iBEC.img4) with your fresh APTicket..."
    "$REPO/scripts/build-bootset.sh" "$SET"
fi

[ -f "$BD/iBEC.img4" ] || { echo "ERROR: missing $BD/iBEC.img4 after build-bootset.sh" >&2; exit 1; }
echo "[2/6] Uploading patched iBEC (with macOS boot-args) and jumping via 'go'..."
"$IRECOVERY" -f "$BD/iBEC.img4"
"$IRECOVERY" -c go
sleep 4
wait_mode Recovery 60

echo "[3/6] Uploading DeviceTree + merged macOS TrustCache v2..."
"$IRECOVERY" -f "$BD/devicetree.img4"
"$IRECOVERY" -c devicetree
"$IRECOVERY" -f "$BD/trustcache.img4"
"$IRECOVERY" -c firmware

if [ -n "$RAMDISK_IMG4" ]; then
    [ -f "$RAMDISK_IMG4" ] || { echo "ERROR: missing ramdisk $RAMDISK_IMG4" >&2; exit 1; }
    echo "[3.5/6] Uploading SSH Ramdisk ($RAMDISK_IMG4)..."
    "$IRECOVERY" -f "$RAMDISK_IMG4"
    "$IRECOVERY" -c ramdisk
fi

echo "[4/6] Loading personalized GPU (gfxf) and SIO (siof) coprocessor firmware..."
mkdir -p "$PERSONAL_DIR"
if [ -f "$BD/BOARD.txt" ]; then
    BOOT_BOARD="$(sed -n '1p' "$BD/BOARD.txt")"
    GFX_IM4P="$(sed -n '2p' "$BD/BOARD.txt")"
    SIO_IM4P="$(sed -n '3p' "$BD/BOARD.txt")"
else
    BOOT_BOARD="$BOARD"
    GFX_IM4P="$IPAD_FW/Firmware/agx/armfw_g11g.im4p"
    SIO_IM4P="$IPAD_FW/Firmware/SmartIOFirmware_ASCv2.im4p"
fi
"$IPSW" img4 create --im4p "$GFX_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/gfx-${BOOT_BOARD}.img4"
"$IRECOVERY" -f "$PERSONAL_DIR/gfx-${BOOT_BOARD}.img4"
"$IRECOVERY" -c firmware
sleep 1

"$IPSW" img4 create --im4p "$SIO_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/sio-${BOOT_BOARD}.img4"
"$IRECOVERY" -f "$PERSONAL_DIR/sio-${BOOT_BOARD}.img4"
"$IRECOVERY" -c firmware
sleep 1

echo "[5/6] Uploading patched kernelcache.img4 LAST (after firmware uploads overwrite load buffer)..."
"$IRECOVERY" -f "$BD/kernelcache.img4"

echo "[6/6] Executing bootx -> macOS on iPad! Watch SBU UART (/dev/cu.debug-console) for verbose logs."
"$IRECOVERY" -c bootx
