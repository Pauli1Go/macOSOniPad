#!/usr/bin/env bash
# fetch-firmware.sh - Extract required 24C69 (iPadOS 27.3) and 26C62 (macOS 27.3)
# firmware components into $SCRATCH_DIR/fw/. Uses local IPSWs if present, otherwise
# pulls only the needed ~90 MB via HTTP range requests.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

FW="$SCRATCH_DIR/fw"
IB="${IPAD_BUILD:-24C69}"
MB="${MAC_BUILD:-26C62}"
mkdir -p "$FW/ipad_${IB}" "$FW/mac_${MB}" "$FW/dec/ipad_${IB}" "$FW/dec/mac_${MB}"

IPAD_PAT="^(BuildManifest\\.plist|Restore\\.plist|kernelcache\\.release\\.ipad8b|Firmware/dfu/iB(SS|EC)\\.(j417|j420)\\.RELEASE\\.im4p|Firmware/all_flash/DeviceTree\\.(j417|j418|j420|j421)ap\\.im4p|Firmware/agx/armfw_g11g\\.im4p|Firmware/SmartIOFirmware_ASCv2\\.im4p|Firmware/AOP/aopfw-ipad8baop\\.RELEASE\\.im4p|Firmware/isp_bni/adc-petra-j4x\\.im4p|Firmware/ave/AppleAVE2FW_H11G\\.im4p|Firmware/ane/h11_ane_fw_pontus_release\\.im4p|Firmware/.*\\.trustcache)\$"
MAC_PAT="^(BuildManifest\\.plist|kernelcache\\.release\\.mac13g|Firmware/all_flash/DeviceTree\\.j293ap\\.im4p|Firmware/.*\\.trustcache)\$"

if [ -f "$IPAD_IPSW" ]; then
    echo "[*] Extracting iPadOS 27.3 (${IB}) firmware from local IPSW..."
    "$IPSW" extract --pattern "$IPAD_PAT" -o "$FW/ipad_${IB}" "$IPAD_IPSW"
else
    echo "[*] Extracting iPadOS 27.3 (${IB}) firmware remotely..."
    "$IPSW" extract --remote --pattern "$IPAD_PAT" -o "$FW/ipad_${IB}" "$IPAD_IPSW_URL"
fi

if [ -f "$MAC_IPSW" ]; then
    echo "[*] Extracting macOS 27.3 (${MB}) firmware from local IPSW..."
    "$IPSW" extract --pattern "$MAC_PAT" -o "$FW/mac_${MB}" "$MAC_IPSW"
else
    echo "[*] Extracting macOS 27.3 (${MB}) firmware remotely..."
    "$IPSW" extract --remote --pattern "$MAC_PAT" -o "$FW/mac_${MB}" "$MAC_IPSW_URL"
fi

IPAD_DIR="$FW/ipad_${IB}/${IB}__iPad8,9_10_11_12"
DEC_IPAD="$FW/dec/ipad_${IB}"

echo "[*] Decompressing ${IB} kernelcache, iBSS, iBEC, DeviceTrees..."
"$IPSW" kernel dec "$IPAD_DIR/kernelcache.release.ipad8b" -o "$DEC_IPAD"
for b in j417 j420; do
    "$IPSW" img4 im4p extract "$IPAD_DIR/Firmware/dfu/iBSS.${b}.RELEASE.im4p" -o "$DEC_IPAD/iBSS.${b}.raw"
    "$IPSW" img4 im4p extract "$IPAD_DIR/Firmware/dfu/iBEC.${b}.RELEASE.im4p" -o "$DEC_IPAD/iBEC.${b}.raw"
done
for dt in j417ap j418ap j420ap j421ap; do
    "$IPSW" img4 im4p extract "$IPAD_DIR/Firmware/all_flash/DeviceTree.${dt}.im4p" -o "$DEC_IPAD/DeviceTree.${dt}.bin"
done

# Auto-fetch proven 22G100 (iPadOS 18.6.2, iBoot-11881.140.96) iBSS/iBEC (~3 MB partial download)
DEC_22G100="$FW/dec/ipad_22G100"
mkdir -p "$FW/ipad_22G100" "$DEC_22G100"
if [ ! -s "$DEC_22G100/iBSS.${BOARD}.raw" ] || [ ! -s "$DEC_22G100/iBEC.${BOARD}.raw" ]; then
    echo "[*] Partial-downloading proven 22G100 (iBoot-11881.140.96) iBSS/iBEC for ${BOARD} (~3 MB)..."
    "$IPSW" download ipsw --device "$DEVICE_MODEL" --version 18.6.2 \
        --pattern "^Firmware/dfu/iB(SS|EC)\\.${BOARD}\\.RELEASE\\.im4p\$" \
        --output "$FW/ipad_22G100" -y
    IM4P_DIR="$(find "$FW/ipad_22G100" -type d -name "dfu" | head -n 1)"
    "$IPSW" img4 im4p extract "$IM4P_DIR/iBSS.${BOARD}.RELEASE.im4p" -o "$DEC_22G100/iBSS.${BOARD}.raw"
    "$IPSW" img4 im4p extract "$IM4P_DIR/iBEC.${BOARD}.RELEASE.im4p" -o "$DEC_22G100/iBEC.${BOARD}.raw"
fi

echo "[*] Done. Decompressed artifacts in $DEC_IPAD and $DEC_22G100"
