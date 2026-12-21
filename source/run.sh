#!/usr/bin/env bash
# run.sh - Durable, repeatable one-click controller & guided wizard for macOS on iPad (A12Z / j417).
#
# Subcommands (invoke via ./start.sh <subcommand> from repo root):
#   ./start.sh [wizard]                       Interactive one-click end-to-end guided setup, install & USB-stick wizard
#   ./start.sh setup                          Fresh-Mac bootstrap: Homebrew deps, venv, macvdmtool, KDK, RP2350 UF2, IPSWs, staging
#   ./start.sh flash-rp2350                   Flash Waveshare RP2350-USB-A passthrough firmware (for Mac-tethered / ramdisk boot)
#   ./start.sh fetch-ticket                   Guided per-device Apple TSS APTicket fetch (no extra IPSW download)
#   ./start.sh dfu-menu                       Build, pre-auth (scoped sudoers), install & launch one-click iPadDFU.app menu extra
#   ./start.sh rebuild                        Rebuild & strictly verify ramdisk + macOS bootsets (incl. NVMe fsboot & iBSS-stick)
#   ./start.sh stick                          Guided standalone RP2350 USB-stick setup (stage NVMe + build + flash + DFU guide)
#   ./start.sh stage-stick [bootset]          Stage NVMe fsboot files onto iPad /System/Volumes/Preboot (auto: ramdisk/UART/SSH)
#   ./start.sh build-stick [bootset]          Build standalone RP2350 USB-stick macOS boot .uf2
#   ./start.sh flash-stick [--fallback]       Flash standalone RP2350 USB-stick .uf2 (boots macOS without a Mac)
#   ./start.sh dfu-help                       Show verified A12Z iPad Pro button-DFU & standalone USB-stick boot instructions
#   ./start.sh test-stick-usb [bootset]       Test iBSS-stick NVMe fsboot from Mac USB + SBU UART before flashing stick
#   ./start.sh dfu                            Enter clean VDM DFU on Mac DFU port (NO USB probing!)
#   ./start.sh ibss <bootset>                 Upload verified 22G100 iBSS via RP2350 or direct USB-C & assert iBoot-11881
#   ./start.sh boot-from-recovery <bootset>   Upload IMG4s + all coprocessor FWs over Mac USB 2.0 + SBU UART + bootx
#   ./start.sh uart-exec <cmd> [--timeout N]  Run a shell command on live iPad over SBU UART (isolated base64 + watchdog)
#   ./start.sh uart-shell                     Interactive SBU UART shell (/dev/cu.debug-console)
#   ./start.sh wifi-join <SSID> [PASS]        Associate iPad en0 via CoreWLAN over UART, obtain DHCP IP, & install SSH pubkey
#   ./start.sh ramdisk                        Guided end-to-end ramdisk boot (DFU -> RP2350 -> Mac USB)
#   ./start.sh install [--existing-dev DEV]   Install macOS 27.3 + keyboard overlay + NVMe fsboot via ipad_ramdiskd & rebuild
#   ./start.sh macos                          Guided end-to-end Mac-tethered macOS 27.3 boot (DFU -> RP2350 -> Mac USB)
#   ./start.sh all                            Full end-to-end fresh-Mac pipeline -> install -> standalone USB stick
#
# Non-interactive flags:
#   --uart-secs N    Capture SBU UART for N seconds after bootx (default: 25 ramdisk, 45 macos)
#   --sudo-pass PW   Optional sudo password (or export SUDO_PASS / standard interactive sudo)
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"

REPO="$(cd "$(dirname "$0")" && pwd)"

reload_config() {
    if [ -f "$REPO/config.env" ]; then
        # shellcheck disable=SC1091
        source "$REPO/config.env"
    else
        # shellcheck disable=SC1091
        source "$REPO/config.env.example"
    fi
    MACVDMTOOL="$REPO/out/tools/macvdmtool"
    SEND_IBSS="${SEND_IBSS:-$REPO/tools/send_ibss.py}"
    LOG_DIR="$SCRATCH_DIR/logs"
    mkdir -p "$LOG_DIR" "$PERSONAL_DIR"
}

EXPECTED_J417_IBSS_SHA256="c5929850344b8bee222894572223837dad95201c47343168a8844f515467a1f2"
RP2350_UF2="$REPO/out/rp2350/usbliter8.waveshare_rp2350_usb_a.pt264.vdm.uf2"
RP2350_STICK_UF2="$REPO/out/rp2350/usbliter8.waveshare_rp2350_usb_a.stick264.vdm.uf2"

# Initial load (bootstrap-safe even on a fresh Mac before Xcode CLT / .venv exists)
if [ -x "$REPO/.venv/bin/python" ]; then
    reload_config
elif xcode-select -p >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    PYTHON="$(command -v python3)"
    export PYTHON
    reload_config
else
    BOARD="${BOARD:-j417}"
    MAC_BUILD="${MAC_BUILD:-26C62}"
    IPAD_BUILD="${IPAD_BUILD:-24C69}"
    SCRATCH_DIR="${SCRATCH_DIR:-$REPO/scratch}"
    PERSONAL_DIR="${PERSONAL_DIR:-$SCRATCH_DIR/personal}"
    APTICKET="${APTICKET:-$PERSONAL_DIR/apticket.im4m}"
    MACVDMTOOL="$REPO/out/tools/macvdmtool"
    LOG_DIR="$SCRATCH_DIR/logs"
    mkdir -p "$LOG_DIR" "$PERSONAL_DIR"
fi

die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf '[macOSOniPad] %s\n' "$*"; }
warn() { printf '[macOSOniPad] WARNING: %s\n' "$*" >&2; }

banner() {
    printf '\n====================================================================\n'
    printf '  %s\n' "$*"
    printf '====================================================================\n\n'
}

pause_enter() {
    local msg="${1:-Press ENTER to continue...}"
    printf '\n%s ' "$msg"
    read -r _
}

ask_yes_no() {
    local prompt="$1" default="${2:-Y}" ans
    if [ "$default" = "Y" ]; then
        printf '%s [Y/n]: ' "$prompt"
    else
        printf '%s [y/N]: ' "$prompt"
    fi
    read -r ans
    ans="${ans:-$default}"
    case "$ans" in
        [Yy]|[Yy][Ee][Ss]) return 0 ;;
        *) return 1 ;;
    esac
}

set_config_var() {
    local key="$1" val="$2"
    [ -f "$REPO/config.env" ] || cp "$REPO/config.env.example" "$REPO/config.env"
    python3 - "$REPO/config.env" "$key" "$val" <<'PY'
import re, sys
from pathlib import Path

cfg_path, key, val = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = cfg_path.read_text(encoding="utf-8")
escaped = val.replace("\\", "\\\\").replace('"', '\\"')
line = f'export {key}="{escaped}"' if key.startswith("MACOSONIPAD_") else f'{key}="{escaped}"'
pat = re.compile(rf'^(?:export\s+)?{re.escape(key)}=.*$', re.M)
if pat.search(text):
    text = pat.sub(lambda _m: line, text, count=1)
else:
    if text and not text.endswith("\n"):
        text += "\n"
    text += line + "\n"
cfg_path.write_text(text, encoding="utf-8")
PY
}

detect_kdk_root() {
    if [ -n "${MACOSONIPAD_KDK_ROOT:-}" ] && [ -d "${MACOSONIPAD_KDK_ROOT}/Extensions" ]; then
        printf '%s\n' "$MACOSONIPAD_KDK_ROOT"
        return 0
    fi
    local cand
    for cand in \
        "$SCRATCH_DIR/kdk_${MAC_BUILD:-26C62}/KDK.pkg/Payload/System/Library" \
        /Library/Developer/KDKs/KDK_*"${MAC_BUILD:-26C62}"*.kdk/System/Library; do
        if [ -d "$cand/Extensions" ]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

run_sudo() {
    if [ -n "${SUDO_PASS:-}" ]; then
        printf '%s\n' "$SUDO_PASS" | sudo -S "$@"
    else
        sudo "$@"
    fi
}

query_iboot_version() {
    local out
    out="$( (printf 'getenv build-version\n'; sleep 1; printf '/exit\n') | "$IRECOVERY" -s 2>/dev/null || true )"
    printf '%s\n' "$out" | grep -Eo '(iBoot|mBoot)-[0-9.]+' | head -n 1 || true
}

wait_recovery() {
    local secs="${1:-45}" i=0 m=""
    while [ "$i" -lt "$secs" ]; do
        m="$("$IRECOVERY" -q 2>/dev/null | sed -n 's/^MODE: *//p' | head -1 || true)"
        if [ "$m" = "Recovery" ]; then
            return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}

assert_iboot_11881() {
    local ver
    ver="$(query_iboot_version)"
    info "Detected bootloader build-version: ${ver:-<none>}"
    if [[ "$ver" != iBoot-11881* ]]; then
        die "Expected patched iBoot-11881 (22G100) in Recovery, got '${ver:-none}'. Refusing to continue (device fell back to stock on-disk mBoot or wrong stage!)."
    fi
}

verify_bootset() {
    local set="$1"
    local bd="$REPO/out/boot/$set"
    [ -d "$bd" ] || die "Bootset directory missing: $bd"

    for f in iBSS.patched.raw iBEC.img4 devicetree.img4 trustcache.img4 kernelcache.img4; do
        [ -s "$bd/$f" ] || die "Missing or empty $bd/$f"
    done

    if [ "$BOARD" = "j417" ]; then
        local sha
        sha="$(shasum -a 256 "$bd/iBSS.patched.raw" | awk '{print $1}')"
        [ "$sha" = "$EXPECTED_J417_IBSS_SHA256" ] || \
            die "$set iBSS.patched.raw SHA-256 mismatch: got $sha, expected $EXPECTED_J417_IBSS_SHA256 (verified 22G100 EKEY-only iBSS)"
    fi

    # Verify kernelcache.img4 uses iBoot-11881-compatible LZFSE (bvx2) without incompatible PAYP
    "$PYTHON" - "$bd/kernelcache.img4" <<'PY' || die "$set kernelcache.img4 is not valid iBoot-11881 lzfse_iboot!"
import sys
data = open(sys.argv[1], "rb").read()
assert b"rkrn" in data[:64] and b"bvx2" in data[:128]
assert b"PAYP" not in data[:1024]
PY

    local kc_sz
    kc_sz="$(stat -f%z "$bd/kernelcache.img4")"
    [ $((kc_sz % 64)) -ne 0 ] || die "$set kernelcache.img4 size ($kc_sz) is a multiple of 64!"

    info "Verified $set: iBSS=22G100 OK, lzfse_iboot OK, kernelcache=${kc_sz}B (mod64=$((kc_sz % 64)))"
}

check_host_prereqs() {
    if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
        warn "This project requires a Mac with Apple silicon (detected: $(uname -s)/$(uname -m))."
    fi
    if ! xcode-select -p >/dev/null 2>&1; then
        info "Xcode Command Line Tools are required. Launching Apple's installer..."
        xcode-select --install || true
        die "Finish installing Xcode Command Line Tools (and Xcode.app for iPhoneOS SDK), then re-run ./start.sh."
    fi
    if ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
        warn "Full Xcode.app (with iPhoneOS SDK) is required to build ipad_ramdiskd & iPadKeyboard.app."
        printf 'Install Xcode from the Mac App Store (or select it with: sudo xcode-select -s /Applications/Xcode.app).\n'
        die "Xcode iPhoneOS SDK not found."
    fi
    if ! command -v brew >/dev/null 2>&1; then
        warn "Homebrew was not found on PATH."
        printf 'Install Homebrew first from https://brew.sh :\n'
        printf '  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"\n\n'
        if ! ask_yes_no "Continue anyway (assuming ipsw/irecovery/iproxy/libusb/cmake/ninja/lzfse/python@3.12 are installed)?" "N"; then
            exit 1
        fi
    fi
}

ensure_kdk() {
    if [ "${MACOSONIPAD_KEXTPORT:-1}" = "0" ]; then
        return 0
    fi
    local kdk_found=""
    if kdk_found="$(detect_kdk_root)"; then
        info "KDK ready: $kdk_found"
        set_config_var "MACOSONIPAD_KDK_ROOT" "$kdk_found"
        reload_config
        return 0
    fi

    local mb="${MAC_BUILD:-26C62}"
    local kdk_url="${KDK_URL:-https://github.com/dortania/KdkSupportPkg/releases/download/${mb}/Kernel_Debug_Kit_27.3_build_${mb}.dmg}"
    local kdk_dmg="$SCRATCH_DIR/ipsw/Kernel_Debug_Kit_27.3_build_${mb}.dmg"
    local kdk_dest="$SCRATCH_DIR/kdk_${mb}/KDK.pkg"
    local kdk_root="$kdk_dest/Payload/System/Library"

    mkdir -p "$SCRATCH_DIR/ipsw" "$SCRATCH_DIR/kdk_${mb}"
    if [ ! -s "$kdk_dmg" ]; then
        info "Downloading macOS ${mb} Kernel Debug Kit (KDK) -> $kdk_dmg..."
        curl -fL -C - --progress-bar "$kdk_url" -o "$kdk_dmg"
    fi

    info "Extracting KDK payload -> $kdk_dest (no sudo required)..."
    local kdk_mnt="/tmp/macosonipad_kdk_mnt_$$"
    mkdir -p "$kdk_mnt"
    hdiutil attach -readonly -nobrowse -mountpoint "$kdk_mnt" "$kdk_dmg" >/dev/null
    local kdk_pkg
    kdk_pkg="$(find "$kdk_mnt" -maxdepth 2 -name '*.pkg' | head -n 1 || true)"
    if [ -z "$kdk_pkg" ]; then
        hdiutil detach "$kdk_mnt" -force >/dev/null 2>&1 || true
        rmdir "$kdk_mnt" 2>/dev/null || true
        die "No .pkg found inside $kdk_dmg"
    fi
    rm -rf "$kdk_dest"
    pkgutil --expand-full "$kdk_pkg" "$kdk_dest"
    hdiutil detach "$kdk_mnt" -force >/dev/null 2>&1 || true
    rmdir "$kdk_mnt" 2>/dev/null || true

    [ -d "$kdk_root/Extensions" ] || die "Expanded KDK missing Extensions/ at $kdk_root"
    set_config_var "MACOSONIPAD_KDK_ROOT" "$kdk_root"
    set_config_var "MACOSONIPAD_KEXTPORT" "1"
    reload_config
    info "KDK extracted and configured: $kdk_root"
}

cmd_setup() {
    info "Bootstrapping macOSOniPad for a self-contained macOS environment..."
    check_host_prereqs

    # 1. Config file
    if [ ! -f "$REPO/config.env" ]; then
        cp "$REPO/config.env.example" "$REPO/config.env"
        info "Created $REPO/config.env from config.env.example"
    fi

    # 2. Homebrew CLI dependencies
    if command -v brew >/dev/null 2>&1; then
        local need_brew=()
        command -v ipsw >/dev/null 2>&1 || need_brew+=(blacktop/tap/ipsw)
        command -v irecovery >/dev/null 2>&1 || need_brew+=(libirecovery)
        command -v iproxy >/dev/null 2>&1 || need_brew+=(libimobiledevice)
        brew list libusb >/dev/null 2>&1 || need_brew+=(libusb)
        command -v cmake >/dev/null 2>&1 || need_brew+=(cmake)
        command -v ninja >/dev/null 2>&1 || need_brew+=(ninja)
        command -v picotool >/dev/null 2>&1 || need_brew+=(picotool)
        command -v lzfse >/dev/null 2>&1 || need_brew+=(lzfse)
        command -v xz >/dev/null 2>&1 || need_brew+=(xz)
        command -v python3.12 >/dev/null 2>&1 || need_brew+=(python@3.12)
        command -v go >/dev/null 2>&1 || need_brew+=(go)
        if [ -n "${need_brew[*]-}" ]; then
            info "Installing missing Homebrew packages: ${need_brew[*]}"
            brew install "${need_brew[@]}"
        fi
    else
        info "WARNING: Homebrew not found — assuming ipsw/irecovery/iproxy/libusb/cmake/ninja are already on PATH."
    fi

    # 3. Python virtualenv
    if [ ! -x "$REPO/.venv/bin/python" ]; then
        info "Creating Python virtualenv at $REPO/.venv..."
        python3 -m venv "$REPO/.venv"
    fi
    "$REPO/.venv/bin/pip" install -q --upgrade pip
    "$REPO/.venv/bin/pip" install -q -r "$REPO/requirements.txt"

    # Re-source config.env now that .venv/bin/python and Homebrew tools exist
    unset PYTHON
    reload_config
    mkdir -p "$SCRATCH_DIR/ipsw" "$SCRATCH_DIR/src" "$LOG_DIR" "$PERSONAL_DIR" "$REPO/out/tools"

    # 4. Build macvdmtool if missing
    if [ ! -x "$MACVDMTOOL" ]; then
        local vdm_src="$SCRATCH_DIR/src/macvdmtool"
        if [ ! -d "$vdm_src/.git" ]; then
            info "Cloning AsahiLinux/macvdmtool into $vdm_src..."
            git clone --depth 1 https://github.com/AsahiLinux/macvdmtool.git "$vdm_src"
        fi
        info "Building macvdmtool..."
        make -C "$vdm_src"
        cp "$vdm_src/macvdmtool" "$MACVDMTOOL"
    fi

    # 5. Build RP2350 passthrough UF2 if missing
    if [ ! -s "$RP2350_UF2" ]; then
        info "Building RP2350 usbliter8-t8027 passthrough firmware (.uf2)..."
        "$REPO/scripts/build-rp2350.sh"
    fi

    # 5b. Auto-download & expand macOS KDK for ported kexts (BT, Pencil, Keychain/Passwords)
    ensure_kdk

    # 6. Auto-download iPadOS + macOS IPSWs (resumable curl) if missing
    if [ ! -s "$IPAD_IPSW" ]; then
        info "Downloading iPadOS IPSW ($IPAD_BUILD) -> $IPAD_IPSW..."
        curl -fL -C - --progress-bar "$IPAD_IPSW_URL" -o "$IPAD_IPSW"
    fi
    if [ ! -s "$MAC_IPSW" ]; then
        info "Downloading macOS IPSW ($MAC_BUILD) -> $MAC_IPSW..."
        curl -fL -C - --progress-bar "$MAC_IPSW_URL" -o "$MAC_IPSW"
    fi

    # 7. Extract firmware + 22G100 iBoot-11881 iBSS/iBEC
    info "Extracting firmware components and proven 22G100 iBoot-11881..."
    "$REPO/scripts/fetch-firmware.sh"

    # 8. Build shims + native iPadKeyboard.app
    info "Building arm64e shims & native iPadKeyboard.app..."
    make -C "$REPO/shims" all
    if [ -f "$REPO/keyboard/Makefile" ] && [ ! -d "$REPO/out/keyboard/iPadKeyboard.app" ]; then
        make -C "$REPO/keyboard" all
    fi

    # 9. Stage macOS rootfs tar(s) if missing
    local base_tar="$SCRATCH_DIR/macos27.3-${MAC_BUILD}-ipad.tar"
    local layout="${MACOSONIPAD_VOLUME_LAYOUT:-split}"
    if [ "$layout" = "split" ]; then
        local sys_tar="${base_tar%.tar}.system.tar"
        local data_tar="${base_tar%.tar}.data.tar"
        local preboot_tar="${base_tar%.tar}.preboot.tar"
        if [ ! -s "$sys_tar" ] || [ ! -s "$data_tar" ] || [ ! -s "$preboot_tar" ]; then
            info "Staging macOS $MAC_BUILD split-volume archives (Macintosh HD / Data / Preboot) (requires sudo to preserve exact daemon ownership)..."
            run_sudo env "PATH=$PATH" "MACOSONIPAD_VOLUME_LAYOUT=split" "$REPO/scripts/build-rootfs-tar.sh" "$base_tar"
        fi
    elif [ ! -s "$base_tar" ]; then
        info "Staging macOS $MAC_BUILD rootfs archive -> $base_tar (requires sudo to preserve exact daemon ownership)..."
        run_sudo env "PATH=$PATH" "MACOSONIPAD_VOLUME_LAYOUT=single" "$REPO/scripts/build-rootfs-tar.sh" "$base_tar"
    fi

    info "Bootstrap complete! Next: flash RP2350 (./start.sh flash-rp2350), fetch APTicket (./start.sh fetch-ticket), and rebuild (./start.sh rebuild)."
}

print_button_dfu_instructions() {
    printf 'How to enter DFU with the iPad hardware buttons (A12Z iPad Pro):\n'
    printf '  Important — 3 details specific to USB-C Face ID iPad Pro:\n'
    printf '    1. Physical button mapping (always uses portrait orientation, even in landscape):\n'
    printf '         - Vol Up   = volume button CLOSEST to the Top (Power) button\n'
    printf '         - Vol Down = volume button FARTHER from the Top (Power) button\n'
    printf '       (In landscape on a keyboard case with Power on top-left, Vol Up is the LEFT\n'
    printf '        button and Vol Down is the RIGHT button — opposite of the software volume HUD.)\n'
    printf '    2. Cable: use a USB-A <-> USB-C data cable (ideally plugged directly into the\n'
    printf '       powered RP2350 USB-A port, or a USB-A hub/port — NOT a direct Mac USB-C PD cable).\n'
    printf '    3. Timing: hold Top + Vol Down for 3-4 seconds after the screen turns black\n'
    printf '       (5+ seconds is right on the edge of booting the Apple logo instead of DFU).\n\n'
    printf '  Button sequence (best done while ALREADY plugged into the powered RP2350 USB-A port\n'
    printf '  showing a steady AMBER LED so you get instant visual confirmation):\n'
    printf '    1. Wake the iPad screen (or start from the Apple logo / powered-on screen).\n'
    printf '    2. Quick-press physical Vol Up (closest to Top button).\n'
    printf '    3. Quick-press physical Vol Down (farther from Top button).\n'
    printf '    4. Press and HOLD the Top (Power) button until the screen goes completely black (~5-10s).\n'
    printf '    5. The INSTANT the screen turns black, keep holding Top AND immediately press & hold\n'
    printf '       physical Vol Down together for 3-4 seconds.\n'
    printf '    6. Release Top while continuing to hold physical Vol Down (~5-10s, screen stays black).\n'
    printf '       -> On the RP2350, the LED jumps from AMBER -> BLUE the instant DFU triggers!\n'
    printf '          You can release Vol Down as soon as the LED turns BLUE.\n'
}

print_stick_boot_instructions() {
    banner "Standalone RP2350 USB-Stick Boot Guide (No Mac Required!)"
    printf 'Your Waveshare RP2350-USB-A dongle now boots macOS 27.3 directly from the iPad NVMe!\n\n'
    printf 'Wiring:\n'
    printf '  1. Power the RP2350 from ANY USB-C power source (wall charger, power bank, or Mac).\n'
    printf '     Wait ~2s for its LED to turn steady AMBER (armed and waiting for DFU).\n'
    printf '  2. Connect the iPad to the RP2350 USB-A port using a short USB-A <-> USB-C data cable.\n\n'
    print_button_dfu_instructions
    printf '\nRP2350 LED sequence & dual-mode toggle (persisted in RP2350 flash):\n'
    printf '  - Steady AMBER:   Standalone Stick Mode — waiting for DFU (boots macOS from NVMe, no Mac)\n'
    printf '  - Steady MAGENTA: Dev Passthrough Mode — waiting for DFU (for Mac USB / UART / ramdisk)\n'
    printf '    -> Press the BOOT button once while idle (steady AMBER or MAGENTA) to toggle modes;\n'
    printf '       the selection is saved in flash and persists across unplugs/reboots!\n'
    printf '       (Holding BOOT *before* plugging in still enters normal RP2350 BOOTSEL flashing mode.)\n'
    printf '  - Solid BLUE:     running DFU stage (~1-2s, after 1.5s hot-plug settle)\n'
    printf '  - Blinking CYAN:  [Stick Mode] uploading iBSS-stick (~12s) + triggering NVMe fsboot\n'
    printf '  - Solid GREEN:    [Stick Mode] macOS 27.3 booting directly from NVMe!\n'
    printf '                    [Dev Mode]   pwned DFU ready — move iPad to Mac DFU port!\n'
    printf '                    (Auto-rearms back to AMBER/MAGENTA within <1s after disconnect.)\n'
    printf '  - Solid RED:      DFU stage missed (auto-rearms in 1.5s — force-restart iPad & retry DFU).\n'
    printf '                    (If button-DFU consistently turns RED on another iPad/cable, flash\n'
    printf '                     the alternate layout with: ./start.sh flash-stick --fallback)\n\n'
    printf 'Notes:\n'
    printf '  - Stock iPadOS is untouched: a normal reboot (without the RP2350) boots iPadOS.\n'
    printf '  - Updating the macOS kernelcache/DT/TrustCache later only requires updating Preboot\n'
    printf '    (./start.sh rebuild && ./start.sh stage-stick) — no need to re-flash the RP2350!\n'
    printf '  - Fast dev iteration: toggle RP2350 to MAGENTA (Dev Mode), then run ./start.sh test-stick-usb\n'
    printf '    to boot from NVMe in ~5s with full SBU UART logging (no 46 MB USB upload).\n'
}

cmd_flash_rp2350() {
    banner "Flash Waveshare RP2350-USB-A Dongle"

    if [ ! -s "$RP2350_UF2" ]; then
        info "RP2350 firmware (.uf2) not built yet — building it now..."
        "$REPO/scripts/build-rp2350.sh"
    fi

    printf 'Firmware ready: %s\n\n' "$RP2350_UF2"
    printf 'How to put your Waveshare RP2350-USB-A into BOOTSEL flashing mode:\n'
    printf '  1. UNPLUG the RP2350 from your Mac (and make sure nothing is plugged into its USB-A port).\n'
    printf '  2. Press and HOLD the tiny "BOOT" button on the RP2350 board.\n'
    printf '  3. While still holding "BOOT", PLUG the RP2350 into any USB port on your Mac.\n'
    printf '  4. Wait 1 second, then RELEASE the "BOOT" button.\n'
    printf '     (A removable drive named "RP2350" will appear on your Mac.)\n'

    while true; do
        pause_enter "Press ENTER once the RP2350 is plugged in (BOOTSEL mode), or type Ctrl-C to abort..."

        local vol=""
        local i=0
        info "Looking for RP2350 in BOOTSEL mode..."
        while [ "$i" -lt 15 ]; do
            if command -v picotool >/dev/null 2>&1 && picotool info >/dev/null 2>&1; then
                vol="PICOTOOL"
                break
            fi
            for cand in /Volumes/RP2350 /Volumes/RPI-RP2; do
                if [ -d "$cand" ]; then
                    vol="$cand"
                    break 2
                fi
            done
            sleep 1
            i=$((i + 1))
        done

        if [ "$vol" = "PICOTOOL" ]; then
            info "Detected RP2350 via picotool — erasing flash & flashing passthrough UF2..."
            picotool erase -a
            picotool load -f -v -x "$RP2350_UF2"
            break
        elif [ -n "$vol" ]; then
            info "Detected BOOTSEL drive at $vol — copying UF2..."
            cp "$RP2350_UF2" "$vol/"
            sync
            sleep 2
            break
        else
            warn "Did not detect /Volumes/RP2350 (or BOOTSEL device via picotool)."
            printf 'Tip: Make sure you hold BOOT *before* plugging the RP2350 into your Mac.\n'
            if ! ask_yes_no "Try detecting the RP2350 again?" "Y"; then
                return 1
            fi
        fi
    done

    printf '\n[+] RP2350 flashed! Watch its onboard LED:\n'
    printf '    - Within ~2 seconds it should reboot and show a steady ORANGE LED.\n'
    printf '    - Steady ORANGE means it is armed and ready to exploit an iPad in DFU.\n'
    printf '    - You only need to flash the RP2350 once (you can keep it plugged into a Mac USB port).\n'
}

cmd_fetch_ticket() {
    banner "Fetch Device-Specific Apple APTicket (TSS)"

    if [ -s "$APTICKET" ]; then
        info "APTicket already present at $APTICKET — skipping fetch."
        return 0
    fi

    printf 'Each iPad needs its own Apple-signed APTicket (tied to your iPad ECID).\n'
    printf 'This fetches a small manifest (~100 KB) directly from Apple TSS — no extra IPSW download.\n\n'
    printf 'Steps:\n'
    printf '  1. Connect your iPad directly to your Mac DFU USB-C port with the USB-C <-> USB-C cable.\n'
    printf '     (On MacBook Pro: left-rear port closest to the hinge/MagSafe;\n'
    printf '      on MacBook Air: port closest to the hinge; on Mac Studio/Mini: port closest to Ethernet.)\n'
    printf '  2. Unlock your iPad (or leave it in Recovery/DFU) — we will put it into DFU automatically.\n'

    while true; do
        pause_enter "Press ENTER once the iPad is plugged directly into your Mac DFU port..."

        local mode
        mode="$("$IRECOVERY" -q 2>/dev/null | sed -n 's/^MODE: *//p' | head -1 || true)"
        if [ "$mode" != "DFU" ] && [ "$mode" != "Recovery" ]; then
            info "Putting iPad into DFU via macvdmtool..."
            if ! run_sudo "$MACVDMTOOL" dfu; then
                warn "macvdmtool dfu failed. Check that you are using the Mac's DFU USB-C port and a data-capable USB-C cable."
                if ! ask_yes_no "Retry?" "Y"; then
                    return 1
                fi
                continue
            fi
            sleep 3
        fi

        info "Querying iPad ECID/nonce and requesting Apple TSS ticket..."
        if "$REPO/scripts/make-ticket.sh" fetch && [ -s "$APTICKET" ]; then
            info "APTicket saved to $APTICKET!"
            printf '\nNote: Because we queried DFU directly from your Mac to fetch the ticket,\n'
            printf 'the next step will cleanly re-enter DFU before using the RP2350.\n'
            return 0
        fi

        warn "Failed to fetch APTicket. Make sure your Mac is online and the iPad is detected in DFU/Recovery."
        if ! ask_yes_no "Retry fetching APTicket?" "Y"; then
            return 1
        fi
    done
}

cmd_stage_stick() {
    local set="${1:-macos27.3-${BOARD}}"
    shift || true
    "$REPO/scripts/stage-nvme-boot.sh" "$set" "$@"
}

cmd_build_stick() {
    local set="${1:-macos27.3-${BOARD}}"
    "$REPO/scripts/build-rp2350-stick.sh" "$set"
}

cmd_flash_stick() {
    local variant="vdm"
    while [ $# -gt 0 ]; do
        case "$1" in
            --fallback) variant="fallback"; shift ;;
            --vdm) variant="vdm"; shift ;;
            *) die "Unknown option: $1 (use --vdm or --fallback)" ;;
        esac
    done
    local uf2="$REPO/out/rp2350/usbliter8.waveshare_rp2350_usb_a.stick264.${variant}.uf2"
    if [ ! -s "$uf2" ]; then
        info "Stick UF2 not built yet — building now..."
        cmd_build_stick
    fi
    [ -s "$uf2" ] || die "Missing stick UF2: $uf2"

    banner "Flash Standalone RP2350 macOS Boot Stick ($variant)"
    printf 'UF2: %s (%s)\n\n' "$uf2" "$(du -h "$uf2" | awk '{print $1}')"
    printf 'Steps:\n'
    printf '  1. Unplug the Waveshare RP2350-USB-A dongle.\n'
    printf '  2. Hold down its small BOOT button, plug it into your Mac, then release BOOT.\n'
    printf '  3. Press ENTER once plugged in.\n'

    while true; do
        pause_enter "Press ENTER once the RP2350 is plugged in while holding BOOT..."
        local vol="" i=0
        info "Looking for RP2350 in BOOTSEL mode..."
        while [ "$i" -lt 15 ]; do
            if command -v picotool >/dev/null 2>&1 && picotool info >/dev/null 2>&1; then
                vol="PICOTOOL"
                break
            fi
            for cand in /Volumes/RP2350 /Volumes/RPI-RP2; do
                if [ -d "$cand" ]; then
                    vol="$cand"
                    break 2
                fi
            done
            sleep 1
            i=$((i + 1))
        done

        if [ "$vol" = "PICOTOOL" ]; then
            info "Detected RP2350 via picotool — erasing flash & flashing standalone stick UF2..."
            picotool erase -a
            picotool load -f -v -x "$uf2"
            break
        elif [ -n "$vol" ]; then
            info "Detected BOOTSEL drive at $vol — copying standalone stick UF2..."
            cp "$uf2" "$vol/"
            sync
            sleep 2
            break
        else
            warn "Did not detect RP2350 in BOOTSEL mode."
            if ! ask_yes_no "Retry?" "Y"; then
                return 1
            fi
        fi
    done

    printf '\n[+] Standalone macOS boot stick flashed!\n\n'
    print_stick_boot_instructions
}

cmd_setup_stick() {
    local set="${1:-macos27.3-${BOARD}}"
    banner "Standalone RP2350 USB-Stick Mode Setup"
    printf 'This configures your iPad and Waveshare RP2350-USB-A dongle so you can boot\n'
    printf 'macOS 27.3 anywhere with NO Mac connected — just plug into the RP2350 & enter DFU.\n\n'

    # 1. Ensure bootset with iBSS-stick.patched.raw & fsboot/ objects exists
    local bd="$REPO/out/boot/$set"
    if [ ! -s "$bd/iBSS-stick.patched.raw" ] || [ ! -s "$bd/fsboot/kernelcache" ] || [ ! -s "$bd/fsboot/devicetree.img4" ]; then
        info "Building $set bootset (including iBSS-stick & NVMe fsboot objects)..."
        "$REPO/scripts/build-bootset.sh" "$set"
        verify_bootset "$set"
    fi

    # 2. Ensure NVMe fsboot payload is staged onto iPad Preboot volume
    local need_stage=1
    if [ -f "$PERSONAL_DIR/.nvme_stick_staged" ]; then
        local prev_stage
        prev_stage="$(cat "$PERSONAL_DIR/.nvme_stick_staged")"
        printf 'NVMe fsboot files were previously staged: %s\n' "$prev_stage"
        if ! ask_yes_no "Re-stage updated NVMe boot files onto the iPad Preboot volume?" "N"; then
            need_stage=0
        fi
    fi

    if [ "$need_stage" -eq 1 ]; then
        printf '\nStep 1/3 — Stage NVMe boot files (~46 MB) onto iPad Preboot (%s):\n' "${PREBOOT_SPEC:-/System/Volumes/Preboot}"
        printf '  Works automatically via EITHER:\n'
        printf '    - USB installer ramdisk (if iPad is currently in ramdisk mode), OR\n'
        printf '    - SSH over Wi-Fi (port 2222) while macOS is booted on the iPad.\n\n'
        while true; do
            if cmd_stage_stick "$set"; then
                break
            fi
            warn "Could not stage NVMe boot files onto the iPad."
            printf 'Options:\n'
            printf '  - Make sure macOS is booted on the iPad and joined to the same Wi-Fi (or boot ramdisk).\n'
            if ask_yes_no "Retry staging NVMe boot files?" "Y"; then
                continue
            fi
            if ask_yes_no "Skip staging for now and still build/flash the RP2350 stick UF2?" "N"; then
                break
            fi
            return 1
        done
    fi

    # 3. Build standalone RP2350 stick UF2
    printf '\nStep 2/3 — Build standalone RP2350 USB-stick firmware (.uf2)...\n'
    cmd_build_stick "$set"

    # 4. Flash standalone RP2350 stick UF2
    printf '\nStep 3/3 — Flash standalone USB-stick firmware onto your Waveshare RP2350-USB-A...\n'
    if ask_yes_no "Flash the standalone USB-stick firmware onto your RP2350 now?" "Y"; then
        cmd_flash_stick
    else
        printf '\nYou can flash it anytime with: ./start.sh flash-stick\n\n'
        print_stick_boot_instructions
    fi
}

cmd_test_stick_usb() {
    local set="${1:-macos27.3-${BOARD}}"
    shift || true
    local uart_secs=45
    while [ $# -gt 0 ]; do
        case "$1" in
            --uart-secs) uart_secs="${2:?--uart-secs requires integer}"; shift 2 ;;
            *) die "Unknown option: $1" ;;
        esac
    done
    local bd="$REPO/out/boot/$set"
    [ -s "$bd/iBSS-stick.patched.raw" ] || die "Missing $bd/iBSS-stick.patched.raw — run ./start.sh rebuild first."

    info "Uploading iBSS-stick.patched.raw ($set) to PWND DFU..."
    "$PYTHON" "$SEND_IBSS" "$bd/iBSS-stick.patched.raw" --pwned-timeout 120
    info "Waiting for iBoot-11881 Recovery mode..."
    wait_recovery 45 || die "Timed out waiting for Recovery mode after iBSS-stick upload."
    sleep 1
    assert_iboot_11881

    if [ "${MACOSONIPAD_AUTO_SERIAL:-1}" = "1" ] && [ -x "$MACVDMTOOL" ]; then
        info "Enabling USB-C SBU UART serial console (/dev/cu.debug-console)..."
        run_sudo "$MACVDMTOOL" serial || warn "macvdmtool serial returned non-zero (continuing)"
    fi

    if [ ! -e /dev/cu.debug-console ]; then
        info "Triggering NVMe fsboot via 'bootx' (no UART console detected)..."
        "$IRECOVERY" -c bootx
        return 0
    fi

    info "Triggering NVMe fsboot via 'bootx' and capturing SBU UART for ${uart_secs}s..."
    "$PYTHON" - "$IRECOVERY" "$uart_secs" <<'PY'
import os, select, subprocess, sys, termios, time
irec, secs = sys.argv[1], int(sys.argv[2])
fd = os.open("/dev/cu.debug-console", os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
attrs = termios.tcgetattr(fd)
attrs[0] = attrs[1] = attrs[3] = 0
attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
attrs[4] = attrs[5] = termios.B115200
termios.tcsetattr(fd, termios.TCSANOW, attrs)
try:
    subprocess.run([irec, "-c", "bootx"], check=False)
    end = time.time() + secs
    buf = b""
    panicked = False
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except BlockingIOError:
                chunk = b""
            if chunk:
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
                buf += chunk
                if not panicked and (b"panic(" in buf or b"Debugger message: panic" in buf):
                    panicked = True
                    end = min(end, time.time() + 3.0)
    if panicked:
        sys.stderr.write("\n[FAIL] Kernel panic detected on UART!\n")
        sys.exit(2)
finally:
    os.close(fd)
PY
}

cmd_rebuild() {
    info "Rebuilding ramdisk27.3-${BOARD} and macos27.3-${BOARD}..."
    "$REPO/scripts/build-ramdisk.sh" "ramdisk27.3-${BOARD}"
    "$REPO/scripts/build-bootset.sh" "macos27.3-${BOARD}"
    verify_bootset "ramdisk27.3-${BOARD}"
    verify_bootset "macos27.3-${BOARD}"
    "$PYTHON" -m patcher.verify_static
    info "All bootsets built and strictly verified."
}

cmd_dfu() {
    [ -x "$MACVDMTOOL" ] || die "Missing $MACVDMTOOL — run ./run.sh setup first."
    info "Triggering clean USB-PD VDM DFU on Mac DFU port (zero USB probing afterwards)..."
    local out
    out="$(run_sudo "$MACVDMTOOL" dfu 2>&1)" || { printf '%s\n' "$out" >&2; die "macvdmtool dfu failed"; }
    printf '%s\n' "$out"
    if printf '%s\n' "$out" | grep -q "No connection detected"; then
        die "No iPad detected on Mac DFU port. Reseat USB-C cable (or force-restart iPad: VolUp, VolDown, hold Power)."
    fi
    if ! printf '%s\n' "$out" | grep -q "Rebooting target into DFU mode... OK"; then
        die "macvdmtool did not confirm DFU reboot."
    fi
    # CRITICAL RULE: NEVER run `irecovery -q` or open the USB DFU device on the Mac here!
    # Any USB control transfer on the Mac alters SecureROM's heap layout before RP2350 sees it.
    info "Clean VDM DFU active! Move iPad straight to the freshly power-cycled RP2350 USB-A port."
}

cmd_ibss() {
    local set="${1:?usage: ./run.sh ibss <bootset>}"
    local bd="$REPO/out/boot/$set"
    verify_bootset "$set"
    [ -f "$SEND_IBSS" ] || die "Missing $SEND_IBSS"

    info "Uploading verified 22G100 iBSS ($set) to PWND DFU (works on RP2350 or direct Mac USB-C!)..."
    "$PYTHON" "$SEND_IBSS" "$bd/iBSS.patched.raw" --pwned-timeout 120
    info "Waiting for iBoot-11881 Recovery mode..."
    wait_recovery 45 || die "Timed out waiting for Recovery mode after iBSS upload."
    sleep 1
    assert_iboot_11881
    info "SUCCESS: Patched 22G100 iBoot-11881 is live!"
}

cmd_boot_from_recovery() {
    local set="${1:?usage: ./run.sh boot-from-recovery <bootset> [--uart-secs N] [--single-user]}"
    shift
    local uart_secs=25
    local single_user=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --uart-secs) uart_secs="${2:?--uart-secs requires integer}"; shift 2 ;;
            --single-user|-s) single_user=1; shift ;;
            *) die "Unknown option: $1" ;;
        esac
    done

    local bd="$REPO/out/boot/$set"
    verify_bootset "$set"

    local ibec_img="$bd/iBEC.img4"
    local bootargs_file="$bd/BOOTARGS.txt"
    if [ "$single_user" -eq 1 ]; then
        [ -s "$bd/iBEC-single.img4" ] || die "Missing $bd/iBEC-single.img4 — rebuild bootset first."
        ibec_img="$bd/iBEC-single.img4"
        bootargs_file="$bd/BOOTARGS-single.txt"
    fi

    info "Verifying iPad is in patched iBoot-11881 Recovery on direct Mac USB..."
    wait_recovery 15 || die "iPad not detected in Recovery mode on Mac USB."
    assert_iboot_11881

    if [ "${MACOSONIPAD_AUTO_SERIAL:-1}" = "1" ] && [ -x "$MACVDMTOOL" ]; then
        info "Enabling USB-C SBU UART serial console (/dev/cu.debug-console)..."
        run_sudo "$MACVDMTOOL" serial || warn "macvdmtool serial returned non-zero (continuing boot)"
    fi

    info "[1/6] Chainloading patched 22G100 iBEC with boot-args ($(cat "$bootargs_file"))..."
    "$IRECOVERY" -f "$ibec_img"
    "$IRECOVERY" -c go
    sleep 3
    wait_recovery 45 || die "Timed out waiting for iBEC Recovery mode after 'go'."
    assert_iboot_11881

    info "[2/6] Loading DeviceTree + TrustCache..."
    "$IRECOVERY" -f "$bd/devicetree.img4"
    "$IRECOVERY" -c devicetree
    "$IRECOVERY" -f "$bd/trustcache.img4"
    "$IRECOVERY" -c firmware

    if [ -f "$bd/ramdisk.img4" ]; then
        info "[3/6] Loading RestoreRamDisk ($(du -h "$bd/ramdisk.img4" | awk '{print $1}')) at full USB 2.0 speed..."
        "$IRECOVERY" -f "$bd/ramdisk.img4"
        "$IRECOVERY" -c ramdisk
    else
        info "[3/6] No ramdisk (direct APFS root boot)."
    fi

    info "[4/6] Loading personalized coprocessor firmwares (GPU, SIO, AOP, ISP, AVE2, ANE)..."
    local ib="${IPAD_BUILD:-24C69}"
    local ipad_fw="$SCRATCH_DIR/fw/ipad_${ib}/${ib}__iPad8,9_10_11_12"
    local boot_board gfx_im4p sio_im4p
    boot_board="$(sed -n '1p' "$bd/BOARD.txt")"
    gfx_im4p="$(sed -n '2p' "$bd/BOARD.txt")"
    sio_im4p="$(sed -n '3p' "$bd/BOARD.txt")"
    "$IPSW" img4 create --im4p "$gfx_im4p" --im4m "$APTICKET" --output "$PERSONAL_DIR/gfx-${boot_board}.img4" >/dev/null
    "$IPSW" img4 create --im4p "$sio_im4p" --im4m "$APTICKET" --output "$PERSONAL_DIR/sio-${boot_board}.img4" >/dev/null
    "$IRECOVERY" -f "$PERSONAL_DIR/gfx-${boot_board}.img4"
    "$IRECOVERY" -c firmware
    sleep 1
    "$IRECOVERY" -f "$PERSONAL_DIR/sio-${boot_board}.img4"
    "$IRECOVERY" -c firmware
    sleep 1

    local aop_im4p="${AOP_IM4P:-$ipad_fw/Firmware/AOP/aopfw-ipad8baop.RELEASE.im4p}"
    if [ "${MACOSONIPAD_LOAD_AOP:-1}" = "1" ] && [ -f "$aop_im4p" ]; then
        info "  Loading AOP firmware..."
        "$IPSW" img4 create --im4p "$aop_im4p" --im4m "$APTICKET" --output "$PERSONAL_DIR/aop-${boot_board}.img4" >/dev/null
        "$IRECOVERY" -f "$PERSONAL_DIR/aop-${boot_board}.img4"
        "$IRECOVERY" -c firmware
        sleep 1
    fi

    local isp_im4p="${ISP_IM4P:-$ipad_fw/Firmware/isp_bni/adc-petra-j4x.im4p}"
    if [ "${MACOSONIPAD_LOAD_ISP:-1}" = "1" ] && [ -f "$isp_im4p" ]; then
        info "  Loading ISP (camera) firmware..."
        "$IPSW" img4 create --im4p "$isp_im4p" --im4m "$APTICKET" --output "$PERSONAL_DIR/isp-${boot_board}.img4" >/dev/null
        "$IRECOVERY" -f "$PERSONAL_DIR/isp-${boot_board}.img4"
        "$IRECOVERY" -c firmware
        sleep 1
    fi

    local ave_im4p="${AVE_IM4P:-$ipad_fw/Firmware/ave/AppleAVE2FW_H11G.im4p}"
    if [ "${MACOSONIPAD_LOAD_AVE:-1}" = "1" ] && [ -f "$ave_im4p" ]; then
        info "  Loading AVE2 (video encoder) firmware..."
        "$IPSW" img4 create --im4p "$ave_im4p" --im4m "$APTICKET" --output "$PERSONAL_DIR/ave-${boot_board}.img4" >/dev/null
        "$IRECOVERY" -f "$PERSONAL_DIR/ave-${boot_board}.img4"
        "$IRECOVERY" -c firmware
        sleep 1
    fi

    local ane_im4p="${ANE_IM4P:-$ipad_fw/Firmware/ane/h11_ane_fw_pontus_release.im4p}"
    if [ "${MACOSONIPAD_LOAD_ANE:-1}" = "1" ] && [ -f "$ane_im4p" ]; then
        info "  Loading ANE (Neural Engine) firmware..."
        "$IPSW" img4 create --im4p "$ane_im4p" --im4m "$APTICKET" --output "$PERSONAL_DIR/ane-${boot_board}.img4" >/dev/null
        "$IRECOVERY" -f "$PERSONAL_DIR/ane-${boot_board}.img4"
        "$IRECOVERY" -c firmware
        sleep 1
    fi

    info "[5/6] Uploading patched kernelcache.img4 LAST..."
    "$IRECOVERY" -f "$bd/kernelcache.img4"

    if [ ! -e /dev/cu.debug-console ]; then
        warn "[6/6] /dev/cu.debug-console not present — executing bootx without UART verification (watch the iPad screen)."
        "$IRECOVERY" -c bootx
        return 0
    fi

    local log_file="$LOG_DIR/${set}-$(date +%Y%m%d-%H%M%S).log"
    info "[6/6] Executing bootx and capturing SBU UART (up to ${uart_secs}s; fails non-zero on panic or silent hang) -> $log_file"
    "$PYTHON" - "$IRECOVERY" "$log_file" "$uart_secs" "$single_user" <<'PY'
import os, select, subprocess, sys, termios, time

irecovery, log_path, secs, single_user = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4] == "1"
fd = os.open("/dev/cu.debug-console", os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
attrs = termios.tcgetattr(fd)
attrs[0] = 0; attrs[1] = 0
attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
attrs[3] = 0
attrs[4] = termios.B115200; attrs[5] = termios.B115200
termios.tcsetattr(fd, termios.TCSANOW, attrs)
while select.select([fd], [], [], 0.1)[0]:
    os.read(fd, 4096)

p = subprocess.Popen([irecovery, "-c", "bootx"])
total = 0
panic_seen_at = None
panic_done_at = None
shell_ready_at = None
last_rx_at = time.monotonic()
tail_buf = b""
milestones: list[str] = []
MILESTONE_MARKERS = [
    ("kernel", (b"Darwin Kernel Version", b"iBoot", b"Kernel slide:")),
    ("rootfs", (b"apfs_vfsop_mountroot", b"BSD root:", b"root device")),
    ("userspace", (b"launchd", b"WindowServer", b"ipad#", b"ipad_ramdiskd")),
]
PANIC_START = (b"panic(cpu ", b"Debugger message: panic", b"AppleSMC detected kPanicBegin")
PANIC_END = (
    b"Please go to https://panic.apple.com",
    b"Attempting system restart",
    b"Debugger synchronization timed out",
)
SHELL_READY = (b"Single-user boot", b"sh-3.2#", b":/# ")
stopped_reason = None
with open(log_path, "wb") as lf:
    t0 = time.monotonic()
    while True:
        now = time.monotonic()
        elapsed = now - t0
        if elapsed >= secs:
            break
        if panic_done_at is not None and (now - panic_done_at) >= 1.5:
            stopped_reason = f"PANIC finished at {elapsed:.1f}s"
            break
        if panic_seen_at is not None and (now - last_rx_at) >= 4.0:
            stopped_reason = f"PANIC quiet for 4s at {elapsed:.1f}s"
            break
        if single_user and shell_ready_at is not None and (now - last_rx_at) >= 2.0:
            stopped_reason = f"Single-user shell ready at {elapsed:.1f}s"
            break
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            d = os.read(fd, 8192)
            if d:
                total += len(d)
                last_rx_at = time.monotonic()
                lf.write(d); lf.flush()
                sys.stdout.write(d.decode("latin1", "replace"))
                sys.stdout.flush()
                tail_buf = (tail_buf + d)[-8192:]
                for label, pats in MILESTONE_MARKERS:
                    if label not in milestones and any(m in tail_buf for m in pats):
                        milestones.append(label)
                if panic_seen_at is None and any(m in tail_buf for m in PANIC_START):
                    panic_seen_at = last_rx_at
                if panic_done_at is None and any(m in tail_buf for m in PANIC_END):
                    panic_done_at = last_rx_at
                    if panic_seen_at is None:
                        panic_seen_at = last_rx_at
                if single_user and shell_ready_at is None and any(m in tail_buf for m in SHELL_READY):
                    shell_ready_at = last_rx_at
rc = p.wait(timeout=10)
os.close(fd)
if panic_seen_at is not None:
    print(f"\n[macOSOniPad] ERROR: Kernel panic detected ({stopped_reason or 'panic'}; {total} bytes saved to {log_path})", file=sys.stderr)
    sys.exit(1)
if rc != 0:
    print(f"\n[macOSOniPad] ERROR: irecovery bootx exited with status {rc}", file=sys.stderr)
    sys.exit(rc)
if total == 0:
    print(f"\n[macOSOniPad] ERROR: No UART output received after bootx ({secs:.0f}s) — boot did not reach kernel serial (log: {log_path})", file=sys.stderr)
    sys.exit(1)
ms_str = ", ".join(milestones) if milestones else "serial-active"
if stopped_reason:
    print(f"\n[macOSOniPad] Boot UART verified ({stopped_reason}; milestones: {ms_str}; {total} bytes saved to {log_path})")
else:
    print(f"\n[macOSOniPad] Boot UART verified (milestones: {ms_str}; {total} bytes saved to {log_path})")
PY
}

cmd_install() {
    local existing_dev=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --existing-dev) existing_dev="${2:?--existing-dev requires /dev/disk1sN}"; shift 2 ;;
            *) die "Unknown install option: $1" ;;
        esac
    done
    local base_tar="$SCRATCH_DIR/macos27.3-${MAC_BUILD}-ipad.tar"
    local kb_tar="$SCRATCH_DIR/keyboard_overlay.tar"
    local layout="${MACOSONIPAD_VOLUME_LAYOUT:-split}"

    info "Checking ipad_ramdiskd connection..."
    "$PYTHON" "$REPO/scripts/install-ramdisk.sh" ping
    info "Existing APFS slices:"
    "$PYTHON" "$REPO/scripts/install-ramdisk.sh" lsdev

    if [ "$layout" = "split" ] && [ -z "$existing_dev" ]; then
        local sys_tar="${base_tar%.tar}.system.tar"
        local data_tar="${base_tar%.tar}.data.tar"
        local preboot_tar="${base_tar%.tar}.preboot.tar"
        [ -s "$sys_tar" ] && [ -s "$data_tar" ] && [ -s "$preboot_tar" ] || \
            die "Missing staged split-volume tarballs (${base_tar%.tar}.{system,data,preboot}.tar) — run ./start.sh setup first."
        info "Installing real-Mac split APFS layout (Macintosh HD, Data, Preboot, VM) over USB..."
        "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install-split "$sys_tar" "$data_tar" "$preboot_tar"
        reload_config
        if [ -s "$kb_tar" ]; then
            info "Overlaying latest iPadKeyboard.app + TCC daemon onto Data ($DATA_SPEC)..."
            "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$kb_tar" --existing-dev "$DATA_SPEC" --no-config-update
        fi
        printf '%s (Data=%s Preboot=%s VM=%s)\n' "$SYSTEM_SPEC" "$DATA_SPEC" "$PREBOOT_SPEC" "$VM_SPEC" > "$PERSONAL_DIR/.macos_installed"
    else
        [ -s "$base_tar" ] || die "Missing staged rootfs tar: $base_tar — run ./start.sh setup first."
        if [ -n "$existing_dev" ]; then
            info "Streaming $(du -h "$base_tar" | awk '{print $1}') macOS rootfs into existing volume '$existing_dev'..."
            "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$base_tar" --existing-dev "$existing_dev"
        else
            info "Streaming $(du -h "$base_tar" | awk '{print $1}') macOS rootfs into dedicated unencrypted volume '$MACOS_VOLNAME'..."
            "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$base_tar" --volname "$MACOS_VOLNAME"
        fi
        reload_config
        if [ -s "$kb_tar" ]; then
            info "Overlaying latest iPadKeyboard.app + TCC daemon onto $SYSTEM_SPEC..."
            "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$kb_tar" --existing-dev "$SYSTEM_SPEC" --no-config-update
        fi
        printf '%s\n' "$SYSTEM_SPEC" > "$PERSONAL_DIR/.macos_installed"
    fi

    info "Rebuilding macos27.3-${BOARD} bootset for $ROOT_DEV ($SYSTEM_SPEC)..."
    cmd_rebuild

    if [ "$layout" = "split" ] && [ -n "${PREBOOT_SPEC:-}" ] && [ -s "$REPO/out/boot/macos27.3-${BOARD}/fsboot/kernelcache" ]; then
        info "Staging NVMe fsboot files onto $PREBOOT_SPEC over USB (for standalone RP2350 USB-stick mode)..."
        "$REPO/scripts/stage-nvme-boot.sh" "macos27.3-${BOARD}" --ramdisk "$PREBOOT_SPEC"
    fi

    info "Install complete! Target volume: $SYSTEM_SPEC ($ROOT_DEV)"
}

cmd_guided_boot() {
    local mode="$1"
    local set uart_secs label
    if [ "$mode" = "ramdisk" ]; then
        set="ramdisk27.3-${BOARD}"
        uart_secs=25
        label="Installer Ramdisk"
    else
        set="macos27.3-${BOARD}"
        uart_secs=45
        label="macOS 27.3"
    fi

    verify_bootset "$set"
    banner "Tethered Boot: $label"

    while true; do
        printf 'STEP 1 of 3 — Enter clean DFU on your Mac:\n'
        printf '  1. Plug your iPad directly into your Mac DFU USB-C port (USB-C <-> USB-C cable).\n'
        printf '     (MacBook Pro: left-rear port closest to hinge/MagSafe;\n'
        printf '      MacBook Air: port closest to hinge; Mac Studio/Mini: port closest to Ethernet.)\n'
        printf '  2. Make sure the iPad is powered on (iPadOS, macOS, or Recovery) — it does NOT need to be unlocked.\n'
        pause_enter "Press ENTER when the iPad is connected to your Mac DFU port..."

        if ! ( cmd_dfu ); then
            warn "Could not trigger DFU via macvdmtool."
            printf 'Tips:\n'
            printf '  - Try the other USB-C port closest to the hinge/power.\n'
            printf '  - If the iPad screen is stuck black, force-restart it:\n'
            printf '    quick physical Vol Up (closest to Top), quick Vol Down (farther from Top), hold Top ~10s.\n'
            printf '  - Or use hardware button-DFU (run ./start.sh dfu-help for exact A12Z steps).\n'
            if ask_yes_no "Retry Step 1?" "Y"; then
                continue
            fi
            return 1
        fi

        printf '\nSTEP 2 of 3 — Exploit DFU with Waveshare RP2350-USB-A:\n'
        printf '  1. UNPLUG the USB-C <-> USB-C cable from the iPad.\n'
        printf '  2. Make sure your RP2350-USB-A is plugged into your Mac and its LED is steady ORANGE.\n'
        printf '     (If its LED is not steady orange, unplug and replug the RP2350 and wait ~2 seconds.)\n'
        printf '  3. Plug the iPad into the RP2350 USB-A port using the SHORT USB-C <-> USB-A cable.\n'
        printf '  4. Watch the RP2350 LED:\n'
        printf '       ORANGE -> BLUE (running ~1-2s) -> solid GREEN (success!)\n'
        printf '     (If it turns RED or stays BLUE >8s, it will auto-reboot back to ORANGE —\n'
        printf '      unplug the iPad and retry from Step 1.)\n'

        printf '\nSTEP 3 of 3 — Move iPad back to your Mac DFU port:\n'
        printf '  1. As soon as the RP2350 LED turns solid GREEN, UNPLUG the iPad from the RP2350.\n'
        printf '  2. Plug the iPad DIRECTLY back into your Mac DFU port (USB-C <-> USB-C cable).\n'
        printf '     (The screen stays completely black — that is normal in pwned DFU!)\n'
        pause_enter "Press ENTER once the iPad is plugged back into your Mac DFU port..."

        if ( cmd_ibss "$set" && cmd_boot_from_recovery "$set" --uart-secs "$uart_secs" ); then
            break
        fi

        warn "Boot handoff failed or timed out."
        printf 'Tip: Check that the RP2350 LED turned solid GREEN before moving the iPad back to the Mac.\n'
        if ! ask_yes_no "Start this DFU -> RP2350 -> Mac cycle over?" "Y"; then
            return 1
        fi
    done

    if [ "$mode" = "ramdisk" ]; then
        info "Waiting for ipad_ramdiskd over USB..."
        local ok=0 t=0
        while [ "$t" -lt 20 ]; do
            if "$PYTHON" "$REPO/scripts/install-ramdisk.sh" ping >/dev/null 2>&1; then
                ok=1
                break
            fi
            sleep 2
            t=$((t + 2))
        done
        if [ "$ok" -eq 1 ]; then
            info "ipad_ramdiskd is READY over USB!"
        else
            warn "Ramdisk is still coming up — you can verify manually with: ./scripts/install-ramdisk.sh ping"
        fi
    fi
}

cmd_dfu_menu() {
    "$REPO/tools/iPadDFUMenu/build.sh" --install
}

cmd_wifi_join() {
    local ssid="${1:?usage: ./run.sh wifi-join <SSID> [PASSWORD]}"
    local pass="${2:-}"
    local pubkey=""
    if [ -f "$HOME/.ssh/id_ed25519.pub" ]; then
        pubkey="$(cat "$HOME/.ssh/id_ed25519.pub")"
    elif [ -f "$HOME/.ssh/id_rsa.pub" ]; then
        pubkey="$(cat "$HOME/.ssh/id_rsa.pub")"
    fi
    info "Joining Wi-Fi '$ssid' on iPad en0 via CoreWLAN over SBU UART..."
    local py_cmd
    py_cmd="$("$PYTHON" - "$ssid" "$pass" "$pubkey" <<'PY'
import json, sys
ssid, pw, pub = sys.argv[1], sys.argv[2], sys.argv[3]
js = (
    'ObjC.import("CoreWLAN");'
    'var i=$.CWWiFiClient.sharedWiFiClient.interface;'
    'var e=Ref();'
    'if(!i.powerOn) i.setPowerError(true,e);'
    f'var n=i.scanForNetworksWithNameError({json.dumps(ssid)},e);'
    'console.log("SCAN_COUNT="+(n?n.count:0));'
    'if(n&&n.count>0){'
    f'var ok=i.associateToNetworkPasswordError(n.anyObject,{json.dumps(pw) if pw else "null"},e);'
    'console.log("ASSOC="+ok);'
    '}'
)
lines = [
    f"osascript -l JavaScript -e {json.dumps(js)} 2>&1",
    "ipconfig set en0 DHCP 2>/dev/null || true",
    "for t in 1 2 3 4 5 6; do",
    "  IP=$(ifconfig en0 | awk '/inet /{print $2; exit}')",
    "  [ -n \"$IP\" ] && break",
    "  sleep 1",
    "done",
    "echo \"IPAD_IP=$IP\"",
    "ifconfig en0 | grep -E 'inet |status'",
]
if pub:
    lines.append(
        f"mkdir -p /var/root/.ssh; chmod 700 /var/root/.ssh; "
        f"grep -qxF {json.dumps(pub)} /var/root/.ssh/authorized_keys 2>/dev/null || "
        f"printf '%s\\n' {json.dumps(pub)} >> /var/root/.ssh/authorized_keys; "
        f"chmod 600 /var/root/.ssh/authorized_keys"
    )
print("\n".join(lines))
PY
)"
    "$PYTHON" "$REPO/tools/uart_shell.py" exec "$py_cmd" --timeout 25
}

wizard_configure_env() {
    banner "Step 1: Workspace & KDK Configuration"

    if [ ! -f "$REPO/config.env" ]; then
        cp "$REPO/config.env.example" "$REPO/config.env"
        info "Created $REPO/config.env from config.env.example"
    fi
    reload_config

    # Scratch disk selection (~65 GB needed for IPSWs, extracted firmware, and staged rootfs tar)
    local avail_gb
    mkdir -p "$SCRATCH_DIR"
    avail_gb="$(df -g "$SCRATCH_DIR" | awk 'NR==2 {print $4}')"
    printf 'Scratch directory (stores downloaded IPSWs, firmware, and staged rootfs — needs ~65 GB):\n'
    printf '  Current: %s (%s GB free)\n' "$SCRATCH_DIR" "${avail_gb:-?}"

    if [ "${avail_gb:-0}" -lt 65 ] || ask_yes_no "Change scratch directory (e.g. to an external SSD)?" "N"; then
        printf '\nMounted volumes:\n'
        df -h / /Volumes/* 2>/dev/null | awk 'NR==1 || /^\/dev\//' || true
        printf '\nEnter scratch directory path [%s]: ' "$SCRATCH_DIR"
        local new_scratch
        read -r new_scratch
        if [ -n "$new_scratch" ]; then
            new_scratch="${new_scratch/#\~/$HOME}"
            mkdir -p "$new_scratch"
            set_config_var "SCRATCH_DIR" "$new_scratch"
            reload_config
            info "Updated SCRATCH_DIR -> $SCRATCH_DIR"
        fi
    fi

    # KDK check (auto-downloaded in Step 2 from Dortania mirror if not already installed)
    printf '\nKernel Debug Kit (KDK) for macOS build %s:\n' "${MAC_BUILD:-26C62}"
    local kdk_found=""
    if kdk_found="$(detect_kdk_root)"; then
        printf '  [OK] Detected KDK at: %s\n' "$kdk_found"
        set_config_var "MACOSONIPAD_KDK_ROOT" "$kdk_found"
        set_config_var "MACOSONIPAD_KEXTPORT" "1"
        reload_config
    else
        printf '  [*] No local KDK found yet — Step 2 will download & extract it automatically (~1.2 GB).\n'
        set_config_var "MACOSONIPAD_KEXTPORT" "1"
        reload_config
    fi
}

wizard_print_status() {
    local base_tar="$SCRATCH_DIR/macos27.3-${MAC_BUILD}-ipad.tar"
    local layout="${MACOSONIPAD_VOLUME_LAYOUT:-split}"
    local m_tools="[ ]" m_uf2="[ ]" m_tar="[ ]" m_tkt="[ ]" m_boot="[ ]" m_inst="[ ]" m_nvme="[ ]" m_stick="[ ]"
    [ -x "$REPO/.venv/bin/python" ] && [ -x "$MACVDMTOOL" ] && m_tools="[x]"
    [ -s "$RP2350_UF2" ] && m_uf2="[x]"
    if [ "$layout" = "split" ]; then
        [ -s "${base_tar%.tar}.system.tar" ] && [ -s "${base_tar%.tar}.data.tar" ] && [ -s "${base_tar%.tar}.preboot.tar" ] && m_tar="[x]"
    else
        [ -s "$base_tar" ] && m_tar="[x]"
    fi
    [ -s "$APTICKET" ] && m_tkt="[x]"
    [ -s "$REPO/out/boot/macos27.3-${BOARD}/kernelcache.img4" ] && \
        [ -s "$REPO/out/boot/macos27.3-${BOARD}/iBSS-stick.patched.raw" ] && \
        [ -s "$REPO/out/boot/ramdisk27.3-${BOARD}/ramdisk.img4" ] && m_boot="[x]"
    [ -f "$PERSONAL_DIR/.macos_installed" ] && m_inst="[x]"
    [ -f "$PERSONAL_DIR/.nvme_stick_staged" ] && m_nvme="[x]"
    [ -s "$RP2350_STICK_UF2" ] && m_stick="[x]"

    printf 'Current setup status (%s / %s):\n' "$BOARD" "$SCRATCH_DIR"
    printf '  %s 1. Host tools, Python venv, & macvdmtool\n' "$m_tools"
    printf '  %s 2. Waveshare RP2350-USB-A passthrough firmware (.uf2) built\n' "$m_uf2"
    printf '  %s 3. IPSWs & KDK downloaded, firmware extracted, & macOS rootfs staged\n' "$m_tar"
    printf '  %s 4. Per-device Apple APTicket fetched\n' "$m_tkt"
    printf '  %s 5. Ramdisk, macOS, & NVMe fsboot bootsets built and verified\n' "$m_boot"
    printf '  %s 6. macOS installed onto split APFS volumes (Macintosh HD / Data / Preboot / VM)\n' "$m_inst"
    printf '  %s 7. NVMe boot files staged onto iPad Preboot (for standalone USB stick)\n' "$m_nvme"
    printf '  %s 8. Standalone RP2350 USB-stick firmware (.uf2) built\n' "$m_stick"
}

wizard_post_boot_extras() {
    banner "macOS is Booting on Your iPad!"
    printf 'What to expect on first boot:\n'
    printf '  - The iPad will auto-log in to the desktop as user "%s" (password: "%s").\n' \
        "${IPAD_MACOS_USER:-admin}" "${IPAD_MACOS_PASSWORD:-ipad}"
    printf '  - Stock iPadOS was NOT modified. Rebooting normally (without tethered boot) returns to iPadOS.\n'
    printf '  - To boot macOS again later without a Mac, run: ./start.sh stick (Standalone USB-Stick Mode).\n'
    printf '  - Or for Mac-tethered boot with UART console, run: ./start.sh macos.\n\n'

    if ask_yes_no "Join Wi-Fi and install your SSH public key on the booted iPad now?" "N"; then
        printf 'Wait until the macOS desktop is visible on the iPad, then enter your Wi-Fi details.\n'
        printf 'Wi-Fi SSID: '
        local ssid pass
        read -r ssid
        if [ -n "$ssid" ]; then
            printf 'Wi-Fi Password (leave empty for open network): '
            read -rs pass
            printf '\n'
            cmd_wifi_join "$ssid" "$pass" || warn "Wi-Fi join failed — you can also join Wi-Fi from the macOS menu bar."
        fi
    fi

    if [ ! -d "/Applications/iPadDFU.app" ] && ask_yes_no "Install optional iPadDFU.app menu bar helper on this Mac?" "N"; then
        cmd_dfu_menu || warn "iPadDFU.app install failed — you can run ./start.sh dfu-menu anytime."
    fi
}

cmd_wizard_full() {
    banner "macOS on iPad — Guided End-to-End Setup & USB-Stick Wizard"
    printf 'This wizard guides you through every step from a fresh Mac to a running macOS desktop\n'
    printf 'AND standalone RP2350 USB-stick boot (so you can boot macOS anywhere without a Mac!).\n'
    printf 'Stock iPadOS stays completely intact (macOS installs to its own split APFS volumes).\n\n'
    printf 'Hardware checklist:\n'
    printf '  - iPad Pro 11-inch (A12Z, 2020)\n'
    printf '  - Waveshare RP2350-USB-A microcontroller\n'
    printf '  - 1x USB-C to USB-C data cable (connects Mac DFU port <-> iPad for initial install)\n'
    printf '  - 1x short USB-C to USB-A data cable (connects RP2350 USB-A <-> iPad)\n'
    printf '  - Apple silicon Mac with ~65 GB free space (only needed for initial setup)\n'
    pause_enter "Press ENTER to begin..."

    wizard_configure_env

    banner "Step 2: Build Tools, Download IPSWs & KDK, & Stage Split-Volume macOS Rootfs"
    printf 'This downloads the iPadOS & macOS IPSWs + KDK, extracts firmware, compiles shims &\n'
    printf 'RP2350 firmware, and builds the staged split-volume macOS archives (already-completed\n'
    printf 'parts are skipped automatically).\n'
    cmd_setup

    local do_install=1
    if [ -f "$PERSONAL_DIR/.macos_installed" ]; then
        local prev_spec
        prev_spec="$(cat "$PERSONAL_DIR/.macos_installed")"
        printf '\nmacOS was previously installed to %s.\n' "$prev_spec"
        if ! ask_yes_no "Reinstall macOS onto the iPad (boots installer ramdisk first)?" "N"; then
            do_install=0
        fi
    fi

    if [ "$do_install" -eq 1 ]; then
        printf '\nFor the initial USB ramdisk install, the RP2350 needs its passthrough firmware first.\n'
        printf '(At the final step we will re-flash it with standalone USB-stick mode so no Mac is needed!)\n'
        if ask_yes_no "Flash RP2350 passthrough firmware now? (Skip if already in passthrough mode)" "Y"; then
            cmd_flash_rp2350
        fi
    fi

    if [ ! -s "$APTICKET" ]; then
        cmd_fetch_ticket
    else
        info "Using existing APTicket at $APTICKET"
    fi

    banner "Step 3: Build & Verify Bootsets"
    cmd_rebuild

    if [ "$do_install" -eq 1 ]; then
        banner "Step 4: Boot Installer Ramdisk, Install macOS, & Stage NVMe Boot Files"
        printf 'We will now boot the lightweight USB installer ramdisk on your iPad.\n'
        printf 'It creates real-Mac split APFS volumes (Macintosh HD, Data, Preboot, VM) alongside\n'
        printf 'iPadOS without touching iPadOS, installs macOS, rebuilds the bootset for the new\n'
        printf 'volumes, and stages the NVMe boot files for standalone USB-stick mode.\n'
        cmd_guided_boot ramdisk

        printf '\nStreaming macOS onto the iPad over USB...\n'
        while true; do
            if ( cmd_install ); then
                reload_config
                break
            fi
            warn "Install failed or ramdisk was not ready yet."
            if ! ask_yes_no "Retry installing onto the booted ramdisk?" "Y"; then
                return 1
            fi
        done
    fi

    banner "Step 5: Boot Mode — Standalone RP2350 USB Stick vs. Mac-Tethered"
    printf 'Recommended: Standalone RP2350 USB-Stick Mode!\n'
    printf '  - Flashes iBSS-stick onto your RP2350 so it boots macOS directly from iPad NVMe.\n'
    printf '  - Works anywhere with ANY USB-C power bank/charger + hardware button-DFU (no Mac needed!).\n\n'
    if ask_yes_no "Set up Standalone RP2350 USB-Stick Mode now?" "Y"; then
        cmd_setup_stick "macos27.3-${BOARD}"
        printf '\nTry booting macOS right now with the RP2350 USB stick using the button-DFU steps above!\n'
        printf '  - First login user: "%s" / password: "%s" (auto-logs in).\n' \
            "${IPAD_MACOS_USER:-admin}" "${IPAD_MACOS_PASSWORD:-ipad}"
        printf '  - To view the button-DFU & LED guide again anytime, run: ./start.sh dfu-help\n'
    else
        printf '\nContinuing with Mac-tethered boot (requires RP2350 in passthrough mode).\n'
        if [ "$do_install" -eq 0 ] && ask_yes_no "Flash RP2350 passthrough firmware now?" "N"; then
            cmd_flash_rp2350
        fi
        cmd_guided_boot macos
        wizard_post_boot_extras
    fi
}

cmd_wizard() {
    banner "macOS on iPad (A12Z) — One-Click Setup, Install & USB-Stick Wizard"
    wizard_print_status
    printf '\nWhat would you like to do?\n'
    printf '  1) Full guided setup (fresh Mac -> install macOS -> standalone RP2350 USB stick)\n'
    printf '  2) Set up / update Standalone RP2350 USB-stick mode (stage NVMe + build + flash stick)\n'
    printf '  3) Show standalone USB-stick & A12Z button-DFU boot instructions\n'
    printf '  4) Boot macOS via Mac USB-C (tethered mode with UART log; requires passthrough RP2350)\n'
    printf '  5) Flash RP2350 passthrough firmware (for Mac-tethered boot or ramdisk install)\n'
    printf '  6) Install or reinstall macOS on iPad (boot ramdisk + install + stage NVMe + rebuild)\n'
    printf '  7) Rebuild bootsets only (after editing config/patches)\n'
    printf '  8) Join Wi-Fi & install SSH key on currently booted iPad (over UART)\n'
    printf '  9) Install iPadDFU.app menu bar helper on this Mac\n'
    printf '  q) Quit\n\n'

    local default_choice="1"
    if [ -f "$PERSONAL_DIR/.macos_installed" ] && [ -s "$RP2350_STICK_UF2" ] && [ -f "$PERSONAL_DIR/.nvme_stick_staged" ]; then
        default_choice="3"
    elif [ -f "$PERSONAL_DIR/.macos_installed" ] && [ -s "$REPO/out/boot/macos27.3-${BOARD}/kernelcache.img4" ]; then
        default_choice="2"
    fi
    printf 'Choose [%s]: ' "$default_choice"
    local choice
    read -r choice
    choice="${choice:-$default_choice}"

    case "$choice" in
        1) cmd_wizard_full ;;
        2) cmd_setup_stick "macos27.3-${BOARD}" ;;
        3) print_stick_boot_instructions ;;
        4)
            cmd_guided_boot macos
            wizard_post_boot_extras
            ;;
        5) cmd_flash_rp2350 ;;
        6)
            cmd_guided_boot ramdisk
            cmd_install
            if ask_yes_no "Set up / flash Standalone RP2350 USB-stick mode now?" "Y"; then
                cmd_setup_stick "macos27.3-${BOARD}"
            elif ask_yes_no "Boot macOS via Mac USB-C now?" "Y"; then
                cmd_guided_boot macos
                wizard_post_boot_extras
            fi
            ;;
        7) cmd_rebuild ;;
        8)
            printf 'Wi-Fi SSID: '
            local ssid pass
            read -r ssid
            [ -n "$ssid" ] || die "SSID cannot be empty."
            printf 'Wi-Fi Password (leave empty for open network): '
            read -rs pass
            printf '\n'
            cmd_wifi_join "$ssid" "$pass"
            ;;
        9) cmd_dfu_menu ;;
        q|Q) exit 0 ;;
        *) die "Unknown choice: $choice" ;;
    esac
}

if [ $# -eq 0 ]; then
    if [ -t 0 ] && [ -t 1 ]; then
        SUB="wizard"
    else
        SUB="help"
    fi
else
    SUB="$1"
    shift
fi

case "$SUB" in
    wizard)             cmd_wizard "$@" ;;
    setup)              cmd_setup "$@" ;;
    flash-rp2350)       cmd_flash_rp2350 "$@" ;;
    fetch-ticket)       cmd_fetch_ticket "$@" ;;
    dfu-menu)           cmd_dfu_menu "$@" ;;
    rebuild)            cmd_rebuild "$@" ;;
    stick|setup-stick)  cmd_setup_stick "$@" ;;
    stage-stick)        cmd_stage_stick "$@" ;;
    build-stick)        cmd_build_stick "$@" ;;
    flash-stick)        cmd_flash_stick "$@" ;;
    dfu-help)           print_stick_boot_instructions ;;
    test-stick-usb)     cmd_test_stick_usb "$@" ;;
    dfu)                cmd_dfu "$@" ;;
    ibss)               cmd_ibss "$@" ;;
    boot-from-recovery) cmd_boot_from_recovery "$@" ;;
    uart-exec)          "$PYTHON" "$REPO/tools/uart_shell.py" exec "$@" ;;
    uart-shell)         "$PYTHON" "$REPO/tools/uart_shell.py" interactive "$@" ;;
    wifi-join)          cmd_wifi_join "$@" ;;
    ramdisk)            cmd_guided_boot ramdisk "$@" ;;
    install)            cmd_install "$@" ;;
    macos)              cmd_guided_boot macos "$@" ;;
    all)                cmd_wizard_full "$@" ;;
    *)
        sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
esac
