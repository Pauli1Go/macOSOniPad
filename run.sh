#!/usr/bin/env bash
# run.sh - Durable, repeatable one-click controller for macOS on iPad (A12Z / j417).
#
# Subcommands:
#   ./run.sh setup                          Fresh-Mac bootstrap: Homebrew deps, venv, macvdmtool, RP2350 UF2, IPSWs, staging
#   ./run.sh dfu-menu                       Build, pre-auth (scoped sudoers), install & launch one-click iPadDFU.app menu extra
#   ./run.sh rebuild                        Rebuild & strictly verify ramdisk + macOS bootsets
#   ./run.sh dfu                            Enter clean VDM DFU on Mac DFU port (NO USB probing!)
#   ./run.sh ibss <bootset>                 Upload verified 22G100 iBSS via RP2350 or direct USB-C & assert iBoot-11881
#   ./run.sh boot-from-recovery <bootset>   Upload IMG4s over direct Mac USB 2.0 + SBU UART + bootx
#   ./run.sh uart-exec <cmd> [--timeout N]  Run a shell command on live iPad over SBU UART (isolated base64 + watchdog)
#   ./run.sh uart-shell                     Interactive SBU UART shell (/dev/cu.debug-console)
#   ./run.sh wifi-join <SSID> [PASS]        Associate iPad en0 via CoreWLAN over UART, obtain DHCP IP, & install SSH pubkey
#   ./run.sh ramdisk                        Guided end-to-end ramdisk boot (DFU -> RP2350 -> Mac USB)
#   ./run.sh install [--existing-dev DEV]   Install macOS 27.3 + keyboard overlay via ipad_ramdiskd & rebuild
#   ./run.sh macos                          Guided end-to-end native macOS 27.3 boot (DFU -> RP2350 -> Mac USB)
#   ./run.sh all                            Full end-to-end fresh-Mac pipeline (setup -> rebuild -> ramdisk -> install -> macos)
#
# Non-interactive flags:
#   --uart-secs N    Capture SBU UART for N seconds after bootx (default: 25 ramdisk, 45 macos)
#   --sudo-pass PW   Optional sudo password (or export SUDO_PASS / standard interactive sudo)
set -euo pipefail

REPO="$(cd "$(dirname "$0")" && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

MACVDMTOOL="$REPO/out/tools/macvdmtool"
SEND_IBSS="${SEND_IBSS:-$REPO/tools/send_ibss.py}"
LOG_DIR="$SCRATCH_DIR/logs"
EXPECTED_J417_IBSS_SHA256="c5929850344b8bee222894572223837dad95201c47343168a8844f515467a1f2"

mkdir -p "$LOG_DIR" "$PERSONAL_DIR"

die() { echo "ERROR: $*" >&2; exit 1; }
info() { echo "[macOSOniPad] $*"; }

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

cmd_setup() {
    info "Bootstrapping macOSOniPad for a self-contained macOS environment..."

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
        if [ "${#need_brew[@]}" -gt 0 ]; then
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
    source "$REPO/config.env"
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
    if [ ! -s "$REPO/out/rp2350/usbliter8.waveshare_rp2350_usb_a.pt264.vdm.uf2" ]; then
        info "Building RP2350 usbliter8-t8027 passthrough firmware (.uf2)..."
        "$REPO/scripts/build-rp2350.sh"
    fi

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
    if [ -x "$REPO/keyboard/build.sh" ] && [ ! -d "$REPO/out/keyboard/iPadKeyboard.app" ]; then
        "$REPO/keyboard/build.sh"
    fi

    # 9. Stage macOS rootfs tar if missing
    local base_tar="$SCRATCH_DIR/macos27.3-${MAC_BUILD}-ipad.tar"
    if [ ! -s "$base_tar" ]; then
        info "Staging macOS $MAC_BUILD rootfs archive -> $base_tar..."
        "$REPO/scripts/build-rootfs-tar.sh" "$base_tar"
    fi

    info "Bootstrap complete! Next: ./run.sh rebuild (after fetching APTicket via scripts/make-ticket.sh fetch if needed)."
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
    [ -x "$MACVDMTOOL" ] || die "Missing $MACVDMTOOL"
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

    info "Enabling USB-C SBU UART serial console (/dev/cu.debug-console)..."
    run_sudo "$MACVDMTOOL" serial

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

    info "[4/6] Loading personalized GPU (gfxf) and SIO (siof) firmware..."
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

    info "[5/6] Uploading PAYP kernelcache.img4 LAST..."
    "$IRECOVERY" -f "$bd/kernelcache.img4"

    local log_file="$LOG_DIR/${set}-$(date +%Y%m%d-%H%M%S).log"
    info "[6/6] Executing bootx and capturing SBU UART (up to ${uart_secs}s; auto-stops on panic or single-user prompt) -> $log_file"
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
                if panic_seen_at is None and any(m in tail_buf for m in PANIC_START):
                    panic_seen_at = last_rx_at
                if panic_done_at is None and any(m in tail_buf for m in PANIC_END):
                    panic_done_at = last_rx_at
                    if panic_seen_at is None:
                        panic_seen_at = last_rx_at
                if single_user and shell_ready_at is None and any(m in tail_buf for m in SHELL_READY):
                    shell_ready_at = last_rx_at
p.wait(timeout=10)
os.close(fd)
if stopped_reason:
    print(f"\n[macOSOniPad] Stopped UART capture early ({stopped_reason}; {total} bytes saved to {log_path})")
else:
    print(f"\n[macOSOniPad] UART capture complete ({total} bytes saved to {log_path})")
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
    [ -s "$base_tar" ] || die "Missing staged rootfs tar: $base_tar"

    info "Checking ipad_ramdiskd connection..."
    "$PYTHON" "$REPO/scripts/install-ramdisk.sh" ping
    info "Existing APFS slices:"
    "$PYTHON" "$REPO/scripts/install-ramdisk.sh" lsdev

    if [ -n "$existing_dev" ]; then
        info "Streaming $(du -h "$base_tar" | awk '{print $1}') macOS rootfs into existing volume '$existing_dev'..."
        "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$base_tar" --existing-dev "$existing_dev"
    else
        info "Streaming $(du -h "$base_tar" | awk '{print $1}') macOS rootfs into dedicated unencrypted volume '$MACOS_VOLNAME'..."
        "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$base_tar" --volname "$MACOS_VOLNAME"
    fi

    # Re-source config.env to pick up the exact SYSTEM_SPEC (/dev/disk1s<N>)
    source "$REPO/config.env"
    if [ -s "$kb_tar" ]; then
        info "Overlaying latest iPadKeyboard.app + TCC daemon onto $SYSTEM_SPEC..."
        "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$kb_tar" --existing-dev "$SYSTEM_SPEC"
    fi

    info "Rebuilding macos27.3-${BOARD} bootset for $ROOT_DEV ($SYSTEM_SPEC)..."
    cmd_rebuild
    info "Install complete! Target volume: $SYSTEM_SPEC ($ROOT_DEV)"
}

cmd_guided_boot() {
    local mode="$1"
    local set uart_secs
    if [ "$mode" = "ramdisk" ]; then
        set="ramdisk27.3-${BOARD}"
        uart_secs=25
    else
        set="macos27.3-${BOARD}"
        uart_secs=45
    fi

    verify_bootset "$set"
    cmd_dfu
    printf '\n>>> ACTION REQUIRED:\n'
    printf '    1. Power-cycle the RP2350 (unplug/replug from Mac; wait ~2s for steady orange LED).\n'
    printf '    2. Plug the iPad into the RP2350 USB-A port until its LED turns GREEN (~2s).\n'
    printf '    3. As soon as LED is GREEN, move the iPad cable directly back to the Mac DFU port!\n'
    printf '    Press ENTER once iPad is back on Mac DFU port (or still on RP2350): '
    read -r _
    cmd_ibss "$set"
    cmd_boot_from_recovery "$set" --uart-secs "$uart_secs"

    if [ "$mode" = "ramdisk" ]; then
        info "Checking ipad_ramdiskd readiness..."
        "$PYTHON" "$REPO/scripts/install-ramdisk.sh" ping || info "Ramdisk still coming up — retry: ./scripts/install-ramdisk.sh ping"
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

SUB="${1:-help}"
shift || true
case "$SUB" in
    setup)              cmd_setup "$@" ;;
    dfu-menu)           cmd_dfu_menu "$@" ;;
    rebuild)            cmd_rebuild "$@" ;;
    dfu)                cmd_dfu "$@" ;;
    ibss)               cmd_ibss "$@" ;;
    boot-from-recovery) cmd_boot_from_recovery "$@" ;;
    uart-exec)          "$PYTHON" "$REPO/tools/uart_shell.py" exec "$@" ;;
    uart-shell)         "$PYTHON" "$REPO/tools/uart_shell.py" interactive "$@" ;;
    wifi-join)          cmd_wifi_join "$@" ;;
    ramdisk)            cmd_guided_boot ramdisk "$@" ;;
    install)            cmd_install "$@" ;;
    macos)              cmd_guided_boot macos "$@" ;;
    all)
        cmd_setup
        [ -s "$APTICKET" ] || "$REPO/scripts/make-ticket.sh" fetch
        cmd_rebuild
        cmd_guided_boot ramdisk
        cmd_install
        cmd_guided_boot macos
        ;;
    *)
        sed -n '2,20p' "$0"
        exit 0
        ;;
esac
