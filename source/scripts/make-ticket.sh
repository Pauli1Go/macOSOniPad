#!/usr/bin/env bash
# make-ticket.sh - Fetch a live Apple TSS ApImg4Ticket (IM4M) on-demand from the
# NEWEST currently-signed IPSW for your board — WITHOUT downloading a full IPSW!
#
#   scripts/make-ticket.sh fetch      # iPad in DFU/Recovery: queries irecovery -q & Apple TSS
#   scripts/make-ticket.sh dry-test   # offline smoke test with synthetic ECID/nonce against live TSS
#   scripts/make-ticket.sh stub       # optional legacy TSS stub directory for idevicerestore -t
#
# Extra flags are forwarded to tools/fetch_tss_ticket.py (e.g. --ecid 0x... --apnonce ... --ipsw-url ...).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

CMD="${1:-fetch}"
shift || true

case "$CMD" in
  fetch)
    mkdir -p "$PERSONAL_DIR"
    "$PYTHON" "$REPO/tools/fetch_tss_ticket.py" \
        --board "$BOARD" \
        --out "$APTICKET" \
        --shsh2-out "$PERSONAL_DIR/apticket-${BOARD}.shsh2" \
        "$@"
    ;;
  dry-test|test)
    TMP_IM4M="$(mktemp /tmp/macosonipad_tss_drytest_${BOARD}.XXXXXX.im4m)"
    trap 'rm -f "$TMP_IM4M"' EXIT
    "$PYTHON" "$REPO/tools/fetch_tss_ticket.py" \
        --board "$BOARD" \
        --dry-test \
        --out "$TMP_IM4M" \
        "$@"
    "$IPSW" img4 im4m info "$TMP_IM4M" | head -n 12 || true
    ;;
  stub)
    IPAD_DIR="$("$PYTHON" - "$REPO" "$SCRATCH_DIR" "$BOARD" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from patcher.boards import get_board, resolve_paths
print(resolve_paths(get_board(sys.argv[3]), Path(sys.argv[2]))["manifest_dir"])
PY
)"
    STUB_DIR="$SCRATCH_DIR/tss-stub-${BOARD}"
    rm -rf "$STUB_DIR"
    mkdir -p "$STUB_DIR"
    cp "$IPAD_DIR/BuildManifest.plist" "$STUB_DIR/"
    [ -f "$IPAD_DIR/Restore.plist" ] && cp "$IPAD_DIR/Restore.plist" "$STUB_DIR/"
    "$PYTHON" - "$IPAD_DIR" "$STUB_DIR" <<'PY'
import plistlib, shutil, sys
from pathlib import Path

src, dst = Path(sys.argv[1]), Path(sys.argv[2])
bm = plistlib.loads((src / "BuildManifest.plist").read_bytes())
paths = set()
for ident in bm.get("BuildIdentities", []):
    for comp in ident.get("Manifest", {}).values():
        p = comp.get("Info", {}).get("Path")
        if p:
            paths.add(p)
for rel in sorted(paths):
    target = dst / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    real = src / rel
    if real.is_file() and real.stat().st_size < 50 * 1024 * 1024:
        shutil.copy2(real, target)
    else:
        target.touch()
print(f"[*] Created TSS stub with {len(paths)} manifest paths at {dst}")
PY
    ;;
  *)
    echo "usage: $0 fetch|dry-test|stub [extra fetch_tss_ticket.py args]" >&2
    exit 2
    ;;
esac
