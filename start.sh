#!/usr/bin/env bash
# start.sh - One-click guided end-to-end setup & boot wizard for macOS on iPad.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
if [ $# -eq 0 ]; then
    exec "$ROOT/source/run.sh" wizard
else
    exec "$ROOT/source/run.sh" "$@"
fi
