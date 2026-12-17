"""Shared configuration resolver for macOSOniPad Python tools.

Resolution order for SCRATCH_DIR:
  1. SCRATCH_DIR environment variable
  2. SCRATCH_DIR=... entry in <repo>/config.env (local, gitignored)
  3. <repo>/scratch
"""

from __future__ import annotations

import os
import re
from pathlib import Path


def get_scratch_dir(repo: Path | None = None) -> Path:
    env_val = os.environ.get("SCRATCH_DIR", "").strip()
    if env_val:
        return Path(env_val)

    root = repo or Path(__file__).resolve().parent.parent
    cfg = root / "config.env"
    if cfg.is_file():
        for line in cfg.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r'^SCRATCH_DIR="\$\{SCRATCH_DIR:-([^}]+)\}"$', line)
            if not m:
                m = re.match(r'^SCRATCH_DIR=["\']?([^"\']+)["\']?$', line)
            if m:
                val = m.group(1).replace("${REPO:-$PWD}", str(root)).replace("$REPO", str(root))
                return Path(val)

    return root / "scratch"
