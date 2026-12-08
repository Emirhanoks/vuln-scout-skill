#!/usr/bin/env python3
"""Rebuild dist/vuln-scout.zip from skills/vuln-scout/ with stable ordering and POSIX paths."""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = REPO_ROOT / "skills" / "vuln-scout"
OUT = REPO_ROOT / "dist" / "vuln-scout.zip"
FIXED_TIME = (2026, 1, 1, 0, 0, 0)


def skill_files() -> list:
    """Return packaged skill files in a deterministic order, excluding caches."""
    return sorted(p for p in SKILL_DIR.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc")


def build() -> Path:
    """Write the archive with fixed timestamps so identical sources give identical bytes."""
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUT, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in skill_files():
            info = zipfile.ZipInfo("vuln-scout/" + path.relative_to(SKILL_DIR).as_posix(), FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, path.read_bytes())
    return OUT


if __name__ == "__main__":
    print(f"Wrote {build().relative_to(REPO_ROOT)}")
    sys.exit(0)
