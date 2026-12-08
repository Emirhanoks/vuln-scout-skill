#!/usr/bin/env python3
"""Workspace hygiene scanner: .gitignore directory rules, nested copies, and large archives."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from scanner_config import CLUTTER_DIR_NAMES, IGNORE_DIRS, MAX_FILE_BYTES, SECRET_HOLDING_DIRS, make_finding

PROJECT_MARKERS = {"package.json", "pyproject.toml", "go.mod", "Cargo.toml", "Dockerfile", "docker-compose.yml", "apps", "packages", "src"}
ANCHOR_PREF = ("package.json", "pyproject.toml", "README.md", ".gitignore")
ARCHIVE_EXTS = {".tgz", ".zip", ".7z", ".bak", ".ikpkg", ".tar"}
MIN_ARCHIVE_BYTES = 20 * 1024 * 1024


def _walk_first_text_file(root: Path, directory: Path) -> Optional[str]:
    text_exts = (".ts", ".tsx", ".js", ".py", ".json", ".md", ".yml", ".yaml")
    for cur, dirs, files in os.walk(directory):
        dirs[:] = [d for d in sorted(dirs) if d not in IGNORE_DIRS]
        for fname in sorted(files):
            fpath = Path(cur) / fname
            if fname.endswith(text_exts) and fpath.is_file() and fpath.stat().st_size <= MAX_FILE_BYTES:
                return fpath.relative_to(root).as_posix()
    return None


def _find_text_anchor(root: Path, directory: Path) -> Optional[str]:
    """Return relative POSIX path of a text file inside directory for finding anchoring."""
    for name in ANCHOR_PREF:
        cand = directory / name
        if cand.is_file() and cand.stat().st_size <= MAX_FILE_BYTES:
            return cand.relative_to(root).as_posix()
    return _walk_first_text_file(root, directory)


def _is_nested_project_copy(root: Path, child: Path) -> bool:
    """Return True if direct child has the same name as root and shares project markers."""
    if child.name.lower() != root.name.lower():
        return False
    root_markers = {m for m in PROJECT_MARKERS if (root / m).exists()}
    child_markers = {m for m in PROJECT_MARKERS if (child / m).exists()}
    return bool(root_markers & child_markers)


def _record_dir_exclude(dir_name: str, auto_excludes: List[str], seen_dirs: List[str]) -> None:
    if dir_name not in seen_dirs:
        seen_dirs.append(dir_name)
    auto_excludes.extend([f"{dir_name}/*", f"{dir_name}/**"])


def parse_gitignore_dir_excludes(root: Path, is_git_repo: bool) -> List[str]:
    """Extract top-level directory exclusions from .gitignore while guarding non-git secret dirs."""
    gi = root / ".gitignore"
    if not gi.is_file():
        return []
    excludes: List[str] = []
    for raw in gi.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "!")):
            continue
        cleaned = line.lstrip("/").rstrip("/")
        if not cleaned or "/" in cleaned or any(ch in cleaned for ch in "*?[]"):
            continue
        if not is_git_repo and cleaned.lower() in SECRET_HOLDING_DIRS:
            continue
        cand = root / cleaned
        if cand.is_dir():
            excludes.extend([f"{cand.name}/*", f"{cand.name}/**"])
    return excludes


def _collect_oversized_archives(root: Path) -> List[Dict[str, Any]]:
    archives: List[Dict[str, Any]] = []
    try:
        entries = sorted(root.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return archives
    for entry in entries:
        if not entry.is_file():
            continue
        low = entry.name.lower()
        if entry.suffix.lower() in ARCHIVE_EXTS or low.endswith(".tar.gz"):
            try:
                size = entry.stat().st_size
            except OSError:
                continue
            if size >= MIN_ARCHIVE_BYTES:
                archives.append({"file": entry.name, "size_mb": round(size / (1024 * 1024), 2)})
    return archives


def _inspect_child_dir(
    root: Path, child: Path, include_clutter: bool, state: Tuple[List[str], List[Dict[str, Any]], List[str], List[str]]
) -> None:
    auto_excludes, findings, nested_dups, clutter_dirs = state
    if _is_nested_project_copy(root, child):
        nested_dups.append(child.name)
        anchor = _find_text_anchor(root, child)
        if anchor:
            findings.append(make_finding("HYGIENE-NESTED-DUP-DIR", "MAJOR", "CODE_SMELL", (anchor, 1), {
                "message": f"Nested duplicate project directory '{child.name}/' inside workspace root inflates duplication and LOC.",
                "remediation": f"Archive or move '{child.name}/' outside the active repository directory.",
            }))
        if not include_clutter:
            _record_dir_exclude(child.name, auto_excludes, clutter_dirs)
    elif child.name.lower() in CLUTTER_DIR_NAMES and not include_clutter:
        _record_dir_exclude(child.name, auto_excludes, clutter_dirs)


def detect_workspace_clutter(
    root: Path, include_clutter: bool
) -> Tuple[List[str], List[Dict[str, Any]], Dict[str, Any]]:
    """Detect nested duplicate repo copies, scratch dump folders, and oversized root archives."""
    auto_excludes: List[str] = []
    findings: List[Dict[str, Any]] = []
    nested_dups: List[str] = []
    clutter_dirs: List[str] = []
    try:
        children = [c for c in sorted(root.iterdir(), key=lambda p: p.name.lower()) if c.is_dir()]
    except OSError:
        children = []
    for child in children:
        _inspect_child_dir(root, child, include_clutter, (auto_excludes, findings, nested_dups, clutter_dirs))

    archives = _collect_oversized_archives(root)
    root_anchor = next((n for n in ANCHOR_PREF if (root / n).is_file()), None) if archives else None
    if root_anchor:
        desc = ", ".join(f"{a['file']} ({a['size_mb']} MB)" for a in archives[:5])
        findings.append(make_finding("HYGIENE-LARGE-ARCHIVE", "MINOR", "CODE_SMELL", (root_anchor, 1), {
            "message": f"Oversized archive/binary bundle(s) in workspace root: {desc}.",
            "remediation": "Move distribution archives and binary bundles to artifact storage outside source.",
        }))

    meta = {"nested_duplicate_dirs": nested_dups, "clutter_dirs": clutter_dirs, "large_archives": archives}
    return auto_excludes, findings, meta


def inspect_workspace_hygiene(
    root: Path, use_gitignore: bool = True, include_clutter: bool = False
) -> Tuple[List[str], List[Dict[str, Any]], Dict[str, Any]]:
    """Inspect workspace root for .gitignore excludes, nested duplicates, and oversized archives."""
    is_git = (root / ".git").exists()
    gi_excludes = parse_gitignore_dir_excludes(root, is_git) if (use_gitignore and not include_clutter) else []
    clutter_excludes, findings, clutter_meta = detect_workspace_clutter(root, include_clutter)

    combined = list(dict.fromkeys(gi_excludes + clutter_excludes))
    excluded_dirs = sorted({pat.split("/")[0] for pat in combined})
    meta = {
        "is_git_repo": is_git,
        "gitignore_present": (root / ".gitignore").is_file(),
        "auto_excluded_dirs": excluded_dirs,
        "nested_duplicate_dirs": clutter_meta["nested_duplicate_dirs"],
        "large_archives": clutter_meta["large_archives"],
    }
    return combined, findings, meta
