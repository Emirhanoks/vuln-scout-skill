#!/usr/bin/env python3
"""Resolve TypeScript / JavaScript import specifiers, including tsconfig/jsconfig `paths` aliases and `baseUrl`."""

from __future__ import annotations

import json
import posixpath
import re
from typing import Any, Dict, List, Optional, Set, Tuple

JS_EXTS = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".d.ts", "/index.ts", "/index.tsx", "/index.js", "/index.jsx")
_TRAILING_COMMA_RE = re.compile(r",(\s*[}\]])")

Alias = Tuple[str, List[str]]  # (pattern, absolute repo-relative target patterns)


_JSONC_TOKEN_RE = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', re.DOTALL)


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments outside strings, then trailing commas."""
    no_comments = _JSONC_TOKEN_RE.sub(lambda m: m.group(0) if m.group(0).startswith('"') else "", text)
    return _TRAILING_COMMA_RE.sub(r"\1", no_comments)


def parse_tsconfig(rel_path: str, text: str) -> Optional[Dict[str, Any]]:
    """Return {'kind': 'tsconfig', 'aliases': [...], 'base': dir} for a tsconfig/jsconfig, or None."""
    try:
        data = json.loads(_strip_jsonc(text))
    except ValueError:
        return None
    opts = (data or {}).get("compilerOptions") or {}
    cfg_dir = posixpath.dirname(rel_path)
    base_url = opts.get("baseUrl")
    root = posixpath.normpath(posixpath.join(cfg_dir, base_url)) if base_url else cfg_dir
    aliases: List[Alias] = []
    for pattern, targets in (opts.get("paths") or {}).items():
        if isinstance(targets, list):
            aliases.append((pattern, [posixpath.normpath(posixpath.join(root, t)) for t in targets if isinstance(t, str)]))
    return {"kind": "tsconfig", "file": rel_path, "aliases": aliases, "base": root if base_url else None}


def collect_aliases(manifests: List[Dict[str, Any]]) -> Tuple[List[Alias], List[str]]:
    """Merge alias patterns and baseUrl roots from every tsconfig/jsconfig in the repo."""
    aliases: List[Alias] = []
    bases: List[str] = []
    for man in manifests:
        if man.get("kind") == "tsconfig":
            aliases.extend(man["aliases"])
            if man.get("base") is not None:
                bases.append(man["base"])
    aliases.sort(key=lambda a: -len(a[0]))
    return aliases, bases


def _first_existing(stem: str, file_set: Set[str], src_rel: str) -> Optional[str]:
    stem = stem[2:] if stem.startswith("./") else stem
    stem = "" if stem == "." else stem
    return next((c for c in (stem + ext for ext in JS_EXTS) if c in file_set and c != src_rel), None)


def _alias_stems(spec: str, aliases: List[Alias]) -> List[str]:
    for pattern, targets in aliases:
        if pattern.endswith("*"):
            prefix = pattern[:-1]
            if spec.startswith(prefix):
                rest = spec[len(prefix):]
                return [t.replace("*", rest) for t in targets]
        elif spec == pattern:
            return list(targets)
    return []


def resolve_js_spec(src_rel: str, spec: str, file_set: Set[str], alias_ctx: Tuple[List[Alias], List[str]]) -> Optional[str]:
    """Resolve a relative, aliased or baseUrl-rooted JS/TS import to a scanned file."""
    if spec.startswith(("./", "../")):
        return _first_existing(posixpath.normpath(posixpath.join(posixpath.dirname(src_rel), spec)), file_set, src_rel)
    aliases, bases = alias_ctx
    for stem in _alias_stems(spec, aliases):
        hit = _first_existing(posixpath.normpath(stem), file_set, src_rel)
        if hit:
            return hit
    for base in bases:
        hit = _first_existing(posixpath.normpath(posixpath.join(base, spec)), file_set, src_rel)
        if hit:
            return hit
    return None
