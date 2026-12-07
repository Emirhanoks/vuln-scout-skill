#!/usr/bin/env python3
"""Cross-repository dead-code graph, dependency audit, CPD duplication, and git churn."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from scanner_config import (
    CODE_LANGS,
    EXEMPT_DEPS,
    EXEMPT_EXPORTS,
    EXEMPT_FILE_STEMS,
    EXEMPT_PATH_PARTS,
    PYPI_IMPORT_ALIASES,
    is_test_path,
    make_finding,
)

IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b")
EXPORT_JS_RE = re.compile(
    r"""^\s*export\s+(?:async\s+)?(?:function|const|let|var|class|interface|type|enum)\s+([A-Za-z_][A-Za-z0-9_]*)"""
)
ENTRYPOINT_CODE_RE = re.compile(r"""(?:if\s+__name__\s*==\s*['"]__main__['"]|func\s+main\s*\(|static\s+(?:async\s+)?(?:void|Task(?:<int>)?)\s+Main\s*\(|fn\s+main\s*\()""")


def _build_ident_index(contents: Dict[str, str]) -> Dict[str, Set[str]]:
    index: Dict[str, Set[str]] = defaultdict(set)
    for rel_path, txt in contents.items():
        for tok in set(IDENT_RE.findall(txt)):
            index[tok].add(rel_path)
    return index


def _check_unused_js_exports(
    rel_path: str, txt: str, ident_files: Dict[str, Set[str]]
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Flag unused JS/TS exports and return declared exported symbol names."""
    findings: List[Dict[str, Any]] = []
    declared: List[str] = []
    for idx, line in enumerate(txt.splitlines(), start=1):
        m = EXPORT_JS_RE.match(line)
        if not m:
            continue
        sym = m.group(1)
        declared.append(sym)
        if sym in EXEMPT_EXPORTS or len(sym) < 3:
            continue
        if not (ident_files.get(sym, set()) - {rel_path}):
            conf = "Needs Verification" if rel_path.endswith(("index.ts", "index.js")) else "Confirmed Dead"
            findings.append(make_finding("DEAD-UNUSED-EXPORT", "MINOR", "DEAD_CODE", (rel_path, idx), {
                "message": f"Exported symbol '{sym}' has 0 references in other repository files.",
                "remediation": "Remove unused export or un-export if only used internally.",
                "confidence": conf,
            }))
    return findings, declared


def _check_unused_py_public(
    rel_path: str,
    py_public_defs: List[Tuple[str, int]],
    txt: str,
    ident_files: Dict[str, Set[str]],
) -> List[Dict[str, Any]]:
    """Flag public Python functions/classes referenced neither internally nor externally."""
    findings: List[Dict[str, Any]] = []
    if rel_path.endswith("__init__.py"):
        return findings
    for sym, ln in py_public_defs:
        if sym in EXEMPT_EXPORTS or len(sym) < 3:
            continue
        others = ident_files.get(sym, set()) - {rel_path}
        internal_count = len(re.findall(rf"\b{re.escape(sym)}\b", txt))
        if not others and internal_count <= 1:
            findings.append(make_finding("DEAD-UNUSED-EXPORT", "MINOR", "DEAD_CODE", (rel_path, ln), {
                "message": f"Public Python symbol '{sym}' appears unreferenced in this repo.",
                "remediation": "Remove dead symbol or verify dynamic/CLI usage.",
                "confidence": "Needs Verification",
            }))
    return findings


def _check_unused_npm_deps(contents: Dict[str, str], other_blob: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if "package.json" not in contents:
        return findings
    try:
        pkg = json.loads(contents["package.json"])
    except (ValueError, TypeError):
        return findings
    scripts_blob = json.dumps(pkg.get("scripts", {})).lower()
    for dep in pkg.get("dependencies", {}):
        dep_low = dep.lower()
        if dep_low in EXEMPT_DEPS or dep_low.startswith("@types/"):
            continue
        if dep_low not in other_blob and dep_low not in scripts_blob:
            findings.append(make_finding("DEAD-UNUSED-DEP", "MINOR", "DEAD_CODE", ("package.json", 1), {
                "message": f"Dependency '{dep}' in package.json appears unreferenced in source/scripts.",
                "remediation": "Verify runtime/peer usage and remove unused packages.",
                "confidence": "Needs Verification",
            }))
    return findings


def _parse_pyproject_deps(toml_text: str) -> List[Tuple[int, str]]:
    """Extract dependency names from pyproject.toml without external packages."""
    deps: List[Tuple[int, str]] = []
    in_deps_list = False
    for idx, raw in enumerate(toml_text.splitlines(), start=1):
        s = raw.strip()
        if s.startswith("dependencies") and "[" in s:
            in_deps_list = True
        if in_deps_list:
            for m in re.finditer(r"""["']([A-Za-z0-9_.-]+)""", s):
                deps.append((idx, m.group(1)))
            if "]" in s:
                in_deps_list = False
    return deps


def _is_py_dep_used(pkg_name: str, other_blob: str) -> bool:
    low = pkg_name.lower()
    if low in EXEMPT_DEPS:
        return True
    candidates = {low, low.replace("-", "_")}
    if low in PYPI_IMPORT_ALIASES:
        candidates.add(PYPI_IMPORT_ALIASES[low])
    return any(re.search(rf"\b{re.escape(c)}\b", other_blob) for c in candidates)


def _check_unused_python_deps(contents: Dict[str, str], all_lower: Dict[str, str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    other_blob = "\n".join(txt for p, txt in all_lower.items() if p not in {"requirements.txt", "pyproject.toml"})
    if "requirements.txt" in contents:
        for idx, raw in enumerate(contents["requirements.txt"].splitlines(), start=1):
            s = raw.strip()
            if not s or s.startswith(("#", "-")):
                continue
            pkg = re.split(r"[=<>!~;\[\s]", s, maxsplit=1)[0].strip()
            if pkg and not _is_py_dep_used(pkg, other_blob):
                findings.append(make_finding("DEAD-UNUSED-DEP", "MINOR", "DEAD_CODE", ("requirements.txt", idx), {
                    "message": f"Python package '{pkg}' in requirements.txt appears unimported.",
                    "remediation": "Confirm it is not an implicit plugin/driver before removing.",
                    "confidence": "Needs Verification",
                }))
    if "pyproject.toml" in contents:
        for idx, pkg in _parse_pyproject_deps(contents["pyproject.toml"]):
            if not _is_py_dep_used(pkg, other_blob):
                findings.append(make_finding("DEAD-UNUSED-DEP", "MINOR", "DEAD_CODE", ("pyproject.toml", idx), {
                    "message": f"Python dependency '{pkg}' in pyproject.toml appears unimported.",
                    "remediation": "Confirm it is not an implicit runtime plugin before removing.",
                    "confidence": "Needs Verification",
                }))
    return findings


def _extract_declared_symbols(lang: str, txt: str, py_public: List[Tuple[str, int]]) -> List[str]:
    if lang == "Python":
        return [s for s, _ in py_public]
    if lang in {"JavaScript", "JavaScript (JSX)", "TypeScript", "TypeScript (TSX)"}:
        return [m.group(1) for line in txt.splitlines() for m in [EXPORT_JS_RE.match(line)] if m]
    if lang == "Go":
        return re.findall(r"^\s*(?:func|type)\s+([A-Z][A-Za-z0-9_]*)", txt, flags=re.MULTILINE)
    return re.findall(r"\b(?:class|interface|struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)", txt)


def _find_orphan_files(
    rel_files: List[str],
    contents: Dict[str, str],
    file_langs: Dict[str, str],
    file_symbols: Dict[str, List[str]],
    ident_files: Dict[str, Set[str]],
) -> List[Dict[str, Any]]:
    """Flag non-entrypoint code files whose stem and symbols have zero external references."""
    if len(rel_files) <= 2:
        return []
    findings: List[Dict[str, Any]] = []
    for rel_path in rel_files:
        if file_langs.get(rel_path, "Other") not in CODE_LANGS or is_test_path(rel_path):
            continue
        norm = rel_path.replace("\\", "/")
        stem = Path(norm).stem
        parts = set(norm.lower().split("/")[:-1])
        txt = contents[rel_path]
        if stem.lower() in EXEMPT_FILE_STEMS or (parts & EXEMPT_PATH_PARTS) or ENTRYPOINT_CODE_RE.search(txt):
            continue
        stem_refs = any(p != rel_path and stem in t for p, t in contents.items())
        sym_refs = any((ident_files.get(sym, set()) - {rel_path}) for sym in file_symbols.get(rel_path, []))
        if not stem_refs and not sym_refs:
            findings.append(make_finding("DEAD-ORPHAN-FILE", "MAJOR", "DEAD_CODE", (rel_path, 1), {
                "message": f"Module '{rel_path}' and its symbols are not referenced anywhere else.",
                "remediation": "Verify dynamic imports or framework routing; remove if obsolete.",
                "confidence": "Needs Verification",
            }))
    return findings


def analyze_cross_repo_dead_code(
    rel_files: List[str],
    contents: Dict[str, str],
    file_langs: Dict[str, str],
    py_public_map: Dict[str, List[Tuple[str, int]]],
) -> List[Dict[str, Any]]:
    """Cross-reference exports, orphan source files, and manifest dependencies."""
    findings: List[Dict[str, Any]] = []
    ident_files = _build_ident_index(contents)
    all_lower = {p: t.lower() for p, t in contents.items()}
    file_symbols: Dict[str, List[str]] = {}

    for rel_path in rel_files:
        lang = file_langs.get(rel_path, "Other")
        if lang not in CODE_LANGS or is_test_path(rel_path):
            continue
        txt = contents[rel_path]
        if lang in {"JavaScript", "JavaScript (JSX)", "TypeScript", "TypeScript (TSX)"}:
            ex_hits, syms = _check_unused_js_exports(rel_path, txt, ident_files)
            findings.extend(ex_hits)
            file_symbols[rel_path] = syms
        elif lang == "Python":
            py_pubs = py_public_map.get(rel_path, [])
            findings.extend(_check_unused_py_public(rel_path, py_pubs, txt, ident_files))
            file_symbols[rel_path] = [s for s, _ in py_pubs]
        else:
            file_symbols[rel_path] = _extract_declared_symbols(lang, txt, [])

    findings.extend(_find_orphan_files(rel_files, contents, file_langs, file_symbols, ident_files))
    other_npm = "\n".join(txt for p, txt in all_lower.items() if p != "package.json")
    findings.extend(_check_unused_npm_deps(contents, other_npm))
    findings.extend(_check_unused_python_deps(contents, all_lower))
    return findings


def _merge_dup_spans(pair_hits: Dict[Tuple[str, str], List[Tuple[int, int, int, int]]]) -> List[Dict[str, Any]]:
    blocks: List[Dict[str, Any]] = []
    for (f1, f2), spans in pair_hits.items():
        spans.sort()
        cur_a_s, cur_a_e, cur_b_s, cur_b_e = spans[0]
        for a_s, a_e, b_s, b_e in spans[1:]:
            if a_s <= cur_a_e + 2 and b_s <= cur_b_e + 2:
                cur_a_e = max(cur_a_e, a_e)
                cur_b_e = max(cur_b_e, b_e)
            else:
                blocks.append({
                    "file_a": f1, "range_a": f"{cur_a_s}-{cur_a_e}",
                    "file_b": f2, "range_b": f"{cur_b_s}-{cur_b_e}",
                    "approx_lines": cur_a_e - cur_a_s + 1,
                })
                cur_a_s, cur_a_e, cur_b_s, cur_b_e = a_s, a_e, b_s, b_e
        blocks.append({
            "file_a": f1, "range_a": f"{cur_a_s}-{cur_a_e}",
            "file_b": f2, "range_b": f"{cur_b_s}-{cur_b_e}",
            "approx_lines": cur_a_e - cur_a_s + 1,
        })
    blocks.sort(key=lambda b: b["approx_lines"], reverse=True)
    return blocks[:30]


def _normalize_lines_for_cpd(lines: List[str]) -> List[Tuple[int, str]]:
    """Strip comments, braces, and trivial imports before hashing CPD windows."""
    norm: List[Tuple[int, str]] = []
    skip_tokens = {"{", "}", "};", ");", "else {", "try {", "return;"}
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s in skip_tokens or s.startswith(("//", "#", "/*", "*", "import ", "from ")):
            continue
        norm.append((idx, re.sub(r"\s+", " ", s)))
    return norm


def _collect_cpd_pair_hits(
    buckets: Dict[str, List[Tuple[str, int, int]]], window_size: int
) -> Tuple[Dict[Tuple[str, str], List[Tuple[int, int, int, int]]], Set[Tuple[str, int]]]:
    pair_hits: Dict[Tuple[str, str], List[Tuple[int, int, int, int]]] = defaultdict(list)
    dup_refs: Set[Tuple[str, int]] = set()
    for occs in buckets.values():
        if len(occs) < 2 or len(occs) > 10:
            continue
        base = occs[0]
        for other in occs[1:]:
            if base[0] == other[0] and abs(base[1] - other[1]) < window_size:
                continue
            pair = tuple(sorted([(base[0], base[1], base[2]), (other[0], other[1], other[2])]))
            pair_hits[(pair[0][0], pair[1][0])].append((pair[0][1], pair[0][2], pair[1][1], pair[1][2]))
            dup_refs.update((pair[0][0], ln) for ln in range(pair[0][1], pair[0][2] + 1))
            dup_refs.update((pair[1][0], ln) for ln in range(pair[1][1], pair[1][2] + 1))
    return pair_hits, dup_refs


def detect_cpd_duplication(
    file_lines_map: Dict[str, List[str]],
    file_langs: Dict[str, str],
    window_size: int = 12,
) -> Tuple[List[Dict[str, Any]], float]:
    """Detect copy-paste duplicate code blocks across production files."""
    buckets: Dict[str, List[Tuple[str, int, int]]] = defaultdict(list)
    total_norm_lines = 0

    for rel_path, lines in file_lines_map.items():
        if file_langs.get(rel_path) not in CODE_LANGS or is_test_path(rel_path):
            continue
        norm = _normalize_lines_for_cpd(lines)
        total_norm_lines += len(norm)
        for i in range(0, max(0, len(norm) - window_size + 1)):
            chunk = "\n".join(x[1] for x in norm[i : i + window_size])
            if len(chunk) >= 120:
                digest = hashlib.blake2b(chunk.encode("utf-8"), digest_size=12).hexdigest()
                buckets[digest].append((rel_path, norm[i][0], norm[i + window_size - 1][0]))

    pair_hits, dup_refs = _collect_cpd_pair_hits(buckets, window_size)
    dup_pct = round((len(dup_refs) / max(1, total_norm_lines)) * 100, 2)
    return _merge_dup_spans(pair_hits), dup_pct


def get_git_churn(root: Path) -> Dict[str, int]:
    """Return commit touch counts from recent git history (read-only)."""
    if not (root / ".git").exists():
        return {}
    try:
        res = subprocess.run(
            ["git", "log", "--name-only", "--pretty=format:", "-n", "200"],
            cwd=str(root), capture_output=True, text=True, timeout=4, check=False,
        )
        if res.returncode != 0:
            return {}
        counts: Counter[str] = Counter()
        for line in res.stdout.splitlines():
            p = line.strip().replace("\\", "/")
            if p:
                counts[p] += 1
        return dict(counts)
    except (OSError, subprocess.SubprocessError):
        return {}
