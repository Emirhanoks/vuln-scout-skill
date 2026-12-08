#!/usr/bin/env python3
"""O(N) cross-repo dead-code graph, barrel awareness, Tarjan SCC cycles, and CPD."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from scanner_config import (
    CODE_LANGS, EXEMPT_DEPS, EXEMPT_EXPORTS, EXEMPT_FILE_STEMS,
    EXEMPT_PATH_PARTS, IMPLICIT_PEER_DEPS, PYPI_IMPORT_ALIASES, make_finding,
)
from scanner_js_resolve import collect_aliases, parse_tsconfig, resolve_js_spec

AliasCtx = Tuple[List[Tuple[str, List[str]]], List[str]]
JS_SOURCE_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte")

IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b")
EXPORT_JS_RE = re.compile(
    r"""^\s*export\s+(?:async\s+)?(?:function|const|let|var|class|interface|type|enum)\s+([A-Za-z_][A-Za-z0-9_]*)"""
)
ENTRYPOINT_CODE_RE = re.compile(
    r"""(?:if\s+__name__\s*==\s*['"]__main__['"]|func\s+main\s*\(|static\s+(?:async\s+)?(?:void|Task(?:<int>)?)\s+Main\s*\(|fn\s+main\s*\()"""
)
NPM_WORKSPACE_TSC_RE = re.compile(r"""\bnpm\s+exec\b(?=[^\n"']*(?:--workspace|-w)\b)[^\n"']*--\s+tsc\b""")
NPM_RAW_TSC_DEP_RE = re.compile(r"""^\s*["']tsc["']\s*:\s*["']""")


def extract_cpd_windows(lines: List[str], lang: str, is_test: bool, window_size: int = 12) -> Tuple[List[Tuple[str, int, int]], int]:
    """Compute pre-hashed 12-line normalized CPD windows for one file."""
    if lang not in CODE_LANGS or is_test:
        return [], 0
    skip_tokens = {"{", "}", "};", ");", "else {", "try {", "return;"}
    norm: List[Tuple[int, str]] = []
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s in skip_tokens or s.startswith(("//", "#", "/*", "*", "import ", "from ")):
            continue
        norm.append((idx, re.sub(r"\s+", " ", s)))

    windows: List[Tuple[str, int, int]] = []
    for i in range(0, max(0, len(norm) - window_size + 1)):
        chunk = "\n".join(x[1] for x in norm[i : i + window_size])
        if len(chunk) >= 120:
            digest = hashlib.blake2b(chunk.encode("utf-8"), digest_size=12).hexdigest()
            windows.append((digest, norm[i][0], norm[i + window_size - 1][0]))
    return windows, len(norm)


def extract_tokens_and_symbols(
    rel_path: str, lang: str, text: str, py_public_defs: List[Tuple[str, int]]
) -> Dict[str, Any]:
    """Extract token set, declared exported/public symbols, and entrypoint flag in one pass."""
    tokens = set(IDENT_RE.findall(text))
    js_exports: List[Tuple[str, int]] = []
    other_syms: List[str] = []

    if lang in {"JavaScript", "JavaScript (JSX)", "TypeScript", "TypeScript (TSX)"}:
        for idx, line in enumerate(text.splitlines(), start=1):
            m = EXPORT_JS_RE.match(line)
            if m:
                js_exports.append((m.group(1), idx))
    elif lang == "Go":
        other_syms = re.findall(r"^\s*(?:func|type)\s+([A-Z][A-Za-z0-9_]*)", text, flags=re.MULTILINE)
    elif lang in CODE_LANGS and lang != "Python":
        other_syms = re.findall(r"\b(?:class|interface|struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)", text)

    py_internal_counts = {sym: len(re.findall(rf"\b{re.escape(sym)}\b", text)) for sym, _ in py_public_defs} if lang == "Python" else {}
    return {
        "tokens": tokens, "js_exports": js_exports, "py_public_defs": py_public_defs,
        "py_internal_counts": py_internal_counts, "other_syms": other_syms,
        "has_entrypoint": bool(ENTRYPOINT_CODE_RE.search(text)),
    }


def _parse_npm_manifest(rel_path: str, text: str) -> Optional[Dict[str, Any]]:
    try:
        pkg = json.loads(text)
    except (ValueError, TypeError):
        return None
    entries = [pkg[k] for k in ("main", "module", "types", "typings") if isinstance(pkg.get(k), str)]
    tsc_issues: List[Tuple[int, str]] = []
    for idx, ln in enumerate(text.splitlines(), start=1):
        if NPM_WORKSPACE_TSC_RE.search(ln):
            tsc_issues.append((idx, "Script runs 'npm exec --workspace ... -- tsc' which resolves deprecated npm package tsc instead of workspace typescript."))
        elif NPM_RAW_TSC_DEP_RE.match(ln):
            tsc_issues.append((idx, "Standalone 'tsc' npm dependency resolves deprecated tsc@2.x; install 'typescript' instead."))
    return {
        "kind": "npm", "file": rel_path, "deps": list((pkg.get("dependencies") or {}).keys()),
        "dep_versions": {k: str(v) for k, v in {**(pkg.get("devDependencies") or {}), **(pkg.get("dependencies") or {})}.items()},
        "scripts_blob": json.dumps(pkg.get("scripts") or {}).lower(), "entries": entries, "tsc_issues": tsc_issues,
    }


_VIA_RE = re.compile(r"^#\s*via\b(.*)$")
_DIRECT_VIA_MARKERS = ("-r ", "-c ", "pyproject.toml", "setup.py", "setup.cfg", "requirements")
_PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_.-]*)")


def _via_is_transitive(lines: List[str], start: int) -> bool:
    """True when a pip-compile / uv '# via' annotation names only other packages (transitive pin)."""
    vias: List[str] = []
    for nxt in lines[start:start + 12]:
        t = nxt.strip()
        if not t.startswith("#"):
            break
        m = _VIA_RE.match(t)
        body = m.group(1) if m else (t.lstrip("#").strip() if vias else "")
        if m or vias:
            vias.append(body.strip())
    joined = " ".join(v for v in vias if v)
    return bool(vias) and not any(k in joined for k in _DIRECT_VIA_MARKERS)


def _parse_requirements(rel_path: str, text: str) -> Dict[str, Any]:
    deps: List[Tuple[int, str]] = []
    lines = text.splitlines()
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if s and not s.startswith(("#", "-")):
            pkg = re.split(r"[=<>!~;\[\s@]", s, maxsplit=1)[0].strip()
            if pkg and not _via_is_transitive(lines, idx):
                deps.append((idx, pkg))
    return {"kind": "pip_req", "file": rel_path, "deps": deps}


def _pep508_names(fragment: str) -> List[str]:
    """Return leading distribution names from each quoted PEP 508 string in a TOML fragment."""
    names: List[str] = []
    for m in re.finditer(r"\"([^\"]*)\"|'([^']*)'", fragment):
        body = m.group(1) if m.group(1) is not None else m.group(2)
        hit = _PEP508_NAME_RE.match(body)
        if hit:
            names.append(hit.group(1))
    return names


def _parse_pyproject(rel_path: str, text: str) -> Dict[str, Any]:
    deps: List[Tuple[int, str]] = []
    in_list = False
    for idx, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        starts = s.startswith("dependencies") and "[" in s
        in_list = in_list or starts
        if in_list:
            deps.extend((idx, n) for n in _pep508_names(s.split("=", 1)[-1] if starts else s))
            in_list = "]" not in s
    return {"kind": "pyproject", "file": rel_path, "deps": deps}


def parse_manifest_record(rel_path: str, text: str) -> Optional[Dict[str, Any]]:
    """Parse package.json, requirements.txt, or pyproject.toml into lightweight manifest data."""
    name = Path(rel_path).name.lower()
    if name == "package.json":
        return _parse_npm_manifest(rel_path, text)
    if name == "requirements.txt" or (name.endswith(".txt") and "requirements" in rel_path.lower() and not any(k in rel_path.lower() for k in ("test", "doc", "dev", "lint", "typing"))):
        return _parse_requirements(rel_path, text)
    if name.endswith(".json") and name.startswith(("tsconfig", "jsconfig")):
        return parse_tsconfig(rel_path, text)
    return _parse_pyproject(rel_path, text) if name == "pyproject.toml" else None


def _resolve_import_target(src_rel: str, spec: str, file_set: Set[str], alias_ctx: Optional[AliasCtx] = None) -> Optional[str]:
    src_dir = posixpath.dirname(src_rel)
    if spec.startswith(("./", "../")) or src_rel.endswith(JS_SOURCE_EXTS):
        return resolve_js_spec(src_rel, spec, file_set, alias_ctx or ([], []))
    if spec.startswith("."):
        dots = len(spec) - len(spec.lstrip("."))
        base = src_dir
        for _ in range(max(0, dots - 1)):
            base = posixpath.dirname(base)
        mod_part = spec.lstrip(".").replace(".", "/")
        joined = posixpath.normpath(posixpath.join(base, mod_part)) if mod_part else base
        cands = [f"{joined}.py", f"{joined}/__init__.py"]
    else:
        mod_slash = spec.replace(".", "/")
        cands = [f"{mod_slash}.py", f"{mod_slash}/__init__.py"]
    return next((c for c in cands if c in file_set and c != src_rel), None)


def _pop_scc(root: str, stack: List[str], on_stack: Set[str]) -> Optional[List[str]]:
    comp: List[str] = []
    while True:
        w = stack.pop()
        on_stack.discard(w)
        comp.append(w)
        if w == root:
            break
    return sorted(comp) if len(comp) >= 2 else None


def _tarjan_pop_frame(
    v: str, call_stack: List[Tuple[str, List[str], int]],
    indices: Dict[str, int], lowlink: Dict[str, int],
    ctx: Tuple[List[str], Set[str], List[List[str]]],
) -> None:
    stack, on_stack, sccs = ctx
    call_stack.pop()
    if call_stack:
        parent = call_stack[-1][0]
        lowlink[parent] = min(lowlink[parent], lowlink[v])
    if lowlink[v] == indices[v]:
        comp = _pop_scc(v, stack, on_stack)
        if comp:
            sccs.append(comp)


def _tarjan_visit_from(
    start: str, edges: Dict[str, Set[str]], indices: Dict[str, int], lowlink: Dict[str, int]
) -> List[List[str]]:
    stack: List[str] = [start]
    on_stack: Set[str] = {start}
    call_stack: List[Tuple[str, List[str], int]] = [(start, sorted(edges.get(start, ())), 0)]
    indices[start] = lowlink[start] = len(indices)
    sccs: List[List[str]] = []

    while call_stack:
        v, nbrs, pos = call_stack[-1]
        if pos < len(nbrs):
            w = nbrs[pos]
            call_stack[-1] = (v, nbrs, pos + 1)
            if w not in indices:
                indices[w] = lowlink[w] = len(indices)
                stack.append(w)
                on_stack.add(w)
                call_stack.append((w, sorted(edges.get(w, ())), 0))
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        else:
            _tarjan_pop_frame(v, call_stack, indices, lowlink, (stack, on_stack, sccs))
    return sccs


def _tarjan_scc(nodes: List[str], edges: Dict[str, Set[str]]) -> List[List[str]]:
    indices: Dict[str, int] = {}
    lowlink: Dict[str, int] = {}
    sccs: List[List[str]] = []
    for start in nodes:
        if start not in indices:
            sccs.extend(_tarjan_visit_from(start, edges, indices, lowlink))
    return sccs


def _collect_barrel_protected(
    records: List[Dict[str, Any]], edges: Dict[str, Set[str]], file_set: Set[str], alias_ctx: AliasCtx
) -> Set[str]:
    seeds: Set[str] = set()
    for rec in records:
        rel = rec["rel_path"]
        if Path(rel).stem.lower() in {"index", "__init__"}:
            targets = [_resolve_import_target(rel, sp, file_set, alias_ctx) for sp in rec.get("reexported_specs", ())]
            seeds.update(t for t in targets if t)
        man = rec.get("manifest")
        if man and man["kind"] == "npm":
            pkg_dir = posixpath.dirname(rel)
            joined = [posixpath.normpath(posixpath.join(pkg_dir, e)) for e in man.get("entries", [])]
            seeds.update(j for j in joined if j in file_set)

    frontier = set(seeds)
    for _ in range(2):
        nxt = {dst for f in frontier for dst in edges.get(f, ())}
        seeds.update(nxt)
        frontier = nxt
    return seeds


def _implicit_peer(dep: str, all_deps: List[str]) -> bool:
    triggers = IMPLICIT_PEER_DEPS.get(dep, ())
    return any(t in all_deps for t in triggers)


def _check_npm_manifest_deps(man: Dict[str, Any], token_files: Dict[str, Set[str]]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    mfile, sblob = man["file"], man["scripts_blob"]
    for ln, reason in man.get("tsc_issues", []):
        findings.append(make_finding("BUG-NPM-TSC-SCRIPT", "MAJOR", "BUG", (mfile, ln), {
            "message": reason, "cwe": "CWE-1104",
            "remediation": "Invoke workspace typescript directly (e.g. tsc -p <tsconfig> --noEmit or node node_modules/typescript/bin/tsc --noEmit).",
        }))
    for dep in man["deps"]:
        low = dep.lower()
        if low in EXEMPT_DEPS or low.startswith("@types/") or low in sblob or _implicit_peer(low, man["deps"]):
            continue
        parts = [p for p in re.split(r"[@/\-._]", low) if len(p) >= 2]
        if not any((token_files.get(p, set()) - {mfile}) for p in parts):
            findings.append(make_finding("DEAD-UNUSED-DEP", "MINOR", "DEAD_CODE", (mfile, 1), {
                "message": f"Dependency '{dep}' in {mfile} appears unreferenced.",
                "remediation": "Verify runtime usage and remove unused packages.", "confidence": "Needs Verification",
            }))
    return findings


def _check_py_manifest_deps(man: Dict[str, Any], token_files: Dict[str, Set[str]]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    mfile = man["file"]
    for ln, pkg in man["deps"]:
        low = pkg.lower()
        if low in EXEMPT_DEPS:
            continue
        cands = {low, low.replace("-", "_")}
        if low in PYPI_IMPORT_ALIASES:
            cands.add(PYPI_IMPORT_ALIASES[low])
        if not any((token_files.get(c, set()) - {mfile}) for c in cands):
            findings.append(make_finding("DEAD-UNUSED-DEP", "MINOR", "DEAD_CODE", (mfile, ln), {
                "message": f"Python package '{pkg}' in {mfile} appears unimported.",
                "remediation": "Confirm it is not an implicit runtime plugin before removing.", "confidence": "Needs Verification",
            }))
    return findings


def _check_record_exports(
    rec: Dict[str, Any], token_files: Dict[str, Set[str]], barrel_protected: Set[str]
) -> List[Dict[str, Any]]:
    rel, lang = rec["rel_path"], rec["lang"]
    if lang not in CODE_LANGS or rec["is_test"] or rel in barrel_protected:
        return []
    findings: List[Dict[str, Any]] = []
    for sym, ln in rec["js_exports"]:
        if sym not in EXEMPT_EXPORTS and len(sym) >= 3 and not (token_files.get(sym, set()) - {rel}):
            conf = "Needs Verification" if rel.endswith(("index.ts", "index.js")) else "Confirmed Dead"
            findings.append(make_finding("DEAD-UNUSED-EXPORT", "MINOR", "DEAD_CODE", (rel, ln), {
                "message": f"Exported symbol '{sym}' has 0 references in other files.",
                "remediation": "Remove unused export or un-export if internal.", "confidence": conf,
            }))
    if not rel.endswith("__init__.py"):
        for sym, ln in rec["py_public_defs"]:
            unused_ext = not (token_files.get(sym, set()) - {rel})
            if sym not in EXEMPT_EXPORTS and len(sym) >= 3 and unused_ext and rec["py_internal_counts"].get(sym, 0) <= 1:
                findings.append(make_finding("DEAD-UNUSED-EXPORT", "MINOR", "DEAD_CODE", (rel, ln), {
                    "message": f"Public Python symbol '{sym}' appears unreferenced in this repo.",
                    "remediation": "Remove dead symbol or verify dynamic/CLI usage.", "confidence": "Needs Verification",
                }))
    return findings


def _is_exempt_orphan(rel: str, has_entrypoint: bool) -> bool:
    low_rel = rel.lower()
    name_low = Path(low_rel).name
    stem_low = Path(low_rel).stem
    parts = set(low_rel.split("/")[:-1])
    if stem_low in EXEMPT_FILE_STEMS or (parts & EXEMPT_PATH_PARTS) or has_entrypoint:
        return True
    if low_rel.endswith((".d.ts", ".d.mts", ".d.cts", ".gradle", ".gradle.kts")):
        return True
    return ".config." in name_low or (name_low.startswith(".") and name_low.endswith(("rc.js", "rc.cjs", "rc.mjs", "rc.ts")))


def _check_orphan_records(
    records: List[Dict[str, Any]], token_files: Dict[str, Set[str]], in_degree: Counter[str], barrel_protected: Set[str]
) -> List[Dict[str, Any]]:
    if len(records) <= 2:
        return []
    findings: List[Dict[str, Any]] = []
    for rec in records:
        rel, lang = rec["rel_path"], rec["lang"]
        if lang not in CODE_LANGS or rec["is_test"] or rel in barrel_protected or _is_exempt_orphan(rel, rec["has_entrypoint"]):
            continue
        stem = Path(rel).stem
        stem_refs = bool(token_files.get(stem, set()) - {rel}) or in_degree.get(rel, 0) > 0
        all_syms = [s for s, _ in rec["js_exports"]] + [s for s, _ in rec["py_public_defs"]] + rec["other_syms"]
        if not stem_refs and not any((token_files.get(sym, set()) - {rel}) for sym in all_syms):
            findings.append(make_finding("DEAD-ORPHAN-FILE", "MAJOR", "DEAD_CODE", (rel, 1), {
                "message": f"Module '{rel}' and its symbols are not referenced anywhere else.",
                "remediation": "Verify dynamic imports or framework routing; remove if obsolete.", "confidence": "Needs Verification",
            }))
    return findings


def _build_graph_indexes(
    records: List[Dict[str, Any]], file_set: Set[str], alias_ctx: AliasCtx
) -> Tuple[Dict[str, Set[str]], Dict[str, Set[str]], Counter[str]]:
    token_files: Dict[str, Set[str]] = defaultdict(set)
    edges: Dict[str, Set[str]] = defaultdict(set)
    in_degree: Counter[str] = Counter()
    for rec in records:
        rel = rec["rel_path"]
        for tok in rec["tokens"]:
            token_files[tok.lower()].add(rel)
            token_files[tok].add(rel)
        for spec in rec["imported_specs"]:
            spec_low = spec.lower().split("/")[0].split(".")[0]
            if spec_low:
                token_files[spec_low].add(rel)
            tgt = _resolve_import_target(rel, spec, file_set, alias_ctx)
            if tgt:
                edges[rel].add(tgt)
                in_degree[tgt] += 1
    return token_files, edges, in_degree


def analyze_graph_and_dead_code(records: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Run O(N) dead-code, barrel exemption, dependency, and Tarjan SCC cycle checks."""
    file_set = {r["rel_path"] for r in records}
    alias_ctx = collect_aliases([r["manifest"] for r in records if r.get("manifest")])
    token_files, edges, in_degree = _build_graph_indexes(records, file_set, alias_ctx)
    barrel_protected = _collect_barrel_protected(records, edges, file_set, alias_ctx)
    findings: List[Dict[str, Any]] = []
    for rec in records:
        findings.extend(_check_record_exports(rec, token_files, barrel_protected))
        man = rec.get("manifest")
        if man and man["kind"] == "npm":
            findings.extend(_check_npm_manifest_deps(man, token_files))
        elif man and man["kind"] in ("pip_req", "pyproject"):
            findings.extend(_check_py_manifest_deps(man, token_files))

    findings.extend(_check_orphan_records(records, token_files, in_degree, barrel_protected))
    cycles: List[Dict[str, Any]] = []
    for scc in _tarjan_scc(sorted(file_set), edges)[:20]:
        chain = " -> ".join(scc + [scc[0]])
        cycles.append({"files": scc, "size": len(scc), "chain": chain})
        findings.append(make_finding("ARCH-CIRCULAR-DEP", "MAJOR", "CODE_SMELL", (scc[0], 1), {
            "message": f"Circular dependency cycle ({len(scc)} modules): {chain}",
            "remediation": "Break cycle by extracting shared interfaces/types into a lower-layer module.", "cwe": "CWE-1047",
        }))
    return findings, cycles


def _merge_dup_spans(pair_hits: Dict[Tuple[str, str], List[Tuple[int, int, int, int]]]) -> List[Dict[str, Any]]:
    blocks: List[Dict[str, Any]] = []
    for (f1, f2), spans in pair_hits.items():
        spans.sort()
        cur_a_s, cur_a_e, cur_b_s, cur_b_e = spans[0]
        for a_s, a_e, b_s, b_e in spans[1:]:
            if a_s <= cur_a_e + 2 and b_s <= cur_b_e + 2:
                cur_a_e, cur_b_e = max(cur_a_e, a_e), max(cur_b_e, b_e)
            else:
                blocks.append({"file_a": f1, "range_a": f"{cur_a_s}-{cur_a_e}", "file_b": f2, "range_b": f"{cur_b_s}-{cur_b_e}", "approx_lines": cur_a_e - cur_a_s + 1})
                cur_a_s, cur_a_e, cur_b_s, cur_b_e = a_s, a_e, b_s, b_e
        blocks.append({"file_a": f1, "range_a": f"{cur_a_s}-{cur_a_e}", "file_b": f2, "range_b": f"{cur_b_s}-{cur_b_e}", "approx_lines": cur_a_e - cur_a_s + 1})
    blocks.sort(key=lambda b: b["approx_lines"], reverse=True)
    return blocks[:30]


def detect_cpd_from_records(records: List[Dict[str, Any]], window_size: int = 12) -> Tuple[List[Dict[str, Any]], float]:
    """Detect copy-paste duplicate code blocks in O(N) from pre-hashed windows."""
    buckets: Dict[str, List[Tuple[str, int, int]]] = defaultdict(list)
    total_norm = 0
    for rec in records:
        total_norm += rec["cpd_norm_lines"]
        for digest, s_ln, e_ln in rec["cpd_windows"]:
            buckets[digest].append((rec["rel_path"], s_ln, e_ln))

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

    dup_pct = round((len(dup_refs) / max(1, total_norm)) * 100, 2)
    return _merge_dup_spans(pair_hits), dup_pct


def get_git_churn(root: Path) -> Dict[str, int]:
    """Return commit touch counts from recent git history (read-only)."""
    if not (root / ".git").exists():
        return {}
    try:
        res = subprocess.run(["git", "log", "--name-only", "--pretty=format:", "-n", "200"], cwd=str(root), capture_output=True, text=True, timeout=4, check=False)
        if res.returncode != 0:
            return {}
        return dict(Counter(ln.strip().replace("\\", "/") for ln in res.stdout.splitlines() if ln.strip()))
    except (OSError, subprocess.SubprocessError):
        return {}
