#!/usr/bin/env python3
"""Cross-module JS/TS wrapper flow analysis (e.g. weak password hash helpers across files)."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple

from scanner_config import make_finding
from scanner_js_resolve import collect_aliases, resolve_js_spec

_EXPORT_HASH_FN_RE = re.compile(
    r"""export\s+(?:const|function)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=\s*(?:async\s*)?\([^)]*\)\s*=>|\([^)]*\)\s*\{)[^\n]*createHash\s*\(\s*['"](md5|sha1)['"]"""
)
_IMPORT_NS_RE = re.compile(r"""import\s+\*\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\s+from\s+['"]([^'"]+)['"]""")
_IMPORT_NAMED_RE = re.compile(r"""import\s*\{([^}]+)\}\s*from\s+['"]([^'"]+)['"]""")
_REQ_NS_RE = re.compile(r"""(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)""")
_PWD_CTX_RE = re.compile(r"""(?i)\b(?:password|passwd|pwd|clearTextPassword|passphrase)\b""")


def _extract_import_bindings(text: str) -> List[Tuple[str, str, str]]:
    bindings: List[Tuple[str, str, str]] = [(ns, "*", spec) for ns, spec in _IMPORT_NS_RE.findall(text)]
    bindings.extend((ns, "*", spec) for ns, spec in _REQ_NS_RE.findall(text))
    for names_blob, spec in _IMPORT_NAMED_RE.findall(text):
        for part in names_blob.split(","):
            pieces = [x.strip() for x in part.strip().split(" as ") if x.strip()]
            if pieces:
                bindings.append((pieces[-1], pieces[0], spec))
    return bindings


def extract_js_crossmodule_meta(text: str, is_test: bool) -> Dict[str, Any]:
    """Extract compact export/import/password-call metadata without retaining raw source text."""
    exports = {m.group(1): m.group(2).upper() for m in _EXPORT_HASH_FN_RE.finditer(text)}
    if is_test:
        return {"js_hash_exports": exports, "js_import_bindings": [], "js_pwd_calls": []}
    bindings = _extract_import_bindings(text)
    pwd_calls = [
        (ln, raw[:180]) for ln, raw in enumerate(text.splitlines(), 1)
        if "(" in raw and _PWD_CTX_RE.search(raw)
    ]
    return {"js_hash_exports": exports, "js_import_bindings": bindings, "js_pwd_calls": pwd_calls}


def _resolve_calls_for_record(
    rec: Dict[str, Any], file_set: Set[str], alias_ctx: Tuple[Any, Any], hash_exports: Dict[str, Dict[str, str]]
) -> List[Tuple[str, str, str]]:
    calls: List[Tuple[str, str, str]] = []
    for local, orig, spec in rec.get("js_import_bindings") or ():
        tgt = resolve_js_spec(rec["rel_path"], spec, file_set, alias_ctx)
        exp_map = hash_exports.get(tgt or "", {})
        if not exp_map or not tgt:
            continue
        if orig == "*":
            calls.extend((f"{local}.{fn}", tgt, algo) for fn, algo in exp_map.items())
        elif orig in exp_map:
            calls.append((local, tgt, exp_map[orig]))
    return calls


def _scan_call_sites(rel_path: str, pwd_calls: List[Tuple[int, str]], calls: List[Tuple[str, str, str]]) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    for call_expr, def_file, algo in calls:
        pat = re.compile(r"\b" + re.escape(call_expr) + r"\s*\(")
        for ln, raw in pwd_calls:
            if pat.search(raw):
                hits.append(make_finding("SEC-WEAK-PASSWORD-HASH", "CRITICAL", "SECURITY", (rel_path, ln), {
                    "message": f"Weak {algo} helper '{call_expr}()' (defined in {def_file}) used to hash a password.",
                    "remediation": "Replace MD5/SHA-1 password hashing with bcrypt, scrypt, or Argon2id.",
                    "cwe": "CWE-916", "owasp": "A02:2021-Cryptographic-Failures", "evidence": raw,
                }))
    return hits


def analyze_js_cross_module(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Trace exported weak-hash wrappers across JS/TS files to password/credential call sites."""
    hash_exports: Dict[str, Dict[str, str]] = defaultdict(dict)
    for rec in records:
        exp = rec.get("js_hash_exports") or {}
        if exp:
            hash_exports[rec["rel_path"]] = exp
    if not hash_exports:
        return []

    file_set = {r["rel_path"] for r in records}
    alias_ctx = collect_aliases([r["manifest"] for r in records if r.get("manifest")])
    findings: List[Dict[str, Any]] = []
    for rec in records:
        pwd_calls = rec.get("js_pwd_calls") or []
        if rec.get("is_test") or not pwd_calls:
            continue
        calls = _resolve_calls_for_record(rec, file_set, alias_ctx, hash_exports)
        if calls:
            findings.extend(_scan_call_sites(rec["rel_path"], pwd_calls, calls))
    return findings
