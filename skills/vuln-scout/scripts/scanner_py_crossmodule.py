#!/usr/bin/env python3
"""Python module-level dead-variable candidates and cross-module filters for import/variable findings."""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set, Tuple

from scanner_config import make_finding

# Names read by frameworks, servers or tooling without a Python-level reference.
FRAMEWORK_MODULE_VARS = {
    "app", "application", "api", "router", "urlpatterns", "handler", "handler404", "handler500",
    "celery", "celery_app", "wsgi", "asgi", "default_app_config", "pytest_plugins", "collect_ignore",
    "target_metadata", "revision", "down_revision", "branch_labels", "depends_on", "dependencies",
    "operations", "migrations", "logger", "log", "TYPE_CHECKING",
}
EXEMPT_STEMS = {"settings", "config", "conf", "conftest", "setup", "manage", "env", "noxfile", "fabfile", "wsgi", "asgi"}
_UNUSED_IMPORT_RE = re.compile(r"Unused import '([^']+)'")
_UNUSED_VAR_RE = re.compile(r"Module variable '([^']+)'")


def _assigned_names(node: ast.stmt) -> List[str]:
    if isinstance(node, ast.Assign):
        return [t.id for t in node.targets if isinstance(t, ast.Name)]
    if isinstance(node, ast.AnnAssign) and node.value is not None and isinstance(node.target, ast.Name):
        return [node.target.id]
    return []


ROUTE_DECORATOR_ATTRS = {"route", "get", "post", "put", "patch", "delete", "websocket", "api_route", "task", "command", "callback"}
APP_FACTORIES = {"Flask", "FastAPI", "Starlette", "Sanic", "Quart", "Celery", "APIRouter", "Blueprint", "Typer"}


def _decorator_is_route(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    return isinstance(target, ast.Attribute) and target.attr in ROUTE_DECORATOR_ATTRS


def _is_app_module(tree: ast.Module) -> bool:
    """True for modules that serve requests or run as a program, judged from real code, not docstrings."""
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(_decorator_is_route(d) for d in node.decorator_list):
            return True
        if isinstance(node, ast.If) and "__main__" in ast.dump(node.test):
            return True
        value = getattr(node, "value", None)
        if isinstance(value, ast.Call):
            fn = value.func
            name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
            if name in APP_FACTORIES:
                return True
    return False


def _module_is_exempt(rel_path: str, tree: ast.Module) -> bool:
    stem = Path(rel_path).stem.lower()
    if rel_path.endswith("__init__.py") or stem in EXEMPT_STEMS or stem.startswith("settings"):
        return True
    return any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == "__getattr__" for n in tree.body)


def unused_module_var_findings(rel_path: str, tree: ast.Module, used_names: Set[str], has_all: bool) -> List[Dict[str, Any]]:
    """Module variables never read locally: private names anywhere, public names only in app modules (not library API)."""
    if has_all or _module_is_exempt(rel_path, tree):
        return []
    app_module = _is_app_module(tree)
    findings: List[Dict[str, Any]] = []
    for node in tree.body:
        for name in _assigned_names(node):
            if not (app_module or name.startswith("_")):
                continue
            if name in used_names or name in FRAMEWORK_MODULE_VARS or (name.startswith("__") and name.endswith("__")):
                continue
            findings.append(make_finding("DEAD-PY-UNUSED-VAR", "MINOR", "DEAD_CODE", (rel_path, node.lineno), {
                "message": f"Module variable '{name}' is assigned but never read in this module or any other scanned file.",
                "remediation": "Remove it, or wire it to the code that was meant to read it.", "confidence": "Needs Verification",
            }))
    return findings


def _names_pulled_by_stem(records: Iterable[Dict[str, Any]]) -> Dict[str, Set[str]]:
    pulled: Dict[str, Set[str]] = defaultdict(set)
    for rec in records:
        for module, name in rec.get("from_import_names", ()):
            stem = module.rsplit(".", 1)[-1] if module else ""
            if stem:
                pulled[stem].add(name)
    return pulled


def _token_files(records: Iterable[Dict[str, Any]]) -> Dict[str, Set[str]]:
    index: Dict[str, Set[str]] = defaultdict(set)
    for rec in records:
        for tok in rec.get("tokens", ()):
            index[tok].add(rec["rel_path"])
    return index


def _is_cross_module_use(f: Dict[str, Any], pulled: Dict[str, Set[str]], tokens: Dict[str, Set[str]]) -> bool:
    msg = f.get("message", "")
    if f["rule_id"] == "DEAD-PY-IMPORT":
        m = _UNUSED_IMPORT_RE.search(msg)
        return bool(m) and m.group(1) in pulled.get(Path(f["file"]).stem, set())
    if f["rule_id"] == "DEAD-PY-UNUSED-VAR":
        m = _UNUSED_VAR_RE.search(msg)
        return bool(m) and bool(tokens.get(m.group(1), set()) - {f["file"]})
    return False


def drop_cross_module_uses(records: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Drop unused-import / unused-variable hits for names other files import or reference."""
    pulled, tokens = _names_pulled_by_stem(records), _token_files(records)
    return [f for f in findings if not _is_cross_module_use(f, pulled, tokens)]


__all__: Tuple[str, ...] = ("unused_module_var_findings", "drop_cross_module_uses")
