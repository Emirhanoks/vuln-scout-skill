#!/usr/bin/env python3
"""Python AST analyzer for cognitive complexity, bugs, security sinks, and dead code."""

from __future__ import annotations

import ast
from typing import Any, Dict, List, Set, Tuple

from scanner_config import make_finding

LOOP_IO_METHODS = {
    "execute",
    "executemany",
    "query",
    "scalar",
    "scalars",
    "fetchall",
    "fetchone",
    "get",
    "post",
    "put",
    "delete",
    "patch",
}

DECORATOR_EXEMPT_PREFIXES = ("app.", "router.", "bp.", "celery.", "shared_task", "receiver", "pytest.")
SECRET_ENV_KEYS = ("SECRET", "JWT", "TOKEN", "API_KEY", "APIKEY", "PRIVATE", "PASSWORD", "PASSWD")
LLM_TAINT_VARS = ("llm_output", "ai_response", "completion", "choices")


def _walk_if_chain(node: ast.If, depth: int, walk_fn: Any) -> int:
    """Score an if/elif/else chain per SonarSource Cognitive Complexity spec."""
    score = 1 + depth
    score += walk_fn(node.body, depth + 1)
    cur = node
    while cur.orelse:
        if len(cur.orelse) == 1 and isinstance(cur.orelse[0], ast.If):
            elif_node = cur.orelse[0]
            score += 1  # elif adds +1 with NO nesting penalty
            score += walk_fn(elif_node.body, depth + 1)
            cur = elif_node
        else:
            score += 1  # else adds +1 with NO nesting penalty
            score += walk_fn(cur.orelse, depth + 1)
            break
    return score


def compute_python_cognitive_complexity(func_node: ast.AST) -> int:
    """Compute Sonar-accurate cognitive complexity for a Python function."""

    def walk_stmt(stmt: ast.AST, depth: int) -> int:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return 0
        if isinstance(stmt, ast.If):
            return _walk_if_chain(stmt, depth, walk_block)
        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            total = 1 + depth + walk_block(stmt.body, depth + 1)
            if stmt.orelse:
                total += 1 + walk_block(stmt.orelse, depth + 1)
            return total
        if isinstance(stmt, ast.Try):
            total = walk_block(stmt.body, depth)
            for h in stmt.handlers:
                total += 1 + depth + walk_block(h.body, depth + 1)
            if stmt.orelse:
                total += walk_block(stmt.orelse, depth)
            if stmt.finalbody:
                total += walk_block(stmt.finalbody, depth)
            return total
        return walk_expr_children(stmt, depth)

    def walk_expr_children(node: ast.AST, depth: int) -> int:
        total = 0
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(child, ast.IfExp):
                total += 1 + depth + walk_expr_children(child, depth + 1)
            elif isinstance(child, ast.BoolOp):
                total += 1 + walk_expr_children(child, depth)
            elif isinstance(child, ast.stmt):
                total += walk_stmt(child, depth)
            else:
                total += walk_expr_children(child, depth)
        return total

    def walk_block(stmts: List[ast.stmt], depth: int) -> int:
        return sum(walk_stmt(s, depth) for s in stmts)

    body = getattr(func_node, "body", [])
    return walk_block(body, 0)


def _call_name(node: ast.Call) -> str:
    """Resolve simple or dotted call name from an AST Call node."""
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        prefix = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
        return f"{prefix}.{node.func.attr}" if prefix else node.func.attr
    return ""


def _has_safe_yaml_loader(node: ast.Call) -> bool:
    return any(
        kw.arg == "Loader" and "SafeLoader" in ast.dump(kw.value)
        for kw in node.keywords
    )


def _is_dynamic_sql_arg(arg0: ast.AST) -> bool:
    if isinstance(arg0, ast.JoinedStr):
        return True
    if isinstance(arg0, ast.BinOp) and isinstance(arg0.op, (ast.Add, ast.Mod)):
        return True
    return (
        isinstance(arg0, ast.Call)
        and isinstance(arg0.func, ast.Attribute)
        and arg0.func.attr == "format"
    )


def _kw_is_bool(node: ast.Call, arg_name: str, expected: bool) -> bool:
    return any(
        kw.arg == arg_name
        and isinstance(kw.value, ast.Constant)
        and kw.value.value is expected
        for kw in node.keywords
    )


def _check_sharp_env_fallback(rel_path: str, node: ast.Call, fn: str) -> List[Dict[str, Any]]:
    """Detect fail-open hardcoded secret fallback in os.getenv / os.environ.get."""
    if fn not in {"os.getenv", "os.environ.get", "environ.get"} or len(node.args) < 2:
        return []
    key_node, default_node = node.args[0], node.args[1]
    if isinstance(key_node, ast.Constant) and isinstance(default_node, ast.Constant):
        if isinstance(key_node.value, str) and isinstance(default_node.value, str) and default_node.value.strip():
            if any(tok in key_node.value.upper() for tok in SECRET_ENV_KEYS):
                return [make_finding("SEC-SHARP-FALLBACK-SECRET", "CRITICAL", "SECURITY", (rel_path, node.lineno), {
                    "message": f"Fail-open hardcoded fallback secret for env var '{key_node.value}'.",
                    "remediation": "Fail fast at startup if the secret env var is missing instead of falling back.",
                    "cwe": "CWE-1188", "owasp": "A07:2021-Auth-Failures",
                })]
    return []


def _check_eval_and_exec(rel_path: str, node: ast.Call, fn: str, is_test: bool) -> List[Dict[str, Any]]:
    """Detect eval/exec or unsafe LLM output execution."""
    if fn not in {"eval", "exec"} or is_test:
        return []
    loc = (rel_path, node.lineno)
    dump_low = ast.dump(node).lower()
    if any(v in dump_low for v in LLM_TAINT_VARS):
        return [make_finding("SEC-LLM-UNSAFE-EXEC", "CRITICAL", "SECURITY", loc, {
            "message": f"LLM output passed directly to '{fn}()' (OWASP LLM05 unsafe output execution).",
            "remediation": "Never execute raw LLM output; validate structured JSON against an allowlist.",
            "cwe": "CWE-94", "owasp": "OWASP-LLM05:2025",
        })]
    return [make_finding("SEC-PY-EVAL", "CRITICAL", "SECURITY", loc, {
        "message": f"Dynamic code execution via '{fn}()' risks Remote Code Execution.",
        "remediation": "Use ast.literal_eval() for literals or an explicit dispatch table.",
        "cwe": "CWE-94", "owasp": "A03:2021-Injection",
    })]


def _check_attr_sinks(rel_path: str, node: ast.Call, fn: str) -> List[Dict[str, Any]]:
    """Check SQL execute, TLS verify=False, and weak hash calls."""
    findings: List[Dict[str, Any]] = []
    loc = (rel_path, node.lineno)
    if isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany"}:
        if node.args and _is_dynamic_sql_arg(node.args[0]):
            findings.append(make_finding("SEC-PY-SQLI", "BLOCKER", "SECURITY", loc, {
                "message": "Dynamic string formatting in SQL execute() risks SQL Injection.",
                "remediation": "Use parameterized queries (e.g., cursor.execute('SELECT ... WHERE id = %s', (uid,))).",
                "cwe": "CWE-89", "owasp": "A03:2021-Injection",
            }))
    if _kw_is_bool(node, "verify", False):
        findings.append(make_finding("SEC-PY-TLS", "CRITICAL", "SECURITY", loc, {
            "message": "TLS certificate verification explicitly disabled (verify=False).",
            "remediation": "Enable TLS verification or specify a trusted CA bundle.",
            "cwe": "CWE-295", "owasp": "A02:2021-Cryptographic-Failures",
        }))
    if fn in {"hashlib.md5", "hashlib.sha1"} and not _kw_is_bool(node, "usedforsecurity", False):
        findings.append(make_finding("SEC-PY-HASH", "MAJOR", "SECURITY", loc, {
            "message": f"Weak hash '{fn}' used without usedforsecurity=False.",
            "remediation": "Use SHA-256/argon2/bcrypt or pass usedforsecurity=False for checksums.",
            "cwe": "CWE-328", "owasp": "A02:2021-Cryptographic-Failures",
        }))
    return findings


def _check_security_call(rel_path: str, node: ast.Call, is_test: bool) -> List[Dict[str, Any]]:
    """Inspect a Python AST Call node for security sinks."""
    fn = _call_name(node)
    loc = (rel_path, node.lineno)
    findings = _check_sharp_env_fallback(rel_path, node, fn)
    findings.extend(_check_eval_and_exec(rel_path, node, fn, is_test))
    findings.extend(_check_attr_sinks(rel_path, node, fn))

    if fn in {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads"} and not is_test:
        findings.append(make_finding("SEC-PY-DESERIALIZE", "CRITICAL", "SECURITY", loc, {
            "message": f"Unsafe deserialization with '{fn}()' enables arbitrary code execution.",
            "remediation": "Use JSON or schema-validated serialization instead of pickle/marshal.",
            "cwe": "CWE-502", "owasp": "A08:2021-Software-Data-Integrity",
        }))
    elif fn == "yaml.load" and not _has_safe_yaml_loader(node):
        findings.append(make_finding("SEC-PY-YAML", "CRITICAL", "SECURITY", loc, {
            "message": "yaml.load() called without SafeLoader permits arbitrary object instantiation.",
            "remediation": "Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
            "cwe": "CWE-502", "owasp": "A08:2021-Software-Data-Integrity",
        }))
    elif fn == "os.system" or (fn.startswith("subprocess.") and _kw_is_bool(node, "shell", True)):
        findings.append(make_finding("SEC-PY-CMD", "CRITICAL", "SECURITY", loc, {
            "message": f"Shell execution via '{fn}' risks command injection.",
            "remediation": "Pass an argument list to subprocess.run(..., shell=False).",
            "cwe": "CWE-78", "owasp": "A03:2021-Injection",
        }))
    elif fn == "tempfile.mktemp":
        findings.append(make_finding("SEC-PY-MKTEMP", "MAJOR", "SECURITY", loc, {
            "message": "Insecure temporary file creation via tempfile.mktemp() (TOCTOU race).",
            "remediation": "Use tempfile.NamedTemporaryFile() or tempfile.TemporaryDirectory().",
            "cwe": "CWE-377",
        }))
    return findings


def _check_unreachable(rel_path: str, stmts: List[ast.stmt], out: List[Dict[str, Any]]) -> None:
    """Detect unreachable statements after return/raise/break/continue."""
    terminated = False
    for st in stmts:
        if terminated:
            out.append(make_finding("PY-UNREACHABLE", "MAJOR", "DEAD_CODE", (rel_path, st.lineno), {
                "message": "Unreachable statement after return/raise/break/continue.",
                "remediation": "Remove unreachable code or fix control flow.",
                "cwe": "CWE-561",
            }))
            break
        if isinstance(st, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            terminated = True
        for attr in ("body", "orelse", "finalbody"):
            sub = getattr(st, attr, None)
            if isinstance(sub, list) and sub:
                _check_unreachable(rel_path, sub, out)


def _check_loop_io(rel_path: str, loop_node: ast.AST, out: List[Dict[str, Any]]) -> None:
    """Flag direct DB/HTTP calls inside Python loops (potential N+1)."""
    for child in ast.walk(loop_node):
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
            if child.func.attr in LOOP_IO_METHODS:
                base = child.func.value.id.lower() if isinstance(child.func.value, ast.Name) else ""
                if base in {"cursor", "db", "conn", "session", "requests", "httpx", "client"}:
                    out.append(make_finding("PERF-PY-LOOP-IO", "MAJOR", "CODE_SMELL", (rel_path, child.lineno), {
                        "message": f"I/O call '{base}.{child.func.attr}()' inside loop risks N+1 latency.",
                        "remediation": "Batch queries/requests outside the loop or use eager loading.",
                        "confidence": "Needs Verification",
                    }))
                    return


def _is_framework_decorated(node: ast.AST) -> bool:
    for dec in getattr(node, "decorator_list", []):
        txt = ast.dump(dec).lower()
        if any(p.rstrip(".") in txt for p in DECORATOR_EXEMPT_PREFIXES):
            return True
    return False


class _PythonModuleVisitor(ast.NodeVisitor):
    """Collect AST findings, symbol defs, imports, and function metrics."""

    def __init__(self, rel_path: str, is_test: bool) -> None:
        self.rel_path = rel_path
        self.is_test = is_test
        self.findings: List[Dict[str, Any]] = []
        self.func_metrics: List[Dict[str, Any]] = []
        self.imported: Dict[str, Tuple[int, str]] = {}
        self.used_names: Set[str] = set()
        self.private_defs: Dict[str, int] = {}
        self.public_defs: List[Tuple[str, int]] = []
        self.has_all = False
        self.has_main_guard = False

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self.used_names.add(node.id)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.used_names.add(node.attr)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
            self.has_all = True
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            self.imported[local] = (node.lineno, alias.name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "__future__":
            return
        for alias in node.names:
            if alias.name != "*":
                local = alias.asname or alias.name
                self.imported[local] = (node.lineno, f"{node.module or ''}.{alias.name}")

    def visit_If(self, node: ast.If) -> None:
        dump = ast.dump(node.test)
        if "TYPE_CHECKING" in dump:
            return
        if "__name__" in dump and "__main__" in dump:
            self.has_main_guard = True
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        if not self.is_test:
            _check_loop_io(self.rel_path, node, self.findings)
        self.generic_visit(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        if not self.is_test:
            _check_loop_io(self.rel_path, node, self.findings)
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        seen: Set[Any] = set()
        for k in node.keys:
            if isinstance(k, ast.Constant):
                if k.value in seen:
                    self.findings.append(make_finding("PY-DUP-KEY", "MAJOR", "BUG", (self.rel_path, k.lineno), {
                        "message": f"Duplicate dictionary key {k.value!r} overwrites earlier entry.",
                        "remediation": "Remove or rename the duplicate dictionary key.",
                        "cwe": "CWE-563",
                    }))
                seen.add(k.value)
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        for op, comp in zip(node.ops, node.comparators):
            if isinstance(op, (ast.Is, ast.IsNot)) and isinstance(comp, ast.Constant):
                if isinstance(comp.value, (str, int, float, bytes)) and not isinstance(comp.value, bool):
                    self.findings.append(make_finding("PY-IS-LITERAL", "MAJOR", "BUG", (self.rel_path, node.lineno), {
                        "message": "Identity operator 'is'/'is not' used with literal value instead of '=='/'!='.",
                        "remediation": "Use '==' or '!=' for value equality; reserve 'is' for None.",
                        "cwe": "CWE-595",
                    }))
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        loc = (self.rel_path, node.lineno)
        if node.type is None:
            self.findings.append(make_finding("PY-BARE-EXCEPT", "MAJOR", "BUG", loc, {
                "message": "Bare 'except:' catches SystemExit/KeyboardInterrupt and hides root causes.",
                "remediation": "Catch explicit exception types (e.g., 'except ValueError as exc:').",
                "cwe": "CWE-396",
            }))
        if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
            self.findings.append(make_finding("PY-SWALLOW-ERR", "MAJOR", "BUG", loc, {
                "message": "Exception is silently swallowed with 'pass'.",
                "remediation": "Log the exception with context or handle/re-raise explicitly.",
                "cwe": "CWE-391",
            }))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        self.findings.extend(_check_security_call(self.rel_path, node, self.is_test))
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if not self.is_test and not node.name.startswith("_") and not _is_framework_decorated(node):
            self.public_defs.append((node.name, node.lineno))
        self.generic_visit(node)

    def _record_func(self, node: ast.AST, is_top_level: bool) -> None:
        assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        if node.name.startswith("_") and not (node.name.startswith("__") and node.name.endswith("__")):
            self.private_defs[node.name] = node.lineno
        elif is_top_level and not self.is_test and not _is_framework_decorated(node):
            if not node.name.startswith(("test_", "visit_")) and node.name != "main":
                self.public_defs.append((node.name, node.lineno))

        defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
        if any(isinstance(d, (ast.List, ast.Dict, ast.Set)) for d in defaults):
            self.findings.append(make_finding("PY-MUTABLE-DEFAULT", "MAJOR", "BUG", (self.rel_path, node.lineno), {
                "message": f"Function '{node.name}' uses a mutable default argument (shared across calls).",
                "remediation": "Default to None and initialize inside the function body.",
                "cwe": "CWE-665",
            }))

        _check_unreachable(self.rel_path, node.body, self.findings)
        end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
        fn_loc = end_ln - node.lineno + 1
        cog = compute_python_cognitive_complexity(node)
        params = len(node.args.args) + len(node.args.kwonlyargs)
        fn_metric = {
            "file": self.rel_path, "name": node.name, "line": node.lineno,
            "loc": fn_loc, "cognitive_complexity": cog, "params": params,
        }
        self.func_metrics.append(fn_metric)
        if not self.is_test:
            _append_complexity_smells(fn_metric, self.findings)
        self.generic_visit(node)

    def visit_Module(self, node: ast.Module) -> None:
        for child in node.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._record_func(child, is_top_level=True)
            else:
                self.visit(child)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._record_func(node, is_top_level=False)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._record_func(node, is_top_level=False)


def _append_complexity_smells(metric: Dict[str, Any], out: List[Dict[str, Any]]) -> None:
    rel_path, name, line = metric["file"], metric["name"], metric["line"]
    fn_loc, cog, params = metric["loc"], metric["cognitive_complexity"], metric["params"]
    if cog > 25:
        out.append(make_finding("SMELL-COGNITIVE-HIGH", "CRITICAL", "CODE_SMELL", (rel_path, line), {
            "message": f"Function '{name}' has very high cognitive complexity ({cog} > 25).",
            "remediation": "Decompose into smaller focused functions and use early returns.",
        }))
    elif cog > 15:
        out.append(make_finding("SMELL-COGNITIVE", "MAJOR", "CODE_SMELL", (rel_path, line), {
            "message": f"Function '{name}' has high cognitive complexity ({cog} > 15).",
            "remediation": "Extract nested branches into helper functions.",
        }))
    if fn_loc > 65:
        out.append(make_finding("SMELL-LONG-FUNC", "MAJOR", "CODE_SMELL", (rel_path, line), {
            "message": f"Function '{name}' is {fn_loc} lines long (> 65).",
            "remediation": "Split cohesive sub-steps into smaller single-purpose functions.",
        }))
    if params > 6:
        out.append(make_finding("SMELL-MANY-PARAMS", "MINOR", "CODE_SMELL", (rel_path, line), {
            "message": f"Function '{name}' takes {params} parameters (> 6).",
            "remediation": "Group related parameters into a typed dataclass or options object.",
        }))


def analyze_python_ast(rel_path: str, source: str, is_test: bool) -> Dict[str, Any]:
    """Run Python AST checks and return findings, metrics, and module metadata."""
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        err = make_finding("PY-SYNTAX", "BLOCKER", "BUG", (rel_path, exc.lineno or 1), {
            "message": f"Python syntax error: {exc.msg}",
            "remediation": "Fix the syntax error before running or deploying this module.",
        })
        return {"findings": [err], "func_metrics": [], "public_defs": [], "has_entrypoint": False}

    lines = source.splitlines()
    visitor = _PythonModuleVisitor(rel_path, is_test)
    visitor.visit(tree)

    if not rel_path.endswith("__init__.py") and not visitor.has_all:
        for local, (ln, full_mod) in visitor.imported.items():
            line_text = lines[ln - 1] if 0 < ln <= len(lines) else ""
            if local not in visitor.used_names and "# noqa" not in line_text.lower():
                visitor.findings.append(make_finding("DEAD-PY-IMPORT", "MINOR", "DEAD_CODE", (rel_path, ln), {
                    "message": f"Unused import '{local}' ({full_mod}).",
                    "remediation": "Remove the unused import to keep dependencies clean.",
                }))

    for priv_name, ln in visitor.private_defs.items():
        if priv_name not in visitor.used_names:
            visitor.findings.append(make_finding("DEAD-PY-PRIVATE-FUNC", "MINOR", "DEAD_CODE", (rel_path, ln), {
                "message": f"Private function '{priv_name}' appears unused inside this module.",
                "remediation": "Remove dead helper or verify dynamic invocation.",
                "confidence": "Needs Verification",
            }))

    return {
        "findings": visitor.findings,
        "func_metrics": visitor.func_metrics,
        "public_defs": visitor.public_defs,
        "has_entrypoint": visitor.has_main_guard,
    }
