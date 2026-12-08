#!/usr/bin/env python3
"""Python AST analyzer with intra-procedural taint & sanitizer clearing."""

from __future__ import annotations

import ast
import re
from typing import Any, Dict, List, Set, Tuple

from scanner_config import SAFE_SANITIZER_FUNCS, make_finding
from scanner_py_crossmodule import unused_module_var_findings

LOOP_IO_METHODS = {
    "execute", "executemany", "query", "scalar", "scalars", "fetchall", "fetchone",
    "get", "post", "put", "delete", "patch",
}
DECORATOR_EXEMPT_PREFIXES = ("app.", "router.", "bp.", "celery.", "shared_task", "receiver", "pytest.")
SECRET_ENV_KEYS = ("SECRET", "JWT", "TOKEN", "API_KEY", "APIKEY", "PRIVATE", "PASSWORD", "PASSWD")
LLM_TAINT_VARS = ("llm_output", "ai_response", "completion", "choices")


def _walk_if_chain(node: ast.If, depth: int, walk_fn: Any) -> int:
    """Score an if/elif/else chain per SonarSource Cognitive Complexity spec."""
    score = 1 + depth + walk_fn(node.body, depth + 1)
    cur = node
    while cur.orelse:
        if len(cur.orelse) == 1 and isinstance(cur.orelse[0], ast.If):
            elif_node = cur.orelse[0]
            score += 1 + walk_fn(elif_node.body, depth + 1)
            cur = elif_node
        else:
            score += 1 + walk_fn(cur.orelse, depth + 1)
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
            return total + (1 + walk_block(stmt.orelse, depth + 1) if stmt.orelse else 0)
        if isinstance(stmt, ast.Try):
            total = walk_block(stmt.body, depth)
            total += sum(1 + depth + walk_block(h.body, depth + 1) for h in stmt.handlers)
            total += walk_block(stmt.orelse, depth) + walk_block(stmt.finalbody, depth)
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

    return walk_block(getattr(func_node, "body", []), 0)


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            return ".".join(reversed(parts))
        return node.func.attr
    return ""


def _is_sanitized_expr(expr: ast.AST, safe_vars: Set[str]) -> bool:
    if isinstance(expr, ast.Constant):
        return True
    if isinstance(expr, ast.Name):
        return expr.id in safe_vars
    if isinstance(expr, ast.Call):
        return _call_name(expr) in SAFE_SANITIZER_FUNCS
    return False


def _is_unsanitized_dynamic(expr: ast.AST, safe_vars: Set[str]) -> bool:
    if isinstance(expr, ast.JoinedStr):
        fvs = [v.value for v in expr.values if isinstance(v, ast.FormattedValue)]
        return any(not _is_sanitized_expr(fv, safe_vars) for fv in fvs)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        if isinstance(expr.left, ast.Constant) and isinstance(expr.right, ast.Constant):
            return False
        return not (_is_sanitized_expr(expr.left, safe_vars) and _is_sanitized_expr(expr.right, safe_vars))
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        return any(not _is_sanitized_expr(a, safe_vars) for a in expr.args)
    return False


def _kw_is_bool(node: ast.Call, arg_name: str, expected: bool) -> bool:
    return any(
        kw.arg == arg_name and isinstance(kw.value, ast.Constant) and kw.value.value is expected
        for kw in node.keywords
    )


def _check_sharp_env_fallback(rel_path: str, node: ast.Call, fn: str) -> List[Dict[str, Any]]:
    if fn not in {"os.getenv", "os.environ.get", "environ.get"} or len(node.args) < 2:
        return []
    key_node, def_node = node.args[0], node.args[1]
    if isinstance(key_node, ast.Constant) and isinstance(def_node, ast.Constant):
        if isinstance(key_node.value, str) and isinstance(def_node.value, str) and def_node.value.strip():
            if any(tok in key_node.value.upper() for tok in SECRET_ENV_KEYS):
                return [make_finding("SEC-SHARP-FALLBACK-SECRET", "CRITICAL", "SECURITY", (rel_path, node.lineno), {
                    "message": f"Fail-open hardcoded fallback secret for env var '{key_node.value}'.",
                    "remediation": "Fail fast at startup if the secret env var is missing.",
                    "cwe": "CWE-1188", "owasp": "A07:2021-Auth-Failures",
                })]
    return []


def _check_eval_and_exec(rel_path: str, node: ast.Call, fn: str, is_test: bool) -> List[Dict[str, Any]]:
    if fn not in {"eval", "exec"} or is_test:
        return []
    loc = (rel_path, node.lineno)
    if any(v in ast.dump(node).lower() for v in LLM_TAINT_VARS):
        return [make_finding("SEC-LLM-UNSAFE-EXEC", "CRITICAL", "SECURITY", loc, {
            "message": f"LLM output passed directly to '{fn}()' (OWASP LLM05 unsafe output execution).",
            "remediation": "Validate structured JSON against an allowlist instead of eval/exec.",
            "cwe": "CWE-94", "owasp": "OWASP-LLM05:2025",
        })]
    return [make_finding("SEC-PY-EVAL", "CRITICAL", "SECURITY", loc, {
        "message": f"Dynamic code execution via '{fn}()' risks Remote Code Execution.",
        "remediation": "Use ast.literal_eval() or an explicit dispatch map.",
        "cwe": "CWE-94", "owasp": "A03:2021-Injection",
    })]


def _check_attr_sinks(
    rel_path: str, node: ast.Call, fn: str, taint: Tuple[Set[str], Set[str], Set[str]], is_test: bool = False
) -> List[Dict[str, Any]]:
    tainted_sql, _, safe_vars = taint
    findings: List[Dict[str, Any]] = []
    loc = (rel_path, node.lineno)
    if isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany"} and node.args:
        arg0 = node.args[0]
        is_tainted = _is_unsanitized_dynamic(arg0, safe_vars) or (isinstance(arg0, ast.Name) and arg0.id in tainted_sql)
        if is_tainted:
            findings.append(make_finding("SEC-PY-SQLI", "BLOCKER", "SECURITY", loc, {
                "message": "Unsanitized dynamic SQL passed to execute() risks SQL Injection.",
                "remediation": "Use parameterized queries (e.g., cursor.execute('SELECT ... WHERE id = %s', (uid,))).",
                "cwe": "CWE-89", "owasp": "A03:2021-Injection",
            }))
    if _kw_is_bool(node, "verify", False) and not is_test:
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


def _check_security_call(
    rel_path: str, node: ast.Call, is_test: bool, taint: Tuple[Set[str], Set[str], Set[str]]
) -> List[Dict[str, Any]]:
    fn = _call_name(node)
    loc = (rel_path, node.lineno)
    _, tainted_cmd, safe_vars = taint
    findings = _check_sharp_env_fallback(rel_path, node, fn)
    findings.extend(_check_eval_and_exec(rel_path, node, fn, is_test))
    findings.extend(_check_attr_sinks(rel_path, node, fn, taint, is_test))

    if fn in {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads"} and not is_test:
        findings.append(make_finding("SEC-PY-DESERIALIZE", "CRITICAL", "SECURITY", loc, {
            "message": f"Unsafe deserialization with '{fn}()' enables arbitrary code execution.",
            "remediation": "Use JSON or schema-validated serialization.", "cwe": "CWE-502", "owasp": "A08:2021-Software-Data-Integrity",
        }))
    elif fn == "yaml.load" and not any(kw.arg == "Loader" and "SafeLoader" in ast.dump(kw.value) for kw in node.keywords):
        findings.append(make_finding("SEC-PY-YAML", "CRITICAL", "SECURITY", loc, {
            "message": "yaml.load() called without SafeLoader permits arbitrary object instantiation.",
            "remediation": "Use yaml.safe_load() or pass Loader=yaml.SafeLoader.", "cwe": "CWE-502", "owasp": "A08:2021-Software-Data-Integrity",
        }))
    elif fn == "os.system" or (fn.startswith("subprocess.") and _kw_is_bool(node, "shell", True)):
        arg0 = node.args[0] if node.args else None
        arg_safe = arg0 is not None and (_is_sanitized_expr(arg0, safe_vars) and not (isinstance(arg0, ast.Name) and arg0.id in tainted_cmd))
        if not arg_safe:
            findings.append(make_finding("SEC-PY-CMD", "CRITICAL", "SECURITY", loc, {
                "message": f"Shell execution via '{fn}' risks command injection.",
                "remediation": "Pass an argument list to subprocess.run(..., shell=False).", "cwe": "CWE-78", "owasp": "A03:2021-Injection",
            }))
    elif fn == "tempfile.mktemp":
        findings.append(make_finding("SEC-PY-MKTEMP", "MAJOR", "SECURITY", loc, {
            "message": "Insecure temporary file creation via tempfile.mktemp() (TOCTOU race).",
            "remediation": "Use tempfile.NamedTemporaryFile() or TemporaryDirectory().", "cwe": "CWE-377",
        }))
    return findings


def _check_unreachable(rel_path: str, stmts: List[ast.stmt], out: List[Dict[str, Any]]) -> None:
    terminated = False
    for st in stmts:
        if terminated:
            out.append(make_finding("PY-UNREACHABLE", "MAJOR", "DEAD_CODE", (rel_path, st.lineno), {
                "message": "Unreachable statement after return/raise/break/continue.",
                "remediation": "Remove unreachable code or fix control flow.", "cwe": "CWE-561",
            }))
            break
        if isinstance(st, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            terminated = True
        for attr in ("body", "orelse", "finalbody"):
            sub = getattr(st, attr, None)
            if isinstance(sub, list) and sub:
                _check_unreachable(rel_path, sub, out)


def _check_loop_io(rel_path: str, loop_node: ast.AST, out: List[Dict[str, Any]]) -> None:
    for child in ast.walk(loop_node):
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and child.func.attr in LOOP_IO_METHODS:
            base = child.func.value.id.lower() if isinstance(child.func.value, ast.Name) else ""
            if base in {"cursor", "db", "conn", "session", "requests", "httpx", "client"}:
                out.append(make_finding("PERF-PY-LOOP-IO", "MAJOR", "CODE_SMELL", (rel_path, child.lineno), {
                    "message": f"I/O call '{base}.{child.func.attr}()' inside loop risks N+1 latency.",
                    "remediation": "Batch queries/requests outside the loop.", "confidence": "Needs Verification",
                }))
                return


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


def _is_framework_decorated(node: ast.AST) -> bool:
    for dec in getattr(node, "decorator_list", []):
        txt = ast.dump(dec).lower()
        if any(p.rstrip(".") in txt for p in DECORATOR_EXEMPT_PREFIXES):
            return True
    return False


_ANNOTATION_STR_RE = re.compile(r"^[A-Za-z_][\w\.\[\], |\"'()]*$")
_IDENT_RE = re.compile(r"[A-Za-z_]\w*")


class _PythonModuleVisitor(ast.NodeVisitor):
    """Collect AST findings, intra-procedural taint, imports, and metrics."""

    def __init__(self, rel_path: str, is_test: bool) -> None:
        self.rel_path, self.is_test = rel_path, is_test
        self.findings: List[Dict[str, Any]] = []
        self.func_metrics: List[Dict[str, Any]] = []
        self.imported: Dict[str, Tuple[int, str]] = {}
        self.imported_specs: List[str] = []
        self.reexported_specs: List[str] = []
        self.from_import_names: List[Tuple[str, str]] = []
        self.used_names: Set[str] = set()
        self.private_defs: Dict[str, int] = {}
        self.public_defs: List[Tuple[str, int]] = []
        self.has_all = self.has_main_guard = False
        self.tainted_sql: Set[str] = set()
        self.tainted_cmd: Set[str] = set()
        self.safe_vars: Set[str] = set()

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self.used_names.add(node.id)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.used_names.add(node.attr)
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        val = node.value
        if isinstance(val, str) and 0 < len(val) <= 200 and _ANNOTATION_STR_RE.match(val):
            self.used_names.update(_IDENT_RE.findall(val))

    def visit_Assign(self, node: ast.Assign) -> None:
        for t in node.targets:
            if isinstance(t, ast.Name):
                if t.id == "__all__":
                    self.has_all = True
                self._update_var_taint(t.id, node.value)
        self.generic_visit(node)

    def _update_var_taint(self, var_name: str, val: ast.AST) -> None:
        if _is_sanitized_expr(val, self.safe_vars):
            self.safe_vars.add(var_name)
            self.tainted_sql.discard(var_name)
            self.tainted_cmd.discard(var_name)
        elif _is_unsanitized_dynamic(val, self.safe_vars):
            self.safe_vars.discard(var_name)
            self.tainted_sql.add(var_name)
            self.tainted_cmd.add(var_name)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            self.imported[local] = (node.lineno, alias.name)
            self.imported_specs.append(alias.name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "__future__":
            return
        spec = ("." * (node.level or 0)) + (node.module or "")
        if spec:
            self.imported_specs.append(spec)
            if self.rel_path.endswith("__init__.py"):
                self.reexported_specs.append(spec)
        for alias in node.names:
            if alias.name != "*":
                self.from_import_names.append((node.module or "", alias.name))
                local = alias.asname or alias.name
                self.imported[local] = (node.lineno, f"{node.module or ''}.{alias.name}")

    def visit_If(self, node: ast.If) -> None:
        dump = ast.dump(node.test)
        if "TYPE_CHECKING" in dump:
            self.visit(node.test)
            for child in node.orelse:
                self.visit(child)
            return
        if "__name__" in dump and "__main__" in dump:
            self.has_main_guard = True
        if isinstance(node.test, ast.Call) and _call_name(node.test) == "isinstance" and len(node.test.args) >= 2:
            if isinstance(node.test.args[0], ast.Name) and any(t in ast.dump(node.test.args[1]) for t in ("'int'", "'float'", "'bool'")):
                self.safe_vars.add(node.test.args[0].id)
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
                        "remediation": "Remove or rename the duplicate key.", "cwe": "CWE-563",
                    }))
                seen.add(k.value)
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        for op, comp in zip(node.ops, node.comparators):
            if isinstance(op, (ast.Is, ast.IsNot)) and isinstance(comp, ast.Constant):
                if isinstance(comp.value, (str, int, float, bytes)) and not isinstance(comp.value, bool):
                    self.findings.append(make_finding("PY-IS-LITERAL", "MAJOR", "BUG", (self.rel_path, node.lineno), {
                        "message": "Identity operator 'is'/'is not' used with literal value instead of '=='/'!='.",
                        "remediation": "Use '==' or '!=' for value equality.", "cwe": "CWE-595",
                    }))
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        loc = (self.rel_path, node.lineno)
        if node.type is None:
            self.findings.append(make_finding("PY-BARE-EXCEPT", "MAJOR", "BUG", loc, {
                "message": "Bare 'except:' catches SystemExit/KeyboardInterrupt and hides root causes.",
                "remediation": "Catch explicit exception types.", "cwe": "CWE-396",
            }))
        if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
            self.findings.append(make_finding("PY-SWALLOW-ERR", "MAJOR", "BUG", loc, {
                "message": "Exception is silently swallowed with 'pass'.",
                "remediation": "Log the exception with context or re-raise explicitly.", "cwe": "CWE-391",
            }))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        self.findings.extend(_check_security_call(
            self.rel_path, node, self.is_test, (self.tainted_sql, self.tainted_cmd, self.safe_vars)
        ))
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if not self.is_test and not node.name.startswith("_") and not _is_framework_decorated(node):
            self.public_defs.append((node.name, node.lineno))
        self.generic_visit(node)

    def _record_func(self, node: ast.AST, is_top_level: bool) -> None:
        assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        prev_taint = (self.tainted_sql.copy(), self.tainted_cmd.copy(), self.safe_vars.copy())
        self.tainted_sql, self.tainted_cmd, self.safe_vars = set(), set(), set()

        if node.name.startswith("_") and not (node.name.startswith("__") and node.name.endswith("__")):
            self.private_defs[node.name] = node.lineno
        elif is_top_level and not self.is_test and not _is_framework_decorated(node):
            if not node.name.startswith(("test_", "visit_")) and node.name != "main":
                self.public_defs.append((node.name, node.lineno))

        defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
        if any(isinstance(d, (ast.List, ast.Dict, ast.Set)) for d in defaults):
            self.findings.append(make_finding("PY-MUTABLE-DEFAULT", "MAJOR", "BUG", (self.rel_path, node.lineno), {
                "message": f"Function '{node.name}' uses a mutable default argument (shared across calls).",
                "remediation": "Default to None and initialize inside the function body.", "cwe": "CWE-665",
            }))

        _check_unreachable(self.rel_path, node.body, self.findings)
        end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
        fn_metric = {
            "file": self.rel_path, "name": node.name, "line": node.lineno,
            "loc": end_ln - node.lineno + 1, "cognitive_complexity": compute_python_cognitive_complexity(node),
            "params": len(node.args.args) + len(node.args.kwonlyargs),
        }
        self.func_metrics.append(fn_metric)
        if not self.is_test:
            _append_complexity_smells(fn_metric, self.findings)
        self.generic_visit(node)
        self.tainted_sql, self.tainted_cmd, self.safe_vars = prev_taint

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


def _syntax_finding(rel_path: str, source: str, exc: SyntaxError, is_test: bool) -> Dict[str, Any]:
    loc = (rel_path, exc.lineno or 1)
    py2 = "Missing parentheses in call to" in (exc.msg or "") or re.search(r"^\s*print\s+[^(=\s]", source, re.MULTILINE)
    if py2:
        return make_finding("PY-LEGACY-PY2", "MINOR" if is_test else "MAJOR", "BUG", loc, {
            "message": "Python 2 only syntax; this file cannot run on Python 3.",
            "remediation": "Port it to Python 3 (e.g. print() calls) or delete it if it is no longer used.",
        })
    return make_finding("PY-SYNTAX", "BLOCKER", "BUG", loc, {
        "message": f"Python syntax error: {exc.msg}",
        "remediation": "Fix the syntax error before running or deploying this module.",
    })


def analyze_python_ast(rel_path: str, source: str, is_test: bool) -> Dict[str, Any]:
    """Run Python AST checks and return findings, metrics, and import/export metadata."""
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        err = _syntax_finding(rel_path, source, exc, is_test)
        return {"findings": [err], "func_metrics": [], "public_defs": [], "has_entrypoint": False, "imported_specs": [], "reexported_specs": [], "from_import_names": []}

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

    if not is_test:
        visitor.findings.extend(unused_module_var_findings(rel_path, tree, visitor.used_names, visitor.has_all))

    for priv_name, ln in visitor.private_defs.items():
        if priv_name not in visitor.used_names:
            visitor.findings.append(make_finding("DEAD-PY-PRIVATE-FUNC", "MINOR", "DEAD_CODE", (rel_path, ln), {
                "message": f"Private function '{priv_name}' appears unused inside this module.",
                "remediation": "Remove dead helper or verify dynamic invocation.", "confidence": "Needs Verification",
            }))

    return {
        "findings": visitor.findings,
        "func_metrics": visitor.func_metrics,
        "public_defs": visitor.public_defs,
        "has_entrypoint": visitor.has_main_guard,
        "imported_specs": visitor.imported_specs,
        "reexported_specs": visitor.reexported_specs,
        "from_import_names": visitor.from_import_names,
    }
