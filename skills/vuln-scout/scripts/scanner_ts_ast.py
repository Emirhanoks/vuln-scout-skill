#!/usr/bin/env python3
"""Optional zero-pip TypeScript compiler API deep-AST taint pass (runs only with --deep-ast when Node + tsc exist)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from scanner_config import make_finding

_TS_AST_DRIVER = r"""
const ts = require(process.argv[2]);
const fs = require('fs');
const root = process.argv[3];
const files = JSON.parse(fs.readFileSync(process.argv[4], 'utf8'));
const findings = [];
const SINK_RULES = {
  eval: ['SEC-CODE-EXEC', 'CRITICAL', 'CWE-94', 'Tainted variable flows into eval() via AST data-flow.'],
  exec: ['SEC-CMD-INJ', 'CRITICAL', 'CWE-78', 'Tainted variable flows into command execution via AST data-flow.'],
  execSync: ['SEC-CMD-INJ', 'CRITICAL', 'CWE-78', 'Tainted variable flows into execSync() via AST data-flow.'],
  fetch: ['SEC-SSRF', 'CRITICAL', 'CWE-918', 'Tainted variable flows into fetch() via AST data-flow.'],
  'db.query': ['SEC-SQLI-INTERP', 'BLOCKER', 'CWE-89', 'Tainted variable flows into SQL query via AST data-flow.'],
};
function txt(n, sf) { return n.getText(sf); }
function isTaintedExpr(expr, sf, tainted) {
  const s = txt(expr, sf);
  if (/\breq\.(?:body|query|params|headers)\b/.test(s)) return true;
  if (ts.isIdentifier(expr) && tainted.has(expr.text)) return true;
  if (ts.isPropertyAccessExpression(expr) || ts.isCallExpression(expr)) {
    let cur = expr;
    while (cur && (ts.isPropertyAccessExpression(cur) || ts.isCallExpression(cur))) {
      cur = cur.expression;
    }
    if (cur && ts.isIdentifier(cur) && tainted.has(cur.text)) return true;
  }
  if (ts.isTemplateExpression(expr)) return expr.templateSpans.some(sp => isTaintedExpr(sp.expression, sf, tainted));
  if (ts.isBinaryExpression(expr)) return isTaintedExpr(expr.left, sf, tainted) || isTaintedExpr(expr.right, sf, tainted);
  return false;
}
function scanBlock(node, sf, tainted, rel) {
  if (ts.isFunctionLike(node)) tainted = new Set(tainted);
  if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
    if (isTaintedExpr(node.initializer, sf, tainted)) tainted.add(node.name.text);
  }
  if (ts.isCallExpression(node) && node.arguments.length > 0) {
    const callee = txt(node.expression, sf);
    if (SINK_RULES[callee] && isTaintedExpr(node.arguments[0], sf, tainted)) {
      const lc = sf.getLineAndCharacterOfPosition(node.getStart(sf));
      const [rule, sev, cwe, msg] = SINK_RULES[callee];
      findings.push({ rule, sev, cwe, msg, file: rel, line: lc.line + 1, ev: txt(node, sf).slice(0, 140) });
    }
  }
  ts.forEachChild(node, ch => scanBlock(ch, sf, tainted, rel));
}
for (const rel of files) {
  try {
    const src = fs.readFileSync(require('path').join(root, rel), 'utf8');
    const kind = rel.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
    const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true, kind);
    scanBlock(sf, sf, new Set(), rel);
  } catch (_) {}
}
process.stdout.write(JSON.stringify(findings));
"""


def _find_typescript_module() -> str:
    """Locate a TypeScript install OUTSIDE the audited repo.

    Loading `typescript` from the target's node_modules would execute code from the repository under audit,
    so only an explicit VULN_SCOUT_TYPESCRIPT path or the global npm install is accepted.
    """
    explicit = os.environ.get("VULN_SCOUT_TYPESCRIPT", "").strip()
    if explicit and (Path(explicit) / "package.json").is_file():
        return str(Path(explicit).resolve())
    npm = shutil.which("npm")
    if not npm:
        return ""
    try:
        res = subprocess.run([npm, "root", "-g"], capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    candidate = Path(res.stdout.strip()) / "typescript"
    return str(candidate) if res.returncode == 0 and (candidate / "package.json").is_file() else ""


def run_ts_deep_ast(
    target: Path, records: List[Dict[str, Any]], existing: List[Dict[str, Any]]
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Run optional TypeScript AST multi-step taint pass; never fails if Node or TypeScript is absent."""
    if not shutil.which("node"):
        return [], {"enabled": True, "available": False, "reason": "node binary not found"}
    ts_mod = _find_typescript_module()
    if not ts_mod:
        return [], {"enabled": True, "available": False,
                    "reason": "no global TypeScript (npm install -g typescript) or VULN_SCOUT_TYPESCRIPT path; the target's own node_modules is never loaded"}

    js_files = [
        r["rel_path"] for r in records
        if not r.get("is_test") and r["lang"] in {"JavaScript", "JavaScript (JSX)", "TypeScript", "TypeScript (TSX)"}
    ][:2500]
    if not js_files:
        return [], {"enabled": True, "available": True, "files_analyzed": 0}

    with tempfile.TemporaryDirectory() as tmp:
        driver = Path(tmp) / "ts_ast.js"
        flist = Path(tmp) / "files.json"
        driver.write_text(_TS_AST_DRIVER, encoding="utf-8")
        flist.write_text(json.dumps(js_files), encoding="utf-8")
        try:
            res = subprocess.run(
                ["node", str(driver), ts_mod, str(target), str(flist)],
                capture_output=True, text=True, timeout=120, check=False, cwd=tmp,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return [], {"enabled": True, "available": False, "reason": f"ts AST run failed: {exc}"[:160]}
    if res.returncode != 0 or not res.stdout.strip():
        return [], {"enabled": True, "available": False, "reason": res.stderr[:120] or "ts AST error"}

    seen = {(f["rule_id"], f["file"], int(f["line"])) for f in existing}
    hits: List[Dict[str, Any]] = []
    for row in json.loads(res.stdout):
        key = (row["rule"], row["file"], int(row["line"]))
        if key in seen:
            continue
        seen.add(key)
        hits.append(make_finding(row["rule"], row["sev"], "SECURITY", (row["file"], int(row["line"])), {
            "message": row["msg"], "remediation": "Validate or parameterize tainted input before passing to sink.",
            "cwe": row["cwe"], "evidence": row["ev"],
        }))
    return hits, {"enabled": True, "available": True, "files_analyzed": len(js_files), "ast_findings": len(hits)}
