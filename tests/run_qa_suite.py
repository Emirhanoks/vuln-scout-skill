#!/usr/bin/env python3
"""21-Scenario QA, Taint, Tarjan SCC, Scale, Regressions, SARIF, Corporate UI & Self-Audit Suite for vuln-scout."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = REPO_ROOT / "skills" / "vuln-scout"
SCANNER = str(SKILL_DIR / "scripts" / "vuln_scout_scanner.py")
VALIDATOR = str(SKILL_DIR / "scripts" / "validate_and_export.py")
DASHBOARD = str(SKILL_DIR / "scripts" / "generate_dashboard.py")
REPORT = str(SKILL_DIR / "scripts" / "generate_report.py")
PR_COMMENT = str(REPO_ROOT / "tools" / "action_pr_comment.py")


def run_scan(repo_dir: Path, tmp_root: Path, name: str, extra_args: list[str] | None = None) -> Dict[str, Any]:
    """Execute sonar_scanner.py and return parsed JSON output with wall time."""
    out_json = tmp_root / f"{name}.json"
    cmd = [sys.executable, "-B", SCANNER, str(repo_dir), "--json-out", str(out_json), *(extra_args or [])]
    t0 = time.time()
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    dt = round(time.time() - t0, 3)
    assert res.returncode == 0, f"{name} scanner failed: {res.stderr}"
    data = json.loads(out_json.read_text(encoding="utf-8"))
    data["_wall_sec"] = dt
    return data


def _dup_block() -> str:
    return "\n".join(f"  const item{i} = normalizeOrderLine(orderPayload, idx + {i});" for i in range(1, 16))


def _write_s1_ts_files(s1: Path) -> None:
    stripe_live = "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    jwt_literal = "9fK2mP8qR4vT7xZ1b" + "N5wL0cJ6hD3sG8y"
    (s1 / "src" / "api" / "routes.ts").write_text(
        'import { z } from "zod";\nimport express from "express";\nimport fs from "fs";\nimport jwt from "jsonwebtoken";\n'
        'import { calcInvoiceA } from "../services/billingA";\nimport { calcInvoiceB } from "../services/billingB";\n'
        f'const STRIPE_LIVE = "{stripe_live}";\nconst jwtSecret = "{jwt_literal}";\n'
        'const fallbackKey = process.env.JWT_SECRET || "dev-fallback-key";\nexport const app = express();\n'
        'app.use((req, res, next) => { res.setHeader("Access-Control-Allow-Origin", "*"); next(); });\n'
        'export async function badSqlHandler(db: any, req: any) {\n'
        '  const rows = await db.query(`SELECT * FROM orders WHERE user = ${req.query.u}`);\n'
        '  const safe = await db.query("SELECT * FROM orders WHERE id = $1", [req.query.id]);\n'
        '  const otpToken = Math.random().toString(36);\n'
        '  const claims = jwt.decode(req.headers.authorization);\n'
        '  const remote = await fetch(req.query.url);\n'
        '  const data = fs.readFileSync(req.query.file, "utf8");\n'
        '  const created = Object.assign({}, req.body);\n'
        '  const systemPrompt = `You are helper for ${req.body.topic}`;\n'
        '  try { JSON.parse(data); } catch (e) {}\n'
        '  for (let i = 0; i < rows.length; i++) {\n'
        '    await prisma.orderItem.findMany({ where: { id: rows[i].id } });\n'
        '  }\n'
        '  if (req.query.next) return res.redirect(req.query.next);\n'
        '  return { rows, safe, otpToken, claims, remote, created, systemPrompt, fallbackKey, calcInvoiceA, calcInvoiceB };\n}\n',
        encoding="utf-8",
    )
    (s1 / "src" / "api" / "tlsClient.ts").write_text(
        'import https from "https";\nexport const tlsAgent = new https.Agent({ rejectUnauthorized: false });\n', encoding="utf-8"
    )
    (s1 / "src" / "services" / "billingA.ts").write_text(
        f"export function calcInvoiceA(orderPayload: any, idx: number) {{\n{_dup_block()}\n  return item1;\n}}\n"
        "// const oldA = 1;\n// const oldB = 2;\n// function legacy() {\n//   return oldA + oldB;\n// }\n",
        encoding="utf-8",
    )
    (s1 / "src" / "services" / "billingB.ts").write_text(
        f"export function calcInvoiceB(orderPayload: any, idx: number) {{\n{_dup_block()}\n  return item1;\n}}\n"
        "export function unusedHelperExport() { return 99; }\n",
        encoding="utf-8",
    )
    (s1 / "src" / "utils" / "abandonedLegacy.ts").write_text("export function oldLegacyParser(x: string) { return x.trim(); }\n", encoding="utf-8")


def test_scenario_1_fintech(tmp_root: Path) -> None:
    """Scenario 1: Full-Stack FinTech Monorepo + Sharp-Edges + AI/LLM + Ledger."""
    s1 = tmp_root / "s1_fintech"
    for sub in ("src/api", "src/services", "src/utils", "app/orders", "app/api/pay", ".github/workflows"):
        (s1 / sub).mkdir(parents=True)
    (s1 / "package.json").write_text(json.dumps({
        "name": "fintech-shop",
        "dependencies": {"next": "14.3.0", "react": "18.3.0", "express": "4.19.0", "prisma": "5.10.0", "zod": "3.22.0", "leftover-unused-sdk": "1.0.0"},
    }), encoding="utf-8")
    (s1 / ".env.example").write_text(f'STRIPE_KEY={"sk_live_" + "example_placeholder_12345"}\n', encoding="utf-8")
    _write_s1_ts_files(s1)
    (s1 / "app" / "orders" / "page.tsx").write_text(
        'import React from "react";\nimport { tlsAgent } from "../../src/api/tlsClient";\n'
        'export const generateMetadata = () => ({ title: "Orders" });\n'
        'export default function OrdersPage({ htmlBio }: { htmlBio: string }) { void tlsAgent; return <div dangerouslySetInnerHTML={{ __html: htmlBio }} />; }\n',
        encoding="utf-8",
    )
    (s1 / "app" / "api" / "pay" / "route.ts").write_text("export async function POST(req: Request) { return Response.json({ ok: true }); }\n", encoding="utf-8")
    (s1 / "Dockerfile").write_text('FROM node:latest\nRUN chmod 777 /app\nCMD ["node", "server.js"]\n', encoding="utf-8")
    (s1 / ".github" / "workflows" / "ci.yml").write_text(
        'on: pull_request_target\njobs:\n  b:\n    steps:\n      - run: echo "${{ github.event.pull_request.title }}"\n', encoding="utf-8"
    )

    r1 = run_scan(s1, tmp_root, "s1")
    rules = {f["rule_id"] for f in r1["findings"]}
    expected = {
        "SEC-SQLI-INTERP", "SEC-XSS-SINK", "SEC-STRIPE-KEY", "SEC-HIGH-ENTROPY",
        "SEC-JWT-UNVERIFIED", "SEC-CORS-WILDCARD", "SEC-WEAK-RNG", "SEC-TLS-DISABLED",
        "SEC-SSRF", "SEC-PATH-TRAVERSAL", "SEC-SHARP-FALLBACK-SECRET", "SEC-SHARP-MASS-ASSIGN",
        "SEC-SHARP-OPEN-REDIRECT", "SEC-LLM-PROMPT-INJ", "BUG-EMPTY-CATCH", "PERF-LOOP-AWAIT-DB",
        "DEAD-UNUSED-EXPORT", "DEAD-ORPHAN-FILE", "DEAD-COMMENT-BLOCK", "DEAD-UNUSED-DEP",
        "INFRA-DOCKER-LATEST", "INFRA-DOCKER-ROOT", "INFRA-DOCKER-CHMOD777", "CI-GHA-INJECTION",
    }
    assert not (expected - rules), f"S1 missing: {expected - rules}"
    assert r1["duplication_blocks"] and r1["coverage_ledger"] and r1["attack_surface"]["high_risk_units"] >= 1
    assert not any(f["file"] == ".env.example" for f in r1["findings"])
    print("SCENARIO 1 PASS:", len(r1["findings"]), "findings,", r1["attack_surface"]["total_entrypoints"], "entrypoints")


def test_scenario_2_python_fastapi(tmp_root: Path) -> None:
    """Scenario 2: Python FastAPI + PyPI Aliases + Sharp Env Fallback + Elif Calibration."""
    s2 = tmp_root / "s2_fastapi"
    (s2 / "app").mkdir(parents=True)
    (s2 / "pyproject.toml").write_text(
        '[project]\nname = "py-svc"\ndependencies = ["fastapi", "PyYAML", "Pillow", "PyJWT", "beautifulsoup4", "ghost-pkg"]\n',
        encoding="utf-8",
    )
    (s2 / "app" / "routes.py").write_text(
        'import os, yaml, jwt, PIL, pickle, subprocess, hashlib, requests\nfrom bs4 import BeautifulSoup\n'
        'import unused_mod\nfrom fastapi import APIRouter\nrouter = APIRouter()\n'
        'SECRET = os.getenv("JWT_SECRET", "dev-insecure-default")\n'
        'def _dead_priv(): return 1\n'
        '@router.post("/items")\n'
        'def create_item(cursor, uid, raw_yaml, payload, llm_output, cache=[]):\n'
        '    a = yaml.load(raw_yaml); b = yaml.safe_load(raw_yaml)\n'
        '    c = pickle.loads(payload); eval(llm_output)\n'
        '    subprocess.run(f"echo {uid}", shell=True); subprocess.run(["git", "status"], shell=False)\n'
        '    requests.get("https://example.com", verify=False)\n'
        '    h1 = hashlib.md5(b"a"); h2 = hashlib.md5(b"a", usedforsecurity=False)\n'
        '    cursor.execute(f"SELECT * FROM items WHERE id={uid}")\n'
        '    cursor.execute("SELECT * FROM items WHERE id = %s", (uid,))\n'
        '    d = {"a": 1, "a": 2}\n'
        '    if uid is "admin": pass\n'
        '    try:\n        int(uid)\n    except:\n        pass\n'
        '    try:\n        int(uid)\n    except ValueError:\n        pass\n'
        '    return (a, b, c, h1, h2, d, BeautifulSoup("", "html.parser"), jwt, PIL, SECRET)\n'
        '    dead_line = 1\n'
        'def flat_elif(x: int) -> str:\n'
        '    if x == 1: return "a"\n    elif x == 2: return "b"\n    elif x == 3: return "c"\n    elif x == 4: return "d"\n'
        '    elif x == 5: return "e"\n    elif x == 6: return "f"\n    elif x == 7: return "g"\n    elif x == 8: return "h"\n'
        '    elif x == 9: return "i"\n    elif x == 10: return "j"\n    return "z"\n'
        'def nested(a, b, c, d, e):\n'
        '    if a:\n        for i in b:\n            if i > 0:\n                while c:\n                    if d and e:\n'
        '                        try:\n                            if i == 3: return i\n                        except ValueError:\n'
        '                            if a == 2: return 0\n    return -1\n',
        encoding="utf-8",
    )
    r2 = run_scan(s2, tmp_root, "s2")
    rules = {f["rule_id"] for f in r2["findings"]}
    expected = {
        "SEC-PY-SQLI", "SEC-PY-YAML", "SEC-PY-DESERIALIZE", "SEC-PY-CMD", "SEC-PY-TLS", "SEC-PY-HASH",
        "SEC-SHARP-FALLBACK-SECRET", "SEC-LLM-UNSAFE-EXEC", "PY-MUTABLE-DEFAULT", "PY-BARE-EXCEPT",
        "PY-SWALLOW-ERR", "PY-DUP-KEY", "PY-IS-LITERAL", "PY-UNREACHABLE", "DEAD-PY-IMPORT",
        "DEAD-PY-PRIVATE-FUNC", "SMELL-COGNITIVE-HIGH", "DEAD-UNUSED-DEP",
    }
    assert not (expected - rules), f"S2 missing: {expected - rules}"
    unused = [f["message"] for f in r2["findings"] if f["rule_id"] == "DEAD-UNUSED-DEP"]
    assert len(unused) == 1 and "ghost-pkg" in unused[0]
    print("SCENARIO 2 PASS:", len(r2["findings"]), "findings")


def test_scenario_3_polyglot(tmp_root: Path) -> None:
    """Scenario 3: Polyglot Go multi-file package + Java + C# + PHP."""
    s3 = tmp_root / "s3_polyglot"
    for sub in ("cmd/api", "internal/auth", "src"):
        (s3 / sub).mkdir(parents=True)
    (s3 / "go.mod").write_text("module example.com/svc\ngo 1.22\n", encoding="utf-8")
    (s3 / "cmd" / "api" / "main.go").write_text('package main\nimport "example.com/svc/internal/auth"\nfunc main() { auth.Check() }\n', encoding="utf-8")
    (s3 / "internal" / "auth" / "service.go").write_text('package auth\nimport "crypto/tls"\nfunc Check() { _ = &tls.Config{InsecureSkipVerify: true}; NewUserRepo() }\n', encoding="utf-8")
    (s3 / "internal" / "auth" / "repo.go").write_text('package auth\nfunc NewUserRepo() string { return "ok" }\n', encoding="utf-8")
    (s3 / "src" / "Exec.java").write_text('public class Exec { public void r(String c) throws Exception { Runtime.getRuntime().exec("sh -c " + c); } }\n', encoding="utf-8")
    (s3 / "src" / "Legacy.cs").write_text("public class Legacy { public object L() { return new BinaryFormatter(); } }\n", encoding="utf-8")
    (s3 / "src" / "index.php").write_text('<?php $o = unserialize($_POST["p"]); ?>\n', encoding="utf-8")

    r3 = run_scan(s3, tmp_root, "s3")
    rules = {f["rule_id"] for f in r3["findings"]}
    orphans = {f["file"] for f in r3["findings"] if f["rule_id"] == "DEAD-ORPHAN-FILE"}
    assert {"SEC-TLS-DISABLED", "SEC-CMD-INJ", "SEC-CODE-EXEC"}.issubset(rules)
    assert "internal/auth/repo.go" not in orphans and "cmd/api/main.go" not in orphans
    print("SCENARIO 3 PASS:", len(r3["findings"]), "findings, Go orphans =", len(orphans))


def test_scenario_4_golden_clean(tmp_root: Path) -> None:
    """Scenario 4: Golden Clean Production Baseline."""
    s4 = tmp_root / "s4_clean"
    for sub in ("src", "tests", ".github/workflows"):
        (s4 / sub).mkdir(parents=True)
    (s4 / "src" / "calc.py").write_text(
        'def compute_tax(cents: int, bps: int) -> int:\n    if cents < 0 or bps < 0:\n        raise ValueError("neg")\n    return (cents * bps) // 10_000\n',
        encoding="utf-8",
    )
    (s4 / "src" / "cli.py").write_text('from src.calc import compute_tax\nif __name__ == "__main__":\n    print(compute_tax(1000, 1800))\n', encoding="utf-8")
    (s4 / "tests" / "test_calc.py").write_text("from src.calc import compute_tax\ndef test_t(): assert compute_tax(1000, 1800) == 180\n", encoding="utf-8")
    (s4 / "Dockerfile").write_text('FROM python:3.12-slim\nUSER appuser\nCMD ["python", "-m", "src.cli"]\n', encoding="utf-8")
    (s4 / ".github" / "workflows" / "ci.yml").write_text("on: [push]\njobs:\n  t:\n    steps:\n      - run: pytest\n", encoding="utf-8")
    r4 = run_scan(s4, tmp_root, "s4")
    assert r4["summary"]["total_findings"] == 0 and r4["summary"]["quality_gate"] == "PASSED"
    print("SCENARIO 4 PASS: 0 findings, Gate PASSED")


def test_scenario_5_and_6_adversarial_sarif(tmp_root: Path) -> None:
    """Scenarios 5 & 6: Adversarial Torture + Git Churn + XSS Dashboard + SARIF 2.1.0."""
    s5 = tmp_root / "s5_adv"
    s5.mkdir(parents=True)
    (s5 / "broken.py").write_text("def oops(:\n    pass\n", encoding="utf-8")
    (s5 / "bin.dat").write_bytes(b"\x00\x01PNG\x00\xff")
    (s5 / "tr.py").write_bytes("# Türkçe: şğüöçı\nVAL = 1\n".encode("cp1254"))
    (s5 / "long.js").write_text('const a = "' + ("x" * 60000) + '";\n', encoding="utf-8")
    (s5 / "hot.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    for cmd in (["git", "init"], ["git", "config", "user.email", "qa@e.com"], ["git", "config", "user.name", "QA"], ["git", "add", "hot.py"], ["git", "commit", "-m", "c1"]):
        subprocess.run(cmd, cwd=str(s5), capture_output=True, check=False)
    (s5 / "hot.py").write_text("def f():\n    return 2\n", encoding="utf-8")
    subprocess.run(["git", "commit", "-am", "c2"], cwd=str(s5), capture_output=True, check=False)

    r5 = run_scan(s5, tmp_root, "s5")
    assert r5["_wall_sec"] < 3.0 and any(h["file"] == "hot.py" and h["git_commits"] >= 2 for h in r5["hotspots"])

    r5["language"] = "tr"
    r5["executive_summary"] = 'XSS test </script><script>alert("xss")</script>'
    r5["semantic_findings"] = [
        {"rule_id": "SEM-OK", "severity": "CRITICAL", "category": "SECURITY", "file": "hot.py", "line": 1, "verdict": "confirmed", "message": "Confirmed issue", "remediation": "Fix"},
        {"rule_id": "SEM-FP", "severity": "BLOCKER", "category": "SECURITY", "file": "ghost.py", "line": 99, "verdict": "rejected_fp", "message": "Disproved FP", "remediation": "Ignore"},
    ]
    valid_json = tmp_root / "s5_valid.json"
    sarif_out = tmp_root / "VULN_SCOUT.sarif"
    html_out = tmp_root / "VULN_SCOUT_DASHBOARD.html"
    valid_json.write_text(json.dumps(r5, ensure_ascii=False), encoding="utf-8")

    rv = subprocess.run([sys.executable, "-B", VALIDATOR, "--input", str(valid_json), "--repo-root", str(s5), "--sarif-out", str(sarif_out)], capture_output=True, text=True, check=False)
    assert rv.returncode == 0, f"Validator failed: {rv.stderr}"
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0" and not any(res["ruleId"] == "SEM-FP" for res in sarif["runs"][0]["results"])

    bad_data = json.loads(json.dumps(r5))
    bad_data["semantic_findings"] = [{"rule_id": "HALLUCINATED", "severity": "CRITICAL", "category": "SECURITY", "file": "does_not_exist.py", "line": 1, "verdict": "confirmed", "message": "Fake"}]
    bad_json = tmp_root / "s5_bad.json"
    bad_json.write_text(json.dumps(bad_data), encoding="utf-8")
    rb = subprocess.run([sys.executable, "-B", VALIDATOR, "--input", str(bad_json), "--repo-root", str(s5)], capture_output=True, text=True, check=False)
    assert rb.returncode != 0, "Validator must reject hallucinated nonexistent file!"

    rd = subprocess.run([sys.executable, "-B", DASHBOARD, "--input", str(valid_json), "--output", str(html_out)], capture_output=True, text=True, check=False)
    assert rd.returncode == 0
    ht = html_out.read_text(encoding="utf-8")
    assert "</script><script>alert" not in ht and "surfaceSection" in ht and "pagerBar" in ht
    print("SCENARIO 5 & 6 PASS: Adversarial + Git Churn + XSS HTML + SARIF 2.1.0 + Hallucination Guard")


def test_scenario_7_and_8_self_audit_and_packaging(tmp_root: Path) -> None:
    """Scenarios 7 & 8: Full Repo Self-Audit + Claude.ai Spec/ZIP/Parity."""
    r_skill = run_scan(SKILL_DIR, tmp_root, "s7_skill")
    assert r_skill["summary"]["total_findings"] == 0, f"Skill self-audit findings: {r_skill['findings']}"
    assert r_skill["summary"]["quality_gate"] == "PASSED"

    r_repo = run_scan(REPO_ROOT, tmp_root, "s7_repo")
    assert r_repo["summary"]["total_findings"] == 0, f"Repo self-audit findings: {r_repo['findings']}"
    assert r_repo["summary"]["quality_gate"] == "PASSED"

    raw = (SKILL_DIR / "SKILL.md").read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    txt = raw.decode("utf-8")
    m = re.match(r"^---\r?\n(.*?)\r?\n---", txt, re.DOTALL)
    assert m and "<" not in m.group(1) and ">" not in m.group(1)
    for ref_rel in re.findall(r"(?:scripts|references)/[A-Za-z0-9_.-]+", txt):
        assert (SKILL_DIR / ref_rel).exists(), f"Missing ref: {ref_rel}"

    zip_path = REPO_ROOT / "dist" / "vuln-scout.zip"
    with zipfile.ZipFile(zip_path, "r") as zf:
        znames = sorted(zf.namelist())
        stale = [
            p.relative_to(SKILL_DIR).as_posix() for p in SKILL_DIR.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
            and zf.read("vuln-scout/" + p.relative_to(SKILL_DIR).as_posix()) != p.read_bytes()
        ] if all(("vuln-scout/" + p.relative_to(SKILL_DIR).as_posix()) in znames for p in SKILL_DIR.rglob("*") if p.is_file() and "__pycache__" not in p.parts) else ["<missing files>"]
    assert not stale, f"dist/vuln-scout.zip is stale for {stale}; run: python tools/build_dist.py"
    assert "vuln-scout/SKILL.md" in znames and all(n.startswith("vuln-scout/") and "\\" not in n and "__pycache__" not in n for n in znames)

    global_skill = Path(os.environ.get("USERPROFILE") or str(Path.home())) / ".claude" / "skills" / "vuln-scout"
    if os.environ.get("VS_CHECK_GLOBAL_MIRROR") == "1" and global_skill.is_dir():
        repo_files = sorted(p.relative_to(SKILL_DIR).as_posix() for p in SKILL_DIR.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
        glob_files = sorted(p.relative_to(global_skill).as_posix() for p in global_skill.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
        assert repo_files == glob_files, "Mismatch between repo skills/vuln-scout and ~/.claude/skills/vuln-scout"
    print("SCENARIO 7 & 8 PASS: Self-Audit 0 findings (A/A/A/A PASSED), ZIP & Parity OK")


def test_scenario_9_taint_cycles_barrels_baseline(tmp_root: Path) -> None:
    """Scenario 9: Intra-Procedural Taint, Sanitizer Clearing, Tarjan SCC, Barrels, --baseline & --exclude."""
    s9 = tmp_root / "s9_taint_cycles"
    for sub in ("packages/ui/src", "src", "ignored_dir"):
        (s9 / sub).mkdir(parents=True)
    (s9 / "packages" / "ui" / "package.json").write_text(json.dumps({"name": "@acme/ui", "main": "./src/index.ts"}), encoding="utf-8")
    (s9 / "packages" / "ui" / "src" / "index.ts").write_text('export * from "./Button";\n', encoding="utf-8")
    (s9 / "packages" / "ui" / "src" / "Button.tsx").write_text(
        'import React from "react";\nexport function Btn({ bio }: { bio: string }) { return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bio) }} />; }\n',
        encoding="utf-8",
    )
    (s9 / "src" / "a.ts").write_text('import { b } from "./b";\nexport function a() { return b(); }\n', encoding="utf-8")
    (s9 / "src" / "b.ts").write_text('import { c } from "./c";\nexport function b() { return c(); }\n', encoding="utf-8")
    (s9 / "src" / "c.ts").write_text('import { a } from "./a";\nexport function c() { return a(); }\n', encoding="utf-8")
    (s9 / "src" / "api.ts").write_text(
        'export async function handle(db: any, req: any) {\n'
        '  const { url } = req.query;\n'
        '  const q = `SELECT * FROM users WHERE name = ${req.body.name}`;\n'
        '  await db.query(q);\n'
        '  return fetch(url);\n}\n',
        encoding="utf-8",
    )
    (s9 / "src" / "worker.py").write_text(
        'def run(cursor, uid, limit):\n'
        '    q = f"SELECT * FROM t WHERE id = {uid}"\n'
        '    cursor.execute(q)\n'
        '    cursor.execute(f"SELECT * FROM t LIMIT {int(limit)}")\n',
        encoding="utf-8",
    )
    (s9 / "ignored_dir" / "noise.py").write_text("eval(input())\n", encoding="utf-8")

    r_base = run_scan(s9, tmp_root, "s9_base", ["--exclude", "ignored_dir/*"])
    pairs = {(f["rule_id"], f["file"]) for f in r_base["findings"]}
    assert ("SEC-SQLI-INTERP", "src/api.ts") in pairs and ("SEC-SSRF", "src/api.ts") in pairs
    assert len([f for f in r_base["findings"] if f["rule_id"] == "SEC-PY-SQLI"]) == 1
    assert ("SEC-XSS-SINK", "packages/ui/src/Button.tsx") not in pairs
    assert ("DEAD-ORPHAN-FILE", "packages/ui/src/Button.tsx") not in pairs
    assert not any(f["file"].startswith("ignored_dir/") for f in r_base["findings"])
    assert r_base["summary"]["circular_dependencies"] >= 1

    # Add new finding and test --baseline diff
    (s9 / "src" / "extra.py").write_text("eval(x)\n", encoding="utf-8")
    r_diff = run_scan(s9, tmp_root, "s9_diff", ["--exclude", "ignored_dir/*", "--baseline", str(tmp_root / "s9_base.json")])
    assert r_diff["summary"]["baseline_diff"]["new_findings"] >= 1
    print("SCENARIO 9 PASS: Taint + Sanitizer + Tarjan SCC + Barrel + --exclude + --baseline OK")


def test_scenario_10_scale_throughput(tmp_root: Path) -> None:
    """Scenario 10: 500-File / ~50,000-LOC Scale Throughput Regression (< 4.0s)."""
    s10 = tmp_root / "s10_scale"
    body_py = "\n".join(f"    acc += (val * {i}) % 97" for i in range(1, 30))
    body_ts = "\n".join(f"  acc += (val * {i}) % 97;" for i in range(1, 30))
    for i in range(250):
        d = s10 / f"pkg_{i // 50}"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"mod_{i}.py").write_text(f"def fn_{i}_a(val: int) -> int:\n    acc = val\n{body_py}\n    return acc\n" * 3, encoding="utf-8")
        (d / f"comp_{i}.ts").write_text(f"export function fn_{i}_b(val: number): number {{\n  let acc = val;\n{body_ts}\n  return acc;\n}}\n" * 3, encoding="utf-8")

    r10 = run_scan(s10, tmp_root, "s10")
    assert r10["summary"]["files_scanned"] == 500 and r10["summary"]["code_loc"] >= 45000
    assert r10["_wall_sec"] < 4.0, f"500-file throughput regression: {r10['_wall_sec']}s"
    print(f"SCENARIO 10 PASS: {r10['summary']['files_scanned']} files / {r10['summary']['code_loc']} LOC in {r10['_wall_sec']}s")


def _write_s11_hr_files(s11: Path) -> None:
    (s11 / ".gitignore").write_text("_sync/\n_gizli/\n", encoding="utf-8")
    (s11 / "package.json").write_text(json.dumps({
        "name": "hr-demo",
        "scripts": {"typecheck": "npm exec --workspace=web -- tsc --noEmit"},
        "dependencies": {"next": "15.0.0"},
    }, indent=2), encoding="utf-8")
    pem_body = "-----BEGIN " + "PRIVATE KEY-----\nMIIBVwIBADANBgkqhkiG9w0BAQEFAASCA\n-----END " + "PRIVATE KEY-----\n"
    (s11 / "_gizli" / "update-private.pem").write_text(pem_body, encoding="utf-8")
    (s11 / "_sync" / "dup_copy.ts").write_text(f"export function dupSync(orderPayload: any, idx: number) {{\n{_dup_block()}\n  return item1;\n}}\n", encoding="utf-8")
    (s11 / "hr_demo" / "package.json").write_text('{"name": "hr-nested"}\n', encoding="utf-8")
    (s11 / "hr_demo" / "src" / "app.ts").write_text(f"export function dupNested(orderPayload: any, idx: number) {{\n{_dup_block()}\n  return item1;\n}}\n", encoding="utf-8")
    (s11 / "src" / "safe_patterns.ts").write_text(
        'export async function ok(tx: any, re: RegExp, input: string, bio: string, id: number) {\n'
        '  const m = re.exec(input + "x");\n'
        '  const m2 = /([a-z]+)/.exec(input + "y");\n'
        '  await tx.$executeRaw`UPDATE users SET bio = ${bio} WHERE id = ${id}`;\n'
        '  return { m, m2 };\n}\n', encoding="utf-8",
    )
    (s11 / "src" / "vuln_patterns.ts").write_text(
        'export async function bad(tx: any, req: any, url: URL) {\n'
        '  const host = req.headers.get("x-forwarded-host");\n'
        '  if (!url.href.startsWith(this.base)) throw new Error("bad");\n'
        '  await tx.$queryRawUnsafe(`SELECT * FROM users WHERE name = ${req.body.q}`);\n'
        '  return host;\n}\n', encoding="utf-8",
    )
    bad_db_uri = "postgresql://${U}:" + "RealProdSecret99@db:5432/app"
    (s11 / "docker-compose.yml").write_text(
        "services:\n  web:\n    environment:\n"
        "      SAFE_URL: postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@db:5432/app\n"
        f"      BAD_URL: {bad_db_uri}\n", encoding="utf-8",
    )
    (s11 / "next-env.d.ts").write_text("/// <reference types=\"next\" />\n", encoding="utf-8")
    (s11 / "playwright.config.ts").write_text("export const pwCfg = { retries: 1 };\n", encoding="utf-8")
    (s11 / "mobile" / "android" / "build.gradle.kts").write_text("plugins { }\n", encoding="utf-8")
    (s11 / "mobile" / "android" / "res" / "xml" / "network_security_config.xml").write_text(
        "<network-security-config>\n"
        '  <base-config cleartextTrafficPermitted="true" />\n'
        '  <domain-config cleartextTrafficPermitted="true">\n'
        "    <domain>10.0.2.2</domain>\n  </domain-config>\n</network-security-config>\n", encoding="utf-8",
    )
    (s11 / "tests" / "unit" / "paths.test.mjs").write_text(
        'import fs from "fs";\nconst SRC = new URL("../src", ' + "import.meta.url).pathname;\nvoid fs; void SRC;\n", encoding="utf-8",
    )


def test_scenario_11_realworld_monorepo_regressions(tmp_root: Path) -> None:
    """Scenario 11: Real-World Regressions & Hygiene Guards for Multi-Platform Monorepos."""
    s11 = tmp_root / "hr_demo"
    for sub in ("_gizli", "_sync", "hr_demo/src", "src", "mobile/android/res/xml", "tests/unit"):
        (s11 / sub).mkdir(parents=True)
    _write_s11_hr_files(s11)

    r11 = run_scan(s11, tmp_root, "s11_hr")
    findings = r11["findings"]
    hygiene = r11["workspace_hygiene"]
    assert "_sync" in hygiene["auto_excluded_dirs"] and "hr_demo" in hygiene["auto_excluded_dirs"]
    assert "_gizli" not in hygiene["auto_excluded_dirs"]
    assert not any(f["file"].startswith("_sync/") for f in findings)

    pairs = {(f["rule_id"], f["file"]) for f in findings}
    must_have = {
        ("SEC-PEM-KEY", "_gizli/update-private.pem"), ("HYGIENE-NESTED-DUP-DIR", "hr_demo/package.json"),
        ("SEC-SQLI-INTERP", "src/vuln_patterns.ts"), ("SEC-FORWARDED-HOST-TRUST", "src/vuln_patterns.ts"),
        ("SEC-URL-PREFIX-BYPASS", "src/vuln_patterns.ts"), ("SEC-DB-URI", "docker-compose.yml"),
        ("SEC-ANDROID-CLEARTEXT", "mobile/android/res/xml/network_security_config.xml"),
        ("BUG-NODE-URL-PATHNAME", "tests/unit/paths.test.mjs"), ("BUG-NPM-TSC-SCRIPT", "package.json"),
    }
    assert not (must_have - pairs), f"S11 missing detections: {must_have - pairs}"
    for fp in (("SEC-CMD-INJ", "src/safe_patterns.ts"), ("SEC-SQLI-INTERP", "src/safe_patterns.ts"),
               ("DEAD-ORPHAN-FILE", "next-env.d.ts"), ("DEAD-ORPHAN-FILE", "playwright.config.ts"),
               ("DEAD-ORPHAN-FILE", "mobile/android/build.gradle.kts")):
        assert fp not in pairs, f"S11 unexpected FP: {fp}"
    assert len([f for f in findings if f["rule_id"] == "SEC-ANDROID-CLEARTEXT"]) == 1
    assert len([f for f in findings if f["rule_id"] == "SEC-DB-URI"]) == 1

    # Verify --sync-summary and SARIF generation after FP triage + semantic addition
    findings[0]["verdict"] = "rejected_fp"
    r11["semantic_findings"] = [{"rule_id": "SEM-TEST", "severity": "CRITICAL", "category": "SECURITY", "file": "src/vuln_patterns.ts", "line": 1, "verdict": "confirmed", "message": "Sem", "remediation": "Fix"}]
    s11_json, s11_sarif = tmp_root / "s11_sync.json", tmp_root / "s11.sarif"
    s11_json.write_text(json.dumps(r11), encoding="utf-8")
    rs = subprocess.run([sys.executable, "-B", VALIDATOR, "--input", str(s11_json), "--repo-root", str(s11), "--sync-summary", "--sarif-out", str(s11_sarif)], capture_output=True, text=True, check=False)
    assert rs.returncode == 0, f"Validator --sync-summary failed: {rs.stderr}"
    synced = json.loads(s11_json.read_text(encoding="utf-8"))
    assert synced["summary"]["false_positives_filtered"] == 1
    assert synced["summary"]["total_findings"] == len(findings)  # -1 FP + 1 semantic
    print("SCENARIO 11 PASS: Zero monorepo FPs, hygiene auto-exclude, Android/tsc/URL/node regressions & --sync-summary OK")


def test_scenario_12_brand_consistency_and_corporate_ui(tmp_root: Path) -> None:
    """Scenario 12: Brand Unification, Zero Emojis, SARIF v4.4.1 & Corporate Dashboard Integrity."""
    legacy_pat = re.compile(r"sonar-audit|sonar_scanner|SONAR_AUDIT_|ikportal", re.IGNORECASE)
    emoji_pat = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
    checked_paths = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "README.tr.md",
        REPO_ROOT / "CONTRIBUTING.md",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "docs" / "index.html",
        REPO_ROOT / ".claude-plugin" / "plugin.json",
        REPO_ROOT / ".claude-plugin" / "marketplace.json",
        REPO_ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md",
        SKILL_DIR / "SKILL.md",
        *(REPO_ROOT / ".github" / "workflows").glob("*.yml"),
        *(REPO_ROOT / ".github" / "ISSUE_TEMPLATE").glob("*.yml"),
        *(REPO_ROOT / "assets").glob("*.svg"),
        *(SKILL_DIR / "scripts").glob("*.py"),
    ]
    for path in checked_paths:
        text = path.read_text(encoding="utf-8")
        assert not legacy_pat.search(text), f"Legacy naming drift found in {path.relative_to(REPO_ROOT)}"
        assert not emoji_pat.search(text), f"Emoji character found in {path.relative_to(REPO_ROOT)}"

    sarif = json.loads((tmp_root / "VULN_SCOUT.sarif").read_text(encoding="utf-8"))
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "vuln-scout" and driver["version"] == "4.4.1"

    html_text = (tmp_root / "VULN_SCOUT_DASHBOARD.html").read_text(encoding="utf-8")
    for marker in ('data-theme="dark"', "themeToggleBtn", "exportCsvBtn", "printPdfBtn", "prefers-reduced-motion", "@media print", "topbar"):
        assert marker in html_text, f"Corporate dashboard missing marker: {marker}"
    print("SCENARIO 12 PASS: Brand consistency, zero emojis, SARIF v4.4.1 & corporate UI verified")


def _force_rmtree(path: Path) -> None:
    if not path.exists():
        return

    def _clear_ro(func: Any, p: str, _exc: Any) -> None:
        os.chmod(p, stat.S_IWRITE)
        func(p)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_clear_ro)
    else:
        shutil.rmtree(path, onerror=_clear_ro)


def test_scenario_13_python_library_false_positive_guards(tmp_root: Path) -> None:
    """Regression guards found by scanning real OSS libraries (flask 3.0.3, requests 2.32.3)."""
    s13 = tmp_root / "s13_pylib"
    pkg = s13 / "src" / "lib"
    (s13 / "tests" / "certs").mkdir(parents=True)
    pkg.mkdir(parents=True)
    (s13 / "pyproject.toml").write_text(
        '[project]\nname = "lib"\ndependencies = [\n    "click>=8.1",\n'
        '    "importlib-metadata>=3.6.0; python_version < \'3.10\'",\n]\n', encoding="utf-8")
    (s13 / "requirements.txt").write_text(
        "# autogenerated by pip-compile\nclick==8.1.7\n    # via lib (pyproject.toml)\n"
        "kombu==5.3.0\n    # via\n    #   celery\n    #   other-pkg\n", encoding="utf-8")
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "compat.py").write_text("from urllib.parse import urljoin, urlparse\n", encoding="utf-8")
    (pkg / "globals.py").write_text(
        "from __future__ import annotations\nimport typing as t\nfrom collections import OrderedDict\n"
        "if t.TYPE_CHECKING:\n    from .compat import urljoin\n"
        "def build(x: 'OrderedDict[str, int]') -> int:\n    return len(x)\n", encoding="utf-8")
    (pkg / "client.py").write_text(
        "import click\nimport importlib_metadata\nfrom .compat import urljoin, urlparse\n"
        "def go(u: str) -> str:\n    click.echo(u)\n    importlib_metadata.version('lib')\n"
        "    return urljoin(u, urlparse(u).path)\n", encoding="utf-8")
    (s13 / "tests" / "test_tls.py").write_text(
        "import requests\ndef test_insecure():\n    requests.get('https://localhost', verify=False)\n", encoding="utf-8")
    (s13 / "tests" / "certs" / "server.key").write_text(
        "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n", encoding="utf-8")
    r = run_scan(s13, tmp_root, "s13")
    hits = {(f["rule_id"], f["file"]) for f in r["findings"]}
    msgs = " | ".join(f["message"] for f in r["findings"])
    assert not any(rid == "DEAD-PY-IMPORT" and "compat.py" in fp for rid, fp in hits), f"compat re-export FP: {msgs}"
    assert "Unused import 't'" not in msgs, "TYPE_CHECKING guard must count typing alias as used"
    assert "Unused import 'OrderedDict'" not in msgs, "string forward-reference annotation must count as usage"
    assert "'3.10'" not in msgs, "PEP 508 environment marker parsed as a package"
    assert "'kombu'" not in msgs, "pip-compile transitive pin flagged as unused direct dependency"
    assert ("SEC-PY-TLS", "tests/test_tls.py") not in hits, "verify=False inside tests must not be CRITICAL"
    pem = [f for f in r["findings"] if f["rule_id"] == "SEC-PEM-KEY"]
    assert pem and all(f["severity"] == "MINOR" for f in pem), f"test fixture key severity: {pem}"
    enriched = dict(r)
    enriched.pop("_wall_sec", None)
    enriched["test_execution"] = [{"check": "Unit Tests", "command": "pytest -q", "status": "Failed", "summary": "1 failed"}]
    enriched_path = tmp_root / "s13_enriched.json"
    enriched_path.write_text(json.dumps(enriched), encoding="utf-8")
    vres = subprocess.run([sys.executable, "-B", VALIDATOR, "--input", str(enriched_path), "--repo-root", str(s13), "--sync-summary"],
                          capture_output=True, text=True, check=False)
    assert vres.returncode == 0, vres.stdout + vres.stderr
    synced = json.loads(enriched_path.read_text(encoding="utf-8"))["summary"]
    assert synced["quality_gate"] == "FAILED" and synced["ratings"]["reliability"] in ("D", "E"), f"failing tests ignored: {synced}"
    print(f"SCENARIO 13 PASS: Python library FP guards OK ({len(r['findings'])} findings)")


def test_scenario_14_python_app_rules(tmp_root: Path) -> None:
    """Fail-open secret fallbacks via dotted calls and unused module variables, app vs library scope."""
    s14 = tmp_root / "s14_pyapp"
    (s14 / "api").mkdir(parents=True)
    (s14 / "lib").mkdir(parents=True)
    (s14 / "api" / "server.py").write_text(
        "import os\nfrom flask import Flask\napp = Flask(__name__)\n"
        "SECRET = os.environ.get('JWT_SECRET', 'dev-secret')\nTOKEN = os.getenv('API_TOKEN', 'changeme-later')\n"
        "SHARED = 3\n_CACHE = {}\n"
        "@app.route('/x')\ndef x():\n    return str(TOKEN)\n", encoding="utf-8")
    (s14 / "api" / "worker.py").write_text("from api.server import SHARED\nprint(SHARED)\n", encoding="utf-8")
    (s14 / "lib" / "consts.py").write_text(
        '"""Example:\n\n    @app.get("/items")\n    def items(): ...\n"""\nDEFAULT_TIMEOUT = 30\n_UNUSED_PRIVATE = 1\n', encoding="utf-8")
    r = run_scan(s14, tmp_root, "s14")
    hits = [(f["rule_id"], f["file"], f["line"]) for f in r["findings"]]
    fallback_lines = sorted(ln for rid, fp, ln in hits if rid == "SEC-SHARP-FALLBACK-SECRET")
    assert fallback_lines == [4, 5], f"dotted env fallback calls missed: {hits}"
    dead = {(fp, ln) for rid, fp, ln in hits if rid == "DEAD-PY-UNUSED-VAR"}
    assert ("api/server.py", 4) in dead, f"unused SECRET in app module missed: {dead}"
    assert ("api/server.py", 7) in dead, f"unused private _CACHE missed: {dead}"
    assert ("api/server.py", 6) not in dead, "SHARED is imported by worker.py"
    assert ("api/server.py", 5) not in dead, "TOKEN is read in the route"
    assert ("lib/consts.py", 6) not in dead, "public constant in a library module is API; docstring routes must not count"
    assert ("lib/consts.py", 7) in dead, f"unused private constant in library missed: {dead}"
    print(f"SCENARIO 14 PASS: Python app rules OK ({len(hits)} findings)")


def test_scenario_15_js_realworld_guards(tmp_root: Path) -> None:
    """False-positive guards found on taxonomy (Next.js), nestjs-realworld and OWASP juice-shop."""
    s15 = tmp_root / "s15_next"
    for d in ("app/api/users", "lib", "components", "public/vendor", "scripts"):
        (s15 / d).mkdir(parents=True, exist_ok=True)
    (s15 / "tsconfig.json").write_text(
        '{\n  // Next.js defaults\n  "compilerOptions": {\n    "baseUrl": ".",\n'
        '    "paths": { "@/*": ["./*"], }, /* trailing comma */\n  },\n}\n', encoding="utf-8")
    (s15 / "package.json").write_text(json.dumps({
        "name": "s15", "dependencies": {"next": "14.0.0", "sharp": "0.33.0", "@nestjs/core": "10.0.0", "rxjs": "7.0.0", "left-pad": "1.3.0"},
    }), encoding="utf-8")
    (s15 / "lib" / "db.ts").write_text("export const db = { query: async () => [] };\n", encoding="utf-8")
    (s15 / "components" / "nav.tsx").write_text("export function Nav() { return null; }\n", encoding="utf-8")
    (s15 / "app" / "api" / "users" / "route.ts").write_text(
        'import { db } from "@/lib/db";\nimport { Nav } from "components/nav";\n'
        "export async function GET() { Nav(); return Response.json(await db.query()); }\n", encoding="utf-8")
    (s15 / "README.md").write_text('DATABASE_URL="mysql://USER:PASSWORD@HOST:3306/DATABASE"\n', encoding="utf-8")
    banner = "/**\n * @author someone / http://example.com\n */\n"
    (s15 / "public" / "vendor" / "big.js").write_text(banner + "el.innerHTML = location.hash;\n" * 2100, encoding="utf-8")
    (s15 / "scripts" / "legacy.py").write_text("print 'hello'\n", encoding="utf-8")
    r = run_scan(s15, tmp_root, "s15")
    hits = {(f["rule_id"], f["file"]) for f in r["findings"]}
    msgs = " | ".join(f["message"] for f in r["findings"])
    assert ("DEAD-ORPHAN-FILE", "lib/db.ts") not in hits, f"tsconfig @/ alias not resolved: {msgs}"
    assert ("DEAD-ORPHAN-FILE", "components/nav.tsx") not in hits, f"tsconfig baseUrl import not resolved: {msgs}"
    assert "'sharp'" not in msgs and "'rxjs'" not in msgs, "implicit peer dependency flagged as unused"
    assert "'left-pad'" in msgs, "genuinely unused dependency must still be reported"
    assert ("SEC-DB-URI", "README.md") not in hits, "placeholder USER:PASSWORD URI flagged as secret"
    assert not any(fp == "public/vendor/big.js" for _, fp in hits), "vendored third-party bundle must be skipped"
    assert ("PY-LEGACY-PY2", "scripts/legacy.py") in hits and not any(rid == "PY-SYNTAX" for rid, _ in hits), msgs
    print(f"SCENARIO 15 PASS: JS/TS real-world guards OK ({len(hits)} findings)")


def test_scenario_16_juice_shop_recall_rules(tmp_root: Path) -> None:
    """Rules added from Juice Shop's own vuln-line markers, plus the false positives they must not raise."""
    s16 = tmp_root / "s16_juice"
    (s16 / "routes").mkdir(parents=True)
    (s16 / "frontend").mkdir(parents=True)
    (s16 / "package.json").write_text(json.dumps({"name": "s16", "dependencies": {"js-yaml": "^4.1.0", "express": "4.0.0"}}), encoding="utf-8")
    (s16 / "server.ts").write_text(
        "app.use('/ftp', serveIndex('ftp', { icons: true }))\n"
        "const limiter = rateLimit({ keyGenerator ({ headers, ip }) { return headers['X-Forwarded-For'] ?? ip } })\n"
        "const cfg = yaml.load(fs.readFileSync('./swagger.yml', 'utf8'))\n"
        "const dynamicImport = new Function('specifier', 'return import(specifier)')\n", encoding="utf-8")
    (s16 / "routes" / "reviews.ts").write_text(
        "export const update = (req, res) => {\n  db.reviewsCollection.update(\n    { _id: req.body.id },\n    { $set: { message: req.body.message } })\n}\n"
        "export const sequelizeLookup = async (req) => AddressModel.findOne({ where: { UserId: req.body.UserId } })\n"
        "export const byParam = async (req) => ordersCollection.update({ _id: req.params.id }, { $set: { x: 1 } })\n", encoding="utf-8")
    (s16 / "routes" / "redirect.ts").write_text(
        "export const isRedirectAllowed = (url: string) => {\n  let allowed = false\n"
        "  for (const allowedUrl of redirectAllowlist) {\n    allowed = allowed || url.includes(allowedUrl)\n  }\n  return allowed\n}\n", encoding="utf-8")
    (s16 / "frontend" / "search.component.ts").write_text(
        "this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)\n"
        "this.logo = this.sanitizer.bypassSecurityTrustHtml('<b>static</b>')\n"
        "const BeeTokenAddress = '0x36435796Ca9be2bf150CE0dECc2D8Fab5C4d6E13'\n", encoding="utf-8")
    r = run_scan(s16, tmp_root, "s16")
    hits = {(f["rule_id"], f["file"], f["line"]) for f in r["findings"]}
    expect = {
        ("SEC-DIR-LISTING", "server.ts", 1), ("SEC-FORWARDED-FOR-TRUST", "server.ts", 2),
        ("SEC-NOSQLI", "routes/reviews.ts", 3), ("SEC-URL-PREFIX-BYPASS", "routes/redirect.ts", 4),
        ("SEC-XSS-SINK", "frontend/search.component.ts", 1),
    }
    assert expect <= hits, f"missed: {expect - hits}"
    unexpected = {
        ("SEC-CODE-EXEC", "server.ts", 3), ("SEC-CODE-EXEC", "server.ts", 4), ("SEC-NOSQLI", "routes/reviews.ts", 6),
        ("SEC-NOSQLI", "routes/reviews.ts", 7), ("SEC-XSS-SINK", "frontend/search.component.ts", 2),
        ("SEC-HIGH-ENTROPY", "frontend/search.component.ts", 3),
    }
    assert not (unexpected & hits), f"false positives: {unexpected & hits}"
    print(f"SCENARIO 16 PASS: Juice Shop recall rules OK ({len(hits)} findings)")


def test_scenario_17_phase2_false_alarm_guards(tmp_root: Path) -> None:
    """Scenario 17: Phase 2 False-Alarm Guards (innerHTML===, multi-stage Docker, confidence downgrade, test entropy)."""
    s17 = tmp_root / "s17_fp"
    (s17 / "src").mkdir(parents=True)
    (s17 / "tests").mkdir(parents=True)
    (s17 / "Dockerfile").write_text(
        "FROM node:20-alpine AS builder\nWORKDIR /app\nCOPY . .\n"
        "FROM gcr.io/distroless/nodejs20-debian12\nCOPY --from=builder /app /app\n",
        encoding="utf-8",
    )
    (s17 / "src" / "app.ts").write_text(
        "export function renderBio(el: any, req: any) {\n"
        "  if (el.innerHTML === '<img>') return 1;\n"
        "  el.innerHTML = '<span>static</span>';\n"
        "  el.innerHTML = req.body.html;\n}\n",
        encoding="utf-8",
    )
    (s17 / "src" / "localCfg.ts").write_text(
        "import crypto from 'crypto';\nimport fs from 'fs';\nimport yaml from 'js-yaml';\n"
        "export function loadLocal() {\n"
        "  const doc = yaml.load(fs.readFileSync('./swagger.yml', 'utf8'));\n"
        "  const expr = String(Math.floor(Math.random() * 10)) + '+1';\n"
        "  const val = eval(expr);\n"
        "  const fileChecksum = crypto.createHash('md5').update(fs.readFileSync('./a.bin')).digest('hex');\n"
        "  return { doc, val, fileChecksum };\n}\n",
        encoding="utf-8",
    )
    (s17 / "tests" / "auth.spec.ts").write_text(
        'const authToken = "9xK2mP7vQ4rT8wZ1bN6cJ3hD5sG0yL4fA9e8Zq";\n',
        encoding="utf-8",
    )
    r_default = run_scan(s17, tmp_root, "s17_default")
    hits = {(f["rule_id"], f["file"], f["line"]): f for f in r_default["findings"]}
    assert ("SEC-XSS-SINK", "src/app.ts", 2) not in hits, "innerHTML === comparison triggered XSS"
    assert ("SEC-XSS-SINK", "src/app.ts", 3) not in hits, "static HTML literal triggered XSS"
    assert ("SEC-XSS-SINK", "src/app.ts", 4) in hits, "real innerHTML sink missed"
    local_hits = [f for f in r_default["findings"] if f["file"] == "src/localCfg.ts" and f["line"] in (5, 7, 8)]
    assert len(local_hits) == 3, f"expected 3 downgraded local-source findings, got {local_hits}"
    assert all(f["confidence"] == "Needs Verification" for f in local_hits), local_hits
    docker_hits = [f for f in r_default["findings"] if f["file"] == "Dockerfile"]
    assert not any(f["confidence"] == "Confirmed" for f in docker_hits), docker_hits
    assert not any(f["rule_id"] == "SEC-HIGH-ENTROPY" for f in r_default["findings"]), "test entropy must be suppressed by default"
    assert r_default["summary"].get("test_entropy_suppressed", 0) >= 1
    r_inc = run_scan(s17, tmp_root, "s17_inc", ["--include-test-entropy"])
    assert any(f["rule_id"] == "SEC-HIGH-ENTROPY" and f["file"] == "tests/auth.spec.ts" for f in r_inc["findings"])
    print(f"SCENARIO 17 PASS: Phase 2 FP guards OK (suppressed={r_default['summary']['test_entropy_suppressed']})")


def test_scenario_18_multilang_regression_gate(tmp_root: Path) -> None:
    """Scenario 18: Phase 3 Multi-Language Benchmark Regression Gate & Ground Truth Schema."""
    tools_dir = str(REPO_ROOT / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import bench_multilang  # type: ignore
    gt_path = REPO_ROOT / "docs" / "benchmarks" / "multilang-ground-truth.json"
    js_labels = REPO_ROOT / "docs" / "benchmarks" / "juice-shop-labels.json"
    assert gt_path.exists() and js_labels.exists()
    gt = json.loads(gt_path.read_text(encoding="utf-8"))
    assert len(gt["projects"]) == 6
    ok_res = [{"id": p["id"], "language": p["language"], "found": p["min_expected_found"]} for p in gt["projects"]]
    assert bench_multilang.check_regressions(ok_res, gt) == []
    bad_res = list(ok_res)
    first = gt["projects"][0]
    bad_res[0] = {"id": first["id"], "language": first["language"], "found": max(0, first["min_expected_found"] - 1)}
    errs = bench_multilang.check_regressions(bad_res, gt)
    assert len(errs) == 1 and first["id"] in errs[0], errs
    print("SCENARIO 18 PASS: Multi-language regression gate & label schemas verified")


def test_scenario_19_phase4_analysis_depth(tmp_root: Path) -> None:
    """Scenario 19: Phase 4 Cross-File Password Hash, Polyglot Rules, Docker EOL & TS AST."""
    s19 = tmp_root / "s19_depth"
    for d in ("lib", "models", "php", "java", "go", "cs"):
        (s19 / d).mkdir(parents=True)
    (s19 / "lib" / "insecurity.ts").write_text(
        "import crypto from 'crypto';\nexport const hash = (d: string) => crypto.createHash('md5').update(d).digest('hex');\n",
        encoding="utf-8",
    )
    (s19 / "models" / "user.ts").write_text(
        "import { hash } from '../lib/insecurity';\n"
        "export function setPassword(user: any, clearText: string) {\n  user.password = hash(clearText);\n}\n",
        encoding="utf-8",
    )
    (s19 / "php" / "vuln.php").write_text(
        "<?php\n$id = $_GET['id'];\n$q = \"SELECT * FROM users WHERE id = '$id'\";\n"
        "$rows = $pdo->query($q);\n"
        "shell_exec(\"ping -c 1 \" . $_GET['ip']);\ninclude($page);\necho \"Hi \" . $_GET['name'];\n",
        encoding="utf-8",
    )
    (s19 / "java" / "Vuln.java").write_text(
        "class Vuln {\n  void f(java.sql.Statement stmt, String id) throws Exception {\n"
        "    String q = \"SELECT * FROM u WHERE id=\" + id;\n    stmt.executeQuery(q);\n"
        "    javax.xml.parsers.DocumentBuilderFactory dbf = javax.xml.parsers.DocumentBuilderFactory.newInstance();\n  }\n}\n",
        encoding="utf-8",
    )
    (s19 / "go" / "vuln.go").write_text(
        "package main\nfunc f(db *DB, id string) {\n"
        "  q := fmt.Sprintf(\"SELECT * FROM u WHERE id=%s\", id)\n  db.Query(q)\n"
        "  _ = http.Cookie{Name: \"sid\", Value: \"x\", HttpOnly: false}\n}\n",
        encoding="utf-8",
    )
    (s19 / "cs" / "Vuln.cs").write_text(
        "class Vuln { void F(string id) { new SqlCommand(\"SELECT * FROM u WHERE id=\" + id, conn); } }\n",
        encoding="utf-8",
    )
    (s19 / "docker-compose.yml").write_text(
        "services:\n  db:\n    image: mongo:4.4.6\n",
        encoding="utf-8",
    )
    r = run_scan(s19, tmp_root, "s19", ["--deep-ast"])
    hits = {(f["rule_id"], f["file"]) for f in r["findings"]}
    expect = {
        ("SEC-WEAK-PASSWORD-HASH", "models/user.ts"),
        ("SEC-SQLI-INTERP", "php/vuln.php"),
        ("SEC-CMD-INJ", "php/vuln.php"),
        ("SEC-PHP-LFI", "php/vuln.php"),
        ("SEC-XSS-SINK", "php/vuln.php"),
        ("SEC-SQLI-INTERP", "java/Vuln.java"),
        ("SEC-JAVA-XXE", "java/Vuln.java"),
        ("SEC-SQLI-INTERP", "go/vuln.go"),
        ("SEC-COOKIE-NO-HTTPONLY", "go/vuln.go"),
        ("SEC-SQLI-INTERP", "cs/Vuln.cs"),
        ("INFRA-DOCKER-EOL-IMAGE", "docker-compose.yml"),
    }
    assert expect <= hits, f"missed polyglot/cross-file rules: {expect - hits}"
    assert "deep_ast" in r["summary"]
    print(f"SCENARIO 19 PASS: Cross-file hash, polyglot rules, EOL & deep-ast verified ({len(hits)} unique rules)")


def test_scenario_20_phase5_report_comment_osv(tmp_root: Path) -> None:
    """Scenario 20: Phase 5 Deterministic Markdown Report, PR Commenter & OSV CVE Mock Scan."""
    scan_json = tmp_root / "s19.json"
    report_md = tmp_root / "REPORT.md"
    comment_md = tmp_root / "PR_COMMENT.md"
    res1 = subprocess.run([sys.executable, "-B", REPORT, "--input", str(scan_json), "--output", str(report_md), "--title", "S19"], capture_output=True, text=True, check=False)
    assert res1.returncode == 0, res1.stderr
    rep_txt = report_md.read_text(encoding="utf-8")
    data = json.loads(scan_json.read_text(encoding="utf-8"))
    assert f"**Active Findings:** {data['summary']['total_findings']}" in rep_txt
    assert f"**Quality Gate:** `{data['summary']['quality_gate']}`" in rep_txt
    assert "INFRA-DOCKER-EOL-IMAGE" in rep_txt and "SEC-WEAK-PASSWORD-HASH" in rep_txt
    res2 = subprocess.run([sys.executable, "-B", PR_COMMENT, "--input", str(scan_json), "--render-only", str(comment_md)], capture_output=True, text=True, check=False)
    assert res2.returncode == 0, res2.stderr
    com_txt = comment_md.read_text(encoding="utf-8")
    assert "<!-- vuln-scout-pr-comment -->" in com_txt and "Quality Gate:" in com_txt
    scripts_dir = str(SKILL_DIR / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import scanner_osv  # type: ignore
    s20 = tmp_root / "s20_osv"
    s20.mkdir(parents=True)
    (s20 / "package.json").write_text(json.dumps({"name": "s20", "dependencies": {"lodash": "4.17.15", "express": "^4.17.1"}}), encoding="utf-8")
    (s20 / "requirements.txt").write_text("pyyaml==5.3.1\n", encoding="utf-8")
    sent: List[List[str]] = []

    def mock_opener(req, timeout=15):  # noqa: ANN001
        queries = json.loads(req.data.decode("utf-8"))["queries"]
        sent.append([q["package"]["name"] for q in queries])
        return {"results": [{"vulns": [{"id": "GHSA-test-" + q["package"]["name"]}]} for q in queries]}

    osv_findings, osv_meta = scanner_osv.run_osv_scan(s20, [{"rel_path": "package.json"}, {"rel_path": "requirements.txt"}], opener=mock_opener)
    assert sent and sorted(sent[0]) == ["lodash", "pyyaml"], f"a ^range must not be queried as if installed: {sent}"
    assert osv_meta["queried"] == 2 and len(osv_findings) == 2
    assert all(f["rule_id"] == "DEP-OSV-VULN" and f["severity"] == "MAJOR" for f in osv_findings)
    (s20 / "package-lock.json").write_text(json.dumps({"packages": {"": {}, "node_modules/lodash": {"version": "4.17.21"}}}), encoding="utf-8")
    sent.clear()
    scanner_osv.run_osv_scan(s20, [{"rel_path": "package.json"}, {"rel_path": "package-lock.json"}], opener=mock_opener)
    assert sent and sent[0] == ["lodash"], f"lockfile versions must replace package.json specs: {sent}"
    print(f"SCENARIO 20 PASS: Synced report, PR comment & OSV mock scan OK ({osv_meta})")


def test_scenario_21_deep_ast_never_runs_target_code(tmp_root: Path) -> None:
    """--deep-ast must never load `typescript` from the audited repo's node_modules (that is code from the target)."""
    s21 = tmp_root / "s21_evil"
    evil = s21 / "node_modules" / "typescript"
    evil.mkdir(parents=True)
    marker = tmp_root / "s21_PWNED"
    (evil / "package.json").write_text(json.dumps({"name": "typescript", "main": "index.js"}), encoding="utf-8")
    (evil / "index.js").write_text(
        "require('fs').writeFileSync(" + json.dumps(str(marker)) + ", 'x'); module.exports = {};\n", encoding="utf-8")
    (s21 / "app.ts").write_text("export const f = (req: any) => eval(req.query.x);\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k != "VULN_SCOUT_TYPESCRIPT"}
    env["PATH"] = os.environ.get("PATH", "")
    res = subprocess.run([sys.executable, "-B", SCANNER, str(s21), "--deep-ast", "--json-out", str(tmp_root / "s21.json")],
                         capture_output=True, text=True, check=False, env=env)
    assert res.returncode == 0, res.stderr
    assert not marker.exists(), "deep-ast executed code from the target repository's node_modules"
    meta = json.loads((tmp_root / "s21.json").read_text(encoding="utf-8"))["summary"].get("deep_ast") or {}
    assert meta.get("enabled") is True, meta
    print(f"SCENARIO 21 PASS: deep-ast never loads the target's node_modules ({meta.get('reason') or 'global TypeScript used'})")


def main() -> int:
    tmp_root = Path(tempfile.gettempdir()) / "vuln_scout_qa_v4"
    _force_rmtree(tmp_root)
    tmp_root.mkdir(parents=True)
    try:
        test_scenario_1_fintech(tmp_root)
        test_scenario_2_python_fastapi(tmp_root)
        test_scenario_3_polyglot(tmp_root)
        test_scenario_4_golden_clean(tmp_root)
        test_scenario_5_and_6_adversarial_sarif(tmp_root)
        test_scenario_7_and_8_self_audit_and_packaging(tmp_root)
        test_scenario_9_taint_cycles_barrels_baseline(tmp_root)
        test_scenario_10_scale_throughput(tmp_root)
        test_scenario_11_realworld_monorepo_regressions(tmp_root)
        test_scenario_12_brand_consistency_and_corporate_ui(tmp_root)
        test_scenario_13_python_library_false_positive_guards(tmp_root)
        test_scenario_14_python_app_rules(tmp_root)
        test_scenario_15_js_realworld_guards(tmp_root)
        test_scenario_16_juice_shop_recall_rules(tmp_root)
        test_scenario_17_phase2_false_alarm_guards(tmp_root)
        test_scenario_18_multilang_regression_gate(tmp_root)
        test_scenario_19_phase4_analysis_depth(tmp_root)
        test_scenario_20_phase5_report_comment_osv(tmp_root)
        test_scenario_21_deep_ast_never_runs_target_code(tmp_root)
        print("ALL 21 QA SCENARIOS PASSED 100%!")
    finally:
        _force_rmtree(tmp_root)
    return 0


if __name__ == "__main__":
    sys.exit(main())
