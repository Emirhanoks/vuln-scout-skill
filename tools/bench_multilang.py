#!/usr/bin/env python3
"""Multi-language benchmark runner and regression gate across 6 deliberately vulnerable repos."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
SCANNER = REPO_ROOT / "skills" / "vuln-scout" / "scripts" / "vuln_scout_scanner.py"
GT_FILE = REPO_ROOT / "docs" / "benchmarks" / "multilang-ground-truth.json"
sys.path.insert(0, str(REPO_ROOT / "tools"))
from bench_juice_shop import ground_truth as js_ground_truth  # noqa: E402


def _scan_dir(repo_dir: Path) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "scan.json"
        subprocess.run([sys.executable, "-B", str(SCANNER), str(repo_dir), "--json-out", str(out), "--max-findings", "5000"], check=True, capture_output=True)
        return json.loads(out.read_text(encoding="utf-8"))


def _eval_juice_shop(repo_dir: Path, data: Dict[str, Any]) -> Dict[str, Any]:
    sec = [f for f in data["findings"] if f["category"] == "SECURITY" or str(f["rule_id"]).startswith(("CI-", "INFRA"))]
    by_ch: Dict[str, List[str]] = defaultdict(list)
    for rel, ln, challenges in js_ground_truth(repo_dir):
        rules = [str(f["rule_id"]) for f in sec if f["file"] == rel and abs(int(f["line"]) - ln) <= 2]
        for ch in challenges:
            by_ch[ch].extend(rules)
    found = sum(1 for rules in by_ch.values() if rules)
    total = len(by_ch)
    return {"found": found, "total": total, "recall_pct": round(found / max(1, total) * 100, 1), "sec_leads": len(sec), "time_sec": data["scan_duration_sec"]}


def _eval_targets(proj: Dict[str, Any], data: Dict[str, Any]) -> Dict[str, Any]:
    sec = [f for f in data["findings"] if f["category"] == "SECURITY" or str(f["rule_id"]).startswith(("CI-", "INFRA"))]
    targets = proj["targets"]
    found = 0
    for tgt in targets:
        win = int(tgt.get("window", 4))
        if any(f["file"] == tgt["file"] and abs(int(f["line"]) - int(tgt["line"])) <= win for f in sec):
            found += 1
    total = len(targets)
    return {"found": found, "total": total, "recall_pct": round(found / max(1, total) * 100, 1), "sec_leads": len(sec), "time_sec": data["scan_duration_sec"]}


def check_regressions(results: List[Dict[str, Any]], gt: Dict[str, Any]) -> List[str]:
    """Compare measured counts against min_expected_found baselines and return error messages."""
    expected = {p["id"]: int(p["min_expected_found"]) for p in gt["projects"]}
    errors: List[str] = []
    for row in results:
        min_req = expected.get(row["id"], 0)
        if row["found"] < min_req:
            errors.append(f"REGRESSION in {row['id']} ({row['language']}): found {row['found']} < baseline {min_req}")
    return errors


def _format_markdown(results: List[Dict[str, Any]]) -> str:
    lines = [
        "| Project | Language | Found | Total | Recall | Security Leads | Time |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in results:
        lines.append(f"| {r['id']} | {r['language']} | {r['found']} | {r['total']} | {r['recall_pct']}% | {r['sec_leads']} | {r['time_sec']}s |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run multi-language benchmark & regression suite")
    parser.add_argument("bench_dir", nargs="?", default="bench", help="Directory containing cloned benchmark repos")
    parser.add_argument("--check-regression", action="store_true", help="Exit 1 if any language drops below baseline")
    parser.add_argument("--summary-out", default="", help="Optional Markdown summary output file path")
    args = parser.parse_args()

    bench_dir = Path(args.bench_dir).resolve()
    gt = json.loads(GT_FILE.read_text(encoding="utf-8"))
    results: List[Dict[str, Any]] = []
    for proj in gt["projects"]:
        repo_dir = bench_dir / proj["id"]
        if not repo_dir.is_dir():
            print(f"Skipping missing repo: {repo_dir}", file=sys.stderr)
            continue
        data = _scan_dir(repo_dir)
        metrics = _eval_juice_shop(repo_dir, data) if proj["answer_key_source"] == "maintainer_markers" else _eval_targets(proj, data)
        results.append({"id": proj["id"], "language": proj["language"], **metrics})

    md = _format_markdown(results)
    print(md)
    if args.summary_out:
        Path(args.summary_out).write_text("## Multi-Language Benchmark\n\n" + md, encoding="utf-8")

    if args.check_regression:
        errs = check_regressions(results, gt)
        if errs:
            for e in errs:
                print(e, file=sys.stderr)
            return 1
        if len(results) < len(gt["projects"]):
            print(f"Warning: only {len(results)}/{len(gt['projects'])} benchmark repos were present.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
