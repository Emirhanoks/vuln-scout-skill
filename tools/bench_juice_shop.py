#!/usr/bin/env python3
"""Measure Vuln Scout recall & precision against OWASP Juice Shop markers and labels.

Usage:
    python tools/bench_juice_shop.py /path/to/juice-shop
    python tools/bench_juice_shop.py /path/to/juice-shop --enriched /path/to/enriched.json
    python tools/bench_juice_shop.py /path/to/juice-shop --prepare-blind /tmp/juice-shop-blind
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
SCANNER = REPO_ROOT / "skills" / "vuln-scout" / "scripts" / "vuln_scout_scanner.py"
LABELS_FILE = REPO_ROOT / "docs" / "benchmarks" / "juice-shop-labels.json"
sys.path.insert(0, str(REPO_ROOT / "skills" / "vuln-scout" / "scripts"))
from scanner_config import is_test_path  # noqa: E402

MARKER_RE = re.compile(r"vuln-code-snippet vuln-line (.*)")
BLIND_STRIP_RE = re.compile(r"\s*(?://|#)\s*vuln-code-snippet[^\n]*")
SKIP_PREFIXES = ("node_modules/", "data/static/codefixes/", "lib/codingChallenges.ts")
BLIND_SKIP_DIRS = {".git", "node_modules", ".angular", "dist", "build"}


def ground_truth(root: Path) -> List[Tuple[str, int, List[str]]]:
    """Vulnerable lines the Juice Shop maintainers marked in the application source."""
    truth: List[Tuple[str, int, List[str]]] = []
    for path in root.rglob("*"):
        rel = path.relative_to(root).as_posix()
        if path.suffix not in {".ts", ".js", ".yml"} or rel.startswith(SKIP_PREFIXES) or not path.is_file():
            continue
        for ln, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            m = MARKER_RE.search(line)
            if m:
                truth.append((rel, ln, m.group(1).split()))
    return truth


def prepare_blind_copy(src: Path, dst: Path) -> int:
    """Create a blind copy of Juice Shop with vuln-code-snippet markers stripped in place (preserving line numbers)."""
    if dst.exists():
        shutil.rmtree(dst)

    def _ignore(cur: str, names: List[str]) -> Set[str]:
        rel = Path(cur).resolve().relative_to(src.resolve()).as_posix()
        ignored = {n for n in names if n in BLIND_SKIP_DIRS}
        if rel == "data/static" and "codefixes" in names:
            ignored.add("codefixes")
        return ignored

    shutil.copytree(src, dst, ignore=_ignore)
    stripped = 0
    for p in dst.rglob("*"):
        if not p.is_file() or p.suffix not in {".ts", ".tsx", ".js", ".jsx", ".yml", ".yaml"}:
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        if "vuln-code-snippet" in text:
            new_text, cnt = BLIND_STRIP_RE.subn("", text)
            if cnt:
                p.write_text(new_text, encoding="utf-8")
                stripped += cnt
    return stripped


def scan_deterministic(root: Path) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "scan.json"
        subprocess.run(
            [sys.executable, "-B", str(SCANNER), str(root), "--json-out", str(out), "--max-findings", "5000"],
            check=True,
            capture_output=True,
        )
        return json.loads(out.read_text(encoding="utf-8"))


def _is_sec_finding(f: Dict[str, Any]) -> bool:
    return f.get("category") == "SECURITY" or str(f.get("rule_id", "")).startswith(("CI-", "INFRA"))


def _effective_verdict(f: Dict[str, Any]) -> str:
    v = f.get("verdict")
    if v:
        return str(v)
    return "needs_verification" if "verification" in str(f.get("confidence", "")).lower() else "confirmed"


def _evaluate_precision(
    app_sec: List[Dict[str, Any]],
    labels: Dict[str, Dict[str, str]],
    matched_keys: Set[str],
) -> Dict[str, Any]:
    confirmed = [f for f in app_sec if _effective_verdict(f) == "confirmed"]
    needs_verif = [f for f in app_sec if _effective_verdict(f) == "needs_verification"]

    def _is_tp(f: Dict[str, Any]) -> Tuple[bool, bool]:
        key = f"{f['rule_id']}@{f['file']}:{f['line']}"
        lbl = labels.get(key)
        if lbl:
            return lbl["class"] != "not_exploitable", True
        if key in matched_keys or f.get("source") == "semantic":
            return True, True
        return False, False

    tp_all, unlabelled_all = 0, []
    for f in app_sec:
        ok, known = _is_tp(f)
        if ok:
            tp_all += 1
        elif not known:
            unlabelled_all.append(f"{f['rule_id']}@{f['file']}:{f['line']}")

    tp_conf, unlabelled_conf = 0, []
    for f in confirmed:
        ok, known = _is_tp(f)
        if ok:
            tp_conf += 1
        elif not known:
            unlabelled_conf.append(f"{f['rule_id']}@{f['file']}:{f['line']}")

    return {
        "app_sec_total": len(app_sec),
        "confirmed_total": len(confirmed),
        "needs_verification_total": len(needs_verif),
        "all_tp": tp_all,
        "all_precision_pct": round((tp_all / len(app_sec)) * 100, 1) if app_sec else 0.0,
        "confirmed_tp": tp_conf,
        "confirmed_precision_pct": round((tp_conf / len(confirmed)) * 100, 1) if confirmed else 0.0,
        "unlabelled": unlabelled_all,
        "unlabelled_confirmed": unlabelled_conf,
    }


def _write_json_summary(
    json_summary: str,
    by_challenge: Dict[str, List[str]],
    found: List[str],
    meta: Tuple[int, int, Dict[str, Any]],
) -> None:
    if not json_summary:
        return
    rejected_cnt, test_cnt, prec = meta
    out_obj = {
        "total_challenges": len(by_challenge),
        "found_count": len(found),
        "recall_pct": round(len(found) / max(1, len(by_challenge)) * 100, 1),
        "found_challenges": found,
        "missed_challenges": sorted(c for c in by_challenge if not by_challenge[c]),
        "rejected_fp_count": rejected_cnt,
        "test_sec_count": test_cnt,
        **prec,
    }
    Path(json_summary).write_text(json.dumps(out_obj, indent=2), encoding="utf-8")


def score_report(truth_root: Path, data: Dict[str, Any], window: int, json_summary: str = "") -> int:
    combined = list(data.get("findings") or []) + list(data.get("semantic_findings") or [])
    active_sec = [f for f in combined if _is_sec_finding(f) and _effective_verdict(f) != "rejected_fp"]
    rejected_sec = [f for f in combined if _is_sec_finding(f) and _effective_verdict(f) == "rejected_fp"]

    by_challenge: Dict[str, List[str]] = defaultdict(list)
    matched_keys: Set[str] = set()
    for rel, ln, challenges in ground_truth(truth_root):
        hits = [f for f in active_sec if f["file"] == rel and abs(int(f["line"]) - ln) <= window]
        matched_keys.update(f"{h['rule_id']}@{h['file']}:{h['line']}" for h in hits)
        for ch in challenges:
            by_challenge[ch].extend(str(h["rule_id"]) for h in hits)

    found = sorted(c for c, rules in by_challenge.items() if rules)
    labels = json.loads(LABELS_FILE.read_text(encoding="utf-8"))["labels"] if LABELS_FILE.is_file() else {}
    app_sec = [f for f in active_sec if not is_test_path(str(f["file"])) and not str(f["file"]).startswith("data/static/codefixes/")]
    test_sec = [f for f in active_sec if is_test_path(str(f["file"]))]
    prec = _evaluate_precision(app_sec, labels, matched_keys)

    print(f"Marked challenges: {len(by_challenge)}  Found: {len(found)} ({round(len(found) / max(1, len(by_challenge)) * 100, 1)}%)")
    print(
        f"App security precision: confirmed={prec['confirmed_tp']}/{prec['confirmed_total']} ({prec['confirmed_precision_pct']}%) | "
        f"all_active={prec['all_tp']}/{prec['app_sec_total']} ({prec['all_precision_pct']}%) | "
        f"needs_verification={prec['needs_verification_total']} | rejected_fp={len(rejected_sec)} | "
        f"test_sec={len(test_sec)} (suppressed_entropy={data.get('summary', {}).get('test_entropy_suppressed', 0)})"
    )
    if prec["unlabelled"]:
        print(f"Unlabelled app findings ({len(prec['unlabelled'])}): {', '.join(prec['unlabelled'][:10])}")
    for ch in sorted(by_challenge):
        rules = sorted(set(by_challenge[ch]))
        print(f"  {'found' if rules else 'missed':6}  {ch:40} {', '.join(rules)}")

    _write_json_summary(json_summary, by_challenge, found, (len(rejected_sec), len(test_sec), prec))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark Vuln Scout against OWASP Juice Shop")
    parser.add_argument("target", nargs="?", default="juice-shop", help="Path to ground-truth Juice Shop checkout")
    parser.add_argument("--prepare-blind", default="", help="Create a marker-stripped blind copy at destination path")
    parser.add_argument("--enriched", default="", help="Score an existing enriched/raw JSON instead of running deterministic scan")
    parser.add_argument("--window", type=int, default=0, help="Line match window (default: 2 for scan, 15 for --enriched)")
    parser.add_argument("--json-summary", default="", help="Write machine-readable benchmark summary JSON")
    args = parser.parse_args()

    root = Path(args.target).resolve()
    if args.prepare_blind:
        dst = Path(args.prepare_blind).resolve()
        cnt = prepare_blind_copy(root, dst)
        print(f"Prepared blind Juice Shop at {dst} (stripped {cnt} marker comments)")
        return 0

    if args.enriched:
        data = json.loads(Path(args.enriched).read_text(encoding="utf-8"))
        win = args.window or 15
    else:
        data = scan_deterministic(root)
        win = args.window or 2
    return score_report(root, data, win, json_summary=args.json_summary)


if __name__ == "__main__":
    raise SystemExit(main())
