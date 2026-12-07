#!/usr/bin/env python3
"""Validate audit findings/coverage ledger and export OASIS SARIF 2.1.0."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VALID_SEVERITIES = {"BLOCKER", "CRITICAL", "MAJOR", "MINOR", "INFO"}
VALID_CATEGORIES = {"SECURITY", "BUG", "DEAD_CODE", "CODE_SMELL"}
VALID_VERDICTS = {"confirmed", "needs_verification", "rejected_fp"}

SARIF_LEVEL_MAP = {
    "BLOCKER": "error",
    "CRITICAL": "error",
    "MAJOR": "warning",
    "MINOR": "note",
    "INFO": "note",
}


def _infer_verdict(finding: Dict[str, Any]) -> str:
    v = finding.get("verdict")
    if v:
        return str(v)
    conf = str(finding.get("confidence", "")).lower()
    return "needs_verification" if "verification" in conf else "confirmed"


def _validate_single_finding(
    finding: Dict[str, Any], idx: int, repo_root: Optional[Path]
) -> Tuple[Optional[str], bool]:
    """Validate one finding record; return (error_msg, is_active)."""
    sev = finding.get("severity")
    cat = finding.get("category")
    rule_id = str(finding.get("rule_id") or "").strip()
    msg = str(finding.get("message") or "").strip()
    file_rel = str(finding.get("file") or "").strip()
    line = finding.get("line", 1)
    verdict = _infer_verdict(finding)

    if sev not in VALID_SEVERITIES:
        return f"Finding[{idx}] invalid severity: {sev!r}", False
    if cat not in VALID_CATEGORIES:
        return f"Finding[{idx}] invalid category: {cat!r}", False
    if not rule_id or not msg or not file_rel:
        return f"Finding[{idx}] missing rule_id, message, or file", False
    if verdict not in VALID_VERDICTS:
        return f"Finding[{idx}] invalid verdict: {verdict!r}", False
    if not isinstance(line, int) or line < 1:
        return f"Finding[{idx}] invalid line number: {line!r}", False

    if repo_root is not None and verdict != "rejected_fp":
        target_file = (repo_root / file_rel).resolve()
        try:
            target_file.relative_to(repo_root.resolve())
        except ValueError:
            return f"Finding[{idx}] path escapes repo_root: {file_rel}", False
        if not target_file.is_file():
            return f"Finding[{idx}] references nonexistent file: {file_rel}", False
        line_count = max(1, len(target_file.read_text(encoding="utf-8", errors="replace").splitlines()))
        if line > line_count:
            return f"Finding[{idx}] line {line} exceeds {file_rel} length ({line_count})", False

    return None, verdict != "rejected_fp"


def validate_audit_data(
    data: Dict[str, Any], repo_root: Optional[Path] = None, strict_coverage: bool = False
) -> Tuple[List[str], Dict[str, Any]]:
    """Validate audit schema, file:line integrity, and coverage ledger."""
    errors: List[str] = []
    if not isinstance(data.get("summary"), dict):
        errors.append("Missing or invalid 'summary' object")

    combined = list(data.get("findings") or []) + list(data.get("semantic_findings") or [])
    active: List[Dict[str, Any]] = []
    rejected_count = 0
    for idx, f in enumerate(combined):
        err, is_active = _validate_single_finding(f, idx, repo_root)
        if err:
            errors.append(err)
        elif is_active:
            active.append(f)
        else:
            rejected_count += 1

    ledger = data.get("coverage_ledger") or []
    reviewed = sum(1 for u in ledger if u.get("review_status") == "reviewed")
    high_pending = [u["unit_id"] for u in ledger if u.get("risk_tier") == "HIGH" and u.get("review_status") != "reviewed"]
    if strict_coverage and high_pending:
        errors.append(f"Strict coverage failed; unreviewed HIGH-risk units: {', '.join(high_pending)}")

    stats = {
        "active_findings": len(active),
        "rejected_fp": rejected_count,
        "ledger_units": len(ledger),
        "ledger_reviewed": reviewed,
        "high_risk_pending": len(high_pending),
    }
    return errors, stats


def build_sarif(data: Dict[str, Any]) -> Dict[str, Any]:
    """Convert active findings into OASIS SARIF 2.1.0 format."""
    combined = list(data.get("findings") or []) + list(data.get("semantic_findings") or [])
    active = [f for f in combined if _infer_verdict(f) != "rejected_fp"]

    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for f in active:
        rid = str(f["rule_id"])
        if rid not in rules_map:
            tags = [f["category"]]
            if f.get("cwe"):
                tags.append(f["cwe"])
            if f.get("owasp"):
                tags.append(f["owasp"])
            rules_map[rid] = {
                "id": rid,
                "shortDescription": {"text": f["message"][:140]},
                "help": {"text": f.get("remediation") or f["message"]},
                "properties": {"tags": tags},
            }
        results.append({
            "ruleId": rid,
            "level": SARIF_LEVEL_MAP.get(f["severity"], "warning"),
            "message": {"text": f["message"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f["file"]).replace("\\", "/"), "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": int(f.get("line") or 1)},
                }
            }],
            "properties": {
                "sonarSeverity": f["severity"],
                "category": f["category"],
                "verdict": _infer_verdict(f),
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "sonar-audit",
                    "version": "2.0.0",
                    "informationUri": "https://github.com/Emirhanoks/vuln-scout-skill",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate sonar-audit JSON and export OASIS SARIF 2.1.0")
    parser.add_argument("--input", required=True, help="Path to audit JSON file")
    parser.add_argument("--repo-root", help="Optional repository root to verify every file:line claim")
    parser.add_argument("--sarif-out", help="Optional path to write SARIF 2.1.0 output")
    parser.add_argument("--strict-coverage", action="store_true", help="Fail if HIGH-risk ledger units remain unreviewed")
    args = parser.parse_args()

    in_path = Path(args.input)
    if not in_path.is_file():
        print(f"Error: input JSON not found: {in_path}", file=sys.stderr)
        return 1

    data = json.loads(in_path.read_text(encoding="utf-8"))
    repo_root = Path(args.repo_root) if args.repo_root else None
    errors, stats = validate_audit_data(data, repo_root=repo_root, strict_coverage=args.strict_coverage)
    if errors:
        for e in errors:
            print(f"VALIDATION ERROR: {e}", file=sys.stderr)
        return 1

    if args.sarif_out:
        sarif = build_sarif(data)
        Path(args.sarif_out).write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"Validation passed: {json.dumps(stats)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
