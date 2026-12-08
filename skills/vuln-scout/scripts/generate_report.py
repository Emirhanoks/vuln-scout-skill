#!/usr/bin/env python3
"""Generate a deterministic Markdown report from synced Vuln Scout JSON so counts/grades match the dashboard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List


def _is_active(f: Dict[str, Any]) -> bool:
    return str(f.get("verdict") or "").lower() != "rejected_fp"


def _labels(is_tr: bool) -> Dict[str, str]:
    if is_tr:
        return {
            "h_exec": "1. Yönetici Özeti ve Kalite Karnesi", "h_tests": "2. Otomatik Testler ve Araç Çalıştırma",
            "h_sec": "3. Güvenlik Açıkları ve Kritik Hatalar", "h_dead": "4. Gereksiz ve Ölü Kod Envanteri",
            "h_arch": "5. Kopya Kod, Karmaşıklık ve Döngüler", "h_road": "6. Daha Neler Geliştirilebilir? (Yol Haritası)",
            "dim": "Boyut", "grade": "Not", "none": "_Kayıt bulunamadı._",
            "quick": "Hızlı Kazanımlar", "mid": "Orta Vadeli İyileştirmeler", "strat": "Stratejik Mimari Adımlar",
        }
    return {
        "h_exec": "1. Executive Scorecard", "h_tests": "2. Automated Checks & Test Execution",
        "h_sec": "3. Security Vulnerabilities & Reliability Bugs", "h_dead": "4. Dead Code Inventory",
        "h_arch": "5. Duplication, Complexity & Circular Dependencies", "h_road": "6. What Else Can Be Improved? (Roadmap)",
        "dim": "Dimension", "grade": "Grade", "none": "_No entries found._",
        "quick": "Quick Wins", "mid": "Mid-Term Refactors", "strat": "Strategic Improvements",
    }


def _append_findings_section(lines: List[str], active: List[Dict[str, Any]], lbl: Dict[str, str]) -> None:
    sec_bugs = [f for f in active if f.get("category") in {"SECURITY", "BUG"}]
    lines.extend(["", f"## {lbl['h_sec']} ({len(sec_bugs)})", ""])
    if not sec_bugs:
        lines.append(lbl["none"])
    else:
        for f in sec_bugs[:60]:
            cwe = f" ({f['cwe']})" if f.get("cwe") else ""
            verdict = f.get("verdict") or f.get("confidence") or "confirmed"
            lines.append(f"- **[{f['severity']} | {verdict}] `{f['rule_id']}`{cwe}** `{f['file']}:{f['line']}` — {f['message']}")
            if f.get("remediation"):
                lines.append(f"  - Fix: {f['remediation']}")

    dead = [f for f in active if f.get("category") == "DEAD_CODE"]
    lines.extend(["", f"## {lbl['h_dead']} ({len(dead)})", ""])
    if not dead:
        lines.append(lbl["none"])
    else:
        for f in dead[:30]:
            lines.append(f"- **`{f['rule_id']}`** `{f['file']}:{f['line']}` — {f['message']}")


def _format_roadmap_item(it: Any) -> str:
    if not isinstance(it, dict):
        return f"- {it}"
    detail = f": {it.get('detail')}" if it.get("detail") else ""
    imp = f" *(Impact: {it['impact']})*" if it.get("impact") else ""
    return f"- **{it.get('title', '')}**{detail}{imp}"


def _append_roadmap_section(lines: List[str], roadmap: Dict[str, Any], lbl: Dict[str, str]) -> None:
    lines.extend(["", f"## {lbl['h_road']}", ""])
    tiers = ((lbl["quick"], roadmap.get("quick_wins")), (lbl["mid"], roadmap.get("mid_term")), (lbl["strat"], roadmap.get("strategic")))
    any_row = False
    for heading, items in tiers:
        if not items:
            continue
        any_row = True
        lines.append(f"### {heading}")
        lines.extend(_format_roadmap_item(it) for it in items)
        lines.append("")
    if not any_row:
        lines.append(lbl["none"])


def _append_scorecard_and_tests(lines: List[str], data: Dict[str, Any], s: Dict[str, Any], lbl: Dict[str, str]) -> None:
    r = data.get("ratings") or s.get("ratings") or {}
    lines.extend(["", f"## {lbl['h_exec']}", "", f"| {lbl['dim']} | {lbl['grade']} |", "| :--- | :---: |"])
    for key, name in (("security", "Security"), ("reliability", "Reliability"), ("maintainability", "Maintainability"), ("cleanliness", "Cleanliness"), ("test_health", "Test Health")):
        if r.get(key):
            lines.append(f"| {name} | **{r[key]}** |")
    sev = s.get("severity_counts") or {}
    lines.extend(["", " | ".join(f"**{k}:** {sev.get(k, 0)}" for k in ("BLOCKER", "CRITICAL", "MAJOR", "MINOR", "INFO"))])

    tests = data.get("test_execution") or []
    lines.extend(["", f"## {lbl['h_tests']}", ""])
    if not tests:
        lines.append(lbl["none"])
        return
    lines.extend(["| Check | Command | Status | Summary |", "| :--- | :--- | :--- | :--- |"])
    for t in tests:
        lines.append(f"| {t.get('check', '')} | `{t.get('command', '')}` | {t.get('status', '')} | {t.get('summary', '')} |")


def render_markdown_report(data: Dict[str, Any], title: str = "") -> str:
    """Render deterministic Markdown report sharing the exact JSON source as generate_dashboard.py."""
    lbl = _labels(str(data.get("language", "")).lower().startswith("tr"))
    s = data.get("summary") or {}
    combined = list(data.get("semantic_findings") or []) + list(data.get("findings") or [])
    active = [f for f in combined if _is_active(f)]
    report_title = title or f"Vuln Scout Report — {data.get('project_name', 'Project')}"
    fws = ", ".join(data.get("frameworks") or []) or "Generic"

    lines = [
        f"# {report_title}", "",
        f"**Quality Gate:** `{s.get('quality_gate', 'WARN')}` | **Files:** {s.get('files_scanned', 0)} | "
        f"**Code LOC:** {s.get('code_loc', 0)} | **Duplication:** {s.get('duplication_pct', 0)}% | "
        f"**SQALE Debt:** {s.get('sqale_debt_minutes', 0)}m ({s.get('sqale_debt_ratio_pct', 0)}%)",
        f"**Stack:** {fws} | **Active Findings:** {s.get('total_findings', len(active))} | "
        f"**Rejected FPs:** {s.get('false_positives_filtered', 0)} | **Cycles:** {s.get('circular_dependencies', 0)}",
    ]
    if data.get("executive_summary"):
        lines.extend(["", f"> {data['executive_summary']}"])

    _append_scorecard_and_tests(lines, data, s, lbl)
    _append_findings_section(lines, active, lbl)
    cycles = data.get("architecture_cycles") or []
    dups = data.get("duplication_blocks") or []
    lines.extend(["", f"## {lbl['h_arch']}", "", f"- **Circular Dependencies (Tarjan SCC):** {len(cycles)}", f"- **CPD Duplication Blocks:** {len(dups)}"])
    lines.extend(f"  - `{c.get('chain', '')}`" for c in cycles[:10])
    _append_roadmap_section(lines, data.get("roadmap") or {}, lbl)
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic Markdown report from Vuln Scout JSON")
    parser.add_argument("--input", required=True, help="Path to audit or enriched JSON file")
    parser.add_argument("--output", default="VULN_SCOUT_REPORT.md", help="Output Markdown file path")
    parser.add_argument("--title", default="", help="Optional report title override")
    args = parser.parse_args()

    in_path = Path(args.input)
    if not in_path.is_file():
        print(f"Error: input JSON not found: {in_path}", file=sys.stderr)
        return 1
    data = json.loads(in_path.read_text(encoding="utf-8"))
    Path(args.output).write_text(render_markdown_report(data, args.title), encoding="utf-8")
    print(f"Markdown report written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
