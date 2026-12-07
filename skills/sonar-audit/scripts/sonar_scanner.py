#!/usr/bin/env python3
"""Zero-dependency deterministic static analysis orchestrator for sonar-audit."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scanner_config import (
    BRACE_LANGS,
    CODE_LANGS,
    EXT_TO_LANG,
    IGNORE_DIRS,
    LOCKFILES,
    MAX_FILE_BYTES,
    REMEDIATION_MINUTES,
    SEVERITY_RANK,
    is_test_path,
    make_finding,
)
from scanner_graph_cpd import analyze_cross_repo_dead_code, detect_cpd_duplication, get_git_churn
from scanner_multilang import analyze_brace_functions, scan_lines_sast_and_secrets
from scanner_python_ast import analyze_python_ast
from scanner_surface import build_surface_and_ledger

NPM_FRAMEWORK_MAP = {
    "next": "Next.js",
    "react": "React",
    "vue": "Vue.js",
    "@nestjs/core": "NestJS",
    "express": "Express",
    "fastify": "Fastify",
    "hono": "Hono",
    "@angular/core": "Angular",
    "svelte": "Svelte",
    "prisma": "Prisma",
    "drizzle-orm": "Drizzle ORM",
    "vitest": "Vitest",
    "jest": "Jest",
}

PY_FRAMEWORK_MAP = (
    ("fastapi", "FastAPI"),
    ("django", "Django"),
    ("flask", "Flask"),
    ("sqlalchemy", "SQLAlchemy"),
    ("pydantic", "Pydantic"),
    ("pytest", "pytest"),
)


def detect_language(path: Path) -> str:
    """Detect language from filename or extension."""
    name_low = path.name.lower()
    if name_low == "dockerfile" or name_low.startswith("dockerfile."):
        return "Dockerfile"
    return EXT_TO_LANG.get(path.suffix.lower(), "Other")


def _classify_c_style_line(s: str, lang: str, in_block: bool) -> Tuple[str, bool]:
    if in_block:
        return "comment", "*/" not in s
    if s.startswith("//") or (lang == "SQL" and s.startswith("--")):
        return "comment", False
    if s.startswith("/*"):
        return "comment", "*/" not in s[2:]
    return "code", False


def count_loc(lines: List[str], lang: str) -> Tuple[int, int, int]:
    """Count (code, comment, blank) lines."""
    code = comment = blank = 0
    in_block = False
    c_style = lang in BRACE_LANGS or lang == "SQL"
    hash_style = lang in {"Python", "YAML", "Shell", "Dockerfile", "PowerShell", "Ruby"}
    for raw in lines:
        s = raw.strip()
        if not s:
            blank += 1
        elif c_style:
            kind, in_block = _classify_c_style_line(s, lang, in_block)
            if kind == "comment":
                comment += 1
            else:
                code += 1
        elif hash_style and s.startswith("#"):
            comment += 1
        else:
            code += 1
    return code, comment, blank


def detect_frameworks(rel_files: List[str], contents: Dict[str, str]) -> List[str]:
    """Infer frameworks and CI tooling from manifests and config files."""
    detected: Set[str] = set()
    rel_set = set(rel_files)
    if "package.json" in contents:
        try:
            pkg = json.loads(contents["package.json"])
            deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
            detected.update(label for dep, label in NPM_FRAMEWORK_MAP.items() if dep in deps)
        except (ValueError, TypeError):
            detected.add("Node.js")
    for manifest in ("pyproject.toml", "requirements.txt"):
        if manifest in contents:
            txt = contents[manifest].lower()
            detected.update(label for key, label in PY_FRAMEWORK_MAP if key in txt)
    if "go.mod" in rel_set:
        detected.add("Go Modules")
    if "Cargo.toml" in rel_set:
        detected.add("Cargo/Rust")
    if any(f.endswith(".csproj") for f in rel_files):
        detected.add(".NET")
    if any(Path(f).name.lower().startswith("dockerfile") for f in rel_files):
        detected.add("Docker")
    if any(f.startswith(".github/workflows/") for f in rel_files):
        detected.add("GitHub Actions")
    return sorted(detected)


def _grade_security(sec: List[Dict[str, Any]]) -> str:
    sevs = {f["severity"] for f in sec}
    for sev, grade in (("BLOCKER", "E"), ("CRITICAL", "D"), ("MAJOR", "C"), ("MINOR", "B")):
        if sev in sevs:
            return grade
    return "A"


def _grade_reliability(bugs: List[Dict[str, Any]]) -> str:
    sevs = {f["severity"] for f in bugs}
    if "BLOCKER" in sevs:
        return "E"
    if "CRITICAL" in sevs:
        return "D"
    if len([f for f in bugs if f["severity"] == "MAJOR"]) >= 3:
        return "C"
    return "B" if bugs else "A"


def _grade_sqale(ratio: float) -> str:
    for limit, grade in ((5.0, "A"), (10.0, "B"), (20.0, "C"), (50.0, "D")):
        if ratio <= limit:
            return grade
    return "E"


def _grade_cleanliness(dead: List[Dict[str, Any]], dup_pct: float) -> str:
    score = len(dead) + dup_pct * 0.5
    for limit, grade in ((0.0, "A"), (5.0, "B"), (15.0, "C"), (30.0, "D")):
        if score <= limit:
            return grade
    return "E"


def compute_ratings_and_gate(findings: List[Dict[str, Any]], total_code_loc: int, dup_pct: float) -> Dict[str, Any]:
    """Compute official SQALE Maintainability debt, A-E ratings, and Quality Gate."""
    sec = [f for f in findings if f["category"] == "SECURITY"]
    bugs = [f for f in findings if f["category"] == "BUG"]
    dead = [f for f in findings if f["category"] == "DEAD_CODE"]
    smells = [f for f in findings if f["category"] == "CODE_SMELL"]

    sqale_minutes = sum(REMEDIATION_MINUTES.get(f["severity"], 10) for f in smells + dead)
    total_rem_minutes = sum(REMEDIATION_MINUTES.get(f["severity"], 10) for f in findings)
    dev_minutes = max(60, total_code_loc * 30)
    debt_ratio_pct = round((sqale_minutes / dev_minutes) * 100, 2)

    sec_g = _grade_security(sec)
    rel_g = _grade_reliability(bugs)
    maint_g = _grade_sqale(debt_ratio_pct)
    clean_g = _grade_cleanliness(dead, dup_pct)

    has_blocker = any(f["severity"] == "BLOCKER" for f in findings)
    has_crit_sec_bug = any(f["severity"] == "CRITICAL" and f["category"] in {"SECURITY", "BUG"} for f in findings)
    if has_blocker or has_crit_sec_bug or sec_g in {"D", "E"} or rel_g in {"D", "E"} or maint_g in {"D", "E"} or dup_pct > 15.0:
        gate = "FAILED"
    elif any(f["severity"] == "CRITICAL" for f in findings) or "C" in {sec_g, rel_g, maint_g, clean_g} or dup_pct > 5.0:
        gate = "WARN"
    else:
        gate = "PASSED"

    return {
        "quality_gate": gate,
        "ratings": {"security": sec_g, "reliability": rel_g, "maintainability": maint_g, "cleanliness": clean_g},
        "sqale_debt_minutes": sqale_minutes,
        "sqale_debt_ratio_pct": debt_ratio_pct,
        "total_remediation_minutes": total_rem_minutes,
    }


def _should_read_file(path: Path, rel: str) -> bool:
    if not path.is_file():
        return False
    if set(rel.split("/")[:-1]) & IGNORE_DIRS:
        return False
    name = path.name
    if name in LOCKFILES or name.endswith((".min.js", ".min.css", ".map")):
        return False
    try:
        return path.stat().st_size <= MAX_FILE_BYTES
    except OSError:
        return False


def _collect_hotspots(
    findings: List[Dict[str, Any]], churn: Dict[str, int], func_metrics: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    issue_per_file: Counter[str] = Counter(f["file"] for f in findings)
    max_comp: Dict[str, int] = defaultdict(int)
    for fm in func_metrics:
        max_comp[fm["file"]] = max(max_comp[fm["file"]], fm["cognitive_complexity"])
    hotspots = []
    for f in set(issue_per_file.keys()) | set(churn.keys()):
        ic, ch, mc = issue_per_file.get(f, 0), churn.get(f, 0), max_comp.get(f, 0)
        score = ic * 3 + ch * 2 + (mc // 3)
        if score > 0:
            hotspots.append({"file": f, "issues": ic, "git_commits": ch, "max_complexity": mc, "risk_score": score})
    hotspots.sort(key=lambda h: h["risk_score"], reverse=True)
    return hotspots[:15]


def _scan_single_source(
    rel: str, lang: str, text: str, lines: List[str], code_loc: int, is_t: bool
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Tuple[str, int]], bool]:
    findings: List[Dict[str, Any]] = []
    metrics: List[Dict[str, Any]] = []
    py_pubs: List[Tuple[str, int]] = []
    has_ep = False

    if lang in CODE_LANGS and not is_t and code_loc > 500:
        findings.append(make_finding("SMELL-GOD-FILE", "MAJOR", "CODE_SMELL", (rel, 1), {
            "message": f"Oversized module ({code_loc} code LOC > 500) mixes multiple responsibilities.",
            "remediation": "Decompose by cohesive domain/responsibility into smaller modules.",
        }))
    if lang == "Python":
        py_res = analyze_python_ast(rel, text, is_t)
        findings.extend(py_res["findings"])
        metrics.extend(py_res["func_metrics"])
        py_pubs = py_res["public_defs"]
        has_ep = py_res["has_entrypoint"]
    elif lang in BRACE_LANGS:
        b_hits, b_metrics = analyze_brace_functions(rel, lines, is_t)
        findings.extend(b_hits)
        metrics.extend(b_metrics)

    findings.extend(scan_lines_sast_and_secrets(rel, lang, lines, is_t))
    return findings, metrics, py_pubs, has_ep


def _process_repo_file(path: Path, rel: str, state: Dict[str, Any]) -> None:
    """Read, measure, and scan one non-binary repository file into state."""
    try:
        raw = path.read_bytes()
    except OSError:
        return
    if b"\x00" in raw[:4096]:
        return
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    lang = detect_language(path)
    code_loc, comment_loc, blank_loc = count_loc(lines, lang)
    is_t = is_test_path(rel)

    state["rel_files"].append(rel)
    state["contents"][rel] = text
    state["file_lines_map"][rel] = lines
    state["file_langs"][rel] = lang
    ls = state["lang_stats"][lang]
    ls["files"] += 1
    ls["code_loc"] += code_loc
    ls["comment_loc"] += comment_loc
    ls["blank_loc"] += blank_loc
    if lang in CODE_LANGS:
        state["test_files"] += 1 if is_t else 0
        state["prod_files"] += 0 if is_t else 1

    f_hits, f_metrics, py_pubs, _ = _scan_single_source(rel, lang, text, lines, code_loc, is_t)
    state["all_findings"].extend(f_hits)
    state["func_metrics"].extend(f_metrics)
    if py_pubs:
        state["py_public_map"][rel] = py_pubs


def _collect_repo_inputs(target: Path) -> Dict[str, Any]:
    """Walk target path and load non-binary source contents and line arrays."""
    is_single = target.is_file()
    root = target.parent if is_single else target
    candidates: Iterable[Path] = [target] if is_single else root.rglob("*")
    state: Dict[str, Any] = {
        "is_single": is_single, "root": root, "rel_files": [], "contents": {},
        "file_lines_map": {}, "file_langs": {}, "py_public_map": {},
        "lang_stats": defaultdict(lambda: {"files": 0, "code_loc": 0, "comment_loc": 0, "blank_loc": 0}),
        "all_findings": [], "func_metrics": [], "test_files": 0, "prod_files": 0,
    }
    for path in candidates:
        rel = path.name if is_single else path.relative_to(root).as_posix()
        if _should_read_file(path, rel):
            _process_repo_file(path, rel, state)
    return state


def scan_repository(target: Path, max_findings: int = 300) -> Dict[str, Any]:
    """Run complete deterministic scan on target directory or file."""
    t0 = time.time()
    target = target.resolve()
    st = _collect_repo_inputs(target)
    all_findings = st["all_findings"]
    if not st["is_single"]:
        all_findings.extend(analyze_cross_repo_dead_code(
            st["rel_files"], st["contents"], st["file_langs"], st["py_public_map"]
        ))

    dup_blocks, dup_pct = detect_cpd_duplication(st["file_lines_map"], st["file_langs"])
    churn = get_git_churn(st["root"]) if not st["is_single"] else {}
    attack_surface, coverage_ledger = build_surface_and_ledger(
        st["rel_files"], st["contents"], st["file_langs"], st["file_lines_map"]
    )
    all_findings.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["file"], f["line"]))

    lang_stats = st["lang_stats"]
    total_code_loc = sum(v["code_loc"] for v in lang_stats.values())
    scoring = compute_ratings_and_gate(all_findings, total_code_loc, dup_pct)
    sev_counts = Counter(f["severity"] for f in all_findings)
    cat_counts = Counter(f["category"] for f in all_findings)

    summary = {
        "files_scanned": len(st["rel_files"]),
        "prod_code_files": st["prod_files"],
        "test_files": st["test_files"],
        "code_loc": total_code_loc,
        "comment_loc": sum(v["comment_loc"] for v in lang_stats.values()),
        "blank_loc": sum(v["blank_loc"] for v in lang_stats.values()),
        "duplication_pct": dup_pct,
        "total_findings": len(all_findings),
        "findings_returned": min(len(all_findings), max_findings),
        "severity_counts": {k: sev_counts.get(k, 0) for k in ("BLOCKER", "CRITICAL", "MAJOR", "MINOR", "INFO")},
        "category_counts": {k: cat_counts.get(k, 0) for k in ("SECURITY", "BUG", "DEAD_CODE", "CODE_SMELL")},
        **scoring,
    }
    if st["test_files"] == 0:
        summary["test_suite_note"] = "No test files detected in scanned scope; verify test health in Stage 2."

    return {
        "project_name": target.name,
        "target_path": str(target),
        "scan_duration_sec": round(time.time() - t0, 2),
        "frameworks": detect_frameworks(st["rel_files"], st["contents"]),
        "summary": summary,
        "languages": dict(sorted(lang_stats.items(), key=lambda kv: kv[1]["code_loc"], reverse=True)),
        "attack_surface": attack_surface,
        "coverage_ledger": coverage_ledger,
        "findings": all_findings[:max_findings],
        "duplication_blocks": dup_blocks,
        "hotspots": _collect_hotspots(all_findings, churn, st["func_metrics"]),
        "top_complex_functions": sorted(st["func_metrics"], key=lambda x: x["cognitive_complexity"], reverse=True)[:15],
    }


def render_markdown(report: Dict[str, Any]) -> str:
    """Render concise deterministic Markdown summary."""
    s = report["summary"]
    r = s["ratings"]
    lines = [
        f"# Deterministic Sonar Scan — {report['project_name']}",
        "",
        f"**Quality Gate:** `{s['quality_gate']}` | **Files:** {s['files_scanned']} | **Code LOC:** {s['code_loc']} | **Duplication:** {s['duplication_pct']}% | **SQALE Debt:** {s['sqale_debt_minutes']}m ({s['sqale_debt_ratio_pct']}%)",
        f"**Ratings:** Security `{r['security']}` | Reliability `{r['reliability']}` | Maintainability `{r['maintainability']}` | Cleanliness `{r['cleanliness']}`",
        f"**Frameworks:** {', '.join(report['frameworks']) if report['frameworks'] else 'None auto-detected'}",
        f"**Attack Surface:** {report.get('attack_surface', {}).get('total_entrypoints', 0)} entrypoints | **Ledger Units:** {report.get('attack_surface', {}).get('total_units', 0)} ({report.get('attack_surface', {}).get('high_risk_units', 0)} HIGH risk)",
        "",
        "## Severity Breakdown",
        " | ".join(f"**{k}:** {v}" for k, v in s["severity_counts"].items()),
        "",
        "## Top Findings",
    ]
    if not report["findings"]:
        lines.append("_No deterministic findings detected._")
    else:
        for f in report["findings"][:40]:
            cwe = f" ({f['cwe']})" if f["cwe"] else ""
            lines.append(f"- **[{f['severity']}] `{f['rule_id']}`{cwe}** `{f['file']}:{f['line']}` — {f['message']}")
    if report["duplication_blocks"]:
        lines.extend(["", "## Duplicated Blocks"])
        for b in report["duplication_blocks"][:10]:
            lines.append(f"- `{b['file_a']}:{b['range_a']}` <-> `{b['file_b']}:{b['range_b']}` (~{b['approx_lines']} lines)")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Zero-dependency SonarQube-style deterministic scanner")
    parser.add_argument("target", nargs="?", default=".", help="Repository directory or file to scan")
    parser.add_argument("--json-out", help="Write full JSON output to path")
    parser.add_argument("--md-out", help="Write Markdown summary to path")
    parser.add_argument("--max-findings", type=int, default=300, help="Cap returned findings")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target does not exist: {target}", file=sys.stderr)
        return 1

    result = scan_repository(target, max_findings=args.max_findings)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    md = render_markdown(result)
    if args.md_out:
        Path(args.md_out).write_text(md, encoding="utf-8")
    else:
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
