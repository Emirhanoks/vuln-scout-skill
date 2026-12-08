#!/usr/bin/env python3
"""Linear-time O(N) streaming deterministic static analysis orchestrator for vuln-scout."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import subprocess
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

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
from scanner_py_crossmodule import drop_cross_module_uses
from scanner_config import is_vendored_asset
from scanner_js_crossmodule import analyze_js_cross_module, extract_js_crossmodule_meta
from scanner_js_rules import drop_safe_yaml_load
from scanner_osv import run_osv_scan
from scanner_ts_ast import run_ts_deep_ast
from scanner_graph_cpd import (
    analyze_graph_and_dead_code,
    detect_cpd_from_records,
    extract_cpd_windows,
    extract_tokens_and_symbols,
    get_git_churn,
    parse_manifest_record,
)
from scanner_hygiene import inspect_workspace_hygiene
from scanner_multilang import analyze_brace_functions, scan_lines_sast_and_secrets
from scanner_python_ast import analyze_python_ast
from scanner_surface import build_surface_and_ledger, detect_file_surfaces

NPM_FRAMEWORK_MAP = {
    "next": "Next.js", "react": "React", "vue": "Vue.js", "@nestjs/core": "NestJS",
    "express": "Express", "fastify": "Fastify", "hono": "Hono", "@angular/core": "Angular",
    "svelte": "Svelte", "prisma": "Prisma", "drizzle-orm": "Drizzle ORM", "vitest": "Vitest", "jest": "Jest",
}
PY_FRAMEWORK_MAP = (("fastapi", "FastAPI"), ("django", "Django"), ("flask", "Flask"), ("sqlalchemy", "SQLAlchemy"), ("pydantic", "Pydantic"), ("pytest", "pytest"))


def detect_language(path: Path) -> str:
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
            comment += 1 if kind == "comment" else 0
            code += 0 if kind == "comment" else 1
        elif hash_style and s.startswith("#"):
            comment += 1
        else:
            code += 1
    return code, comment, blank


def _frameworks_for_record(rec: Dict[str, Any]) -> Set[str]:
    found: Set[str] = set()
    rel, man = rec["rel_path"], rec.get("manifest")
    if man and man["kind"] == "npm":
        found.update(NPM_FRAMEWORK_MAP[d] for d in man["deps"] if d in NPM_FRAMEWORK_MAP)
    elif man and man["kind"] in ("pip_req", "pyproject"):
        dep_blob = " ".join(p.lower() for _, p in man["deps"])
        found.update(label for key, label in PY_FRAMEWORK_MAP if key in dep_blob)
    if rel == "go.mod":
        found.add("Go Modules")
    elif rel == "Cargo.toml":
        found.add("Cargo/Rust")
    elif rel.endswith(".csproj"):
        found.add(".NET")
    elif Path(rel).name.lower().startswith("dockerfile"):
        found.add("Docker")
    elif rel.startswith(".github/workflows/"):
        found.add("GitHub Actions")
    return found


def detect_frameworks_from_records(records: List[Dict[str, Any]]) -> List[str]:
    detected: Set[str] = set()
    for rec in records:
        detected.update(_frameworks_for_record(rec))
    return sorted(detected)


def _should_read_file(path: Path, rel: str, excludes: List[str]) -> bool:
    if not path.is_file() or (set(rel.split("/")[:-1]) & IGNORE_DIRS):
        return False
    name = path.name
    if name in LOCKFILES or name.endswith((".min.js", ".min.css", ".map")):
        return False
    if excludes and any(fnmatch.fnmatch(rel, pat) for pat in excludes):
        return False
    try:
        return path.stat().st_size <= MAX_FILE_BYTES
    except OSError:
        return False


def _scan_file_to_record(path: Path, rel: str) -> Optional[Dict[str, Any]]:
    """Scan a single file and discard raw text immediately to keep RAM O(1)."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    lang = detect_language(path)
    if is_vendored_asset(rel, lang, lines):
        return None
    loc = count_loc(lines, lang)
    is_t = is_test_path(rel)

    findings: List[Dict[str, Any]] = []
    func_metrics: List[Dict[str, Any]] = []
    py_pubs: List[Tuple[str, int]] = []
    imported_specs: List[str] = []
    reexported_specs: List[str] = []
    from_import_names: List[Tuple[str, str]] = []

    if lang in CODE_LANGS and not is_t and loc[0] > 500:
        findings.append(make_finding("SMELL-GOD-FILE", "MAJOR", "CODE_SMELL", (rel, 1), {
            "message": f"Oversized module ({loc[0]} code LOC > 500) mixes multiple responsibilities.",
            "remediation": "Decompose by cohesive domain/responsibility into smaller modules.",
        }))
    if lang == "Python":
        py_res = analyze_python_ast(rel, text, is_t)
        findings.extend(py_res["findings"])
        func_metrics.extend(py_res["func_metrics"])
        py_pubs = py_res["public_defs"]
        imported_specs.extend(py_res["imported_specs"])
        reexported_specs.extend(py_res["reexported_specs"])
        from_import_names.extend(py_res.get("from_import_names", []))
    elif lang in BRACE_LANGS:
        b_hits, b_metrics = analyze_brace_functions(rel, lines, is_t)
        findings.extend(b_hits)
        func_metrics.extend(b_metrics)

    ml_res = scan_lines_sast_and_secrets(rel, lang, lines, is_t)
    findings.extend(ml_res["findings"])
    imported_specs.extend(ml_res["imported_specs"])
    reexported_specs.extend(ml_res["reexported_specs"])

    tok_sym = extract_tokens_and_symbols(rel, lang, text, py_pubs)
    js_meta = extract_js_crossmodule_meta(text, is_t) if lang in {"JavaScript", "JavaScript (JSX)", "TypeScript", "TypeScript (TSX)"} else {}
    cpd_windows, cpd_norm = extract_cpd_windows(lines, lang, is_t)
    return {
        "rel_path": rel, "lang": lang, "is_test": is_t, "loc": loc,
        "findings": findings, "func_metrics": func_metrics,
        "imported_specs": imported_specs, "reexported_specs": reexported_specs,
        "from_import_names": from_import_names,
        "cpd_windows": cpd_windows, "cpd_norm_lines": cpd_norm,
        "surface_info": detect_file_surfaces(rel, lang, text),
        "manifest": parse_manifest_record(rel, text),
        **tok_sym,
        **js_meta,
    }


def _collect_records(target: Path, excludes: List[str]) -> Tuple[List[Dict[str, Any]], bool, Path]:
    is_single = target.is_file()
    root = target.parent if is_single else target
    items: List[Tuple[Path, str]] = []
    if is_single:
        items.append((target, target.name))
    else:
        for p in root.rglob("*"):
            rel = p.relative_to(root).as_posix()
            if _should_read_file(p, rel, excludes):
                items.append((p, rel))

    if len(items) >= 40:
        workers = min(8, os.cpu_count() or 4)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            res = list(pool.map(lambda it: _scan_file_to_record(it[0], it[1]), items))
    else:
        res = [_scan_file_to_record(p, r) for p, r in items]
    return [r for r in res if r is not None], is_single, root


def compute_grades_and_gate(findings: List[Dict[str, Any]], total_code_loc: int, dup_pct: float) -> Dict[str, Any]:
    """Compute Security/Reliability/Maintainability/Cleanliness grades, SQALE debt, and Quality Gate."""
    sec = [f for f in findings if f["category"] == "SECURITY"]
    bugs = [f for f in findings if f["category"] == "BUG"]
    dead = [f for f in findings if f["category"] == "DEAD_CODE"]
    smells = [f for f in findings if f["category"] == "CODE_SMELL"]

    sec_g = next((g for s, g in (("BLOCKER", "E"), ("CRITICAL", "D"), ("MAJOR", "C"), ("MINOR", "B")) if any(f["severity"] == s for f in sec)), "A")
    rel_g = "E" if any(f["severity"] == "BLOCKER" for f in bugs) else ("D" if any(f["severity"] == "CRITICAL" for f in bugs) else ("C" if len([f for f in bugs if f["severity"] == "MAJOR"]) >= 3 else ("B" if bugs else "A")))

    sqale_minutes = sum(REMEDIATION_MINUTES.get(f["severity"], 10) for f in smells + dead)
    total_rem_minutes = sum(REMEDIATION_MINUTES.get(f["severity"], 10) for f in findings)
    debt_ratio_pct = round((sqale_minutes / max(60, total_code_loc * 30)) * 100, 2)
    maint_g = next((g for lim, g in ((5.0, "A"), (10.0, "B"), (20.0, "C"), (50.0, "D")) if debt_ratio_pct <= lim), "E")
    clean_score = len(dead) + dup_pct * 0.5
    clean_g = next((g for lim, g in ((0.0, "A"), (5.0, "B"), (15.0, "C"), (30.0, "D")) if clean_score <= lim), "E")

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


def _apply_git_base_filter(root: Path, git_base: str, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    try:
        res = subprocess.run(["git", "diff", "--name-only", f"{git_base}...HEAD"], cwd=str(root), capture_output=True, text=True, timeout=5, check=False)
        if res.returncode != 0:
            return findings
        changed = {ln.strip().replace("\\", "/") for ln in res.stdout.splitlines() if ln.strip()}
        return [f for f in findings if f["file"] in changed]
    except (OSError, subprocess.SubprocessError):
        return findings


def _apply_baseline_diff(baseline_path: Path, findings: List[Dict[str, Any]]) -> Dict[str, int]:
    base_data = json.loads(baseline_path.read_text(encoding="utf-8"))
    base_fps = {(f["rule_id"], f["file"], f["message"]) for f in base_data.get("findings", [])}
    cur_fps = {(f["rule_id"], f["file"], f["message"]) for f in findings}
    new_cnt = existing_cnt = 0
    for f in findings:
        is_new = (f["rule_id"], f["file"], f["message"]) not in base_fps
        f["is_new"] = is_new
        new_cnt += 1 if is_new else 0
        existing_cnt += 0 if is_new else 1
    return {"new_findings": new_cnt, "existing_findings": existing_cnt, "resolved_findings": len(base_fps - cur_fps)}


def _aggregate_records(records: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Dict[str, int]], int, int]:
    all_findings: List[Dict[str, Any]] = []
    all_metrics: List[Dict[str, Any]] = []
    lang_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"files": 0, "code_loc": 0, "comment_loc": 0, "blank_loc": 0})
    test_files = prod_files = 0
    for rec in records:
        all_findings.extend(rec["findings"])
        all_metrics.extend(rec["func_metrics"])
        ls = lang_stats[rec["lang"]]
        ls["files"] += 1
        ls["code_loc"] += rec["loc"][0]
        ls["comment_loc"] += rec["loc"][1]
        ls["blank_loc"] += rec["loc"][2]
        if rec["lang"] in CODE_LANGS:
            test_files += 1 if rec["is_test"] else 0
            prod_files += 0 if rec["is_test"] else 1
    return all_findings, all_metrics, lang_stats, prod_files, test_files


def _build_hotspots(all_findings: List[Dict[str, Any]], churn: Dict[str, int], all_metrics: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    issue_per_file = Counter(f["file"] for f in all_findings)
    max_comp: Dict[str, int] = defaultdict(int)
    for fm in all_metrics:
        max_comp[fm["file"]] = max(max_comp[fm["file"]], fm["cognitive_complexity"])
    rows = [
        {"file": f, "issues": issue_per_file.get(f, 0), "git_commits": churn.get(f, 0), "max_complexity": max_comp.get(f, 0), "risk_score": issue_per_file.get(f, 0) * 3 + churn.get(f, 0) * 2 + (max_comp.get(f, 0) // 3)}
        for f in (set(issue_per_file) | set(churn))
    ]
    return sorted(rows, key=lambda h: h["risk_score"], reverse=True)[:15]


def _run_optional_passes(
    root: Path, records: List[Dict[str, Any]], is_single: bool, opts: Dict[str, Any], all_findings: List[Dict[str, Any]]
) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]], Optional[Dict[str, Any]], int]:
    deep_ast_meta = osv_meta = None
    if not is_single:
        all_findings.extend(analyze_js_cross_module(records))
    if opts.get("deep_ast") and not is_single:
        ast_hits, deep_ast_meta = run_ts_deep_ast(root, records, all_findings)
        all_findings.extend(ast_hits)
    if opts.get("osv") and not is_single:
        osv_hits, osv_meta = run_osv_scan(root, records)
        all_findings.extend(osv_hits)
    suppressed = 0
    if not opts.get("include_test_entropy", False):
        kept = [f for f in all_findings if not (f["rule_id"] == "SEC-HIGH-ENTROPY" and is_test_path(f["file"]))]
        suppressed = len(all_findings) - len(kept)
        all_findings = kept
    return all_findings, deep_ast_meta, osv_meta, suppressed


def scan_repository(
    target: Path,
    max_findings: int = 300,
    opts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run linear-time O(N) deterministic scan on target directory or file."""
    t0 = time.time()
    opts = opts or {}
    target = target.resolve()
    hygiene_excludes: List[str] = []
    hygiene_hits: List[Dict[str, Any]] = []
    hygiene_meta: Dict[str, Any] = {"is_git_repo": False, "gitignore_present": False, "auto_excluded_dirs": [], "nested_duplicate_dirs": [], "large_archives": []}
    if target.is_dir():
        hygiene_excludes, hygiene_hits, hygiene_meta = inspect_workspace_hygiene(
            target, use_gitignore=not opts.get("no_gitignore", False), include_clutter=bool(opts.get("include_clutter", False))
        )
    merged_excludes = list(dict.fromkeys((opts.get("excludes") or []) + hygiene_excludes))
    records, is_single, root = _collect_records(target, merged_excludes)
    all_findings, all_metrics, lang_stats, prod_files, test_files = _aggregate_records(records)
    all_findings.extend(hygiene_hits)
    all_findings = drop_safe_yaml_load(records, drop_cross_module_uses(records, all_findings))

    cycles: List[Dict[str, Any]] = []
    if not is_single:
        g_hits, cycles = analyze_graph_and_dead_code(records)
        all_findings.extend(g_hits)
    all_findings, deep_ast_meta, osv_meta, suppressed_test_entropy = _run_optional_passes(root, records, is_single, opts, all_findings)
    if opts.get("git_base") and not is_single:
        all_findings = _apply_git_base_filter(root, str(opts["git_base"]), all_findings)

    dup_blocks, dup_pct = detect_cpd_from_records(records)
    churn = get_git_churn(root) if not is_single else {}
    all_findings.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["file"], f["line"]))
    baseline_diff = _apply_baseline_diff(Path(opts["baseline"]), all_findings) if opts.get("baseline") else None

    total_code_loc = sum(v["code_loc"] for v in lang_stats.values())
    attack_surface, coverage_ledger = build_surface_and_ledger(records)
    summary: Dict[str, Any] = {
        "files_scanned": len(records), "prod_code_files": prod_files, "test_files": test_files,
        "code_loc": total_code_loc, "comment_loc": sum(v["comment_loc"] for v in lang_stats.values()),
        "blank_loc": sum(v["blank_loc"] for v in lang_stats.values()), "duplication_pct": dup_pct,
        "total_findings": len(all_findings), "findings_returned": min(len(all_findings), max_findings),
        "severity_counts": {k: sum(1 for f in all_findings if f["severity"] == k) for k in ("BLOCKER", "CRITICAL", "MAJOR", "MINOR", "INFO")},
        "category_counts": {k: sum(1 for f in all_findings if f["category"] == k) for k in ("SECURITY", "BUG", "DEAD_CODE", "CODE_SMELL")},
        "circular_dependencies": len(cycles), "test_entropy_suppressed": suppressed_test_entropy,
        **compute_grades_and_gate(all_findings, total_code_loc, dup_pct),
    }
    if test_files == 0:
        summary["test_suite_note"] = "No test files detected in scanned scope; verify test health in Stage 2."
    if baseline_diff is not None:
        summary["baseline_diff"] = baseline_diff
    if deep_ast_meta is not None:
        summary["deep_ast"] = deep_ast_meta
    if osv_meta is not None:
        summary["osv"] = osv_meta

    return {
        "project_name": target.name, "target_path": str(target), "scan_duration_sec": round(time.time() - t0, 3),
        "frameworks": detect_frameworks_from_records(records), "workspace_hygiene": hygiene_meta, "summary": summary,
        "languages": dict(sorted(lang_stats.items(), key=lambda kv: kv[1]["code_loc"], reverse=True)),
        "attack_surface": attack_surface, "coverage_ledger": coverage_ledger, "architecture_cycles": cycles,
        "findings": all_findings[:max_findings], "duplication_blocks": dup_blocks,
        "hotspots": _build_hotspots(all_findings, churn, all_metrics),
        "top_complex_functions": sorted(all_metrics, key=lambda x: x["cognitive_complexity"], reverse=True)[:15],
    }


def render_markdown(report: Dict[str, Any]) -> str:
    s, r = report["summary"], report["summary"]["ratings"]
    lines = [
        f"# Vuln Scout Deterministic Scan — {report['project_name']}", "",
        f"**Quality Gate:** `{s['quality_gate']}` | **Files:** {s['files_scanned']} | **Code LOC:** {s['code_loc']} | **Time:** {report['scan_duration_sec']}s | **Duplication:** {s['duplication_pct']}% | **SQALE Debt:** {s['sqale_debt_minutes']}m ({s['sqale_debt_ratio_pct']}%)",
        f"**Ratings:** Security `{r['security']}` | Reliability `{r['reliability']}` | Maintainability `{r['maintainability']}` | Cleanliness `{r['cleanliness']}`",
        f"**Attack Surface:** {report['attack_surface']['total_entrypoints']} entrypoints | **Cycles:** {s['circular_dependencies']}",
        "", "## Severity Breakdown", " | ".join(f"**{k}:** {v}" for k, v in s["severity_counts"].items()), "", "## Top Findings",
    ]
    if not report["findings"]:
        lines.append("_No deterministic findings detected._")
    else:
        for f in report["findings"][:40]:
            cwe = f" ({f['cwe']})" if f["cwe"] else ""
            lines.append(f"- **[{f['severity']}] `{f['rule_id']}`{cwe}** `{f['file']}:{f['line']}` — {f['message']}")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Vuln Scout linear-time deterministic static analysis engine")
    parser.add_argument("target", nargs="?", default=".", help="Repository directory or file to scan")
    parser.add_argument("--json-out", help="Write full JSON output to path")
    parser.add_argument("--md-out", help="Write Markdown summary to path")
    parser.add_argument("--max-findings", type=int, default=300, help="Cap returned findings")
    parser.add_argument("--exclude", default="", help="Comma-separated glob patterns to exclude")
    parser.add_argument("--git-base", default="", help="Filter findings to files changed vs git ref")
    parser.add_argument("--baseline", default="", help="Previous audit JSON to compute new/resolved diff")
    parser.add_argument("--no-gitignore", action="store_true", help="Do not auto-exclude directories listed in root .gitignore")
    parser.add_argument("--include-clutter", action="store_true", help="Include nested duplicate backup/clutter directories in scan")
    parser.add_argument("--include-test-entropy", action="store_true", help="Include high-entropy secret findings inside test files")
    parser.add_argument("--deep-ast", action="store_true", help="Run optional Node/TypeScript AST taint pass when available")
    parser.add_argument("--osv", action="store_true", help="Query api.osv.dev for pinned manifest dependency CVEs")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target does not exist: {target}", file=sys.stderr)
        return 1
    opts = {
        "excludes": [x.strip() for x in args.exclude.split(",") if x.strip()],
        "git_base": args.git_base or None,
        "baseline": args.baseline or None,
        "no_gitignore": args.no_gitignore,
        "include_clutter": args.include_clutter,
        "include_test_entropy": args.include_test_entropy,
        "deep_ast": args.deep_ast,
        "osv": args.osv,
    }
    result = scan_repository(target, max_findings=args.max_findings, opts=opts)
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
