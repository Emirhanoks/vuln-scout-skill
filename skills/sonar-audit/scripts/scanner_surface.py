#!/usr/bin/env python3
"""Attack-surface mapper and Cloudflare-style coverage ledger builder."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple

from scanner_config import CODE_LANGS, is_test_path

ROUTE_PATTERNS = (
    re.compile(r"""@(?:app|router|bp)\.(?:get|post|put|delete|patch|route)\s*\("""),
    re.compile(r"""\b(?:app|router)\.(?:get|post|put|delete|patch|use)\s*\(\s*['"`]/"""),
    re.compile(r"""@(?:Get|Post|Put|Delete|Patch|GetMapping|PostMapping|RequestMapping|Controller)\b"""),
    re.compile(r"""\[Http(?:Get|Post|Put|Delete|Patch)\b"""),
    re.compile(r"""\bhttp\.Handle(?:Func)?\s*\("""),
    re.compile(r"""^\s*export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH)\b""", re.MULTILINE),
)

SURFACE_SIGNATURES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("auth_session", re.compile(r"""(?i)\b(?:jwt|oauth|passport|bcrypt|argon2|authorize|session|cookie)\b""")),
    ("payments_webhooks", re.compile(r"""(?i)\b(?:stripe|webhook|hmac|billing|checkout|payment)\b""")),
    ("ai_llm_agent", re.compile(r"""(?i)\b(?:openai|anthropic|langchain|chat\.completions|messages\.create|mcp|system_prompt|systemPrompt)\b""")),
    ("db_persistence", re.compile(r"""(?i)\b(?:prisma|sqlalchemy|sequelize|mongoose|knex|cursor\.execute|db\.query)\b""")),
)


def _detect_file_surfaces(rel_path: str, lang: str, text: str) -> Tuple[int, Set[str]]:
    """Count entrypoints and classify security-relevant surfaces for one file."""
    surfaces: Set[str] = set()
    entrypoints = sum(len(pat.findall(text)) for pat in ROUTE_PATTERNS)
    norm = rel_path.replace("\\", "/").lower()
    if "/api/" in norm or norm.endswith(("/route.ts", "/route.js", "/page.tsx", "/page.jsx")):
        entrypoints = max(entrypoints, 1)
    if entrypoints > 0:
        surfaces.add("http_api")
    if lang == "Dockerfile" or norm.startswith(".github/workflows/"):
        surfaces.add("infra_ci")
    for label, pat in SURFACE_SIGNATURES:
        if pat.search(text):
            surfaces.add(label)
    return entrypoints, surfaces


def _unit_key(rel_path: str) -> str:
    """Group files into logical module units by top 2 path segments."""
    parts = rel_path.replace("\\", "/").split("/")
    if len(parts) <= 1:
        return "(root)"
    if len(parts) == 2:
        return parts[0]
    return f"{parts[0]}/{parts[1]}"


def _risk_tier_for_surfaces(entrypoints: int, surfaces: Set[str]) -> str:
    high_surfaces = {"auth_session", "payments_webhooks", "ai_llm_agent", "http_api"}
    if entrypoints > 0 or (surfaces & high_surfaces):
        return "HIGH"
    if surfaces & {"db_persistence", "infra_ci"}:
        return "MEDIUM"
    return "LOW"


def build_surface_and_ledger(
    rel_files: List[str],
    contents: Dict[str, str],
    file_langs: Dict[str, str],
    file_lines_map: Dict[str, List[str]],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Build attack-surface summary and per-unit coverage ledger."""
    units: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"files": [], "code_loc": 0, "entrypoints": 0, "surfaces": set()}
    )
    total_ep = api_routes = ai_surfaces = auth_pay = 0

    for rel in rel_files:
        lang = file_langs.get(rel, "Other")
        is_infra = lang == "Dockerfile" or rel.replace("\\", "/").startswith(".github/workflows/")
        if (lang not in CODE_LANGS and not is_infra) or is_test_path(rel):
            continue
        text = contents[rel]
        ep, surfs = _detect_file_surfaces(rel, lang, text)
        total_ep += ep
        api_routes += 1 if "http_api" in surfs else 0
        ai_surfaces += 1 if "ai_llm_agent" in surfs else 0
        auth_pay += 1 if (surfs & {"auth_session", "payments_webhooks"}) else 0

        ukey = _unit_key(rel)
        u = units[ukey]
        u["files"].append(rel)
        u["code_loc"] += len([ln for ln in file_lines_map.get(rel, []) if ln.strip()])
        u["entrypoints"] += ep
        u["surfaces"].update(surfs)

    ledger: List[Dict[str, Any]] = []
    high_units = 0
    for ukey in sorted(units):
        u = units[ukey]
        tier = _risk_tier_for_surfaces(u["entrypoints"], u["surfaces"])
        high_units += 1 if tier == "HIGH" else 0
        ledger.append({
            "unit_id": ukey,
            "files": sorted(u["files"]),
            "file_count": len(u["files"]),
            "approx_loc": u["code_loc"],
            "entrypoints": u["entrypoints"],
            "surfaces": sorted(u["surfaces"]),
            "risk_tier": tier,
            "review_status": "pending_semantic_review",
        })

    ledger.sort(key=lambda x: ({"HIGH": 0, "MEDIUM": 1, "LOW": 2}[x["risk_tier"]], -x["entrypoints"], x["unit_id"]))
    summary = {
        "total_entrypoints": total_ep,
        "api_route_files": api_routes,
        "ai_llm_files": ai_surfaces,
        "auth_payment_files": auth_pay,
        "total_units": len(ledger),
        "high_risk_units": high_units,
    }
    return summary, ledger
