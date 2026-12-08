#!/usr/bin/env python3
"""Optional stdlib-only OSV (api.osv.dev) dependency vulnerability lookup (--osv)."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from scanner_config import make_finding

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_SEMVER_PIN_RE = re.compile(r"^[=v\s]*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$")
_REQ_PIN_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([0-9][0-9A-Za-z._-]*)")
_GO_MOD_RE = re.compile(r"^\s*(?:require\s+)?([A-Za-z0-9._/-]+\.[A-Za-z0-9._/-]+)\s+(v\d+\.\d+\.\d+[^\s]*)")
_POM_DEP_RE = re.compile(r"<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*<version>([^<$]+)</version>", re.DOTALL)


def _extract_npm_coords(rel: str, text: str) -> List[Dict[str, Any]]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    coords: List[Dict[str, Any]] = []
    if rel.endswith("package-lock.json"):
        for pkg_path, meta in (data.get("packages") or {}).items():
            if pkg_path.startswith("node_modules/") and isinstance(meta, dict) and meta.get("version"):
                name = pkg_path.split("node_modules/")[-1]
                coords.append({"eco": "npm", "name": name, "version": str(meta["version"]), "file": rel, "line": 1})
        return coords
    for sec_key in ("dependencies", "devDependencies"):
        for name, spec in (data.get(sec_key) or {}).items():
            m = _SEMVER_PIN_RE.match(str(spec))
            if m:
                coords.append({"eco": "npm", "name": name, "version": m.group(1), "file": rel, "line": 1})
    return coords


def _extract_text_coords(rel: str, text: str) -> List[Dict[str, Any]]:
    coords: List[Dict[str, Any]] = []
    name_low = Path(rel).name.lower()
    if name_low.endswith(".txt") and "requirement" in name_low:
        for ln, raw in enumerate(text.splitlines(), 1):
            m = _REQ_PIN_RE.match(raw)
            if m:
                coords.append({"eco": "PyPI", "name": m.group(1), "version": m.group(2), "file": rel, "line": ln})
    elif name_low == "go.mod":
        for ln, raw in enumerate(text.splitlines(), 1):
            m = _GO_MOD_RE.match(raw)
            if m:
                coords.append({"eco": "Go", "name": m.group(1), "version": m.group(2), "file": rel, "line": ln})
    elif name_low == "pom.xml":
        for m in _POM_DEP_RE.finditer(text):
            ln = text[: m.start()].count("\n") + 1
            coords.append({"eco": "Maven", "name": f"{m.group(1).strip()}:{m.group(2).strip()}", "version": m.group(3).strip(), "file": rel, "line": ln})
    return coords


def extract_manifest_coords(root: Path, records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Collect pinned ecosystem/package/version tuples from manifests in scanned records."""
    coords: List[Dict[str, Any]] = []
    seen: set = set()
    for rec in records:
        rel = rec["rel_path"]
        name_low = Path(rel).name.lower()
        if not (name_low in {"package.json", "package-lock.json", "go.mod", "pom.xml"} or ("requirement" in name_low and name_low.endswith(".txt"))):
            continue
        p = root / rel
        if not p.is_file():
            continue
        if name_low == "package.json" and (p.parent / "package-lock.json").is_file():
            continue  # the lockfile has the versions actually installed
        text = p.read_text(encoding="utf-8", errors="replace")
        found = _extract_npm_coords(rel, text) if name_low in {"package.json", "package-lock.json"} else _extract_text_coords(rel, text)
        for c in found:
            key = (c["eco"], c["name"], c["version"])
            if key not in seen:
                seen.add(key)
                coords.append(c)
    return coords[:1000]


def query_osv_batch(
    coords: List[Dict[str, Any]],
    api_url: str = OSV_BATCH_URL,
    timeout: int = 12,
    opener: Optional[Callable[[Any, int], Any]] = None,
) -> Tuple[List[Dict[str, Any]], str]:
    """Query OSV batch API using stdlib urllib; returns (results_list, error_msg)."""
    if not coords:
        return [], ""
    queries = [{"package": {"name": c["name"], "ecosystem": c["eco"]}, "version": c["version"]} for c in coords]
    results: List[Dict[str, Any]] = []
    try:
        for i in range(0, len(queries), 500):
            payload = json.dumps({"queries": queries[i : i + 500]}).encode("utf-8")
            req = urllib.request.Request(api_url, data=payload, headers={"Content-Type": "application/json", "User-Agent": "vuln-scout"}, method="POST")
            if opener is not None:
                data = opener(req, timeout)
            else:
                with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - HTTPS OSV endpoint
                    data = json.loads(resp.read().decode("utf-8"))
            results.extend(data.get("results") or [{} for _ in queries[i : i + 500]])
        return results, ""
    except (OSError, urllib.error.URLError, ValueError) as exc:
        return [], str(exc)


def run_osv_scan(
    root: Path,
    records: List[Dict[str, Any]],
    api_url: str = OSV_BATCH_URL,
    opener: Optional[Callable[[Any, int], Any]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Extract manifest dependencies, query OSV, and emit DEP-OSV-VULN findings."""
    coords = extract_manifest_coords(root, records)
    if not coords:
        return [], {"enabled": True, "queried": 0, "vulnerable_packages": 0, "status": "no_pinned_deps"}
    results, err = query_osv_batch(coords, api_url=api_url, opener=opener)
    if err:
        return [], {"enabled": True, "queried": len(coords), "vulnerable_packages": 0, "status": "error", "error": err[:160]}

    findings: List[Dict[str, Any]] = []
    for coord, res in zip(coords, results):
        vulns = res.get("vulns") or []
        if not vulns:
            continue
        ids = ", ".join(str(v.get("id", "")) for v in vulns[:5] if v.get("id"))
        findings.append(make_finding("DEP-OSV-VULN", "MAJOR", "SECURITY", (coord["file"], coord["line"]), {
            "message": f"Vulnerable {coord['eco']} dependency '{coord['name']}@{coord['version']}' matched {len(vulns)} OSV advisory/advisories ({ids}); check each advisory's severity and whether the vulnerable code path is used.",
            "confidence": "Needs Verification",
            "remediation": f"Upgrade '{coord['name']}' to a patched release resolving {ids}.",
            "cwe": "CWE-1395", "owasp": "A06:2021-Vulnerable-Components",
        }))
    return findings, {"enabled": True, "queried": len(coords), "vulnerable_packages": len(findings), "status": "ok"}
