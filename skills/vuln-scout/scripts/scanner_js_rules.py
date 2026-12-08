#!/usr/bin/env python3
"""Extra JS/TS line rules added after measuring recall against OWASP Juice Shop's own vulnerability markers."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Pattern, Tuple

ANGULAR_TRUST_RE = re.compile(r"""\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(\s*(?!['"`][^'"`]*['"`]\s*\))""")
DIR_LISTING_RE = re.compile(r"""\bserveIndex\s*\(""")
FORWARDED_FOR_RE = re.compile(r"""(?i)(?:headers\s*\[\s*['"]x-forwarded-for['"]\s*\]|headers\.get\s*\(\s*['"]x-forwarded-for['"]|\.header\s*\(\s*['"]x-forwarded-for['"])""")
ALLOWLIST_INCLUDES_RE = re.compile(r"""\b(?:url|href|target\w*|redirect\w*|next\w*|returnTo|to)\s*\.includes\s*\(\s*\w*(?:allow|white|trust|safe|permit)\w*""", re.IGNORECASE)
NOSQL_FILTER_TAINT_RE = re.compile(
    r"""(?:\{\s*_id\s*:\s*req\.(?:body|query)\.\w+\s*\}|\b\w*[cC]ollection\.(?:find|findOne|update\w*|delete\w*|remove|count\w*)\s*\(\s*\{\s*(?!where\b)\w+\s*:\s*req\.(?:body|query)\.\w+\s*[},])"""
)

# Same tuple shape as scanner_multilang.SAST_CHECKS: (rule, pattern, severity, message, remediation, cwe, owasp)
EXTRA_SAST_CHECKS: List[Tuple[str, Pattern[str], str, str, str, str, str]] = [
    ("SEC-XSS-SINK", ANGULAR_TRUST_RE, "CRITICAL",
     "Angular sanitizer bypass (bypassSecurityTrust*) on a non-literal value renders untrusted HTML/script.",
     "Bind as text, or sanitize with DomSanitizer.sanitize(SecurityContext.HTML, value) before trusting.", "CWE-79", "A03:2021-Injection"),
    ("SEC-DIR-LISTING", DIR_LISTING_RE, "MAJOR",
     "Directory listing enabled with serve-index exposes every file in the served folder.",
     "Remove serve-index or restrict it to an authenticated, non-sensitive path.", "CWE-548", "A01:2021-Broken-Access-Control"),
    ("SEC-FORWARDED-FOR-TRUST", FORWARDED_FOR_RE, "MAJOR",
     "Client-controlled X-Forwarded-For header used directly (spoofable IP for rate limits, audit or allowlists).",
     "Use the framework's trusted client IP (e.g. Express req.ip with an explicit 'trust proxy' setting).", "CWE-348", "A04:2021-Insecure-Design"),
    ("SEC-URL-PREFIX-BYPASS", ALLOWLIST_INCLUDES_RE, "MAJOR",
     "URL allowlist checked with substring .includes(), bypassable with e.g. https://evil.com/?https://allowed.com.",
     "Parse with new URL() and compare the exact origin against the allowlist.", "CWE-601", "A01:2021-Broken-Access-Control"),
    ("SEC-NOSQLI", NOSQL_FILTER_TAINT_RE, "MAJOR",
     "Request value used as a MongoDB query filter without a type check; an object like {\"$ne\": null} matches every document.",
     "Coerce to the expected type (String(id) / ObjectId) or validate with a schema before querying.", "CWE-943", "A03:2021-Injection"),
]


_MAJOR_RE = re.compile(r"(\d+)")


def _major(spec: str) -> int:
    m = _MAJOR_RE.search(spec or "")
    return int(m.group(1)) if m else 0


def drop_safe_yaml_load(records: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """js-yaml 4+ made yaml.load safe by default; keep the code-exec lead only for js-yaml 3.x projects."""
    versions = [
        (rec.get("manifest") or {}).get("dep_versions", {}).get("js-yaml", "")
        for rec in records if (rec.get("manifest") or {}).get("kind") == "npm"
    ]
    if not any(v and _major(v) >= 4 for v in versions) or any(v and _major(v) < 4 for v in versions):
        return findings
    return [f for f in findings if not (f["rule_id"] == "SEC-CODE-EXEC" and "yaml.load" in (f.get("evidence") or ""))]
