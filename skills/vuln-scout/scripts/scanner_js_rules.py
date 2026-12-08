#!/usr/bin/env python3
"""Extra JS/TS line rules and source-constancy confidence refinement."""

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
_STATIC_HTML_ASSIGN_RE = re.compile(r"""\.(?:innerHTML|outerHTML)\s*=\s*(?:'[^'\\\n]*'|"[^"\\\n]*")\s*;?\s*(?://.*)?$""")
_LOCAL_FILE_RE = re.compile(r"""\b(?:fs\.)?readFile(?:Sync)?\s*\(""")
_UNTRUSTED_HINT_RE = re.compile(r"""(?i)\b(?:req\.|request\.|body|query|params|user|input|upload|multipart|payload|cookie|header)""")
_MATH_RAND_RE = re.compile(r"""\bMath\.(?:random|floor|ceil|round)\s*\(""")
_CHECKSUM_HINT_RE = re.compile(r"""(?i)(?:\.md5|\.sha1|checksum|digest\s*\(\s*['"]hex['"]\s*\).*\.md5|readFile)""")
_CRED_HINT_RE = re.compile(r"""(?i)\b(?:password|passwd|pwd|secret|token|auth|session)\b""")


def _major(spec: str) -> int:
    m = _MAJOR_RE.search(spec or "")
    return int(m.group(1)) if m else 0


def is_static_html_literal(raw: str) -> bool:
    """True when .innerHTML/.outerHTML assigns a pure constant string literal with no concatenation."""
    return bool(_STATIC_HTML_ASSIGN_RE.search(raw))


def _window_text(lines: List[str], line_no: int, before: int = 8, after: int = 3) -> str:
    lo = max(0, line_no - 1 - before)
    hi = min(len(lines), line_no + after)
    return "\n".join(lines[lo:hi])


def _is_local_source_finding(rule_id: str, ev: str, win: str) -> bool:
    if rule_id == "SEC-CODE-EXEC" and "yaml.load" in ev:
        return bool(_LOCAL_FILE_RE.search(win)) and not bool(re.search(r"""\b(?:req\.|request\.|body|upload|multipart)""", win))
    if rule_id == "SEC-CODE-EXEC" and "eval(" in ev:
        return bool(_MATH_RAND_RE.search(win)) and not bool(_UNTRUSTED_HINT_RE.search(win))
    if rule_id == "SEC-WEAK-HASH":
        return bool(_CHECKSUM_HINT_RE.search(win)) and not bool(_CRED_HINT_RE.search(win))
    return False


def refine_js_finding_confidence(lines: List[str], findings: List[Dict[str, Any]]) -> None:
    """Downgrade findings whose sink input is visibly a local repo file, constant math, or file checksum."""
    for f in findings:
        if f.get("confidence") != "High":
            continue
        win = _window_text(lines, int(f.get("line") or 1))
        if _is_local_source_finding(str(f.get("rule_id") or ""), str(f.get("evidence") or ""), win):
            f["confidence"] = "Needs Verification"


def drop_safe_yaml_load(records: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """js-yaml 4+ made yaml.load safe by default; keep the code-exec lead only for js-yaml 3.x projects."""
    versions = [
        (rec.get("manifest") or {}).get("dep_versions", {}).get("js-yaml", "")
        for rec in records if (rec.get("manifest") or {}).get("kind") == "npm"
    ]
    if not any(v and _major(v) >= 4 for v in versions) or any(v and _major(v) < 4 for v in versions):
        return findings
    return [f for f in findings if not (f["rule_id"] == "SEC-CODE-EXEC" and "yaml.load" in (f.get("evidence") or ""))]
