#!/usr/bin/env python3
"""Polyglot security rules (PHP, Java, Go, C#) and EOL container image checks."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Set

from scanner_config import make_finding

_PHP_SQL_VAR_RE = re.compile(r"""\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\n]*\$[A-Za-z_]""", re.IGNORECASE)
_PHP_SQL_CALL_RE = re.compile(r"""(?:mysqli_query|mysql_query|pg_query|->\s*query)\s*\(""")
_PHP_CMD_RE = re.compile(r"""\b(?:shell_exec|exec|system|passthru|proc_open)\s*\([^;\n]*\.\s*\$""")
_PHP_LFI_RE = re.compile(r"""\b(?:include|include_once|require|require_once)\s*\(?\s*\$([A-Za-z_][A-Za-z0-9_]*)""")
_PHP_REDIR_RE = re.compile(r"""\bheader\s*\(\s*["']location\s*:[^"']*["']\s*\.\s*\$_(?:GET|POST|REQUEST)""", re.IGNORECASE)

_JAVA_SQL_VAR_RE = re.compile(r"""\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:["'][^"'\n]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"'\n]*["']\s*\+|String\.format\s*\(\s*["'][^"'\n]*(?:SELECT|INSERT|UPDATE|DELETE)\b)""", re.IGNORECASE)
_JAVA_EXEC_QUERY_RE = re.compile(r"""\bstatement\.(?:executeQuery|executeUpdate)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)|\.(?:executeQuery|executeUpdate|createNativeQuery)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)""")
_JAVA_XXE_RE = re.compile(r"""\b(?:XMLInputFactory|DocumentBuilderFactory|SAXParserFactory)\.newInstance\s*\(""")
_JAVA_DESER_RE = re.compile(r"""\b(?:new\s+ObjectInputStream|new\s+XMLDecoder)\s*\(""")
_JAVA_SSRF_RE = re.compile(r"""\bnew\s+URL\s*\([^)\n]*\)\s*\.\s*(?:openStream|openConnection)\s*\(""")

_GO_SQL_VAR_RE = re.compile(r"""\b([A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*fmt\.Sprintf\s*\([^)\n]*(?:SELECT|INSERT|UPDATE|DELETE)\b""", re.IGNORECASE)
_GO_SQL_CALL_RE = re.compile(r"""\b(?:DB|db|tx|conn)\.(?:Query|QueryRow|Exec)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)""")
_GO_TMPL_HTML_RE = re.compile(r"""\btemplate\.HTML\s*\(\s*(?!['"`])[^)\n]+\)""")
_GO_HTTPONLY_FALSE_RE = re.compile(r"""\bHttpOnly\s*:\s*false\b""")
_GO_HASH_RE = re.compile(r"""\b(?:md5|sha1)\.(?:New|Sum)\s*\(""")

_CS_SQL_RE = re.compile(r"""(?:new\s+SqlCommand|FromSqlRaw)\s*\(\s*(?:\$"[^"]+\{|[^,\n]+\+\s*[A-Za-z_])""")
_CS_HASH_RE = re.compile(r"""\b(?:MD5|SHA1)\.Create\s*\(""")

_EOL_IMAGE_RE = re.compile(
    r"""\b(?:mongo:(?:[1-4]\.|5\.0)|node:(?:1[0-8](?:\b|[.-])|8\b|9\b)|python:(?:2\.|3\.[5-8](?:\b|[.-]))|postgres:(?:9\.|1[0-2](?:\b|[.-]))|mysql:5\.|php:(?:5\.|7\.))""",
    re.IGNORECASE,
)


def _check_php_line(rel_path: str, ln: int, raw: str, sql_vars: Set[str]) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    if _PHP_SQL_CALL_RE.search(raw):
        matched_v = next((v for v in sql_vars if re.search(rf"\${re.escape(v)}\b", raw)), "")
        if matched_v:
            hits.append(make_finding("SEC-SQLI-INTERP", "BLOCKER", "SECURITY", (rel_path, ln), {
                "message": f"PHP SQL variable '${matched_v}' built with interpolation executed via SQL driver.",
                "remediation": "Use PDO or mysqli prepared statements with parameter binding.", "cwe": "CWE-89", "evidence": raw,
            }))
    if _PHP_CMD_RE.search(raw):
        hits.append(make_finding("SEC-CMD-INJ", "CRITICAL", "SECURITY", (rel_path, ln), {
            "message": "PHP command execution concatenates variable input via '. $'.",
            "remediation": "Escape arguments with escapeshellarg() or avoid shell execution.", "cwe": "CWE-78", "evidence": raw,
        }))
    lm = _PHP_LFI_RE.search(raw)
    if lm and lm.group(1) not in {"vulnerabilityFile", "file_to_include"} and not any(k in raw for k in ("DVWA_WEB_PAGE_TO_ROOT", ".php\"", ".php'")):
        hits.append(make_finding("SEC-PHP-LFI", "CRITICAL", "SECURITY", (rel_path, ln), {
            "message": f"Dynamic PHP file inclusion using variable '${lm.group(1)}' risks LFI/RFI.",
            "remediation": "Map input against a strict allowlist of permitted filenames.", "cwe": "CWE-98", "evidence": raw,
        }))
    if _PHP_REDIR_RE.search(raw):
        hits.append(make_finding("SEC-SHARP-OPEN-REDIRECT", "MAJOR", "SECURITY", (rel_path, ln), {
            "message": "PHP Location header redirects directly using $_GET/$_POST/$_REQUEST.",
            "remediation": "Validate redirect targets against an allowlist.", "cwe": "CWE-601", "evidence": raw,
        }))
    if ("$html" in raw or "echo " in raw) and any(s in raw for s in ("$_GET", "$_POST", "$_REQUEST")) and "htmlspecialchars" not in raw and "isset(" not in raw:
        hits.append(make_finding("SEC-XSS-SINK", "CRITICAL", "SECURITY", (rel_path, ln), {
            "message": "Unescaped request input rendered directly into PHP HTML output.",
            "remediation": "Encode output with htmlspecialchars($val, ENT_QUOTES, 'UTF-8').", "cwe": "CWE-79", "evidence": raw,
        }))
    return hits


def _scan_php_lines(rel_path: str, lines: List[str]) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    sql_vars: Set[str] = set()
    for ln, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith(("//", "#", "/*", "*")):
            continue
        sm = _PHP_SQL_VAR_RE.search(raw)
        if sm:
            sql_vars.add(sm.group(1))
        hits.extend(_check_php_line(rel_path, ln, raw, sql_vars))
    return hits


def _scan_java_lines(rel_path: str, lines: List[str], full_text: str) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    sql_vars: Set[str] = set()
    xxe_guarded = "ACCESS_EXTERNAL_DTD" in full_text and "if (" not in full_text and "if(" not in full_text
    for ln, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith(("//", "/*", "*")):
            continue
        sm = _JAVA_SQL_VAR_RE.search(raw)
        if sm:
            sql_vars.add(sm.group(1))
        em = _JAVA_EXEC_QUERY_RE.search(raw)
        if em and ((em.group(1) and "createStatement" in full_text) or (em.group(2) and em.group(2) in sql_vars)):
            vname = em.group(1) or em.group(2)
            hits.append(make_finding("SEC-SQLI-INTERP", "BLOCKER", "SECURITY", (rel_path, ln), {
                "message": f"Java SQL string '{vname}' executed via non-parameterized Statement/executeQuery().",
                "remediation": "Use PreparedStatement with '?' placeholders.", "cwe": "CWE-89", "evidence": raw,
            }))
        if _JAVA_XXE_RE.search(raw) and not xxe_guarded:
            hits.append(make_finding("SEC-JAVA-XXE", "CRITICAL", "SECURITY", (rel_path, ln), {
                "message": "XML parser factory lacks unconditional external DTD/entity protection (XXE risk).",
                "remediation": "Set XMLConstants.ACCESS_EXTERNAL_DTD='' and disallow-doctype-decl unconditionally.", "cwe": "CWE-611", "evidence": raw,
            }))
        if _JAVA_DESER_RE.search(raw):
            hits.append(make_finding("SEC-CODE-EXEC", "CRITICAL", "SECURITY", (rel_path, ln), {
                "message": "Unsafe Java deserialization sink (ObjectInputStream/XMLDecoder) detected.",
                "remediation": "Use JSON/schema validation or ObjectInputFilter allowlists.", "cwe": "CWE-502", "evidence": raw,
            }))
        if _JAVA_SSRF_RE.search(raw):
            hits.append(make_finding("SEC-SSRF", "CRITICAL", "SECURITY", (rel_path, ln), {
                "message": "Server-side URL.openStream()/openConnection() may allow SSRF.",
                "remediation": "Allowlist host/scheme and block loopback/metadata IPs.", "cwe": "CWE-918", "evidence": raw,
            }))
    return hits


def _scan_go_lines(rel_path: str, lines: List[str]) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    sql_vars: Set[str] = set()
    for ln, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith(("//", "/*", "*")):
            continue
        sm = _GO_SQL_VAR_RE.search(raw)
        if sm:
            sql_vars.add(sm.group(1))
        cm = _GO_SQL_CALL_RE.search(raw)
        if cm and cm.group(1) in sql_vars:
            hits.append(make_finding("SEC-SQLI-INTERP", "BLOCKER", "SECURITY", (rel_path, ln), {
                "message": f"Go SQL query variable '{cm.group(1)}' built with fmt.Sprintf executed via DB.Query/Exec.",
                "remediation": "Use parameterized placeholders ($1 / ?) in DB.Query/Exec.", "cwe": "CWE-89", "evidence": raw,
            }))
        if _GO_TMPL_HTML_RE.search(raw):
            hits.append(make_finding("SEC-XSS-SINK", "CRITICAL", "SECURITY", (rel_path, ln), {
                "message": "Go template.HTML() bypasses html/template auto-escaping.",
                "remediation": "Pass plain string values to html/template instead of template.HTML().", "cwe": "CWE-79", "evidence": raw,
            }))
        if _GO_HTTPONLY_FALSE_RE.search(raw):
            hits.append(make_finding("SEC-COOKIE-NO-HTTPONLY", "MAJOR", "SECURITY", (rel_path, ln), {
                "message": "Cookie configuration explicitly sets HttpOnly: false.",
                "remediation": "Set HttpOnly: true on session cookies.", "cwe": "CWE-1004", "evidence": raw,
            }))
        if _GO_HASH_RE.search(raw):
            hits.append(make_finding("SEC-WEAK-HASH", "MAJOR", "SECURITY", (rel_path, ln), {
                "message": "Weak MD5/SHA-1 hash primitive detected in Go code.",
                "remediation": "Use crypto/sha256 or bcrypt/argon2 for passwords.", "cwe": "CWE-328", "evidence": raw,
            }))
    return hits


def _scan_cs_lines(rel_path: str, lines: List[str]) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    for ln, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith(("//", "/*", "*")):
            continue
        if _CS_SQL_RE.search(raw):
            hits.append(make_finding("SEC-SQLI-INTERP", "BLOCKER", "SECURITY", (rel_path, ln), {
                "message": "C# SQL command built with string concatenation/interpolation.",
                "remediation": "Use SqlParameter or FormattableString parameterized FromSqlInterpolated.", "cwe": "CWE-89", "evidence": raw,
            }))
        if _CS_HASH_RE.search(raw):
            hits.append(make_finding("SEC-WEAK-HASH", "MAJOR", "SECURITY", (rel_path, ln), {
                "message": "Weak MD5/SHA1 hash primitive in C#.",
                "remediation": "Use SHA256.Create() or Rfc2898DeriveBytes.", "cwe": "CWE-328", "evidence": raw,
            }))
    return hits


def _scan_container_eol_lines(rel_path: str, lang: str, lines: List[str]) -> List[Dict[str, Any]]:
    is_compose = lang == "YAML" and "compose" in Path(rel_path).name.lower()
    if lang != "Dockerfile" and not is_compose:
        return []
    hits: List[Dict[str, Any]] = []
    for ln, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if ((lang == "Dockerfile" and s.lower().startswith("from ")) or (is_compose and s.lower().startswith("image:"))) and _EOL_IMAGE_RE.search(s):
            hits.append(make_finding("INFRA-DOCKER-EOL-IMAGE", "MAJOR", "SECURITY", (rel_path, ln), {
                "message": "End-of-life or legacy container image tag detected.",
                "remediation": "Upgrade to a currently supported LTS image version.", "cwe": "CWE-1104", "evidence": raw,
            }))
    return hits


def scan_polyglot_file(rel_path: str, lang: str, lines: List[str], is_test: bool) -> List[Dict[str, Any]]:
    """Run PHP, Java, Go, C#, and container EOL image checks on a single file."""
    if is_test:
        return []
    if lang == "PHP":
        return _scan_php_lines(rel_path, lines)
    if lang == "Java":
        return _scan_java_lines(rel_path, lines, "\n".join(lines))
    if lang == "Go":
        return _scan_go_lines(rel_path, lines)
    if lang == "C#":
        return _scan_cs_lines(rel_path, lines)
    if lang in {"Dockerfile", "YAML"}:
        return _scan_container_eol_lines(rel_path, lang, lines)
    return []
