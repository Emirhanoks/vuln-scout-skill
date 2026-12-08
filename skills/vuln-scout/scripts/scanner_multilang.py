#!/usr/bin/env python3
"""Multi-language SAST, intra-procedural taint, secrets, and brace-complexity scanner."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from scanner_js_rules import EXTRA_SAST_CHECKS, is_static_html_literal, refine_js_finding_confidence
from scanner_polyglot_rules import scan_polyglot_file
from scanner_config import CODE_LANGS, ENV_EXAMPLE_FILES, MAX_LINE_LEN, is_mock_value, make_finding

SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b([a-z0-9_]*(?:secret|token|api[_-]?key|apikey|password|passwd|pwd|private[_-]?key|auth[_-]?key|client[_-]?secret|jwt[_-]?secret|signing[_-]?key|access[_-]?key)[a-z0-9_]*)\b\s*[:=]\s*(['"`])([^\2\r\n]{10,200})\2"""
)

KNOWN_SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], str, str]] = [
    ("SEC-PEM-KEY", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), "BLOCKER", "Private key material committed in source"),
    ("SEC-AWS-KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "BLOCKER", "AWS access key ID detected in source"),
    ("SEC-GH-TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{20,})\b"), "BLOCKER", "GitHub token detected in source"),
    ("SEC-STRIPE-KEY", re.compile(r"\b(?:sk_live|rk_live)_[0-9a-zA-Z]{20,}\b"), "BLOCKER", "Stripe live API key detected in source"),
    ("SEC-SLACK-TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "BLOCKER", "Slack token detected in source"),
    ("SEC-AI-KEY", re.compile(r"\b(?:sk-proj-|sk-ant-)[A-Za-z0-9_-]{20,}\b"), "BLOCKER", "AI provider API key detected in source"),
    ("SEC-GOOGLE-KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "CRITICAL", "Google API key detected in source"),
    ("SEC-DB-URI", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]{4,}@[^/\s]+"), "BLOCKER", "Database URI with embedded credentials"),
]

SQL_INTERP_RE = re.compile(r"""(?i)(?:\b(?:select\b[^;\n]{0,80}\bfrom|insert\s+into|update\b[^;\n]{0,60}\bset|delete\s+from|(?:drop|alter|create)\s+(?:table|database|schema|index|role|user))\b[^;\n]{0,120}(?:\$\{[^}]+\}|\+\s*[a-zA-Z_][a-zA-Z0-9_.]*|%\s*\(?[a-zA-Z_]))|(?:(?:query|execute|raw|\$(?:query|execute)RawUnsafe)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|f["'][^"']*\{[^}]+\}[^"']*["']))""")
SAFE_TAGGED_SQL_RE = re.compile(r"""(?:\$(?:query|execute)Raw|\b(?:Prisma|db|tx)\.sql|\bsql)\s*`""")
SAFE_TEMPLATE_INT_RE = re.compile(r"""\$\{\s*(?:Number|parseInt)\s*\([^}]+\)\s*\}""")
NOSQL_WHERE_RE = re.compile(r"""\$where\s*:""")
CMD_EXEC_RE = re.compile(r"""(?:(?<!\.)\b(?:exec|execSync|shell_exec|system|passthru|proc_open|popen)\s*\(|(?:\b(?:child_process|cp|proc|os)|Runtime\.getRuntime\(\))\.(?:exec|execSync|system|popen)\s*\()""")
XSS_SINK_RE = re.compile(r"""(?:dangerouslySetInnerHTML\s*=\s*\{\{|\bv-html\s*=|\.(?:innerHTML|outerHTML)\s*=(?!=)|document\.write\s*\()""")
XSS_SANITIZER_RE = re.compile(r"""\b(?:DOMPurify\.sanitize|sanitizeHtml|xss|escapeHtml)\s*\(""")
EVAL_SINK_RE = re.compile(r"""(?:\beval\s*\(|\bnew\s+Function\s*\((?!(?:\s*(?:'[^'\n]*'|"[^"\n]*")\s*,?)+\s*\))|\bunserialize\s*\(|\bBinaryFormatter\b|\byaml\.load\s*\()""")
WEAK_HASH_RE = re.compile(r"""(?:\bcreateHash\s*\(\s*['"](?:md5|sha1)['"]|\bhash\s*\(\s*['"](?:md5|sha1)['"]|\bMessageDigest\.getInstance\s*\(\s*['"](?:MD5|SHA-1)['"])""")
SSRF_SINK_RE = re.compile(r"""\b(?:fetch|axios\.(?:get|post|put|delete|request)|needle\.(?:get|post|put|delete|request)|http\.Get)\s*\([^)]*\breq\.(?:query|body|params)\b""")
URL_PREFIX_BYPASS_RE = re.compile(r"""\b(?:url\.href|targetUrl|redirectUrl|nextUrl)\s*\.startsWith\s*\(\s*(?!['"]/(?!/)['"]|['"]https?://[^'"]+/\s*['"])""")
FORWARDED_HOST_RE = re.compile(r"""(?i)(?:headers\.get\s*\(\s*['"]x-forwarded-host['"]\)|headers\[\s*['"]x-forwarded-host['"]\s*\]|\.header\s*\(\s*['"]x-forwarded-host['"]\))""")
NODE_URL_PATHNAME_RE = re.compile(r"""\bnew\s+URL\s*\([^)]*import\.meta\.url[^)]*\)\.pathname\b""")
ANDROID_CLEARTEXT_RE = re.compile(r"""(?:\bcleartextTrafficPermitted\s*=\s*["']true["']|\bandroid:usesCleartextTraffic\s*=\s*["']true["'])""")
ANDROID_DEBUGGABLE_RE = re.compile(r"""\bandroid:debuggable\s*=\s*["']true["']""")
DB_URI_CRED_RE = re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://([^/\s:@]+):([^/\s@]{4,})@[^/\s]+")
ENV_PLACEHOLDER_RE = re.compile(r"(?:\$\{[^}]+\}|\{\{[^}]+\}\}|%[A-Za-z0-9_]+%|\$[A-Z_][A-Z0-9_]{2,}|<[A-Za-z0-9_-]+>)")
PATH_TRAV_RE = re.compile(r"""\b(?:readFile|readFileSync|createReadStream|sendFile|unlinkSync)\s*\([^)]*\breq\.(?:query|params|body)\b""")
TLS_DISABLE_RE = re.compile(r"""(?:rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"])""")
CORS_WILDCARD_RE = re.compile(r"""(?i)(?:origin\s*:\s*['"]\*['"].*credentials\s*:\s*true|credentials\s*:\s*true.*origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[,:=]\s*['"]\*)""")
WEAK_RNG_RE = re.compile(r"""(?i)\b(?:token|secret|otp|pin|nonce|password|salt|session|key|reset)\w*[^;\n]{0,40}Math\.random\s*\(|Math\.random\s*\([^;\n]{0,40}(?:token|secret|otp|pin|nonce|password|salt|session)""")
PUBLIC_ADDRESS_RE = re.compile(r"^(?:0x[0-9a-fA-F]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|X[1-9A-HJ-NP-Za-km-z]{33})$")
JWT_DECODE_RE = re.compile(r"""\bjwt\.decode\s*\(""")
SHARP_FALLBACK_RE = re.compile(r"""process\.env(?:\.[A-Z0-9_]*(?:SECRET|JWT|TOKEN|API_KEY|PRIVATE|PASSWORD)[A-Z0-9_]*|\[['"][A-Z0-9_]*(?:SECRET|JWT|TOKEN|API_KEY|PRIVATE|PASSWORD)[A-Z0-9_]*['"]\])\s*(?:\|\||\?\?)\s*(['"`])(?!\1)[^'"`\r\n]{2,}\1""")
SHARP_MASS_ASSIGN_RE = re.compile(r"""(?:Object\.assign\s*\([^,\n]+,\s*req\.body\b|\.(?:create|update|insert|findByIdAndUpdate)\s*\(\s*req\.body\s*\))""")
SHARP_OPEN_REDIR_RE = re.compile(r"""\bres\.redirect\s*\([^)]*\breq\.(?:query|params|body)\b""")
LLM_PROMPT_INJ_RE = re.compile(r"""(?i)(?:system_?[pP]rompt|role\s*:\s*['"]system['"])[^;\n]{0,120}(?:\$\{[^}]*(?:req\.|user|input|query)|f["'][^"']*\{[^}]*(?:user|input|query)|\+\s*(?:req\.|user_?input))""")
LLM_UNSAFE_EXEC_RE = re.compile(r"""(?i)\b(?:eval|exec|execSync|query|execute)\s*\([^)]*(?:llm_output|ai_response|completion|choices\[0\])""")
EMPTY_CATCH_RE = re.compile(r"""\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}""")
GHA_EXPR_RE = re.compile(r"""\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|head_commit|commits|workflow_run)\.(?!number\b|id\b|draft\b)[^}]*\}\}""")
LOOP_HEADER_RE = re.compile(r"""^\s*(?:for|while)\s*\(""")
AWAIT_DB_RE = re.compile(r"""\bawait\s+(?:prisma|db|knex|sequelize|mongoose|[a-zA-Z_]*Repo(?:sitory)?)(?:\.[a-zA-Z_]+)+\s*\(""")

JS_DESTRUCT_TAINT_RE = re.compile(r"""\b(?:const|let|var)\s*\{\s*([^}]+)\s*\}\s*=\s*req\.(?:query|body|params)\b""")
JS_ASSIGN_TAINT_RE = re.compile(r"""\b(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*req\.(?:query|body|params)\b""")
JS_SQL_VAR_RE = re.compile(r"""\b(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}[^`]*`""", re.IGNORECASE)
JS_CALL_VAR_RE = re.compile(r"""\b(db\.query|prisma\.\$queryRawUnsafe|fetch|axios\.(?:get|post)|needle\.(?:get|post)|fs\.readFileSync|readFile|res\.redirect)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\b""")
JS_IMPORT_SPEC_RE = re.compile(r"""(?:from|require\s*\()\s*['"]([^'"]+)['"]""")
JS_REEXPORT_SPEC_RE = re.compile(r"""^\s*export\s+(?:\*|\{[^}]+\})\s+from\s+['"]([^'"]+)['"]""")

FUNC_BRACE_RE = re.compile(
    r"""^\s*(?:export\s+)?(?:default\s+)?(?:public|private|protected|internal|static|async|override|virtual|suspend|\s)*"""
    r"""(?:function\s+([A-Za-z_][A-Za-z0-9_]*)|(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*(?::[^=]+)?=>|func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)|fn\s+([A-Za-z_][A-Za-z0-9_]*)|(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\()"""
)
CONTROL_KW_RE = re.compile(r"""\b(?:if|else\s+if|for|while|case|catch|switch|\?\s|&&|\|\|)\b""")
STRING_LITERAL_RE = re.compile(r"""(['"`])(?:\\.|(?!\1).)*\1""")

SAST_CHECKS: List[Tuple[str, re.Pattern[str], str, str, str, str, str]] = [
    ("SEC-NOSQLI", NOSQL_WHERE_RE, "CRITICAL", "MongoDB $where operator executes JavaScript and risks NoSQL injection.", "Replace $where with standard operators.", "CWE-943", "A03:2021-Injection"),
    ("SEC-CODE-EXEC", EVAL_SINK_RE, "CRITICAL", "Dynamic code execution or unsafe deserialization sink detected.", "Remove eval/new Function/unsafe deserializers.", "CWE-94", "A03:2021-Injection"),
    ("SEC-WEAK-HASH", WEAK_HASH_RE, "MAJOR", "Weak cryptographic hash algorithm (MD5/SHA-1) detected.", "Use SHA-256/SHA-3 or argon2/bcrypt.", "CWE-328", "A02:2021-Cryptographic-Failures"),
    ("SEC-SSRF", SSRF_SINK_RE, "CRITICAL", "Outbound HTTP request uses unvalidated request input (SSRF risk).", "Validate target against host/scheme allowlist.", "CWE-918", "A10:2021-SSRF"),
    ("SEC-URL-PREFIX-BYPASS", URL_PREFIX_BYPASS_RE, "MAJOR", "URL string prefix check (.startsWith) can be bypassed via sibling domains (e.g. base.evil.com).", "Parse with new URL() and compare exact .origin (and pathname prefix with trailing slash).", "CWE-918", "A10:2021-SSRF"),
    ("SEC-PATH-TRAVERSAL", PATH_TRAV_RE, "CRITICAL", "Filesystem access uses unvalidated request input (Path Traversal).", "Canonicalize path and verify base prefix.", "CWE-22", "A01:2021-Broken-Access-Control"),
    ("SEC-TLS-DISABLED", TLS_DISABLE_RE, "CRITICAL", "TLS certificate verification disabled.", "Remove TLS bypass and configure trusted certificates.", "CWE-295", "A02:2021-Cryptographic-Failures"),
    ("SEC-CORS-WILDCARD", CORS_WILDCARD_RE, "MAJOR", "Overly permissive CORS wildcard configuration detected.", "Restrict origin to an explicit allowlist.", "CWE-942", "A05:2021-Security-Misconfiguration"),
    ("SEC-WEAK-RNG", WEAK_RNG_RE, "MAJOR", "Non-cryptographic Math.random() used in security-sensitive context.", "Use crypto.randomBytes() or randomUUID().", "CWE-330", "A02:2021-Cryptographic-Failures"),
    ("SEC-SHARP-FALLBACK-SECRET", SHARP_FALLBACK_RE, "CRITICAL", "Fail-open hardcoded fallback secret when env var is unset.", "Fail fast on missing secret env var.", "CWE-1188", "A07:2021-Auth-Failures"),
    ("SEC-SHARP-MASS-ASSIGN", SHARP_MASS_ASSIGN_RE, "MAJOR", "Unvalidated req.body passed directly into assignment or ORM mutation.", "Explicitly pick allowlisted fields via Zod/schema.", "CWE-915", "API3:2023-Broken-Object-Property"),
    ("SEC-SHARP-OPEN-REDIRECT", SHARP_OPEN_REDIR_RE, "MAJOR", "res.redirect() uses unvalidated request input (Open Redirect).", "Allowlist target paths or validate same-origin URLs.", "CWE-601", "A01:2021-Broken-Access-Control"),
    ("SEC-LLM-PROMPT-INJ", LLM_PROMPT_INJ_RE, "MAJOR", "User input interpolated directly into LLM system prompt.", "Keep system instructions static and isolate user input.", "CWE-77", "OWASP-LLM01:2025"),
    ("SEC-LLM-UNSAFE-EXEC", LLM_UNSAFE_EXEC_RE, "CRITICAL", "LLM output passed directly to execution or SQL sink.", "Validate structured output before execution.", "CWE-94", "OWASP-LLM05:2025"),
    *EXTRA_SAST_CHECKS,
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _scan_brace_block(lines: List[str], start: int) -> Tuple[int, int, int, bool]:
    n = len(lines)
    depth = max_depth = branches = 0
    opened = False
    j = start
    while j < n and (j - start) < 500:
        cur = lines[j]
        if len(cur) <= MAX_LINE_LEN and not cur.strip().startswith(("//", "*", "/*")):
            clean = STRING_LITERAL_RE.sub("", cur).split("//", 1)[0]
            if "{" in clean:
                opened = True
            depth += clean.count("{") - clean.count("}")
            max_depth = max(max_depth, depth)
            branches += len(CONTROL_KW_RE.findall(clean))
        j += 1
        if opened and depth <= 0:
            break
    return j, j - start, branches, max_depth > 5


def analyze_brace_functions(rel_path: str, lines: List[str], is_test: bool) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    findings: List[Dict[str, Any]] = []
    metrics: List[Dict[str, Any]] = []
    if is_test:
        return findings, metrics
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]
        if len(line) > MAX_LINE_LEN or line.strip().startswith(("//", "*", "/*")):
            i += 1
            continue
        m = FUNC_BRACE_RE.match(line)
        lookahead = "".join(lines[i : min(n, i + 4)])
        if m and "{" in lookahead and ";" not in line.split("{")[0]:
            fn_name = next((g for g in m.groups() if g), "anonymous")
            next_i, fn_loc, branches, deep_nest = _scan_brace_block(lines, i)
            metrics.append({"file": rel_path, "name": fn_name, "line": i + 1, "loc": fn_loc, "cognitive_complexity": branches})
            if fn_loc > 70:
                findings.append(make_finding("SMELL-LONG-FUNC", "MAJOR", "CODE_SMELL", (rel_path, i + 1), {
                    "message": f"Function '{fn_name}' is {fn_loc} lines long (> 70).", "remediation": "Extract cohesive blocks into helpers.",
                }))
            if branches > 15 or deep_nest:
                findings.append(make_finding("SMELL-COMPLEX-FUNC", "MAJOR", "CODE_SMELL", (rel_path, i + 1), {
                    "message": f"Function '{fn_name}' has high branching/nesting (branches={branches}).", "remediation": "Flatten nesting with early returns.",
                }))
            i = max(i + 1, next_i)
            continue
        i += 1
    return findings, metrics


_PLACEHOLDER_CRED_RE = re.compile(r"^(?:[A-Z][A-Z0-9_]{2,}|password|passwd|pass|pwd|secret|changeme|your[_-]?password)$")


def _is_env_or_mock_db_uri(raw: str) -> bool:
    dm = DB_URI_CRED_RE.search(raw)
    if not dm:
        return False
    pwd = dm.group(2)
    return bool(ENV_PLACEHOLDER_RE.search(pwd) or is_mock_value(pwd) or _PLACEHOLDER_CRED_RE.match(pwd))


def _known_secret_hits(rel_path: str, idx: int, raw: str, is_test: bool) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    for rule_id, pat, sev, msg in KNOWN_SECRET_PATTERNS:
        m = pat.search(raw)
        if not m or is_mock_value(raw) or is_mock_value(m.group(0)) or (rule_id == "SEC-DB-URI" and _is_env_or_mock_db_uri(raw)):
            continue
        test_sev = "MINOR" if rule_id == "SEC-PEM-KEY" else "MAJOR"
        hits.append(make_finding(rule_id, test_sev if is_test else sev, "SECURITY", (rel_path, idx), {
            "message": f"{msg} (test fixture: confirm it is throwaway and never trusted)" if is_test else msg,
            "remediation": "Revoke credential immediately and move to secret manager.",
            "cwe": "CWE-798", "owasp": "A07:2021-Auth-Failures", "evidence": raw,
        }))
    return hits


def _check_secrets_on_line(rel_path: str, idx: int, raw: str, is_test: bool) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if "re.compile(" in raw or "new RegExp(" in raw:
        return findings
    findings.extend(_known_secret_hits(rel_path, idx, raw, is_test))
    for m in SECRET_ASSIGN_RE.finditer(raw):
        var_name, _, val = m.groups()
        if not is_mock_value(val) and len(val) >= 20 and shannon_entropy(val) >= 4.2 and " " not in val and not PUBLIC_ADDRESS_RE.match(val):
            findings.append(make_finding("SEC-HIGH-ENTROPY", "MINOR" if is_test else "CRITICAL", "SECURITY", (rel_path, idx), {
                "message": f"High-entropy literal assigned to sensitive identifier '{var_name}'.",
                "remediation": "Load secrets from environment/secret storage.", "cwe": "CWE-798", "owasp": "A07:2021-Auth-Failures",
            }))
    return findings


def _check_gha_line(rel_path: str, idx: int, raw: str, state: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Track YAML run: blocks and flag untrusted GitHub event interpolation inside shell run:."""
    findings: List[Dict[str, Any]] = []
    stripped = raw.strip()
    indent = len(raw) - len(raw.lstrip(" "))
    cur_run = state.get("gha_run_indent", -1)
    if re.match(r"^(?:-\s+)?run\s*:", stripped):
        state["gha_run_indent"] = indent + (2 if stripped.startswith("-") else 0)
    elif cur_run >= 0 and indent <= cur_run:
        state["gha_run_indent"] = -1

    in_run = state.get("gha_run_indent", -1) >= 0
    if in_run and GHA_EXPR_RE.search(stripped):
        findings.append(make_finding("CI-GHA-INJECTION", "CRITICAL", "SECURITY", (rel_path, idx), {
            "message": "Untrusted GitHub event expression interpolated in workflow `run:` step.",
            "remediation": "Bind untrusted expressions via `env:` instead of inline `${{ ... }}`.", "cwe": "CWE-78", "evidence": stripped,
        }))
    if "pull_request_target" in stripped:
        findings.append(make_finding("CI-GHA-PR-TARGET", "MAJOR", "SECURITY", (rel_path, idx), {
            "message": "Workflow uses 'pull_request_target'; verify PR head code is not executed.",
            "remediation": "Switch to 'pull_request' or isolate checkout.", "cwe": "CWE-284", "confidence": "Needs Verification",
        }))
    return findings


def _check_xml_line(rel_path: str, idx: int, raw: str, state: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if "re.compile(" in raw or state.get("is_test"):
        return findings
    if "<domain-config" in raw:
        state["xml_domain_cfg"] = True
    elif "</domain-config>" in raw:
        state["xml_domain_cfg"] = False
    if ANDROID_CLEARTEXT_RE.search(raw) and not state.get("xml_domain_cfg", False):
        findings.append(make_finding("SEC-ANDROID-CLEARTEXT", "MAJOR", "SECURITY", (rel_path, idx), {
            "message": "Global Android cleartext HTTP traffic permitted in XML configuration.",
            "remediation": "Set cleartextTrafficPermitted=\"false\" on <base-config> for release builds.",
            "cwe": "CWE-319", "owasp": "A02:2021-Cryptographic-Failures", "evidence": raw,
        }))
    if ANDROID_DEBUGGABLE_RE.search(raw):
        findings.append(make_finding("SEC-ANDROID-DEBUGGABLE", "CRITICAL", "SECURITY", (rel_path, idx), {
            "message": "Android manifest enables android:debuggable=\"true\".",
            "remediation": "Remove android:debuggable=\"true\" from production manifest.",
            "cwe": "CWE-489", "owasp": "A05:2021-Security-Misconfiguration", "evidence": raw,
        }))
    return findings


def _check_dockerfile_line(rel_path: str, idx: int, low: str, raw: str, state: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], bool]:
    findings: List[Dict[str, Any]] = []
    parts = low.split()
    if low.startswith("from ") and len(parts) > 1:
        img = parts[1]
        stages = state.setdefault("docker_stages", set())
        if "as" in parts and parts.index("as") + 1 < len(parts):
            stages.add(parts[parts.index("as") + 1])
        if img not in stages and (":latest" in img or (":" not in img and "@" not in img)):
            conf = "Needs Verification" if "distroless" in img else "High"
            findings.append(make_finding("INFRA-DOCKER-LATEST", "MINOR", "SECURITY", (rel_path, idx), {
                "message": "Dockerfile base image is unpinned or uses ':latest'.", "remediation": "Pin explicit tag or digest.",
                "cwe": "CWE-1104", "confidence": conf, "evidence": raw,
            }))
    if "chmod 777" in low:
        findings.append(make_finding("INFRA-DOCKER-CHMOD777", "MAJOR", "SECURITY", (rel_path, idx), {
            "message": "Overly permissive 'chmod 777' in Dockerfile.", "remediation": "Use least-privilege permissions.", "cwe": "CWE-732",
        }))
    non_root = low.startswith("user ") and len(parts) > 1 and parts[1] not in {"root", "0", "0:0"}
    return findings, non_root


def _check_infra_line(rel_path: str, lang: str, idx: int, raw: str, state: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], bool]:
    stripped = raw.strip()
    if lang == "Dockerfile":
        return _check_dockerfile_line(rel_path, idx, stripped.lower(), raw, state)
    if lang == "XML":
        return _check_xml_line(rel_path, idx, raw, state), False
    if rel_path.replace("\\", "/").startswith(".github/workflows/") and lang == "YAML":
        return _check_gha_line(rel_path, idx, raw, state), False
    return [], False


def _track_js_taint(raw: str, req_tainted: Set[str], sql_tainted: Set[str]) -> None:
    if FUNC_BRACE_RE.match(raw):
        req_tainted.clear()
        sql_tainted.clear()
    dm = JS_DESTRUCT_TAINT_RE.search(raw)
    if dm:
        for part in dm.group(1).split(","):
            ident = part.split(":")[-1].split("=")[0].strip()
            if ident:
                req_tainted.add(ident)
    am = JS_ASSIGN_TAINT_RE.search(raw)
    if am:
        req_tainted.add(am.group(1))
    sm = JS_SQL_VAR_RE.search(raw)
    if sm and not SAFE_TEMPLATE_INT_RE.search(raw) and not SAFE_TAGGED_SQL_RE.search(raw):
        sql_tainted.add(sm.group(1))


def _check_tainted_js_calls(
    rel_path: str, idx: int, raw: str, req_tainted: Set[str], sql_tainted: Set[str]
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for call, var in JS_CALL_VAR_RE.findall(raw):
        if call in {"db.query", "prisma.$queryRawUnsafe"} and var in sql_tainted:
            findings.append(make_finding("SEC-SQLI-INTERP", "BLOCKER", "SECURITY", (rel_path, idx), {
                "message": f"Tainted SQL variable '{var}' passed to {call}().", "remediation": "Use parameterized queries.",
                "cwe": "CWE-89", "owasp": "A03:2021-Injection", "evidence": raw,
            }))
        elif var in req_tainted:
            rule_map = {
                "fetch": ("SEC-SSRF", "CRITICAL", "CWE-918", "Tainted request variable passed to fetch() (SSRF)."),
                "axios.get": ("SEC-SSRF", "CRITICAL", "CWE-918", "Tainted request variable passed to axios.get() (SSRF)."),
                "axios.post": ("SEC-SSRF", "CRITICAL", "CWE-918", "Tainted request variable passed to axios.post() (SSRF)."),
                "needle.get": ("SEC-SSRF", "CRITICAL", "CWE-918", "Tainted request variable passed to needle.get() (SSRF)."),
                "needle.post": ("SEC-SSRF", "CRITICAL", "CWE-918", "Tainted request variable passed to needle.post() (SSRF)."),
                "fs.readFileSync": ("SEC-PATH-TRAVERSAL", "CRITICAL", "CWE-22", "Tainted request variable in fs.readFileSync()."),
                "readFile": ("SEC-PATH-TRAVERSAL", "CRITICAL", "CWE-22", "Tainted request variable in readFile()."),
                "res.redirect": ("SEC-SHARP-OPEN-REDIRECT", "MAJOR", "CWE-601", "Tainted request variable in res.redirect()."),
            }
            if call in rule_map:
                rid, sev, cwe, msg = rule_map[call]
                findings.append(make_finding(rid, sev, "SECURITY", (rel_path, idx), {
                    "message": msg, "remediation": "Validate/allowlist input before passing to sink.", "cwe": cwe, "evidence": raw,
                }))
    return findings


def _check_code_line_sast(rel_path: str, idx: int, raw: str, in_loop: bool, has_proxy_trust: bool = False) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if "re.compile(" in raw or "new RegExp(" in raw:
        return findings
    if SQL_INTERP_RE.search(raw) and not SAFE_TEMPLATE_INT_RE.search(raw) and not SAFE_TAGGED_SQL_RE.search(raw):
        findings.append(make_finding("SEC-SQLI-INTERP", "BLOCKER", "SECURITY", (rel_path, idx), {
            "message": "SQL statement built via string interpolation/concatenation.",
            "remediation": "Use parameterized queries.", "cwe": "CWE-89", "owasp": "A03:2021-Injection", "evidence": raw,
        }))
    if XSS_SINK_RE.search(raw) and not XSS_SANITIZER_RE.search(raw) and not is_static_html_literal(raw):
        findings.append(make_finding("SEC-XSS-SINK", "CRITICAL", "SECURITY", (rel_path, idx), {
            "message": "Raw HTML/DOM injection sink detected.",
            "remediation": "Escape safely or sanitize with DOMPurify.", "cwe": "CWE-79", "owasp": "A03:2021-Injection", "evidence": raw,
        }))
    for rule_id, pat, sev, msg, rem, cwe, owasp in SAST_CHECKS:
        if pat.search(raw):
            findings.append(make_finding(rule_id, sev, "SECURITY", (rel_path, idx), {
                "message": msg, "remediation": rem, "cwe": cwe, "owasp": owasp, "evidence": raw,
            }))
    if CMD_EXEC_RE.search(raw) and ("${" in raw or "+" in raw or "f\"" in raw or "f'" in raw):
        findings.append(make_finding("SEC-CMD-INJ", "CRITICAL", "SECURITY", (rel_path, idx), {
            "message": "Dynamic command execution with interpolated arguments.",
            "remediation": "Use execFile/spawn with an argument array.", "cwe": "CWE-78", "owasp": "A03:2021-Injection", "evidence": raw,
        }))
    if JWT_DECODE_RE.search(raw):
        findings.append(make_finding("SEC-JWT-UNVERIFIED", "CRITICAL", "SECURITY", (rel_path, idx), {
            "message": "jwt.decode() reads claims without verifying signature.",
            "remediation": "Use jwt.verify() with an explicit algorithm allowlist.", "cwe": "CWE-347", "confidence": "Needs Verification",
        }))
    if EMPTY_CATCH_RE.search(raw):
        findings.append(make_finding("BUG-EMPTY-CATCH", "MAJOR", "BUG", (rel_path, idx), {
            "message": "Empty catch block silently swallows errors.", "remediation": "Log or handle failure explicitly.", "cwe": "CWE-391",
        }))
    if not has_proxy_trust and FORWARDED_HOST_RE.search(raw):
        findings.append(make_finding("SEC-FORWARDED-HOST-TRUST", "MAJOR", "SECURITY", (rel_path, idx), {
            "message": "Untrusted x-forwarded-host header read without explicit proxy-trust validation.",
            "remediation": "Enforce a configured TRUST_PROXY allowlist or fixed public base URL.",
            "cwe": "CWE-346", "owasp": "A01:2021-Broken-Access-Control", "confidence": "Needs Verification", "evidence": raw,
        }))
    if in_loop and AWAIT_DB_RE.search(raw):
        findings.append(make_finding("PERF-LOOP-AWAIT-DB", "MAJOR", "CODE_SMELL", (rel_path, idx), {
            "message": "Awaited DB query inside loop risks N+1 latency.",
            "remediation": "Batch query before loop.", "confidence": "Needs Verification",
        }))
    return findings


def _update_comment_streak(rel_path: str, idx: int, stripped: str, streak: int, start: int) -> Tuple[int, int, List[Dict[str, Any]]]:
    is_cmt = stripped.startswith(("//", "#")) and not stripped.startswith(("#!", "# ---", "///"))
    has_syntax = any(tok in stripped for tok in (";", "{", "}", "def ", "function ", "const ", "return ", "import ", "=>"))
    if is_cmt and has_syntax:
        return streak + 1, (idx if streak == 0 else start), []
    if streak >= 4:
        return 0, 0, [make_finding("DEAD-COMMENT-BLOCK", "MINOR", "DEAD_CODE", (rel_path, start), {
            "message": f"Commented-out code block ({streak} lines) clutters codebase.", "remediation": "Remove obsolete commented code.",
        })]
    return 0, 0, []


def _scan_js_imports(lang: str, raw: str, imported_specs: List[str], reexported_specs: List[str]) -> None:
    if lang in {"JavaScript", "JavaScript (JSX)", "TypeScript", "TypeScript (TSX)"}:
        imported_specs.extend(JS_IMPORT_SPEC_RE.findall(raw))
        reexported_specs.extend(JS_REEXPORT_SPEC_RE.findall(raw))


def _check_js_cross_platform_bugs(rel_path: str, lang: str, idx: int, raw: str) -> List[Dict[str, Any]]:
    if "re.compile(" in raw or lang not in {"JavaScript", "JavaScript (JSX)", "TypeScript", "TypeScript (TSX)"}:
        return []
    if NODE_URL_PATHNAME_RE.search(raw):
        return [make_finding("BUG-NODE-URL-PATHNAME", "MAJOR", "BUG", (rel_path, idx), {
            "message": "new URL(..., import.meta.url).pathname breaks on Windows (produces '/C:/...' leading slash).",
            "remediation": "Use fileURLToPath(new URL(..., import.meta.url)) from 'node:url'.",
            "cwe": "CWE-73", "evidence": raw,
        })]
    return []


def _scan_active_line(
    meta: Tuple[str, str, int, bool, bool], raw: str, stripped: str, state: Dict[str, Any]
) -> Tuple[List[Dict[str, Any]], bool]:
    rel_path, lang, idx, is_test, skip_secrets = meta
    findings: List[Dict[str, Any]] = []
    _scan_js_imports(lang, raw, state["imported_specs"], state["reexported_specs"])
    if not skip_secrets:
        findings.extend(_check_secrets_on_line(rel_path, idx, raw, is_test))
    infra_hits, non_root = _check_infra_line(rel_path, lang, idx, raw, state)
    findings.extend(infra_hits)
    findings.extend(_check_js_cross_platform_bugs(rel_path, lang, idx, raw))
    if state["run_code_sast"]:
        _track_js_taint(raw, state["req_tainted"], state["sql_tainted"])
        state["loop_depth"] = 12 if LOOP_HEADER_RE.match(raw) else max(0, state["loop_depth"] - 1)
        findings.extend(_check_code_line_sast(rel_path, idx, raw, state["loop_depth"] > 0, state["has_proxy_trust"]))
        findings.extend(_check_tainted_js_calls(rel_path, idx, raw, state["req_tainted"], state["sql_tainted"]))
    return findings, non_root


def scan_lines_sast_and_secrets(rel_path: str, lang: str, lines: List[str], is_test: bool) -> Dict[str, Any]:
    """Run line-level SAST, intra-procedural JS taint, secrets, and import extraction."""
    findings: List[Dict[str, Any]] = []
    file_name_low = Path(rel_path).name.lower()
    skip_secrets = file_name_low in ENV_EXAMPLE_FILES or file_name_low.endswith(".example")
    comment_streak = comment_start = 0
    has_non_root_user = False
    joined_low = "\n".join(lines).lower()
    state: Dict[str, Any] = {
        "imported_specs": [], "reexported_specs": [], "req_tainted": set(),
        "sql_tainted": set(), "loop_depth": 0, "gha_run_indent": -1,
        "xml_domain_cfg": False, "is_test": is_test,
        "has_proxy_trust": any(k in joined_low for k in ("trustproxy", "trust_proxy", "trustedproxies")),
        "run_code_sast": lang in CODE_LANGS and not is_test and lang != "Python",
    }

    for idx, raw in enumerate(lines, start=1):
        if len(raw) > MAX_LINE_LEN:
            continue
        stripped = raw.strip()
        comment_streak, comment_start, cmt_hits = _update_comment_streak(rel_path, idx, stripped, comment_streak, comment_start)
        findings.extend(cmt_hits)
        if stripped and not stripped.startswith(("//", "/*", "*", "<!--")):
            line_hits, non_root = _scan_active_line((rel_path, lang, idx, is_test, skip_secrets), raw, stripped, state)
            findings.extend(line_hits)
            has_non_root_user = has_non_root_user or non_root

    findings.extend(_update_comment_streak(rel_path, len(lines) + 1, "", comment_streak, comment_start)[2])
    if lang == "Dockerfile" and not has_non_root_user:
        findings.append(make_finding("INFRA-DOCKER-ROOT", "MAJOR", "SECURITY", (rel_path, 1), {
            "message": "Dockerfile does not switch to a non-root USER.", "remediation": "Add non-root USER before CMD.", "cwe": "CWE-250",
        }))
    refine_js_finding_confidence(lines, findings)
    poly_hits = scan_polyglot_file(rel_path, lang, lines, is_test)
    if poly_hits:
        seen = {(f["rule_id"], int(f["line"])) for f in findings}
        findings.extend(h for h in poly_hits if (h["rule_id"], int(h["line"])) not in seen)
    return {"findings": findings, "imported_specs": state["imported_specs"], "reexported_specs": state["reexported_specs"]}
