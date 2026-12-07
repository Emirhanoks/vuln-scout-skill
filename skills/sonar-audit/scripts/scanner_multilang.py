#!/usr/bin/env python3
"""Multi-language SAST, secret entropy, infra, and brace-complexity scanner."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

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

SQL_INTERP_RE = re.compile(
    r"""(?i)(?:\b(?:select|insert|update|delete|drop|alter|create)\b[^;\n]{0,120}(?:\$\{[^}]+\}|\+\s*[a-zA-Z_][a-zA-Z0-9_.]*|%\s*\(?[a-zA-Z_]))|(?:(?:query|execute|raw)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|f["'][^"']*\{[^}]+\}[^"']*["']))"""
)
NOSQL_WHERE_RE = re.compile(r"""\$where\s*:""")
CMD_EXEC_RE = re.compile(
    r"""(?:\b(?:exec|execSync|shell_exec|system|passthru|proc_open)\s*\(|Runtime\.getRuntime\(\)\.exec\s*\(|child_process\.(?:exec|execSync)\s*\()"""
)
XSS_SINK_RE = re.compile(r"""(?:dangerouslySetInnerHTML\s*=\s*\{\{|\bv-html\s*=|\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\()""")
EVAL_SINK_RE = re.compile(r"""(?:\beval\s*\(|\bnew\s+Function\s*\(|\bunserialize\s*\(|\bBinaryFormatter\b|\byaml\.load\s*\()""")
WEAK_HASH_RE = re.compile(r"""(?:\bcreateHash\s*\(\s*['"](?:md5|sha1)['"]|\bhash\s*\(\s*['"](?:md5|sha1)['"]|\bMessageDigest\.getInstance\s*\(\s*['"](?:MD5|SHA-1)['"])""")
SSRF_SINK_RE = re.compile(r"""\b(?:fetch|axios\.(?:get|post|put|delete|request)|http\.Get)\s*\([^)]*\breq\.(?:query|body|params)\b""")
PATH_TRAV_RE = re.compile(r"""\b(?:readFile|readFileSync|createReadStream|sendFile|unlinkSync)\s*\([^)]*\breq\.(?:query|params|body)\b""")
TLS_DISABLE_RE = re.compile(r"""(?:rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"])""")
CORS_WILDCARD_RE = re.compile(r"""(?i)(?:origin\s*:\s*['"]\*['"].*credentials\s*:\s*true|credentials\s*:\s*true.*origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[,:=]\s*['"]\*)""")
WEAK_RNG_RE = re.compile(r"""(?i)\b(?:token|secret|otp|pin|nonce|password|salt|session|key|reset)\w*[^;\n]{0,40}Math\.random\s*\(|Math\.random\s*\([^;\n]{0,40}(?:token|secret|otp|pin|nonce|password|salt|session)""")
JWT_DECODE_RE = re.compile(r"""\bjwt\.decode\s*\(""")
SHARP_FALLBACK_RE = re.compile(r"""process\.env(?:\.[A-Z0-9_]*(?:SECRET|JWT|TOKEN|API_KEY|PRIVATE|PASSWORD)[A-Z0-9_]*|\[['"][A-Z0-9_]*(?:SECRET|JWT|TOKEN|API_KEY|PRIVATE|PASSWORD)[A-Z0-9_]*['"]\])\s*(?:\|\||\?\?)\s*(['"`])(?!\1)[^'"`\r\n]{2,}\1""")
SHARP_MASS_ASSIGN_RE = re.compile(r"""(?:Object\.assign\s*\([^,\n]+,\s*req\.body\b|\.(?:create|update|insert|findByIdAndUpdate)\s*\(\s*req\.body\s*\))""")
SHARP_OPEN_REDIR_RE = re.compile(r"""\bres\.redirect\s*\([^)]*\breq\.(?:query|params|body)\b""")
LLM_PROMPT_INJ_RE = re.compile(r"""(?i)(?:system_?[pP]rompt|role\s*:\s*['"]system['"])[^;\n]{0,120}(?:\$\{[^}]*(?:req\.|user|input|query)|f["'][^"']*\{[^}]*(?:user|input|query)|\+\s*(?:req\.|user_?input))""")
LLM_UNSAFE_EXEC_RE = re.compile(r"""(?i)\b(?:eval|exec|execSync|query|execute)\s*\([^)]*(?:llm_output|ai_response|completion|choices\[0\])""")
EMPTY_CATCH_RE = re.compile(r"""\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}""")
GHA_EXPR_RE = re.compile(r"""\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|head_commit|commits|workflow_run)[^}]*\}\}""")
LOOP_HEADER_RE = re.compile(r"""^\s*(?:for|while)\s*\(""")
AWAIT_DB_RE = re.compile(r"""\bawait\s+(?:prisma|db|knex|sequelize|mongoose|[a-zA-Z_]*Repo(?:sitory)?)(?:\.[a-zA-Z_]+)+\s*\(""")

FUNC_BRACE_RE = re.compile(
    r"""^\s*(?:export\s+)?(?:default\s+)?(?:public|private|protected|internal|static|async|override|virtual|suspend|\s)*"""
    r"""(?:function\s+([A-Za-z_][A-Za-z0-9_]*)|(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*(?::[^=]+)?=>|func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)|fn\s+([A-Za-z_][A-Za-z0-9_]*)|(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\()"""
)
CONTROL_KW_RE = re.compile(r"""\b(?:if|else\s+if|for|while|case|catch|switch|\?\s|&&|\|\|)\b""")
STRING_LITERAL_RE = re.compile(r"""(['"`])(?:\\.|(?!\1).)*\1""")

SAST_CHECKS: List[Tuple[str, re.Pattern[str], str, str, str, str, str]] = [
    ("SEC-SQLI-INTERP", SQL_INTERP_RE, "BLOCKER", "SQL statement built via string interpolation/concatenation.", "Use parameterized queries or prepared statements.", "CWE-89", "A03:2021-Injection"),
    ("SEC-NOSQLI", NOSQL_WHERE_RE, "CRITICAL", "MongoDB $where operator executes JavaScript and risks NoSQL injection.", "Replace $where with standard MongoDB query operators.", "CWE-943", "A03:2021-Injection"),
    ("SEC-XSS-SINK", XSS_SINK_RE, "CRITICAL", "Raw HTML/DOM injection sink detected.", "Use safe framework escaping or sanitize with DOMPurify.", "CWE-79", "A03:2021-Injection"),
    ("SEC-CODE-EXEC", EVAL_SINK_RE, "CRITICAL", "Dynamic code execution or unsafe deserialization sink detected.", "Remove eval/new Function/unsafe deserializers.", "CWE-94", "A03:2021-Injection"),
    ("SEC-WEAK-HASH", WEAK_HASH_RE, "MAJOR", "Weak cryptographic hash algorithm (MD5/SHA-1) detected.", "Use SHA-256/SHA-3 for integrity or argon2/bcrypt for passwords.", "CWE-328", "A02:2021-Cryptographic-Failures"),
    ("SEC-SSRF", SSRF_SINK_RE, "CRITICAL", "Outbound HTTP request uses unvalidated request input (SSRF risk).", "Validate target against an explicit host/scheme allowlist and block private IPs.", "CWE-918", "A10:2021-SSRF"),
    ("SEC-PATH-TRAVERSAL", PATH_TRAV_RE, "CRITICAL", "Filesystem access uses unvalidated request input (Path Traversal risk).", "Canonicalize path and verify prefix stays inside base directory.", "CWE-22", "A01:2021-Broken-Access-Control"),
    ("SEC-TLS-DISABLED", TLS_DISABLE_RE, "CRITICAL", "TLS certificate verification disabled.", "Remove TLS bypass and configure trusted certificates.", "CWE-295", "A02:2021-Cryptographic-Failures"),
    ("SEC-CORS-WILDCARD", CORS_WILDCARD_RE, "MAJOR", "Overly permissive CORS wildcard configuration detected.", "Restrict origin to an explicit trusted allowlist.", "CWE-942", "A05:2021-Security-Misconfiguration"),
    ("SEC-WEAK-RNG", WEAK_RNG_RE, "MAJOR", "Non-cryptographic Math.random() used in security-sensitive context.", "Use crypto.randomBytes() or crypto.randomUUID().", "CWE-330", "A02:2021-Cryptographic-Failures"),
    ("SEC-SHARP-FALLBACK-SECRET", SHARP_FALLBACK_RE, "CRITICAL", "Fail-open hardcoded fallback secret when env var is unset.", "Fail fast on missing secret env var instead of using a fallback literal.", "CWE-1188", "A07:2021-Auth-Failures"),
    ("SEC-SHARP-MASS-ASSIGN", SHARP_MASS_ASSIGN_RE, "MAJOR", "Unvalidated req.body passed directly into assignment or ORM mutation (Mass Assignment).", "Explicitly pick allowlisted fields via validated schema (e.g., Zod).", "CWE-915", "API3:2023-Broken-Object-Property"),
    ("SEC-SHARP-OPEN-REDIRECT", SHARP_OPEN_REDIR_RE, "MAJOR", "res.redirect() uses unvalidated request input (Open Redirect).", "Allowlist target paths or validate same-origin URLs before redirecting.", "CWE-601", "A01:2021-Broken-Access-Control"),
    ("SEC-LLM-PROMPT-INJ", LLM_PROMPT_INJ_RE, "MAJOR", "User input interpolated directly into LLM system prompt (Prompt Injection).", "Keep system instructions static and isolate user input in a separate user message.", "CWE-77", "OWASP-LLM01:2025"),
    ("SEC-LLM-UNSAFE-EXEC", LLM_UNSAFE_EXEC_RE, "CRITICAL", "LLM output passed directly to execution or SQL sink (Improper Output Handling).", "Validate structured output against strict schemas/allowlists before execution.", "CWE-94", "OWASP-LLM05:2025"),
]


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _strip_strings_and_comments(line: str) -> str:
    """Remove string literals and line comments before counting braces."""
    no_str = STRING_LITERAL_RE.sub("", line)
    return no_str.split("//", 1)[0]


def _scan_brace_block(lines: List[str], start: int) -> Tuple[int, int, int, bool]:
    """Scan a brace-delimited function body from start line index."""
    n = len(lines)
    depth = 0
    max_depth = 0
    branches = 0
    opened = False
    j = start
    while j < n and (j - start) < 500:
        cur = lines[j]
        if len(cur) <= MAX_LINE_LEN and not cur.strip().startswith(("//", "*", "/*")):
            clean = _strip_strings_and_comments(cur)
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
    """Estimate function length, nesting depth, and branching for brace languages."""
    findings: List[Dict[str, Any]] = []
    metrics: List[Dict[str, Any]] = []
    if is_test:
        return findings, metrics

    i = 0
    n = len(lines)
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
            metrics.append({
                "file": rel_path, "name": fn_name, "line": i + 1,
                "loc": fn_loc, "cognitive_complexity": branches,
            })
            if fn_loc > 70:
                findings.append(make_finding("SMELL-LONG-FUNC", "MAJOR", "CODE_SMELL", (rel_path, i + 1), {
                    "message": f"Function '{fn_name}' is {fn_loc} lines long (> 70).",
                    "remediation": "Extract cohesive blocks into smaller helpers.",
                }))
            if branches > 15 or deep_nest:
                findings.append(make_finding("SMELL-COMPLEX-FUNC", "MAJOR", "CODE_SMELL", (rel_path, i + 1), {
                    "message": f"Function '{fn_name}' has high branching/nesting (branches={branches}).",
                    "remediation": "Flatten nesting with early returns and split sub-conditions.",
                }))
            i = max(i + 1, next_i)
            continue
        i += 1
    return findings, metrics


def _check_secrets_on_line(rel_path: str, idx: int, raw: str, is_test: bool) -> List[Dict[str, Any]]:
    """Run known token patterns and Shannon entropy check on one source line."""
    findings: List[Dict[str, Any]] = []
    if "re.compile(" in raw or "new RegExp(" in raw:
        return findings
    for rule_id, pat, sev, msg in KNOWN_SECRET_PATTERNS:
        if pat.search(raw) and not is_mock_value(raw):
            findings.append(make_finding(rule_id, "MAJOR" if is_test else sev, "SECURITY", (rel_path, idx), {
                "message": msg,
                "remediation": "Revoke credential immediately and load via environment/secret manager.",
                "cwe": "CWE-798", "owasp": "A07:2021-Auth-Failures", "evidence": raw,
            }))
    for m in SECRET_ASSIGN_RE.finditer(raw):
        var_name, _, val = m.groups()
        if not is_mock_value(val) and len(val) >= 20 and shannon_entropy(val) >= 4.2 and " " not in val:
            findings.append(make_finding("SEC-HIGH-ENTROPY", "MINOR" if is_test else "CRITICAL", "SECURITY", (rel_path, idx), {
                "message": f"High-entropy literal assigned to sensitive identifier '{var_name}'.",
                "remediation": "Load secrets from environment/secret storage rather than hardcoding.",
                "cwe": "CWE-798", "owasp": "A07:2021-Auth-Failures", "evidence": f"{var_name} = '***'",
            }))
    return findings


def _check_infra_line(rel_path: str, lang: str, idx: int, stripped: str) -> Tuple[List[Dict[str, Any]], bool]:
    """Check Dockerfile and GitHub Actions YAML lines."""
    findings: List[Dict[str, Any]] = []
    non_root_found = False
    if lang == "Dockerfile":
        low = stripped.lower()
        if low.startswith("from ") and len(low.split()) > 1:
            img = low.split()[1]
            if ":latest" in img or (":" not in img and "@" not in img):
                findings.append(make_finding("INFRA-DOCKER-LATEST", "MINOR", "SECURITY", (rel_path, idx), {
                    "message": "Dockerfile base image is unpinned or uses ':latest'.",
                    "remediation": "Pin an explicit version tag or SHA256 digest.",
                    "cwe": "CWE-1104",
                }))
        if low.startswith("user ") and len(low.split()) > 1 and low.split()[1] not in {"root", "0", "0:0"}:
            non_root_found = True
        if "chmod 777" in low:
            findings.append(make_finding("INFRA-DOCKER-CHMOD777", "MAJOR", "SECURITY", (rel_path, idx), {
                "message": "Overly permissive 'chmod 777' in Dockerfile.",
                "remediation": "Grant least-privilege permissions (755 or 644).",
                "cwe": "CWE-732",
            }))
    if rel_path.replace("\\", "/").startswith(".github/workflows/") and lang == "YAML":
        if GHA_EXPR_RE.search(stripped):
            findings.append(make_finding("CI-GHA-INJECTION", "CRITICAL", "SECURITY", (rel_path, idx), {
                "message": "Untrusted GitHub event expression interpolated in workflow YAML.",
                "remediation": "Bind untrusted expressions via `env:` instead of inline `${{ ... }}` in `run:`.",
                "cwe": "CWE-78", "evidence": stripped,
            }))
        if "pull_request_target" in stripped:
            findings.append(make_finding("CI-GHA-PR-TARGET", "MAJOR", "SECURITY", (rel_path, idx), {
                "message": "Workflow uses 'pull_request_target'; verify PR head code is not checked out and executed.",
                "remediation": "Avoid checking out PR code with write/secret tokens or use 'pull_request'.",
                "cwe": "CWE-284", "confidence": "Needs Verification",
            }))
    return findings, non_root_found


def _check_code_line_sast(rel_path: str, idx: int, raw: str, in_loop: bool) -> List[Dict[str, Any]]:
    """Run compiled SAST rules against a non-Python code line."""
    findings: List[Dict[str, Any]] = []
    if "re.compile(" in raw or "new RegExp(" in raw:
        return findings
    for rule_id, pat, sev, msg, rem, cwe, owasp in SAST_CHECKS:
        if pat.search(raw):
            findings.append(make_finding(rule_id, sev, "SECURITY", (rel_path, idx), {
                "message": msg, "remediation": rem, "cwe": cwe, "owasp": owasp, "evidence": raw,
            }))
    if CMD_EXEC_RE.search(raw) and ("${" in raw or "+" in raw or "f\"" in raw or "f'" in raw):
        findings.append(make_finding("SEC-CMD-INJ", "CRITICAL", "SECURITY", (rel_path, idx), {
            "message": "Dynamic command execution with interpolated arguments.",
            "remediation": "Use execFile/spawn with an argument array and shell=false.",
            "cwe": "CWE-78", "owasp": "A03:2021-Injection", "evidence": raw,
        }))
    if JWT_DECODE_RE.search(raw):
        findings.append(make_finding("SEC-JWT-UNVERIFIED", "CRITICAL", "SECURITY", (rel_path, idx), {
            "message": "jwt.decode() reads claims without verifying signature.",
            "remediation": "Use jwt.verify() with an explicit algorithm allowlist.",
            "cwe": "CWE-347", "owasp": "A07:2021-Auth-Failures", "evidence": raw, "confidence": "Needs Verification",
        }))
    if EMPTY_CATCH_RE.search(raw):
        findings.append(make_finding("BUG-EMPTY-CATCH", "MAJOR", "BUG", (rel_path, idx), {
            "message": "Empty catch block silently swallows errors.",
            "remediation": "Log the error with context or handle/propagate explicitly.",
            "cwe": "CWE-391", "evidence": raw,
        }))
    if in_loop and AWAIT_DB_RE.search(raw):
        findings.append(make_finding("PERF-LOOP-AWAIT-DB", "MAJOR", "CODE_SMELL", (rel_path, idx), {
            "message": "Awaited DB/repository query inside a loop risks N+1 latency.",
            "remediation": "Batch the query before the loop (e.g., WHERE id IN (...)).",
            "evidence": raw, "confidence": "Needs Verification",
        }))
    return findings


def _update_comment_streak(
    rel_path: str, idx: int, stripped: str, streak: int, start: int
) -> Tuple[int, int, List[Dict[str, Any]]]:
    """Track consecutive commented-out code lines and emit finding when block ends."""
    is_cmt = stripped.startswith(("//", "#")) and not stripped.startswith(("#!", "# ---", "///"))
    has_syntax = any(tok in stripped for tok in (";", "{", "}", "def ", "function ", "const ", "return ", "import ", "=>"))
    if is_cmt and has_syntax:
        return streak + 1, (idx if streak == 0 else start), []
    if streak >= 4:
        hit = make_finding("DEAD-COMMENT-BLOCK", "MINOR", "DEAD_CODE", (rel_path, start), {
            "message": f"Commented-out code block ({streak} lines) clutters codebase.",
            "remediation": "Remove obsolete commented code; rely on git history.",
        })
        return 0, 0, [hit]
    return 0, 0, []


def scan_lines_sast_and_secrets(rel_path: str, lang: str, lines: List[str], is_test: bool) -> List[Dict[str, Any]]:
    """Run line-level SAST, secret entropy, comment-block, and infra checks."""
    findings: List[Dict[str, Any]] = []
    file_name_low = Path(rel_path).name.lower()
    skip_secrets = file_name_low in ENV_EXAMPLE_FILES or file_name_low.endswith(".example")
    comment_streak = comment_start = 0
    has_non_root_user = False
    loop_depth = 0

    for idx, raw in enumerate(lines, start=1):
        if len(raw) > MAX_LINE_LEN:
            continue
        stripped = raw.strip()
        comment_streak, comment_start, cmt_hits = _update_comment_streak(rel_path, idx, stripped, comment_streak, comment_start)
        findings.extend(cmt_hits)
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        if not skip_secrets:
            findings.extend(_check_secrets_on_line(rel_path, idx, raw, is_test))
        infra_hits, non_root = _check_infra_line(rel_path, lang, idx, stripped)
        findings.extend(infra_hits)
        has_non_root_user = has_non_root_user or non_root

        if lang in CODE_LANGS and not is_test and lang != "Python":
            loop_depth = 12 if LOOP_HEADER_RE.match(raw) else max(0, loop_depth - 1)
            findings.extend(_check_code_line_sast(rel_path, idx, raw, loop_depth > 0))

    _, _, eof_cmt_hits = _update_comment_streak(rel_path, len(lines) + 1, "", comment_streak, comment_start)
    findings.extend(eof_cmt_hits)
    if lang == "Dockerfile" and not has_non_root_user:
        findings.append(make_finding("INFRA-DOCKER-ROOT", "MAJOR", "SECURITY", (rel_path, 1), {
            "message": "Dockerfile does not switch to a non-root USER.",
            "remediation": "Add a dedicated non-root user before ENTRYPOINT/CMD.",
            "cwe": "CWE-250",
        }))
    return findings
