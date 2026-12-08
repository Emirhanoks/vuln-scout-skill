<div align="center">

![sonar-audit Hero Banner](assets/hero-banner.svg)

# `sonar-audit` — Deterministic SAST, Dead-Code, Quality Gate & SARIF Skill

**English** | **[Türkçe (README.tr.md)](README.tr.md)**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![QA & Self-Audit CI](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml)
[![Python 3.8+ Zero-Deps](https://img.shields.io/badge/Python-3.8%2B%20Zero--Deps-38bdf8.svg)](#architecture)
[![OASIS SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-f59e0b.svg)](#standalone-cli--sarif-export)
[![Multi-Agent Compatible](https://img.shields.io/badge/Agents-Claude%20%7C%20Codex%20%7C%20Cursor%20%7C%20Gemini-64748b.svg)](#installation)

*A zero-dependency, linear-time `O(N)` SonarQube-grade code audit skill for AI coding agents — uniting multi-language SAST, intra-procedural taint tracking, Tarjan SCC circular-dependency detection, workspace hygiene filtering, OASIS SARIF 2.1.0 export, an offline HTML executive dashboard, and a 3-tier ROI improvement roadmap.*

</div>

---

## Why `sonar-audit`?

Prompt-only AI code reviews hallucinate line numbers, miss subtle authorization/data-flow vulnerabilities, and ignore technical debt. External SonarQube servers require Java, Docker, PostgreSQL, and CI maintenance. **`sonar-audit` v3.2.0** bridges the gap inside any local terminal, IDE agent, or sandboxed browser environment using only the Python 3.8+ standard library:

- **Zero Hallucinations (`validate_and_export.py`)**: Every active finding is verified against real disk paths and exact line bounds before export or presentation, with automatic `--sync-summary` score recalculation after false-positive triage.
- **Read-Only Safety by Default**: Audits never edit source code, delete dead files, or mutate Git history unless explicit fixes are approved.
- **4-Gate False-Positive Refuter (`fp-check`)**: Separates confirmed security/reliability bugs from disproved false positives (`RegExp.exec()`, parameterized Prisma ``$executeRaw`...` `` templates, Compose `${VAR}` placeholders, framework entrypoints).
- **Real Engineering Discipline**: Incorporates guardrails aligned with `andrej-karpathy-skills` and `superpowers` verification-before-completion workflows — never claiming checks pass without running them fresh.

---

## Visual Overview

![6-Stage Audit Pipeline](assets/pipeline-architecture.svg)

![Executive HTML Dashboard Preview](assets/dashboard-preview.svg)

---

## Capability Matrix

| Capability | `sonar-audit` v3.2.0 | Prompt-Only Review Skills | External SonarQube Server |
| :--- | :---: | :---: | :---: |
| Zero external server / Docker / `pip install` | Yes | Yes | No |
| Linear-time `O(N)` multi-threaded engine (~40k LOC/s) | Yes | No | Yes |
| Intra-procedural taint + sanitizer clearing (`AST` & `JS/TS`) | Yes | Partial | Yes |
| AI/LLM OWASP LLM01/LLM05 & Sharp-Edges SAST | Yes | Partial | Partial |
| Workspace hygiene (`.gitignore`, nested clones, >20 MB archives) | Yes | No | Partial |
| Cross-repo Dead Code + Barrel Exports + PyPI/npm Deps | Yes | No | Partial |
| 12-line CPD Copy-Paste Duplication & Cognitive Complexity | Yes | No | Yes |
| Tarjan SCC Circular Dependency Detection (`ARCH-CIRCULAR-DEP`) | Yes | No | Partial |
| Attack-Surface Coverage Ledger + 4-Gate Refuter (`fp-check`) | Yes | Partial | No |
| OASIS SARIF 2.1.0 + Air-Gapped Dark HTML Dashboard | Yes | No | SARIF via plugin |
| 3-Tier ROI **"What Else Can Be Improved?"** Roadmap | Yes | Partial | No |

---

## Large-Scale Benchmarks (Real OSS & Production Monorepos)

Measured using Python 3.13 standard library only (`--exclude` optional; workspace clutter is handled automatically via `scanner_hygiene.py`):

| Codebase | Files | Code LOC | Wall Time | Verified Highlights |
| :--- | :---: | :---: | :---: | :--- |
| **Enterprise HR Monorepo** *(TS/Next.js + Android + Windows)* | **726** | **71,032** | **3.95 s** | Auto-excluded `713 MB` clutter (`79.07%` -> `0.36%` dup), 0 cycles, caught `tsc@2.x` script bug, Android cleartext XML, CSRF/SSRF gaps |
| **Synthetic Enterprise Monorepo** *(TS + Python)* | **2,001** | **195,342** | **4.93 s** | ~40k LOC/s throughput, Tarjan SCC cycle, variable taint & barrel protection |
| **[fastapi/fastapi](https://github.com/fastapi/fastapi)** | **3,101** | **290,389** | **7.34 s** | Full AST + CPD + dependency cycle mapping with zero GHA injection FPs |
| **[nextlevelbuilder/ui-ux-pro-max-skill](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill)** | **724** | **279,883** | **5.00 s** | `Security A` (`0 BLOCKER`/`CRITICAL`), exact cognitive complexity & `PY-SWALLOW-ERR` hits |
| **[pallets/flask](https://github.com/pallets/flask)** | **231** | **27,184** | **0.66 s** | Detected `flask/__init__.py <-> app.py` cycle & complexity hotspots |
| **[expressjs/express](https://github.com/expressjs/express)** | **216** | **20,666** | **0.36 s** | `PASSED` Quality Gate (`A/A/A/A`), zero false positives |

---

## Sample CLI Output

```text
# Deterministic Sonar Scan — my-monorepo

Quality Gate: FAILED | Files: 726 | Code LOC: 71032 | Time: 3.954s | Duplication: 0.36% | SQALE Debt: 7630m (0.36%)
Ratings: Security E | Reliability C | Maintainability A | Cleanliness E
Attack Surface: 336 entrypoints | Cycles: 0

Severity Breakdown: BLOCKER: 2 | CRITICAL: 4 | MAJOR: 341 | MINOR: 173 | INFO: 0

Top Findings
- [BLOCKER] SEC-PEM-KEY (CWE-798) _gizli/update-private.pem:1 — Private key material committed in source
- [BLOCKER] SEC-SQLI-INTERP (CWE-89) scripts/windows/ikportal.js:274 — SQL statement built via string interpolation
- [MAJOR] SEC-FORWARDED-HOST-TRUST (CWE-346) apps/web/src/middleware.ts:119 — Untrusted x-forwarded-host without trustProxy
- [MAJOR] SEC-ANDROID-CLEARTEXT (CWE-319) mobile/android/app/src/main/res/xml/network_security_config.xml:8 — Global cleartextTrafficPermitted="true"
- [MAJOR] BUG-NPM-TSC-SCRIPT (CWE-1104) package.json:15 — npm exec --workspace ... tsc resolves deprecated tsc@2.x
- [MAJOR] BUG-NODE-URL-PATHNAME (CWE-73) tests/unit/audit-labels.test.mjs:7 — new URL(..., import.meta.url).pathname breaks on Windows
```

---

## Rule Catalog Coverage

| Domain | Rule IDs & Detections |
| :--- | :--- |
| **Injection & Taint** | `SEC-SQLI-INTERP`, `SEC-PY-SQLI`, `SEC-NOSQLI`, `SEC-CMD-INJ`, `SEC-PY-CMD`, `SEC-XSS-SINK`, `SEC-PATH-TRAVERSAL`, `SEC-PY-YAML`, `SEC-PY-DESERIALIZE` |
| **Auth, Crypto & SSRF** | `SEC-JWT-UNVERIFIED`, `SEC-TLS-DISABLED`, `SEC-PY-TLS`, `SEC-SSRF`, `SEC-URL-PREFIX-BYPASS`, `SEC-FORWARDED-HOST-TRUST`, `SEC-CORS-WILDCARD`, `SEC-WEAK-HASH`, `SEC-WEAK-RNG` |
| **Secrets & Sharp-Edges** | `SEC-PEM-KEY`, `SEC-AWS-KEY`, `SEC-GH-TOKEN`, `SEC-STRIPE-KEY`, `SEC-SLACK-TOKEN`, `SEC-AI-KEY`, `SEC-DB-URI`, `SEC-HIGH-ENTROPY`, `SEC-SHARP-FALLBACK-SECRET`, `SEC-SHARP-MASS-ASSIGN`, `SEC-SHARP-OPEN-REDIRECT` |
| **AI/LLM, Infra & Mobile** | `SEC-LLM-PROMPT-INJ`, `SEC-LLM-UNSAFE-EXEC`, `CI-GHA-INJECTION`, `CI-GHA-PR-TARGET`, `INFRA-DOCKER-LATEST`, `INFRA-DOCKER-ROOT`, `INFRA-DOCKER-CHMOD777`, `SEC-ANDROID-CLEARTEXT`, `SEC-ANDROID-DEBUGGABLE` |
| **Bugs & Cross-Platform** | `BUG-EMPTY-CATCH`, `PY-BARE-EXCEPT`, `PY-SWALLOW-ERR`, `PY-MUTABLE-DEFAULT`, `PY-DUP-KEY`, `PY-IS-LITERAL`, `BUG-NPM-TSC-SCRIPT`, `BUG-NODE-URL-PATHNAME`, `PERF-LOOP-AWAIT-DB`, `PERF-PY-LOOP-IO` |
| **Dead Code, Debt & Hygiene** | `DEAD-UNUSED-EXPORT`, `DEAD-ORPHAN-FILE`, `DEAD-UNUSED-DEP`, `DEAD-PY-IMPORT`, `DEAD-PY-PRIVATE-FUNC`, `PY-UNREACHABLE`, `DEAD-COMMENT-BLOCK`, `ARCH-CIRCULAR-DEP`, `SMELL-GOD-FILE`, `SMELL-COGNITIVE-HIGH`, `HYGIENE-NESTED-DUP-DIR`, `HYGIENE-LARGE-ARCHIVE` |

---

## Installation

### Option 1 — Universal Skills CLI (Claude Code, Codex, Cursor, Gemini CLI, Antigravity)
```bash
npx skills add Emirhanoks/vuln-scout-skill
```

### Option 2 — Claude Code Plugin Marketplace
```text
/plugin marketplace add Emirhanoks/vuln-scout-skill
/plugin install sonar-audit@vuln-scout-skill
```

### Option 3 — Claude.ai Web & Claude Desktop (Single-File ZIP)
1. Download [`dist/sonar-audit.zip`](dist/sonar-audit.zip) from this repository (or the latest GitHub Release).
2. Open **Settings / Customize -> Skills -> Upload skill** and upload `sonar-audit.zip`.
3. Enable **Code Execution and File Creation** in Capabilities.

### Option 4 — Manual Global Install
Copy [`skills/sonar-audit/`](skills/sonar-audit/) into `~/.claude/skills/sonar-audit/` (or `.claude/skills/sonar-audit/` inside a shared repository).

---

## Usage in AI Coding Agents

Slash commands and natural-language triggers (English or Turkish):

- `/sonar-audit` — Full standard repository audit (read-only by default)
- `/sonar-audit src/ --deep` — Exhaustive coverage-led audit of `src/` with repo-wide dead-code checks
- `/sonar-audit --quick` — Rapid baseline scan, test execution, `BLOCKER`/`CRITICAL` triage, and top 5 Quick Wins
- `/sonar-audit --report --sarif` — Generates `SONAR_AUDIT_REPORT.md`, `SONAR_AUDIT_DASHBOARD.html`, and `SONAR_AUDIT.sarif`
- `/sonar-audit --fix` — Presents verified findings first, applies safe fixes only after explicit approval, and re-runs verification

---

## Standalone CLI, SARIF Export & GitHub Actions CI

Run the zero-dependency engine directly in terminal or CI/CD pipelines:

```bash
# 1. Deterministic O(N) scan + workspace hygiene + attack-surface coverage ledger
python skills/sonar-audit/scripts/sonar_scanner.py . \
  --json-out audit.json \
  --md-out SONAR_AUDIT_RAW.md

# Optional PR-diff / baseline / workspace clutter flags:
python skills/sonar-audit/scripts/sonar_scanner.py . \
  --git-base origin/main \
  --baseline previous_audit.json \
  --exclude "vendor/**,generated/**" \
  --json-out pr_audit.json

# 2. Verify every file:line claim, synchronize post-triage metrics, and export OASIS SARIF 2.1.0
python skills/sonar-audit/scripts/validate_and_export.py \
  --input audit.json \
  --repo-root . \
  --sync-summary \
  --sarif-out SONAR_AUDIT.sarif

# 3. Render air-gapped dark-obsidian interactive HTML executive dashboard
python skills/sonar-audit/scripts/generate_dashboard.py \
  --input audit.json \
  --output SONAR_AUDIT_DASHBOARD.html
```

### GitHub Code Scanning CI Example

```yaml
- name: Run sonar-audit static scan & SARIF export
  run: |
    python skills/sonar-audit/scripts/sonar_scanner.py . --json-out audit.json
    python skills/sonar-audit/scripts/validate_and_export.py --input audit.json --repo-root . --sync-summary --sarif-out SONAR_AUDIT.sarif

- name: Upload SARIF to GitHub Security tab
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: SONAR_AUDIT.sarif
```

---

## Architecture

```text
vuln-scout-skill/
├── .claude-plugin/
│   ├── marketplace.json               # Marketplace plugin index (v3.2.0)
│   └── plugin.json                    # Plugin manifest (v3.2.0)
├── .github/workflows/ci.yml           # Python 3.11 / 3.12 / 3.13 QA & Self-Audit CI
├── assets/
│   ├── dashboard-preview.svg          # Vector UI preview of HTML dashboard
│   ├── hero-banner.svg                # Repository hero visual banner
│   ├── pipeline-architecture.svg      # 6-stage pipeline architecture diagram
│   └── social-preview.png             # 1280x640 GitHub Social Preview graphic
├── dist/
│   └── sonar-audit.zip                # POSIX-compliant archive for Claude.ai / Desktop
├── skills/sonar-audit/
│   ├── SKILL.md                       # 6-stage runbook & engineering discipline guardrails
│   ├── references/
│   │   ├── ai-llm-and-sharp-edges.md
│   │   ├── improvement-roadmap-template.md
│   │   ├── quality-deadcode-architecture.md
│   │   └── security-sast-matrix.md
│   └── scripts/
│       ├── dashboard_template.py      # Air-gapped obsidian HTML/CSS/JS template
│       ├── generate_dashboard.py      # Interactive HTML executive dashboard generator
│       ├── scanner_config.py          # Shared constants, PyPI aliases & exemptions
│       ├── scanner_graph_cpd.py       # Dead code graph, Tarjan SCC, npm checks & CPD
│       ├── scanner_hygiene.py         # .gitignore, non-git secret guard, dup dirs & archives
│       ├── scanner_multilang.py       # Multi-lang & Android XML SAST, secrets & JS taint
│       ├── scanner_python_ast.py      # Python AST cognitive complexity & taint clearing
│       ├── scanner_surface.py         # Attack-surface mapper & coverage ledger
│       ├── sonar_scanner.py           # CLI orchestrator & SQALE Quality Gate engine
│       └── validate_and_export.py     # Disk file:line validator, --sync-summary & SARIF 2.1
├── tests/
│   └── run_qa_suite.py                # 11-scenario automated QA, scale & self-audit suite
├── CONTRIBUTING.md                    # Contribution guide & strict self-audit criteria
├── LICENSE                            # MIT License
├── README.md                          # English documentation
└── README.tr.md                       # Turkish documentation
```

---

## Verification & Self-Audit

Run the complete 11-scenario QA suite (FinTech SAST, Python FastAPI AST, Polyglot Go/Java/C#/PHP, Golden Clean Baseline, Adversarial ReDoS/XSS/SARIF Hallucination Guard, Self-Audit & Packaging Parity, Taint/Cycles/Barrels, 500-file Scale Throughput, and Real-World Monorepo Regression Suite):

```bash
python -B tests/run_qa_suite.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for contributor guidelines and self-audit quality thresholds.

## License

Released under the [MIT License](LICENSE).
