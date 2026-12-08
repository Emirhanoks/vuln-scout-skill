<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-banner.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-banner-light.svg" />
  <img alt="Vuln Scout Enterprise Hero Banner" src="assets/hero-banner.svg" />
</picture>

# `vuln-scout` — Enterprise Deterministic SAST, Taint & Quality Gate Skill

**English** | **[Türkçe (README.tr.md)](README.tr.md)**

[Overview](#executive-overview) · [Architecture](#architecture) · [Benchmarks](#large-scale-benchmarks) · [Installation](#installation) · [CI & SARIF](#standalone-cli-sarif-export--github-actions-ci) · [Product Site](https://emirhanoks.github.io/vuln-scout-skill/) · [Security](SECURITY.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-059669?style=flat-square)](LICENSE)
[![Release](https://img.shields.io/badge/Release-v4.0.0-2563eb?style=flat-square)](CHANGELOG.md)
[![QA & Self-Audit CI](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml)
[![Python 3.8+ Zero-Deps](https://img.shields.io/badge/Python-3.8%2B%20Zero--Deps-1e293b?style=flat-square)](#architecture)
[![OASIS SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0284c7?style=flat-square)](#standalone-cli-sarif-export--github-actions-ci)
[![Multi-Agent Compatible](https://img.shields.io/badge/Agents-Claude%20%7C%20Codex%20%7C%20Cursor%20%7C%20Gemini-334155?style=flat-square)](#installation)

*An enterprise-grade, zero-dependency, linear-time `O(N)` static analysis and security audit skill for AI coding agents — uniting multi-language SAST, intra-procedural taint tracking, Tarjan SCC circular-dependency detection, workspace hygiene filtering, OASIS SARIF 2.1.0 export, an air-gapped corporate HTML executive dashboard, and a 3-tier ROI improvement roadmap.*

</div>

| Throughput | Runtime Dependencies | Verification Spec | Compliance Output |
| :--- | :--- | :--- | :--- |
| **~40,000 LOC/s** (`O(N)` streaming) | **Zero `pip install`** (Python 3.8+ stdlib) | **4-Gate `fp-check`** + disk `file:line` guard | **OASIS SARIF 2.1.0** + Dark/Light HTML |

> [!IMPORTANT]
> **Read-Only Safety by Default & Zero Hallucinations:** Every `vuln-scout` scan operates strictly read-only unless `--fix` is explicitly approved. Before presentation or SARIF export, [`validate_and_export.py`](skills/vuln-scout/scripts/validate_and_export.py) verifies every active finding against real disk paths and exact line bounds, automatically recalculating SQALE metrics via `--sync-summary`.

---

## Executive Overview

Prompt-only AI code reviews hallucinate line numbers, miss authorization/data-flow vulnerabilities, and ignore technical debt. External analysis servers require Java, Docker, PostgreSQL, and ongoing infrastructure maintenance. **`vuln-scout` v4.0.0** delivers deterministic, SonarQube-grade engineering rigor directly inside any local terminal, IDE agent, or sandboxed environment using only the Python 3.8+ standard library:

- **Zero Hallucinations (`validate_and_export.py`)**: Every active finding is verified against real disk paths and exact line bounds before export or presentation, with automatic `--sync-summary` score recalculation after false-positive triage.
- **Read-Only Safety by Default**: Audits never edit source code, delete dead files, or mutate Git history unless explicit fixes are approved.
- **4-Gate False-Positive Refuter (`fp-check`)**: Separates confirmed security/reliability defects from disproved false positives (`RegExp.exec()`, parameterized Prisma ``$executeRaw`...` `` templates, Compose `${VAR}` placeholders, and framework entrypoints).
- **Air-Gapped Corporate Executive Dashboard**: Self-contained Dark/Light theme HTML report with severity distribution bars, sortable findings table, one-click location copy, client-side CSV export, and print/PDF styling with zero external network calls.

---

## Engineering Discipline & Ecosystem Alignment

`vuln-scout` embeds battle-tested agentic engineering guardrails directly into its [SKILL.md](skills/vuln-scout/SKILL.md) runbook and verification harness:

| Engineering Pillar | Reference Pattern | Applied Behavior in `vuln-scout` |
| :--- | :--- | :--- |
| **Skill Specification** | `anthropics/skills` | Portable frontmatter (`name: vuln-scout`), zero-BOM UTF-8, deterministic scripts & references |
| **Verification Iron Law** | `obra/superpowers` | Never claims tests, builds, or gates pass without executing fresh commands and observing exit `0` |
| **Surgical Simplicity** | `andrej-karpathy-skills` | `--fix` touches only verified finding lines with minimal, non-speculative diffs |
| **Security & Harness Rigor** | `everything-claude-code` | Fail-open secret checks, OWASP Top 10 / LLM Top 10 coverage, strict 500-LOC module gate |
| **Interactive Spec & Review** | `mattpocock/skills` & `coderabbitai/skills` | Optional `coderabbit review --agent` cross-reference in Stage 2/3 & coverage-led triage |
| **Corporate UI Craft** | `ui-ux-pro-max` | Swiss-Corporate Slate & Cobalt tokens, WCAG AA Light/Dark modes, `prefers-reduced-motion` |

---

## Visual Overview

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/pipeline-architecture.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/pipeline-architecture-light.svg" />
  <img alt="Vuln Scout 6-Stage Audit Pipeline" src="assets/pipeline-architecture.svg" />
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/dashboard-preview.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/dashboard-preview-light.svg" />
  <img alt="Vuln Scout Executive HTML Dashboard Preview" src="assets/dashboard-preview.svg" />
</picture>

---

## Capability Matrix

| Capability | `vuln-scout` v4.0.0 | Prompt-Only Review Skills | External Analysis Server |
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
| OASIS SARIF 2.1.0 + Air-Gapped Dark/Light Executive Dashboard | Yes | No | SARIF via plugin |
| 3-Tier ROI **"What Else Can Be Improved?"** Roadmap | Yes | Partial | No |

---

## Large-Scale Benchmarks

Measured using Python 3.13 standard library only (`--exclude` optional; workspace clutter is handled automatically via `scanner_hygiene.py`):

| Codebase | Files | Code LOC | Wall Time | Verified Highlights |
| :--- | :---: | :---: | :---: | :--- |
| **Multi-Platform Enterprise Monorepo** *(TS/Next.js + Android + Windows)* | **726** | **71,032** | **3.95 s** | Auto-excluded `713 MB` clutter (`79.07%` -> `0.36%` dup), 0 cycles, caught `tsc@2.x` script bug, Android cleartext XML, CSRF/SSRF gaps |
| **Synthetic Enterprise Monorepo** *(TS + Python)* | **2,001** | **195,342** | **4.93 s** | ~40k LOC/s throughput, Tarjan SCC cycle, variable taint & barrel protection |
| **[fastapi/fastapi](https://github.com/fastapi/fastapi)** | **3,101** | **290,389** | **7.34 s** | Full AST + CPD + dependency cycle mapping with zero GHA injection FPs |
| **[nextlevelbuilder/ui-ux-pro-max-skill](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill)** | **724** | **279,883** | **5.00 s** | `Security A` (`0 BLOCKER`/`CRITICAL`), exact cognitive complexity & `PY-SWALLOW-ERR` hits |
| **[pallets/flask](https://github.com/pallets/flask)** | **231** | **27,184** | **0.66 s** | Detected `flask/__init__.py <-> app.py` cycle & complexity hotspots |
| **[expressjs/express](https://github.com/expressjs/express)** | **216** | **20,666** | **0.36 s** | `PASSED` Quality Gate (`A/A/A/A`), zero false positives |

<details>
<summary><strong>Sample CLI Output & Full Rule Catalog Coverage</strong></summary>

### Sample CLI Output

```text
# Vuln Scout Deterministic Scan — enterprise-platform

Quality Gate: FAILED | Files: 726 | Code LOC: 71032 | Time: 3.954s | Duplication: 0.36% | SQALE Debt: 7630m (0.36%)
Ratings: Security E | Reliability C | Maintainability A | Cleanliness E
Attack Surface: 336 entrypoints | Cycles: 0

Severity Breakdown: BLOCKER: 2 | CRITICAL: 4 | MAJOR: 341 | MINOR: 173 | INFO: 0

Top Findings
- [BLOCKER] SEC-PEM-KEY (CWE-798) config/secrets/dev-private.pem:1 — Private key material committed in source
- [BLOCKER] SEC-SQLI-INTERP (CWE-89) services/billing/queries.ts:274 — SQL statement built via string interpolation
- [MAJOR] SEC-FORWARDED-HOST-TRUST (CWE-346) apps/portal/src/middleware.ts:119 — Untrusted x-forwarded-host without trustProxy
- [MAJOR] SEC-ANDROID-CLEARTEXT (CWE-319) mobile/android/app/src/main/res/xml/network_security_config.xml:8 — Global cleartextTrafficPermitted="true"
- [MAJOR] BUG-NPM-TSC-SCRIPT (CWE-1104) package.json:15 — npm exec --workspace ... tsc resolves deprecated tsc@2.x
- [MAJOR] BUG-NODE-URL-PATHNAME (CWE-73) tests/unit/audit-labels.test.mjs:7 — new URL(..., import.meta.url).pathname breaks on Windows
```

### Rule Catalog Coverage

| Domain | Rule IDs & Detections |
| :--- | :--- |
| **Injection & Taint** | `SEC-SQLI-INTERP`, `SEC-PY-SQLI`, `SEC-NOSQLI`, `SEC-CMD-INJ`, `SEC-PY-CMD`, `SEC-XSS-SINK`, `SEC-PATH-TRAVERSAL`, `SEC-PY-YAML`, `SEC-PY-DESERIALIZE` |
| **Auth, Crypto & SSRF** | `SEC-JWT-UNVERIFIED`, `SEC-TLS-DISABLED`, `SEC-PY-TLS`, `SEC-SSRF`, `SEC-URL-PREFIX-BYPASS`, `SEC-FORWARDED-HOST-TRUST`, `SEC-CORS-WILDCARD`, `SEC-WEAK-HASH`, `SEC-WEAK-RNG` |
| **Secrets & Sharp-Edges** | `SEC-PEM-KEY`, `SEC-AWS-KEY`, `SEC-GH-TOKEN`, `SEC-STRIPE-KEY`, `SEC-SLACK-TOKEN`, `SEC-AI-KEY`, `SEC-DB-URI`, `SEC-HIGH-ENTROPY`, `SEC-SHARP-FALLBACK-SECRET`, `SEC-SHARP-MASS-ASSIGN`, `SEC-SHARP-OPEN-REDIRECT` |
| **AI/LLM, Infra & Mobile** | `SEC-LLM-PROMPT-INJ`, `SEC-LLM-UNSAFE-EXEC`, `CI-GHA-INJECTION`, `CI-GHA-PR-TARGET`, `INFRA-DOCKER-LATEST`, `INFRA-DOCKER-ROOT`, `INFRA-DOCKER-CHMOD777`, `SEC-ANDROID-CLEARTEXT`, `SEC-ANDROID-DEBUGGABLE` |
| **Bugs & Cross-Platform** | `BUG-EMPTY-CATCH`, `PY-BARE-EXCEPT`, `PY-SWALLOW-ERR`, `PY-MUTABLE-DEFAULT`, `PY-DUP-KEY`, `PY-IS-LITERAL`, `BUG-NPM-TSC-SCRIPT`, `BUG-NODE-URL-PATHNAME`, `PERF-LOOP-AWAIT-DB`, `PERF-PY-LOOP-IO` |
| **Dead Code, Debt & Hygiene** | `DEAD-UNUSED-EXPORT`, `DEAD-ORPHAN-FILE`, `DEAD-UNUSED-DEP`, `DEAD-PY-IMPORT`, `DEAD-PY-PRIVATE-FUNC`, `PY-UNREACHABLE`, `DEAD-COMMENT-BLOCK`, `ARCH-CIRCULAR-DEP`, `SMELL-GOD-FILE`, `SMELL-COGNITIVE-HIGH`, `HYGIENE-NESTED-DUP-DIR`, `HYGIENE-LARGE-ARCHIVE` |

</details>

---

## Installation

### Option 1 — Universal Skills CLI (Claude Code, Codex, Cursor, Gemini CLI, Antigravity)
```bash
npx skills add Emirhanoks/vuln-scout-skill
```

### Option 2 — Claude Code Plugin Marketplace
```text
/plugin marketplace add Emirhanoks/vuln-scout-skill
/plugin install vuln-scout@vuln-scout-skill
```

### Option 3 — Claude.ai Web & Claude Desktop (Single-File ZIP)
1. Download [`dist/vuln-scout.zip`](dist/vuln-scout.zip) from this repository (or the latest GitHub Release).
2. Open **Settings / Customize -> Skills -> Upload skill** and upload `vuln-scout.zip`.
3. Enable **Code Execution and File Creation** in Capabilities.

### Option 4 — Manual Global Install
Copy [`skills/vuln-scout/`](skills/vuln-scout/) into `~/.claude/skills/vuln-scout/` (or `.claude/skills/vuln-scout/` inside a shared repository).

---

## Usage in AI Coding Agents

Slash commands and natural-language triggers (English or Turkish):

- `/vuln-scout` — Full standard repository audit (read-only by default)
- `/vuln-scout src/ --deep` — Exhaustive coverage-led audit of `src/` with repo-wide dead-code checks
- `/vuln-scout --quick` — Rapid baseline scan, test execution, `BLOCKER`/`CRITICAL` triage, and top 5 Quick Wins
- `/vuln-scout --report --sarif` — Generates `VULN_SCOUT_REPORT.md`, `VULN_SCOUT_DASHBOARD.html`, and `VULN_SCOUT.sarif`
- `/vuln-scout --fix` — Presents verified findings first, applies safe fixes only after explicit approval, and re-runs verification

---

## Standalone CLI, SARIF Export & GitHub Actions CI

Run the zero-dependency engine directly in terminal or CI/CD pipelines:

```bash
# 1. Deterministic O(N) scan + workspace hygiene + attack-surface coverage ledger
python skills/vuln-scout/scripts/vuln_scout_scanner.py . \
  --json-out audit.json \
  --md-out VULN_SCOUT_RAW.md

# Optional PR-diff / baseline / workspace clutter flags:
python skills/vuln-scout/scripts/vuln_scout_scanner.py . \
  --git-base origin/main \
  --baseline previous_audit.json \
  --exclude "vendor/**,generated/**" \
  --json-out pr_audit.json

# 2. Verify every file:line claim, synchronize post-triage metrics, and export OASIS SARIF 2.1.0
python skills/vuln-scout/scripts/validate_and_export.py \
  --input audit.json \
  --repo-root . \
  --sync-summary \
  --sarif-out VULN_SCOUT.sarif

# 3. Render air-gapped Dark/Light interactive HTML executive dashboard
python skills/vuln-scout/scripts/generate_dashboard.py \
  --input audit.json \
  --output VULN_SCOUT_DASHBOARD.html
```

### GitHub Code Scanning CI Example

```yaml
- name: Run vuln-scout static scan & SARIF export
  run: |
    python skills/vuln-scout/scripts/vuln_scout_scanner.py . --json-out audit.json
    python skills/vuln-scout/scripts/validate_and_export.py --input audit.json --repo-root . --sync-summary --sarif-out VULN_SCOUT.sarif

- name: Upload SARIF to GitHub Security tab
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: VULN_SCOUT.sarif
```

---

## Architecture

```text
vuln-scout-skill/
├── .claude-plugin/
│   ├── marketplace.json               # Marketplace plugin index (v4.0.0)
│   └── plugin.json                    # Plugin manifest (v4.0.0)
├── .github/
│   ├── CODEOWNERS                     # Repository review ownership
│   ├── ISSUE_TEMPLATE/                # Bug report & rule request YAML forms
│   ├── PULL_REQUEST_TEMPLATE.md       # Corporate PR verification checklist
│   └── workflows/
│       ├── ci.yml                     # Python 3.11 / 3.12 / 3.13 QA & Self-Audit CI
│       └── pages.yml                  # GitHub Pages corporate landing deployment
├── assets/
│   ├── dashboard-preview.svg          # Dark-mode dashboard preview SVG
│   ├── dashboard-preview-light.svg    # Light-mode dashboard preview SVG
│   ├── hero-banner.svg                # Dark-mode corporate hero banner
│   ├── hero-banner-light.svg          # Light-mode corporate hero banner
│   ├── pipeline-architecture.svg      # Dark-mode 6-stage pipeline diagram
│   ├── pipeline-architecture-light.svg# Light-mode 6-stage pipeline diagram
│   └── social-preview.png             # 1280x640 GitHub Social Preview graphic
├── dist/
│   └── vuln-scout.zip                 # POSIX-compliant archive for Claude.ai / Desktop
├── docs/
│   └── index.html                     # Self-contained corporate GitHub Pages site
├── skills/vuln-scout/
│   ├── SKILL.md                       # 6-stage runbook & engineering discipline guardrails
│   ├── references/
│   │   ├── ai-llm-and-sharp-edges.md
│   │   ├── improvement-roadmap-template.md
│   │   ├── quality-deadcode-architecture.md
│   │   └── security-sast-matrix.md
│   └── scripts/
│       ├── dashboard_script.py        # Client-side filtering, sorting & CSV export JS
│       ├── dashboard_styles.py        # Swiss-Corporate Dark/Light & print CSS tokens
│       ├── dashboard_template.py      # Air-gapped HTML5 semantic dashboard composer
│       ├── generate_dashboard.py      # Interactive HTML executive dashboard generator
│       ├── scanner_config.py          # Shared constants, PyPI aliases & exemptions
│       ├── scanner_graph_cpd.py       # Dead code graph, Tarjan SCC, npm checks & CPD
│       ├── scanner_hygiene.py         # .gitignore, non-git secret guard, dup dirs & archives
│       ├── scanner_multilang.py       # Multi-lang & Android XML SAST, secrets & JS taint
│       ├── scanner_python_ast.py      # Python AST cognitive complexity & taint clearing
│       ├── scanner_surface.py         # Attack-surface mapper & coverage ledger
│       ├── validate_and_export.py     # Disk file:line validator, --sync-summary & SARIF 2.1
│       └── vuln_scout_scanner.py      # CLI orchestrator & SQALE Quality Gate engine
├── tests/
│   └── run_qa_suite.py                # 12-scenario automated QA, UI & self-audit suite
├── CHANGELOG.md                       # Semantic version release history
├── CONTRIBUTING.md                    # Contribution guide & strict self-audit criteria
├── LICENSE                            # MIT License
├── README.md                          # English documentation
├── README.tr.md                       # Turkish documentation
└── SECURITY.md                        # Security guarantees & disclosure policy
```

---

## Verification & Self-Audit

Run the complete 12-scenario QA suite (FinTech SAST, Python FastAPI AST, Polyglot Go/Java/C#/PHP, Golden Clean Baseline, Adversarial ReDoS/XSS/SARIF Hallucination Guard, Self-Audit & Packaging Parity, Taint/Cycles/Barrels, 500-file Scale Throughput, Real-World Monorepo Regression Suite, and Brand Consistency & Corporate UI Checks):

```bash
python -B tests/run_qa_suite.py
```

---

| Documentation | Governance | Releases & Security | Ecosystem |
| :--- | :--- | :--- | :--- |
| [English README](README.md) | [Contributing Guide](CONTRIBUTING.md) | [Security Policy](SECURITY.md) | [Product Site](https://emirhanoks.github.io/vuln-scout-skill/) |
| [Türkçe README](README.tr.md) | [PR Template](.github/PULL_REQUEST_TEMPLATE.md) | [Changelog](CHANGELOG.md) | [Skill Runbook](skills/vuln-scout/SKILL.md) |
| [MIT License](LICENSE) | [Code Owners](.github/CODEOWNERS) | [QA & Self-Audit CI](.github/workflows/ci.yml) | [Plugin Manifest](.claude-plugin/plugin.json) |
