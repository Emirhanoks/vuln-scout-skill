<div align="center">

# 🛡️ `sonar-audit` — Full-Stack Code Quality, Security & SARIF Skill

**English** | **[Türkçe (README.tr.md)](README.tr.md)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![QA & Self-Audit CI](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml)
[![Python 3.8+ Zero-Deps](https://img.shields.io/badge/Python-3.8%2B%20Zero--Deps-10b981.svg)](#architecture)
[![OASIS SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-f59e0b.svg)](#standalone-cli--sarif-export)
[![Claude Code & Claude.ai](https://img.shields.io/badge/Claude-Code%20%7C%20Desktop%20%7C%20Web-7c3aed.svg)](#installation)

*A SonarQube-grade deterministic + agentic code audit skill for Claude Code, Claude Desktop, and Claude.ai — zero external servers, zero `pip install`, verified `file:line` findings, dead-code graph, OASIS SARIF 2.1.0 export, interactive HTML dashboard, and an actionable **"What Else Can Be Improved?"** roadmap.*

</div>

---

## Why `sonar-audit`?

Most AI code-review skills either rely on prompts alone (causing hallucinated line numbers and missed vulnerabilities) or focus solely on AppSec while ignoring dead code, copy-paste duplication, technical debt, and architectural improvements. **`sonar-audit` v2.0.0** unifies:

1. **Deterministic Python 3.8+ Static Analysis (`sonar_scanner.py`)**: Real Python AST cognitive complexity & taint checks, multi-language SAST, Shannon-entropy secret scanning, cross-repo dead-code & dependency graph, 12-line rolling CPD duplication, Git churn hotspots, and SQALE debt calculation.
2. **Attack-Surface & Coverage Ledger (`scanner_surface.py`)**: Maps HTTP/API routes, auth/payments, AI/LLM endpoints, and Infra/CI into `HIGH`/`MEDIUM`/`LOW` units so semantic review tracks 100% coverage.
3. **AI/LLM & Sharp-Edges Defense**: Catches OWASP LLM01/LLM05 flaws (system-prompt injection, unsafe LLM output execution) and fail-open defaults (`process.env.JWT_SECRET || "dev"`, `os.getenv("SECRET", "fallback")`, mass assignment, open redirect).
4. **4-Gate Refuter Protocol (`fp-check`) & SARIF 2.1.0 Validator (`validate_and_export.py`)**: Disproves false positives (`confirmed` / `needs_verification` / `rejected_fp`), verifies every `file:line` claim against disk, and exports GitHub Code Scanning & SonarQube-compatible SARIF 2.1.0.
5. **Executive HTML Dashboard (`generate_dashboard.py`)**: Renders a self-contained, air-gapped, print-ready (`Ctrl+P`) SonarQube-style HTML dashboard alongside a bilingual Markdown report.

---

## Comparison Matrix

| Capability | `sonar-audit` v2.0.0 | Security-Only Skills | External SonarQube Server |
| :--- | :---: | :---: | :---: |
| Zero external server / Docker required | ✅ | ✅ | ❌ |
| Security SAST + Secrets + AI/LLM + Sharp-Edges | ✅ | ✅ | Partial |
| Dead / Unused Code, Orphan Files & PyPI/npm Deps | ✅ | ❌ | Partial |
| Copy-Paste Duplication (CPD) & Cognitive Complexity | ✅ | ❌ | ✅ |
| Attack-Surface Coverage Ledger + Refuter `fp-check` | ✅ | ✅ | ❌ |
| SQALE Debt & `A–E` Quality Gate | ✅ | ❌ | ✅ |
| OASIS SARIF 2.1.0 + Offline HTML Dashboard | ✅ | Partial | SARIF via plugin |
| Actionable **"What Else Can Be Improved?"** Roadmap | ✅ | ❌ | ❌ |

---

## 6-Stage Audit Pipeline

```mermaid
flowchart LR
    S1["1. Deterministic Scan & Coverage Ledger"] --> S2["2. Live Tests, Linters & CVE Audits"]
    S2 --> S3["3. Semantic AuthZ, AI/LLM & 4-Gate Refuter"]
    S3 --> S4["4. Dead Code & Framework Exemption Check"]
    S4 --> S5["5. 3-Tier ROI Improvement Roadmap"]
    S5 --> S6["6. Quality Gate, SARIF 2.1.0 & HTML Dashboard"]
```

---

## Installation

### Option 1 — Skills CLI (Claude Code, Cursor, Codex)
```bash
npx skills add Emirhanoks/vuln-scout-skill
```

### Option 2 — Claude Code Plugin Marketplace
```text
/plugin marketplace add Emirhanoks/vuln-scout-skill
/plugin install sonar-audit@vuln-scout-skill
```

### Option 3 — Claude.ai Web & Claude Desktop (1-Click ZIP)
1. Download [`dist/sonar-audit.zip`](dist/sonar-audit.zip) from this repository (or the GitHub Release).
2. Open **Settings / Customize → Skills → Upload skill** and upload `sonar-audit.zip`.
3. Ensure **Code Execution and File Creation** is enabled in capabilities.

### Option 4 — Manual Global Install
Copy [`skills/sonar-audit/`](skills/sonar-audit/) into `~/.claude/skills/sonar-audit/` (or `.claude/skills/sonar-audit/` inside a team repository).

---

## Usage in Claude

Trigger via slash command or natural language (English or Turkish):

- `/sonar-audit` — Full standard repository audit (read-only by default)
- `/sonar-audit src/ --deep` — Exhaustive coverage-led audit of `src/` with repo-wide dead-code checks
- `/sonar-audit --quick` — Rapid baseline scan, test run, `BLOCKER`/`CRITICAL` triage, and top 5 Quick Wins
- `/sonar-audit --report --sarif` — Writes `SONAR_AUDIT_REPORT.md`, `SONAR_AUDIT_DASHBOARD.html`, and `SONAR_AUDIT.sarif`
- `/sonar-audit --fix` — Presents findings first, applies safe fixes only after confirmation, and re-runs tests

Natural prompt examples:
- *"Run a SonarQube-style audit on this codebase, find vulnerabilities, dead code, and tell me what else can be improved."*
- *"Bu projeyi SonarQube gibi tara; açıkları, gereksiz kodları ve daha neler geliştirilebileceğini çıkar."*

---

## Standalone CLI & SARIF Export

You can run the bundled Python 3.8+ engine directly in CI or locally without any `pip install`:

```bash
# 1. Run deterministic scan + attack-surface coverage ledger
python skills/sonar-audit/scripts/sonar_scanner.py . \
  --json-out audit.json \
  --md-out SONAR_AUDIT_RAW.md

# 2. Validate file:line claims against disk and export OASIS SARIF 2.1.0
python skills/sonar-audit/scripts/validate_and_export.py \
  --input audit.json \
  --repo-root . \
  --sarif-out SONAR_AUDIT.sarif

# 3. Generate air-gapped interactive HTML executive dashboard
python skills/sonar-audit/scripts/generate_dashboard.py \
  --input audit.json \
  --output SONAR_AUDIT_DASHBOARD.html
```

The exported `SONAR_AUDIT.sarif` works directly with **GitHub Code Scanning (`github/codeql-action/upload-sarif`)**, **VS Code SARIF Viewer**, and **SonarQube (`-Dsonar.sarifReportPaths=SONAR_AUDIT.sarif`)**.

---

## Repository Structure

```text
vuln-scout-skill/
├── .claude-plugin/
│   ├── marketplace.json          # Claude Code / ChatGPT workspace marketplace catalog
│   └── plugin.json               # Plugin manifest
├── .github/workflows/ci.yml      # Multi-version Python QA & self-audit CI
├── dist/
│   └── sonar-audit.zip           # POSIX-compliant upload-ready archive for Claude.ai
├── skills/sonar-audit/
│   ├── SKILL.md                  # Core 6-stage agent runbook & strict frontmatter
│   ├── references/
│   │   ├── ai-llm-and-sharp-edges.md
│   │   ├── improvement-roadmap-template.md
│   │   ├── quality-deadcode-architecture.md
│   │   └── security-sast-matrix.md
│   └── scripts/
│       ├── generate_dashboard.py # Air-gapped interactive HTML executive dashboard
│       ├── scanner_config.py     # Shared constants, PyPI aliases & exemptions
│       ├── scanner_graph_cpd.py  # Cross-repo dead code, CPD duplication & git churn
│       ├── scanner_multilang.py  # Multi-lang SAST, secrets, sharp-edges & AI/LLM rules
│       ├── scanner_python_ast.py # Python AST cognitive complexity & sink analysis
│       ├── scanner_surface.py    # Attack-surface mapper & coverage ledger
│       ├── sonar_scanner.py      # Orchestrator CLI & SQALE Quality Gate engine
│       └── validate_and_export.py# Schema/file:line validator & OASIS SARIF 2.1.0 exporter
├── tests/
│   └── run_qa_suite.py           # 8-scenario automated QA & dogfooding verification suite
├── LICENSE                       # MIT License
├── README.md                     # English documentation
└── README.tr.md                  # Turkish documentation
```

## Self-Verification

Run the full 8-scenario QA suite (including polyglot repos, adversarial ReDoS/XSS safety, SARIF validation, and dogfooding self-audit):

```bash
python -B tests/run_qa_suite.py
```

---

## License

Released under the [MIT License](LICENSE).
