<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-banner.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-banner-light.svg" />
  <img alt="Vuln Scout: zero-dependency security and code-quality audit skill for AI coding agents" src="assets/hero-banner.svg" />
</picture>

# Vuln Scout

### SonarQube-style security and code-quality audits inside Claude Code, Codex, Cursor and Gemini CLI.

No server, no Docker, no `pip install`. Every finding is checked against a real `file:line` before you see it.

**English** · [Türkçe](README.tr.md) · [Product site](https://emirhanoks.github.io/vuln-scout-skill/) · [Changelog](CHANGELOG.md)

[![QA & Self-Audit CI](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v4.4.1-2563eb?style=flat-square)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-059669?style=flat-square)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B%20stdlib%20only-1e293b?style=flat-square)](#how-it-works)
[![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-0284c7?style=flat-square)](#use-it-in-ci-github-action)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Vuln%20Scout%20Code%20Audit-167a61?style=flat-square&logo=github)](https://github.com/marketplace/actions/vuln-scout-code-audit)
[![Agent Skill](https://img.shields.io/badge/agent%20skill-Claude%20%7C%20Codex%20%7C%20Cursor%20%7C%20Gemini-334155?style=flat-square)](#install)

</div>

---

<p align="center">
  <img src="assets/demo.gif" width="860" alt="Demo: Vuln Scout scans a small Flask app, verifies every finding against its file and line, and opens the HTML report" />
  <br />
  <sub>Real output on a small Flask app with planted bugs: scan, verify every <code>file:line</code>, open the report.</sub>
</p>

---

## Quick start

```bash
npx skills add Emirhanoks/vuln-scout-skill
```

Then ask your agent in plain language:

```text
Audit this repository for security issues, dead code and technical debt.
```

Or in Turkish: *"kod tabanını SonarQube gibi tara, açıkları ve gereksiz kodları bul"*. The agent runs the bundled scanner, reviews the high-risk areas, disproves false positives, and returns a graded report with a prioritized fix plan.

> [!IMPORTANT]
> **Read-only by default.** Vuln Scout never edits, deletes or commits anything unless you pass `--fix` and approve each change after reviewing the report.

---

## Why Vuln Scout

| Problem | What Vuln Scout does |
| :--- | :--- |
| AI code reviews invent line numbers and miss data-flow bugs | A deterministic Python engine produces the leads; [`validate_and_export.py`](skills/vuln-scout/scripts/validate_and_export.py) rejects any finding whose file or line does not exist on disk |
| SonarQube needs Java, Docker and a database | Pure Python 3.8+ standard library. Runs in a terminal, an IDE agent, CI, or the Claude.ai sandbox |
| Scanners drown teams in false positives | Every `BLOCKER`/`CRITICAL` lead goes through a 4-gate refuter (reachability, attacker control, sanitizer, exact location) before it is reported |
| Reports say what is wrong but not what to do next | Each audit ends with a codebase-specific roadmap: Quick Wins, Mid-Term Refactors, Strategic Improvements |

---

## What it finds

| Area | Examples |
| :--- | :--- |
| **Injection and taint** | SQL / NoSQL / command injection, XSS sinks, path traversal, unsafe YAML and pickle, intra-procedural taint with sanitizer clearing |
| **Auth, crypto, SSRF** | Unverified JWTs, disabled TLS, SSRF, open redirects, forwarded-host trust, CORS wildcards, weak hashes and RNG |
| **Secrets** | Private keys, AWS / GitHub / Stripe / Slack / AI provider keys, database URIs, high-entropy strings, fail-open secret fallbacks |
| **AI / LLM** | Prompt injection into system prompts, model output passed to `eval`/shell, OWASP LLM Top 10 sharp edges |
| **CI, containers, mobile** | GitHub Actions script injection and `pull_request_target`, Docker `latest`/root/`chmod 777`, Android cleartext and debuggable builds |
| **Bugs** | Swallowed exceptions, bare `except`, mutable defaults, duplicate dict keys, `is` with literals, N+1 I/O inside loops |
| **Dead code and architecture** | Unused exports, orphan files, unused dependencies and imports, circular dependencies (Tarjan SCC), copy-paste duplication, cognitive complexity, god files |

The full rule catalog with CWE and OWASP mappings is in [`references/security-sast-matrix.md`](skills/vuln-scout/references/security-sast-matrix.md).

---

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/pipeline-architecture.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/pipeline-architecture-light.svg" />
  <img alt="Six-stage audit pipeline: deterministic scan, live tests, semantic review, dead code verification, roadmap, validated report" src="assets/pipeline-architecture.svg" />
</picture>

1. **Deterministic scan.** A multi-threaded, linear-time scanner builds a coverage ledger of every entry point and risky unit, respecting `.gitignore` and skipping nested clones and archives.
2. **Live checks.** The agent runs the project's own tests, type checker, linter and dependency audit (`pytest`, `vitest`, `tsc`, `npm audit`, `pip-audit`, `go vet` and others) without changing anything.
3. **Semantic review.** High-risk units are read by the agent for authorization gaps, race conditions and logic flaws a regex cannot see, then every serious lead is challenged by the false-positive refuter.
4. **Dead-code verification.** Candidates are checked against framework entry points and barrel re-exports before being called dead.
5. **Roadmap.** Improvements are tied to real files and ranked by impact against effort.
6. **Validated delivery.** Findings are re-verified on disk, grades are recalculated, and the result is exported as Markdown, SARIF 2.1.0 and an offline HTML dashboard.

---

## The report

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/dashboard-preview.png" />
  <source media="(prefers-color-scheme: light)" srcset="assets/dashboard-preview-light.png" />
  <img alt="Vuln Scout HTML dashboard with quality gate, A to E ratings, severity distribution and verified findings table" src="assets/dashboard-preview.png" />
</picture>

A single self-contained HTML file: quality gate, A–E ratings for security, reliability, maintainability and cleanliness, sortable and searchable findings, CSV export, dark and light themes, and print-ready PDF styling. It makes no network requests, so it can be shared inside air-gapped environments.

---

## Install

| Environment | Command |
| :--- | :--- |
| **Any agent** (Claude Code, Codex, Cursor, Gemini CLI, Antigravity) | `npx skills add Emirhanoks/vuln-scout-skill` |
| **GitHub Actions** | `uses: Emirhanoks/vuln-scout-skill@v4`, listed on the [GitHub Marketplace](https://github.com/marketplace/actions/vuln-scout-code-audit) (see [CI](#use-it-in-ci-github-action)) |
| **Claude Code plugin marketplace** | `/plugin marketplace add Emirhanoks/vuln-scout-skill` then `/plugin install vuln-scout@vuln-scout-skill` |
| **Claude.ai and Claude Desktop** | Download [`dist/vuln-scout.zip`](dist/vuln-scout.zip), upload it under *Settings → Capabilities → Skills*, and enable code execution |
| **Manual** | Copy [`skills/vuln-scout/`](skills/vuln-scout/) to `~/.claude/skills/vuln-scout/` (or `.claude/skills/` in a shared repo) |

### Commands

| Command | Behavior |
| :--- | :--- |
| `/vuln-scout` | Full read-only audit of the current repository |
| `/vuln-scout src/ --deep` | Exhaustive review of `src/`, keeping repository-wide dead-code references |
| `/vuln-scout --quick` | Fast scan, tests, `BLOCKER`/`CRITICAL` triage and top five quick wins |
| `/vuln-scout --quick --git-base origin/main` | Same, limited to files changed in the current branch |
| `/vuln-scout --report --sarif` | Writes `VULN_SCOUT_REPORT.md`, `VULN_SCOUT_DASHBOARD.html` and `VULN_SCOUT.sarif` |
| `/vuln-scout --fix` | Reports first, applies only the fixes you approve, then re-runs tests and the scanner |

---

## Use it in CI (GitHub Action)

Add one step to any workflow. It needs no setup beyond the Python that GitHub runners already have.

```yaml
name: Vuln Scout
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Emirhanoks/vuln-scout-skill@v4
        with:
          fail-on: critical   # gate | blocker | critical | major | none
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: vuln-scout.sarif
```

Findings appear in the repository's Security tab and as annotations on pull requests, and the job summary shows the quality gate.

| Input | Default | Purpose |
| :--- | :--- | :--- |
| `path` | `.` | Directory to scan |
| `fail-on` | `gate` | Fail when the gate fails, or on any `blocker` / `critical` / `major` finding; `none` never fails |
| `exclude` | | Comma-separated globs to skip, e.g. `vendor/**,generated/**` |
| `git-base` | | Only report files changed against a ref, e.g. `origin/main` for pull requests |
| `sarif-file` | `vuln-scout.sarif` | SARIF 2.1.0 output |
| `dashboard-file` | | Also write the offline HTML dashboard |
| `report-file` | | Also write a deterministic Markdown report matching the dashboard |
| `osv-scan` | `false` | Send exact pinned dependency versions (lockfile first) to `api.osv.dev` and report known advisories (`--osv`). The only network call the scanner makes, and only when enabled |
| `deep-ast` | `false` | Extra TypeScript AST taint pass (`--deep-ast`). Uses a global `typescript` install (`npm i -g typescript`) or `VULN_SCOUT_TYPESCRIPT`; never the scanned repo's `node_modules` |
| `comment-pr` | `false` | Post or update one summary comment on the pull request. Needs `permissions: pull-requests: write` |
| `github-token` | | Token used when `comment-pr` is `true` |

Outputs: `quality-gate`, `total-findings`, `blocker`, `critical`, `sarif-file`.

<details>
<summary><strong>Run the CLI directly</strong></summary>

```bash
# Scan (JSON + Markdown)
python skills/vuln-scout/scripts/vuln_scout_scanner.py <path> \
  --json-out audit.json --md-out VULN_SCOUT_RAW.md \
  [--git-base origin/main]          # only files changed against a ref
  [--baseline previous_audit.json]  # report new vs. fixed findings
  [--osv] [--deep-ast] [--include-test-entropy] \
  [--exclude "vendor/**,generated/**"] [--no-gitignore] [--include-clutter]

# Validate every file:line, recalculate grades, export SARIF
python skills/vuln-scout/scripts/validate_and_export.py \
  --input audit.json --repo-root <path> --sync-summary --sarif-out VULN_SCOUT.sarif

# Deterministic Markdown report & offline HTML dashboard (same synced JSON)
python skills/vuln-scout/scripts/generate_report.py \
  --input audit.json --output VULN_SCOUT_REPORT.md
python skills/vuln-scout/scripts/generate_dashboard.py \
  --input audit.json --output VULN_SCOUT_DASHBOARD.html
```

</details>

---

## Benchmarks

Python 3.13, standard library only, deterministic stage only (before agent triage). The Juice Shop row is scored against the vulnerable lines its maintainers mark in the source; [read what it finds and what it misses](docs/benchmarks/juice-shop.md).

| Codebase | Files | Code LOC | Time | Notes |
| :--- | ---: | ---: | ---: | :--- |
| [fastapi/fastapi](https://github.com/fastapi/fastapi) | 3,101 | 290,389 | 7.3 s | Full AST, duplication and dependency-cycle mapping |
| Synthetic TS + Python monorepo | 2,001 | 195,342 | 4.9 s | ~40k LOC/s, taint, cycles and barrel protection |
| Private TS / Android / Windows monorepo | 726 | 71,032 | 4.0 s | 713 MB of clutter skipped automatically; caught committed key, SQL interpolation, Android cleartext |
| [pallets/flask](https://github.com/pallets/flask) 3.0.3 | 223 | 25,051 | 0.6 s | Package import cycle and complexity hotspots; 21% fewer leads than v4.0.0 after library false-positive fixes |
| [psf/requests](https://github.com/psf/requests) 2.32.3 | 84 | 10,843 | 0.3 s | 32% fewer leads than v4.0.0; test TLS fixtures no longer reported as critical |
| [expressjs/express](https://github.com/expressjs/express) | 216 | 20,666 | 0.4 s | Quality gate passed |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) *(scanner only)* | 1,201 | 194,526 | 4.4 s | **16 of 33** maintainer-marked vulnerabilities found; 45 of 48 high-confidence leads (46 of 57 of all leads) are real ([write-up](docs/benchmarks/juice-shop.md)) |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) *(full skill, 3 agent runs)* | 1,201 | 194,526 | — | 23 to 24 of 33 found. An upper bound: Juice Shop is well known to models and the agent checklist was tuned on it ([limits](docs/benchmarks/juice-shop.md#limits-of-the-agent-run-numbers)) |

### Other languages

The rules for JavaScript, Python, Java, PHP and Go fire on hand-picked vulnerable lines in NodeGoat (5 of 5), PyGoat (7 of 8), WebGoat (10 of 10), DVWA (7 of 7) and GoVWA (6 of 6), checked weekly by [a regression workflow](.github/workflows/benchmark-regression.yml). Those samples were picked while writing the rules, so they show the rules work, not how much they cover. An unselected check across all 19 DVWA modules finds the intended vulnerability in 5 and raises some lead in 11 ([details](docs/benchmarks/multilang.md)).

--- | :--- | ---: | ---: | ---: |
| TypeScript | [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) *(deterministic / full skill)* | 16 / 23.3 | 33 | 48.5% / 70.7% |
| JavaScript | [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | 5 | 5 | 100.0% |
| Python | [PyGoat](https://github.com/adeyosemanputra/pygoat) | 7 | 8 | 87.5% |
| Java | [OWASP WebGoat](https://github.com/WebGoat/WebGoat) | 10 | 10 | 100.0% |
| PHP | [DVWA](https://github.com/digininja/DVWA) | 7 | 7 | 100.0% |
| Go | [GoVWA](https://github.com/0c34/govwa) | 6 | 6 | 100.0% |

---

## Compared with other approaches

| | Vuln Scout | Prompt-only review skills | SonarQube / hosted SAST |
| :--- | :---: | :---: | :---: |
| No server, Docker or package install | Yes | Yes | No |
| Deterministic, repeatable results | Yes | No | Yes |
| Findings verified against real `file:line` | Yes | No | Yes |
| Agent-driven review of authorization and logic flaws | Yes | Partial | No |
| False-positive refutation before reporting | Yes | Partial | No |
| Dead code, unused dependencies and circular dependencies | Yes | No | Partial |
| SARIF 2.1.0 for GitHub Code Scanning | Yes | No | Via plugin |
| Prioritized improvement roadmap | Yes | Partial | No |

---

## FAQ

<details>
<summary><strong>Is this a SonarQube alternative?</strong></summary>

For teams that want SonarQube-style ratings, quality gates and dead-code detection without running a server, yes. It does not replace SonarQube's history tracking or organization dashboards; it focuses on fast, verified audits inside an AI coding workflow and in CI via SARIF.
</details>

<details>
<summary><strong>Does it send my code anywhere?</strong></summary>

No telemetry, and by default no network calls: the scanner runs fully offline. Two opt-in features talk to the network: `--osv` sends package names and versions (never code) to api.osv.dev, and the Action's `comment-pr` posts a summary to your own pull request. Your agent sees the code as it normally would. See [SECURITY.md](SECURITY.md).
</details>

<details>
<summary><strong>Which languages are supported?</strong></summary>

Deep AST analysis for Python; taint and pattern analysis for JavaScript and TypeScript; security and structure rules for Go, Java, C#, PHP, Ruby, Kotlin and Rust; plus Dockerfiles, GitHub Actions workflows and Android XML.
</details>

<details>
<summary><strong>How do I keep false positives down?</strong></summary>

The deterministic stage reports *leads*. The agent then classifies each serious one as `confirmed`, `needs_verification` or `rejected_fp`, and `--sync-summary` recalculates the grades from what remains. Use `--exclude` for generated code and `--baseline` to see only new findings.
</details>

---

## Project layout

<details>
<summary><strong>Repository tree</strong></summary>

```text
vuln-scout-skill/
├── .claude-plugin/            Plugin and marketplace manifests
├── .github/                   CI (Python 3.8–3.13, Linux, Windows, macOS), Pages deploy, templates
├── action.yml                 GitHub Action wrapper (tools/action_run.sh)
├── assets/                    Dark and light SVG banners, pipeline and dashboard previews
├── dist/vuln-scout.zip        Upload-ready package for Claude.ai and Claude Desktop
├── docs/index.html            Product site (GitHub Pages)
├── skills/vuln-scout/
│   ├── SKILL.md               Six-stage audit runbook the agent follows
│   ├── references/            Rule matrix, AI/LLM checks, dead-code rules, roadmap template
│   └── scripts/               Scanner, cross-file/TS-AST/polyglot/OSV modules, SARIF exporter, report & dashboard generators
├── tests/run_qa_suite.py      21-scenario QA suite, including a self-audit that must stay at zero findings
└── tools/build_dist.py        Reproducible build for dist/vuln-scout.zip
```

</details>

## Contributing

Run the QA suite before opening a pull request. It scans the repository itself and fails on any finding, and it fails if `dist/vuln-scout.zip` is out of date.

```bash
python -B tests/run_qa_suite.py
python tools/build_dist.py   # after changing anything under skills/vuln-scout/
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Released under the [MIT License](LICENSE).

<div align="center">

If Vuln Scout saved you a review cycle, a star helps other developers find it.

</div>
