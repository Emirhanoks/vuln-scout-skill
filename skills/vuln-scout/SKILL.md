---
name: vuln-scout
description: "Use when auditing, reviewing, or testing a codebase or large monorepo for security vulnerabilities, intra-procedural taint, AI/LLM prompt or sharp-edge flaws, bugs, dead or unused code, circular dependencies, duplication, complexity, test gaps, OASIS SARIF 2.1.0 export, and architectural improvements, including SonarQube-style quality gate audits or Turkish requests such as 'kod tabanını tara', 'SonarQube gibi tara', 'tüm yazılımı test et', 'açıkları ve gereksiz kodları bul', or 'daha neler geliştirilebilir'."
compatibility: "Works in Claude Code, Codex, Cursor, Gemini CLI, Antigravity, Claude Desktop, and Claude.ai with Python 3.8+ standard library for O(N) multi-threaded scanning, SARIF 2.1.0 export, and corporate HTML executive dashboard generation."
---

# Vuln Scout — Enterprise Deterministic + Semantic Code Security & Quality Skill

Perform an authoritative, enterprise-grade security and code-quality audit on any codebase — from single modules to multi-thousand-file monorepos. Combine linear-time `O(N)` streaming Python static analysis (`scripts/vuln_scout_scanner.py`), intra-procedural taint & sanitizer clearing, Tarjan SCC circular dependency detection, attack-surface coverage-ledger tracking, live test/linter execution, 4-gate false-positive refutation (`fp-check`), OASIS SARIF 2.1.0 export (`scripts/validate_and_export.py`), and an air-gapped corporate HTML executive dashboard (`scripts/generate_dashboard.py`) with a concrete **"What Else Can Be Improved?"** roadmap.

## Operating Principles

1. **Read-Only by Default**: Never modify, create, or delete files inside the target, and never alter git state, unless `--fix` is explicitly requested or the user approves specific fixes after reviewing the report. This includes caches and bytecode written by test tools (see Stage 2).
2. **Deterministic-First, Coverage-Led**: Always run `scripts/vuln_scout_scanner.py` first to collect exact LOC, AST/cognitive complexity, intra-procedural taint & sharp-edge leads, CPD duplication, barrel-aware dead-code graphs, Tarjan SCC circular dependencies, workspace hygiene (`scripts/scanner_hygiene.py`), git churn hotspots, SQALE debt, and the `coverage_ledger`.
3. **Zero Hallucination & Verification-Before-Completion**: Every active finding must cite an exact verified `file:line`, CWE/Rule ID, observed evidence, and concrete fix. Run the 4-Gate Refuter Protocol (`confirmed`, `needs_verification`, `rejected_fp`), validate claims with `scripts/validate_and_export.py --repo-root <target>`, and never claim any test, typecheck, build, or lint check passed unless you executed the full command fresh and observed zero failures.
4. **Surgical Simplicity & Scope Discipline**: Audit only the target workspace. When `--fix` is approved, touch only lines traced directly to verified findings, avoid speculative abstractions, and preserve comments and behavior outside the fix scope.
5. **Security-First Checklists & Language Match**: Cross-check OWASP Top 10, OWASP LLM Top 10, and secrets/authZ boundaries, and deliver the report, dashboard labels (`"language": "tr"` or `"en"`), and recommendations in the user's language (Turkish when prompted in Turkish, English when in English).

### When Not to Use
- Single-line formatting or style-only nitpicks already handled by Prettier, Ruff, or ESLint alone.
- Active exploitation attempts against live remote production URLs without written authorization.

## Setup: Paths Used Throughout

Resolve these once at the start and reuse them in every command:

| Name | Value |
| :--- | :--- |
| `<skill-dir>` | The directory containing this `SKILL.md` (it holds `scripts/` and `references/`). |
| `<target>` | The path the user asked to audit (default: current repository root). |
| `<out>` | A fresh work directory **outside** `<target>`, e.g. `<system-temp>/vuln-scout-<project>-<YYYYMMDD-HHMMSS>` (`$TMPDIR` / `/tmp` on POSIX, `$env:TEMP` on Windows). All intermediate JSON goes here so concurrent runs never collide and the target stays untouched. |
| `<py>` | `python3` if available, otherwise `python` (Python 3.8+). Add `-B` so the skill's own scripts write no bytecode. |

### Deliverables

| User intent | Write |
| :--- | :--- |
| Plain audit request ("audit", "scan", "tara") | Report in chat only. |
| Asks for a report ("rapor ver", "report", `--report`, `--dashboard`), or Claude.ai sandbox mode | Chat report **plus** `VULN_SCOUT_REPORT.md` and `VULN_SCOUT_DASHBOARD.html` in `<out>`. |
| `--sarif` | `VULN_SCOUT.sarif` in `<out>`. |
| User names a destination or says to save into the repo | Copy the requested deliverables there (the only case where the target receives files). |

Always list the absolute paths of every file you produced at the end of the report.

**Before Stage 1**: create `<out>` (`mkdir -p`, using the real current time in its name) and, if `<target>` is a git repo, save `git status --porcelain --ignored` to `<out>/snapshot_before.txt`. Stage 6 compares against it.

## Environment & Mode Adaptation

- **Local Repository / Large Monorepo Mode (Claude Code / Codex / Cursor / Gemini CLI / Desktop)**: Run the scanner (streaming, multi-threaded; auto-filters `.gitignore` and nested duplicate/clutter directories via `scripts/scanner_hygiene.py` while keeping secret-holding dirs in non-git folders visible), execute read-only tests/linters/CVE scanners, review `HIGH`-risk `coverage_ledger` units, validate findings, and generate requested deliverables.
- **Uploaded Archive / Sandbox Mode (Claude.ai)**: Extract the uploaded `.zip` into `<out>/src`, treat that as `<target>`, run the same pipeline, and produce `VULN_SCOUT_DASHBOARD.html` as a downloadable file.

### Supported Flags / Intent Modifiers

- **`target-path`** (default `.`): Scope deep review to a path while keeping repo-wide dead-code cross-references intact.
- **`--quick` / `--git-base <ref>`**: Rapid scan (or PR-changed files via `--git-base`) + test run + `BLOCKER`/`CRITICAL` triage + top 5 Quick Wins.
- **`--deep`** (default for small/medium repos): Coverage-led review across `HIGH`/`MEDIUM` ledger units, circular-dependency & dead-code verification, and 3-tier roadmap.
- **`--report` / `--dashboard`**: Produce `VULN_SCOUT_REPORT.md` and `VULN_SCOUT_DASHBOARD.html` (see Deliverables).
- **`--sarif`**: Validate findings and export OASIS SARIF 2.1.0 (`VULN_SCOUT.sarif`).
- **`--fix`**: Complete Stages 1–6 first, propose safe non-breaking fixes, apply ONLY after explicit user confirmation, and re-run tests + the scanner.

---

## 6-Stage Audit Pipeline

### Stage 1: Linear-Time `O(N)` Deterministic Scan & Coverage Ledger

```bash
<py> -B <skill-dir>/scripts/vuln_scout_scanner.py <target> --json-out <out>/raw.json --md-out <out>/raw.md
```

*(Optional: `--exclude "docs_src/**,examples/**"`, `--git-base origin/main`, `--baseline <previous raw.json>`, `--no-gitignore`, `--include-clutter`.)* Two flags change what the scan touches: `--osv` sends dependency names and versions to api.osv.dev, so add it only when the user has agreed to network access; `--deep-ast` needs a global TypeScript install (`npm i -g typescript`) and never loads the target's own `node_modules`. The command prints nothing on success; read `<out>/raw.json`.

Inspect `workspace_hygiene`, `attack_surface`, `coverage_ledger`, `architecture_cycles`, `findings`, `duplication_blocks`, `hotspots`, and the SQALE baseline in `summary`. Scanner findings are **leads**, not verdicts. If a static-analysis MCP server is connected in this session, cross-reference its active issues too.

### Stage 2: Dynamic Execution & Supply-Chain Verification (Read-Only)

Run only checks the project already configures (mark missing tools `Not Configured`). Keep them read-only:

1. **"Configured" means** the project shows intent to use the tool: a config file (`pytest.ini`, `pyproject.toml` section, `ruff.toml`, `tsconfig.json`, `.eslintrc*`), a script in `package.json` / `Makefile` / CI, or a test directory for the language's default runner. Never install tools; a missing binary is `Not Configured`.
2. **Suppress writes** with these forms:
   - Python: set `PYTHONDONTWRITEBYTECODE=1`; `pytest -p no:cacheprovider` (`--cov` with `COVERAGE_FILE=<out>/.coverage`); `ruff check --no-cache .`; `mypy --cache-dir=<out>/mypy .`; `pyright`.
   - JS/TS: `npx tsc --noEmit`; `npx vitest run`; `npx jest --ci --cacheDirectory=<out>/jest`; `npx eslint .` (no `--cache`); `npx biome check .`. If a workspace `npm run typecheck` uses `npm exec --workspace ... tsc` and pulls deprecated `tsc@2.x`, verify with `./node_modules/typescript/bin/tsc --noEmit`.
   - Others: `go test -race ./...`, `go vet ./...`, `golangci-lint run`, `cargo test`, `cargo clippy --all-targets`, `./mvnw test` / `./gradlew test`, `dotnet test` (these write build output; note it in the report).
   - Dependency CVEs: `npm audit --omit=dev`, `pnpm audit --prod`, `pip-audit -r <requirements>`, `cargo audit`, `govulncheck ./...`, `composer audit`.
3. **Snapshot after** and compare with `<out>/snapshot_before.txt`. Remove only paths that did not exist before **and** are tool caches (`__pycache__/`, `.pytest_cache/`, `.ruff_cache/`, `.mypy_cache/`, `node_modules/.cache/`). Report anything else that changed instead of deleting it.
4. **Record every attempt** in `test_execution` with `status` `Passed`, `Failed`, or `Not Configured`. Lint failures are `Failed` too but only test, build and typecheck rows affect Reliability; use lint output as evidence for existing findings instead of adding duplicates. If a bare command fails for an environment reason (e.g. `pytest` raises `ModuleNotFoundError` but `python -m pytest` passes), record both rows and treat the suite as **Failed** with a note that the project's test configuration is broken; that is a Reliability and Test Health finding in its own right.
- **Optional External Review**: If `coderabbit` CLI is installed and authenticated, optionally cross-reference `coderabbit review --agent` findings during Stage 3.

### Stage 3: Coverage-Led Semantic Review & 4-Gate Refuter Triage

Read `references/security-sast-matrix.md` and `references/quality-deadcode-architecture.md` always; read `references/ai-llm-and-sharp-edges.md` when the target calls an LLM/AI SDK, builds prompts, or exposes agent tools.

Work through `coverage_ledger` units (`HIGH` required, `MEDIUM` in `--deep`, `LOW` optional; use parallel read-only subagents for large monorepos) and apply the route-by-route & config checklists from `references/security-sast-matrix.md` §3 and `references/ai-llm-and-sharp-edges.md`. Specifically inspect: (a) central server/router wiring files & frontend routing tables for missing/commented-out auth middleware, exposed admin/metrics/sandbox routes, and auto-CRUD mass assignment, (b) `HIGH`-risk auth, passkey, payment, review/update ownership, and AI/LLM tool-schema units, and (c) `docker-compose*.yml` for EOL images and static auth/KBA seed files. After reviewing a unit, set `"review_status": "reviewed"` on that entry inside `coverage_ledger` in the enriched JSON:
1. **Security, AuthZ & Sharp-Edges**: IDOR/BOLA, missing function-level authZ (including commented-out middleware or client-only guards), missing caller ownership on updates, WebAuthn/passkey overwrite or missing signature verification, mass assignment, fail-open env secret defaults, SSRF, JWT/OAuth/webhook replay flaws, race conditions (TOCTOU), EOL container images, guessable static security questions, and AI/LLM prompt injection / tool schema bypass / RAG tenant bleed.
2. **Reliability, Concurrency & Architecture**: Unhandled async rejections, missing DB transactions/idempotency, circular module dependencies (`ARCH-CIRCULAR-DEP`), N+1 queries, memory/handle leaks, missing timeouts/graceful shutdown.
3. **4-Gate Refuter (`fp-check`)**: Attempt to disprove every `BLOCKER`/`CRITICAL` lead (reachability, attacker control, upstream sanitizer/guard, exact `file:line`). Set `"verdict"` on the scanner finding itself to `confirmed`, `needs_verification` (when source is a constant/local repo file, e.g. `yaml.load` on `./swagger.yml`, server-generated math `eval`, or file-checksum MD5), or `rejected_fp` (leave the scanner's `confidence` field as is; `verdict` is what counts). Issues the scanner missed go into `semantic_findings` with `"verdict": "confirmed"` and exact `file:line`.

### Stage 4: Dead Code & Barrel Exemption Verification

Verify dead-code candidates (`DEAD-UNUSED-EXPORT`, `DEAD-ORPHAN-FILE`, `DEAD-UNUSED-DEP`, `DEAD-PY-IMPORT`, `DEAD-PY-UNUSED-VAR`, `DEAD-PY-PRIVATE-FUNC`, `DEAD-COMMENT-BLOCK`) against the exemption matrix in `references/quality-deadcode-architecture.md` (published entrypoints, `index.ts` / `__init__.py` barrels, compat/shim modules re-exporting names, framework conventions, PyPI aliases). A repo-wide search for the symbol is the minimum evidence. Separate **`Confirmed Dead`** from **`Needs Verification`**.

### Stage 5: High-Leverage Improvement Engineering ("What Else Can Be Improved?")

Consult `references/improvement-roadmap-template.md`. Synthesize concrete, codebase-specific improvements citing exact files/modules (never generic filler) across Architecture, Security Hardening, Performance/Resilience, Testing/CI Quality Gates, Observability, and DX, grouped into **Quick Wins**, **Mid-Term Refactors**, and **Strategic Improvements** with Impact vs. Effort.

### Stage 6: Validation, Quality Gate Scoring, SARIF & Dashboard Delivery

1. Copy `<out>/raw.json` to `<out>/enriched.json` and edit it in place, keeping every scanner key. Add or update only the fields defined in the "Enriched JSON Schema" section of `references/improvement-roadmap-template.md` (`language`, `executive_summary`, `ratings.test_health`, `test_execution`, `semantic_findings`, `roadmap`, plus `verdict` and `review_status` as above).
2. Always run the validator, even without SARIF. `--sync-summary` **recomputes** counts, SQALE debt, the Security / Reliability / Maintainability / Cleanliness grades, and the gate from active findings and failed `test_execution` checks. To change a grade, change the findings or verdicts, not the rating. Only `test_health` is taken from your input.

```bash
<py> -B <skill-dir>/scripts/validate_and_export.py --input <out>/enriched.json --repo-root <target> --sync-summary [--sarif-out <out>/VULN_SCOUT.sarif]
```

   A non-zero exit means a finding cites a missing file or line: fix or drop it and re-run. Report `high_risk_pending` from the output as unreviewed scope.
3. When a report is requested (see Deliverables):

```bash
<py> -B <skill-dir>/scripts/generate_dashboard.py --input <out>/enriched.json --output <out>/VULN_SCOUT_DASHBOARD.html
<py> -B <skill-dir>/scripts/generate_report.py --input <out>/enriched.json --output <out>/VULN_SCOUT_REPORT.md
```

   `generate_report.py` reads the exact synced `summary` and findings from `<out>/enriched.json` so every count and grade in `VULN_SCOUT_REPORT.md` matches `VULN_SCOUT_DASHBOARD.html` 1-for-1.
4. Confirm `<target>` is unchanged (compare with `<out>/snapshot_before.txt`), deliver the structured report in the user's language with the list of produced file paths, and offer to implement the highest-priority batch (`BLOCKER`/`CRITICAL` fixes, `Confirmed Dead` cleanup, or `Quick Wins`).
