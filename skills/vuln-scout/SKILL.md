---
name: vuln-scout
description: "Use when auditing, reviewing, or testing a codebase or large monorepo for security vulnerabilities, intra-procedural taint, AI/LLM prompt or sharp-edge flaws, bugs, dead or unused code, circular dependencies, duplication, complexity, test gaps, OASIS SARIF 2.1.0 export, and architectural improvements, including SonarQube-style quality gate audits or Turkish requests such as 'kod tabanını tara', 'SonarQube gibi tara', 'tüm yazılımı test et', 'açıkları ve gereksiz kodları bul', or 'daha neler geliştirilebilir'."
compatibility: "Works in Claude Code, Codex, Cursor, Gemini CLI, Antigravity, Claude Desktop, and Claude.ai with Python 3.8+ standard library for O(N) multi-threaded scanning, SARIF 2.1.0 export, and corporate HTML executive dashboard generation."
---

# Vuln Scout — Enterprise Deterministic + Semantic Code Security & Quality Skill

Perform an authoritative, enterprise-grade security and code-quality audit on any codebase — from single modules to multi-thousand-file monorepos. Combine linear-time `O(N)` streaming Python static analysis (`scripts/vuln_scout_scanner.py`), intra-procedural taint & sanitizer clearing, Tarjan SCC circular dependency detection, attack-surface coverage-ledger tracking, live test/linter execution, 4-gate false-positive refutation (`fp-check`), OASIS SARIF 2.1.0 export (`scripts/validate_and_export.py`), and an air-gapped corporate HTML executive dashboard (`scripts/generate_dashboard.py`) with a concrete **"What Else Can Be Improved?"** roadmap.

## Operating Principles

1. **Read-Only by Default**: Never modify source files, delete dead code, or alter git state during an audit unless `--fix` is explicitly requested or the user approves specific fixes after reviewing the report.
2. **Deterministic-First, Coverage-Led**: Always run `scripts/vuln_scout_scanner.py` first to collect exact LOC, AST/cognitive complexity, intra-procedural taint & sharp-edge leads, CPD duplication, barrel-aware dead-code graphs, Tarjan SCC circular dependencies, workspace hygiene (`scripts/scanner_hygiene.py`), git churn hotspots, SQALE debt, and the `coverage_ledger`.
3. **Zero Hallucination & Verification-Before-Completion**: Every active finding must cite an exact verified `file:line`, CWE/Rule ID, observed evidence, and concrete fix. Run the 4-Gate Refuter Protocol (`confirmed`, `needs_verification`, `rejected_fp`), validate claims with `scripts/validate_and_export.py --repo-root <target>`, and enforce the Verification Iron Law: never claim any test, typecheck, build, or lint check passed unless you executed the full command fresh and observed zero failures.
4. **Surgical Simplicity & Scope Discipline**: Audit only the target workspace. When `--fix` is explicitly approved, follow surgical-change and simplicity-first discipline: touch only lines traced directly to verified findings, avoid speculative abstractions, and preserve existing comments/behavior outside the fix scope across `scripts/generate_dashboard.py` or `scripts/dashboard_template.py`.
5. **Security-First Checklists & Language Match**: Cross-check OWASP Top 10, OWASP LLM Top 10, and secrets/authZ boundaries rigorously, and deliver the final report, dashboard labels (`"language": "tr"` or `"en"`), and recommendations in the user's language (Turkish when prompted in Turkish, English when in English).

### When Not to Use
- Single-line formatting or style-only nitpicks already handled by Prettier, Ruff, or ESLint alone.
- Active exploitation attempts against live remote production URLs without written authorization.

## Environment & Mode Adaptation

- **Local Repository / Large Monorepo Mode (Claude Code / Codex / Cursor / Gemini CLI / Desktop)**: Run `scripts/vuln_scout_scanner.py` (uses streaming `O(N)` multi-threaded scanning; auto-filters `.gitignore` and nested duplicate/clutter directories via `scripts/scanner_hygiene.py` while keeping secret-holding dirs in non-git folders visible; supports `--git-base <ref>`, `--baseline <prev.json>`, `--exclude <globs>`, `--no-gitignore`, and `--include-clutter`), execute non-destructive tests/linters/CVE scanners, review `HIGH`-risk `coverage_ledger` units, validate findings, and generate requested artifacts.
- **Uploaded Archive / Sandbox Mode (Claude.ai)**: Extract the uploaded `.zip` to a temp directory, run `scripts/vuln_scout_scanner.py`, inspect `HIGH`-risk ledger units, validate findings, and produce `VULN_SCOUT_DASHBOARD.html` as a downloadable artifact.

### Supported Flags / Intent Modifiers

- **`target-path`** (default `.`): Scope deep review to a path while keeping repo-wide dead-code cross-references intact.
- **`--quick` / `--git-base <ref>`**: Rapid scan (or PR-changed files via `--git-base`) + test run + `BLOCKER`/`CRITICAL` triage + top 5 Quick Wins.
- **`--deep`** (default for small/medium repos): Coverage-led review across `HIGH`/`MEDIUM` ledger units, circular-dependency & dead-code verification, and 3-tier roadmap.
- **`--report` / `--dashboard`**: Save `VULN_SCOUT_REPORT.md` and interactive `VULN_SCOUT_DASHBOARD.html` via `scripts/generate_dashboard.py`.
- **`--sarif`**: Validate findings and export OASIS SARIF 2.1.0 (`VULN_SCOUT.sarif`) via `scripts/validate_and_export.py`.
- **`--fix`**: Complete Stages 1–6 first, propose safe non-breaking fixes, apply ONLY after explicit user confirmation, and re-run tests + `vuln_scout_scanner.py`.

---

## 6-Stage Audit Pipeline

### Stage 1: Linear-Time `O(N)` Deterministic Scan & Coverage Ledger

Run the bundled zero-dependency scanner from the skill's `scripts/` directory:

```bash
python <skill-dir>/scripts/vuln_scout_scanner.py <target-path> --json-out /tmp/vuln_scout_raw.json --md-out /tmp/VULN_SCOUT_RAW.md
```

*(Optional flags: `--exclude "docs_src/**,examples/**"`, `--git-base origin/main`, `--baseline prev_audit.json`, `--no-gitignore`, `--include-clutter`. On Windows PowerShell, use `$env:TEMP\...`.)*

Inspect `workspace_hygiene`, `attack_surface`, `coverage_ledger`, `architecture_cycles`, `findings`, `duplication_blocks`, `hotspots`, and SQALE baseline. If a static-analysis MCP server is connected in this session, cross-reference its active issues too.

### Stage 2: Dynamic Execution & Supply-Chain Verification

Run only **non-destructive** project checks already configured locally (mark missing tools `Not Configured`):
- **Tests & Coverage**: `npm test -- --run` / `npx vitest run` / `npx jest --ci`, `pytest` (`--cov`), `go test -race ./...`, `cargo test`, `./mvnw test` / `./gradlew test`, `dotnet test`.
- **Typecheck & Linter**: `npx tsc --noEmit` (if a workspace `npm run typecheck` uses `npm exec --workspace ... tsc` and pulls deprecated `tsc@2.x`, verify directly with `./node_modules/typescript/bin/tsc --noEmit`), `npx eslint .`, `npx biome check .`, `ruff check .`, `mypy .`, `pyright`, `go vet ./...`, `golangci-lint run`, `cargo clippy --all-targets`.
- **Dependency CVEs**: `npm audit --omit=dev`, `pnpm audit --prod`, `pip-audit`, `cargo audit`, `govulncheck ./...`, `composer audit`.
- **Optional External Review**: If `coderabbit` CLI is installed locally and authenticated, optionally cross-reference `coderabbit review --agent` findings during Stage 3 triage.

### Stage 3: Coverage-Led Semantic Review & 4-Gate Refuter Triage

Read `references/security-sast-matrix.md`, `references/ai-llm-and-sharp-edges.md`, and `references/quality-deadcode-architecture.md`.

Work systematically through `coverage_ledger` units (`HIGH` first; use parallel read-only subagents for large monorepos) and mark reviewed units `"review_status": "reviewed"`:
1. **Security, AuthZ & Sharp-Edges**: IDOR/BOLA, missing function-level authZ, mass assignment, fail-open env secret defaults, SSRF, JWT/OAuth/webhook replay flaws, race conditions (TOCTOU), and AI/LLM prompt injection / tool poisoning / RAG tenant bleed.
2. **Reliability, Concurrency & Architecture**: Unhandled async rejections, missing DB transactions/idempotency, circular module dependencies (`ARCH-CIRCULAR-DEP`), N+1 queries, memory/handle leaks, missing timeouts/graceful shutdown.
3. **4-Gate Refuter (`fp-check`)**: Attempt to disprove every `BLOCKER`/`CRITICAL` candidate (reachability, attacker control, upstream sanitizer/guard, exact `file:line`). Classify strictly as `confirmed`, `needs_verification`, or `rejected_fp`.

### Stage 4: Dead Code & Barrel Exemption Verification

Verify dead-code candidates (`DEAD-UNUSED-EXPORT`, `DEAD-ORPHAN-FILE`, `DEAD-UNUSED-DEP`, `DEAD-PY-PRIVATE-FUNC`, `DEAD-COMMENT-BLOCK`) against the framework and barrel-export exemption matrix in `references/quality-deadcode-architecture.md` (published `package.json` entrypoints, `index.ts` / `__init__.py` barrel re-exports, Next.js, NestJS, FastAPI/Django, Go packages, PyPI aliases). Separate **`Confirmed Dead`** from **`Needs Verification`**.

### Stage 5: High-Leverage Improvement Engineering ("What Else Can Be Improved?")

Consult `references/improvement-roadmap-template.md`. Synthesize concrete, codebase-specific improvements citing exact files/modules (never generic filler) across Architecture, Security Hardening, Performance/Resilience, Testing/CI Quality Gates, Observability, and DX — grouped into **Quick Wins**, **Mid-Term Refactors**, and **Strategic Improvements** with Impact vs. Effort.

### Stage 6: Validation, Quality Gate Scoring, SARIF & Dashboard Delivery

1. Score `A–E` grades and `PASSED` / `WARN` / `FAILED` Quality Gate using `references/improvement-roadmap-template.md`.
2. Merge Stage 2–5 updates into `/tmp/vuln_scout_enriched.json` and run the deterministic validator with `--sync-summary` (so counts, SQALE debt, and grades match post-triage findings) plus SARIF export when requested:

```bash
python <skill-dir>/scripts/validate_and_export.py --input /tmp/vuln_scout_enriched.json --repo-root <target-path> --sync-summary --sarif-out VULN_SCOUT.sarif
```

3. When `--report` / `--dashboard` is passed (or in Claude.ai sandbox mode), generate the interactive corporate HTML executive dashboard:

```bash
python <skill-dir>/scripts/generate_dashboard.py --input /tmp/vuln_scout_enriched.json --output VULN_SCOUT_DASHBOARD.html
```

4. Deliver the structured report in the user's language and offer to implement the highest-priority batch (`BLOCKER`/`CRITICAL` fixes, `Confirmed Dead` cleanup, or `Quick Wins`).
