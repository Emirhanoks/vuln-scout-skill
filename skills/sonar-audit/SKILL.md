---
name: sonar-audit
description: "Use when auditing, reviewing, or testing a codebase or software project for security vulnerabilities, AI/LLM prompt or sharp-edge flaws, bugs, dead or unused code, code smells, duplication, complexity, test coverage gaps, SARIF export, and architectural improvements, including SonarQube-style quality gate audits or Turkish requests such as 'SonarQube gibi tara', 'tüm yazılımı test et', 'açıkları ve gereksiz kodları bul', or 'daha neler geliştirilebilir'."
compatibility: "Works in Claude Code, Claude Desktop, and Claude.ai with Python 3.8+ standard library for deterministic scanning, SARIF 2.1.0 export, and HTML dashboard generation."
---

# Sonar Audit — Deterministic + Semantic Code Quality, Security & SARIF Skill

Perform an authoritative, SonarQube-grade engineering audit of any codebase. Combine deterministic Python static analysis (`scripts/sonar_scanner.py`), attack-surface coverage-ledger tracking, live test/linter execution, semantic source-to-sink review, false-positive refutation (`fp-check`), OASIS SARIF 2.1.0 export (`scripts/validate_and_export.py`), and an executive HTML dashboard (`scripts/generate_dashboard.py`) with a concrete **"What Else Can Be Improved?"** roadmap.

## Operating Principles

1. **Read-Only by Default**: Never modify source files, delete dead code, or alter git state during an audit unless `--fix` is explicitly requested or the user approves specific fixes after reviewing the report.
2. **Deterministic-First, Coverage-Led**: Always run `scripts/sonar_scanner.py` first to collect exact LOC, AST/cognitive complexity, SAST/secret/sharp-edge leads, CPD duplication, dead-code graphs, git churn hotspots, SQALE debt, and the `coverage_ledger`.
3. **Zero Hallucination & Refuter Gate**: Every active finding must cite an exact verified `file:line`, CWE/Rule ID, observed evidence, and concrete fix. Run the 4-Gate Refuter Protocol (`confirmed`, `needs_verification`, `rejected_fp`) and validate claims with `scripts/validate_and_export.py --repo-root <target>`.
4. **Language Match**: Deliver the final report, dashboard labels (`"language": "tr"` or `"en"`), and recommendations in the user's language (Turkish when prompted in Turkish, English when in English).

## Environment & Mode Adaptation

- **Local Repository Mode (Claude Code / Desktop)**: Run `scripts/sonar_scanner.py` against the target directory, execute non-destructive tests/linters/CVE scanners, review `coverage_ledger` units, validate findings, and generate requested artifacts.
- **Uploaded Archive / Sandbox Mode (Claude.ai)**: Extract the uploaded `.zip` to a temp directory, run `scripts/sonar_scanner.py` on the extracted root, inspect `HIGH`-risk ledger units, validate findings, and produce `SONAR_AUDIT_DASHBOARD.html` as a downloadable artifact alongside the Markdown summary.

### Supported Flags / Intent Modifiers

- **`target-path`** (default `.`): Scope deep review to a path while keeping repo-wide dead-code cross-references intact.
- **`--quick`**: Deterministic scan + test run + `BLOCKER`/`CRITICAL` refuter triage + top 5 highest-ROI improvements.
- **`--deep`** (default for small/medium repos): Coverage-led review across all `HIGH` and `MEDIUM` ledger units, full dead-code verification, and 3-tier roadmap.
- **`--report` / `--dashboard`**: Save `SONAR_AUDIT_REPORT.md` and `SONAR_AUDIT_DASHBOARD.html` via `scripts/generate_dashboard.py`.
- **`--sarif`**: Validate findings and export OASIS SARIF 2.1.0 (`SONAR_AUDIT.sarif`) via `scripts/validate_and_export.py`.
- **`--fix`**: Complete Stages 1–6 first, propose safe non-breaking fixes, apply ONLY after explicit user confirmation, and re-run tests + `sonar_scanner.py` to verify.

---

## 6-Stage Audit Pipeline

### Stage 1: Deterministic Baseline & Attack-Surface Coverage Ledger

Run the bundled zero-dependency scanner from the skill's `scripts/` directory (resolve relative to this `SKILL.md`):

```bash
python <skill-dir>/scripts/sonar_scanner.py <target-path> --json-out /tmp/sonar_audit_raw.json --md-out /tmp/sonar_audit_raw.md
```

*(On Windows PowerShell, use `$env:TEMP\sonar_audit_raw.json` and `$env:TEMP\sonar_audit_raw.md`.)*

Inspect the generated `attack_surface`, `coverage_ledger`, `findings`, `duplication_blocks`, `hotspots`, and SQALE baseline. Prioritize `HIGH`-risk ledger units (API routes, auth/session, payments/webhooks, AI/LLM agents). If a SonarQube MCP server is connected in this session, cross-reference its active issues too.

### Stage 2: Dynamic Execution & Supply-Chain Verification

Run only **non-destructive** project checks already configured locally (never install global packages; mark missing tools `Not Configured`):
- **Tests & Coverage**: `npm test -- --run` / `npx vitest run` / `npx jest --ci`, `pytest` (`--cov`), `go test -race ./...`, `cargo test`, `./mvnw test` / `./gradlew test`, `dotnet test`.
- **Typecheck & Linter**: `npx tsc --noEmit`, `npx eslint .`, `npx biome check .`, `ruff check .`, `mypy .`, `pyright`, `go vet ./...`, `golangci-lint run`, `cargo clippy --all-targets`.
- **Dependency CVEs**: `npm audit --omit=dev`, `pnpm audit --prod`, `pip-audit`, `cargo audit`, `govulncheck ./...`, `composer audit`.

### Stage 3: Coverage-Led Semantic Review & 4-Gate Refuter Triage

Read `references/security-sast-matrix.md`, `references/ai-llm-and-sharp-edges.md`, and `references/quality-deadcode-architecture.md`.

Work systematically through `coverage_ledger` units (`HIGH` first; use parallel read-only subagents for large repos) and mark each reviewed unit `"review_status": "reviewed"`:
1. **Security, AuthZ & Sharp-Edges**: IDOR/BOLA, missing function-level authZ, mass assignment, fail-open env secret defaults, SSRF, JWT/OAuth/webhook replay flaws, race conditions (TOCTOU), and AI/LLM prompt injection / tool poisoning / RAG tenant bleed.
2. **Reliability, Concurrency & Performance**: Unhandled async rejections, missing DB transactions/idempotency, N+1 queries, unbounded reads, memory/handle leaks, floating-point currency math, missing timeouts/graceful shutdown.
3. **4-Gate Refuter (`fp-check`)**: Attempt to disprove every `BLOCKER`/`CRITICAL` candidate (reachability, attacker control, upstream guard, exact `file:line`). Classify strictly as `confirmed`, `needs_verification`, or `rejected_fp`.

### Stage 4: Dead Code & Architecture Verification

Verify dead-code candidates (`DEAD-UNUSED-EXPORT`, `DEAD-ORPHAN-FILE`, `DEAD-UNUSED-DEP`, `DEAD-PY-PRIVATE-FUNC`, `DEAD-COMMENT-BLOCK`) against the framework exemption matrix in `references/quality-deadcode-architecture.md` (Next.js, NestJS, FastAPI/Django, Go packages, CLI `bin`, PyPI aliases). Separate **`Confirmed Dead`** from **`Needs Verification`**.

### Stage 5: High-Leverage Improvement Engineering ("What Else Can Be Improved?")

Consult `references/improvement-roadmap-template.md`. Synthesize concrete, codebase-specific improvements citing exact files/modules (never generic filler) across Architecture, Security Hardening, Performance/Resilience, Testing/CI Quality Gates, Observability, and DX — grouped into **Quick Wins**, **Mid-Term Refactors**, and **Strategic Improvements** with Impact vs. Effort.

### Stage 6: Validation, Quality Gate Scoring, SARIF & Dashboard Delivery

1. Score `A–E` grades and `PASSED` / `WARN` / `FAILED` Quality Gate using `references/improvement-roadmap-template.md`.
2. Merge Stage 2–5 updates (`language`, `executive_summary`, `test_execution`, `semantic_findings`, `ratings`, updated `coverage_ledger`, `roadmap`) into `/tmp/sonar_audit_enriched.json` and run the deterministic validator (plus SARIF export if `--sarif` or CI artifact is requested):

```bash
python <skill-dir>/scripts/validate_and_export.py --input /tmp/sonar_audit_enriched.json --repo-root <target-path> --sarif-out SONAR_AUDIT.sarif
```

3. When `--report` / `--dashboard` is passed (or in Claude.ai sandbox mode), generate the interactive HTML executive dashboard:

```bash
python <skill-dir>/scripts/generate_dashboard.py --input /tmp/sonar_audit_enriched.json --output SONAR_AUDIT_DASHBOARD.html
```

4. Deliver the structured report in the user's language and offer to implement the highest-priority batch (`BLOCKER`/`CRITICAL` fixes, `Confirmed Dead` cleanup, or `Quick Wins`).
