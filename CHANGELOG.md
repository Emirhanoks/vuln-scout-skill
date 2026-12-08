# Changelog

All notable changes to `vuln-scout` (`Emirhanoks/vuln-scout-skill`) are documented in this file.

## [4.4.1] - 2026-12-08

### Security
- **`--deep-ast` no longer executes code from the audited repository.** v4.4.0 loaded `typescript` from the target's `node_modules`, so a repository could ship a booby-trapped `node_modules/typescript` and run code on the auditor's machine or in CI (including next to the PR-comment token). TypeScript now comes only from a global install or `VULN_SCOUT_TYPESCRIPT`; QA scenario 21 plants a malicious package to keep it that way. The AST pass also no longer crashes the scan on a timeout.
- The PR-comment helper only edits a comment the bot itself posted, not any comment that contains its marker.

### Fixed
- `--osv` queried `^`/`~` ranges in `package.json` as if they were installed versions, reporting advisories already fixed by the installed release. It now uses exact pins only and prefers `package-lock.json` when present. Matches are `MAJOR` with `Needs Verification`, since the batch API does not return advisory severity.
- The weekly benchmark workflow now checks out each project at the pinned commit its answer key was written for, instead of today's `HEAD`.

### Documentation
- Juice Shop write-up: added the limits of the three agent runs (only summaries published, Juice Shop is well known to models, the Stage 3 checklist was tuned on it, 15-line vs 2-line match window) and both scanner precision figures (45/48 high-confidence, 46/57 all leads).
- Multi-language write-up: the 100% figures are now described as hand-picked samples, and an unselected check of all 19 DVWA modules is added (intended vulnerability found in 5, some lead in 11).
- README, README.tr and SECURITY.md describe the two opt-in network features instead of claiming no network calls at all.

## [4.4.0] - 2026-12-08

### Added
- **Full-Pipeline Blind Benchmark & Runbook Hardening**: Added reproducible precision labels (`docs/benchmarks/juice-shop-labels.json`), `--prepare-blind` marker-stripping and `--enriched` full-pipeline scoring to `tools/bench_juice_shop.py`, route-by-route AuthZ/ownership/passkey/KBA/EOL/LLM checklists to `SKILL.md` and `references/`, and verified 3 independent blind agent runs on OWASP Juice Shop (`23.3/33` mean recall = `70.7%`, `98.5%` confirmed precision; `docs/benchmarks/juice-shop-agent-runs.json`).
- **6-Language Benchmark & Weekly Regression CI**: Added `docs/benchmarks/multilang-ground-truth.json`, `docs/benchmarks/multilang.md`, `tools/bench_multilang.py`, and `.github/workflows/benchmark-regression.yml` covering TypeScript (Juice Shop), JavaScript (NodeGoat), Python (PyGoat), Java (WebGoat), PHP (DVWA), and Go (GoVWA).
- **Analysis Depth (`Phase 4`)**: Added cross-module JS/TS password-hash flow (`scanner_js_crossmodule.py`, `SEC-WEAK-PASSWORD-HASH`), optional zero-pip TypeScript compiler AST deep taint mode (`--deep-ast`, `scanner_ts_ast.py`), polyglot PHP/Java/Go/C# security rules + EOL container image detection (`INFRA-DOCKER-EOL-IMAGE` in `scanner_polyglot_rules.py`), and `needle` SSRF support.
- **Deterministic Outputs, PR Commenter & OSV (`Phase 5`)**: Added `skills/vuln-scout/scripts/generate_report.py` (synchronized Markdown report), `tools/action_pr_comment.py` (idempotent PR summary comments via `comment-pr`), and `skills/vuln-scout/scripts/scanner_osv.py` (optional `--osv` / `osv-scan` batch CVE lookup).
- **QA Scenarios 17–20**: Added tests for Phase 2 false-alarm & test-entropy guards, Phase 3 regression detection, Phase 4 cross-module/AST/polyglot/EOL rules, and Phase 5 report/PR-comment/OSV tooling.

### Changed
- **False-Alarm & Noise Reduction (`Phase 2`)**: Fixed `.innerHTML ===` comparisons, static HTML literal assignments, and multi-stage Dockerfile `FROM <alias>` false positives; downgraded local-file `yaml.load`, server-generated math `eval()`, MD5 file checksums, and distroless images to `Needs Verification`; suppressed test-file `SEC-HIGH-ENTROPY` by default (`--include-test-entropy` opts back in). Juice Shop deterministic recall rose from `14/33` to **`16/33` (`48.5%`)** and confirmed precision rose from `74.5%` to **`93.8%` (`45/48`)**.

## [4.3.0] - 2026-12-08

### Added
- **Juice Shop benchmark** (`docs/benchmarks/juice-shop.md`, `tools/bench_juice_shop.py`): recall measured against the vulnerable lines OWASP Juice Shop's maintainers mark in the source, plus a hand-classified precision review. Deterministic recall rose from 5 to 14 of 33 marked challenges; 39 of 53 security findings in app code are actionable.
- New JS/TS rules found missing by that benchmark: Angular `bypassSecurityTrust*` on non-literal values (`SEC-XSS-SINK`), `serve-index` directory listing (`SEC-DIR-LISTING`), client-controlled `X-Forwarded-For` (`SEC-FORWARDED-FOR-TRUST`), substring `.includes()` URL allowlists (`SEC-URL-PREFIX-BYPASS`), and MongoDB filters built from `req.body`/`req.query` (`SEC-NOSQLI`).
- QA scenario 16.

### Fixed
- `yaml.load` is no longer reported as code execution in projects on js-yaml 4 or newer.
- `new Function(...)` with only string-literal arguments, and public blockchain addresses, are no longer reported.

## [4.2.0] - 2026-12-08

### Added
- **GitHub Action** (`action.yml`): `uses: Emirhanoks/vuln-scout-skill@v4` scans, validates every `file:line`, writes SARIF 2.1.0 (and optionally the HTML dashboard), publishes a job summary, and fails on `gate`, `blocker`, `critical` or `major`. Self-tested in CI against a planted vulnerable app and against this repository, with SARIF uploaded to code scanning.
- **`DEAD-PY-UNUSED-VAR`**: unused module variables (private names anywhere, public names only in app modules), cross-checked against every other scanned file.
- **tsconfig / jsconfig path aliases** (`@/*`, `baseUrl`, JSONC) are resolved when building the import graph.
- **CI matrix**: Python 3.8 to 3.13 on Linux, plus Windows and macOS. `.gitattributes` keeps LF line endings on every OS.
- QA scenarios 14 (Python app rules) and 15 (JS/TS real-world guards).

### Fixed
- Dotted call names such as `os.environ.get(...)` were reduced to their last attribute, so `SEC-SHARP-FALLBACK-SECRET` never fired for the most common Python form.
- False positives found on taxonomy (Next.js), nestjs-realworld and OWASP juice-shop: unresolved `@/` imports reported as orphan files, implicit peer dependencies (`sharp`, `rxjs`, `reflect-metadata`, `nodemailer`) reported as unused, `USER:PASSWORD` placeholder URIs in docs reported as secrets, vendored third-party bundles scanned as project code. Recall on juice-shop's known vulnerabilities is unchanged.
- Python 2 files are reported as `PY-LEGACY-PY2` (MAJOR, MINOR in tests) instead of a BLOCKER syntax error.

## [4.1.0] - 2026-12-08

### Fixed
- **Python library false positives** found by scanning flask 3.0.3 and requests 2.32.3 (21% and 32% fewer leads):
  - `DEAD-PY-IMPORT` no longer flags names re-exported by compat/shim modules and imported elsewhere (`from .compat import urljoin`).
  - `import typing as t` used in `if t.TYPE_CHECKING:` is now counted as used; names in string forward-reference annotations are counted too.
  - `DEAD-UNUSED-DEP` no longer treats PEP 508 environment markers (`python_version < '3.10'`) as packages, and skips transitive pins annotated `# via` by pip-compile / uv.
  - `SEC-PY-TLS` (`verify=False`) is no longer reported inside test code; committed `SEC-PEM-KEY` test fixtures drop to `MINOR` with a fixture note.
- **`--sync-summary` honours failing tests**: a `Failed` test, build or typecheck row in `test_execution` now caps Reliability at `D` and fails the gate, matching the published rubric.
- **Dashboard grades**: a partial top-level `ratings` object (e.g. only `test_health`) no longer replaces computed grades with placeholder `B` values.

### Changed
- **SKILL.md runbook** rewritten after behavioral testing with a fresh agent: defines `<skill-dir>`, a per-run `<out>` work directory outside the target, a deliverables table, `python3`/`python` selection, git snapshots before and after, cache-free test commands (`-p no:cacheprovider`, `--no-cache`, `PYTHONDONTWRITEBYTECODE=1`) so Stage 2 is truly read-only, and where `verdict` / `review_status` live.
- **Enriched JSON schema** documented field by field, including which grades are recomputed and which are taken from input.
- **README / README.tr** restructured around a 30-second quick start, plain-language feature tables and an FAQ; Pages site gains Open Graph, Twitter card, canonical URL and JSON-LD metadata; new social preview generated from `assets/social-preview.svg`.

- **New visual identity**: README hero, pipeline diagram and social preview redrawn around the product's core promise (a flagged line pinned to `file:line` with its verification note), in a spruce / signal-amber / verified-mint palette for dark and light themes. Dashboard preview is now a real screenshot of the HTML report for pallets/flask 3.0.3. The HTML dashboard and product site share the same palette and the new reticle mark; Turkish dashboard labels use proper Turkish characters.

### Added
- `tools/build_assets.py` regenerates all README and social SVGs from one palette.
- `tools/build_dist.py` for a reproducible `dist/vuln-scout.zip`.
- QA Scenario 13 (Python library false-positive guards and failing-test gate); Scenario 7/8 now verifies ZIP contents byte-for-byte.

## [4.0.0] - 2026-12-08

### Changed
- **Complete Brand Unification**: Renamed skill directory (`skills/vuln-scout/`), scanner entrypoint (`vuln_scout_scanner.py`), plugin manifests (`vuln-scout` v4.0.0), package archive (`dist/vuln-scout.zip`), and default SARIF/HTML artifacts (`VULN_SCOUT.sarif`, `VULN_SCOUT_DASHBOARD.html`) to eliminate legacy `sonar-audit` naming drift.
- **Corporate HTML Executive Dashboard Redesign**: Split dashboard template into `dashboard_styles.py`, `dashboard_script.py`, and `dashboard_template.py` using Swiss-Corporate Slate & Precision Cobalt tokens, sticky navigation bar, Dark/Light theme toggle, column sorting, one-click `file:line` copy, client-side CSV export, proportional language LOC bars, keyboard shortcuts (`/` and `Esc`), and print/PDF styling while preserving zero external dependencies and `<= 500` LOC per module.
- **Corporate Visual Assets**: Redesigned `assets/hero-banner.svg`, `assets/pipeline-architecture.svg`, `assets/dashboard-preview.svg`, and `assets/social-preview.png` (`1280x640`) with unified Vuln Scout v4.0.0 branding and zero mojibake/emojis.
- **Engineering Discipline Integration**: Updated `SKILL.md` and bilingual documentation (`README.md`, `README.tr.md`) with explicit verification-before-completion, surgical-simplicity, and security-checklist discipline.

### Added
- **Governance & Release Files**: Added `SECURITY.md` and `CHANGELOG.md`.
- **QA Scenario 12**: Added `test_scenario_12_brand_consistency_and_corporate_ui` in `tests/run_qa_suite.py` verifying zero legacy naming drift, zero emojis, SARIF v4.0.0 driver metadata, and corporate dashboard features.

## [3.2.0] - 2026-12-07

### Added
- Workspace hygiene detection (`scanner_hygiene.py`), Android cleartext/debuggable XML SAST, Node `URL.pathname` cross-platform bug rule, `npm exec --workspace tsc` detection, and `--sync-summary` post-triage metric recalculation.
