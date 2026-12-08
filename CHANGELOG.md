# Changelog

All notable changes to `vuln-scout` (`Emirhanoks/vuln-scout-skill`) are documented in this file.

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
