# Changelog

All notable changes to `vuln-scout` (`Emirhanoks/vuln-scout-skill`) are documented in this file.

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
