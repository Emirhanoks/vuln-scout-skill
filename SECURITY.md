# Security Policy

## Architectural Safety Guarantees

`vuln-scout` is designed for high-assurance, read-only code auditing in enterprise and air-gapped environments:

- **Read-Only by Default**: `vuln_scout_scanner.py`, `validate_and_export.py`, and `generate_dashboard.py` never modify target repository source files, delete files, or mutate Git state.
- **No Telemetry; Offline by Default**: Scanning, AST inspection, SARIF export and the HTML dashboard run fully offline on the Python 3.8+ standard library. Two opt-in features use the network: `--osv` sends package names and versions (never source code) to `api.osv.dev`, and the GitHub Action's `comment-pr` posts a summary to the pull request being scanned.
- **Never Executes Code From the Audited Repository**: `--deep-ast` loads TypeScript only from a global install or `VULN_SCOUT_TYPESCRIPT`, never from the target's `node_modules`; QA scenario 21 plants a malicious `node_modules/typescript` to enforce this.
- **Zero External Dependencies**: No `pip install`, npm packages, or third-party binaries are required at runtime, minimizing supply-chain attack surface.
- **XSS-Safe Dashboard Output**: `generate_dashboard.py` escapes closing `</` sequences inside embedded JSON and renders all untrusted strings through `document.createElement` and `textContent` rather than `innerHTML`.
- **Path Traversal Prevention**: `validate_and_export.py` verifies that every finding file path resolves strictly within `--repo-root`.

## Reporting a Vulnerability

If you discover a security vulnerability in `vuln-scout` itself (such as path traversal, unsafe HTML/JS rendering, or scanner denial-of-service):

1. Do **not** open a public issue with exploit details against live users.
2. Report the issue privately via GitHub Security Advisories on `Emirhanoks/vuln-scout-skill`.
3. Include a minimal reproduction snippet, affected script path, and expected vs. observed behavior.
