# Contributing to `vuln-scout` (`vuln-scout-skill`)

Thank you for helping improve `vuln-scout`. Every contribution must preserve zero runtime dependencies, zero self-audit findings, and cross-platform behavior on Windows, macOS, and Linux.

## Engineering Rules

1. **Zero External Runtime Dependencies**: All scanner and dashboard scripts under `skills/vuln-scout/scripts/` must run using only the Python 3.8+ standard library.
2. **Zero Emojis**: Keep source files, documentation, SVG graphics, and dashboard output free of emojis. Use crisp inline SVG vectors or plain structured labels instead.
3. **Strict Self-Audit Gate**: The QA suite runs `vuln_scout_scanner.py` on both `skills/vuln-scout` and the full repository root. Both must exit with **0 findings** and **`PASSED` (`A/A/A/A`)** Quality Gate.
   - Keep code modules at or below `500` code lines.
   - Keep function cognitive complexity at or below `15` and function parameters at or below `6`.
   - Avoid leaving unused exports, unused imports, or empty exception handlers.
4. **Keep the ZIP in Sync**: Whenever editing anything under `skills/vuln-scout/`, run `python tools/build_dist.py`. The QA suite compares the archive byte-for-byte with the sources and fails if it is stale. If you keep a local install at `~/.claude/skills/vuln-scout/`, mirror the folder there too.
5. **Regression First**: When fixing a false positive or a missed detection, add a failing fixture to `tests/run_qa_suite.py` before changing the scanner.

## Local Verification

Run the 16-scenario QA and self-audit suite before committing:

```bash
python -B tests/run_qa_suite.py
```

Ensure all 16 scenarios pass (`ALL 16 QA SCENARIOS PASSED 100%!`), zero emojis exist in modified files, and CI passes on Python 3.8 to 3.13 (Linux) plus Windows and macOS.
