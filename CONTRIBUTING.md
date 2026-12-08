# Contributing to `sonar-audit` (`vuln-scout-skill`)

Thank you for helping improve `sonar-audit`. Every contribution must preserve zero runtime dependencies, zero self-audit findings, and cross-platform behavior on Windows, macOS, and Linux.

## Engineering Rules

1. **Zero External Runtime Dependencies**: All scanner scripts under `skills/sonar-audit/scripts/` must run using only the Python 3.8+ standard library.
2. **Zero Emojis**: Keep source files, documentation, SVG graphics, and dashboard output free of emojis. Use crisp inline SVG vectors or plain structured labels instead.
3. **Strict Self-Audit Gate**: The QA suite runs `sonar_scanner.py` on both `skills/sonar-audit` and the full repository root. Both must exit with **0 findings** and **`PASSED` (`A/A/A/A`)** Quality Gate.
   - Keep code modules at or below `500` code lines.
   - Keep function cognitive complexity at or below `15` and function parameters at or below `6`.
   - Avoid leaving unused exports, unused imports, or empty exception handlers.
4. **Keep Installed Mirror & ZIP in Sync**: Whenever editing anything under `skills/sonar-audit/`, rebuild `dist/sonar-audit.zip` with POSIX forward slashes and mirror `skills/sonar-audit/` to `~/.claude/skills/sonar-audit/`.

## Local Verification

Run the 11-scenario QA and self-audit suite before committing:

```bash
python -B tests/run_qa_suite.py
```

Ensure all 11 scenarios pass (`ALL 11 QA SCENARIOS PASSED 100%!`), zero emojis exist in modified files, and CI passes cleanly across Python 3.11, 3.12, and 3.13.
