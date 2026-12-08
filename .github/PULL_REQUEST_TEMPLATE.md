## Summary

Describe the change, motivation, and affected components.

## Engineering & Self-Audit Checklist

- [ ] Zero external runtime dependencies added under `skills/vuln-scout/scripts/` (Python 3.8+ standard library only)
- [ ] All modified Python modules remain at or below `500` code lines
- [ ] All functions remain at cognitive complexity `<= 15` and `<= 6` parameters
- [ ] Zero emojis added in source files, Markdown documentation, SVG assets, or dashboard templates
- [ ] Rebuilt `dist/vuln-scout.zip` with POSIX forward slashes and synced `~/.claude/skills/vuln-scout/` (if `skills/vuln-scout/` changed)
- [ ] Ran `python -B tests/run_qa_suite.py` locally and verified `ALL 12 QA SCENARIOS PASSED 100%!`
