#!/usr/bin/env bash
# Entry point for the Vuln Scout GitHub Action (action.yml). Inputs arrive as VS_* environment variables.
set -euo pipefail

py="${VS_PY:-python3}"
command -v "$py" >/dev/null 2>&1 || py=python

scan_args=("$VS_SCRIPTS/vuln_scout_scanner.py" "$VS_PATH" --json-out "$VS_JSON" --max-findings 5000)
[ -n "${VS_EXCLUDE:-}" ] && scan_args+=(--exclude "$VS_EXCLUDE")
[ -n "${VS_GIT_BASE:-}" ] && scan_args+=(--git-base "$VS_GIT_BASE")
[ "${VS_OSV:-false}" = "true" ] && scan_args+=(--osv)
[ "${VS_DEEP_AST:-false}" = "true" ] && scan_args+=(--deep-ast)

"$py" -B "${scan_args[@]}"
"$py" -B "$VS_SCRIPTS/validate_and_export.py" --input "$VS_JSON" --repo-root "$VS_PATH" --sync-summary --sarif-out "$VS_SARIF"
if [ -n "${VS_DASHBOARD:-}" ]; then
  "$py" -B "$VS_SCRIPTS/generate_dashboard.py" --input "$VS_JSON" --output "$VS_DASHBOARD"
fi
if [ -n "${VS_REPORT:-}" ]; then
  "$py" -B "$VS_SCRIPTS/generate_report.py" --input "$VS_JSON" --output "$VS_REPORT"
fi
if [ "${VS_COMMENT_PR:-false}" = "true" ] && [ -n "${VS_ACTION_ROOT:-}" ]; then
  "$py" -B "$VS_ACTION_ROOT/tools/action_pr_comment.py" --input "$VS_JSON"
fi

summary_field() {
  "$py" -c 'import json,sys; s=json.load(open(sys.argv[1]))["summary"]; k=sys.argv[2]; print(s["severity_counts"][k] if k.isupper() else s[k])' "$VS_JSON" "$1"
}
gate="$(summary_field quality_gate)"
total="$(summary_field total_findings)"
blocker="$(summary_field BLOCKER)"
critical="$(summary_field CRITICAL)"
major="$(summary_field MAJOR)"

{
  echo "quality-gate=$gate"
  echo "total-findings=$total"
  echo "blocker=$blocker"
  echo "critical=$critical"
} >> "${GITHUB_OUTPUT:-/dev/null}"

{
  echo "### Vuln Scout"
  echo ""
  echo "| Quality gate | Findings | Blocker | Critical | Major |"
  echo "| :--- | ---: | ---: | ---: | ---: |"
  echo "| $gate | $total | $blocker | $critical | $major |"
  echo ""
  echo "SARIF report: \`$VS_SARIF\`"
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

echo "Vuln Scout: gate=$gate findings=$total blocker=$blocker critical=$critical major=$major"

fail=0
case "${VS_FAIL_ON:-gate}" in
  gate) [ "$gate" = "FAILED" ] && fail=1 ;;
  blocker) [ "$blocker" -gt 0 ] && fail=1 ;;
  critical) [ $((blocker + critical)) -gt 0 ] && fail=1 ;;
  major) [ $((blocker + critical + major)) -gt 0 ] && fail=1 ;;
  none) ;;
  *) echo "::error::Unknown fail-on value '${VS_FAIL_ON}'. Use gate, blocker, critical, major or none."; exit 2 ;;
esac
if [ "$fail" -eq 1 ]; then
  echo "::error::Vuln Scout fail-on=${VS_FAIL_ON:-gate} threshold reached (gate=$gate, blocker=$blocker, critical=$critical)."
  exit 1
fi
