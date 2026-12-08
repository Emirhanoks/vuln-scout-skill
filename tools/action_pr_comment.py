#!/usr/bin/env python3
"""Render and optionally post/update an idempotent Vuln Scout PR summary comment."""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

MARKER = "<!-- vuln-scout-pr-comment -->"


def render_pr_comment(data: Dict[str, Any]) -> str:
    """Format a compact Markdown PR summary from synced Vuln Scout JSON."""
    s = data.get("summary") or {}
    r = data.get("ratings") or s.get("ratings") or {}
    sev = s.get("severity_counts") or {}
    combined = list(data.get("semantic_findings") or []) + list(data.get("findings") or [])
    active = [f for f in combined if str(f.get("verdict") or "").lower() != "rejected_fp"]
    osv_cnt = sum(1 for f in active if f.get("rule_id") == "DEP-OSV-VULN")

    lines = [
        MARKER,
        f"## Vuln Scout — Quality Gate: `{s.get('quality_gate', 'WARN')}`",
        "",
        "| Security | Reliability | Maintainability | Cleanliness | Findings | Blocker | Critical | Major |",
        "| :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: |",
        f"| **{r.get('security', 'A')}** | **{r.get('reliability', 'A')}** | **{r.get('maintainability', 'A')}** | "
        f"**{r.get('cleanliness', 'A')}** | {s.get('total_findings', len(active))} | {sev.get('BLOCKER', 0)} | "
        f"{sev.get('CRITICAL', 0)} | {sev.get('MAJOR', 0)} |",
    ]
    if osv_cnt:
        lines.extend(["", f"**OSV Advisories (`DEP-OSV-VULN`):** {osv_cnt}"])

    top = [f for f in active if f.get("category") in {"SECURITY", "BUG"}][:10]
    if top:
        lines.extend(["", "### Top Security & Reliability Leads", ""])
        for f in top:
            cwe = f" ({f['cwe']})" if f.get("cwe") else ""
            lines.append(f"- **[{f['severity']}] `{f['rule_id']}`{cwe}** `{f['file']}:{f['line']}` — {f['message']}")
    return "\n".join(lines) + "\n"


def _gh_request(url: str, token: str, method: str = "GET", body: Optional[Dict[str, Any]] = None) -> Any:
    raw = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "vuln-scout-action",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if raw is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=raw, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310 - HTTPS GitHub API
        return json.loads(resp.read().decode("utf-8"))


def post_or_update_pr_comment(body_md: str) -> str:
    """Create or update the single Vuln Scout comment on the current PR."""
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    event_path = os.environ.get("GITHUB_EVENT_PATH", "").strip()
    if not token or not repo or not event_path or not Path(event_path).is_file():
        return "skipped: missing PR context or token"
    event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    pr_num = (event.get("pull_request") or {}).get("number")
    if not pr_num:
        return "skipped: event is not a pull_request"

    comments_url = f"https://api.github.com/repos/{repo}/issues/{pr_num}/comments?per_page=100"
    try:
        existing: List[Dict[str, Any]] = _gh_request(comments_url, token)
        match = next(
            (c for c in existing
             if MARKER in str(c.get("body", "")) and (c.get("user") or {}).get("type") == "Bot"),
            None,
        )  # only ever edit a comment the bot itself posted, never one a person wrote with the marker in it
        if match:
            _gh_request(f"https://api.github.com/repos/{repo}/issues/comments/{match['id']}", token, "PATCH", {"body": body_md})
            return f"updated comment {match['id']}"
        created = _gh_request(f"https://api.github.com/repos/{repo}/issues/{pr_num}/comments", token, "POST", {"body": body_md})
        return f"created comment {created.get('id')}"
    except (OSError, urllib.error.URLError, ValueError) as exc:
        return f"failed: {exc}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Render or post Vuln Scout PR summary comment")
    parser.add_argument("--input", required=True, help="Path to synced Vuln Scout JSON")
    parser.add_argument("--render-only", default="", help="Write rendered Markdown comment to file without calling GitHub API")
    args = parser.parse_args()

    data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    md = render_pr_comment(data)
    if args.render_only:
        Path(args.render_only).write_text(md, encoding="utf-8")
        print(f"PR comment rendered to {args.render_only}")
        return 0
    print(post_or_update_pr_comment(md))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
