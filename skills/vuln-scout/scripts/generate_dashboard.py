#!/usr/bin/env python3
"""Generate a self-contained, air-gapped Vuln Scout HTML executive dashboard."""

from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parent))

from dashboard_template import HTML_TEMPLATE


def render_dashboard(data: Dict[str, Any], title: str) -> str:
    """Embed audit JSON safely inside self-contained HTML dashboard."""
    lang = "tr" if str(data.get("language", "")).lower().startswith("tr") else "en"
    safe_json = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    return (
        HTML_TEMPLATE.replace("__LANG__", lang)
        .replace("__TITLE__", html.escape(title))
        .replace("__JSON_DATA__", safe_json)
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate interactive Vuln Scout HTML executive dashboard")
    parser.add_argument("--input", required=True, help="Path to audit JSON file")
    parser.add_argument("--output", default="VULN_SCOUT_DASHBOARD.html", help="Output HTML file path")
    parser.add_argument("--title", default="", help="Custom report title")
    args = parser.parse_args()

    in_path = Path(args.input)
    if not in_path.exists():
        print(f"Error: input JSON not found: {in_path}", file=sys.stderr)
        return 1

    data = json.loads(in_path.read_text(encoding="utf-8"))
    title = args.title or f"Vuln Scout Executive Report — {data.get('project_name', 'Project')}"
    out_html = render_dashboard(data, title)
    Path(args.output).write_text(out_html, encoding="utf-8")
    print(f"Dashboard written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
