#!/usr/bin/env python3
"""Measure scanner recall against OWASP Juice Shop's own `vuln-code-snippet vuln-line` markers.

Usage:
    git clone --depth 1 https://github.com/juice-shop/juice-shop /tmp/juice-shop
    python tools/bench_juice_shop.py /tmp/juice-shop
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Tuple

SCANNER = Path(__file__).resolve().parent.parent / "skills" / "vuln-scout" / "scripts" / "vuln_scout_scanner.py"
MARKER_RE = re.compile(r"vuln-code-snippet vuln-line (.*)")
SKIP_PREFIXES = ("node_modules/", "data/static/codefixes/", "lib/codingChallenges.ts")
WINDOW = 2


def ground_truth(root: Path) -> List[Tuple[str, int, List[str]]]:
    """Vulnerable lines the Juice Shop maintainers marked in the application source."""
    truth = []
    for path in root.rglob("*"):
        rel = path.relative_to(root).as_posix()
        if path.suffix not in {".ts", ".js", ".yml"} or rel.startswith(SKIP_PREFIXES) or not path.is_file():
            continue
        for ln, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            m = MARKER_RE.search(line)
            if m:
                truth.append((rel, ln, m.group(1).split()))
    return truth


def scan(root: Path) -> List[Dict[str, object]]:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "scan.json"
        subprocess.run([sys.executable, "-B", str(SCANNER), str(root), "--json-out", str(out), "--max-findings", "5000"],
                       check=True, capture_output=True)
        return json.loads(out.read_text(encoding="utf-8"))["findings"]


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path("juice-shop").resolve()
    findings = [f for f in scan(root) if f["category"] == "SECURITY" or str(f["rule_id"]).startswith(("CI-", "INFRA"))]
    by_challenge: Dict[str, List[str]] = defaultdict(list)
    for rel, ln, challenges in ground_truth(root):
        rules = [str(f["rule_id"]) for f in findings if f["file"] == rel and abs(int(f["line"]) - ln) <= WINDOW]
        for ch in challenges:
            by_challenge[ch].extend(rules)
    found = sorted(c for c, rules in by_challenge.items() if rules)
    print(f"Marked challenges: {len(by_challenge)}  Found by the deterministic scan: {len(found)}")
    for ch in sorted(by_challenge):
        rules = sorted(set(by_challenge[ch]))
        print(f"  {'found' if rules else 'missed':6}  {ch:40} {', '.join(rules)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
