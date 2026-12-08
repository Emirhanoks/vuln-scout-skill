#!/usr/bin/env python3
"""Generate README / social SVG artwork for dark and light themes from one palette.

Usage: python tools/build_assets.py
Writes assets/hero-banner*.svg, assets/pipeline-architecture*.svg and assets/social-preview.svg.
Render the social PNG with: rsvg-convert -w 1280 -h 640 assets/social-preview.svg -o assets/social-preview.png
"""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

ASSETS = Path(__file__).resolve().parent.parent / "assets"
VERSION = "4.2.0"
SANS = "Inter, 'Segoe UI', 'Helvetica Neue', Arial, sans-serif"
MONO = "'JetBrains Mono', 'SF Mono', Consolas, 'DejaVu Sans Mono', monospace"

THEMES = {
    "dark": {
        "bg": "#0F1B1E", "panel": "#15252A", "panel2": "#1B2E33", "rule": "#2A4045",
        "text": "#E7EFED", "muted": "#8FA6A2", "faint": "#5F7773",
        "amber": "#F0B43C", "amber_bg": "#3A2E14", "mint": "#6FD3B5", "mint_bg": "#173A33",
        "kw": "#9CC6F0", "str": "#B8D98A", "fn": "#E7EFED",
    },
    "light": {
        "bg": "#F2F5F4", "panel": "#FFFFFF", "panel2": "#F7FAF9", "rule": "#D3DEDB",
        "text": "#12262A", "muted": "#566C69", "faint": "#93A6A3",
        "amber": "#A96A0A", "amber_bg": "#FBEFD6", "mint": "#167A61", "mint_bg": "#DDF2EA",
        "kw": "#1F5FA8", "str": "#4C7A12", "fn": "#12262A",
    },
}

CODE = [
    (7, [("kw", "@app.route"), ("fn", "("), ("str", '"/order"'), ("fn", ")")]),
    (8, [("kw", "def "), ("fn", "order():")]),
    (9, [("fn", "    db = sqlite3.connect("), ("str", '"app.db"'), ("fn", ")")]),
    (10, [("fn", "    oid = request.args.get("), ("str", '"id"'), ("fn", ")")]),
    (11, [("fn", "    q = "), ("str", 'f"SELECT * FROM orders WHERE id = {oid}"')]),
    (12, [("kw", "    return "), ("fn", "db.execute(q).fetchall()")]),
]


def _text(x: float, y: float, body: str, style: str) -> str:
    return f'<text x="{x}" y="{y}" {style}>{escape(body)}</text>'


def _mark(x: float, y: float, size: float, t: dict) -> str:
    """Scout reticle: a ring with four ticks and a centre point."""
    c, r = size / 2, size * 0.34
    ticks = "".join(
        f'<line x1="{c + dx * r * 0.62}" y1="{c + dy * r * 0.62}" x2="{c + dx * r * 1.32}" y2="{c + dy * r * 1.32}" '
        f'stroke="{t["text"]}" stroke-width="{size * 0.06}" stroke-linecap="round"/>'
        for dx, dy in ((0, -1), (0, 1), (-1, 0), (1, 0))
    )
    return (
        f'<g transform="translate({x},{y})">'
        f'<circle cx="{c}" cy="{c}" r="{r}" fill="none" stroke="{t["text"]}" stroke-width="{size * 0.06}"/>'
        f'{ticks}<circle cx="{c + r * 0.38}" cy="{c - r * 0.38}" r="{size * 0.09}" fill="{t["amber"]}"/></g>'
    )


def _code_card(x: float, y: float, w: float, t: dict, scale: float = 1.0) -> tuple:
    """Editor card with the flagged line and its verification note."""
    lh, fs, pad = 30 * scale, 15 * scale, 22 * scale
    tab_h = 40 * scale
    body_h = tab_h + pad + lh * len(CODE) + pad * 0.6
    flag_bottom = 0.0
    out = [
        f'<rect x="{x}" y="{y}" width="{w}" height="{body_h}" rx="{12 * scale}" fill="{t["panel"]}" stroke="{t["rule"]}"/>',
        f'<path d="M{x} {y + tab_h} H{x + w}" stroke="{t["rule"]}"/>',
        _text(x + pad, y + tab_h * 0.64, "api/server.py", f'font-family="{MONO}" font-size="{13 * scale}" fill="{t["muted"]}"'),
    ]
    for i, (ln, parts) in enumerate(CODE):
        base = y + tab_h + pad + lh * i
        if ln == 11:
            out.append(f'<rect x="{x + 1}" y="{base - lh * 0.7}" width="{w - 2}" height="{lh}" fill="{t["amber_bg"]}"/>')
            out.append(f'<rect x="{x + 1}" y="{base - lh * 0.7}" width="{4 * scale}" height="{lh}" fill="{t["amber"]}"/>')
            flag_bottom = base + lh * 0.3
        num_fill = t["amber"] if ln == 11 else t["faint"]
        out.append(_text(x + pad, base, str(ln), f'font-family="{MONO}" font-size="{fs}" fill="{num_fill}"'))
        spans = "".join(f'<tspan fill="{t[k]}">{escape(s)}</tspan>' for k, s in parts)
        out.append(f'<text x="{x + pad + 40 * scale}" y="{base}" font-family="{MONO}" font-size="{fs}" xml:space="preserve">{spans}</text>')
    return "".join(out), y + body_h, flag_bottom


def _note(x: float, y: float, w: float, t: dict, scale: float = 1.0) -> str:
    """Finding note attached to the flagged line."""
    h = 92 * scale
    pad = 20 * scale
    return (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{10 * scale}" fill="{t["panel2"]}" stroke="{t["amber"]}" stroke-width="1.5"/>'
        f'<rect x="{x + pad}" y="{y + 18 * scale}" width="{76 * scale}" height="{22 * scale}" rx="{4 * scale}" fill="{t["amber"]}"/>'
        + _text(x + pad + 38 * scale, y + 33.5 * scale, "BLOCKER", f'font-family="{SANS}" font-size="{11 * scale}" font-weight="700" fill="{t["bg"]}" text-anchor="middle" letter-spacing="0.6"')
        + _text(x + pad + 90 * scale, y + 35 * scale, "SQL injection in the order lookup", f'font-family="{SANS}" font-size="{16 * scale}" font-weight="650" fill="{t["text"]}"')
        + f'<circle cx="{x + pad + 7 * scale}" cy="{y + 66 * scale}" r="{7 * scale}" fill="{t["mint_bg"]}" stroke="{t["mint"]}" stroke-width="1.4"/>'
        + f'<polyline points="{x + pad + 3.5 * scale},{y + 66 * scale} {x + pad + 6.2 * scale},{y + 68.8 * scale} {x + pad + 10.8 * scale},{y + 63.2 * scale}" fill="none" stroke="{t["mint"]}" stroke-width="{1.8 * scale}" stroke-linecap="round" stroke-linejoin="round"/>'
        + _text(x + pad + 22 * scale, y + 71 * scale, "Confirmed: request input reaches the query unescaped. CWE-89", f'font-family="{SANS}" font-size="{14 * scale}" fill="{t["muted"]}"')
    )


def hero(t: dict) -> str:
    w, h = 1280, 440
    card, card_bottom, flag = _code_card(664, 56, 552, t)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" '
        f'aria-label="Vuln Scout flags api/server.py line 11 as a confirmed SQL injection">'
        f'<rect width="{w}" height="{h}" rx="18" fill="{t["bg"]}"/>'
        + _mark(64, 78, 52, t)
        + _text(64, 196, "Vuln Scout", f'font-family="{SANS}" font-size="68" font-weight="800" letter-spacing="-2" fill="{t["text"]}"')
        + _text(66, 244, "Security and code-quality audits for AI coding agents.", f'font-family="{SANS}" font-size="21" fill="{t["text"]}"')
        + _text(66, 274, "Every finding is pinned to a real file and line.", f'font-family="{SANS}" font-size="21" fill="{t["muted"]}"')
        + f'<rect x="64" y="318" width="470" height="46" rx="8" fill="{t["panel"]}" stroke="{t["rule"]}"/>'
        + f'<text x="84" y="347" font-family="{MONO}" font-size="15" xml:space="preserve"><tspan fill="{t["faint"]}">$ </tspan>'
        f'<tspan fill="{t["text"]}">npx skills add Emirhanoks/vuln-scout-skill</tspan></text>'
        + card
        + f'<path d="M1180 {flag} V{card_bottom + 18}" stroke="{t["amber"]}" stroke-width="1.5" stroke-dasharray="3 4"/>'
        + _note(664, card_bottom + 18, 552, t)
        + "</svg>"
    )


STAGES = [
    ("Scan", "Deterministic scanner maps", "every entry point and lead"),
    ("Run checks", "Tests, types, lint and", "dependency audit, read-only"),
    ("Challenge", "Serious leads face", "four refutation gates"),
    ("Prune", "Dead code checked against", "framework entry points"),
    ("Plan", "Fixes ranked by impact", "against effort, per file"),
    ("Verify", "Every file:line re-checked,", "then SARIF and HTML"),
]


def pipeline(t: dict) -> str:
    w, h = 1280, 300
    left, right, rail_y = 150, 1130, 132
    step = (right - left) / (len(STAGES) - 1)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="Six-stage audit pipeline">',
        f'<rect width="{w}" height="{h}" rx="18" fill="{t["bg"]}"/>',
        _text(64, 62, "How an audit runs", f'font-family="{SANS}" font-size="22" font-weight="700" fill="{t["text"]}"'),
        _text(1216, 62, "Nothing in your repository is modified", f'font-family="{SANS}" font-size="15" fill="{t["muted"]}" text-anchor="end"'),
        f'<line x1="{left}" y1="{rail_y}" x2="{right}" y2="{rail_y}" stroke="{t["rule"]}" stroke-width="2"/>',
        f'<line x1="{left + step * 2}" y1="{rail_y}" x2="{right}" y2="{rail_y}" stroke="{t["mint"]}" stroke-width="2"/>',
        f'<line x1="{left}" y1="{rail_y}" x2="{left + step * 2}" y2="{rail_y}" stroke="{t["amber"]}" stroke-width="2"/>',
    ]
    for i, (title, l1, l2) in enumerate(STAGES):
        cx = left + step * i
        color = t["amber"] if i <= 2 else t["mint"]
        fill = t["amber_bg"] if i == 2 else t["bg"]
        r = 22 if i == 2 else 17
        out.append(f'<circle cx="{cx}" cy="{rail_y}" r="{r}" fill="{fill}" stroke="{color}" stroke-width="2"/>')
        out.append(_text(cx, rail_y + 5.5, str(i + 1), f'font-family="{SANS}" font-size="15" font-weight="700" fill="{color}" text-anchor="middle"'))
        out.append(_text(cx, 198, title, f'font-family="{SANS}" font-size="18" font-weight="700" fill="{t["text"]}" text-anchor="middle"'))
        out.append(_text(cx, 226, l1, f'font-family="{SANS}" font-size="13.5" fill="{t["muted"]}" text-anchor="middle"'))
        out.append(_text(cx, 246, l2, f'font-family="{SANS}" font-size="13.5" fill="{t["muted"]}" text-anchor="middle"'))
    out.append(_text(left + step, 92, "Leads", f'font-family="{SANS}" font-size="13" font-weight="600" fill="{t["amber"]}" text-anchor="middle"'))
    out.append(_text(left + step * 3.5, 92, "Verified findings", f'font-family="{SANS}" font-size="13" font-weight="600" fill="{t["mint"]}" text-anchor="middle"'))
    out.append("</svg>")
    return "".join(out)


def social(t: dict) -> str:
    w, h = 1280, 640
    card, card_bottom, flag = _code_card(664, 172, 552, t)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="Vuln Scout social preview">'
        f'<rect width="{w}" height="{h}" fill="{t["bg"]}"/>'
        + _mark(64, 64, 56, t)
        + _text(134, 101, "Emirhanoks/vuln-scout-skill", f'font-family="{SANS}" font-size="20" fill="{t["muted"]}"')
        + _text(1216, 101, f"v{VERSION}  MIT", f'font-family="{SANS}" font-size="18" fill="{t["faint"]}" text-anchor="end"')
        + _text(60, 322, "Vuln Scout", f'font-family="{SANS}" font-size="96" font-weight="800" letter-spacing="-3" fill="{t["text"]}"')
        + _text(64, 384, "SonarQube-style audits inside", f'font-family="{SANS}" font-size="30" fill="{t["text"]}"')
        + _text(64, 424, "Claude Code, Codex, Cursor and Gemini.", f'font-family="{SANS}" font-size="30" fill="{t["text"]}"')
        + _text(64, 484, "No server. No Docker. No pip install.", f'font-family="{SANS}" font-size="22" fill="{t["muted"]}"')
        + card
        + f'<path d="M1180 {flag} V{card_bottom + 18}" stroke="{t["amber"]}" stroke-width="1.5" stroke-dasharray="3 4"/>'
        + _note(664, card_bottom + 18, 552, t)
        + "</svg>"
    )


def main() -> int:
    for name, t in THEMES.items():
        suffix = "" if name == "dark" else "-light"
        (ASSETS / f"hero-banner{suffix}.svg").write_text(hero(t), encoding="utf-8")
        (ASSETS / f"pipeline-architecture{suffix}.svg").write_text(pipeline(t), encoding="utf-8")
    (ASSETS / "social-preview.svg").write_text(social(THEMES["dark"]), encoding="utf-8")
    print("Wrote hero, pipeline and social SVGs to assets/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
