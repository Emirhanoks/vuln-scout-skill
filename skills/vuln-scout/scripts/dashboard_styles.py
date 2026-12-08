#!/usr/bin/env python3
"""Swiss-Corporate Slate & Precision Cobalt CSS tokens and layout styles for the air-gapped dashboard."""

from __future__ import annotations

DASHBOARD_CSS = """
    :root {
      --bg: #090d16; --bg-nav: rgba(9, 13, 22, 0.88);
      --surface: #0f172a; --surface-2: #162033; --surface-hover: #1c2840;
      --border: rgba(148, 163, 184, 0.16); --specular: rgba(255, 255, 255, 0.06);
      --text: #f8fafc; --muted: #94a3b8;
      --accent: #2563eb; --accent-hover: #1d4ed8; --accent-soft: rgba(37, 99, 235, 0.16); --accent-text: #60a5fa;
      --focus: #38bdf8; --code-text: #7dd3fc; --code-bg: rgba(56, 189, 248, 0.09);
      --ok: #10b981; --ok-soft: rgba(16, 185, 129, 0.14); --ok-text: #34d399;
      --warn: #f59e0b; --warn-soft: rgba(245, 158, 11, 0.14); --warn-text: #fbbf24;
      --bad: #ef4444; --bad-soft: rgba(239, 68, 68, 0.15); --bad-text: #fca5a5;
      --crit: #f97316; --crit-soft: rgba(249, 115, 22, 0.16); --crit-text: #fdba74;
      --shadow: 0 10px 30px rgba(2, 6, 23, 0.45);
    }
    :root[data-theme="light"] {
      --bg: #f8fafc; --bg-nav: rgba(255, 255, 255, 0.92);
      --surface: #ffffff; --surface-2: #f1f5f9; --surface-hover: #e2e8f0;
      --border: #cbd5e1; --specular: rgba(15, 23, 42, 0.02);
      --text: #0f172a; --muted: #475569;
      --accent: #1d4ed8; --accent-hover: #1e40af; --accent-soft: rgba(29, 78, 216, 0.1); --accent-text: #1d4ed8;
      --focus: #0284c7; --code-text: #0369a1; --code-bg: #e0f2fe;
      --ok: #059669; --ok-soft: rgba(5, 150, 105, 0.12); --ok-text: #047857;
      --warn: #d97706; --warn-soft: rgba(217, 119, 6, 0.12); --warn-text: #b45309;
      --bad: #dc2626; --bad-soft: rgba(220, 38, 38, 0.12); --bad-text: #b91c1c;
      --crit: #ea580c; --crit-soft: rgba(234, 88, 12, 0.12); --crit-text: #c2410c;
      --shadow: 0 4px 16px rgba(15, 23, 42, 0.06);
    }
    * { box-sizing: border-box; }
    html { scroll-behavior: smooth; }
    body {
      margin: 0;
      font-family: "IBM Plex Sans", "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at 14% 0%, rgba(37, 99, 235, 0.09), transparent 42%), var(--bg);
      color: var(--text); line-height: 1.5; font-variant-numeric: tabular-nums;
      overflow-x: hidden;
    }
    .topbar {
      position: sticky; top: 0; z-index: 40; backdrop-filter: blur(12px);
      background: var(--bg-nav); border-bottom: 1px solid var(--border);
    }
    .topbar-inner {
      max-width: 1320px; margin: 0 auto; padding: 11px 24px;
      display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap;
    }
    .nav-brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 0.96rem; letter-spacing: -0.015em; }
    .nav-mark {
      width: 30px; height: 30px; border-radius: 8px; display: inline-flex; align-items: center; justify-content: center;
      background: var(--accent-soft); border: 1px solid rgba(59, 130, 246, 0.35); color: var(--accent-text);
    }
    .nav-ver {
      font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.7rem; padding: 2px 7px; border-radius: 999px;
      background: var(--surface-2); border: 1px solid var(--border); color: var(--muted);
    }
    .nav-links { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .nav-links a {
      text-decoration: none; color: var(--muted); font-size: 0.82rem; font-weight: 500;
      padding: 6px 10px; border-radius: 7px; transition: color 160ms ease, background-color 160ms ease;
    }
    .nav-links a:hover { color: var(--text); background: var(--surface-2); }
    .nav-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .btn {
      display: inline-flex; align-items: center; gap: 6px; padding: 7px 12px; border-radius: 8px;
      border: 1px solid var(--border); background: var(--surface); color: var(--text);
      font-size: 0.78rem; font-weight: 600; cursor: pointer;
      transition: border-color 160ms ease, transform 160ms ease;
    }
    .btn:hover { background: var(--surface-2); border-color: var(--accent-text); }
    .btn-primary { background: var(--accent); border-color: var(--accent); color: #ffffff; }
    .btn-primary:hover { background: var(--accent-hover); border-color: var(--accent-hover); color: #ffffff; }
    .wrap { max-width: 1320px; margin: 0 auto; padding: 28px 24px 72px; }
    .hero-head {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;
      gap: 18px; padding: 22px 24px; border-radius: 14px; background: var(--surface);
      border: 1px solid var(--border); box-shadow: inset 0 1px 0 var(--specular), var(--shadow); margin-bottom: 20px;
    }
    .hero-head > div { min-width: 0; max-width: 100%; }
    .eyebrow {
      font-size: 0.72rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase;
      color: var(--accent-text); margin-bottom: 6px;
    }
    h1 { margin: 0; font-size: 1.7rem; font-weight: 750; letter-spacing: -0.025em; line-height: 1.15; overflow-wrap: anywhere; }
    .sub { color: var(--muted); font-size: 0.87rem; margin-top: 6px; overflow-wrap: anywhere; }
    .gate {
      padding: 10px 18px; border-radius: 999px; font-weight: 700; font-size: 0.84rem;
      letter-spacing: 0.06em; border: 1px solid transparent; white-space: nowrap;
    }
    .gate-PASSED { background: var(--ok-soft); color: var(--ok-text); border-color: rgba(16, 185, 129, 0.35); }
    .gate-WARN { background: var(--warn-soft); color: var(--warn-text); border-color: rgba(245, 158, 11, 0.35); }
    .gate-FAILED { background: var(--bad-soft); color: var(--bad-text); border-color: rgba(239, 68, 68, 0.38); }
    .grid { display: grid; gap: 14px; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); margin-bottom: 18px; }
    .card {
      background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px;
      box-shadow: inset 0 1px 0 var(--specular); min-width: 0;
      transition: border-color 180ms cubic-bezier(0.22, 1, 0.36, 1), transform 180ms cubic-bezier(0.22, 1, 0.36, 1);
    }
    .kpi-label { color: var(--muted); font-size: 0.73rem; text-transform: uppercase; letter-spacing: 0.06em; font-weight: 600; }
    .kpi-val { font-size: 1.55rem; font-weight: 750; margin-top: 8px; display: flex; align-items: center; gap: 10px; }
    .grade { display: inline-flex; width: 34px; height: 34px; border-radius: 8px; align-items: center; justify-content: center; font-weight: 800; font-size: 1.05rem; }
    .grade-A { background: var(--ok-soft); color: var(--ok-text); }
    .grade-B { background: var(--accent-soft); color: var(--accent-text); }
    .grade-C { background: var(--warn-soft); color: var(--warn-text); }
    .grade-D { background: var(--crit-soft); color: var(--crit-text); }
    .grade-E { background: var(--bad-soft); color: var(--bad-text); }
    .section { margin-top: 28px; scroll-margin-top: 72px; }
    .section-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 12px; }
    .section h2 { font-size: 1.12rem; margin: 0; font-weight: 700; letter-spacing: -0.015em; }
    .sev-bar-wrap {
      margin-bottom: 14px; padding: 14px 16px; background: var(--surface);
      border: 1px solid var(--border); border-radius: 12px; box-shadow: inset 0 1px 0 var(--specular);
    }
    .sev-bar { display: flex; height: 10px; border-radius: 999px; overflow: hidden; background: var(--surface-2); gap: 2px; }
    .sev-seg-BLOCKER { background: #ef4444; }
    .sev-seg-CRITICAL { background: #f97316; }
    .sev-seg-MAJOR { background: #f59e0b; }
    .sev-seg-MINOR { background: #3b82f6; }
    .sev-legend { display: flex; flex-wrap: wrap; gap: 16px; margin-top: 10px; font-size: 0.78rem; color: var(--muted); }
    .toolbar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; align-items: center; }
    input[type="search"] {
      flex: 1; min-width: 240px; padding: 9px 13px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--surface); color: var(--text); font-size: 0.87rem;
      transition: border-color 160ms ease;
    }
    .pill {
      padding: 6px 12px; border-radius: 999px; border: 1px solid var(--border); background: var(--surface);
      color: var(--muted); cursor: pointer; font-size: 0.77rem; font-weight: 600;
      transition: border-color 160ms ease;
    }
    .pill:hover { color: var(--text); border-color: var(--accent-text); }
    .pill.active { background: var(--accent); color: #ffffff; border-color: var(--accent); font-weight: 700; }
    .btn:focus-visible, .nav-links a:focus-visible, input[type="search"]:focus-visible, .pill:focus-visible, .sort-btn:focus-visible, .copy-btn:focus-visible {
      outline: 2px solid var(--focus); outline-offset: 2px;
    }
    .sev { display: inline-block; padding: 3px 8px; border-radius: 6px; font-size: 0.71rem; font-weight: 700; letter-spacing: 0.03em; }
    .sev-BLOCKER { background: var(--bad-soft); color: var(--bad-text); }
    .sev-CRITICAL { background: var(--crit-soft); color: var(--crit-text); }
    .sev-MAJOR { background: var(--warn-soft); color: var(--warn-text); }
    .sev-MINOR { background: var(--accent-soft); color: var(--accent-text); }
    .sev-INFO { background: var(--surface-2); color: var(--muted); }
    .badge {
      display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.72rem; font-weight: 600;
      background: var(--surface-2); color: var(--muted); border: 1px solid var(--border);
    }
    .table-wrap { width: 100%; overflow-x: auto; border-radius: 12px; border: 1px solid var(--border); background: var(--surface); }
    table { width: 100%; border-collapse: collapse; min-width: 720px; }
    th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid var(--border); vertical-align: top; font-size: 0.86rem; }
    th { background: var(--surface-2); color: var(--muted); font-size: 0.73rem; text-transform: uppercase; letter-spacing: 0.06em; }
    tbody tr:hover { background: var(--surface-hover); }
    tbody tr:last-child td { border-bottom: none; }
    .sort-btn {
      background: none; border: none; color: inherit; font: inherit; text-transform: inherit;
      letter-spacing: inherit; cursor: pointer; padding: 0; display: inline-flex; align-items: center; gap: 4px;
    }
    .loc-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .copy-btn {
      padding: 2px 7px; border-radius: 5px; border: 1px solid var(--border); background: var(--surface-2);
      color: var(--muted); font-size: 0.69rem; font-weight: 600; cursor: pointer;
    }
    .copy-btn:hover { color: var(--text); border-color: var(--accent-text); }
    code {
      font-family: "JetBrains Mono", ui-monospace, "Fira Code", Menlo, Consolas, monospace;
      font-size: 0.8rem; color: var(--code-text); background: var(--code-bg); padding: 2px 6px; border-radius: 5px;
      overflow-wrap: anywhere;
    }
    .two-col { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); }
    .roadmap-item { padding: 11px 13px; border-radius: 8px; background: var(--surface-2); margin-bottom: 9px; border-left: 3px solid var(--accent); overflow-wrap: anywhere; }
    .lang-bar { height: 6px; border-radius: 999px; background: var(--surface); overflow: hidden; margin-top: 7px; border: 1px solid var(--border); }
    .lang-fill { height: 100%; background: linear-gradient(90deg, var(--accent), var(--ok)); border-radius: 999px; }
    .empty { color: var(--muted); font-style: italic; padding: 18px; text-align: center; }
    .footer {
      margin-top: 40px; padding-top: 18px; border-top: 1px solid var(--border);
      display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;
      color: var(--muted); font-size: 0.78rem;
    }
    @media (max-width: 720px) {
      .topbar-inner, .wrap { padding-left: 14px; padding-right: 14px; }
      .nav-links { display: none; }
      .hero-head { padding: 16px; }
      h1 { font-size: 1.35rem; }
      input[type="search"] { min-width: 0; width: 100%; }
      .two-col { grid-template-columns: 1fr; }
    }
    @media (prefers-reduced-motion: reduce) {
      html { scroll-behavior: auto; }
      *, *::before, *::after { transition: none !important; animation: none !important; }
    }
    @media print {
      body { background: #ffffff; color: #0f172a; }
      .topbar, .toolbar, #pagerBar, .copy-btn { display: none !important; }
      .hero-head, .card, .table-wrap, .sev-bar-wrap { background: #ffffff; border-color: #cbd5e1; box-shadow: none; }
      th { background: #f1f5f9; color: #334155; }
      .roadmap-item { background: #f8fafc; border-color: #1d4ed8; }
      code { color: #0369a1; background: #e0f2fe; }
      .sub, .kpi-label, .badge, .sev-legend { color: #475569; }
    }
"""
