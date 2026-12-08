#!/usr/bin/env python3
"""Self-contained air-gapped HTML executive dashboard template for Vuln Scout."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from dashboard_script import DASHBOARD_JS
from dashboard_styles import DASHBOARD_CSS

HTML_TEMPLATE = (
    """<!DOCTYPE html>
<html lang="__LANG__" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>__TITLE__</title>
  <style>
"""
    + DASHBOARD_CSS
    + """
  </style>
</head>
<body>
  <nav class="topbar" aria-label="Primary Navigation">
    <div class="topbar-inner">
      <div class="nav-brand">
        <span class="nav-mark" aria-hidden="true">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="6.5"></circle>
            <line x1="12" y1="1.8" x2="12" y2="4.8"></line><line x1="12" y1="19.2" x2="12" y2="22.2"></line>
            <line x1="1.8" y1="12" x2="4.8" y2="12"></line><line x1="19.2" y1="12" x2="22.2" y2="12"></line>
            <circle cx="14.4" cy="9.6" r="1.9" fill="var(--warn)" stroke="none"></circle>
          </svg>
        </span>
        <span>Vuln Scout</span>
        <span class="nav-ver">v4.3.0</span>
      </div>
      <div class="nav-links">
        <a href="#overviewSection">Overview</a>
        <a href="#findingsSection">Findings</a>
        <a href="#architectureSection">Architecture</a>
        <a href="#roadmapSection">Roadmap</a>
      </div>
      <div class="nav-actions">
        <button type="button" class="btn" id="themeToggleBtn">Light Theme</button>
        <button type="button" class="btn" id="exportCsvBtn">Export CSV</button>
        <button type="button" class="btn btn-primary" id="printPdfBtn">Print / PDF</button>
      </div>
    </div>
  </nav>

  <main class="wrap">
    <header class="hero-head" id="overviewSection">
      <div>
        <div class="eyebrow" id="eyebrowText">ENTERPRISE CODE SECURITY &amp; QUALITY REPORT</div>
        <h1 id="projTitle">__TITLE__</h1>
        <div class="sub" id="metaLine"></div>
      </div>
      <div id="gateBadge" class="gate"></div>
    </header>

    <div id="execSummaryCard" class="card" style="display:none; margin-bottom:20px;"></div>
    <div class="grid" id="ratingsGrid"></div>
    <div class="grid" id="metricsGrid"></div>

    <div class="section card" id="hygieneSection" style="display:none;">
      <h2 id="hygieneHeading">Workspace Hygiene</h2>
      <div class="sub" id="hygieneSummary"></div>
    </div>

    <div class="section" id="testExecSection" style="display:none;">
      <div class="section-head"><h2 id="testExecHeading">Automated Checks &amp; Test Execution</h2></div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Check</th><th>Command</th><th>Status</th><th>Summary</th></tr>
          </thead>
          <tbody id="testExecBody"></tbody>
        </table>
      </div>
    </div>

    <section class="section" id="findingsSection">
      <div class="section-head"><h2 id="findingsHeading">Findings</h2></div>
      <div class="sev-bar-wrap" id="sevBarWrap" style="display:none;">
        <div class="sev-bar" id="sevBar"></div>
        <div class="sev-legend" id="sevLegend"></div>
      </div>
      <div class="toolbar">
        <input id="searchBox" type="search" aria-label="Search findings" placeholder="Search file, rule, CWE, or message... (press /)" />
        <button type="button" class="pill active" data-sev="ALL">ALL</button>
        <button type="button" class="pill" data-sev="BLOCKER">BLOCKER</button>
        <button type="button" class="pill" data-sev="CRITICAL">CRITICAL</button>
        <button type="button" class="pill" data-sev="MAJOR">MAJOR</button>
        <button type="button" class="pill" data-sev="MINOR">MINOR</button>
        <button type="button" class="pill" data-cat="SECURITY">SECURITY</button>
        <button type="button" class="pill" data-cat="BUG">BUG</button>
        <button type="button" class="pill" data-cat="DEAD_CODE">DEAD CODE</button>
        <button type="button" class="pill" data-cat="CODE_SMELL">CODE SMELL</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th><button type="button" class="sort-btn" data-sort="severity">Severity</button></th>
              <th><button type="button" class="sort-btn" data-sort="rule">Category / Rule</button></th>
              <th><button type="button" class="sort-btn" data-sort="file">Location</button></th>
              <th>Details &amp; Remediation</th>
            </tr>
          </thead>
          <tbody id="findingsBody"></tbody>
        </table>
      </div>
      <div id="pagerBar" class="toolbar" style="margin-top:12px; display:none;">
        <button type="button" class="pill" id="loadMoreBtn"></button>
        <button type="button" class="pill" id="showAllBtn"></button>
        <span class="sub" id="pagerMeta"></span>
      </div>
    </section>

    <div class="section card" id="cyclesSection" style="display:none;">
      <h2 id="cyclesHeading">Circular Dependencies</h2>
      <div id="cyclesList"></div>
    </div>

    <section class="two-col section" id="architectureSection">
      <div class="card"><h2 id="dupHeading">Duplication Blocks (CPD)</h2><div id="dupList"></div></div>
      <div class="card"><h2 id="hotspotHeading">Risk Hotspots</h2><div id="hotspotList"></div></div>
    </section>

    <section class="two-col section">
      <div class="card"><h2 id="langHeading">Language LOC Breakdown</h2><div id="langList"></div></div>
      <div class="card"><h2 id="complexHeading">Top Complex Functions</h2><div id="complexList"></div></div>
    </section>

    <section class="section card" id="surfaceSection" style="display:none;">
      <h2 id="surfaceHeading">Attack Surface &amp; Coverage Ledger</h2>
      <div class="sub" id="surfaceSummary" style="margin-bottom:10px;"></div>
      <div class="two-col" id="ledgerList"></div>
    </section>

    <section class="section card" id="roadmapSection" style="display:none;">
      <h2 id="roadmapHeading">Improvement Roadmap</h2>
      <div class="two-col" id="roadmapGrid"></div>
    </section>

    <footer class="footer">
      <span id="footerMeta">Vuln Scout v4.3.0 · Air-Gapped Executive Report</span>
      <span>Zero Telemetry · Verified Against Local Disk Bounds</span>
    </footer>
  </main>

  <script id="audit-data" type="application/json">__JSON_DATA__</script>
  <script>
"""
    + DASHBOARD_JS
    + """
  </script>
</body>
</html>
"""
)
