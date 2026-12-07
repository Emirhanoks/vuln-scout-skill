#!/usr/bin/env python3
"""Generate a self-contained, air-gapped SonarQube-style HTML executive dashboard."""

from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path
from typing import Any, Dict

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="__LANG__">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>__TITLE__</title>
  <style>
    :root {
      --bg: #0b111e; --surface: #121a2b; --surface-2: #192338; --border: #26344f;
      --text: #e6edf7; --muted: #93a4c3; --accent: #3b82f6;
      --ok: #10b981; --warn: #f59e0b; --bad: #ef4444; --crit: #f97316;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg); color: var(--text); line-height: 1.5;
    }
    .wrap { max-width: 1280px; margin: 0 auto; padding: 28px 20px 64px; }
    header {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 16px; padding-bottom: 20px; border-bottom: 1px solid var(--border); margin-bottom: 24px;
    }
    h1 { margin: 0; font-size: 1.65rem; font-weight: 700; letter-spacing: -0.02em; }
    .sub { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
    .gate {
      padding: 10px 20px; border-radius: 999px; font-weight: 700; font-size: 0.95rem;
      letter-spacing: 0.04em; border: 1px solid transparent;
    }
    .gate-PASSED { background: rgba(16,185,129,0.14); color: #34d399; border-color: rgba(16,185,129,0.4); }
    .gate-WARN { background: rgba(245,158,11,0.14); color: #fbbf24; border-color: rgba(245,158,11,0.4); }
    .gate-FAILED { background: rgba(239,68,68,0.14); color: #f87171; border-color: rgba(239,68,68,0.4); }
    .grid { display: grid; gap: 14px; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); margin-bottom: 22px; }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .kpi-label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; }
    .kpi-val { font-size: 1.6rem; font-weight: 700; margin-top: 6px; display: flex; align-items: center; gap: 10px; }
    .grade {
      display: inline-flex; width: 34px; height: 34px; border-radius: 8px; align-items: center; justify-content: center;
      font-weight: 800; font-size: 1.05rem;
    }
    .grade-A { background: rgba(16,185,129,0.2); color: #34d399; }
    .grade-B { background: rgba(59,130,246,0.2); color: #60a5fa; }
    .grade-C { background: rgba(245,158,11,0.2); color: #fbbf24; }
    .grade-D { background: rgba(249,115,22,0.2); color: #fb923c; }
    .grade-E { background: rgba(239,68,68,0.22); color: #f87171; }
    .section { margin-top: 26px; }
    .section h2 { font-size: 1.15rem; margin: 0 0 12px; font-weight: 650; }
    .toolbar { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; align-items: center; }
    input[type="search"] {
      flex: 1; min-width: 240px; padding: 9px 12px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--surface-2); color: var(--text); font-size: 0.9rem;
    }
    .pill {
      padding: 6px 12px; border-radius: 999px; border: 1px solid var(--border); background: var(--surface);
      color: var(--muted); cursor: pointer; font-size: 0.8rem; font-weight: 600;
    }
    .pill.active { background: var(--accent); color: #fff; border-color: var(--accent); }
    .sev { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.72rem; font-weight: 700; }
    .sev-BLOCKER { background: rgba(239,68,68,0.22); color: #fca5a5; }
    .sev-CRITICAL { background: rgba(249,115,22,0.22); color: #fdba74; }
    .sev-MAJOR { background: rgba(245,158,11,0.2); color: #fcd34d; }
    .sev-MINOR { background: rgba(59,130,246,0.2); color: #93c5fd; }
    .sev-INFO { background: rgba(148,163,184,0.2); color: #cbd5e1; }
    .badge {
      display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.72rem;
      background: var(--surface-2); color: var(--muted); border: 1px solid var(--border);
    }
    table { width: 100%; border-collapse: collapse; background: var(--surface); border-radius: 12px; overflow: hidden; border: 1px solid var(--border); }
    th, td { text-align: left; padding: 11px 14px; border-bottom: 1px solid var(--border); vertical-align: top; font-size: 0.88rem; }
    th { background: var(--surface-2); color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.05em; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; color: #93c5fd; }
    .two-col { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); }
    .roadmap-item { padding: 10px 12px; border-radius: 8px; background: var(--surface-2); margin-bottom: 8px; border-left: 3px solid var(--accent); }
    .empty { color: var(--muted); font-style: italic; padding: 14px; }
    @media print {
      body { background: #fff; color: #111827; }
      .card, table { background: #fff; border-color: #d1d5db; }
      th { background: #f3f4f6; color: #374151; }
      .roadmap-item { background: #f9fafb; border-color: #2563eb; }
      .toolbar { display: none; }
      code { color: #1d4ed8; }
      .sub, .kpi-label, .badge { color: #4b5563; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1 id="projTitle">__TITLE__</h1>
        <div class="sub" id="metaLine"></div>
      </div>
      <div id="gateBadge" class="gate"></div>
    </header>

    <div id="execSummaryCard" class="card" style="display:none; margin-bottom:20px;"></div>
    <div class="grid" id="ratingsGrid"></div>
    <div class="grid" id="metricsGrid"></div>

    <div class="section" id="testExecSection" style="display:none;">
      <h2 id="testExecHeading">Automated Checks &amp; Test Execution</h2>
      <table>
        <thead>
          <tr><th>Check</th><th>Command</th><th>Status</th><th>Summary</th></tr>
        </thead>
        <tbody id="testExecBody"></tbody>
      </table>
    </div>

    <div class="section">
      <h2 id="findingsHeading">Findings</h2>
      <div class="toolbar">
        <input id="searchBox" type="search" placeholder="Search file, rule, CWE, or message..." />
        <button class="pill active" data-sev="ALL">ALL</button>
        <button class="pill" data-sev="BLOCKER">BLOCKER</button>
        <button class="pill" data-sev="CRITICAL">CRITICAL</button>
        <button class="pill" data-sev="MAJOR">MAJOR</button>
        <button class="pill" data-sev="MINOR">MINOR</button>
        <button class="pill" data-cat="SECURITY">SECURITY</button>
        <button class="pill" data-cat="BUG">BUG</button>
        <button class="pill" data-cat="DEAD_CODE">DEAD CODE</button>
        <button class="pill" data-cat="CODE_SMELL">CODE SMELL</button>
      </div>
      <table>
        <thead>
          <tr><th>Severity</th><th>Category / Rule</th><th>Location</th><th>Details &amp; Remediation</th></tr>
        </thead>
        <tbody id="findingsBody"></tbody>
      </table>
      <div id="pagerBar" class="toolbar" style="margin-top:12px; display:none;">
        <button class="pill" id="loadMoreBtn"></button>
        <button class="pill" id="showAllBtn"></button>
        <span class="sub" id="pagerMeta"></span>
      </div>
    </div>

    <div class="section card" id="cyclesSection" style="display:none;">
      <h2 id="cyclesHeading">Circular Dependencies</h2>
      <div id="cyclesList"></div>
    </div>

    <div class="two-col section">
      <div class="card"><h2 id="dupHeading">Duplication Blocks (CPD)</h2><div id="dupList"></div></div>
      <div class="card"><h2 id="hotspotHeading">Risk Hotspots</h2><div id="hotspotList"></div></div>
    </div>

    <div class="two-col section">
      <div class="card"><h2 id="langHeading">Language LOC Breakdown</h2><div id="langList"></div></div>
      <div class="card"><h2 id="complexHeading">Top Complex Functions</h2><div id="complexList"></div></div>
    </div>

    <div class="section card" id="surfaceSection" style="display:none;">
      <h2 id="surfaceHeading">Attack Surface &amp; Coverage Ledger</h2>
      <div class="sub" id="surfaceSummary" style="margin-bottom:10px;"></div>
      <div class="two-col" id="ledgerList"></div>
    </div>

    <div class="section card" id="roadmapSection" style="display:none;">
      <h2 id="roadmapHeading">Improvement Roadmap</h2>
      <div class="two-col" id="roadmapGrid"></div>
    </div>
  </div>

  <script id="audit-data" type="application/json">__JSON_DATA__</script>
  <script>
    const DATA = JSON.parse(document.getElementById("audit-data").textContent);
    const isTr = (DATA.language || "").toLowerCase().startsWith("tr");
    const L = isTr ? {
      sec: "Güvenlik", rel: "Güvenilirlik", maint: "Bakım Kolaylığı", clean: "Kod Temizliği", test: "Test Sağlığı",
      files: "Dosya", loc: "Kod Satırı", dup: "Tekrar Oranı", debt: "SQALE Borç",
      testsTitle: "Otomatik Testler ve Araç Çalıştırma", findings: "Bulgular",
      dupTitle: "Kopya Kod Blokları (CPD)", hotTitle: "Risk Odakları (Hotspots)",
      langTitle: "Dil ve Satır Dağılımı", compTitle: "En Karmaşık Fonksiyonlar",
      surfTitle: "Saldırı Yüzeyi ve Kapsam Defteri (Coverage Ledger)", fpFiltered: "yanlış alarm elendi",
      cycTitle: "Döngüsel Bağımlılıklar (Circular Dependencies)", loadMore: "Daha Fazla Yükle (+75)", showAll: "Tümünü Göster",
      roadmap: "Daha Neler Geliştirilebilir? (Yol Haritası)", quick: "Hızlı Kazanımlar (Quick Wins)",
      mid: "Orta Vadeli İyileştirmeler", strat: "Stratejik Mimari Adımlar", empty: "Kayıt bulunamadı."
    } : {
      sec: "Security", rel: "Reliability", maint: "Maintainability", clean: "Cleanliness", test: "Test Health",
      files: "Files", loc: "Code LOC", dup: "Duplication", debt: "SQALE Debt",
      testsTitle: "Automated Checks & Test Execution", findings: "Findings",
      dupTitle: "Copy-Paste Duplication (CPD)", hotTitle: "Risk Hotspots (Issues × Churn × Complexity)",
      langTitle: "Language LOC Breakdown", compTitle: "Top Complex Functions",
      surfTitle: "Attack Surface & Coverage Ledger", fpFiltered: "disproved false positives filtered",
      cycTitle: "Circular Dependencies", loadMore: "Load More (+75)", showAll: "Show All",
      roadmap: "What Else Can Be Improved? (Roadmap)", quick: "Quick Wins",
      mid: "Mid-Term Refactors", strat: "Strategic Improvements", empty: "No entries found."
    };

    const s = DATA.summary || {};
    const ratings = DATA.ratings || s.ratings || {};
    const gate = s.quality_gate || "WARN";
    const gateEl = document.getElementById("gateBadge");
    gateEl.textContent = "QUALITY GATE: " + gate;
    gateEl.className = "gate gate-" + gate;

    const fws = (DATA.frameworks || []).join(" · ") || "Generic";
    const bdiff = s.baseline_diff ? ` · Baseline: +${s.baseline_diff.new_findings} new / ${s.baseline_diff.resolved_findings} resolved` : "";
    document.getElementById("metaLine").textContent = `${DATA.target_path || ""} · ${fws}${bdiff}`;

    if (DATA.executive_summary) {
      const es = document.getElementById("execSummaryCard");
      es.style.display = "block";
      es.textContent = DATA.executive_summary;
    }

    const rGrid = document.getElementById("ratingsGrid");
    [
      [L.sec, ratings.security || "B"],
      [L.rel, ratings.reliability || "B"],
      [L.maint, ratings.maintainability || "B"],
      [L.clean, ratings.cleanliness || "B"],
      ...(ratings.test_health ? [[L.test, ratings.test_health]] : [])
    ].forEach(([label, g]) => {
      const card = document.createElement("div"); card.className = "card";
      const kl = document.createElement("div"); kl.className = "kpi-label"; kl.textContent = label;
      const kv = document.createElement("div"); kv.className = "kpi-val";
      const badge = document.createElement("span"); badge.className = "grade grade-" + g; badge.textContent = g;
      kv.appendChild(badge); card.append(kl, kv); rGrid.appendChild(card);
    });

    const mGrid = document.getElementById("metricsGrid");
    [
      [L.files, String(s.files_scanned ?? 0)],
      [L.loc, String(s.code_loc ?? 0)],
      [L.dup, `${s.duplication_pct ?? 0}%`],
      [L.debt, `${s.sqale_debt_minutes ?? 0}m (${s.sqale_debt_ratio_pct ?? 0}%)`]
    ].forEach(([label, val]) => {
      const card = document.createElement("div"); card.className = "card";
      const kl = document.createElement("div"); kl.className = "kpi-label"; kl.textContent = label;
      const kv = document.createElement("div"); kv.className = "kpi-val"; kv.textContent = val;
      card.append(kl, kv); mGrid.appendChild(card);
    });

    if (Array.isArray(DATA.test_execution) && DATA.test_execution.length) {
      document.getElementById("testExecSection").style.display = "block";
      document.getElementById("testExecHeading").textContent = L.testsTitle;
      const tb = document.getElementById("testExecBody");
      DATA.test_execution.forEach(t => {
        const tr = document.createElement("tr");
        [t.check, t.command, t.status, t.summary].forEach((val, idx) => {
          const td = document.createElement("td");
          if (idx === 1) { const c = document.createElement("code"); c.textContent = val || ""; td.appendChild(c); }
          else { td.textContent = val || ""; }
          tr.appendChild(td);
        });
        tb.appendChild(tr);
      });
    }

    const rawCombined = [...(DATA.semantic_findings || []), ...(DATA.findings || [])];
    const rejectedCount = rawCombined.filter(f => f.verdict === "rejected_fp").length;
    const allFindings = rawCombined.filter(f => f.verdict !== "rejected_fp");
    const fpNote = rejectedCount > 0 ? ` · ${rejectedCount} ${L.fpFiltered}` : "";
    document.getElementById("findingsHeading").textContent = `${L.findings} (${allFindings.length}${fpNote})`;
    document.getElementById("dupHeading").textContent = L.dupTitle;
    document.getElementById("hotspotHeading").textContent = L.hotTitle;
    document.getElementById("langHeading").textContent = L.langTitle;
    document.getElementById("complexHeading").textContent = L.compTitle;

    let activeSev = "ALL";
    let activeCat = null;
    let visibleLimit = 75;
    const tbody = document.getElementById("findingsBody");
    const searchBox = document.getElementById("searchBox");
    const pagerBar = document.getElementById("pagerBar");
    const loadMoreBtn = document.getElementById("loadMoreBtn");
    const showAllBtn = document.getElementById("showAllBtn");
    const pagerMeta = document.getElementById("pagerMeta");
    loadMoreBtn.textContent = L.loadMore;
    showAllBtn.textContent = L.showAll;

    function renderFindings() {
      const q = searchBox.value.trim().toLowerCase();
      tbody.innerHTML = "";
      const filtered = allFindings.filter(f => {
        if (activeSev !== "ALL" && f.severity !== activeSev) return false;
        if (activeCat && f.category !== activeCat) return false;
        if (q) {
          const hay = `${f.file} ${f.rule_id} ${f.cwe || ""} ${f.message} ${f.remediation || ""}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
      if (!filtered.length) {
        pagerBar.style.display = "none";
        const tr = document.createElement("tr");
        const td = document.createElement("td"); td.colSpan = 4; td.className = "empty"; td.textContent = L.empty;
        tr.appendChild(td); tbody.appendChild(tr); return;
      }
      const slice = filtered.slice(0, visibleLimit);
      pagerBar.style.display = filtered.length > visibleLimit ? "flex" : "none";
      pagerMeta.textContent = `${slice.length} / ${filtered.length}`;
      slice.forEach(f => {
        const tr = document.createElement("tr");
        const td1 = document.createElement("td");
        const sev = document.createElement("span"); sev.className = "sev sev-" + f.severity; sev.textContent = f.severity;
        td1.appendChild(sev);

        const td2 = document.createElement("td");
        const b1 = document.createElement("span"); b1.className = "badge"; b1.textContent = f.category;
        const rule = document.createElement("div"); rule.style.marginTop = "4px";
        const rc = document.createElement("code"); rc.textContent = f.rule_id + (f.cwe ? ` · ${f.cwe}` : "");
        rule.appendChild(rc); td2.append(b1, rule);

        const td3 = document.createElement("td");
        const loc = document.createElement("code"); loc.textContent = `${f.file}:${f.line || 1}`;
        td3.appendChild(loc);
        if (f.confidence) {
          const cf = document.createElement("div"); cf.style.marginTop = "4px";
          const cb = document.createElement("span"); cb.className = "badge"; cb.textContent = f.confidence;
          cf.appendChild(cb); td3.appendChild(cf);
        }

        const td4 = document.createElement("td");
        const msg = document.createElement("div"); msg.style.fontWeight = "600"; msg.textContent = f.message;
        const rem = document.createElement("div"); rem.style.color = "#93a4c3"; rem.style.marginTop = "4px"; rem.textContent = f.remediation || "";
        td4.append(msg, rem);
        tr.append(td1, td2, td3, td4);
        tbody.appendChild(tr);
      });
    }

    document.querySelectorAll(".pill[data-sev], .pill[data-cat]").forEach(btn => {
      btn.addEventListener("click", () => {
        visibleLimit = 75;
        if (btn.dataset.sev) {
          activeSev = btn.dataset.sev;
          document.querySelectorAll(".pill[data-sev]").forEach(b => b.classList.remove("active"));
          btn.classList.add("active");
          if (activeSev === "ALL") {
            activeCat = null;
            document.querySelectorAll(".pill[data-cat]").forEach(b => b.classList.remove("active"));
          }
        } else if (btn.dataset.cat) {
          const same = activeCat === btn.dataset.cat;
          document.querySelectorAll(".pill[data-cat]").forEach(b => b.classList.remove("active"));
          activeCat = same ? null : btn.dataset.cat;
          if (!same) btn.classList.add("active");
        }
        renderFindings();
      });
    });
    loadMoreBtn.addEventListener("click", () => { visibleLimit += 75; renderFindings(); });
    showAllBtn.addEventListener("click", () => { visibleLimit = allFindings.length + 1; renderFindings(); });
    searchBox.addEventListener("input", () => { visibleLimit = 75; renderFindings(); });
    renderFindings();

    function fillList(id, items, renderFn) {
      const el = document.getElementById(id);
      if (!items || !items.length) {
        const d = document.createElement("div"); d.className = "empty"; d.textContent = L.empty;
        el.appendChild(d); return;
      }
      items.forEach(item => {
        const box = document.createElement("div"); box.className = "roadmap-item";
        renderFn(box, item);
        el.appendChild(box);
      });
    }

    fillList("dupList", DATA.duplication_blocks || [], (box, b) => {
      const c = document.createElement("code"); c.textContent = `${b.file_a}:${b.range_a} ↔ ${b.file_b}:${b.range_b}`;
      const m = document.createElement("div"); m.style.color = "#93a4c3"; m.textContent = `~${b.approx_lines} lines`;
      box.append(c, m);
    });

    fillList("hotspotList", DATA.hotspots || [], (box, h) => {
      const c = document.createElement("code"); c.textContent = h.file;
      const m = document.createElement("div"); m.style.color = "#93a4c3";
      m.textContent = `issues: ${h.issues} · git commits: ${h.git_commits} · max complexity: ${h.max_complexity}`;
      box.append(c, m);
    });

    const langsArr = Object.entries(DATA.languages || {}).map(([name, st]) => ({ name, ...st }));
    fillList("langList", langsArr, (box, lg) => {
      const c = document.createElement("strong"); c.textContent = lg.name;
      const m = document.createElement("div"); m.style.color = "#93a4c3";
      m.textContent = `${lg.files} files · ${lg.code_loc} code LOC · ${lg.comment_loc} comment LOC`;
      box.append(c, m);
    });

    fillList("complexList", (DATA.top_complex_functions || []).slice(0, 8), (box, fn) => {
      const c = document.createElement("code"); c.textContent = `${fn.file}:${fn.line} — ${fn.name}()`;
      const m = document.createElement("div"); m.style.color = "#93a4c3";
      m.textContent = `cognitive complexity: ${fn.cognitive_complexity} · length: ${fn.loc} LOC`;
      box.append(c, m);
    });

    const ledger = DATA.coverage_ledger || [];
    if (ledger.length) {
      document.getElementById("surfaceSection").style.display = "block";
      document.getElementById("surfaceHeading").textContent = L.surfTitle;
      const surf = DATA.attack_surface || {};
      document.getElementById("surfaceSummary").textContent =
        `Entrypoints: ${surf.total_entrypoints ?? 0} · API Files: ${surf.api_route_files ?? 0} · Auth/Pay: ${surf.auth_payment_files ?? 0} · AI/LLM: ${surf.ai_llm_files ?? 0} · High-Risk Units: ${surf.high_risk_units ?? 0}/${surf.total_units ?? ledger.length}`;
      fillList("ledgerList", ledger.slice(0, 12), (box, u) => {
        const c = document.createElement("code"); c.textContent = `${u.unit_id} [${u.risk_tier}]`;
        const m = document.createElement("div"); m.style.color = "#93a4c3";
        m.textContent = `${u.file_count} files · ${u.entrypoints} entrypoints · ${(u.surfaces || []).join(", ") || "core"} · ${u.review_status}`;
        box.append(c, m);
      });
    }

    const cycs = DATA.architecture_cycles || [];
    if (cycs.length) {
      document.getElementById("cyclesSection").style.display = "block";
      document.getElementById("cyclesHeading").textContent = `${L.cycTitle} (${cycs.length})`;
      fillList("cyclesList", cycs, (box, cyc) => {
        const c = document.createElement("code"); c.textContent = cyc.chain;
        box.appendChild(c);
      });
    }

    const rm = DATA.roadmap;
    if (rm && (rm.quick_wins?.length || rm.mid_term?.length || rm.strategic?.length)) {
      document.getElementById("roadmapSection").style.display = "block";
      document.getElementById("roadmapHeading").textContent = L.roadmap;
      const rGridEl = document.getElementById("roadmapGrid");
      [[L.quick, rm.quick_wins], [L.mid, rm.mid_term], [L.strat, rm.strategic]].forEach(([title, items]) => {
        if (!items || !items.length) return;
        const col = document.createElement("div");
        const h3 = document.createElement("h3"); h3.textContent = title; h3.style.marginTop = "0";
        col.appendChild(h3);
        items.forEach(it => {
          const box = document.createElement("div"); box.className = "roadmap-item";
          const t = document.createElement("div"); t.style.fontWeight = "600"; t.textContent = it.title || String(it);
          box.appendChild(t);
          if (it.impact || it.detail) {
            const d = document.createElement("div"); d.style.color = "#93a4c3"; d.style.marginTop = "3px";
            d.textContent = [it.detail, it.impact ? `Impact: ${it.impact}` : ""].filter(Boolean).join(" — ");
            box.appendChild(d);
          }
          col.appendChild(box);
        });
        rGridEl.appendChild(col);
      });
    }
  </script>
</body>
</html>
"""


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
    parser = argparse.ArgumentParser(description="Generate interactive Sonar Audit HTML dashboard")
    parser.add_argument("--input", required=True, help="Path to audit JSON file")
    parser.add_argument("--output", default="SONAR_AUDIT_DASHBOARD.html", help="Output HTML file path")
    parser.add_argument("--title", default="", help="Custom report title")
    args = parser.parse_args()

    in_path = Path(args.input)
    if not in_path.exists():
        print(f"Error: input JSON not found: {in_path}", file=sys.stderr)
        return 1

    data = json.loads(in_path.read_text(encoding="utf-8"))
    title = args.title or f"Sonar Audit — {data.get('project_name', 'Project')}"
    out_html = render_dashboard(data, title)
    Path(args.output).write_text(out_html, encoding="utf-8")
    print(f"Dashboard written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
