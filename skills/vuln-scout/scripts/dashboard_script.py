#!/usr/bin/env python3
"""Client-side interactive filtering, sorting, CSV export, and DOM rendering for Vuln Scout."""

from __future__ import annotations

DASHBOARD_JS = """
    const DATA = JSON.parse(document.getElementById("audit-data").textContent);
    const isTr = (DATA.language || "").toLowerCase().startsWith("tr");
    const L = isTr ? {
      eyebrow: "KURUMSAL KOD GÜVENLİĞİ VE KALİTE RAPORU",
      sec: "Güvenlik", rel: "Güvenilirlik", maint: "Bakım Kolaylığı", clean: "Kod Temizliği", test: "Test Sağlığı",
      files: "Taranan Dosya", loc: "Kod Satırı", dup: "Tekrar Oranı", debt: "SQALE Borcu",
      hygieneTitle: "Çalışma Alanı Hijyeni", testsTitle: "Otomatik Testler ve Araç Çalıştırma",
      findings: "Bulgular", dupTitle: "Kopya Kod Blokları (CPD)", hotTitle: "Risk Odakları (Hotspots)",
      langTitle: "Dil ve Satır Dağılımı", compTitle: "En Karmaşık Fonksiyonlar",
      surfTitle: "Saldırı Yüzeyi ve Kapsam Defteri", fpFiltered: "yanlış alarm elendi",
      cycTitle: "Döngüsel Bağımlılıklar (Tarjan SCC)", loadMore: "Daha Fazla Yükle (+75)", showAll: "Tümünü Göster",
      roadmap: "Daha Neler Geliştirilebilir? (Yol Haritası)", quick: "Hızlı Kazanımlar (Quick Wins)",
      mid: "Orta Vadeli İyileştirmeler", strat: "Stratejik Mimari Adımlar", empty: "Eşleşen kayıt bulunamadı.",
      themeDark: "Koyu Tema", themeLight: "Açık Tema", copy: "Kopyala", copied: "Kopyalandı",
      exportCsv: "CSV Dışa Aktar", printPdf: "Yazdır / PDF",
      searchPh: "Dosya, kural, CWE veya mesaj ara... (/ kısayolu)"
    } : {
      eyebrow: "ENTERPRISE CODE SECURITY & QUALITY REPORT",
      sec: "Security", rel: "Reliability", maint: "Maintainability", clean: "Cleanliness", test: "Test Health",
      files: "Files Scanned", loc: "Code LOC", dup: "Duplication", debt: "SQALE Debt",
      hygieneTitle: "Workspace Hygiene", testsTitle: "Automated Checks & Test Execution",
      findings: "Findings", dupTitle: "Copy-Paste Duplication (CPD)", hotTitle: "Risk Hotspots (Issues x Churn x Complexity)",
      langTitle: "Language LOC Breakdown", compTitle: "Top Complex Functions",
      surfTitle: "Attack Surface & Coverage Ledger", fpFiltered: "disproved false positives filtered",
      cycTitle: "Circular Dependencies (Tarjan SCC)", loadMore: "Load More (+75)", showAll: "Show All",
      roadmap: "What Else Can Be Improved? (Roadmap)", quick: "Quick Wins",
      mid: "Mid-Term Refactors", strat: "Strategic Improvements", empty: "No matching entries found.",
      themeDark: "Dark Theme", themeLight: "Light Theme", copy: "Copy", copied: "Copied",
      exportCsv: "Export CSV", printPdf: "Print / PDF",
      searchPh: "Search file, rule, CWE, or message... (press /)"
    };

    const SEV_RANK = { BLOCKER: 5, CRITICAL: 4, MAJOR: 3, MINOR: 2, INFO: 1 };
    const rootEl = document.documentElement;
    const themeBtn = document.getElementById("themeToggleBtn");
    const exportCsvBtn = document.getElementById("exportCsvBtn");
    const printBtn = document.getElementById("printPdfBtn");

    function applyTheme(theme) {
      rootEl.setAttribute("data-theme", theme);
      themeBtn.textContent = theme === "light" ? L.themeDark : L.themeLight;
      try { localStorage.setItem("vuln-scout-theme", theme); } catch (_) { /* sandboxed storage */ }
    }
    let savedTheme = "dark";
    try { savedTheme = localStorage.getItem("vuln-scout-theme") || "dark"; } catch (_) { savedTheme = "dark"; }
    applyTheme(savedTheme === "light" ? "light" : "dark");
    themeBtn.addEventListener("click", () => {
      applyTheme(rootEl.getAttribute("data-theme") === "light" ? "dark" : "light");
    });
    exportCsvBtn.textContent = L.exportCsv;
    printBtn.textContent = L.printPdf;
    printBtn.addEventListener("click", () => window.print());

    document.getElementById("eyebrowText").textContent = L.eyebrow;
    const s = DATA.summary || {};
    const ratings = { ...(s.ratings || {}), ...(DATA.ratings || {}) };
    const gate = s.quality_gate || "WARN";
    const gateEl = document.getElementById("gateBadge");
    gateEl.textContent = "QUALITY GATE: " + gate;
    gateEl.className = "gate gate-" + gate;

    const fws = (DATA.frameworks || []).join(" · ") || "Generic";
    const bdiff = s.baseline_diff ? ` · Baseline: +${s.baseline_diff.new_findings} new / ${s.baseline_diff.resolved_findings} resolved` : "";
    document.getElementById("metaLine").textContent = `${DATA.target_path || ""} · ${fws}${bdiff}`;
    document.getElementById("footerMeta").textContent = `Vuln Scout v4.3.0 · Scan ${DATA.scan_duration_sec ?? 0}s · Air-Gapped Offline Report`;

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

    const wh = DATA.workspace_hygiene;
    if (wh) {
      document.getElementById("hygieneSection").style.display = "block";
      document.getElementById("hygieneHeading").textContent = L.hygieneTitle;
      const excl = (wh.auto_excluded_dirs || []).join(", ") || "none";
      const dups = (wh.nested_duplicate_dirs || []).join(", ") || "none";
      const arch = (wh.large_archives || []).map(a => `${a.file} (${a.size_mb} MB)`).join(", ") || "none";
      document.getElementById("hygieneSummary").textContent =
        `Git repo: ${wh.is_git_repo ? "yes" : "no"} · .gitignore: ${wh.gitignore_present ? "yes" : "no"} · Auto-excluded dirs: ${excl} · Nested dup dirs: ${dups} · Large archives: ${arch}`;
    }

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

    if (allFindings.length) {
      document.getElementById("sevBarWrap").style.display = "block";
      const bar = document.getElementById("sevBar");
      const leg = document.getElementById("sevLegend");
      ["BLOCKER", "CRITICAL", "MAJOR", "MINOR"].forEach(sv => {
        const cnt = allFindings.filter(f => f.severity === sv).length;
        if (!cnt) return;
        const seg = document.createElement("div");
        seg.className = "sev-seg-" + sv;
        seg.style.width = `${(cnt / allFindings.length) * 100}%`;
        bar.appendChild(seg);
        const item = document.createElement("span");
        item.textContent = `${sv}: ${cnt}`;
        leg.appendChild(item);
      });
    }

    document.querySelectorAll(".pill[data-sev]").forEach(btn => {
      const sv = btn.dataset.sev;
      const cnt = sv === "ALL" ? allFindings.length : allFindings.filter(f => f.severity === sv).length;
      btn.textContent = `${sv} (${cnt})`;
    });
    document.querySelectorAll(".pill[data-cat]").forEach(btn => {
      const cat = btn.dataset.cat;
      const cnt = allFindings.filter(f => f.category === cat).length;
      btn.textContent = `${btn.textContent} (${cnt})`;
    });

    let activeSev = "ALL";
    let activeCat = null;
    let visibleLimit = 75;
    let sortKey = "severity";
    let sortDir = -1;
    let lastFiltered = [];
    const tbody = document.getElementById("findingsBody");
    const searchBox = document.getElementById("searchBox");
    searchBox.placeholder = L.searchPh;
    const pagerBar = document.getElementById("pagerBar");
    const loadMoreBtn = document.getElementById("loadMoreBtn");
    const showAllBtn = document.getElementById("showAllBtn");
    const pagerMeta = document.getElementById("pagerMeta");
    loadMoreBtn.textContent = L.loadMore;
    showAllBtn.textContent = L.showAll;

    function getFilteredFindings() {
      const q = searchBox.value.trim().toLowerCase();
      const rows = allFindings.filter(f => {
        if (activeSev !== "ALL" && f.severity !== activeSev) return false;
        if (activeCat && f.category !== activeCat) return false;
        if (q) {
          const hay = `${f.file} ${f.rule_id} ${f.cwe || ""} ${f.message} ${f.remediation || ""}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
      return rows.sort((a, b) => {
        if (sortKey === "severity") {
          const diff = (SEV_RANK[a.severity] || 0) - (SEV_RANK[b.severity] || 0);
          if (diff !== 0) return diff * sortDir;
        } else if (sortKey === "file") {
          const c = String(a.file).localeCompare(String(b.file));
          if (c !== 0) return c * sortDir;
        } else if (sortKey === "rule") {
          const c = String(a.rule_id).localeCompare(String(b.rule_id));
          if (c !== 0) return c * sortDir;
        }
        return (a.line || 1) - (b.line || 1);
      });
    }

    function renderFindings() {
      tbody.replaceChildren();
      lastFiltered = getFilteredFindings();
      if (!lastFiltered.length) {
        pagerBar.style.display = "none";
        const tr = document.createElement("tr");
        const td = document.createElement("td"); td.colSpan = 4; td.className = "empty"; td.textContent = L.empty;
        tr.appendChild(td); tbody.appendChild(tr); return;
      }
      const slice = lastFiltered.slice(0, visibleLimit);
      pagerBar.style.display = lastFiltered.length > visibleLimit ? "flex" : "none";
      pagerMeta.textContent = `${slice.length} / ${lastFiltered.length}`;
      slice.forEach(f => {
        const tr = document.createElement("tr");
        const td1 = document.createElement("td");
        const sev = document.createElement("span"); sev.className = "sev sev-" + f.severity; sev.textContent = f.severity;
        td1.appendChild(sev);

        const td2 = document.createElement("td");
        const b1 = document.createElement("span"); b1.className = "badge"; b1.textContent = f.category;
        const rule = document.createElement("div"); rule.style.marginTop = "5px";
        const rc = document.createElement("code"); rc.textContent = f.rule_id + (f.cwe ? ` · ${f.cwe}` : "");
        rule.appendChild(rc); td2.append(b1, rule);

        const td3 = document.createElement("td");
        const locWrap = document.createElement("div"); locWrap.className = "loc-row";
        const locText = `${f.file}:${f.line || 1}`;
        const loc = document.createElement("code"); loc.textContent = locText;
        const cbtn = document.createElement("button"); cbtn.type = "button"; cbtn.className = "copy-btn"; cbtn.textContent = L.copy;
        cbtn.addEventListener("click", () => {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(locText).catch(() => {});
          }
          cbtn.textContent = L.copied;
          setTimeout(() => { cbtn.textContent = L.copy; }, 1200);
        });
        locWrap.append(loc, cbtn);
        td3.appendChild(locWrap);
        if (f.confidence) {
          const cf = document.createElement("div"); cf.style.marginTop = "5px";
          const cb = document.createElement("span"); cb.className = "badge"; cb.textContent = f.confidence;
          cf.appendChild(cb); td3.appendChild(cf);
        }

        const td4 = document.createElement("td");
        const msg = document.createElement("div"); msg.style.fontWeight = "600"; msg.textContent = f.message;
        const rem = document.createElement("div"); rem.style.color = "var(--muted)"; rem.style.marginTop = "4px"; rem.textContent = f.remediation || "";
        td4.append(msg, rem);
        tr.append(td1, td2, td3, td4);
        tbody.appendChild(tr);
      });
    }

    document.querySelectorAll(".sort-btn").forEach(btn => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.sort;
        sortDir = sortKey === key ? -sortDir : (key === "severity" ? -1 : 1);
        sortKey = key;
        renderFindings();
      });
    });

    exportCsvBtn.addEventListener("click", () => {
      const esc = v => `"${String(v ?? "").replace(/"/g, '""')}"`;
      const header = ["Severity", "Category", "Rule", "CWE", "File", "Line", "Message", "Remediation"].join(",");
      const lines = lastFiltered.map(f => [f.severity, f.category, f.rule_id, f.cwe || "", f.file, f.line || 1, f.message, f.remediation || ""].map(esc).join(","));
      const blob = new Blob([[header, ...lines].join("\\n")], { type: "text/csv;charset=utf-8;" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a"); a.href = url; a.download = "VULN_SCOUT_FINDINGS.csv";
      document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
    });

    document.addEventListener("keydown", e => {
      if (e.key === "/" && document.activeElement !== searchBox && !/INPUT|TEXTAREA/.test((document.activeElement || {}).tagName || "")) {
        e.preventDefault(); searchBox.focus();
      } else if (e.key === "Escape" && document.activeElement === searchBox) {
        searchBox.value = ""; visibleLimit = 75; renderFindings(); searchBox.blur();
      }
    });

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
      const c = document.createElement("code"); c.textContent = `${b.file_a}:${b.range_a} <-> ${b.file_b}:${b.range_b}`;
      const m = document.createElement("div"); m.style.color = "var(--muted)"; m.style.marginTop = "4px"; m.textContent = `~${b.approx_lines} lines`;
      box.append(c, m);
    });

    fillList("hotspotList", DATA.hotspots || [], (box, h) => {
      const c = document.createElement("code"); c.textContent = h.file;
      const m = document.createElement("div"); m.style.color = "var(--muted)"; m.style.marginTop = "4px";
      m.textContent = `issues: ${h.issues} · git commits: ${h.git_commits} · max complexity: ${h.max_complexity}`;
      box.append(c, m);
    });

    const langsArr = Object.entries(DATA.languages || {}).map(([name, st]) => ({ name, ...st }));
    const totalLangLoc = Math.max(1, langsArr.reduce((acc, lg) => acc + (lg.code_loc || 0), 0));
    fillList("langList", langsArr, (box, lg) => {
      const pct = Math.round(((lg.code_loc || 0) / totalLangLoc) * 1000) / 10;
      const c = document.createElement("strong"); c.textContent = `${lg.name} (${pct}%)`;
      const m = document.createElement("div"); m.style.color = "var(--muted)"; m.style.marginTop = "2px";
      m.textContent = `${lg.files} files · ${lg.code_loc} code LOC · ${lg.comment_loc} comment LOC`;
      const bar = document.createElement("div"); bar.className = "lang-bar";
      const fill = document.createElement("div"); fill.className = "lang-fill"; fill.style.width = `${Math.max(2, pct)}%`;
      bar.appendChild(fill);
      box.append(c, m, bar);
    });

    fillList("complexList", (DATA.top_complex_functions || []).slice(0, 8), (box, fn) => {
      const c = document.createElement("code"); c.textContent = `${fn.file}:${fn.line} — ${fn.name}()`;
      const m = document.createElement("div"); m.style.color = "var(--muted)"; m.style.marginTop = "4px";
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
        const m = document.createElement("div"); m.style.color = "var(--muted)"; m.style.marginTop = "4px";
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
            const d = document.createElement("div"); d.style.color = "var(--muted)"; d.style.marginTop = "3px";
            d.textContent = [it.detail, it.impact ? `Impact: ${it.impact}` : ""].filter(Boolean).join(" — ");
            box.appendChild(d);
          }
          col.appendChild(box);
        });
        rGridEl.appendChild(col);
      });
    }
"""
