# Quality Gate Rubric, Report Template & Dashboard JSON Schema

## 1. Quality Gate Rating & Scoring Formulas

### Dimension Grades (`A` = Best, `E` = Worst)
- **Security**: `A` = 0 findings; `B` = `MINOR` only; `C` = `MAJOR` only; `D` = >=1 `CRITICAL`; `E` = >=1 `BLOCKER`.
- **Reliability**: `A` = 0 `BLOCKER`/`CRITICAL`/`MAJOR` bugs & tests pass; `B` = `MINOR` bugs only; `C` = >=3 `MAJOR` bugs; `D` = >=1 `CRITICAL` bug or failing core tests; `E` = `BLOCKER` bug or broken build/test baseline.
- **Maintainability (SQALE Debt Ratio = `debt_minutes / (code_loc * 30) * 100`)**:
  `A` <= 5% | `B` <= 10% | `C` <= 20% | `D` <= 50% | `E` > 50%.
- **Test Health**:
  - `A`: Strong unit + integration coverage on critical flows, all passing.
  - `B`: Solid passing tests with minor edge-case gaps.
  - `C`: Partial coverage; key auth/business flows untested.
  - `D`: Very sparse/brittle tests or failing tests.
  - `E`: No meaningful tests or completely broken suite.
- **Code Cleanliness (Dead Code & Duplication)**:
  `A` = clean | `B` = minor unused imports/comments | `C` = noticeable dead exports or >=5% duplication | `D` = orphan modules / unused deps / >=10% duplication | `E` = severe clutter.

### Quality Gate Decision
- **`FAILED`**: Any `BLOCKER`, any `CRITICAL` security vulnerability, failing core tests/build, or `D`/`E` in Security or Reliability.
- **`WARN`**: No `BLOCKER`/critical security and tests pass, but `CRITICAL` non-security issues, `C` ratings, zero tests, or >5% duplication exist.
- **`PASSED`**: 0 `BLOCKER`/`CRITICAL`, tests pass, Security & Reliability are `A`/`B`, and Maintainability/Cleanliness are at least `B`.

---

## 2. Executive Markdown Report Structure

Use headings in the user's language only (drop the parenthesized English when writing Turkish, and vice versa):

```markdown
# Vuln Scout Executive Report — <Project Name>

**Quality Gate:** `PASSED | WARN | FAILED` | **SQALE Debt:** `<Xm> (<Y%>)` | **Duplication:** `<Z%>`
**Stack:** `<Languages & Frameworks>` | **Scope:** `<Target>`

## 1. Yönetici Özeti ve Kalite Karnesi (Executive Scorecard)
| Boyut (Dimension) | Not | Özet Durum |
| :--- | :---: | :--- |
| Güvenlik (Security) | A–E | ... |
| Güvenilirlik (Reliability) | A–E | ... |
| Bakım Kolaylığı (Maintainability) | A–E | ... |
| Test Sağlığı (Test Health) | A–E | ... |
| Kod Temizliği (Cleanliness) | A–E | ... |

**Bulgu Dağılımı:** `BLOCKER: X` | `CRITICAL: X` | `MAJOR: X` | `MINOR: X` | `INFO: X`

## 2. Otomatik Testler ve Araç Çalıştırma Özeti
| Kontrol | Komut | Durum | Sonuç |
| :--- | :--- | :--- | :--- |
| Test Paketi | `...` | Passed / Failed / Not Configured | ... |
| Typecheck / Linter | `...` | ... | ... |
| Bağımlılık Güvenliği | `...` | ... | ... |

## 3. Güvenlik Açıkları ve Kritik Hatalar (Security & Bugs)
*(Cite `file:line`, CWE/Rule ID, verified evidence, and concrete fix.)*

## 4. Gereksiz ve Ölü Kod Envanteri (Dead Code)
| Konum | Tür | Kanıt | Güven | Önerilen İşlem |
| :--- | :--- | :--- | :--- | :--- |

## 5. Kod Kokuları, Karmaşıklık, Kopya Kod (CPD) ve Risk Odakları
- **Kopya Kod Blokları:** `fileA:start-end` ↔ `fileB:start-end`
- **Risk Odakları (Issues × Git Churn × Complexity):** ...

## 6. Test ve Kapsam Boşlukları

## 7. Daha Neler Geliştirilebilir? (Yol Haritası)
*(Anti-Slop Rule: Every item MUST name specific files/modules in this repo, why it matters, and exact implementation steps.)*
### Hızlı Kazanımlar (Quick Wins — < 2 saat)
### Orta Vadeli İyileştirmeler (Mid-Term — 0.5–3 gün)
### Stratejik Mimari Adımlar (Strategic)

## 8. Öncelikli Aksiyon Planı
```

---

### Enriched JSON Schema for `generate_dashboard.py` and `validate_and_export.py`

Start from a copy of the scanner output (`<out>/raw.json` -> `<out>/enriched.json`) and keep every existing key. Add or edit only these:

| Field | Where | Notes |
| :--- | :--- | :--- |
| `language` | top level | `"tr"` or `"en"`; drives dashboard labels. |
| `executive_summary` | top level | 1-2 sentences: overall health and top priority. |
| `ratings.test_health` | top level `ratings` object | The only grade you set by hand. Security, Reliability, Maintainability and Cleanliness are recomputed by `--sync-summary` into `summary.ratings`. |
| `test_execution[]` | top level | One row per command actually run. `status`: `Passed`, `Failed`, or `Not Configured`. A `Failed` row whose `check` mentions test, build or typecheck caps Reliability at `D` and fails the gate. |
| `findings[i].verdict` | existing scanner findings | `confirmed`, `needs_verification`, or `rejected_fp`. Rejected findings are excluded from counts, grades and SARIF. |
| `findings[i].evidence` | existing scanner findings | Optional: what you observed when confirming. |
| `semantic_findings[]` | top level | Issues found by review that the scanner missed. Same shape as scanner findings, `verdict` required. Counted together with `findings`. |
| `coverage_ledger[i].review_status` | existing ledger entries | Set to `"reviewed"` after Stage 3; unreviewed `HIGH` units are reported as `high_risk_pending`. |
| `roadmap` | top level | `quick_wins`, `mid_term`, `strategic` arrays. |

```json
{
  "language": "tr",
  "executive_summary": "1-2 sentence synthesis of the codebase health and top priority.",
  "ratings": { "test_health": "C" },
  "test_execution": [
    { "check": "Unit Tests", "command": "python -m pytest -q -p no:cacheprovider", "status": "Passed", "summary": "42 passed" }
  ],
  "findings": [
    { "rule_id": "SEC-PY-SQLI", "file": "api/server.py", "line": 11, "verdict": "confirmed", "evidence": "request.args flows into f-string SQL", "...": "other scanner keys unchanged" }
  ],
  "semantic_findings": [
    {
      "rule_id": "SEM-IDOR",
      "severity": "CRITICAL",
      "category": "SECURITY",
      "file": "src/routes/orders.ts",
      "line": 48,
      "cwe": "CWE-639",
      "verdict": "confirmed",
      "message": "Order lookup lacks req.user.id ownership filter.",
      "remediation": "Filter query by { id, userId: req.user.id }.",
      "confidence": "High"
    }
  ],
  "roadmap": {
    "quick_wins": [{ "title": "...", "detail": "...", "impact": "High" }],
    "mid_term": [{ "title": "...", "detail": "...", "impact": "High" }],
    "strategic": [{ "title": "...", "detail": "...", "impact": "Transformative" }]
  }
}
```
