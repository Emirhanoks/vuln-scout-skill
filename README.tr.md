<div align="center">

![sonar-audit Hero Banner](assets/hero-banner.svg)

# `sonar-audit` — Deterministik SAST, Ölü Kod, Kalite Kapısı ve SARIF Skill'i

**[English (README.md)](README.md)** | **Türkçe**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![QA & Self-Audit CI](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml)
[![Python 3.8+ Zero-Deps](https://img.shields.io/badge/Python-3.8%2B%20Zero--Deps-38bdf8.svg)](#mimari)
[![OASIS SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-f59e0b.svg)](#bağımsız-cli-sarif-ve-ci-entegrasyonu)
[![Multi-Agent Compatible](https://img.shields.io/badge/Ajanlar-Claude%20%7C%20Codex%20%7C%20Cursor%20%7C%20Gemini-64748b.svg)](#kurulum)

*Harici SonarQube sunucusu veya `pip install` gerektirmeden tekil modüllerden 3.000+ dosyalık dev monorepolara kadar lineer `O(N)` hızda çalışan; değişken içi taint takibi, Tarjan döngüsel bağımlılık analizi, çalışma alanı hijyeni, ölü kod/barrel grafiği, AI/LLM güvenlik denetimi, OASIS SARIF 2.1.0 çıktısı, koyu temalı interaktif HTML yönetici panosu ve 3 aşamalı **"Daha Neler Geliştirilebilir?"** yol haritası sunan denetim skill'i.*

</div>

---

## Neden `sonar-audit`?

Yalnızca prompt'a dayalı yapay zeka incelemeleri sahte satır numarası uydurabilir, karmaşık veri akışı açıklarını kaçırır ve mimari borcu görmezden gelir. Harici SonarQube sunucuları ise Java, Docker ve veritabanı bakımı gerektirir. **`sonar-audit` v3.2.0** yalnızca Python 3.8+ standart kütüphanesiyle şu yetenekleri tek pakette sunar:

- **Sıfır Halüsinasyon (`validate_and_export.py`)**: Her aktif bulgu gerçek disk dosyası ve satır sayısı ile doğrulanır; yanlış pozitif elemesi sonrası `--sync-summary` ile tüm metrikler otomatik eşitlenir.
- **Varsayılan Olarak Salt-Okunur Güvenlik**: Siz açıkça onay vermeden tek bir kaynak dosyası bile değiştirilmez veya silinmez.
- **4 Kapılı Yanlış Pozitif Eleme (`fp-check`)**: Gerçek güvenlik/kararlılık hatalarını yanlış alarmlardan (`RegExp.exec()`, parametreli Prisma ``$executeRaw`...` `` şablonları, Docker Compose `${VAR}` değişkenleri, framework giriş dosyaları) ayırır.
- **Mühendislik Disiplini**: `andrej-karpathy-skills` ve `superpowers` doğrulama ilkeleriyle uyumlu çalışır; taze komut çıktısı görülmeden test veya derleme geçti iddiasında bulunmaz.

---

## Mimari ve Görsel Özet

![6 Aşamalı Denetim Hattı](assets/pipeline-architecture.svg)

![Yönetici HTML Pano Önizlemesi](assets/dashboard-preview.svg)

---

## Karşılaştırma Matrisi

| Özellik | `sonar-audit` v3.2.0 | Yalnızca Güvenlik Skill'leri | Harici SonarQube Sunucusu |
| :--- | :---: | :---: | :---: |
| Harici sunucu / Docker / `pip install` gerektirmez | Evet | Evet | Hayır |
| Lineer `O(N)` çok çekirdekli motor (~40k satır/sn) | Evet | Hayır | Evet |
| Değişken içi taint takibi ve sanitizer temizleme | Evet | Kısmi | Evet |
| AI/LLM OWASP LLM01/LLM05 ve Sharp-Edges SAST | Evet | Kısmi | Kısmi |
| Çalışma alanı hijyeni (`.gitignore`, kopya klasör, >20 MB arşiv) | Evet | Hayır | Kısmi |
| Çapraz repo Ölü Kod, Barrel Export & PyPI/npm analizi | Evet | Hayır | Kısmi |
| 12 satırlık CPD kod tekrarı ve bilişsel karmaşıklık | Evet | Hayır | Evet |
| Tarjan SCC döngüsel bağımlılık tespiti (`ARCH-CIRCULAR-DEP`) | Evet | Hayır | Kısmi |
| Saldırı yüzeyi kapsam defteri ve 4 kapılı `fp-check` | Evet | Evet | Hayır |
| OASIS SARIF 2.1.0 + İnternetsiz HTML Yönetici Panosu | Evet | Kısmi | Eklenti ile |
| 3 Katmanlı **"Daha Neler Geliştirilebilir?"** Yol Haritası | Evet | Hayır | Hayır |

---

## Yüksek Ölçekli Performans Testleri (Gerçek Açık Kaynak & Monorepo)

| Kod Tabanı | Dosya | Kod Satırı | Süre | Öne Çıkan Gözlemler |
| :--- | :---: | :---: | :---: | :--- |
| **Kurumsal İK Monorepo** *(TS/Next.js + Android + Windows)* | **726** | **71.032** | **3.95 sn** | `713 MB` artık/yedek otomatik ayrıştırıldı (`%79.07` -> `%0.36` tekrar), kırık `tsc` script'i, Android cleartext XML ve CSRF/SSRF açıkları yakalandı |
| **Sentetik Kurumsal Monorepo** *(TS + Python)* | **2.001** | **195.342** | **4.93 sn** | ~40k satır/sn, Tarjan döngüsü, taint ve barrel koruması doğrulandı |
| **[fastapi/fastapi](https://github.com/fastapi/fastapi)** | **3.101** | **290.389** | **7.34 sn** | Sıfır `CI-GHA-INJECTION` yanlış alarmı, tam AST + CPD + döngü haritası |
| **[nextlevelbuilder/ui-ux-pro-max-skill](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill)** | **724** | **279.883** | **5.00 sn** | `Güvenlik A` (`0 BLOCKER`/`CRITICAL`), gerçek bilişsel karmaşıklık ve `PY-SWALLOW-ERR` tespiti |
| **[pallets/flask](https://github.com/pallets/flask)** | **231** | **27.184** | **0.66 sn** | `flask/__init__.py <-> app.py` döngüsü ve karmaşıklık odakları yakalandı |
| **[expressjs/express](https://github.com/expressjs/express)** | **216** | **20.666** | **0.36 sn** | `PASSED` Quality Gate (`A/A/A/A`), sıfır sahte pozitif |

---

## Kurulum

### 1. Yöntem — Evrensel Skills CLI (Claude Code, Codex, Cursor, Gemini CLI, Antigravity)
```bash
npx skills add Emirhanoks/vuln-scout-skill
```

### 2. Yöntem — Claude Code Plugin Marketplace
```text
/plugin marketplace add Emirhanoks/vuln-scout-skill
/plugin install sonar-audit@vuln-scout-skill
```

### 3. Yöntem — Claude.ai Web & Claude Desktop (Tek Tık ZIP)
1. Bu repodaki [`dist/sonar-audit.zip`](dist/sonar-audit.zip) dosyasını indirin.
2. **Settings / Customize -> Skills -> Upload skill** ekranından yükleyin.
3. Ayarlarda **Code Execution and File Creation** özelliğinin açık olduğundan emin olun.

### 4. Yöntem — Manuel Global Kurulum
[`skills/sonar-audit/`](skills/sonar-audit/) klasörünü `~/.claude/skills/sonar-audit/` (veya proje içi `.claude/skills/sonar-audit/`) dizinine kopyalayın.

---

## Kullanım Örnekleri

- `/sonar-audit` — Tüm repoyu standart kapsamda tarar (varsayılan olarak salt-okunurdur)
- `/sonar-audit src/ --deep` — `src/` klasörünü kapsam defteriyle derinlemesine inceler
- `/sonar-audit --quick` — Hızlı tarama, testler, kritik açıklar ve en yüksek getirili 5 hızlı kazanım
- `/sonar-audit --report --sarif` — `SONAR_AUDIT_REPORT.md`, `SONAR_AUDIT_DASHBOARD.html` ve `SONAR_AUDIT.sarif` üretir
- `/sonar-audit --fix` — Önce raporu sunar; yalnızca siz onayladıktan sonra güvenli düzeltmeleri uygular ve testleri tekrar çalıştırır

Doğal Türkçe komutlarla da çalışır:
> *"Bu projeyi SonarQube gibi tara; testleri, açıkları, gereksiz kodları ve daha neler geliştirilebileceğini çıkar."*

---

## Bağımsız CLI, SARIF ve CI Entegrasyonu

```bash
# 1. Deterministik tarama, çalışma alanı hijyeni ve saldırı yüzeyi defteri
python skills/sonar-audit/scripts/sonar_scanner.py . \
  --json-out audit.json \
  --md-out SONAR_AUDIT_RAW.md

# 2. Dosya:satır doğrulaması, özet eşitleme ve OASIS SARIF 2.1.0 çıktısı
python skills/sonar-audit/scripts/validate_and_export.py \
  --input audit.json \
  --repo-root . \
  --sync-summary \
  --sarif-out SONAR_AUDIT.sarif

# 3. İnternetsiz, koyu temalı interaktif HTML yönetici panosu
python skills/sonar-audit/scripts/generate_dashboard.py \
  --input audit.json \
  --output SONAR_AUDIT_DASHBOARD.html
```

---

## Mimari

- [SKILL.md](skills/sonar-audit/SKILL.md) — 6 aşamalı denetim rehberi ve mühendislik disiplin kuralları
- [sonar_scanner.py](skills/sonar-audit/scripts/sonar_scanner.py) — Lineer `O(N)` çok çekirdekli tarayıcı ve SQALE motoru
- [scanner_hygiene.py](skills/sonar-audit/scripts/scanner_hygiene.py) — `.gitignore` ayıklama, Git-dışı gizli anahtar koruması, iç içe kopya klasör ve arşiv kontrolü
- [scanner_multilang.py](skills/sonar-audit/scripts/scanner_multilang.py) — Çok dilli & Android XML SAST, gizli anahtar ve JS/TS taint motoru
- [scanner_python_ast.py](skills/sonar-audit/scripts/scanner_python_ast.py) — Python AST bilişsel karmaşıklık ve sanitizer temizlemeli taint analizi
- [scanner_graph_cpd.py](skills/sonar-audit/scripts/scanner_graph_cpd.py) — Tarjan SCC döngüsel bağımlılık, barrel-farkındalıklı ölü kod, `package.json` `tsc` kontrolü ve CPD
- [validate_and_export.py](skills/sonar-audit/scripts/validate_and_export.py) — Disk doğrulama, `--sync-summary` ve OASIS SARIF 2.1.0 çıktısı
- [generate_dashboard.py](skills/sonar-audit/scripts/generate_dashboard.py) & [dashboard_template.py](skills/sonar-audit/scripts/dashboard_template.py) — İnteraktif HTML pano üreticisi

---

## Kendi Kendini Test Etme (11 Senaryolu QA Paketi)

```bash
python -B tests/run_qa_suite.py
```

Katkı kuralları için [CONTRIBUTING.md](CONTRIBUTING.md) dosyasına göz atın.

## Lisans

[MIT Lisansı](LICENSE) altında yayınlanmıştır.
