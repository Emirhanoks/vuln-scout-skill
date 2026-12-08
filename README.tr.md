<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-banner.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-banner-light.svg" />
  <img alt="Vuln Scout Kurumsal Banner" src="assets/hero-banner.svg" />
</picture>

# `vuln-scout` — Kurumsal Deterministik SAST, Taint ve Kalite Kapısı Skill'i

**[English (README.md)](README.md)** | **Türkçe**

[Genel Bakış](#neden-vuln-scout) · [Mimari](#mimari) · [Performans](#yüksek-ölçekli-performans-testleri) · [Kurulum](#kurulum) · [CLI & SARIF](#bağımsız-cli-sarif-ve-ci-entegrasyonu) · [Ürün Sitesi](https://emirhanoks.github.io/vuln-scout-skill/) · [Güvenlik](SECURITY.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-059669?style=flat-square)](LICENSE)
[![Release](https://img.shields.io/badge/Sürüm-v4.0.0-2563eb?style=flat-square)](CHANGELOG.md)
[![QA & Self-Audit CI](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml)
[![Python 3.8+ Zero-Deps](https://img.shields.io/badge/Python-3.8%2B%20Zero--Deps-1e293b?style=flat-square)](#mimari)
[![OASIS SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0284c7?style=flat-square)](#bağımsız-cli-sarif-ve-ci-entegrasyonu)
[![Multi-Agent Compatible](https://img.shields.io/badge/Ajanlar-Claude%20%7C%20Codex%20%7C%20Cursor%20%7C%20Gemini-334155?style=flat-square)](#kurulum)

*Harici analiz sunucusu veya `pip install` gerektirmeden tekil modüllerden 3.000+ dosyalık dev monorepolara kadar lineer `O(N)` hızda çalışan; değişken içi taint takibi, Tarjan döngüsel bağımlılık analizi, çalışma alanı hijyeni, ölü kod/barrel grafiği, AI/LLM güvenlik denetimi, OASIS SARIF 2.1.0 çıktısı, kurumsal Koyu/Açık temalı HTML yönetici panosu ve 3 aşamalı **"Daha Neler Geliştirilebilir?"** yol haritası sunan denetim skill'i.*

</div>

| Tarama Hızı | Çalışma Zamanı Bağımlılığı | Doğrulama Standardı | Çıktı Formatları |
| :--- | :--- | :--- | :--- |
| **~40.000 satır/sn** (`O(N)`) | **Sıfır `pip install`** (Python 3.8+ stdlib) | **4 Kapılı `fp-check`** + disk doğrulama | **OASIS SARIF 2.1.0** + Koyu/Açık HTML |

> [!IMPORTANT]
> **Varsayılan Olarak Salt-Okunur & Sıfır Halüsinasyon:** `vuln-scout`, `--fix` açıkça onaylanmadıkça tek bir kaynak dosyaya dahi dokunmaz. Raporlama veya SARIF çıktısından önce [`validate_and_export.py`](skills/vuln-scout/scripts/validate_and_export.py) her aktif bulguyu gerçek disk dosyası ve satır sınırlarıyla doğrular.

---

## Neden `vuln-scout`?

Yalnızca prompt'a dayalı yapay zeka incelemeleri sahte satır numarası uydurabilir, karmaşık veri akışı açıklarını kaçırır ve mimari borcu görmezden gelir. Harici kod analiz sunucuları ise Java, Docker ve veritabanı bakımı gerektirir. **`vuln-scout` v4.0.0** yalnızca Python 3.8+ standart kütüphanesiyle şu yetenekleri tek pakette sunar:

- **Sıfır Halüsinasyon (`validate_and_export.py`)**: Her aktif bulgu gerçek disk dosyası ve satır sayısı ile doğrulanır; yanlış pozitif elemesi sonrası `--sync-summary` ile tüm metrikler otomatik eşitlenir.
- **Varsayılan Olarak Salt-Okunur Güvenlik**: Siz açıkça onay vermeden tek bir kaynak dosyası bile değiştirilmez veya silinmez.
- **4 Kapılı Yanlış Pozitif Eleme (`fp-check`)**: Gerçek güvenlik/kararlılık hatalarını yanlış alarmlardan (`RegExp.exec()`, parametreli Prisma ``$executeRaw`...` `` şablonları, Docker Compose `${VAR}` değişkenleri, framework giriş dosyaları) ayırır.
- **Kurumsal ve İnternetsiz HTML Yönetici Panosu**: Sıfır harici CDN bağımlılığıyla Koyu/Açık tema geçişi, sıralanabilir bulgu tablosu, tek tık konum kopyalama, CSV dışa aktarım ve PDF yazdırma desteği sunar.
- **Mühendislik Disiplini**: `superpowers`, `andrej-karpathy-skills`, `anthropics/skills`, `everything-claude-code` ve `coderabbitai/skills` ilkeleriyle uyumlu çalışır; taze komut çıktısı görülmeden test veya derleme geçti iddiasında bulunmaz.

---

## Mimari ve Görsel Özet

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/pipeline-architecture.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/pipeline-architecture-light.svg" />
  <img alt="6 Aşamalı Denetim Hattı" src="assets/pipeline-architecture.svg" />
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/dashboard-preview.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/dashboard-preview-light.svg" />
  <img alt="Kurumsal Yönetici HTML Pano Önizlemesi" src="assets/dashboard-preview.svg" />
</picture>

---

## Karşılaştırma Matrisi

| Özellik | `vuln-scout` v4.0.0 | Yalnızca Prompt Skill'leri | Harici Analiz Sunucusu |
| :--- | :---: | :---: | :---: |
| Harici sunucu / Docker / `pip install` gerektirmez | Evet | Evet | Hayır |
| Lineer `O(N)` çok çekirdekli motor (~40k satır/sn) | Evet | Hayır | Evet |
| Değişken içi taint takibi ve sanitizer temizleme | Evet | Kısmi | Evet |
| AI/LLM OWASP LLM01/LLM05 ve Sharp-Edges SAST | Evet | Kısmi | Kısmi |
| Çalışma alanı hijyeni (`.gitignore`, kopya klasör, >20 MB arşiv) | Evet | Hayır | Kısmi |
| Çapraz repo Ölü Kod, Barrel Export & PyPI/npm analizi | Evet | Hayır | Kısmi |
| 12 satırlık CPD kod tekrarı ve bilişsel karmaşıklık | Evet | Hayır | Evet |
| Tarjan SCC döngüsel bağımlılık tespiti (`ARCH-CIRCULAR-DEP`) | Evet | Hayır | Kısmi |
| Saldırı yüzeyi kapsam defteri ve 4 kapılı `fp-check` | Evet | Kısmi | Hayır |
| OASIS SARIF 2.1.0 + İnternetsiz Koyu/Açık HTML Yönetici Panosu | Evet | Hayır | Eklenti ile |
| 3 Katmanlı **"Daha Neler Geliştirilebilir?"** Yol Haritası | Evet | Kısmi | Hayır |

---

## Yüksek Ölçekli Performans Testleri

| Kod Tabanı | Dosya | Kod Satırı | Süre | Öne Çıkan Gözlemler |
| :--- | :---: | :---: | :---: | :--- |
| **Çok Platformlu Kurumsal Monorepo** *(TS/Next.js + Android + Windows)* | **726** | **71.032** | **3.95 sn** | `713 MB` artık/yedek otomatik ayrıştırıldı (`%79.07` -> `%0.36` tekrar), kırık `tsc` script'i, Android cleartext XML ve CSRF/SSRF açıkları yakalandı |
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
/plugin install vuln-scout@vuln-scout-skill
```

### 3. Yöntem — Claude.ai Web & Claude Desktop (Tek Tık ZIP)
1. Bu repodaki [`dist/vuln-scout.zip`](dist/vuln-scout.zip) dosyasını indirin.
2. **Settings / Customize -> Skills -> Upload skill** ekranından yükleyin.
3. Ayarlarda **Code Execution and File Creation** özelliğinin açık olduğundan emin olun.

### 4. Yöntem — Manuel Global Kurulum
[`skills/vuln-scout/`](skills/vuln-scout/) klasörünü `~/.claude/skills/vuln-scout/` (veya proje içi `.claude/skills/vuln-scout/`) dizinine kopyalayın.

---

## Kullanım Örnekleri

- `/vuln-scout` — Tüm repoyu standart kapsamda tarar (varsayılan olarak salt-okunurdur)
- `/vuln-scout src/ --deep` — `src/` klasörünü kapsam defteriyle derinlemesine inceler
- `/vuln-scout --quick` — Hızlı tarama, testler, kritik açıklar ve en yüksek getirili 5 hızlı kazanım
- `/vuln-scout --report --sarif` — `VULN_SCOUT_REPORT.md`, `VULN_SCOUT_DASHBOARD.html` ve `VULN_SCOUT.sarif` üretir
- `/vuln-scout --fix` — Önce raporu sunar; yalnızca siz onayladıktan sonra güvenli düzeltmeleri uygular ve testleri tekrar çalıştırır

Doğal Türkçe komutlarla da çalışır:
> *"Bu projeyi SonarQube gibi tara; testleri, açıkları, gereksiz kodları ve daha neler geliştirilebileceğini çıkar."*

---

## Bağımsız CLI, SARIF ve CI Entegrasyonu

```bash
# 1. Deterministik tarama, çalışma alanı hijyeni ve saldırı yüzeyi defteri
python skills/vuln-scout/scripts/vuln_scout_scanner.py . \
  --json-out audit.json \
  --md-out VULN_SCOUT_RAW.md

# 2. Dosya:satır doğrulaması, özet eşitleme ve OASIS SARIF 2.1.0 çıktısı
python skills/vuln-scout/scripts/validate_and_export.py \
  --input audit.json \
  --repo-root . \
  --sync-summary \
  --sarif-out VULN_SCOUT.sarif

# 3. İnternetsiz, kurumsal Koyu/Açık temalı interaktif HTML yönetici panosu
python skills/vuln-scout/scripts/generate_dashboard.py \
  --input audit.json \
  --output VULN_SCOUT_DASHBOARD.html
```

---

## Mimari

- [SKILL.md](skills/vuln-scout/SKILL.md) — 6 aşamalı denetim rehberi ve mühendislik disiplin kuralları
- [vuln_scout_scanner.py](skills/vuln-scout/scripts/vuln_scout_scanner.py) — Lineer `O(N)` çok çekirdekli tarayıcı ve SQALE motoru
- [scanner_hygiene.py](skills/vuln-scout/scripts/scanner_hygiene.py) — `.gitignore` ayıklama, Git-dışı gizli anahtar koruması, iç içe kopya klasör ve arşiv kontrolü
- [scanner_multilang.py](skills/vuln-scout/scripts/scanner_multilang.py) — Çok dilli & Android XML SAST, gizli anahtar ve JS/TS taint motoru
- [scanner_python_ast.py](skills/vuln-scout/scripts/scanner_python_ast.py) — Python AST bilişsel karmaşıklık ve sanitizer temizlemeli taint analizi
- [scanner_graph_cpd.py](skills/vuln-scout/scripts/scanner_graph_cpd.py) — Tarjan SCC döngüsel bağımlılık, barrel-farkındalıklı ölü kod, `package.json` `tsc` kontrolü ve CPD
- [validate_and_export.py](skills/vuln-scout/scripts/validate_and_export.py) — Disk doğrulama, `--sync-summary` ve OASIS SARIF 2.1.0 çıktısı
- [generate_dashboard.py](skills/vuln-scout/scripts/generate_dashboard.py), [dashboard_template.py](skills/vuln-scout/scripts/dashboard_template.py), [dashboard_styles.py](skills/vuln-scout/scripts/dashboard_styles.py) & [dashboard_script.py](skills/vuln-scout/scripts/dashboard_script.py) — Kurumsal Koyu/Açık temalı interaktif HTML pano üreticisi

---

## Kendi Kendini Test Etme (12 Senaryolu QA Paketi)

```bash
python -B tests/run_qa_suite.py
```

---

| Dokümantasyon | Yönetişim | Sürüm & Güvenlik | Ekosistem |
| :--- | :--- | :--- | :--- |
| [English README](README.md) | [Katkı Rehberi](CONTRIBUTING.md) | [Güvenlik Politikası](SECURITY.md) | [Ürün Sitesi](https://emirhanoks.github.io/vuln-scout-skill/) |
| [Türkçe README](README.tr.md) | [PR Şablonu](.github/PULL_REQUEST_TEMPLATE.md) | [Değişiklik Günlüğü](CHANGELOG.md) | [Skill Rehberi](skills/vuln-scout/SKILL.md) |
| [MIT Lisansı](LICENSE) | [Code Owners](.github/CODEOWNERS) | [QA & Self-Audit CI](.github/workflows/ci.yml) | [Eklenti Bildirimi](.claude-plugin/plugin.json) |
