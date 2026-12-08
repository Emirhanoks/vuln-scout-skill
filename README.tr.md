<div align="center">

# 🛡️ `sonar-audit` — Tam Kapsamlı Kod Kalitesi, Güvenlik ve SARIF Skill'i

**[English (README.md)](README.md)** | **Türkçe**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![QA & Self-Audit CI](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml)
[![Python 3.8+ Zero-Deps](https://img.shields.io/badge/Python-3.8%2B%20Zero--Deps-10b981.svg)](#kurulum)
[![OASIS SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-f59e0b.svg)](#ba%C4%9F%C4%B1ms%C4%B1z-cli-ve-sarif-%C3%A7%C4%B1kt%C4%B1s%C4%B1)
[![Claude Code & Claude.ai](https://img.shields.io/badge/Claude-Code%20%7C%20Desktop%20%7C%20Web-7c3aed.svg)](#kurulum)

*Harici SonarQube sunucusu veya `pip install` gerektirmeden tekil modüllerden 3.000+ dosyalık dev monorepolara kadar lineer `O(N)` hızda çalışan; değişken içi taint takibi, Tarjan döngüsel bağımlılık analizi, ölü kod/barrel grafiği, AI/LLM güvenlik denetimi, OASIS SARIF 2.1.0 çıktısı, sayfalamalı HTML yönetici panosu ve **"Daha Neler Geliştirilebilir?"** yol haritası sunan denetim skill'i.*

</div>

---

## Neden `sonar-audit`?

Mevcut AI inceleme skill'lerinin çoğu ya yalnızca prompt talimatlarından oluşur (yanlış satır numarası ve sahte alarm üretir) ya da sadece siber güvenliğe odaklanıp ölü kodları, kopya kod bloklarını ve mimari borcu görmezden gelir. **`sonar-audit` v3.1.0**, kurumsal denetim araçlarının en güçlü yanlarını tek pakette birleştirir:

1. **Lineer `O(N)` Çok Çekirdekli Statik Analiz Motoru (`sonar_scanner.py`)**: ~40.000 satır/sn hızında bellek dostu tarama, otomatik çalışma alanı hijyeni (`.gitignore` dışı bırakma ve Git dışı projelerde gizli anahtar klasörlerini koruma, iç içe yedek/kopya repo ve büyük arşiv tespiti), Python AST bilişsel karmaşıklık ve sanitizer temizlemeli (`int()`, `shlex.quote()`, `DOMPurify.sanitize()`) değişken içi taint takibi, çok dilli & Android XML SAST, Shannon entropi gizli anahtar tarayıcısı, barrel farkındalıklı ölü kod grafiği, Tarjan SCC döngüsel bağımlılık tespiti (`ARCH-CIRCULAR-DEP`), 12 satırlık CPD kopya kod analizi, Git churn risk odakları ve SQALE teknik borç hesabı.
2. **Saldırı Yüzeyi ve Kapsam Defteri (`scanner_surface.py`)**: API route'larını, auth/ödeme noktalarını, AI/LLM uçlarını ve Docker/CI dosyalarını `HIGH` / `MEDIUM` / `LOW` birimlere ayırarak hiçbir modülün atlanmamasını sağlar.
3. **AI/LLM ve Sharp-Edges Koruması**: OWASP LLM01/LLM05 açıklarını (sistem prompt enjeksiyonu, LLM çıktısının `eval`/`exec`/SQL'e verilmesi) ve sessizce fail-open kalan varsayılanları (`process.env.JWT_SECRET || "dev"`, `os.getenv("SECRET", "fallback")`, mass assignment, open redirect) yakalar.
4. **4 Kapılı Yanlış Pozitif Eleme (`fp-check`) & SARIF 2.1.0 (`validate_and_export.py`)**: Her `CRITICAL`/`BLOCKER` bulguyu 4 kapıdan geçirip `confirmed` / `needs_verification` / `rejected_fp` olarak etiketler, her `dosya:satır` iddiasını diskte doğrular ve GitHub Code Scanning / SonarQube uyumlu SARIF 2.1.0 çıktısı üretir.
5. **İnteraktif HTML Yönetici Panosu (`generate_dashboard.py`)**: İnternet bağlantısına ihtiyaç duymayan, filtrelemeli ve `Ctrl+P` PDF çıktısına uygun **SonarQube tarzı `SONAR_AUDIT_DASHBOARD.html`** oluşturur.

---

## Yüksek Ölçekli Performans Testleri (Gerçek Açık Kaynak & Monorepo)

| Kod Tabanı | Dosya | Kod Satırı | Süre | Öne Çıkan Gözlemler |
| :--- | :---: | :---: | :---: | :--- |
| **Sentetik Kurumsal Monorepo** *(TS + Python)* | **2.001** | **195.342** | **4.93 sn** | ~40k satır/sn, Tarjan döngüsü, taint ve barrel koruması doğrulandı |
| **[fastapi/fastapi](https://github.com/fastapi/fastapi)** | **3.101** | **290.389** | **7.34 sn** | Sıfır `CI-GHA-INJECTION` yanlış alarmı, tam AST + CPD + döngü haritası |
| **[pallets/flask](https://github.com/pallets/flask)** | **231** | **27.184** | **0.66 sn** | `flask/__init__.py <-> app.py` döngüsü ve karmaşıklık odakları yakalandı |
| **[expressjs/express](https://github.com/expressjs/express)** | **216** | **20.666** | **0.36 sn** | `PASSED` Quality Gate (`A/A/A/A`), sıfır sahte pozitif |

---

## 6 Aşamalı Denetim Hattı

```mermaid
flowchart LR
    S1["1. Deterministik Tarama & Kapsam Defteri"] --> S2["2. Testler, Linter & Bağımlılık CVE Taraması"]
    S2 --> S3["3. Semantik AuthZ, AI/LLM & 4 Kapılı Doğrulama"]
    S3 --> S4["4. Ölü Kod & Framework Muafiyet Kontrolü"]
    S4 --> S5["5. 3 Katmanlı Geliştirme Yol Haritası"]
    S5 --> S6["6. Quality Gate, SARIF 2.1.0 & HTML Pano"]
```

---

## Kurulum

### 1. Yöntem — Skills CLI (Claude Code, Cursor, Codex)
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
2. **Settings / Customize → Skills → Upload skill** ekranından yükleyin.
3. Ayarlarda **Code Execution and File Creation** özelliğinin açık olduğundan emin olun.

### 4. Yöntem — Manuel Global Kurulum
[`skills/sonar-audit/`](skills/sonar-audit/) klasörünü `~/.claude/skills/sonar-audit/` (veya proje içi `.claude/skills/sonar-audit/`) dizinine kopyalayın.

---

## Kullanım Örnekleri

- `/sonar-audit` — Tüm repoyu standart kapsamda tarar (varsayılan olarak salt okunurdur)
- `/sonar-audit src/ --deep` — `src/` klasörünü kapsam defteriyle derinlemesine inceler
- `/sonar-audit --quick` — Hızlı tarama, testler, kritik açıklar ve en yüksek getirili 5 iyileştirme
- `/sonar-audit --report --sarif` — `SONAR_AUDIT_REPORT.md`, `SONAR_AUDIT_DASHBOARD.html` ve `SONAR_AUDIT.sarif` üretir
- `/sonar-audit --fix` — Önce raporu sunar; yalnızca siz onayladıktan sonra güvenli düzeltmeleri uygulayıp testleri tekrar çalıştırır

Doğal Türkçe komutlarla da çalışır:
> *"Bu projeyi SonarQube gibi tara; açıkları, gereksiz kodları ve daha neler geliştirilebileceğini çıkar."*

---

## Bağımsız CLI ve SARIF Çıktısı

Skill'i Claude dışında doğrudan terminal veya CI/CD hattınızda da çalıştırabilirsiniz:

```bash
# 1. Deterministik tarama ve saldırı yüzeyi defteri
python skills/sonar-audit/scripts/sonar_scanner.py . \
  --json-out audit.json \
  --md-out SONAR_AUDIT_RAW.md

# 2. Dosya:satır doğrulaması ve OASIS SARIF 2.1.0 çıktısı
python skills/sonar-audit/scripts/validate_and_export.py \
  --input audit.json \
  --repo-root . \
  --sarif-out SONAR_AUDIT.sarif

# 3. İnteraktif HTML yönetici panosu üretimi
python skills/sonar-audit/scripts/generate_dashboard.py \
  --input audit.json \
  --output SONAR_AUDIT_DASHBOARD.html
```

---

## Kendi Kendini Test Etme (11 Senaryolu QA Paketi)

```bash
python -B tests/run_qa_suite.py
```

---

## Lisans

[MIT Lisansı](LICENSE) altında yayınlanmıştır.
