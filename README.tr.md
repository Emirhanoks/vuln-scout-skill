<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-banner.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-banner-light.svg" />
  <img alt="Vuln Scout: yapay zeka kodlama ajanları için bağımlılıksız güvenlik ve kod kalitesi denetim skill'i" src="assets/hero-banner.svg" />
</picture>

# Vuln Scout

### Claude Code, Codex, Cursor ve Gemini CLI içinde SonarQube tarzı güvenlik ve kod kalitesi denetimi.

Sunucu yok, Docker yok, `pip install` yok. Her bulgu size gösterilmeden önce gerçek bir `dosya:satır` ile doğrulanır.

[English](README.md) · **Türkçe** · [Ürün sitesi](https://emirhanoks.github.io/vuln-scout-skill/) · [Sürüm notları](CHANGELOG.md)

[![QA & Self-Audit CI](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/Emirhanoks/vuln-scout-skill/actions/workflows/ci.yml)
[![Sürüm](https://img.shields.io/badge/sürüm-v4.4.1-2563eb?style=flat-square)](CHANGELOG.md)
[![Lisans: MIT](https://img.shields.io/badge/lisans-MIT-059669?style=flat-square)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B%20yalnızca%20stdlib-1e293b?style=flat-square)](#nasıl-çalışır)
[![SARIF 2.1.0](https://img.shields.io/badge/çıktı-SARIF%202.1.0-0284c7?style=flat-square)](#cida-kullanım-github-action)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Vuln%20Scout%20Code%20Audit-167a61?style=flat-square&logo=github)](https://github.com/marketplace/actions/vuln-scout-code-audit)
[![Agent Skill](https://img.shields.io/badge/agent%20skill-Claude%20%7C%20Codex%20%7C%20Cursor%20%7C%20Gemini-334155?style=flat-square)](#kurulum)

</div>

---

<p align="center">
  <img src="assets/demo.gif" width="860" alt="Demo: Vuln Scout küçük bir Flask uygulamasını tarıyor, her bulguyu dosya ve satırında doğruluyor ve HTML raporu açıyor" />
  <br />
  <sub>Açıkları bilerek eklenmiş küçük bir Flask uygulamasında gerçek çıktı: tara, her <code>dosya:satır</code>ı doğrula, raporu aç.</sub>
</p>

---

## Hızlı başlangıç

```bash
npx skills add Emirhanoks/vuln-scout-skill
```

Ardından ajanınıza düz bir cümleyle yazın:

```text
Kod tabanını SonarQube gibi tara, açıkları ve gereksiz kodları bul, rapor ver.
```

Ajan paketteki tarayıcıyı çalıştırır, yüksek riskli bölgeleri inceler, yanlış pozitifleri eler ve notlandırılmış bir rapor ile önceliklendirilmiş bir iyileştirme planı döndürür.

> [!IMPORTANT]
> **Varsayılan olarak salt-okunur.** `--fix` vermediğiniz ve raporu gördükten sonra her değişikliği onaylamadığınız sürece Vuln Scout hiçbir dosyayı düzenlemez, silmez veya commit'lemez. Test araçlarının ürettiği önbellekler de denetim sonunda kontrol edilir.

---

## Neden Vuln Scout

| Sorun | Vuln Scout'un yaklaşımı |
| :--- | :--- |
| Yapay zeka incelemeleri satır numarası uydurur, veri akışı açıklarını kaçırır | Adayları deterministik bir Python motoru üretir; [`validate_and_export.py`](skills/vuln-scout/scripts/validate_and_export.py) diskte karşılığı olmayan her bulguyu reddeder |
| SonarQube Java, Docker ve veritabanı ister | Yalnızca Python 3.8+ standart kütüphanesi. Terminalde, IDE ajanında, CI'da veya Claude.ai sandbox'ında çalışır |
| Tarayıcılar ekipleri yanlış pozitife boğar | Her `BLOCKER`/`CRITICAL` aday raporlanmadan önce 4 kapılı çürütme sürecinden geçer (erişilebilirlik, saldırgan kontrolü, sanitizer, kesin konum) |
| Raporlar neyin yanlış olduğunu söyler ama sonra ne yapılacağını söylemez | Her denetim bu koda özel bir yol haritasıyla biter: Hızlı Kazanımlar, Orta Vadeli, Stratejik |

---

## Neleri bulur

| Alan | Örnekler |
| :--- | :--- |
| **Enjeksiyon ve taint** | SQL / NoSQL / komut enjeksiyonu, XSS, path traversal, güvensiz YAML ve pickle, sanitizer temizlemeli fonksiyon içi taint takibi |
| **Kimlik doğrulama, kripto, SSRF** | Doğrulanmayan JWT, kapatılmış TLS, SSRF, açık yönlendirme, forwarded-host güveni, CORS joker karakteri, zayıf hash ve RNG |
| **Sırlar** | Özel anahtarlar, AWS / GitHub / Stripe / Slack / AI sağlayıcı anahtarları, veritabanı URI'leri, yüksek entropili dizeler, varsayılan değere düşen sırlar |
| **Yapay zeka / LLM** | Sistem prompt'una enjeksiyon, model çıktısının `eval`/shell'e gitmesi, OWASP LLM Top 10 |
| **CI, konteyner, mobil** | GitHub Actions script enjeksiyonu ve `pull_request_target`, Docker `latest`/root/`chmod 777`, Android cleartext ve debuggable |
| **Hatalar** | Yutulan istisnalar, çıplak `except`, değişebilir varsayılanlar, tekrarlı sözlük anahtarı, döngü içinde N+1 I/O |
| **Ölü kod ve mimari** | Kullanılmayan export, yetim dosya, kullanılmayan bağımlılık ve import, döngüsel bağımlılık (Tarjan SCC), kopya kod, bilişsel karmaşıklık |

CWE ve OWASP eşlemeli kural kataloğu: [`references/security-sast-matrix.md`](skills/vuln-scout/references/security-sast-matrix.md).

---

## Nasıl çalışır

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/pipeline-architecture.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/pipeline-architecture-light.svg" />
  <img alt="Altı aşamalı denetim hattı" src="assets/pipeline-architecture.svg" />
</picture>

1. **Deterministik tarama.** Çok iş parçacıklı, doğrusal zamanlı tarayıcı tüm giriş noktalarının ve riskli birimlerin kapsam defterini çıkarır; `.gitignore`'a uyar, iç içe klonları ve arşivleri atlar.
2. **Canlı kontroller.** Ajan projenin kendi testlerini, tip denetimini, linter'ını ve bağımlılık denetimini önbellek yazmadan çalıştırır.
3. **Anlamsal inceleme.** Yüksek riskli birimler ajan tarafından yetkilendirme boşlukları, yarış durumları ve regex'in göremeyeceği mantık hataları için okunur; her ciddi aday çürütme sürecinden geçer.
4. **Ölü kod doğrulaması.** Adaylar framework giriş noktalarına, barrel ve uyumluluk (compat) modüllerine karşı kontrol edilir.
5. **Yol haritası.** İyileştirmeler gerçek dosyalara bağlanır ve etki/efor oranına göre sıralanır.
6. **Doğrulanmış teslim.** Bulgular diskte yeniden doğrulanır, notlar yeniden hesaplanır; Markdown, SARIF 2.1.0 ve çevrimdışı HTML pano olarak dışa aktarılır.

---

## Rapor

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/dashboard-preview.png" />
  <source media="(prefers-color-scheme: light)" srcset="assets/dashboard-preview-light.png" />
  <img alt="Kalite kapısı, A-E notları ve doğrulanmış bulgular tablosu içeren HTML pano" src="assets/dashboard-preview.png" />
</picture>

Tek ve bağımsız bir HTML dosyası: kalite kapısı, güvenlik / güvenilirlik / bakım / temizlik için A–E notları, aranabilir ve sıralanabilir bulgular, CSV dışa aktarma, koyu ve açık tema, PDF'e uygun baskı stili. Hiç ağ isteği yapmaz; kapalı ağlarda paylaşılabilir.

---

## Kurulum

| Ortam | Komut |
| :--- | :--- |
| **Tüm ajanlar** (Claude Code, Codex, Cursor, Gemini CLI, Antigravity) | `npx skills add Emirhanoks/vuln-scout-skill` |
| **GitHub Actions** | `uses: Emirhanoks/vuln-scout-skill@v4`, [GitHub Marketplace](https://github.com/marketplace/actions/vuln-scout-code-audit)'te listeli (bkz. [CI](#cida-kullanım-github-action)) |
| **Claude Code eklenti pazarı** | `/plugin marketplace add Emirhanoks/vuln-scout-skill` ardından `/plugin install vuln-scout@vuln-scout-skill` |
| **Claude.ai ve Claude Desktop** | [`dist/vuln-scout.zip`](dist/vuln-scout.zip) dosyasını indirip *Ayarlar → Yetenekler → Skills* altından yükleyin ve kod çalıştırmayı açın |
| **Elle** | [`skills/vuln-scout/`](skills/vuln-scout/) klasörünü `~/.claude/skills/vuln-scout/` (veya paylaşılan repoda `.claude/skills/`) altına kopyalayın |

### Komutlar

| Komut | Davranış |
| :--- | :--- |
| `/vuln-scout` | Mevcut reponun tam, salt-okunur denetimi |
| `/vuln-scout src/ --deep` | `src/` için kapsamlı inceleme, repo genelindeki ölü kod referansları korunur |
| `/vuln-scout --quick` | Hızlı tarama, testler, `BLOCKER`/`CRITICAL` ayıklama ve ilk beş hızlı kazanım |
| `/vuln-scout --quick --git-base origin/main` | Aynısı, yalnızca daldaki değişen dosyalar için |
| `/vuln-scout --report --sarif` | `VULN_SCOUT_REPORT.md`, `VULN_SCOUT_DASHBOARD.html` ve `VULN_SCOUT.sarif` üretir |
| `/vuln-scout --fix` | Önce raporlar, yalnızca onayladığınız düzeltmeleri uygular, sonra testleri ve tarayıcıyı yeniden çalıştırır |

---

## CI'da kullanım (GitHub Action)

Herhangi bir iş akışına tek adım ekleyin. GitHub sunucularındaki hazır Python dışında hiçbir kurulum gerekmez.

```yaml
name: Vuln Scout
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Emirhanoks/vuln-scout-skill@v4
        with:
          fail-on: critical   # gate | blocker | critical | major | none
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: vuln-scout.sarif
```

Bulgular reponun Security sekmesinde ve pull request'lerde satır notu olarak görünür; iş özeti kalite kapısını gösterir.

| Girdi | Varsayılan | Amaç |
| :--- | :--- | :--- |
| `path` | `.` | Taranacak klasör |
| `fail-on` | `gate` | Kalite kapısı başarısız olunca ya da herhangi bir `blocker` / `critical` / `major` bulguda adımı başarısız say; `none` hiç başarısız saymaz |
| `exclude` | | Atlanacak glob kalıpları, örn. `vendor/**,generated/**` |
| `git-base` | | Yalnızca bir referansa göre değişen dosyalar, örn. pull request için `origin/main` |
| `sarif-file` | `vuln-scout.sarif` | SARIF 2.1.0 çıktısı |
| `dashboard-file` | | Çevrimdışı HTML panoyu da yaz |
| `report-file` | | Panoyla birebir uyumlu deterministik Markdown raporu da yaz |
| `osv-scan` | `false` | Tam sabitlenmiş bağımlılık sürümlerini (önce kilit dosyası) `api.osv.dev`'e gönderip bilinen açıkları raporla (`--osv`). Tarayıcının yaptığı tek ağ çağrısı; yalnızca açıkken |
| `deep-ast` | `false` | Ek TypeScript AST taint geçişi (`--deep-ast`). Global `typescript` kurulumunu (`npm i -g typescript`) ya da `VULN_SCOUT_TYPESCRIPT` yolunu kullanır; taranan reponun `node_modules` klasörünü asla kullanmaz |
| `comment-pr` | `false` | Pull request'e tek bir özet yorum ekle veya güncelle. `permissions: pull-requests: write` gerektirir |
| `github-token` | | `comment-pr: true` iken yorum göndermek için kullanılan token |

Çıktılar: `quality-gate`, `total-findings`, `blocker`, `critical`, `sarif-file`.

<details>
<summary><strong>CLI'ı doğrudan çalıştırın</strong></summary>

```bash
# Tarama (JSON + Markdown)
python skills/vuln-scout/scripts/vuln_scout_scanner.py <yol> \
  --json-out audit.json --md-out VULN_SCOUT_RAW.md \
  [--git-base origin/main]          # yalnızca bir referansa göre değişen dosyalar
  [--baseline onceki_audit.json]    # yeni ve kapanan bulguları raporlar
  [--osv] [--deep-ast] [--include-test-entropy] \
  [--exclude "vendor/**,generated/**"] [--no-gitignore] [--include-clutter]

# Her dosya:satır'ı doğrula, notları yeniden hesapla, SARIF üret
python skills/vuln-scout/scripts/validate_and_export.py \
  --input audit.json --repo-root <yol> --sync-summary --sarif-out VULN_SCOUT.sarif

# Deterministik Markdown raporu ve çevrimdışı HTML pano (aynı eşitlenmiş JSON'dan)
python skills/vuln-scout/scripts/generate_report.py \
  --input audit.json --output VULN_SCOUT_REPORT.md
python skills/vuln-scout/scripts/generate_dashboard.py \
  --input audit.json --output VULN_SCOUT_DASHBOARD.html
```

</details>

---

## Performans

Python 3.13, yalnızca standart kütüphane, yalnızca deterministik aşama (ajan incelemesinden önce). Juice Shop satırı, bakımcıların kaynak kodda işaretlediği açıklı satırlara göre puanlandı; [neyi bulup neyi kaçırdığını okuyun](docs/benchmarks/juice-shop.md).

| Kod tabanı | Dosya | Kod satırı | Süre | Not |
| :--- | ---: | ---: | ---: | :--- |
| [fastapi/fastapi](https://github.com/fastapi/fastapi) | 3.101 | 290.389 | 7,3 sn | Tam AST, kopya kod ve bağımlılık döngüsü haritası |
| Sentetik TS + Python monorepo | 2.001 | 195.342 | 4,9 sn | ~40 bin satır/sn, taint, döngüler, barrel koruması |
| Özel TS / Android / Windows monorepo | 726 | 71.032 | 4,0 sn | 713 MB gereksiz içerik otomatik atlandı |
| [pallets/flask](https://github.com/pallets/flask) 3.0.3 | 223 | 25.051 | 0,6 sn | v4.0.0'a göre %21 daha az aday (kütüphane yanlış pozitif düzeltmeleri) |
| [psf/requests](https://github.com/psf/requests) 2.32.3 | 84 | 10.843 | 0,3 sn | v4.0.0'a göre %32 daha az aday; test TLS sertifikaları artık kritik sayılmıyor |
| [expressjs/express](https://github.com/expressjs/express) | 216 | 20.666 | 0,4 sn | Kalite kapısı geçti |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) *(yalnızca tarayıcı)* | 1.201 | 194.526 | 4,4 sn | Bakımcıların işaretlediği 33 açığın **16'sı** bulundu; yüksek güvenli 48 adayın 45'i (tüm 57 adayın 46'sı) gerçek ([yazı](docs/benchmarks/juice-shop.md)) |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) *(tam skill, 3 ajan koşusu)* | 1.201 | 194.526 | — | 33 açığın 23–24'ü bulundu. Bu bir üst sınır: Juice Shop modellerin iyi tanıdığı bir proje ve ajan kontrol listesi bu proje üzerinde ayarlandı ([sınırlar, İngilizce](docs/benchmarks/juice-shop.md#limits-of-the-agent-run-numbers)) |

### Diğer diller

JavaScript, Python, Java, PHP ve Go kuralları; NodeGoat (5/5), PyGoat (7/8), WebGoat (10/10), DVWA (7/7) ve GoVWA (6/6) içinden elle seçilmiş açıklı satırlarda tetikleniyor ve bu, [haftalık bir iş akışıyla](.github/workflows/benchmark-regression.yml) kontrol ediliyor. Bu örnekler kurallar yazılırken seçildi; kuralların çalıştığını gösterir, ne kadarını kapsadığını değil. DVWA'nın 19 modülünün tamamına seçim yapılmadan bakıldığında, tarayıcı 5 modülde asıl açığı buluyor, 11 modülde ise en az bir aday üretiyor ([ayrıntılar, İngilizce](docs/benchmarks/multilang.md)).

--- | :--- | ---: | ---: | ---: |
| TypeScript | [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) *(deterministik / tam skill)* | 16 / 23,3 | 33 | %48,5 / %70,7 |
| JavaScript | [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | 5 | 5 | %100,0 |
| Python | [PyGoat](https://github.com/adeyosemanputra/pygoat) | 7 | 8 | %87,5 |
| Java | [OWASP WebGoat](https://github.com/WebGoat/WebGoat) | 10 | 10 | %100,0 |
| PHP | [DVWA](https://github.com/digininja/DVWA) | 7 | 7 | %100,0 |
| Go | [GoVWA](https://github.com/0c34/govwa) | 6 | 6 | %100,0 |

---

## Diğer yaklaşımlarla karşılaştırma

| | Vuln Scout | Yalnızca prompt tabanlı skill'ler | SonarQube / barındırılan SAST |
| :--- | :---: | :---: | :---: |
| Sunucu, Docker veya paket kurulumu gerekmez | Evet | Evet | Hayır |
| Deterministik, tekrarlanabilir sonuç | Evet | Hayır | Evet |
| Gerçek `dosya:satır` ile doğrulanmış bulgular | Evet | Hayır | Evet |
| Yetkilendirme ve mantık hatalarının ajan tarafından incelenmesi | Evet | Kısmen | Hayır |
| Raporlamadan önce yanlış pozitif çürütme | Evet | Kısmen | Hayır |
| Ölü kod, kullanılmayan bağımlılık ve döngüsel bağımlılık | Evet | Hayır | Kısmen |
| GitHub Code Scanning için SARIF 2.1.0 | Evet | Hayır | Eklentiyle |
| Önceliklendirilmiş iyileştirme yol haritası | Evet | Kısmen | Hayır |

---

## Sık sorulan sorular

<details>
<summary><strong>SonarQube alternatifi mi?</strong></summary>

Sunucu çalıştırmadan SonarQube tarzı notlar, kalite kapısı ve ölü kod tespiti isteyen ekipler için evet. SonarQube'un geçmiş takibinin ve kurum panolarının yerini tutmaz; yapay zeka destekli geliştirme akışı içinde ve SARIF ile CI'da hızlı, doğrulanmış denetime odaklanır.
</details>

<details>
<summary><strong>Kodum bir yere gönderiliyor mu?</strong></summary>

Telemetri yok; varsayılan olarak ağ çağrısı da yok, tarayıcı tamamen çevrimdışı çalışır. İsteğe bağlı iki özellik ağa çıkar: `--osv` paket adlarını ve sürümlerini (asla kodu) api.osv.dev'e gönderir, Action'daki `comment-pr` ise kendi pull request'inize bir özet yazar. Ajanınız kodu zaten normalde gördüğü kadar görür. Ayrıntılar: [SECURITY.md](SECURITY.md).
</details>

<details>
<summary><strong>Hangi diller destekleniyor?</strong></summary>

Python için derin AST analizi; JavaScript ve TypeScript için taint ve kalıp analizi; Go, Java, C#, PHP, Ruby, Kotlin ve Rust için güvenlik ve yapı kuralları; ayrıca Dockerfile, GitHub Actions ve Android XML.
</details>

<details>
<summary><strong>Yanlış pozitifleri nasıl azaltırım?</strong></summary>

Deterministik aşama *aday* üretir. Ajan her ciddi adayı `confirmed`, `needs_verification` veya `rejected_fp` olarak sınıflandırır, `--sync-summary` notları kalan bulgulara göre yeniden hesaplar. Üretilmiş kod için `--exclude`, yalnızca yeni bulgular için `--baseline` kullanın.
</details>

---

## Katkı

Pull request açmadan önce QA paketini çalıştırın. Paket repoyu kendisiyle tarar ve tek bir bulguda bile başarısız olur; `dist/vuln-scout.zip` güncel değilse de başarısız olur.

```bash
python -B tests/run_qa_suite.py
python tools/build_dist.py   # skills/vuln-scout/ altında bir şey değiştirdiyseniz
```

Ayrıntılar: [CONTRIBUTING.md](CONTRIBUTING.md) ve [SECURITY.md](SECURITY.md). [MIT Lisansı](LICENSE) ile yayınlanmıştır.

<div align="center">

Vuln Scout size bir inceleme turu kazandırdıysa, yıldız vermek başka geliştiricilerin de bulmasına yardımcı olur.

</div>
