# What Vuln Scout finds in OWASP Juice Shop, and what it misses

[OWASP Juice Shop](https://github.com/juice-shop/juice-shop) is a deliberately vulnerable web shop. Its maintainers mark the exact vulnerable lines in the source with `vuln-code-snippet vuln-line <challenge>` comments, which gives an answer key that nobody tuned for this tool. This page measures Vuln Scout's **deterministic scanner** against that key.

The scanner is only the first stage of the skill. In a real audit the agent then reads the high-risk code, challenges every serious lead, and looks for authorization and logic flaws that a pattern cannot see. This benchmark measures the first stage alone, so it is a floor, not the full result.

## Setup

| | |
| :--- | :--- |
| Target | juice-shop `main` at commit `bbcf269` (2026-11-28), 1,201 files, about 195k lines of code |
| Answer key | 35 marked lines covering 33 challenges in application code (`data/static/codefixes/` excluded, since those are alternative fix snippets) |
| Match rule | A security finding in the same file within 2 lines of a marked line |
| Reproduce | `python tools/bench_juice_shop.py /path/to/juice-shop` |

## Recall: marked vulnerabilities found by the scanner

| Version | Found | Share |
| :--- | ---: | ---: |
| v4.2.0 | 5 of 33 | 15% |
| v4.3.0 | 14 of 33 | 42% |

Measuring v4.2.0 showed concrete gaps. Version 4.3.0 adds rules for each one, with regression tests:

| Challenge(s) | Code | Rule |
| :--- | :--- | :--- |
| localXss, xssBonus, restfulXss | `sanitizer.bypassSecurityTrustHtml(queryParam)` | `SEC-XSS-SINK` (Angular sanitizer bypass) |
| directoryListing, accessLogDisclosure | `serveIndex('ftp', …)` | `SEC-DIR-LISTING` |
| resetPasswordMorty | `headers['X-Forwarded-For'] ?? ip` as the rate-limit key | `SEC-FORWARDED-FOR-TRUST` |
| redirect | `url.includes(allowedUrl)` as an allowlist | `SEC-URL-PREFIX-BYPASS` |
| noSqlReviews, forgedReview | `collection.update({ _id: req.body.id }, …)` | `SEC-NOSQLI` (operator injection) |

Already found before: SQL injection in `routes/login.ts` (loginAdmin, loginBender, loginJim) and `routes/search.ts` (unionSqlInjection, dbSchema).

### What the scanner still misses, and why

| Kind | Challenges | Why a pattern cannot catch it |
| :--- | :--- | :--- |
| Broken access control and business logic | adminSection, scoreBoard, web3Sandbox, tokenSale, changeProduct, registerAdmin, exposedMetrics, passkeyCredentialOverwrite, passkeySignature | The code is syntactically ordinary; the flaw is a missing check or a wrong assumption. This is what Stage 3 of the skill (agent review of high-risk units) is for. |
| Weak security questions | resetPasswordJim, Bender, Bjoern, BjoernOwasp, Uvogin | The data is a list of questions in YAML; judging that a question is guessable needs context. |
| LLM tool abuse | chatbotPromptInjection, chatbotGreedyInjection | A tool schema with a "maximum 10" in its description, not code that interpolates user input. |
| Outdated dependency in a container | vulnerableDockerImage | Needs a CVE database. Stage 2 of the skill runs `npm audit` / `pip-audit` for this. |
| Crypto-currency redirect allowlist | redirectCryptoCurrency | Hard-coded URLs that are only dangerous together with the `includes()` check already reported for `redirect`. |
| Weak password hashing at the call site | weakPassword | The scanner reports MD5 where it is defined (`lib/insecurity.ts:41`), not at the line that calls it. |

## Precision: are the scanner's findings real?

In application code (tests and fix snippets excluded) v4.3.0 reports 53 security findings. Each one was read and classified by hand:

| Class | Count | Examples |
| :--- | ---: | :--- |
| Matches a marked Juice Shop vulnerability | 9 | SQL injection in login and search, Angular XSS, NoSQL operator injection |
| Real risk, not marked | 30 | JWT signing key and Terraform private keys committed, 10 plaintext seed passwords, stored XSS in admin and about pages, `$where` NoSQL injection (3), `eval` of user input, SSRF in profile image upload, unverified `jwt.decode`, MD5 password hashing |
| Not exploitable in context | 14 | `yaml.load` on trusted repo files (js-yaml 3.x makes it a code-exec API, but the input is not attacker controlled), `eval` of a server-generated captcha sum, sanitizer bypass on static hint text, MD5 used as a file checksum, a `pull_request_target` workflow that never checks out pull request code |

That is **39 of 53 (74%) worth acting on** before any agent triage. The 14 in the last row are the kind of lead the skill's 4-gate refuter is designed to reject, because their input is not attacker controlled.

## False positives fixed along the way

Running v4.2.0 on Juice Shop and four other real projects also surfaced noise that v4.3.0 removes:

- A public Ethereum address in `faucet.component.ts` reported as a high-entropy secret.
- `new Function('specifier', 'return import(specifier)')`, which only takes string literals, reported as code execution.
- `yaml.load` reported as code execution in projects on js-yaml 4, where `load` is safe by default. It is still reported for js-yaml 3, as in Juice Shop.
- Sequelize `findOne({ where: { … req.body … } })` and route parameters (`req.params`, always strings) are not treated as NoSQL operator injection.

## Reading these numbers

- 42% recall from the deterministic stage is a floor. Most of the rest are authorization and logic flaws, which no pattern-based scanner finds and which the skill leaves to the agent.
- The numbers come from a single, deliberately vulnerable project. Real codebases have fewer, subtler issues, and the precision of any scanner varies with code style.
- The answer key, the match rule and the script are all in this repository. If you get different numbers, please open an issue.
