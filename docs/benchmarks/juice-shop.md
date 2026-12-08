# What Vuln Scout finds in OWASP Juice Shop, and what it misses

[OWASP Juice Shop](https://github.com/juice-shop/juice-shop) is a deliberately vulnerable web shop. Its maintainers mark the exact vulnerable lines in the source with `vuln-code-snippet vuln-line <challenge>` comments, which gives an answer key that nobody tuned for this tool. This page measures Vuln Scout's **deterministic scanner** (Stage 1 alone), which anyone can reproduce with the script below, and reports three runs of the **full 6-stage skill pipeline** on a copy with the markers stripped. The agent-run numbers have real limits, listed under [Limits of the agent-run numbers](#limits-of-the-agent-run-numbers); read them as an upper bound.

## Setup

| | |
| :--- | :--- |
| Target | juice-shop `main` at commit `bbcf269` (2026-11-28), 1,201 files, about 195k lines of code |
| Answer key | 35 marked lines covering 33 challenges in application code (`data/static/codefixes/` excluded); precision labels stored in [`juice-shop-labels.json`](juice-shop-labels.json) |
| Match rule | Deterministic scan: security finding within 2 lines (`WINDOW=2`). Full skill pipeline: within 15 lines (`WINDOW=15`, `rejected_fp` excluded) |
| Reproduce | `python -B tools/bench_juice_shop.py /path/to/juice-shop` |

## Recall: marked vulnerabilities found

| Mode & Version | Found | Share | Confirmed Precision | Notes |
| :--- | ---: | ---: | ---: | :--- |
| Deterministic scan (`v4.2.0`) | 5 of 33 | 15.2% | — | Initial SQLi baseline |
| Deterministic scan (`v4.3.0`) | 14 of 33 | 42.4% | 74.5% (38/51) | Added Angular XSS, serveIndex, X-Forwarded-For, `.includes()` bypass, NoSQLi |
| Deterministic scan (`v4.4.0`) | **16 of 33** | **48.5%** | **93.8% (45/48)** high-confidence; 80.7% (46/57) of all active leads | Added cross-file `SEC-WEAK-PASSWORD-HASH` (`weakPassword`) & `INFRA-DOCKER-EOL-IMAGE` (`vulnerableDockerImage`); fixed false alarms & downgraded local-file sinks |
| Full 6-stage skill pipeline (3 agent runs, `v4.4.0`, see limits) | 23.3 of 33 *(23–24)* | 70.7% | 98.5% *(66/67, 70/71, 66/67)* | Marker-stripped blind copy (`--prepare-blind`); catches broken AuthZ, passkey bypass/overwrite, review IDOR, weak KBA & LLM tool limits |

### Full Skill Pipeline: 3 Independent Blind Runs (`juice-shop-agent-runs.json`)

The full 6-stage skill (`SKILL.md` + `references/`) was run three times by separate agents against a copy with the markers stripped (`--prepare-blind`), and their enriched JSON was scored with a 15-line window:

| Blind Run | Challenges Found | Recall | Confirmed App Precision | Rejected FPs | Key Semantic Additions |
| :--- | ---: | ---: | ---: | ---: | :--- |
| Run 1 | 24 / 33 | 72.7% | 98.5% (66/67) | 16 | Commented authZ, passkey overwrite & auth bypass, admin client-only guard, LLM prompt limit, EOL Mongo, KBA |
| Run 2 | 23 / 33 | 69.7% | 98.6% (70/71) | 9 | Commented authZ, passkey overwrite & auth bypass, review IDOR, LLM prompt limit, EOL Mongo, KBA |
| Run 3 | 23 / 33 | 69.7% | 98.5% (66/67) | 65 | Commented authZ, passkey overwrite & auth bypass, review IDOR, LLM prompt limit, EOL Mongo, KBA (also triaged test entropy) |
| **Mean (3 runs)** | **23.3 / 33** | **70.7%** | **98.5%** | — | Summary per run in [`juice-shop-agent-runs.json`](juice-shop-agent-runs.json) |

### Limits of the agent-run numbers

- **Only summaries are published.** The repository holds each run's counts and challenge lists, not the agent transcripts or the enriched JSON they produced, so the runs cannot be re-scored independently yet.
- **Juice Shop is not unseen.** It is one of the best-known vulnerable apps and appears widely in model training data. Stripping the markers does not stop an agent from recognising the project and recalling its challenges.
- **The checklist was tuned on this project.** The Stage 3 checklist added in v4.4.0 (commented-out middleware, passkey checks, guessable security questions, LLM tool limits) was written after studying what v4.3.0 missed here.
- **A wider match window.** Agent findings count within 15 lines of a marker, scanner findings within 2, so the two recall figures are not directly comparable.

Taken together, 70.7% is an upper bound for this project, not an expected result on unfamiliar code. A run on a codebase the checklist was not written against is still needed.

### What the deterministic stage gained in v4.3.0 & v4.4.0

| Challenge(s) | Code | Rule |
| :--- | :--- | :--- |
| localXss, xssBonus, restfulXss | `sanitizer.bypassSecurityTrustHtml(queryParam)` | `SEC-XSS-SINK` (Angular sanitizer bypass) |
| directoryListing, accessLogDisclosure | `serveIndex('ftp', …)` | `SEC-DIR-LISTING` |
| resetPasswordMorty | `headers['X-Forwarded-For'] ?? ip` as the rate-limit key | `SEC-FORWARDED-FOR-TRUST` |
| redirect | `url.includes(allowedUrl)` as an allowlist | `SEC-URL-PREFIX-BYPASS` |
| noSqlReviews, forgedReview | `collection.update({ _id: req.body.id }, …)` | `SEC-NOSQLI` (operator injection) |
| weakPassword (`v4.4.0`) | `security.hash(clearTextPassword)` (`models/user.ts:73`) | `SEC-WEAK-PASSWORD-HASH` (cross-file JS/TS flow) |
| vulnerableDockerImage (`v4.4.0`) | `image: mongo:4.4.29` (`infrastructure/docker-compose.yml:59`) | `INFRA-DOCKER-EOL-IMAGE` |

### What the deterministic stage alone still leaves to Stage 3 (semantic review)

| Kind | Challenges | Why Stage 3 agent review is needed |
| :--- | :--- | :--- |
| Broken access control and business logic | adminSection, scoreBoard, web3Sandbox, tokenSale, changeProduct, registerAdmin, exposedMetrics, passkeyCredentialOverwrite, passkeySignature | Syntactically normal routes where the defect is commented-out middleware (`server.ts:400`), client-only guards, or missing ownership/signature verification. |
| Weak security questions | resetPasswordJim, Bender, Bjoern, BjoernOwasp, Uvogin | Guessable KBA prompts stored in static YAML data. |
| LLM tool abuse | chatbotPromptInjection, chatbotGreedyInjection | Business limits described only in `.describe()` prose rather than enforced in schema/code. |

## Precision: reducing noise from 74% to 93.8% confirmed

In `v4.3.0`, 14 of 53 application security findings were non-exploitable in context (38/51 = 74.5% confirmed, 39/53 = 73.6% overall) and 57 test-file `SEC-HIGH-ENTROPY` findings mixed into test output. In `v4.4.0`:

1. **Outright false-positive fixes**: `.innerHTML === value` comparisons (`helpers.ts:138`), pure static HTML literals (`'<div>&times;</div>'`, `index.ts:142`), and multi-stage `FROM base AS production` aliases (`infrastructure/Dockerfile:14`) are no longer flagged.
2. **Source-constancy downgrade (`Needs Verification`)**: Local-file `yaml.load(fs.readFileSync(...))`, server-generated math `eval()` (`captcha.ts:22`), MD5 release checksums (`scripts/package.mjs:122`), and distroless images (`Dockerfile:23`) drop from `High` confidence to `Needs Verification` automatically.
3. **Test entropy separation**: Test-file `SEC-HIGH-ENTROPY` findings (`57` in Juice Shop) are suppressed by default (tracked in `summary.test_entropy_suppressed`) and opt-in via `--include-test-entropy`.

Result on `v4.4.0` deterministic scan: **45 of 48 (93.8%)** high-confidence application security findings are true positives by the hand labels in [`juice-shop-labels.json`](juice-shop-labels.json). Counting the 9 lower-confidence `Needs Verification` leads as well, **46 of 57 (80.7%)** active leads are true positives.
