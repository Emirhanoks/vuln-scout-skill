# Multi-language benchmark

This page checks the deterministic scanner on six deliberately vulnerable applications, one per language. It answers a narrow question: **do the language rules fire on known vulnerable lines?** It does not measure how much of each application's vulnerabilities the scanner finds. For that, see the independent DVWA module check below and the [Juice Shop write-up](juice-shop.md), whose answer key comes from the Juice Shop maintainers.

## How the answer keys were built

- **Juice Shop:** the 35 vulnerable lines its maintainers mark with `vuln-code-snippet vuln-line`.
- **NodeGoat, PyGoat, WebGoat, DVWA, GoVWA:** 5 to 10 vulnerable lines per project, picked by hand from each project's lessons while the rules were being written. They are a sample, not the project's full list of vulnerabilities, and because the same person chose the lines and wrote the rules, a 100% here means "the rules fire on the lines they were written for".

Answer keys and pinned commits are in [`multilang-ground-truth.json`](multilang-ground-truth.json). Reproduce after cloning each project at its pinned commit into `<bench-dir>`:

```bash
python -B tools/bench_multilang.py /path/to/bench --check-regression
```

## Results (v4.4.0 deterministic scanner)

| Project | Language | Answer key | Lines found | Recall on the key |
| :--- | :--- | :--- | ---: | ---: |
| [juice-shop](https://github.com/juice-shop/juice-shop) | TypeScript | Maintainer markers (33 challenges) | 16 / 33 | 48.5% |
| [OWASP/NodeGoat](https://github.com/OWASP/NodeGoat) | JavaScript | Hand-picked sample | 5 / 5 | 100% |
| [pygoat](https://github.com/adeyosemanputra/pygoat) | Python | Hand-picked sample | 7 / 8 | 87.5% |
| [WebGoat](https://github.com/WebGoat/WebGoat) | Java | Hand-picked sample | 10 / 10 | 100% |
| [DVWA](https://github.com/digininja/DVWA) | PHP | Hand-picked sample | 7 / 7 | 100% |
| [govwa](https://github.com/0c34/govwa) | Go | Hand-picked sample | 6 / 6 | 100% |

## Independent check: every DVWA module

To see how the hand-picked samples compare with the whole project, the scanner was run on DVWA (commit `502ac15`) and every module's `low.php` handler was checked, without choosing lines in advance:

| Result | Modules | Count |
| :--- | :--- | ---: |
| Flagged with the module's own vulnerability class | sqli, sqli_blind, exec, xss_r, open_redirect | 5 |
| Flagged, but for a different issue (mostly SQL built by string concatenation) | api, bac, brute, captcha, csrf, xss_s | 6 |
| No security finding | authbypass, cryptography, csp, fi (`low.php`), javascript, upload, weak_id, xss_d | 8 |

So on DVWA as a whole, the scanner identifies the intended vulnerability in **5 of 19 modules** and raises some security lead in 11 of 19, well below the 100% on the hand-picked sample. Most of the rest (broken authentication, weak session IDs, CSP bypass, insecure upload checks, DOM XSS) need the reasoning of the skill's agent stage or rules the scanner does not have yet.

## Weekly regression check

[`.github/workflows/benchmark-regression.yml`](../../.github/workflows/benchmark-regression.yml) checks out every project at its pinned commit each Monday at 06:00 UTC (or on demand), runs `tools/bench_multilang.py --check-regression`, and fails if any project's count drops below its baseline in `multilang-ground-truth.json`. It guards against rules breaking; it does not measure coverage.
