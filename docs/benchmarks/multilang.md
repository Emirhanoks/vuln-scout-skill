# Multi-Language Security Benchmark

To measure scanner coverage beyond TypeScript, Vuln Scout v4.4.0 evaluates its zero-dependency static engine across **six** deliberately vulnerable applications spanning TypeScript, JavaScript, Python, Java, PHP, and Go.

## Methodology & Ground Truth

- Answer keys and pinned commits are stored in [`multilang-ground-truth.json`](multilang-ground-truth.json).
- For **OWASP Juice Shop**, the ground truth comes directly from the maintainers' `vuln-code-snippet vuln-line` source comments.
- For **NodeGoat**, **PyGoat**, **WebGoat**, **DVWA**, and **GoVWA**, targets are derived from each project's official lesson/challenge endpoints and `low`-security vulnerable source files.
- Reproduce locally (after cloning target repos into `<bench-dir>`):

```bash
python -B tools/bench_multilang.py /path/to/bench --check-regression
```

## Results (`v4.4.0` Deterministic Engine)

| Project | Language | Answer Key Source | Found | Total | Recall | Time |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| **[juice-shop](https://github.com/juice-shop/juice-shop)** | TypeScript | Maintainer `vuln-line` markers | **16** | **33** | **48.5%** | 4.39s |
| **[OWASP/NodeGoat](https://github.com/OWASP/NodeGoat)** | JavaScript | Official OWASP Top 10 routes | **5** | **5** | **100.0%** | 0.15s |
| **[pygoat](https://github.com/adeyosemanputra/pygoat)** | Python | Official `dockerized_labs` apps | **7** | **8** | **87.5%** | 0.58s |
| **[WebGoat](https://github.com/WebGoat/WebGoat)** | Java | Official lesson endpoints | **10** | **10** | **100.0%** | 2.16s |
| **[DVWA](https://github.com/digininja/DVWA)** | PHP | Official `source/low.php` handlers | **7** | **7** | **100.0%** | 0.58s |
| **[govwa](https://github.com/0c34/govwa)** | Go | Official vulnerability handlers | **6** | **6** | **100.0%** | 0.31s |

## Automated Weekly Regression Gate

[`.github/workflows/benchmark-regression.yml`](../../.github/workflows/benchmark-regression.yml) clones all six benchmark targets every Monday at `06:00 UTC` (and on manual `workflow_dispatch`), runs `tools/bench_multilang.py --check-regression`, publishes the table to the GitHub job summary, and fails if any language's recall drops below its baseline in `multilang-ground-truth.json`.
