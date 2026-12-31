# Benchmarking ScopeGuard

`scripts/benchmark.py` measures the scanner against suites whose answers are known. It ranks the scanner against other tools on the same suites and writes a scorecard (`scorecard.md`), an Excel workbook (`benchmark.xlsx`) and the raw JSON of every run.

There are two benchmarks, and they are scored and ranked separately:

| Benchmark | Suite | What is scored | Compared with |
|---|---|---|---|
| **Source code (SAST)** | [OWASP BenchmarkPython](https://github.com/AppSec-Tool-Benchmarking/OWASP-BenchmarkPython) v0.1, pinned commit `0651ecf2`: 1230 Flask test cases, each labelled a real issue or a false positive, with a CWE | Our rules (`scopeguard.codecheck`); bandit and semgrep as ScopeGuard runs them; ScopeGuard as a whole, with the caps lifted and **as shipped** (product caps) | Bearer and semgrep with the registry's `p/python` rules, each run fresh on the current files in its own official image; bandit's default run is the "bandit" row. The published results that ship with the benchmark (Bandit 1.8.6, Bearer 1.51.1) are checked and shown, but not ranked when stale (below) |
| **Website (DAST)** | The built-in vulnerable app (`scopeguard.simulated_target`, 14 planted issues) and the BenchmarkPython web app (1230 test URLs) | ScopeGuard's whole pipeline (WebSocket server + LangGraph), once without and once with the LLM | OWASP ZAP baseline (passive) and full scan (active), on the same targets |

## Run it

```bash
uv run python scripts/benchmark.py fetch      # clone BenchmarkPython (GPL-3.0) into data/benchmarks/
uv run python scripts/benchmark.py docker     # everything in Docker (below); --llm off|on|both
uv run python scripts/benchmark.py sast       # code benchmark only, on this machine
uv run python scripts/benchmark.py website    # built-in app only, on this machine, without ZAP
uv run python scripts/benchmark.py report data/benchmarks/results/<time>   # rebuild scorecard + workbook
uv run pytest tests/test_benchmark.py --benchmark   # the code benchmark as a test (ranking asserted)
```

`website --target URL --label NAME` scans a BenchmarkPython web app you already run (for example locally, without Docker) and saves the run under `NAME`. Every label except the built-in app's (`simulated`) is scored against BenchmarkPython and gets its own table in the scorecard ("run `NAME`") and its own sheet in the workbook (`Website NAME`, at most 31 characters); the Docker run's label `owasp-python-web` comes first. Before this, a run under another label wrote a scorecard with only its title.

Without `--benchmark`, pytest runs only the harness's offline tests: scoring, loaders, the planted-issue matcher, the ranking and the workbook. The real run is skipped.

`docker` needs Docker running. It builds nothing on its own: build the image first with `docker build -t scopeguard-bench:local .`, which also runs the test suite inside the image. Then it:

1. runs the code benchmark in the scanner image with **no network** (`--network none`; BenchmarkPython is mounted read-only). It then runs Bearer (`bearer/bearer`) and semgrep `p/python` (`semgrep/semgrep`) on the same read-only files (`--no-third-party` skips them);
2. creates a private Docker network `scopeguard-bench` and starts two targets on it:
   - the built-in app (`serve-target`, in the scanner image);
   - the BenchmarkPython web app (`python:3.12-slim`, its own `requirements.txt`, Flask on plain http);
3. scans each target with ScopeGuard inside the scanner image, without and with the LLM;
4. scans each target with ZAP baseline and ZAP full scan (`ghcr.io/zaproxy/zaproxy:stable`; active scan capped by `--zap-minutes`, default 30);
5. removes the containers and the network, then writes the scorecard and the workbook.

For the LLM run, only the `LLM_*`, `GROQ_*` and `OPENROUTER_*` settings of `.env` are passed in. They are passed by name (`docker run -e NAME`), so no value appears on a command line. The container counts its LLM calls in its own store, so the host's daily count does not see them. The provider's own daily limit still applies.

## Scoring

**Code (OWASP Benchmark scoring).** For each test case, the case is *flagged* when a finding in that file carries the case's CWE. Per category this gives TP / FN / FP / TN, the true-positive rate (TPR), the false-positive rate (FPR) and **score = TPR − FPR**. The overall score is the mean of the category scores, so every category weighs the same. 0% is what random guessing gets, and 100% is perfect.

- **strict**: the CWE must be equal, as in OWASP's own scorecard.
- **relaxed**: any CWE of the same weakness family counts (`RELATED`). For example, CWE-776 (entity expansion) counts for XXE (CWE-611), CWE-95 for code injection (CWE-94), and CWE-327/916 for weak hash (CWE-328). The ranking uses relaxed; both are shown.

**Website, built-in app.** A planted issue counts as found when a finding on its page carries one of its CWEs. A missing-header issue (CSP, HttpOnly, TRACE) instead has to be named in the finding's title. This is the same rule for every tool (`PLANTED`), and `tests/test_benchmark.py` checks that ScopeGuard's own report titles meet it.

**Website, BenchmarkPython app.** This uses the code scoring, by URL: a finding on `/benchmark/<cat>-NN/BenchmarkTestNNNNN` or on its form page belongs to that test case.

## Pitfalls the harness removes or shows

| Pitfall | What the harness does |
|---|---|
| Finding caps (`codecheck.MAX_FINDINGS` 500, `CODE_TOOLS_MAX_FINDINGS` 150 per tool, 500 in the guardrails, 150 PEP 8 findings) cut recall on a 1230-case suite | **Removed from the scanner in 0.3.31.** The first run showed the 150-per-tool cap, which kept the most severe first, dropping every low-severity bandit B311 weak-random hit: weakrand fell from 77.8% to 0% and the whole score from 24.6% to 15.5%. Every finding is now kept and scored |
| The website engine's crawl and its active checks share one request budget: with `MAX_CRAWL_PAGES` 1500 the crawl used the standard profile's whole 500, so up to 0.3.37's runs no XSS, SQL injection or open-redirect check sent a request on the BenchmarkPython web app | From 0.3.38 benchmark runs set `DAST_MAX_REQUESTS` = max(500, 4 × pages) (`dast_budget`, 6000 for 1500 pages). The product default is unchanged (0 = the profile's budget); the scorecard numbers measure ScopeGuard with that larger budget |
| The report merges findings (one issue + URL) | Raw findings are scored per file or URL, never the merged report |
| Files the analyser skips (tests, `.gitignore`, documents) silently count as misses | `coverage` lists every expected test file that was not read |
| CWE mismatch between a correct rule and the benchmark's label | Strict and relaxed scores side by side |
| Our rules and the tools mixed in one number | One row per engine, plus the combined row |
| Tuning rules on the cases that are scored | `--half tune` (even test numbers) / `--half holdout` (odd) |
| Cached scans and probe plans; update check; Kubernetes bring-up | `CACHE_TTL_SECONDS=0`, `UPDATE_CHECK=false`, `SANDBOX_BACKEND=process` |
| `MAX_CRAWL_PAGES` (60) too small for 1230 test pages | Raised to `--max-pages` (1500) for the BenchmarkPython app |
| LLM runs differ and use the daily cap | One run per mode; LLM calls and probe-plan fallbacks counted per run |
| A "with LLM" run that never used the LLM's plan (the model refuses structured output, e.g. OpenRouter's free `nvidia/nemotron-3-ultra-550b-a55b:free` answered 400 to JSON schema and tool calling) | Every fallback line of the server log is kept whole in the run's JSON (`plan_fallback`), and the scorecard labels such a run; the published LLM row uses a model whose plan was used (Groq `openai/gpt-oss-20b`) |
| ZAP's active scan (a JVM) takes all of Docker Desktop's memory and the engine stops answering (HTTP 500 for every call); seen three times on a 7.5 GB machine without `.wslconfig` | Each ZAP container is capped (`ZAP_LIMITS`: `--memory 2g --memory-swap 2g --cpus 2`). On that machine even the capped full scan brought the engine down, so the published website results have ZAP baseline only; run `--zap baseline,full` on a machine with more memory |
| Probes that never reach the test pages count as misses for the wrong reason | The run's server log is checked for the probe URLs. The first BenchmarkPython web run showed every probe going to `/benchmark/Index.html/benchmark/...` (HTTP 500): the probe runner joined paths under the target URL's own path. Fixed in 0.3.31 (probe paths are absolute on the target's origin); the published rows are from the fixed image |
| Report writing counted as scan time | The "Time" column is the whole run. With 8000 findings it was mostly the Word report (about 10 minutes, quadratic in python-docx); fixed in 0.3.31 (about 2 minutes), so the time now is the scan plus a few minutes of PDF and Word |
| Tool versions in the image differ from the local ones | The scorecard names the versions; Semgrep 1.173 in the image finds nothing with ScopeGuard's local rules on this suite, 1.189 on Windows does; the combined score is the same |
| GPL-3.0 benchmark | Cloned into `data/benchmarks/` (git-ignored), never vendored; pinned commit |
| Published results made on an **older version of the test files** score against today's labels as if they were wrong | Each published hit's code line is compared with the current file (`current_match_ratio`). Below 90% the result is *stale*: shown with its match rate, never ranked. Bandit 1.8.6's SARIF (2025-11-05) matches 3.9% and Bearer 1.51.1's 31.4%, so both tools are run again on the current files instead |

Some limits are by design and stay. The scorecard reports them rather than working around them:

- **GET-only DAST.** ScopeGuard sends only GET / HEAD / OPTIONS / TRACE and harmless payloads. Every BenchmarkPython test case is a POST form, so ScopeGuard's website recall there is low, while ZAP's active scan submits the forms. The code benchmark covers the same 1230 cases from the source.
- **Placeholder secrets** (`changeme`, `example`, ...) are not reported by the code scan.
- **Pattern rules, not taint analysis.** Cases that differ only in whether the input is sanitised are hard for line rules: expect false positives there.
- **Published results are snapshots.** Bandit 1.8.6 and Bearer 1.51.1 as the benchmark project ran them, with their own settings. Bandit as ScopeGuard runs it (`bandit -r`, its default plugins) is a separate row.

## Results

The latest run is in the README ("Benchmark results"). Every run's full scorecard and workbook are in `data/benchmarks/results/<time>/`.

**False-positive checks of 0.3.34 and 0.3.38** (website only, no LLM, the BenchmarkPython web app run locally, label `benchpy-local`). It checks that the verification gate and the third-party library recognition added no false positives; it is not a ranking run:

| Run | Pages crawled | Findings | Test URLs with findings | TPR | FPR |
|---|---|---|---|---|---|
| 0.3.34 | 1244 | 7991 | 1230 | 1.2% | **0.0%** |
| 0.3.34, libraries recognised | 1276 | 8181 | 1230 | 1.2% | **0.0%** |
| 0.3.38, open redirect by value, request budget 6000 | 1276 | 8770 | 1230 | **2.8%** | **0.0%** |

No test case marked as a false positive was flagged with its CWE. 0.3.38 finds 3 of the 13 real open redirects (CWE-601; the GET forms whose field holds a URL) and keeps the 4 insecure cookies; the 21 safe redirect cases stay unflagged. Its score is 2.8% (relaxed and strict), was 1.2%. The low TPR is the GET-only limit above: every test case is a POST form. The findings are mostly per-page headers (CSP, HSTS, X-Frame-Options, ...), which carry no test case's CWE.
