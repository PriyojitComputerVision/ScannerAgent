# ScopeGuard benchmark, 2026-12-21 11:03 UTC

## Source code (SAST): OWASP BenchmarkPython v0.1

1230 test cases (half: all), commit 0651ecf20d3a. Coverage: 1230 of 1230 test files read.

| Position | Engine | Score (relaxed) | Score (strict) | TPR | FPR | Findings |
|---|---|---|---|---|---|---|
| 1 | ScopeGuard (rules + tools, as reported) | 24.6% | 21.2% | 55.6% | 30.9% | 7389 |
| 2 | bandit (as ScopeGuard runs it) | 16.5% | 9.3% | 32.1% | 15.7% | 536 |
| 3 | ScopeGuard rules | 12.3% | 12.3% | 36.1% | 23.8% | 6843 |
| 4 | Bearer (current files, Docker) | 10.9% | 10.9% | 12.3% | 1.4% | 314 |
| 5 | semgrep p/python (current files, Docker) | 4.6% | -0.8% | 13.1% | 8.5% | 184 |
| 6 | semgrep (as ScopeGuard runs it) | 1.0% | 1.0% | 2.0% | 1.0% | 10 |
| not ranked | Bandit 1.8.6 (published): stale, 3.9% of its hits match the current files | -3.0% | -2.8% | 6.0% | 9.0% | 571 |
| not ranked | Bearer 1.51.1 (published): stale, 31.4% of its hits match the current files | 0.2% | 0.2% | 0.4% | 0.2% | 143 |

Per category (ScopeGuard (rules + tools, as reported), relaxed) against the best other current tool in that category:

| Category | TP | FN | FP | TN | Score | Best other tool | Its score |
|---|---|---|---|---|---|---|---|
| cmdi | 13 | 0 | 7 | 0 | 0.0% | Bearer (current files, Docker) | 0.0% |
| codeinj | 20 | 0 | 33 | 0 | 0.0% | Bearer (current files, Docker) | 0.0% |
| deserialization | 18 | 0 | 12 | 24 | 66.7% | Bearer (current files, Docker) | 52.8% |
| hash | 71 | 0 | 0 | 80 | 100.0% | Bearer (current files, Docker) | 100.0% |
| ldapi | 0 | 16 | 0 | 13 | 0.0% | Bearer (current files, Docker) | 0.0% |
| pathtraver | 0 | 65 | 0 | 103 | 0.0% | semgrep p/python (current files, Docker) | 1.1% |
| redirect | 0 | 13 | 0 | 21 | 0.0% | Bearer (current files, Docker) | 0.0% |
| securecookie | 24 | 0 | 0 | 15 | 100.0% | Bearer (current files, Docker) | 0.0% |
| sqli | 5 | 0 | 11 | 0 | 0.0% | Bearer (current files, Docker) | 0.0% |
| trustbound | 0 | 18 | 0 | 19 | 0.0% | Bearer (current files, Docker) | 0.0% |
| weakrand | 77 | 22 | 0 | 227 | 77.8% | Bearer (current files, Docker) | 0.0% |
| xpathi | 0 | 51 | 0 | 135 | 0.0% | Bearer (current files, Docker) | 0.0% |
| xss | 0 | 31 | 0 | 58 | 0.0% | Bearer (current files, Docker) | 0.0% |
| xxe | 8 | 0 | 20 | 0 | 0.0% | Bearer (current files, Docker) | 0.0% |

## Website (DAST): built-in vulnerable app (14 planted issues)

| Position | Tool | Planted found | Recall | Findings | LLM calls | Seconds | Missing |
|---|---|---|---|---|---|---|---|
| 1 | ScopeGuard (with LLM: Groq gpt-oss-20b, LLM plan used) | 14/14 | 100.0% | 93 | 5 | 237.8 | - |
| 1 | ScopeGuard (with LLM: OpenRouter free model, plan fell back) | 14/14 | 100.0% | 94 | 2 | 18.2 | - |
| 1 | ScopeGuard (no LLM) | 14/14 | 100.0% | 94 | 0 | 15.7 | - |
| 4 | OWASP ZAP baseline | 4/14 | 28.6% | 52 | - | 88.2 | Reflected XSS, SQL injection, Open redirect, Path traversal, Exposed .env file, CORS reflects any origin, Password form over HTTP, JS innerHTML (DOM XSS), AWS key in JavaScript, TRACE enabled |
