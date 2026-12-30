# ScopeGuard as a Python library

From **0.3.37**, everything the scanner does can be called from your own Python code:

```bash
pip install -U pentest-agent          # Python 3.12, 3.13 or 3.14
```

Only scan systems you own or are explicitly authorized to test. Every call refuses to scan unless you pass
`i_have_authorization=True`, and every scan leaves an audit record, refused ones included.

There are three layers. Pick the one you need:

| You want | Import | Needs |
| --- | --- | --- |
| The whole agent: LLM probe planning (or none), source code SAST, every report format | `from pentest_agent import ScopeGuard` | `pip install pentest-agent` |
| Only the website scanner, standard library only, no LLM | `from scopeguard import scan, demo` | nothing beyond Python |
| Several API keys of one provider, used one after the other | `from scopeguard.keyguard import KeyGuard` | nothing beyond Python |

## 1. A settings file: `create_env`

`create_env` writes `.env`, or a file with any other name. Only the keys you name change, and every other line
in the file stays. On Linux and macOS the file is readable by you only. Keys are never printed.

```python
from pentest_agent import create_env

create_env(".env", provider="openrouter", api_keys=["key1", "key2", "key3"])   # 3 keys x 50 = 150 calls a day
create_env("prod.env", provider="groq", api_keys="gsk_...", model="llama-3.3-70b-versatile")
create_env("offline.env", provider="none")                                     # no LLM at all
create_env(".env", allowed_targets=["staging.example.com"])                    # hosts MCP / A2A agents may scan
create_env(".env", values={"BLOCK_PRIVATE_TARGETS": "true"})                   # any other setting (.env.example)
create_env("new.env", provider="none", exist_ok=False)                         # refuse a file that exists
```

Several keys are written on one line (`OPENROUTER_API_KEY=key1,key2,key3`). A key listed twice counts once.
The same file works for the console: `pentest-agent --env-file prod.env`.

## 2. The whole agent: `ScopeGuard`

```python
from pentest_agent import ScopeGuard

sg = ScopeGuard(".env")                                    # the settings file to use (optional)

r = sg.demo()                                              # the built-in, deliberately vulnerable app
r = sg.scan("http://localhost:3000", i_have_authorization=True)
r = sg.scan_code("./my-app", i_have_authorization=True)    # a folder, a .zip or a public .git link
r = sg.scan("http://localhost:3000", code="./my-app", i_have_authorization=True)   # the site and its code

print(r)                                   # ScanResult(scan_id=..., status='completed', high 3, ...)
print(r.severity_counts)                   # {'critical': 0, 'high': 3, 'medium': 5, 'low': 2, 'info': 4}
for f in r.findings:                       # every finding, most severe first
    print(f["severity"], f["title"], f.get("affected_url"))
print(r.report_files["html"])              # html, md, json, docx, pdf, xlsx, csv: local paths
```

### Every way of running it

| Option | Values |
| --- | --- |
| `llm=` | `False`: no LLM (deterministic probe plan and summaries; nothing is sent to any provider) · `True` (default): the provider of the settings file · `"groq"` / `"openrouter"`: that provider |
| `sandbox=` | `"auto"` (default): Kubernetes Jobs when `kubectl` is there, else the Python process sandbox · `"process"`: never Kubernetes, and no Docker either · `"kubernetes"`: brings the kind cluster up first (falls back to the process sandbox when it can't) |
| `allowed_targets=` | omitted: each scan may reach its URL's own host (plus `allow=`) · a list: only those hosts |
| `progress=` | a function called with each step, e.g. `progress=print` |
| `role=` | `"admin"` (default): everything; `"scanner"`: no source code, no credentials, no aggressive profiles |

Per scan (`scan`, `scan_code`, `demo`):

| Argument | Values |
| --- | --- |
| `profile=` | `"quick"` (passive only) · `"standard"` (default) · `"aggressive"` · `"auth_deep"` |
| `scope=` | `"website"` · `"code"` (no request to any site) · `"website_and_code"`; default: the website, plus the code when you pass `code=` |
| `code=` | a folder, a `.zip`, or a public repository's `.git` link (`git_ref=` a branch or tag) |
| `allow=` | extra hosts the scan may reach |
| `credentials=` | a stored credential profile name (`scopeguard-mcp credentials add`) |
| `sign_in=` | `True`: pause for SSO / MFA and open the sign-in window; default: never wait for a person |

Examples:

```python
ScopeGuard(llm=False, sandbox="process").demo()                  # no LLM, no Docker, no Kubernetes
ScopeGuard(llm="openrouter").scan(url, i_have_authorization=True)  # OpenRouter, every key of the pool
ScopeGuard(allowed_targets=["staging.example.com"]).scan("https://staging.example.com/", i_have_authorization=True)
```

### Inside async code

Use the `a` methods: `await sg.ascan(...)`, `await sg.ascan_code(...)`, `await sg.ademo()`. The blocking ones
refuse to run inside a running event loop.

### When a scan is refused

`ScanRefused` says why: no authorization, a host outside `allowed_targets`, a blocked address (cloud metadata,
link-local), a role without the permission, or the access rules (`keys/abac_subjects.json`).

The library scans through its own entry point, `library`, as subject `library`. A new install allows it. An
access-rules file made before 0.3.37 lists only `ws, mcp, a2a`. In that case the error names the one command
that allows it:

```bash
pentest-auth attrs set library --via library
```

### What stays the same

The library runs the same graph and rules as the console, MCP and A2A:

- the network policy;
- the sandbox;
- the guardrails and the content policy (no downloads);
- the daily LLM caps;
- the audit log (`client.via = library`);
- reports in seven formats.

`sg.info()` shows the version, the LLM in use (provider, keys, calls left today), the sandbox and the scan
policy.

## 3. Standard library only: `scopeguard.scan`

The website engine alone needs nothing beyond Python: no LLM and no third-party packages. It is the same
engine as `python -m scopeguard.cli`.

```python
from scopeguard import scan, demo, ScanRefused, TargetUnreachable

r = demo(profile="quick", out="reports")
r = scan("http://localhost:3000", i_have_authorization=True, profile="standard",
         allow=["api.localhost:3001"], out="reports")
print(r.severity_counts, r.report_dir)
```

It raises `ScanRefused` (`.reason`, `.exit_code`) or `TargetUnreachable` (nothing listening on the port).

## 4. Several keys: `KeyGuard`

```python
# .env:  OPENROUTER_API_KEY=key1,key2,key3
from scopeguard.keyguard import KeyGuard        # also: from pentest_agent import KeyGuard

guard = KeyGuard.from_env("OPENROUTER", daily_cap=50, path="llm-calls.db")   # 150 calls a day
answer = guard.call(lambda key: send_request(key), is_daily_limit=lambda exc: "per-day" in str(exc))
```

KeyGuard sends with the first key that has calls left. When a key reports its daily limit, the next key takes
over at once.

- `guard.acquire()`, `guard.mark_spent(key)`, `guard.status()` and `guard.remaining()` do it by hand.
- `python -m scopeguard.keyguard OPENROUTER --cap 50` prints today's use per key, as key hints only.
- The 0.3.36 names (`scopeguard.keypool`, `KeyPool`, `PoolExhausted`) keep working.
