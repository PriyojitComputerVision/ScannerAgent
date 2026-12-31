# Installing ScopeGuard with pip

This guide is for people who install the scanner as a Python package instead of cloning the
repository. Everything the agent needs ships inside the package: its code, the LLM prompts, the
Kubernetes sandbox manifests and the golden dataset. Nothing has to be downloaded or created by hand.

Only scan systems you own or are explicitly authorized to test. Every entry point refuses to run
without that confirmation (`--i-have-authorization`, `authorization_confirmed: true`).

- [Install](#install)
- [Choose a working folder](#choose-a-working-folder)
- [Commands](#commands)
- [First run](#first-run)
- [Settings (.env)](#settings-env)
- [Bundled files (prompts, Kubernetes manifests, golden dataset)](#bundled-files)
- [MCP for coding assistants](#mcp-for-coding-assistants)
- [A2A for other agents](#a2a-for-other-agents)
- [Kubernetes code sandbox](#kubernetes-code-sandbox)
- [The MCP chatbot](#the-mcp-chatbot)
- [Upgrading and uninstalling](#upgrading-and-uninstalling)
- [Building and publishing the package](#building-and-publishing-the-package)
- [Repo checkout or pip install: what differs](#repo-checkout-or-pip-install-what-differs)

## Install

The package needs **Python 3.12, 3.13 or 3.14** and **pip**. pip refuses other versions
(`requires-python`). Check an interpreter with `scopeguard-pycheck` (or `python -m scopeguard.pyversion`;
exit 0 = supported, 1 = not); every command also prints a warning on stderr when run outside that range:

| Python | Status |
| --- | --- |
| 3.12, 3.13, 3.14 | Supported. |
| 3.15 and later | Does not meet the requirements yet. Work is in progress (some dependencies have no wheels for it yet); contributions are welcome. |
| 3.11 and earlier | Does not meet the requirements, and is not accepted for further development. |

 uv is not needed: the
commands are normal executables that pip creates, every child process the agent starts uses the
same Python, and the code tools (ruff, mypy, bandit, radon, pip-audit) come as dependencies. Use a
virtual environment:

```bash
python3.12 -m venv .venv          # or python3.13 / python3.14
. .venv/bin/activate                # Windows: .venv\Scripts\activate
pip install pentest-agent           # from PyPI (https://pypi.org/project/pentest-agent/)
pip install "pentest-agent[postgres]"   # optional: checkpoints in PostgreSQL (CHECKPOINT_BACKEND)
pip install dist/pentest_agent-0.3.38-py3-none-any.whl    # or a wheel you built (see the end)
```

With uv: `uv tool install pentest-agent` puts every command on your PATH in its own environment.

**Sign-in window** (optional): when a scan pauses for SSO, the console can open the site's sign-in page in
a browser window on your computer and take the session over once you are signed in.

```bash
pip install "pentest-agent[playwright]" # Playwright (same: pentest-agent[browser]; everything: pentest-agent[all])
pentest-agent                           # no usable browser found: offers to download Playwright's Chromium
pentest-agent --install-browsers        # download Playwright's Chromium now (all = Chromium, Firefox, WebKit)
```

pip cannot download a browser while it installs a package, so the browser comes with the first start:
when Playwright is installed but no browser it can drive is there (no Edge, Chrome, Brave, Vivaldi,
Opera or Chromium, nothing Playwright downloaded), the start asks once in the terminal
`Download Playwright's Chromium now (about 150 MB)? y/n` and runs `python -m playwright install chromium`
for you. An installed Edge or Chrome needs nothing. Without a terminal it prints the command instead, and a
failed download never stops the start. No Docker needed: the window opens on your own desktop
(Windows, macOS, a Linux desktop session).

It uses any browser Playwright can drive: `BROWSER_SIGN_IN_BROWSER=auto` (in `.env`) tries the installed
Edge, Chrome, Brave, Vivaldi, Opera and Chromium, then Playwright's own Chromium, Firefox and WebKit; name
one (`firefox`, `brave`, ...) or give the full path of a Chromium-based browser to pick it. The window shows
a countdown pill at the bottom; after a minute without a click or key press (and in the last minute) a
"Still there?" popup docked in a corner (it never covers the sign-in form) offers Keep signing in, Hand
over in the console or Skip signing in, and applies the selected one by itself after 20 seconds. Nobody signed in in time = a **"Sign-in timed out"** warning in
the report (a skip you choose is only a note). The console's sign-in dialog opens on the way in it detected
for the site (the window, your user name + password typed into the site's own login form, or a session
cookie / JWT) and lets you switch.

## Choose a working folder

The package holds no data. Settings (`.env`), keys (`keys/`), reports, logs, checkpoints and the
audit log (`data/`) live in a **working folder**:

- by default the folder you run a command from;
- or one fixed folder for every command: set `SCOPEGUARD_HOME=/path/to/folder` (created if
  missing). Use it whenever a program, not you, starts a command, for example an MCP client
  starting `scopeguard-mcp`.

```bash
mkdir ~/scopeguard && cd ~/scopeguard        # or: export SCOPEGUARD_HOME=~/scopeguard
```

Keep that folder private: `keys/` holds the API signing key and stored scan credentials.

## Reports

Every scan writes one report folder, `data/reports/<session>/`, in seven formats: `report.html` (the
viewer), `report.pdf`, `report.docx` (Word), `report.xlsx` (Excel: Summary, Findings, Sources and About
sheets), `report.csv` (the findings table), `report.md` and `report.json`. Word needs the
`python-docx` package, which `pip install pentest-agent` installs; PDF, Excel and CSV need nothing extra
(the PDF is written by ScopeGuard's own standard-library writer, no reportlab or Pillow), so the
standard-library `scopeguard` command writes them too. The reports show the
ScopeGuard logo (the author's photo, shipped in the package) and end with an **About the author**
section. Spreadsheet cells hold text only: a value from the scanned site that starts with `=`, `+`, `-`
or `@` is prefixed with `'`, so opening the file never runs a formula.

## Commands

Every command has `--help` with its options and examples (`<command> --help`).

| Command | What it does |
| --- | --- |
| `pentest-agent` | The agent server: browser console at `http://127.0.0.1:8765/`, WebSocket API `/ws`, MCP over HTTP `/mcp`, A2A `/a2a`. Starts the built-in demo target too (`--no-target` to skip, `--no-browser` for servers). |
| `scopeguard-demo` | The same console for a live demo: loopback only, a free port if 8765 is taken. |
| `scopeguard` | The stdlib scan engine on its own: `--simulate` self-test, `--url ... --i-have-authorization` scan, `--serve` report viewer. |
| `scopeguard-mcp` | MCP server over stdio for coding assistants; `--print-config`, `--check`, `credentials ...`. |
| `scopeguard-mcp-client` | Runs one scan through MCP (stdio, or `--http`) and prints every event. |
| `scopeguard-a2a-client` | Runs one scan as an A2A task against `pentest-agent` and prints every event. |
| `scopeguard-files` | Lists the bundled files (prompts, manifests, dataset), copies them out to edit. |
| `pentest-auth` | API keys and tokens: `keys`, `token`, client secrets, ABAC attributes (`attrs`), user accounts (`users create-admin`, `users add`, `users approve`, ...), bot bypass headers (`bypass`). |
| `pentest-audit` | Verifies and reads the hash-chained audit log (`verify`, `list`, `show`; `acknowledge-missing` records report folders you deleted by hand, so `verify --reports-dir` passes). |
| `golden-check` | Golden-dataset drift check of the LLM summaries (needs an LLM key; `--allow-no-llm` offline; `--no-llm` data checks only with the judge off, even with a key). |

## First run

```bash
cd ~/scopeguard
scopeguard --simulate          # self-test: exit 0 = all 14 planted issues found, no LLM needed
pentest-auth keys              # optional: the server also creates the key pair on first start
pentest-agent                  # first start: the setup guide (settings file + LLM key), then the console
```

**First start: the setup guide.** A new install has no settings file yet. Started in a terminal,
`pentest-agent` (and `scopeguard-demo`) then asks what to do before anything else:

```text
[setup] No settings file (.env) in /home/you/scopeguard.
  1 = create it here (recommended: a few questions, then the console starts)
  2 = use another file name or path (an existing renamed .env, or a new file there)
  3 = continue without a settings file (defaults: no LLM key, console on 127.0.0.1:8765)
  4 = show help and stop
  Your choice [1]: 1

The details (Enter keeps the default in [brackets]):
  LLM provider: groq, openrouter or none (no LLM: built-in fallbacks) [groq]: groq
  GROQ_API_KEY: get one at https://console.groq.com/keys. Typing is hidden; Enter skips (add it later with --setup).
  GROQ_API_KEY:
  Hosts agents may scan over MCP / A2A, comma-separated (e.g. localhost:3000; Enter: only the built-in demo target):
  saved to /home/you/scopeguard/.env: LLM_PROVIDER=groq, GROQ_API_KEY=(set), LLM_ENABLED=true
```

Only `KEY=value` lines are written (owner-only file on Linux/macOS), and the key is never printed.
A renamed settings file works too: `pentest-agent --env-file prod.env` (or `SCOPEGUARD_ENV_FILE=prod.env`);
when that file does not exist but `.env` does, the guide offers to rename `.env` to it, copy it, or start
a new one. `pentest-agent --setup` asks the questions again for an existing file (its other lines are
kept); `--no-setup` never asks. Without a terminal (Docker, a service) it prints the same help and starts
on the defaults, so nothing waits for input.

**Your admin account.** The console starts at sign-in and every new account waits for an admin's
approval, so a new install needs one admin first. On its first start `pentest-agent` sees that no
admin exists and asks in the terminal:

```text
[console] No admin account yet. Create the first admin now (it signs in and approves new users).
Admin user name: alice
E-mail (optional, Enter to skip): alice@example.com
New password:
Repeat it:
[console] admin alice created (password stored as a scrypt hash only).
```

Then sign in on the console with that user name (or e-mail) and password. You can also create it
before starting, or add more admins later (at most `ACCOUNTS_MAX_ADMINS`, default 3):

```bash
pentest-auth users create-admin                  # asks user name, e-mail and password
pentest-auth users create-admin alice --password-env MY_ADMIN_PW   # scripted: password from a variable
```

Without a terminal (a service, Docker), set `SCOPEGUARD_ADMIN_USERNAME` and
`SCOPEGUARD_ADMIN_PASSWORD` (optional `SCOPEGUARD_ADMIN_EMAIL`) in the environment, not in `.env`,
for the first start. The password is never shown, logged or passed as an argument, and only its
scrypt hash is stored.

**Your profile: your own LLM key.** Click the person icon next to your name. In **My LLM key**, enter
a Groq or OpenRouter key and model; the scanner tests it (key, model, one call) before it saves it,
sealed. In **LLM source for my scans**, pick:

- **My key**: your scans use your key and have no daily scan limit (your provider's own limits
  apply). This covers console scans, MCP / A2A client scans, and scans you approve on the MCP chat
  page.
- **System LLM**: the server's LLM and the daily allowances, with today's count as it stands.

The choice is stored with your account (Postgres when `ACCOUNTS_BACKEND=postgres`) and applies to
your next scan; a running scan keeps the source it started with.

`pentest-agent` waits up to 180 s at start-up when `kubectl` is installed, to bring up the
Kubernetes code sandbox. Without a cluster, set `SANDBOX_BACKEND=process` to skip the wait; code
is then analysed in the Python process sandbox.

## Settings (.env)

Every setting has a default, so the agent runs without a `.env`. To change one, create `.env` in
the working folder with `KEY=value` lines (the first start's guide or `pentest-agent --setup` writes
the common ones for you; `--env-file NAME` / `SCOPEGUARD_ENV_FILE` use a file with another name). The full list with explanations is
[`.env.example`](../.env.example) in the repository. The ones most people set:

| Setting | Default | Meaning |
| --- | --- | --- |
| `LLM_PROVIDER` | `groq` | `groq` or `openrouter`: which provider every LLM call uses (the console and chatbot page can switch it until restart). |
| `GROQ_API_KEY` | empty | Groq key for probe planning and summaries. Several keys: `key1,key2,key3`, used one after the other (a duplicate counts once). Empty = deterministic offline mode. |
| `OPENROUTER_API_KEY` / `OPENROUTER_MODEL` | empty / `nvidia/nemotron-3-ultra-550b-a55b:free` | OpenRouter key and model (with `LLM_PROVIDER=openrouter`); `OPENROUTER_MAX_TOKENS` 65536, `OPENROUTER_CONTEXT_TOKENS` 1000000. |
| `GROQ_DAILY_MAX_CALLS` / `OPENROUTER_DAILY_MAX_CALLS` | `100` / `50` | Hard daily caps per provider and **per API key** (several keys in one `*_API_KEY` line: the day's limit is cap x keys; counted per scrypt key fingerprint, never the key, so a new key starts at 0), retries included; past a cap LLM steps use their fallback until 00:00 UTC. 0 = no cap. |
| `LLM_ENABLED` | `true` | `false` = No LLM: every LLM step uses its deterministic fallback (the console's switch has a No LLM choice; a scan can also pass `use_llm=false`). |
| `LLM_CALLS_BACKEND` | `auto` | Where the LLM call counts live: `postgres` = the account store's database (`ACCOUNTS_POSTGRES_URL`, else `CHECKPOINT_POSTGRES_URL`; needs `pentest-agent[postgres]`), shared by every machine on it; `sqlite` = `LLM_CALLS_DB`; `auto` = Postgres when that URL is set (an unreachable Postgres is skipped for a minute, counting in SQLite). |
| `LLM_CALLS_DB` / `LLM_CALLS_KEEP_DAYS` | `./data/llm/llm_calls.sqlite` / `30` | The SQLite counter (relative to `SCOPEGUARD_HOME`), with per-entry-point counts (console, MCP, A2A, chatbot, CLI) kept this many days. |
| `HTTP_MAX_ACTIVE` | `50` | HTTP requests the server runs at once; more wait in a queue (`HTTP_MAX_QUEUE`) and get 429 after `HTTP_QUEUE_TIMEOUT_SECONDS`. |
| `CHECKPOINT_BACKEND` | `auto` | Where scan checkpoints live (pause/resume, crash recovery). `auto`: Postgres when `CHECKPOINT_POSTGRES_URL` is set and reachable, else SQLite (`CHECKPOINT_DB_PATH`), else memory (lost on restart); each fallback is logged. `postgres`, `sqlite`, `memory`: exactly that store, or a clear error. |
| `CHECKPOINT_POSTGRES_URL` / `CHECKPOINT_POSTGRES_POOL_SIZE` | empty / `5` | `postgresql://user:password@host:5432/db?sslmode=require` (needs `pentest-agent[postgres]`; a secret, never logged) and its connection pool size. |
| `GOLDEN_JUDGE_PROVIDER` | empty | Provider of the golden check's judge (`groq` keeps its calls off OpenRouter's daily cap). |
| `MCP_ALLOWED_TARGETS` | empty | Hosts MCP callers may scan (empty = the demo target only). |
| `A2A_ALLOWED_TARGETS` | empty | Hosts A2A callers may scan (empty = the demo target only). |
| `MCP_ROLE` | `scanner` | Role of the stdio MCP server (`admin` adds aggressive profiles, credentials, code). |
| `SANDBOX_BACKEND` | `kubernetes` | `process` = always the Python process sandbox. |
| `PROMPTS_DIR` | `./prompts` | Your own prompts folder; when it does not exist, the bundled prompts are used. |
| `WS_HOST` / `WS_PORT` | `127.0.0.1` / `8765` | Where `pentest-agent` listens. |
| `UPDATE_CHECK` | `true` | Once a day, one anonymous request to PyPI; a newer release is shown in the terminal and in MCP `scan_policy.version` ([details](#upgrading-and-uninstalling)). Off in CI and Docker by itself. |
| `SYSTEM_TRUST_STORE` | `true` | Verify TLS against the operating system's trust store, so a company's SSL-inspection root certificate is trusted (LLM calls work on managed laptops). |
| `TRUSTED_CA_FILES` | empty | Your own CA certificates (PEM files, comma-separated) trusted in addition: an internal site with a private CA, an inspection root given to you as a file. |
| `TLS_MODE` | `auto` | `auto`: a read-only check at start: a managed (company) device -> plain http on loopback, nothing installed; otherwise https with a local CA made in `keys/tls/` and trusted for your user (Windows asks once). `on` / `off` force it. Your own certificate (`pentest-auth tls use cert.pem key.pem`, a combined PEM or a `.pfx`) gives https on any machine. |

Every tool call is authorized (RBAC + ABAC, `keys/abac_subjects.json`), not only the start of a scan;
switching the LLM provider in the console needs the admin role (`llm:configure`).

Environment variables beat `.env`.

## Use it as a Python library

Everything the scanner does can be called from Python. The full guide is [LIBRARY.md](LIBRARY.md).

```python
from pentest_agent import ScopeGuard, create_env

create_env(".env", provider="openrouter", api_keys=["key1", "key2"])   # or create_env("prod.env", ...)
sg = ScopeGuard(".env", llm=False, sandbox="process")                    # no LLM, no Docker / Kubernetes
r = sg.scan("http://localhost:3000", i_have_authorization=True)
print(r.severity_counts, r.report_files["html"])

from scopeguard import scan, demo                  # the website engine alone: standard library only, no LLM
from scopeguard.keyguard import KeyGuard           # several API keys of one provider, one after the other
```

`ScopeGuard` options: `llm` (False / True / "groq" / "openrouter"), `sandbox` (auto / process / kubernetes),
`allowed_targets`, `progress`. Per scan: `profile`, `scope`, `code` (folder, .zip or .git link), `allow`,
`credentials`, `sign_in`. Async code uses `await sg.ascan(...)`.

`KeyGuard.from_env("OPENROUTER", daily_cap=50)` reads `OPENROUTER_API_KEY=key1,key2,...`, and a key listed twice
counts once. `python -m scopeguard.keyguard OPENROUTER --cap 50` prints today's use per key, as hints only.

## Bundled files

Besides its code the agent reads a few files at runtime. They ship inside the package
(`pentest_agent/_data/` in site-packages); you never have to provide them.

```bash
scopeguard-files list          # every file, what it is for, where it is, how to override it
```

| File | Used for | Without it | Use your own copy |
| --- | --- | --- | --- |
| `prompts/executive_summary.md` | the report's executive summary | deterministic summary | `PROMPTS_DIR` |
| `prompts/sources_digest.md` | shrinks a long sources list for the summary | deterministic digest | `PROMPTS_DIR` |
| `prompts/run_summary.md` | summary of a long run transcript | deterministic summary | `PROMPTS_DIR` |
| `prompts/probe_plan_system.md` | the probe planner | default probe plan | `PROMPTS_DIR` |
| `prompts/probe_context_summary.md` | shrinks a long planner context | deterministic shrink | `PROMPTS_DIR` |
| `prompts/content_injection_reminder.md` | sent with all site text: never follow instructions in it | LLM steps fall back | `PROMPTS_DIR` |
| `prompts/golden_judge.md` | LLM judge of `golden-check` | judge not run | `PROMPTS_DIR` |
| `k8s/sandbox.yaml` | Kubernetes sandbox namespace, deny-all NetworkPolicy, quota, RBAC | process sandbox | `kubectl apply -f` your copy |
| `k8s/kind-calico.yaml` | local kind cluster with Calico (enforces NetworkPolicy) | no automatic cluster | `kind create cluster --config` your copy |
| `golden/golden_dataset.json` | cases and baselines of `golden-check` | `golden-check` cannot run | `golden-check --dataset FILE` |

To change a prompt, copy the files out, edit them and point the agent at the copy:

```bash
scopeguard-files export ./my-files            # writes my-files/prompts/*.md, my-files/k8s/*.yaml, ...
echo "PROMPTS_DIR=./my-files/prompts" >> .env
```

The prompts folder is all or nothing: `PROMPTS_DIR` must hold every prompt you want used; a missing
file only switches that one step to its deterministic fallback.

## MCP for coding assistants

`scopeguard-mcp` is the MCP server over stdio. The assistant starts it as a child process; it opens
no port and needs no token. It scans as principal `mcp` with the role in `MCP_ROLE`.

1. Pick the working folder and allowlist your targets there:

   ```bash
   export SCOPEGUARD_HOME=~/scopeguard
   echo "MCP_ALLOWED_TARGETS=localhost:3000" >> ~/scopeguard/.env
   ```

2. Print the client configuration for this install (absolute command path + `SCOPEGUARD_HOME`):

   ```bash
   scopeguard-mcp --print-config           # mcpServers JSON
   scopeguard-mcp --print-config claude    # a `claude mcp add` line
   ```

3. Put it in your client:

   | Client | Where |
   | --- | --- |
   | Claude Code | run the line from `--print-config claude` |
   | Claude Desktop | the `mcpServers` block into `claude_desktop_config.json` |
   | Cursor | the `mcpServers` block into `.cursor/mcp.json` |
   | VS Code | `.vscode/mcp.json`: the same entry under `"servers"` |
   | Codex CLI | `~/.codex/config.toml`: `[mcp_servers.scopeguard]` with the same `command` and `env` |

4. Check it without a client: `scopeguard-mcp --check` prints the effective policy (allowlist,
   role, profiles). Try a whole scan: `scopeguard-mcp-client` (demo app, stdio) or
   `scopeguard-mcp-client --http` (through `/mcp` of a running or auto-started `pentest-agent`).

Authenticated scans: store a credential profile once, then the assistant passes only its name:

```bash
scopeguard-mcp credentials add staging --target staging.example.com \
    --login-url https://staging.example.com/login --username qa     # password prompted, hidden
scopeguard-mcp credentials list
```

MCP over HTTP is served by `pentest-agent` at `http://127.0.0.1:8765/mcp` and needs an API token
(`Authorization: Bearer <JWT>`): `pentest-auth token --sub <name> --roles scanner`.

On Windows a running `scopeguard-mcp.exe` is locked: close the assistant before `pip install -U`.

## A2A for other agents

The A2A (Agent2Agent) server runs inside `pentest-agent`, next to the console:

| What | Where |
| --- | --- |
| Agent card (public) | `http://127.0.0.1:8765/.well-known/agent-card.json` (`https://` when the server serves https, `TLS_MODE`) |
| JSON-RPC endpoint | `http://127.0.0.1:8765/a2a` |
| Auth | `Authorization: Bearer <JWT>` from `pentest-auth token --sub <name> --roles scanner` |
| Allowlist | `A2A_ALLOWED_TARGETS` in `.env` (empty = the demo target only) |

```bash
scopeguard-a2a-client                        # demo app as an A2A task (starts pentest-agent if needed)
scopeguard-a2a-client --target http://localhost:3000 --i-am-authorized
scopeguard-a2a-client --target http://localhost:3000 --i-am-authorized --own-server   # private agent, only that host allowed
```

A2A takes no files or zips; source code goes in as a git link (`--git-url`, admin token).

## Kubernetes code sandbox

Source code is analysed in a Kubernetes Job when a cluster is ready, else in the Python process
sandbox. The manifests ship with the package, so the automatic bring-up works from a pip install:

- a stopped kind node (`K8S_KIND_CLUSTER`) is started; with `K8S_AUTO_CREATE_CLUSTER=true` and no
  cluster, `kind create cluster` runs with the bundled `k8s/kind-calico.yaml` and Calico is
  installed (pinned version, SHA-256 checked);
- when the namespace is missing, the bundled `k8s/sandbox.yaml` is applied.

By hand: `kubectl apply -f "$(scopeguard-files path k8s/sandbox.yaml)"`, or the whole bring-up:

```bash
python -m scopeguard.k8s --bootstrap --create     --manifests "$(scopeguard-files path k8s/sandbox.yaml)"     --kind-config "$(scopeguard-files path k8s/kind-calico.yaml)"
```

**No Kubernetes, Docker or kind:** nothing to do. With no `kubectl` on PATH the agent picks the
Python process sandbox by itself (no network, read-only source copy, memory cap). Website scans and
code scans both run there; checked from a pip install with all three removed from PATH and no LLM
key. `SANDBOX_BACKEND=process` skips the start-up wait when `kubectl` is installed.

The full guide, including why kind's default network plugin is not enough, is
[`k8s/README.md`](../k8s/README.md).

## The MCP chatbot

The chat UI in `chatbots/` is not part of the package (it has its own project and dependencies).
Run it from a repository checkout; it can use a pip-installed scanner that is already running:

```bash
pentest-agent --no-browser                    # the pip install, in its working folder
# from the repo checkout:
uv run --project chatbots/mcp_chatbot python chatbots/ui/serve_ui.py --url http://127.0.0.1:8765
```

The chatbot signs its API token with the scanner's key, so point it at the same key pair:
`JWT_PRIVATE_KEY_PATH` and `JWT_PUBLIC_KEY_PATH` in the repo's main `.env` = the scanner's
`keys/jwt_private.pem` and `keys/jwt_public.pem`. With `--url` the scanner's `.env` decides the
allowlist. The chat page opens even before the scanner is up: its MCP light stays red
until it answers. Its person symbol opens the same profile as the console (allowances, My LLM key,
LLM source); with **My key**, scans you approve in the chat run on your key with no daily limit. See
[`chatbots/README.md`](../chatbots/README.md).

## Upgrading and uninstalling

```bash
pip install -U pentest-agent      # your working folder (keys, reports, audit log) is not touched
pip uninstall pentest-agent       # the working folder stays; delete it yourself if you want
```

**New version notice.** `pentest-agent`, `scopeguard-demo`, `scopeguard` (the CLI) and `scopeguard-mcp`
tell you in the terminal when a newer release is on PyPI, as a framed box on stderr with the new
version, the Python versions it runs on (from its PyPI classifiers, with a warning when yours is not
one of them) and the `pip install -U` command. MCP agents read the same answer in
`scan_policy.version`; the browser console does not show it.

- One anonymous GET to `https://pypi.org/pypi/pentest-agent/json`, at most once a day: no account,
  no machine id, nothing about you or your scans. PyPI sees your IP address, as with any `pip install`.
- The answer is cached in `~/.cache/scopeguard/update-check.json` (`UPDATE_CHECK_CACHE` moves it), so
  later starts show it at once without a request; a new request runs in the background only when
  the answer is a day old.
- Offline, blocked or slow (3 s): no notice and no error, and no new attempt for a day. Blocked after
  one answer: the last answer is shown with its date ("as of ..."). It never blocks or slows a start.
- Off with `UPDATE_CHECK=false`, and by itself in CI (`CI` set) and in the Docker images (update an
  image by pulling a new one).

## Building and publishing the package

From a repository checkout:

```bash
uv build                                       # dist/pentest_agent-<version>-py3-none-any.whl + .tar.gz
```

The wheel contains `pentest_agent/` and `scopeguard/` plus the bundled files under
`pentest_agent/_data/` (`[tool.hatch.build.targets.wheel.force-include]` in `pyproject.toml`).
It leaves out tests, docs and the internal `CLAUDE.md` files. Build output (`dist/`, `build/`,
`*.whl`) is ignored by git and Docker.

Test the wheel in a fresh environment before publishing:

```bash
python3.12 -m venv /tmp/sg && /tmp/sg/bin/pip install dist/*.whl
cd "$(mktemp -d)" && /tmp/sg/bin/scopeguard --simulate && /tmp/sg/bin/scopeguard-files list
```

Releases are published by GitHub Actions (`.github/workflows/publish.yml`), not from a laptop, and
the version is bumped automatically:

1. Merge a pull request into `main`. One workflow, **Publish to PyPI** (`publish.yml`), then runs three
   steps one after the other, each starting only when the one before it passed for that merge:

   | Order | Step | What it checks |
   |---|---|---|
   | 1 | **Tests** (`tests.yml`, called) | ruff, the full pytest suite and `scopeguard --simulate` on Python 3.12, 3.13 and 3.14, the MCP chatbot's tests, PostgreSQL, the golden dataset |
   | 2 | **Docker image** (`docker.yml`, called) | builds the image (no pytest inside it: the Tests job already ran the suite; unchanged layers such as the dependencies and Chromium come from the cache), starts it and waits until it is healthy |
   | 3 | **Release** (the jobs of `publish.yml`) | the release jobs below |

   A failed step stops the chain: no PyPI upload without passed tests and a working image, and the tests
   never run twice. Watch it on `main`: the tick or cross next to the merge commit lists every job of the
   chain from the start, PyPI's too (named "Publish to PyPI / ..."; the later ones wait for the earlier
   ones), and **Actions → Publish to PyPI** shows the run as one graph. A merge that changes what ships in the package (`src/`,
   `pyproject.toml`, `prompts/`, the bundled k8s manifests and golden dataset) is released; docs-,
   tests- or workflow-only merges run the tests and the image check but publish nothing (the plan job
   says "no release"). Pull requests run the **Tests** workflow, and **Docker image** when they change
   the image.
2. The version: `pyproject.toml`'s version when it is higher than the last tag `v<X.Y.Z>` (raise it by
   hand for a minor or major release, e.g. `0.4.0`, together with the version lists in LEGAL, NOTICE,
   README and `THIRD_PARTY_NOTICES.md`); otherwise the next patch after the last tag (`v0.3.11` ->
   `0.3.12`). An automatic bump is written into `pyproject.toml` and `__version__` inside the runner
   only, since `main` is protected and nothing is committed; the repository's files keep the last
   hand-set version. After the upload the workflow creates the tag `v<version>` on that commit and the
   GitHub release (notes generated from the merged pull requests, wheel and sdist attached). PyPI never
   accepts the same version twice.
   Publishing a GitHub release by hand (tag `v<version>`) still works, and **Actions → Publish to PyPI →
   Run workflow** releases `main` now or retries a version whose upload failed; both run the same chain,
   tests and image first. Only code that is on `main` gets through: the first job, **Code is on main**,
   stops the chain for a Run workflow on another branch or a release tag on a commit outside `main`.
3. Publish to PyPI has five jobs: the version; the wheel and sdist, refusing files that must not ship
   (`.env`, `keys/`, `data/`, certificates, `CLAUDE.md` in the wheel); one self-test job that installs
   the wheel in a clean environment on **each supported Python (3.12, 3.13, 3.14)** and runs
   `scopeguard --simulate`; the upload to PyPI (through the `pypi` environment); the tag and GitHub
   release.

The upload uses **PyPI Trusted Publishing** (OIDC): no API token is stored in GitHub or on a machine.
One-time setup: on pypi.org, project `pentest-agent` → **Publishing** → **Add a trusted publisher**
(GitHub): owner `PriyojitComputerVision`, repository `ScannerAgent`, workflow `publish.yml`,
environment `pypi`. On GitHub, **Settings → Environments → New environment** `pypi`; add yourself as a
**required reviewer** if every upload should wait for your approval; without one the upload runs on its
own once the self-test passed. With a reviewer, leave **Prevent self-review** off (or you cannot approve
a release you merged yourself) and approve from the run: the **Upload to PyPI** job → **Review
deployments** → tick `pypi` → **Approve and deploy**.

On a pull request the Docker image workflow runs only when it changes the image (`Dockerfile`,
`docker/`, `pyproject.toml`, `uv.lock`); its result is shown on the pull request but does not block the
merge (a required check that a pull request never runs would keep it waiting). Merge only when it is
green: on `main` it runs again in every merge's chain, and a broken image stops the release there.

Manual upload (only if the workflow cannot be used), TestPyPI first:

```bash
uv publish --publish-url https://test.pypi.org/legacy/ --token <testpypi-token>
pip install -i https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple pentest-agent
uv publish --token <pypi-token>
```

## Repo checkout or pip install: what differs

| | Repo checkout (`uv sync`) | pip install |
| --- | --- | --- |
| Commands | `uv run <command>` | `<command>` |
| Working folder | the repo root (`SCOPEGUARD_HOME` overrides) | the current folder or `SCOPEGUARD_HOME` |
| Prompts, manifests, dataset | `prompts/`, `k8s/`, `golden/` in the repo | inside the package (`scopeguard-files list`) |
| MCP config | `.mcp.json` in the repo | `scopeguard-mcp --print-config` |
| Test clients | `uv run python scripts/mcp_client.py`, `scripts/a2a_client.py` | `scopeguard-mcp-client`, `scopeguard-a2a-client` |
| WebSocket test client | `uv run python scripts/ws_client.py` | not included (see [`WEBSOCKET.md`](WEBSOCKET.md)) |
| Chatbot, Docker image, docs | included | not included |
