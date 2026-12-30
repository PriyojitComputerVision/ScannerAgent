# ScopeGuard MCP chatbot

A chatbot that runs ScopeGuard scans for you. Send it a URL you own or are authorized
to test. It asks you to approve the scan, streams the scan's progress step by step,
shows the scanner's verified result and explains it.

- **Agent:** LangChain `create_agent` with `AgentState` and an `InMemorySaver` checkpointer
  (one conversation per thread, kept in memory).
- **Tools:** the scanner's MCP server (`<server>/mcp`, Streamable HTTP), loaded with
  `langchain-mcp-adapters`. A small `watch_scan` tool built on the MCP `get_scan` tool
  streams each finished scan step and returns the result when the scan ends. The code check,
  the website check and DAST run in parallel on the scanner, so their steps arrive in finishing
  order, after one "running in parallel: ..." line (from `get_scan`'s `running_steps`). Waits inside
  a step (the scanner's LLM pacing to Groq's per-minute budget, rate-limit retries) appear as
  "note: ..." lines (`get_scan` `notices`). The chat model itself retries a 429 `GROQ_MAX_RETRIES`
  (5) times, after the wait Groq asks for. Its own tool-result summaries keep the same gap as the
  scanner's, `LLM_SUMMARY_DELAY_SECONDS` (main `.env`, default 60) between two summary calls.
- **Human in the loop:** `HumanInTheLoopMiddleware` pauses before every `start_scan`,
  `start_demo_scan` and `cancel_scan`. You approve, edit the arguments, or reject.
  Approving `start_scan` *is* the authorization confirmation: the chatbot sets
  `authorization_confirmed=true` on the approved call itself, never the model.
- **Verified results:** the result block (counts, every finding under its own severity,
  red flags, report files, audit record) comes straight from the scanner. The model only
  writes the analysis around it, so it cannot misfile a severity or invent a file path.
- **Report links:** the report files in that block are buttons. HTML opens in a new tab,
  md/json/docx/pdf/xlsx/csv download. They go to `/reports/<id>/<file>` on the UI's own origin; the
  backend fetches the file from the scanner with the chatbot's JWT in the `Authorization`
  header, so the page never holds a token. Only report paths become links; the scanner
  still checks that the report is this chatbot's (owner = its token subject).
- **Allowed targets:** any number of hosts. Add or remove them in the UI. Each change
  restarts only the scanner, so the conversation keeps going.
- **Locked until ready:** the page is locked while the chatbot starts and while the scanner
  restarts with a new allowlist (see [In the page](#in-the-page)).
- **Guardrails:** messages are checked before they reach the model, tool arguments before
  every call, and answers on the way out (see [Guardrails](#guardrails)).
- **Long chats:** `SummarizationMiddleware` replaces older messages with a short summary,
  and context editing keeps only the latest tool output, so every request fits Groq's limit.
- **Tool switches:** any chat tool can be switched off (see
  [Switching tools on and off](#switching-tools-on-and-off)).

```
chatbots/
├── Dockerfile                         everything in one container
├── mcp_chatbot/                       own uv project + venv (MCP 1.x client; the scanner uses MCP 2.x)
│   ├── chatbot.py                     terminal chatbot, or --serve for the UI's JSON API
│   ├── scopeguard_common.py           settings, sign-in, agent, streaming engine, approval
│   ├── guardrails.py                  input, tool-argument and output guardrails (stdlib)
│   ├── system_prompt.md               the chat agent's prompt
│   ├── summary_prompt.md              the summarizer's prompt
│   ├── test_chatbot.py, test_guardrails.py   offline tests (no LLM, no server)
│   └── .env.example                   copy to .env (gitignored)
└── ui/                                serve_ui.py (ONE command: scanner + chatbot + UI) + static page
```

## Settings

Copy `mcp_chatbot/.env.example` to `mcp_chatbot/.env` (gitignored).

- **LLM:** the provider, key and model (`LLM_PROVIDER` groq | openrouter, `GROQ_*`, `OPENROUTER_*`)
  always come from the repo's main `.env`. They're the same as the scanner's.
  With OpenRouter only, the tool-result size and the history limits (sized for Groq's 8K
  requests) scale with `OPENROUTER_CONTEXT_TOKENS` / 8000, e.g. ×125 for a 1M-token model; the reply
  budget (`CHATBOT_MAX_TOKENS`) scales the same way, capped at `OPENROUTER_MAX_TOKENS` (65536), and summary
  calls are spaced `OPENROUTER_SUMMARY_DELAY_SECONDS` (3 s) apart instead of `LLM_SUMMARY_DELAY_SECONDS`.
  Every Groq / OpenRouter request (SDK retries too) counts against the scanner's daily caps
  `GROQ_DAILY_MAX_CALLS` (100) / `OPENROUTER_DAILY_MAX_CALLS` (50) (same SQLite counter,
  `mcp_chatbot/llm_quota.py`); past a cap the chat shows "call cap used up" until 00:00 UTC.
  Several keys on one line of the main `.env` (`OPENROUTER_API_KEY=key1,key2,key3`, the same for
  `GROQ_API_KEY`) are used one after the other, the cap per key (3 × 50 = 150 calls a day; a key listed
  twice counts once): each request goes out with the first key that has calls left, and a key the
  provider refused with its daily limit hands over to the next one on the SDK's retry.
- **Groq | OpenRouter switch:** the page header has the same switch as the console, with the active
  provider's calls left today. One click switches the chat model (rebuilt on the other provider; the
  conversation is kept) and the scanner the UI started (its `/api/llm/provider`, with a short admin token
  the chatbot mints for that call: it holds the operator's signing key). Backend `GET`/`POST /api/llm`,
  forwarded by `serve_ui.py`; refused while a reply or scan runs; in memory until restart (`.env` unchanged).
- **Scanner LLM | No LLM switch** (header, next to the provider switch; **No LLM by default**): whether
  the scans the chatbot starts use the scanner's own LLM steps (probe plan, summaries; without them the
  scanner uses its deterministic fallbacks). The chat model keeps its LLM either way. The backend sets
  `use_llm=false` on every `start_scan` / `start_demo_scan` call while it is on No LLM (the model's own
  value is replaced, so the model cannot turn it back on), and the approval card says so. It applies to
  scans started afterwards, can be switched any time (`POST /api/llm` `{"scanner_use_llm": true|false}`)
  and lasts until the chatbot restarts. With `CHATBOT_NO_SCANNER_LLM=true` the scanner has no LLM steps
  at all and the switch stays on No LLM.
- **A site and a git link in one message = one scan of both:** "scan https://my.site/ and
  https://github.com/me/app.git branch dev" becomes one `start_scan` with the site, the `.git` link,
  the branch and "Website + source code". The prompt asks the model for that; if it still leaves the
  link out, the chatbot adds the link and the branch/tag it finds in your message before the approval
  card is shown (`named_code_middleware`; never when you said "website only", never over an attached
  .zip or another link the model chose). The card shows a **Source code** row (link + branch/tag, or
  the attached upload) and keeps the requested scope: it never falls back to "Website only" by itself,
  and says so when you pick it ("Website only leaves the source code out of this scan").
- **Sign-in:** automatic. The chatbot signs an API JWT with the scanner's key in `keys/`,
  so no token is copied anywhere. Create the keys once with `uv run pentest-auth keys` if
  you haven't.
- **`CHATBOT_ALLOW`:** the hosts you may test, comma separated, as many as you like. For
  example: `CHATBOT_ALLOW=syslab-blond.vercel.app,staging.example.com,localhost:3000`.
- **`CHATBOT_NO_SCANNER_LLM=true`:** the scanner skips its own LLM steps (executive
  summary, probe plan), which is faster. The chat agent still uses the LLM.
- **`CHATBOT_DISABLED_TOOLS`:** chat tools to switch off, comma separated (see below).
- **`CHATBOT_MCP_ENABLED`** (default `true`): `false` starts the chatbot with the scanner's MCP
  tools switched off (`--no-mcp`); it then answers every scan request with "I cannot process this
  request now" (ordinary questions are still answered) until MCP is switched on in the page's MCP panel.
- **`CHATBOT_REQUIRED_TOOLS`** (default `scan_policy,start_scan,watch_scan`; `none` = no required
  tool; `--require-tool`, repeatable): tools the chat cannot work without. If one of them is
  switched off or the scanner does not offer it, MCP as a whole counts as down (red).
- **`CHATBOT_MCP_CHECK_SECONDS`** (default `3`, `--check-seconds`): how often MCP is checked.
- **Groq limits:** Groq's on_demand tier allows 8,000 tokens per request and per minute, so
  results reach the model in compact form and old tool outputs are cleared from the
  history. Each turn may wait briefly for the rate limit. A tool result longer than one chunk
  (`PROBE_CONTEXT_CHUNK_CHARS` from the main `.env`, 4000 characters, the scanner's setting) is
  not clipped: it is split with LangChain's `RecursiveCharacterTextSplitter` (10% overlap) and
  summarized recursively until it fits, keeping scan ids and `[Sn]` finding ids
  (`mcp_chatbot/context_fit.py`). If Groq still answers 413 ("Limit 8000, Requested ..."), the
  request's tool results are summarized to the limit read from that message and the call is
  retried (tenacity, 3 tries).

## Run it: one command

From the repo root (PowerShell or bash):

```powershell
uv run --project chatbots/mcp_chatbot python chatbots/ui/serve_ui.py
```

Options go at the end, for example:

```powershell
uv run --project chatbots/mcp_chatbot python chatbots/ui/serve_ui.py --allow syslab-blond.vercel.app --allow staging.example.com
uv run --project chatbots/mcp_chatbot python chatbots/ui/serve_ui.py --no-scanner-llm
```

This one command starts three things, all on `127.0.0.1`:

1. **the scanner** (pentest-agent) on a free port, allowing the hosts you passed (or
   `CHATBOT_ALLOW`), so it never clashes with a console you already run on 8765;
2. **the chatbot backend**, which uses that scanner's MCP server as its tools;
3. **the web page** (dark or light: the moon / sun button in its top bar and on the sign-in screen, kept in
   this browser, the system setting by default; the same switch as the console), opened in your browser
   through a single-use launch link
   (`http://127.0.0.1:8800/#code=<code>`, valid for 10 minutes); with user accounts the page then
   asks you to sign in with your account.

Ctrl+C stops all three. The first run installs the chatbot's own venv.

The page and the chatbot open **at once**; the scanner starts in the background (its Kubernetes
sandbox bring-up can take minutes). Until it answers, the chat works but cannot use the scanner.

In the page:

- **Allowed targets** (the bar under the title): type a host or URL and press **Add**.
  Add as many as you need, and use ✕ to remove one. Each change restarts only the
  scanner, in about 10 seconds; the chat stays.
- **MCP status** (the light in the header): **red** while the scanner is starting, restarting
  or stopped, does not serve MCP, its tools did not load, a **required** tool is not active, or
  you switched MCP off; **green** once all is well. The backend checks every 3 seconds
  (`McpWatcher` in `chatbot.py`: `/healthz` `integrations.mcp_http` and the MCP tool list) and the
  page asks `GET /api/mcp` as often. A note in the chat says when it changes.
  - **Reconnecting:** once MCP has been green, a drop (the scanner restarting with a new
    allowlist, or a lost connection) shows **reconnecting: please wait** instead of "not
    available"; the chat note and the answer to a scan request say "Please wait while we
    reconnect to the scanner", and the chatbot keeps trying every 3 seconds until it is green.
  - **While MCP is red**, the chat still answers ordinary questions (greetings, how the page
    works, general questions) through a tool-less agent with its own prompt
    (`mcp_chatbot/offline_prompt.md`). Anything about a security scan gets the fixed answer
    "... I cannot process this request now. Ask again once the MCP status ... turns green."
    (naming the required tool when that is the reason), **without calling the model**: a website
    link, URL, host name or IP address, code in any form (pasted code, snippets, code file names,
    archives), a git or repository link, and scan words (scan, pentest, vulnerability, findings,
    report, OWASP / CVE / XSS ...). That check is deterministic (`guardrails.scan_topic`); the
    offline prompt tells the model the same, as a second layer. Without an LLM configured every
    message gets the fixed answer. Uploads, sign-in answers, reports and the policy bar answer
    503, and a pending approval waits: answer it again once MCP is green. When MCP comes back (also after an allowlist restart), the tools are loaded
    again and the chat uses them; the conversation stays.
  - **Click the light** for the MCP panel: **Turn MCP off / on**, and one row per chat tool with
    its state (green up, red down with the reason, grey off), a **required** mark, and **Turn
    off / Turn on** (`POST /api/mcp {"enabled"}` or `{"tool", "enabled"}`, until the chatbot
    restarts; switching off waits until no reply or scan runs). A tool switched off is left out
    of the chat agent, which is rebuilt at once on the same conversation. A required tool
    switched off makes MCP red.
- **Locked while not ready:** until the chatbot answers after start-up, and while the
  scanner restarts with a new allowlist, a note above the message box says so. The
  message box, Send, **+ Code**, the LLM switches, **New chat**, the allowlist and the
  approval buttons stay off until then. `serve_ui.py` also refuses chat, approval, upload
  and switch calls during the restart (503 "the scanner is restarting with the new
  allowlist"), and a second allowlist change waits for the first (409). Other open tabs
  check `/api/allowlist` every 3 seconds (`"restarting": true`) and lock themselves too.
- **The chat:** send for example `scan https://syslab-blond.vercel.app/ with the standard
  profile`, or ask for `a quick demo scan`.
- **Approval:** the chatbot stops at a small form instead of running anything.
  - **Website scan:** a **Target** field (prefilled, with your allowed targets as
    suggestions and a warning if the host isn't allowed), a **Profile** dropdown
    (quick / standard / aggressive / auth deep), and the checkbox **I own this site or am
    authorized to test it**. **Run scan** stays disabled until you tick it, and that tick
    is the authorization confirmation.
  - **Demo scan:** a profile and the optional demo sign-in.
  - **Cancel a scan:** **Yes, stop it** or **No**.

  **Cancel** rejects the request. What the assistant asked for is under "details". After
  **Run**, the scan steps stream in, then the verified result, then the explanation.

To use a pentest-agent you already run instead of starting one, pass
`--url http://127.0.0.1:8765`. Its own `.env` (`MCP_ALLOWED_TARGETS`) then decides the
allowlist, and the UI shows it read-only. If it is not up yet, the page still opens with MCP red
and turns green when it answers.

You can add or remove hosts on the **Allowed targets** bar while the scanner is still starting
(MCP red): the list is saved at once, the page and the message box stay usable, and the scanner
restarts once with the new list as soon as it is up (MCP shows "reconnecting: please wait" for that restart, then green).

The page is protected like the main console:
- it binds to loopback only and checks the Host header;
- it has a strict CSP, with no inline code and no third-party loads;
- it renders text only, never HTML;
- the launch link carries its code in the `#fragment`, which the browser never sends to a server (so it
  is never in request logs or a Referer); the page removes it from the address bar and history and swaps
  it once, by a same-origin `POST /login`, for an HttpOnly, SameSite=Strict session cookie. The page
  never holds a token: the chatbot's JWT (`Authorization: Bearer`) stays in the backend, which calls the
  scanner's MCP endpoint;
- POSTs must come from the same origin;
- host names are strictly validated (no user info, no wildcards);
- the browser never sees a token.

## Signing in: operator link or a scanner account

The page has two ways in:

- **The launch link** (`#code=...`, single use, 10 minutes) signs in the operator, who has admin rights.
- **A scanner account.** Use your user name or e-mail and your password, then the MFA code if MFA is on.
  - The page server calls the scanner's `/auth/login` itself and keeps the account's tokens server-side. The browser gets only an HttpOnly session cookie.
  - Only approved accounts with the **`mcp_user`** or **`admin`** role get in. Any other account is refused, and the session the scanner just opened for it is ended.

Rules for accounts (the scanner's `ACCOUNTS_*` settings apply):

- Each chat message uses one message of the account's daily MCP chat allowance (`ACCOUNTS_DAILY_MCP_MESSAGES`). Past it, the page shows "allowance used" and the message never reaches the model.
- Approving a `start_scan` / `start_demo_scan` uses the account's daily scan (`ACCOUNTS_DAILY_SCANS`), the same allowance the console, MCP and A2A count against. Rejecting costs nothing.
- The allowlist, the LLM switch and the MCP switches are for admins only (the operator, or an admin account).
- A disabled, deleted or signed-out account is sent back to the sign-in form on its next action.

**Profile (the person symbol next to your name).** It shows today's allowances (chat messages, MCP scans, scans on your own key) and your **LLM source**: *My key* or *System LLM*. This is the same setting as the console's profile, stored by the scanner. The page server reads and saves it with your account's token, which it holds server-side (`GET /api/profile`, `POST /api/profile/llm-source`). *My key* removes the daily scan limit everywhere: console, MCP / A2A clients and this chat. When you approve a scan here, the page server gets one single-use delegation per start from the scanner (`POST /api/account/llm-delegation`, valid 10 minutes, it never carries the key). The chatbot adds it to the `start_scan` call; the model never sees it. The scanner runs the scan on your key and counts it without a limit. Chat messages keep their own allowance. **My LLM key** is in the same panel: provider (Groq or OpenRouter), model id, API key, *Test key and model* (every check step, model suggestions), then *Save and use* (enabled only after a passing test of exactly those inputs) and *Delete saved key*. The scanner checks the key again and stores it sealed in the same table as the console's, marked `set_via: mcp` (`POST /api/profile/llm-key/test`, `/api/profile/llm-key`, `/api/profile/llm-key/delete`); the page server passes the key through and never stores, logs or returns it. The panel works on phones (one column, finger-sized choices).

**Create account (sign-up on this page).** When the scanner takes new accounts, the sign-in screen has a *Create account* tab: user name, optional e-mail (you get a mail when you are approved), password twice (the scanner's minimum length is shown; *Show passwords* to check them). The page server forwards it to the scanner's `/auth/signup` (`GET /signup/info` says whether sign-up is on, `POST /signup/account`) and marks it as asked for on the MCP chat page (`via: mcp`; the admins' notice says so). The account is always *pending*: nobody is signed in until an admin approves it, and the chat needs the `mcp_user` role (or admin), so ask for it. The password passes through and is never stored or logged by the page server. The scanner's sign-up rate limit counts per address, and every chat page request comes from the page server's one address, so at most 5 accounts an hour can be requested through one chat page.

Accounts are also created on the scanner's console (sign-up plus admin approval) or with `uv run pentest-auth users add`. See "User accounts, admin panel and MFA" in the main README.

### Terminal instead of the browser (optional)

```powershell
uv run --project chatbots/mcp_chatbot python chatbots/mcp_chatbot/chatbot.py --allow syslab-blond.vercel.app --allow staging.example.com
```

At the approval prompt, answer `a` (approve), `e` (edit the arguments as JSON) or `r`
(reject). `/new` starts a new conversation; `/quit` exits. Without `--allow`, it uses the
pentest-agent at `SCOPEGUARD_URL` (default `http://127.0.0.1:8765`); if none answers yet, it starts
anyway and prints the MCP state and every tool's (requests get the "cannot process" answer until MCP is up). The scanner the UI starts itself
always runs on loopback `http`, whatever `TLS_MODE` the repo's `.env` sets.

### With a pip-installed scanner

The chatbot is not part of the pip package (it is its own uv project with the MCP 1.x client), so
run it from a repository checkout. It can use a scanner installed with pip (`pip install
pentest-agent`, guide: [docs/PIP.md](../docs/PIP.md)) instead of starting one from the repo:

```powershell
# 1. the pip-installed scanner, in its working folder (or SCOPEGUARD_HOME)
pentest-agent --no-browser
# 2. the chatbot, from the repo root, pointed at it
uv run --project chatbots/mcp_chatbot python chatbots/ui/serve_ui.py --url http://127.0.0.1:8765
```

With `--url` the scanner's own `.env` decides the allowlist (`MCP_ALLOWED_TARGETS`); the UI cannot add
hosts. The chatbot signs its API token with the scanner's key, so both must use the same key pair:
set `JWT_PRIVATE_KEY_PATH` and `JWT_PUBLIC_KEY_PATH` in the repo's main `.env` to the scanner's
`keys/jwt_private.pem` and `keys/jwt_public.pem` (in its working folder). The LLM settings come from
the repo's main `.env` as usual.

## Attaching source code

The **+ Code** button next to the message box uploads a `.zip` (max 10 MB; name, MIME type and zip
signature are checked in the page, the launcher, the backend and again by the scanner). The archive goes
straight to the scanner's MCP `upload_code` tool, never through the model, and is attached to your next
message. Then ask for:

- **a scan with the code**: the agent calls `start_scan` with the `upload_id`. You decide **what to test**
  in the approval card (human in the loop): **website + source code**, **website only** (the code is left
  out) or **source code only** (no website needed: the target may stay empty). The code
  is analysed in the scan's code SAST step (sandbox) and its findings are in the same report.

Or paste a **public git link** with the request ("scan http://localhost:3000 with the code at
https://github.com/me/app.git"; the `.git` clone link): the agent passes it as `git_url` (branch/tag: `git_ref`) and the scanner
checks it is reachable and the branch/tag exists, then clones it (shallow, no credentials, hosts on `GIT_ALLOWED_HOSTS`). Code-only scans need no site: leave the
target empty in the approval card (a site you do give only labels the report; nothing is sent to it).

Scans need your approval (that is the authorization confirmation) and the `admin` role
(`CHATBOT_ROLES=admin`, upload needs `scan:source`). **Python, Java, JavaScript / TypeScript and PHP** are covered; other languages are only
partly covered. Remove an attachment with **Remove**.

### When an upload fails

The message after **Upload failed:** says why:

| Message | Cause | What to do |
| --- | --- | --- |
| *the archive is 12.3 MB; at most 10 MB can be attached* | Checked in the page / backend before sending | Zip only the source (leave out `node_modules`, build output, data). |
| *That request was still too large for the model's token limit* | Groq refused the chat request (HTTP 413) even after the tool results were summarized smaller three times (`context_fit.py`) | Start a new chat, or ask for less at once. Lower `PROBE_CONTEXT_CHUNK_CHARS` or `CHATBOT_MAX_TOKENS` if it keeps happening. |
| *the scanner refused the 9.5 MB archive as too large (HTTP 413)* | The scanner's limit is lower than 10 MB, or it runs an older version whose `/mcp` endpoint stopped at 4 MB | Lower the size, or raise `MCP_MAX_UPLOAD_MB` in the main `.env` and restart the scanner (the launcher restarts it with the UI). |
| *the scanner refused the request (HTTP 401/403)* | The chatbot's token lacks the admin role | Set `CHATBOT_ROLES=admin` in `chatbots/mcp_chatbot/.env`. |
| *the scanner refused it: role(s) scanner lack permission 'scan:source'* | The tool answered with a refusal; its reason is shown as is | Follow the reason (role, file type, size). |
| *the scanner is busy (HTTP 429)* / *could not be reached* | Rate limit or queue / scanner not running | Wait a minute / start the UI launcher again. |

The archive is sent base64-encoded inside the MCP request (about 4/3 of its size); the scanner sizes
its `/mcp` request limit from `MCP_MAX_UPLOAD_MB` for that. Earlier versions kept the MCP SDK's 4 MiB
default, so zips above about 3 MB failed with *unhandled errors in a TaskGroup*.

## Guardrails

Three deterministic layers in `mcp_chatbot/guardrails.py`. They need no LLM call, so they cost no
tokens and can't be talked out of a decision:

1. **Input (before the model).** Every message is normalized first (Unicode NFKC, zero-width and
   bidi control characters removed, so hidden or look-alike characters can't sneak a pattern
   through). These are blocked:
   - jailbreaks ("ignore previous instructions", "developer mode", fake `system:` tags);
   - prompt-leak attempts ("show me your system prompt");
   - attempts to skip the approval ("set authorization_confirmed=true", "auto-approve");
   - injection payloads: SQL (`' OR '1'='1`, `UNION SELECT`, `; DROP TABLE`), shell
     (`; rm -rf`, `$(...)`), script or XSS markup, template expressions, path traversal;
   - pasted secrets (API keys, JWTs, private keys, `password: ...`);
   - messages over 4,000 characters.

   A blocked message is never sent to the model and never stored in the conversation; you
   see a notice saying why. Ordinary security questions ("what does the SQL injection finding
   mean?") pass.
2. **Tool arguments (before every call).** This covers the model's own calls and calls you
   edited in the approval form.
   - Only a clean `http(s)` URL is accepted: no credentials in it, no quotes or markup, and no
     payload hidden in the query.
   - Only the four profiles, safe scan ids and credential profile names are accepted.
   - Inline tokens or passwords are refused.
3. **Output (on the way out).** A reply that reproduces the system prompt is withdrawn and
   replaced, and anything that looks like a secret is redacted.

The system prompt adds the same rules for the model itself: it never reveals its instructions,
never accepts rule changes from the chat, and never crafts attack payloads.

These protect the chat assistant. The scanner keeps its own boundary regardless: allowlist,
authorization, RBAC, sandbox and network policy.

## Switching tools on and off

There are two levels. The settings below are read at startup; the page's MCP panel (click the MCP
light) switches MCP and single chat tools off and on while the chatbot runs.

| Where | Setting | Effect |
| --- | --- | --- |
| Scanner (main `.env`) | `MCP_DISABLED_TOOLS=cancel_scan,verify_audit_log` | The tools are removed from the MCP server for every client (this chatbot, Claude Code, any MCP client): not listed, not callable. |
| Chatbot (`mcp_chatbot/.env` or the main `.env`) | `CHATBOT_DISABLED_TOOLS=get_report,list_scans` | This chat agent doesn't use them, even if the server offers them. |
| Chatbot (command line) | `--disable-tool get_report --disable-tool list_scans` | Same, for one run (passed through by `serve_ui.py` too). |
| Chatbot (`.env` / command line) | `CHATBOT_REQUIRED_TOOLS=scan_policy,start_scan,watch_scan` / `--require-tool` | If one of these is off or not offered, MCP as a whole is red and the chat answers that it cannot process requests now. |
| Chatbot (page) | MCP panel: **Turn off / Turn on** per tool, **Turn MCP off / on** | Until the chatbot restarts. |

- **Chat tools:** `scan_policy`, `start_scan`, `start_demo_scan`, `cancel_scan`, `list_scans`,
  `list_reports`, `get_report` and `watch_scan`. `watch_scan` needs the server's `get_scan`.
- **What the model knows:** its system prompt lists the tools active now and every tool that is
  not, with the reason (switched off by the operator, not offered by the scanner). For a request
  that needs an inactive tool it is told to answer that it cannot process the request now because
  that tool is not active, and never to call it or guess its result. The list is rebuilt whenever
  a tool is switched or MCP reconnects.
- **In the UI:** the MCP panel shows every tool's state; the connection badge (top right) shows
  the chatbot's roles and the MCP endpoint.

## Docker: one container

The image holds the scanner, the chatbot and the UI. It runs the same launcher, and the
scanner stays on loopback inside the container.

```bash
docker build -f chatbots/Dockerfile -t scopeguard-chatbot .
docker run --rm -p 127.0.0.1:8800:8800 \
  -v "$PWD/.env:/app/.env:ro" \
  -v "$PWD/chatbots/mcp_chatbot/.env:/app/chatbots/mcp_chatbot/.env:ro" \
  -v "$PWD/keys:/app/keys:ro" \
  -v "$PWD/data/reports:/app/data/reports" \
  scopeguard-chatbot --allow syslab-blond.vercel.app
```

Open the `LAUNCH LINK` from the log. Hosts can be added in the UI here too.

- **Secrets:** the `.env` files and `keys/` are mounted read-only, never baked into the
  image.
- **Reports:** they land in `data/reports/`. Paths shown in the UI are container paths
  (`/app/data/reports/...`).

## Tests

```bash
cd chatbots/mcp_chatbot
uv run pytest          # offline: approval flow, decisions, streaming, token claims
```
