# Setup and troubleshooting

## Connect the MCP server

Run every command from the repo root of scopeguard-agent; the server resolves `.env`, `data/`
and `keys/` from there.

| Client | Config |
| --- | --- |
| Claude Code | `.mcp.json` in the repo (approve "scopeguard" once), or `claude mcp add scopeguard -- uv --directory REPO run --no-sync python -m pentest_agent.mcp_server.server` |
| Cursor | `.cursor/mcp.json`: `{"mcpServers": {"scopeguard": {"command": "uv", "args": ["--directory", "REPO", "run", "--no-sync", "python", "-m", "pentest_agent.mcp_server.server"]}}}` |
| VS Code | `.vscode/mcp.json`: `{"servers": {"scopeguard": {"type": "stdio", "command": "uv", "args": ["--directory", "REPO", "run", "--no-sync", "python", "-m", "pentest_agent.mcp_server.server"]}}}` |
| HTTP clients | `http://127.0.0.1:8765/mcp` with `Authorization: Bearer <JWT>` (the server starts with `uv run pentest-agent`); `https://` when the server serves https (`TLS_MODE`) (trust `keys/tls/ca.pem`) |

Launch through `python -m` with `--no-sync`, not the `scopeguard-mcp` script: on Windows a running `scopeguard-mcp.exe` is locked, and every later `uv run`/`uv sync` would fail with os error 32 while the client is open. Run `uv sync` once before the first launch.

Check the effective policy without a client: `uv run scopeguard-mcp --check`.

**Installed with pip instead of the repo** (no uv needed): the commands are on PATH without
`uv run`. Set `SCOPEGUARD_HOME` to the folder holding `.env`, `keys/` and `data/`, then
`scopeguard-mcp --print-config` (JSON) or `scopeguard-mcp --print-config claude` (Claude Code)
prints the client config for that install. `scopeguard-mcp --check`, `scopeguard-mcp credentials
...`, `scopeguard-mcp-client` and `scopeguard-a2a-client` work the same. Full guide: `docs/PIP.md`
in the repository.

**First start of the server** (`pentest-agent`, also after `pip install`): with no settings file in
the folder, a terminal guide offers to create `.env` (or use / rename another file:
`pentest-agent --env-file prod.env`, or `SCOPEGUARD_ENV_FILE`) and asks the LLM provider, its key
(hidden) and the hosts agents may scan (`MCP_ALLOWED_TARGETS` / `A2A_ALLOWED_TARGETS`).
`pentest-agent --setup` asks again; `--no-setup` never asks. The user runs these in their own terminal:
never type an API key into the chat for them.

**Sign-in window** (SSO pauses, `sign_in.views.default` = `browser`): needs Playwright on the agent's
machine, no Docker: `pip install "pentest-agent[playwright]"` (same as `[browser]`; `[all]` adds
PostgreSQL). An installed Edge or Chrome is used as is; with no usable browser the next start offers to
download Playwright's Chromium, or `pentest-agent --install-browsers [chromium|firefox|webkit|all]`
downloads it. Without a browser the scan still offers the session / token hand-over.

**Docker** (optional; the agent runs without it): the image runs the test suite once, when it is
built, and stamps the code it tested. A start with the same code skips the tests and serves at once
(`docker logs` says "pytest already passed for this code at build time"); a start that stops with
exit 3 and "rebuild the image" means the code changed since the build. Build on a low-memory PC with
`--build-arg PYTEST_WORKERS=2`; the health check turns healthy within seconds of the server answering.

**New version notice**: the commands print a framed box in the terminal when PyPI has a newer
release (its version, the Python versions it runs on, `pip install -U pentest-agent`), and agents
read it in `scan_policy.version`. One anonymous request to PyPI at most once a day, cached in
`~/.cache/scopeguard/update-check.json`, silent offline. `UPDATE_CHECK=false` turns it off; CI and
the Docker images (update by pulling a new image) have it off already.

## Operator settings (`.env`, restart after a change)

| Setting | Meaning |
| --- | --- |
| `MCP_ALLOWED_TARGETS` / `A2A_ALLOWED_TARGETS` | The hosts agents may scan, comma separated. A bare host allows any port; `host:port` allows only that port. Empty means the demo app only. |
| `MCP_ROLE` | Role for stdio MCP. `scanner` allows quick and standard scans and reading reports. `admin` adds aggressive profiles, credentials, upload tests and the audit log. Over HTTP the token's roles apply instead. |
| `MCP_ALLOW_INLINE_CREDENTIALS` / `A2A_ALLOW_INLINE_CREDENTIALS` | Accept raw JWT or password values in calls. Off by default, because those values land in the transcript. |
| `UPDATE_CHECK` | `false` stops the once-a-day PyPI check behind the new version notice and `scan_policy.version` (default on; off in CI and Docker). |
| `MCP_DISABLED_TOOLS` | MCP tools to switch off, comma separated (e.g. `cancel_scan,verify_audit_log`). A switched-off tool is not listed and cannot be called, over HTTP and stdio. Empty means all tools are on. `scopeguard-mcp --check` shows the result. |

## Credential profiles

The operator types the secret into a hidden prompt; it is never typed into the chat:

```
uv run scopeguard-mcp credentials add NAME --target HOST --login-url URL --username USER \
    --username-field FIELD --password-field FIELD     # form login
uv run scopeguard-mcp credentials add NAME --target HOST   # JWT profile (token prompted)
uv run scopeguard-mcp credentials list
```

The field names must match the login form's `name="..."` attributes; check them in the
browser's dev tools.

A profile only works for its own hosts. If the run shows `signed_in: false`, the red flags say
why, for example "the login form came back": wrong credentials or wrong field names.

## Watch a scan, event by event

```
uv run python scripts/mcp_client.py                      # stdio MCP, demo app
uv run python scripts/mcp_client.py --sign-in --profile standard --delay 2
uv run python scripts/mcp_client.py --target URL --i-am-authorized [--credentials NAME]
uv run python scripts/a2a_client.py --target URL --i-am-authorized --profile standard
```

The scripts allowlist `--target` for a server they start themselves. If a shared agent doesn't
list the host, they start a private agent for the run.

## Common refusals

| Message | What to tell the user |
| --- | --- |
| "No targets are allowlisted" / "Not on the operator allowlist" | Add the host to `*_ALLOWED_TARGETS` in `.env` and restart the server. |
| `sign_in.sign_in_window: false` and a notice "No sign-in window: Playwright is not installed" or "Sign-in window: ... no browser could be started" (`get_scan.notices`) | Tell the user to run `pip install "pentest-agent[playwright]"` and `pentest-agent --install-browsers`, then restart; meanwhile hand over a session with a credential profile. |
| "authorization_confirmed must be true" | Ask the user to confirm ownership or permission, then retry once with `true`. |
| "lack permission 'scan:aggressive'" or "'scan:authenticated'" | Use quick or standard, or have the operator set `MCP_ROLE=admin`. Over HTTP, use a token with the admin role. |
| "no credential profile 'X'" | Have the operator run `credentials add` (above). |
| "belongs to H, never sent to another host" | The credential profile is bound to another host. Use the right profile. |
| "Cannot resolve" / "Refusing to scan ... metadata" | DNS failed, or the target is a blocked address. Check the URL. |
| "still running (one scan at a time)" | Wait with `get_scan`, or `cancel_scan` the other scan. |
| "Unknown scan profile ..." | Use one of `quick`, `standard`, `aggressive`, `auth_deep`. |
| A tool is missing / "Unknown tool" | The operator switched it off with `MCP_DISABLED_TOOLS`. Tell the user; don't work around it. |
