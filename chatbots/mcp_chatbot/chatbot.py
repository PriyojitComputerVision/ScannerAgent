"""ScopeGuard chatbot over MCP: LangChain create_agent + langchain-mcp-adapters.

The ScopeGuard MCP server (Streamable HTTP at <server>/mcp, part of `pentest-agent`)
is loaded as LangChain tools with MultiServerMCPClient. The agent uses AgentState
and an InMemorySaver checkpointer; HumanInTheLoopMiddleware pauses before every
start_scan / start_demo_scan / cancel_scan until a human approves, edits or rejects.

Run from this folder (its own venv, MCP 1.x client):

    uv run python chatbot.py                                   # chat in the console
    uv run python chatbot.py --allow syslab-blond.vercel.app   # private server allowlisting your host
    uv run python chatbot.py --allow HOST --no-scanner-llm      # quick check: scanner without its LLM steps
    uv run python chatbot.py --url http://127.0.0.1:8765        # an already running pentest-agent
    uv run python chatbot.py --serve --port 8801                # JSON API for chatbots/ui
    uv run python chatbot.py --serve --require-tool start_scan  # MCP is down without this tool

The chatbot starts at once, also when no scanner answers yet: MCP shows red (GET /api/mcp), the chat
answers that it cannot process requests now, and the tools are loaded as soon as the scanner's MCP
answers (McpWatcher). MCP and every chat tool can be switched off (CHATBOT_MCP_ENABLED / --no-mcp,
CHATBOT_DISABLED_TOOLS / --disable-tool, or the page's MCP panel); a REQUIRED tool
(CHATBOT_REQUIRED_TOOLS / --require-tool) that is off or not offered makes MCP as a whole red.

Sign-in is automatic: an API JWT signed with the repo's key (keys/), the same
LLM provider, key and settings as the scanner (repo .env: LLM_PROVIDER, GROQ_* / OPENROUTER_*).
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import sys

from scopeguard_common import (
    MAX_FINDINGS,
    RECONNECTING_DETAIL,
    REPO,
    Engine,
    TokenMinter,
    bearer_auth,
    compact_scan_result,
    console_loop,
    fetch_report,
    health,
    host_of,
    load_settings,
    log,
    mcp_json,
    quiet_connection_resets,
    run_api,
    scan_result_markdown,
    scanner_llm,
    scanner_server,
)

NAME = "ScopeGuard MCP chatbot"


# MCP tools the model may call directly. get_scan is used through watch_scan, which
# streams progress and returns a compact result (Groq's per-request token limit).
MODEL_TOOLS = ("scan_policy", "start_scan", "start_demo_scan", "cancel_scan", "list_scans", "list_reports",
               "get_report")
# upload_code is never given to the model (a base64 archive in the prompt): the UI calls it directly.
POLL_SECONDS = 5


async def load_mcp_tools(base: str, minter: TokenMinter) -> list:
    """The scanner's MCP tools as LangChain tools (Streamable HTTP, fresh JWT per request)."""
    from langchain_mcp_adapters.client import MultiServerMCPClient

    client = MultiServerMCPClient({
        "scopeguard": {"transport": "streamable_http", "url": f"{base}/mcp", "auth": bearer_auth(minter)},
    })
    return await client.get_tools()


def make_watch_scan(get_scan):
    """A tool on top of the MCP get_scan tool: streams each finished scan step as an
    update while the scan runs, then returns the full result in compact form."""
    from langchain_core.tools import tool
    from langgraph.config import get_stream_writer

    @tool
    async def watch_scan(scan_id: str) -> str:
        """Follow a running scan until it ends, streaming each finished step to the user, and
        return the full result: severity counts, every finding (grouped), red flags, the
        executive summary, report files and the audit record. Call it right after a scan starts."""
        write = get_stream_writer()
        seen = 0
        announced = None  # the sign-in pause already shown to the user
        methods_shown = False
        parallel_shown = None  # the parallel steps already announced
        notices_seen = 0  # status events (LLM pacing / rate-limit waits) already shown
        while True:
            data = mcp_json(await get_scan.ainvoke({"scan_id": scan_id, "wait_seconds": POLL_SECONDS,
                                                    "max_findings": 0}))
            if "steps_completed" not in data:  # refusal / unknown scan: hand the text to the model
                return str(data.get("text") or data)[:2000]
            for step in data["steps_completed"][seen:]:
                seen += 1
                write({"text": f"{step.get('node')} done (phase {step.get('phase')}, "
                               f"{step.get('at_seconds')}s)"})
            notices = data.get("notices") or []
            for notice in notices[notices_seen:] if notices_seen <= len(notices) else notices:
                write({"text": f"note: {notice.get('message')}"})
            notices_seen = len(notices)
            running = [str(r) for r in data.get("running_steps") or []]
            if running and parallel_shown is None:  # code check, website check and DAST run together
                parallel_shown = running
                write({"text": "running in parallel: " + ", ".join(running)})
            methods = data.get("login_methods") or {}
            if methods and not methods_shown and methods.get("kind") not in (None, "none"):
                methods_shown = True
                kinds = {"password": "a password form only", "sso": "SSO only",  # nosec B105 - UI labels, not secrets
                         "password_and_sso": "both a password form and SSO"}  # nosec B105 - UI label
                kind = str(methods.get("kind"))
                write({"text": f"sign-in found: {kinds.get(kind, kind)}"
                               + (f" (identity provider {methods['idp_host']})" if methods.get("idp_host") else "")})
            if data.get("status") == "input_required":
                # SSO / MFA: the UI shows a sign-in card (open the page, enter a code or a session
                # profile, or skip; Esc skips). Its answer goes straight to MCP, never through the model.
                pause = data.get("sign_in") or {}
                if pause and pause != announced:
                    announced = pause
                    write({"sign_in": {"scan_id": scan_id, **pause}})
                    write({"text": f"scan waits for sign-in ({pause.get('kind')}): {pause.get('evidence') or ''}"})
                await asyncio.sleep(POLL_SECONDS)
                continue
            if data.get("status") != "running":
                break
        final = mcp_json(await get_scan.ainvoke({"scan_id": scan_id, "wait_seconds": 0,
                                                 "max_findings": MAX_FINDINGS}))
        write({"text": f"scan {final.get('status')}: {final.get('findings_total', 0)} finding(s) "
                       f"{final.get('severity_counts', {})}"})
        # The user sees the scanner's own result (exact severities, real file paths); the model
        # gets the same data compactly and writes only the analysis.
        write({"scan_result": scan_result_markdown(final)})
        return ("The verified result block below has ALREADY been shown to the user (all findings under "
                "their severities, report files, audit record). Do not repeat that list.\n\n"
                + compact_scan_result(final))

    return watch_scan


# Every tool the chat agent can have; switch any of them off with CHATBOT_DISABLED_TOOLS
# (chatbot .env) or --disable-tool. The server can also switch MCP tools off for everyone
# (MCP_DISABLED_TOOLS in the main .env); those are simply not offered.
CHATBOT_TOOL_NAMES = (*MODEL_TOOLS, "watch_scan")


def parse_disabled(raw: str | list[str] | None) -> tuple[set[str], list[str]]:
    items = raw if isinstance(raw, list) else (raw or "").replace(";", ",").split(",")
    names = {n.strip() for n in items if n and n.strip()}
    return {n for n in names if n in CHATBOT_TOOL_NAMES}, sorted(n for n in names if n not in CHATBOT_TOOL_NAMES)


def select_tools(server_tools: dict, disabled: set[str]) -> tuple[list, dict]:
    """The chat agent's tools: what the server offers, minus what is switched off here.
    watch_scan needs the server's get_scan. Returns (tools, report for the UI/log)."""
    tools = [server_tools[n] for n in MODEL_TOOLS if n in server_tools and n not in disabled]
    if "watch_scan" not in disabled and "get_scan" in server_tools:
        tools.append(make_watch_scan(server_tools["get_scan"]))
    on = [t.name for t in tools]
    report = {"enabled": on,
              "disabled_here": sorted(disabled),
              "not_offered_by_server": sorted(n for n in CHATBOT_TOOL_NAMES
                                              if n not in on and n not in disabled)}
    if ({"start_scan", "start_demo_scan"} & set(on)) and "watch_scan" not in on:
        log.warning("Scans can start but cannot be followed: watch_scan is off or the server disabled get_scan.")
    return tools, report


# Tools without which the chat cannot do its job: if one of them is switched off here or not offered
# by the scanner, MCP as a whole counts as down (CHATBOT_REQUIRED_TOOLS / --require-tool).
DEFAULT_REQUIRED_TOOLS = ("scan_policy", "start_scan", "watch_scan")


def parse_required(raw: str | list[str] | None) -> tuple[set[str], list[str]]:
    """CHATBOT_REQUIRED_TOOLS / --require-tool: empty = DEFAULT_REQUIRED_TOOLS, "none" = no required tool."""
    if isinstance(raw, list) and raw == ["none"] or isinstance(raw, str) and raw.strip().lower() == "none":
        return set(), []
    if not raw or (isinstance(raw, str) and not raw.strip()):
        return set(DEFAULT_REQUIRED_TOOLS), []
    return parse_disabled(raw)


def tool_states(disabled: set[str], required: set[str], enabled: list[str], reason: str = "") -> list[dict]:
    """Every chat tool's state for the page and the prompt: up, off (switched off here) or down (with
    ``reason`` when MCP itself is not connected, else not offered by the scanner)."""
    out = []
    for name in CHATBOT_TOOL_NAMES:
        if name in disabled:
            status, why = "off", "switched off by the operator"
        elif reason:
            status, why = "down", reason
        elif name in enabled:
            status, why = "up", ""
        else:
            status = "down"
            why = ("needs get_scan, which the scanner does not offer" if name == "watch_scan"
                   else "not offered by the scanner")
        out.append({"name": name, "required": name in required, "enabled": name not in disabled,
                    "status": status, "why": why})
    return out


def attach_tools(engine: Engine, server_tools: dict, disabled: set[str] | None = None,
                 required: set[str] | None = None) -> None:
    """Give the engine the scanner's MCP tools minus the switched-off ones and rebuild the chat agent
    (same conversation store; the prompt names every inactive tool). MCP is up only when every
    required tool is active."""
    disabled, required = disabled or set(), required or set()
    tools, report = select_tools(server_tools, disabled)
    log.warning("Chatbot tools on: %s", ", ".join(report["enabled"]) or "none")
    engine.tools_report = report
    engine.tool_states = tool_states(disabled, required, report["enabled"])
    engine.rebuild(tools, {t["name"]: t["why"] for t in engine.tool_states if t["status"] != "up"})
    engine.policy = engine.upload = engine.sign_in = None

    if "scan_policy" in server_tools and "scan_policy" not in disabled:
        async def policy() -> dict:  # for the UI's Allowed targets bar: straight from MCP, no LLM
            return mcp_json(await server_tools["scan_policy"].ainvoke({}))

        engine.policy = policy
    if "upload_code" in server_tools:
        async def upload(filename: str, content_base64: str, idempotency_key: str | None = None) -> dict:
            args = {"filename": filename, "content_base64": content_base64}
            if idempotency_key:
                args["idempotency_key"] = idempotency_key
            return mcp_json(await server_tools["upload_code"].ainvoke(args))

        engine.upload = upload
    if "submit_sign_in" in server_tools:
        async def sign_in(scan_id: str, action: str, code: str | None = None,
                          credentials: str | None = None) -> dict:
            """The user's answer to a scan's sign-in pause, straight to MCP (never via the model)."""
            if action == "skip" and "skip_sign_in" in server_tools:
                return mcp_json(await server_tools["skip_sign_in"].ainvoke({"scan_id": scan_id}))
            args = {"scan_id": scan_id, "action": action}
            if code:
                args["code"] = code
            if credentials:
                args["credentials"] = credentials
            return mcp_json(await server_tools["submit_sign_in"].ainvoke(args))

        engine.sign_in = sign_in
    missing = [t for t in engine.tool_states if t["required"] and t["status"] != "up"]
    if missing:
        engine.set_mcp("down", "required tool(s) not active: "
                       + "; ".join(f"{t['name']} ({t['why']})" for t in missing),
                       required_down=[t["name"] for t in missing])
    else:
        engine.set_mcp("up", f"{len(tools)} tool(s) active")


class McpWatcher:
    """Keeps the engine's MCP state current, every ``interval`` seconds, from the scanner's /healthz
    (integrations.mcp_http) and its MCP tool list.

    MCP turns green once the tools are loaded and every required tool is active; then the chat agent
    is (re)built with them. When the scanner stops answering (stopped, or restarting with a new
    allowlist) MCP turns red: scan requests get the "cannot process this request now" answer and other
    questions go to the tool-less offline agent until it is green again (tools reloaded on reconnect). Tool switches from the page apply at once."""

    def __init__(self, engine: Engine, base: str, minter: TokenMinter, disabled: set[str] | None = None,
                 required: set[str] | None = None, interval: float = 3.0):
        self.engine, self.base, self.minter = engine, base, minter
        self.disabled = set(disabled or ())
        self.required = set(required if required is not None else DEFAULT_REQUIRED_TOOLS)
        self.interval = max(0.5, interval)
        self.server_tools: dict | None = None  # the last loaded tools; None = not connected
        self.was_up = False  # MCP was up once: a later drop is "reconnecting", not "down"
        engine.mcp["endpoint"] = f"{base}/mcp"
        engine.switch_tool = self.switch_tool
        self._disconnected("checking the scanner")

    def _disconnected(self, reason: str) -> None:
        self.server_tools = None
        self.engine.tool_states = tool_states(self.disabled, self.required, [], reason)

    async def check(self) -> None:
        engine = self.engine
        if not engine.mcp["enabled"]:
            engine.set_mcp("off", "switched off by the operator")
            self._disconnected("MCP is switched off")
            return
        data = await asyncio.to_thread(health, self.base)
        if data is None:
            if self.was_up:  # a restart (new allowlist) or a dropped connection: keep trying, ask to wait
                engine.set_mcp("reconnecting", RECONNECTING_DETAIL)
                self._disconnected(RECONNECTING_DETAIL)
            else:
                engine.set_mcp("down", f"the scanner at {self.base} is not answering (starting or stopped)")
                self._disconnected("the scanner is not answering")
        elif not ((data.get("integrations") or {}).get("mcp_http")):
            engine.set_mcp("down", "the scanner does not serve MCP over HTTP (switched off in its .env)")
            self._disconnected("the scanner does not serve MCP")
        elif self.server_tools is None:
            await self._connect()

    async def _connect(self) -> None:
        try:
            server_tools = {t.name: t for t in await load_mcp_tools(self.base, self.minter)}
        except Exception as exc:  # noqa: BLE001 - shown in the UI; retried on the next check
            if self.was_up:
                self.engine.set_mcp("reconnecting", RECONNECTING_DETAIL)
                self._disconnected(RECONNECTING_DETAIL)
            else:
                self.engine.set_mcp("down", f"MCP tools did not load yet ({type(exc).__name__})")
                self._disconnected("MCP tools did not load")
            return
        self.server_tools = server_tools
        self.was_up = True
        attach_tools(self.engine, server_tools, self.disabled, self.required)

    def switch_tool(self, name: str, enabled: bool) -> None:
        """The page's per-tool switch (until restart): the agent is rebuilt without (or with) it at once;
        a required tool switched off turns MCP red."""
        if name not in CHATBOT_TOOL_NAMES:
            raise ValueError(f"unknown tool {name!r}; tools: {', '.join(CHATBOT_TOOL_NAMES)}")
        (self.disabled.discard if enabled else self.disabled.add)(name)
        log.warning("Chat tool %s switched %s by the operator", name, "on" if enabled else "off")
        if self.server_tools is not None and self.engine.mcp["enabled"]:
            attach_tools(self.engine, self.server_tools, self.disabled, self.required)
        else:
            reason = next((t["why"] for t in self.engine.tool_states if t["status"] == "down"), "")
            self.engine.tool_states = tool_states(self.disabled, self.required, [], reason or "MCP is not connected")

    async def run(self) -> None:
        while True:
            try:
                await self.check()
            except Exception as exc:  # noqa: BLE001 - the watcher never stops
                log.warning("MCP check failed: %s", type(exc).__name__)
            await asyncio.sleep(self.interval)


async def make_engine(base: str, roles: list[str], disabled: set[str] | None = None,
                      required: set[str] | None = None, mcp: bool = True, interval: float = 3.0) -> Engine:
    """The chat engine, at once: no waiting for the scanner. Its MCP tools arrive when the scanner's
    MCP answers (McpWatcher, started here on the running loop)."""
    minter = TokenMinter(load_settings(), "mcp-chatbot", roles)
    engine = Engine(None)
    engine.scanner_llm = lambda provider=None: scanner_llm(base, load_settings(), provider)
    engine.report = lambda session_id, filename: fetch_report(base, minter, session_id, filename)
    engine.set_mcp_enabled(mcp)
    watcher = McpWatcher(engine, base, minter, disabled, required, interval)
    engine.watcher = watcher
    engine.watch_task = asyncio.get_running_loop().create_task(watcher.run())
    return engine


def flag(value: str | None, default: bool = True) -> bool:
    """A true/false setting from .env (empty = default)."""
    raw = (value or "").strip().lower()
    return default if not raw else raw not in ("0", "false", "no", "off")


def main(argv: list[str] | None = None) -> int:
    quiet_connection_resets()  # a peer dropping its connection is not an error (Windows asyncio)
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            with contextlib.suppress(ValueError):
                stream.reconfigure(encoding="utf-8", errors="replace")
    env = load_settings().env  # defaults: this folder's .env, then the repo's .env
    ap = argparse.ArgumentParser(description=NAME)
    ap.add_argument("--url", default=env.get("SCOPEGUARD_URL") or "http://127.0.0.1:8765",
                    help="ScopeGuard server (pentest-agent) base URL (SCOPEGUARD_URL)")
    ap.add_argument("--allow", action="append", default=None, metavar="HOST_OR_URL",
                    help="start a private server that allowlists only these hosts (repeatable; CHATBOT_ALLOW)")
    ap.add_argument("--allow-none", action="store_true",
                    help="never start a private server (ignore CHATBOT_ALLOW); used by the UI, which runs the scanner")
    ap.add_argument("--start-server", action="store_true", help="start pentest-agent at --url if none answers")
    ap.add_argument("--no-scanner-llm", action="store_true",
                    help="the server this chatbot starts runs without its own LLM steps (faster check); "
                         "the chat agent still uses the LLM")
    ap.add_argument("--roles", default=env.get("CHATBOT_ROLES") or "scanner",
                    help="token roles, e.g. scanner or admin (CHATBOT_ROLES, default scanner)")
    ap.add_argument("--disable-tool", action="append", default=None, metavar="TOOL",
                    help="switch a chat tool off (repeatable; default CHATBOT_DISABLED_TOOLS). Tools: "
                         + ", ".join(CHATBOT_TOOL_NAMES))
    ap.add_argument("--no-mcp", action="store_true",
                    help="start with the MCP tools off (CHATBOT_MCP_ENABLED=false): the chat answers that it "
                         "cannot process requests; switch on in the page")
    ap.add_argument("--require-tool", action="append", default=None, metavar="TOOL",
                    help="a tool MCP cannot work without: off or not offered = MCP down (repeatable; default "
                         "CHATBOT_REQUIRED_TOOLS, else " + ",".join(DEFAULT_REQUIRED_TOOLS) + ")")
    ap.add_argument("--check-seconds", type=float,
                    default=float(env.get("CHATBOT_MCP_CHECK_SECONDS") or 3),
                    help="seconds between MCP checks (CHATBOT_MCP_CHECK_SECONDS, default 3)")
    ap.add_argument("--serve", action="store_true", help="serve the JSON API for chatbots/ui instead of the console")
    ap.add_argument("--port", type=int, default=8801, help="API port with --serve (default 8801)")
    a = ap.parse_args(argv)
    a.no_scanner_llm = a.no_scanner_llm or env.get("CHATBOT_NO_SCANNER_LLM", "").lower() == "true"
    roles = [r.strip() for r in a.roles.split(",") if r.strip()]
    hosts = [] if a.allow_none else (a.allow if a.allow is not None else (env.get("CHATBOT_ALLOW") or "").split(","))
    allow = [host_of(h.strip()) for h in hosts if h.strip()]
    disabled, unknown = parse_disabled(a.disable_tool if a.disable_tool is not None
                                       else env.get("CHATBOT_DISABLED_TOOLS", ""))
    required, unknown_required = parse_required(a.require_tool if a.require_tool is not None
                                                else env.get("CHATBOT_REQUIRED_TOOLS"))
    unknown += unknown_required
    if unknown:
        print(f"Unknown tool name(s) ignored: {', '.join(unknown)}. Valid: {', '.join(CHATBOT_TOOL_NAMES)}",
              file=sys.stderr)

    with scanner_server(a.url, allow, a.start_server, scanner_llm=not a.no_scanner_llm) as base:
        info = {"name": NAME, "kind": "mcp", "server": base, "endpoint": f"{base}/mcp", "roles": roles,
                "allowlisted": allow or "from the server's .env", "repo": str(REPO),
                "scanner_llm": not a.no_scanner_llm}
        mcp_on = not a.no_mcp and flag(env.get("CHATBOT_MCP_ENABLED"))

        async def build() -> Engine:
            return await make_engine(base, roles, disabled, required, mcp=mcp_on, interval=a.check_seconds)

        if a.serve:
            run_api(build, info, a.port)
            return 0

        async def chat():
            engine = await build()
            await engine.watcher.check()  # the console shows the state right away
            view = engine.mcp_view()
            print(f"MCP {view['status']}" + (f" ({view['detail']})" if view["detail"] else "") + " · tools: "
                  + ", ".join(f"{t['name']} {t['status']}" + (" (required)" if t["required"] else "")
                              for t in view["tools"]))
            await console_loop(engine, f"{NAME} - tools from {base}/mcp (roles {', '.join(roles)})")

        asyncio.run(chat())
    return 0


if __name__ == "__main__":
    sys.exit(main())
