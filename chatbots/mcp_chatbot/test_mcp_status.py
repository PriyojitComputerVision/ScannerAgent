"""MCP state: the chatbot starts without the scanner, answers that it cannot process requests while
MCP is red, loads the tools once the scanner's MCP answers, and every tool can be switched off; a
REQUIRED tool that is off or not offered makes MCP as a whole red (no server, no LLM)."""
from __future__ import annotations

import importlib.util
import pathlib

import pytest
from langchain_core.tools import tool

import chatbot
import scopeguard_common as sc

UP = {"status": "ok", "integrations": {"mcp_http": True, "a2a": True}}


class Minter:
    def token(self) -> str:
        return "t"


def _tool(name):
    @tool(name)
    async def t() -> str:
        """A scanner tool."""
        return "{}"
    return t


ALL = [_tool(n) for n in ("scan_policy", "start_scan", "start_demo_scan", "cancel_scan", "list_scans",
                          "list_reports", "get_report", "get_scan")]


class NoModel:
    """Fails the test if the chat model is ever reached."""

    checkpointer = None

    async def astream(self, *a, **k):
        raise AssertionError("the model must not be called while MCP is not up")
        yield  # pragma: no cover


def _watcher(monkeypatch, healthz, tools=None, mcp=True, disabled=(), required=None):
    built = []
    monkeypatch.setattr(chatbot, "health", lambda base: healthz)

    async def load(base, minter):
        if tools is None:
            raise ConnectionError("no MCP")
        return tools

    monkeypatch.setattr(chatbot, "load_mcp_tools", load)
    monkeypatch.setattr(sc, "build_agent", lambda tools, **k: built.append((tools, k.get("inactive"))) or NoModel())
    engine = sc.Engine(None)
    engine.set_mcp_enabled(mcp)
    watcher = chatbot.McpWatcher(engine, "http://127.0.0.1:9", Minter(), set(disabled), required)
    return engine, watcher, built


def _states(engine):
    return {t["name"]: t for t in engine.mcp_view()["tools"]}


def test_a_new_engine_without_tools_is_red_and_one_built_with_an_agent_is_green():
    assert not sc.Engine(None).mcp_up and sc.Engine(None).mcp_view()["status"] == "connecting"
    assert sc.Engine(NoModel()).mcp_up  # tests / console with tools given up front


async def test_while_mcp_is_red_the_chat_answers_it_cannot_process_without_calling_the_model():
    engine = sc.Engine(None)
    events: list[dict] = []
    await engine.send("t1", "scan https://app.example.test/", events.append)
    answer = next(e for e in events if e["type"] == "answer")
    assert "cannot process this request now" in answer["text"] and answer["unavailable"] == "mcp"
    engine.set_mcp_enabled(False)
    events.clear()
    await engine.send("t1", "please check my website", events.append)
    assert "switched off" in next(e for e in events if e["type"] == "answer")["text"]


class OfflineModel:
    """The tool-less agent used while MCP is down: records what it was asked, answers plainly."""

    def __init__(self):
        self.asked: list[str] = []

    async def astream(self, payload, config, stream_mode=None):
        from langchain_core.messages import AIMessage

        self.asked.append(payload["messages"][0]["content"])
        yield "updates", {"model": {"messages": [AIMessage(content="Hi! I am here.")]}}


@pytest.mark.parametrize("message", [
    "scan https://syslab-blond.vercel.app/",
    "check syslab-blond.vercel.app please",
    "what about https://github.com/owner/repo.git on branch main",
    "git@github.com:owner/repo.git",
    "look at this: ```def total(a, b): return a + b```",
    "is this ok? import requests",
    "review app.py for me",
    "can you pentest my site",
    "is my web app vulnerable to XSS?",
    "show me the findings of the last report",
    "open 127.0.0.1:3000",
])
async def test_while_mcp_is_red_scan_links_and_code_get_the_fixed_answer_without_the_model(monkeypatch, message):
    offline = OfflineModel()
    monkeypatch.setattr(sc, "build_offline_agent", lambda **kw: offline)
    engine = sc.Engine(None)
    events: list[dict] = []
    await engine.send("t1", message, events.append)
    answer = next(e for e in events if e["type"] == "answer")
    assert "cannot process this request now" in answer["text"] and answer["topic"]
    assert offline.asked == []  # the model never saw it


@pytest.mark.parametrize("message", ["hello, are you there?", "what is the capital of France?",
                                     "how are you today", "write me a short poem about autumn"])
async def test_while_mcp_is_red_ordinary_questions_are_answered_normally(monkeypatch, message):
    offline = OfflineModel()
    monkeypatch.setattr(sc, "build_offline_agent", lambda **kw: offline)
    engine = sc.Engine(None)
    events: list[dict] = []
    await engine.send("t1", message, events.append)
    answer = next(e for e in events if e["type"] == "answer")
    assert answer["text"] == "Hi! I am here." and offline.asked == [message]
    assert events[-1]["type"] == "done"


async def test_without_a_model_every_message_gets_the_fixed_answer_while_mcp_is_red():
    engine = sc.Engine(None)  # conftest: build_offline_agent fails, as with no LLM configured
    events: list[dict] = []
    await engine.send("t1", "hello", events.append)
    assert "cannot process this request now" in next(e for e in events if e["type"] == "answer")["text"]


def test_the_offline_prompt_forbids_scans_links_code_and_git_links():
    text = sc.load_prompt("offline_prompt").lower()
    for phrase in ("no tools", "website link", "source code in any form", "git links",
                   "cannot process this request now", "never claim that a scan ran"):
        assert phrase in text


async def test_a_pending_approval_waits_while_mcp_is_red():
    engine = sc.Engine(None)
    engine.pending["t1"] = [{"name": "start_scan", "args": {}}]
    events: list[dict] = []
    await engine.decide("t1", [{"type": "approve"}], events.append)
    assert events[0]["kind"] == "mcp_unavailable" and engine.pending["t1"]


async def test_scanner_not_answering_keeps_mcp_and_every_tool_red(monkeypatch):
    engine, watcher, built = _watcher(monkeypatch, healthz=None)
    await watcher.check()
    view = engine.mcp_view()
    assert view["status"] == "down" and not view["ok"] and not built
    assert {t["status"] for t in view["tools"]} == {"down"}


async def test_scanner_up_loads_the_tools_and_turns_green_and_reconnects(monkeypatch):
    engine, watcher, built = _watcher(monkeypatch, UP, tools=ALL)
    await watcher.check()
    assert engine.mcp_up and {t["status"] for t in engine.mcp_view()["tools"]} == {"up"}
    assert _states(engine)["start_scan"]["required"] and not _states(engine)["list_reports"]["required"]
    await watcher.check()  # still up: no reload
    assert len(built) == 1
    monkeypatch.setattr(chatbot, "health", lambda base: None)
    await watcher.check()
    assert not engine.mcp_up and engine.unavailable_text()
    monkeypatch.setattr(chatbot, "health", lambda base: UP)
    await watcher.check()
    assert engine.mcp_up and len(built) == 2


async def test_an_optional_tool_switched_off_leaves_mcp_green_and_the_model_is_told(monkeypatch):
    engine, watcher, built = _watcher(monkeypatch, UP, tools=ALL)
    await watcher.check()
    watcher.switch_tool("list_reports", False)
    assert engine.mcp_up
    assert _states(engine)["list_reports"] == {"name": "list_reports", "required": False, "enabled": False,
                                               "status": "off", "why": "switched off by the operator"}
    tools, inactive = built[-1]
    assert "list_reports" not in [t.name for t in tools] and "list_reports" in inactive
    watcher.switch_tool("list_reports", True)
    assert _states(engine)["list_reports"]["status"] == "up" and "list_reports" not in built[-1][1]


async def test_a_required_tool_switched_off_turns_the_whole_mcp_red(monkeypatch):
    engine, watcher, _ = _watcher(monkeypatch, UP, tools=ALL)
    await watcher.check()
    watcher.switch_tool("start_scan", False)
    view = engine.mcp_view()
    assert view["status"] == "down" and view["required_down"] == ["start_scan"] and not engine.mcp_up
    events: list[dict] = []
    await engine.send("t1", "run a demo scan", events.append)
    assert "start_scan" in next(e for e in events if e["type"] == "answer")["text"]
    watcher.switch_tool("start_scan", True)
    assert engine.mcp_up


async def test_a_required_tool_the_scanner_does_not_offer_turns_mcp_red(monkeypatch):
    without_get_scan = [t for t in ALL if t.name != "get_scan"]  # watch_scan needs it
    engine, watcher, _ = _watcher(monkeypatch, UP, tools=without_get_scan)
    await watcher.check()
    assert engine.mcp_view()["required_down"] == ["watch_scan"]
    assert "get_scan" in _states(engine)["watch_scan"]["why"]
    engine2, watcher2, _ = _watcher(monkeypatch, UP, tools=without_get_scan, required={"start_scan"})
    await watcher2.check()
    assert engine2.mcp_up  # watch_scan is down but not required here


async def test_tools_switched_off_at_start_and_mcp_switch(monkeypatch):
    engine, watcher, built = _watcher(monkeypatch, UP, tools=ALL, mcp=False, disabled={"get_report"})
    await watcher.check()
    assert engine.mcp_view()["status"] == "off" and not built
    assert _states(engine)["get_report"]["status"] == "off"
    engine.set_mcp_enabled(True)
    assert engine.mcp_view()["status"] == "connecting"
    await watcher.check()
    assert engine.mcp_up and _states(engine)["get_report"]["status"] == "off"


async def test_mcp_tools_not_loading_yet_stays_red(monkeypatch):
    engine, watcher, _ = _watcher(monkeypatch, UP, tools=None)
    await watcher.check()
    assert engine.mcp_view()["status"] == "down" and "did not load" in engine.mcp_view()["detail"]


async def test_scanner_without_mcp_http_is_red(monkeypatch):
    engine, watcher, _ = _watcher(monkeypatch, {"integrations": {"mcp_http": False}}, tools=ALL)
    await watcher.check()
    assert engine.mcp_view()["status"] == "down" and "does not serve MCP" in engine.mcp_view()["detail"]


def test_unknown_tool_or_state_is_refused(monkeypatch):
    engine, watcher, _ = _watcher(monkeypatch, UP, tools=ALL)
    with pytest.raises(ValueError):
        watcher.switch_tool("rm_rf", False)
    with pytest.raises(ValueError):
        engine.set_mcp("green")


def test_required_tools_setting():
    assert chatbot.parse_required(None) == (set(chatbot.DEFAULT_REQUIRED_TOOLS), [])
    assert chatbot.parse_required("") == (set(chatbot.DEFAULT_REQUIRED_TOOLS), [])
    assert chatbot.parse_required("none") == (set(), [])
    assert chatbot.parse_required("start_scan,bogus") == ({"start_scan"}, ["bogus"])
    assert chatbot.parse_required(["get_report"]) == ({"get_report"}, [])


def test_env_flags():
    assert chatbot.flag(None) and chatbot.flag("") and chatbot.flag("true")
    assert not chatbot.flag("false") and not chatbot.flag("0") and not chatbot.flag("off")


def test_the_prompt_names_inactive_tools():
    note = sc.tool_availability_note(["start_scan"], {"get_report": "not offered by the scanner"})
    assert "Tools active now: start_scan." in note and "get_report (not offered by the scanner)" in note
    assert "cannot process this request now" in note


def test_scanner_server_no_longer_exits_when_nothing_answers(monkeypatch):
    monkeypatch.setattr(sc, "healthy", lambda base: False)
    with sc.scanner_server("http://127.0.0.1:9", [], start=False) as base:
        assert base == "http://127.0.0.1:9"


def _serve_ui():
    spec = importlib.util.spec_from_file_location("serve_ui", pathlib.Path(__file__).parents[1] / "ui" / "serve_ui.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_launcher_starts_the_scanner_in_the_background(monkeypatch):
    import threading

    mod = _serve_ui()
    release = threading.Event()

    class Proc:
        def poll(self):
            return None

    monkeypatch.setattr(mod.subprocess, "Popen", lambda cmd, **kw: Proc())
    monkeypatch.setattr(mod, "healthy", lambda base: release.is_set())
    monkeypatch.setattr(mod, "LOGS", pathlib.Path(__import__("tempfile").mkdtemp()))
    scanner = mod.Scanner(12345, [], scanner_llm=True)
    thread = scanner.start_in_background()  # returns at once
    assert scanner.state in ("stopped", "starting") and thread.is_alive()
    release.set()
    thread.join(10)
    assert scanner.state == "up"
    assert "mcp" in mod.API_GET and "mcp" in mod.API_POST and "integrations" not in mod.API_GET



def test_hosts_added_while_starting_are_applied_once_the_scanner_is_up(monkeypatch):
    """The Allowed targets bar works during start-up: the list is kept and the scanner restarts with it."""
    import threading

    mod = _serve_ui()
    release = threading.Event()
    started: list[str] = []

    class Proc:
        def poll(self):
            return None

    def popen(cmd, env=None, **kw):
        started.append(env["MCP_ALLOWED_TARGETS"])
        return Proc()

    monkeypatch.setattr(mod.subprocess, "Popen", popen)
    monkeypatch.setattr(mod, "healthy", lambda base: release.is_set())
    monkeypatch.setattr(mod, "stop", lambda proc, **kw: None)
    monkeypatch.setattr(mod, "LOGS", pathlib.Path(__import__("tempfile").mkdtemp()))
    scanner = mod.Scanner(1, [], scanner_llm=True)
    thread = scanner.start_in_background()
    while not started:
        thread.join(0.05)
    assert scanner.state == "starting"
    scanner.queue_hosts(["syslab.example"])  # no lock needed, returns at once
    assert scanner.hosts == ["syslab.example"]
    release.set()
    thread.join(10)
    assert scanner.state == "up"
    assert started == ["", "syslab.example"]
    assert scanner.started_hosts == ["syslab.example"]

def test_the_page_has_no_a2a():
    static = pathlib.Path(__file__).parents[1] / "ui" / "static"
    for name in ("index.html", "app.js"):
        assert "a2a" not in (static / name).read_text(encoding="utf-8").lower()


async def test_a_scanner_that_was_up_and_drops_is_reconnecting_with_a_please_wait_answer(monkeypatch):
    engine, watcher, _built = _watcher(monkeypatch, healthz=None)
    await watcher.check()  # never up yet: plain "down"
    assert engine.mcp["status"] == "down"
    monkeypatch.setattr(chatbot, "health", lambda base: UP)

    async def load(base, minter):
        return ALL

    monkeypatch.setattr(chatbot, "load_mcp_tools", load)
    await watcher.check()
    assert engine.mcp_up
    monkeypatch.setattr(chatbot, "health", lambda base: None)  # e.g. a restart with a new allowlist
    await watcher.check()
    view = engine.mcp_view()
    assert view["status"] == "reconnecting" and not view["ok"]
    assert "please wait while we reconnect" in view["detail"]
    assert {t["why"] for t in view["tools"]} == {sc.RECONNECTING_DETAIL}
    events: list[dict] = []
    await engine.send("t1", "scan https://app.example.test/", events.append)
    answer = next(e for e in events if e["type"] == "answer")["text"]
    assert answer.startswith("Please wait while we reconnect") and "not available" not in answer
    monkeypatch.setattr(chatbot, "health", lambda base: UP)
    await watcher.check()
    assert engine.mcp_up  # back, tools reloaded
