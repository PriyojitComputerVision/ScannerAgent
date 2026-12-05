"""MCP / A2A link state: the chatbot starts without the scanner, answers that it cannot process
requests while MCP is red, and loads the tools once the scanner's MCP answers (no server, no LLM)."""
from __future__ import annotations

import importlib.util
import pathlib

import pytest
from langchain_core.tools import tool

import chatbot
import scopeguard_common as sc


class Minter:
    def token(self) -> str:
        return "t"


@tool
async def scan_policy() -> str:
    """Policy."""
    return '{"allowed_targets": []}'


@tool
async def get_scan(scan_id: str) -> str:
    """Scan."""
    return "{}"


class NoModel:
    """Fails the test if the chat model is ever reached."""

    checkpointer = None

    async def astream(self, *a, **k):
        raise AssertionError("the model must not be called while MCP is not up")
        yield  # pragma: no cover


def _watcher(monkeypatch, healthz, tools=None, card=True, mcp=True, a2a=True):
    built = []
    monkeypatch.setattr(chatbot, "health", lambda base: healthz)
    monkeypatch.setattr(chatbot, "a2a_card_ok", lambda base: card)

    async def load(base, minter):
        if tools is None:
            raise ConnectionError("no MCP")
        return tools

    monkeypatch.setattr(chatbot, "load_mcp_tools", load)
    monkeypatch.setattr(sc, "build_agent", lambda tools, **k: built.append(tools) or NoModel())
    engine = sc.Engine(None)
    engine.set_enabled("mcp", mcp)
    engine.set_enabled("a2a", a2a)
    return engine, chatbot.IntegrationWatcher(engine, "http://127.0.0.1:9", Minter()), built


def test_a_new_engine_without_tools_is_red_and_one_built_with_an_agent_is_green():
    assert not sc.Engine(None).mcp_up
    assert sc.Engine(None).links_view()["mcp"]["status"] == "connecting"
    assert sc.Engine(NoModel()).mcp_up  # tests / console with tools given up front


async def test_while_mcp_is_red_the_chat_answers_it_cannot_process_without_calling_the_model():
    engine = sc.Engine(None)
    events: list[dict] = []
    await engine.send("t1", "scan https://app.example.test/", events.append)
    answer = next(e for e in events if e["type"] == "answer")
    assert "cannot process this request now" in answer["text"] and answer["unavailable"] == "mcp"
    assert events[-1]["type"] == "done"
    engine.set_enabled("mcp", False)
    events.clear()
    await engine.send("t1", "hello", events.append)
    assert "switched off" in next(e for e in events if e["type"] == "answer")["text"]


async def test_a_pending_approval_waits_while_mcp_is_red():
    engine = sc.Engine(None)
    engine.pending["t1"] = [{"name": "start_scan", "args": {}}]
    events: list[dict] = []
    await engine.decide("t1", [{"type": "approve"}], events.append)
    assert events[0]["kind"] == "mcp_unavailable" and engine.pending["t1"]
    assert events[-1] == {"type": "done", "waiting_for_approval": True}


async def test_scanner_not_answering_keeps_both_red(monkeypatch):
    engine, watcher, built = _watcher(monkeypatch, healthz=None)
    await watcher.check()
    view = engine.links_view()
    assert view["mcp"]["status"] == "down" and view["a2a"]["status"] == "down"
    assert not view["mcp"]["ok"] and not built


async def test_scanner_up_loads_the_tools_and_turns_both_green(monkeypatch):
    healthz = {"status": "ok", "integrations": {"mcp_http": True, "a2a": True}}
    engine, watcher, built = _watcher(monkeypatch, healthz, tools=[scan_policy, get_scan])
    await watcher.check()
    view = engine.links_view()
    assert view["mcp"]["ok"] and view["a2a"]["ok"] and engine.mcp_up
    assert "scan_policy" in view["mcp"]["tools"] and "watch_scan" in view["mcp"]["tools"]
    assert engine.policy is not None and len(built) == 1
    await watcher.check()  # still up: no reload
    assert len(built) == 1
    # the scanner restarts (new allowlist): red, then green again with freshly loaded tools
    monkeypatch.setattr(chatbot, "health", lambda base: None)
    await watcher.check()
    assert not engine.mcp_up and engine.unavailable_text()
    monkeypatch.setattr(chatbot, "health", lambda base: healthz)
    await watcher.check()
    assert engine.mcp_up and len(built) == 2


async def test_mcp_tools_not_loading_yet_stays_red(monkeypatch):
    healthz = {"integrations": {"mcp_http": True, "a2a": True}}
    engine, watcher, _ = _watcher(monkeypatch, healthz, tools=None, card=False)
    await watcher.check()
    view = engine.links_view()
    assert view["mcp"]["status"] == "down" and "did not load" in view["mcp"]["detail"]
    assert view["a2a"]["status"] == "down"


async def test_an_integration_the_scanner_does_not_serve_is_red(monkeypatch):
    engine, watcher, _ = _watcher(monkeypatch, {"integrations": {"mcp_http": True, "a2a": False}},
                                  tools=[scan_policy])
    await watcher.check()
    assert engine.links_view()["mcp"]["ok"] and engine.links_view()["a2a"]["status"] == "down"


async def test_switched_off_integrations_are_never_connected(monkeypatch):
    healthz = {"integrations": {"mcp_http": True, "a2a": True}}
    engine, watcher, built = _watcher(monkeypatch, healthz, tools=[scan_policy], mcp=False, a2a=False)
    await watcher.check()
    view = engine.links_view()
    assert view["mcp"]["status"] == "off" and view["a2a"]["status"] == "off" and not built
    engine.set_enabled("mcp", True)
    assert engine.links_view()["mcp"]["status"] == "connecting"
    await watcher.check()
    assert engine.mcp_up


def test_unknown_integration_or_state_is_refused():
    engine = sc.Engine(None)
    with pytest.raises(ValueError):
        engine.set_enabled("ws", True)
    with pytest.raises(ValueError):
        engine.set_link("mcp", "green")


def test_env_flags():
    assert chatbot.flag(None) and chatbot.flag("") and chatbot.flag("true")
    assert not chatbot.flag("false") and not chatbot.flag("0") and not chatbot.flag("off")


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
    assert "integrations" in mod.API_GET and "integrations" in mod.API_POST
