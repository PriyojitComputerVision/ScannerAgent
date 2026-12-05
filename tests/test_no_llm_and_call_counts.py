"""No LLM (the console switch, LLM_ENABLED and a scan's own use_llm) and the one LLM call counter
shared by the console, MCP, A2A, the chatbot and the CLI tools (per entry point)."""
from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from pentest_agent import config, llm, llm_quota
from pentest_agent.config import settings
from pentest_agent.schemas import TargetInput


class _FakeLLM:
    def __init__(self):
        self.calls = 0

    def invoke(self, messages):
        self.calls += 1
        return "ok"


@pytest.fixture
def counter(monkeypatch):
    monkeypatch.setattr(settings, "llm_provider", "groq")
    monkeypatch.setattr(settings, "llm_enabled", True)
    monkeypatch.setattr(settings, "groq_daily_max_calls", 0)  # no cap: still counted
    monkeypatch.setattr(settings, "groq_api_key", "gsk_" + "x" * 24)  # usable (never sent: fake models)
    llm_quota.reset()
    yield
    llm_quota.reset()
    llm.reset_rate_limit_cooldown()


# ----------------------------------------------------------------- no LLM
def test_a_scan_without_llm_sends_and_counts_nothing(counter):
    assert llm.llm_available()
    fake = _FakeLLM()
    with llm.scan_context(use_llm=False, via="mcp"):
        assert not llm.llm_available()
        assert "use_llm=false" in llm.llm_off_reason()
        with pytest.raises(llm.LLMDisabled):
            llm.invoke_with_backoff(fake, [])
    assert fake.calls == 0 and llm_quota.used("groq") == 0
    assert llm.llm_available()  # the context ends with the block


def test_disabled_is_a_rate_limited_error_so_every_fallback_handles_it():
    assert issubclass(llm.LLMDisabled, llm.LLMRateLimited)


def test_the_no_llm_switch_and_back(counter):
    assert llm.set_provider("none") == "none"
    assert settings.llm_enabled is False and llm.llm_mode() == "none"
    assert not llm.llm_available() and "LLM turned off" in llm.llm_off_reason()
    view = llm.provider_view()
    assert view["mode"] == "none" and view["enabled"] is False and view["model"] is None
    fake = _FakeLLM()
    with pytest.raises(llm.LLMDisabled):
        llm.invoke_with_backoff(fake, [])
    assert fake.calls == 0
    assert llm.set_provider("openrouter") == "openrouter"  # picking a provider turns the LLM back on
    assert settings.llm_enabled is True and settings.llm_provider == "openrouter"


def test_target_input_uses_the_llm_by_default_and_only_a_real_false_turns_it_off():
    t = TargetInput.model_validate({"url": "https://app.example.com/", "authorization_confirmed": True})
    assert t.use_llm is True
    off = TargetInput.model_validate({"url": "https://app.example.com/", "use_llm": False})
    assert off.use_llm is False
    with pytest.raises(ValidationError):
        TargetInput.model_validate({"url": "https://app.example.com/", "use_llm": "false"})


def test_graph_nodes_run_with_the_scans_llm_choice_and_entry_point(counter):
    from langgraph.types import Command

    from pentest_agent import graph

    seen = {}

    def node(state):
        seen["available"] = llm.llm_available()
        seen["via"] = llm.current_via()
        return Command(update={"phase": "x"}, goto="audit")

    wrapped = graph.with_iteration_limit("recon", node)
    wrapped({"target": {"url": "https://a.test/", "use_llm": False}, "client": {"via": "a2a"}})
    assert seen == {"available": False, "via": "a2a"}
    wrapped({"target": {"url": "https://a.test/"}, "client": {"via": "websocket"}})
    assert seen == {"available": True, "via": "ws"}


# ----------------------------------------------------------------- one shared counter
def test_every_call_is_counted_per_entry_point_also_without_a_cap(counter):
    for via in ("websocket", "mcp", "mcp", "a2a", "chatbot", "golden", "weird via!"):
        assert llm_quota.reserve("groq", via=via) == -1
    u = llm_quota.usage(1)
    assert u["total"] == 7 and llm_quota.used("groq") == 7
    assert u["by_via"] == {"ws": 1, "mcp": 2, "a2a": 1, "chatbot": 1, "other": 2}
    assert u["by_provider"]["groq"] == 7 and u["by_via_provider"]["mcp"] == {"groq": 2}


def test_llm_calls_record_the_scans_entry_point(counter):
    with llm.scan_context(via="mcp"):
        assert llm.invoke_with_backoff(_FakeLLM(), []) == "ok"
    with llm.scan_context(via="a2a"):
        assert llm.invoke_with_backoff(_FakeLLM(), []) == "ok"
    assert llm.invoke_with_backoff(_FakeLLM(), []) == "ok"  # outside a scan: the process default
    by_via = llm_quota.usage()["by_via"]
    assert (by_via["mcp"], by_via["a2a"], by_via["other"]) == (1, 1, 1)
    assert llm.provider_view()["usage_today"]["total"] == 3


def test_a_capped_provider_counts_per_entry_point_too(counter, monkeypatch):
    monkeypatch.setattr(settings, "groq_daily_max_calls", 2)
    assert llm_quota.reserve("groq", via="mcp") == 1
    assert llm_quota.reserve("groq", via="a2a") == 0
    with pytest.raises(llm_quota.QuotaExhausted):
        llm_quota.reserve("groq", via="ws")
    assert llm_quota.usage()["by_via"]["ws"] == 0  # refused calls are not counted


def test_the_counter_file_comes_from_the_repo_root_not_the_current_folder(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "llm_calls_db", "./data/llm/llm_calls.sqlite")
    monkeypatch.chdir(tmp_path)
    assert settings.llm_calls_path() == (config.REPO_ROOT / "data" / "llm" / "llm_calls.sqlite").resolve()
    absolute = tmp_path / "c.sqlite"
    monkeypatch.setattr(settings, "llm_calls_db", str(absolute))
    assert settings.llm_calls_path() == absolute


def test_old_days_are_pruned(counter, monkeypatch):
    import sqlite3
    from contextlib import closing

    llm_quota.reserve("groq", via="mcp")
    with closing(sqlite3.connect(settings.llm_calls_path())) as conn, conn:
        conn.execute("INSERT INTO llm_calls_by_via VALUES ('2000-01-01', 'groq', 'mcp', 9)")
    llm_quota.reserve("groq", via="mcp")
    with closing(sqlite3.connect(settings.llm_calls_path())) as conn:
        days = {r[0] for r in conn.execute("SELECT day FROM llm_calls_by_via")}
    assert "2000-01-01" not in days
    assert llm_quota.usage(30)["total"] == 2


def test_the_chatbots_copy_writes_the_same_tables(counter):
    import importlib.util

    path = Path(__file__).resolve().parents[1] / "chatbots" / "mcp_chatbot" / "llm_quota.py"
    spec = importlib.util.spec_from_file_location("chatbot_llm_quota", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.reserve(settings.llm_calls_path(), "groq", 0) == -1  # no cap: still counted
    llm_quota.reserve("groq", via="mcp")
    u = llm_quota.usage()
    assert u["by_via"]["chatbot"] == 1 and u["by_via"]["mcp"] == 1 and llm_quota.used("groq") == 2


# ----------------------------------------------------------------- entry points
def test_console_switch_api_takes_no_llm_and_shows_the_counts(counter, monkeypatch):
    from fastapi.testclient import TestClient

    from pentest_agent import web_ui, websocket_server

    monkeypatch.setattr(web_ui, "_scan_running", lambda: False)
    client = TestClient(websocket_server.app)
    llm_quota.reserve("groq", via="mcp")
    r = client.post("/api/llm/provider", json={"provider": "none"})
    assert r.status_code == 200 and r.json()["mode"] == "none" and r.json()["available"] is False
    assert r.json()["usage_today"]["by_via"]["mcp"] == 1
    monkeypatch.setattr(web_ui, "_scan_running", lambda: True)
    assert client.post("/api/llm/provider", json={"provider": "groq"}).status_code == 409
    monkeypatch.setattr(web_ui, "_scan_running", lambda: False)
    assert client.post("/api/llm/provider", json={"provider": "groq"}).json()["mode"] == "groq"
    u = client.get("/api/llm/usage", params={"days": 7})
    assert u.status_code == 200 and u.json()["total"] == 1 and u.json()["days"] == 7
    assert client.get("/api/llm/usage", params={"days": 0}).status_code == 400


def test_console_has_the_no_llm_switches():
    ui = Path(llm.__file__).resolve().parent / "webui"
    html = (ui / "index.html").read_text(encoding="utf-8")
    js = (ui / "app.js").read_text(encoding="utf-8")
    assert 'data-provider="none"' in html and 'name="scan-llm" value="on" checked' in html
    assert "payload.use_llm = false" in js and "usage_today" in js


def test_both_counter_tables_exist_from_the_start_without_any_call(monkeypatch, tmp_path):
    import sqlite3
    from contextlib import closing

    db = tmp_path / "fresh" / "llm_calls.sqlite"
    monkeypatch.setattr(settings, "llm_calls_db", str(db))
    assert not db.exists()
    assert llm_quota.ensure_db() == db
    with closing(sqlite3.connect(db)) as conn:  # a plain query, as an operator would run it
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert {"llm_calls", "llm_calls_by_via"} <= tables
        assert conn.execute("SELECT * FROM llm_calls_by_via").fetchall() == []


def test_server_start_creates_the_counter_tables(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from pentest_agent import websocket_server

    db = tmp_path / "srv" / "llm_calls.sqlite"
    monkeypatch.setattr(settings, "llm_calls_db", str(db))
    with TestClient(websocket_server.app):
        pass
    assert db.exists() and llm_quota.usage()["total"] == 0


# ----------------------------------------------------------------- golden check without any LLM
def test_golden_check_no_llm_never_calls_the_generator_or_the_judge(monkeypatch, tmp_path, capsys):
    from pentest_agent.evals import golden

    monkeypatch.setattr(settings, "llm_enabled", True)
    monkeypatch.setattr(settings, "groq_api_key", "gsk_" + "x" * 24)  # a key is set: --no-llm still wins
    seen = []

    def fake_evaluate(case, thresholds, *, use_llm, judge, summarize):
        seen.append(use_llm)
        return golden.CaseResult(case_id=case.id)

    monkeypatch.setattr(golden, "evaluate_case", fake_evaluate)
    code = golden.main(["--no-llm", "--out", str(tmp_path / "results")])
    out = capsys.readouterr().out
    assert seen and not any(seen)  # every case ran with use_llm=False: no generator, no judge
    assert settings.llm_enabled is False
    assert "LLM-as-a-judge disabled" in out and "judge: disabled" in out
    total = len(seen)
    assert f"[1/{total}]" in out and f"[{total}/{total}]" in out and "model not run (no LLM, judge off)" in out
    assert code in (0, 10)  # data checks only: never NOT_EVALUATED because the model was skipped


def test_golden_case_progress_line():
    from pentest_agent.evals import golden

    r = golden.CaseResult(case_id="c1", data_error="boom")
    assert golden.case_progress_line(2, 5, r, use_llm=False) == "[2/5] c1: data ERROR | model not run (no LLM, judge off)"
    ok = golden.CaseResult(case_id="c2")
    assert golden.case_progress_line(1, 1, ok, use_llm=True).startswith("[1/1] c2: data ok | model ok")
