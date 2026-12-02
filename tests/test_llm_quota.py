"""GROQ_DAILY_MAX_CALLS / OPENROUTER_DAILY_MAX_CALLS: one SQLite counter per UTC day and provider for
every process, retries included; the provider switch."""
from __future__ import annotations

import sqlite3
from contextlib import closing

import pytest

from pentest_agent import llm, llm_quota
from pentest_agent.config import settings


@pytest.fixture
def capped(monkeypatch):
    monkeypatch.setattr(settings, "llm_provider", "openrouter")
    monkeypatch.setattr(settings, "openrouter_daily_max_calls", 3)
    monkeypatch.setattr(settings, "groq_daily_max_calls", 5)
    llm_quota.reset()
    yield
    llm_quota.reset()
    llm.reset_rate_limit_cooldown()


def test_zero_means_no_cap(monkeypatch):
    monkeypatch.setattr(settings, "groq_daily_max_calls", 0)
    assert llm_quota.reserve() == -1  # tests run on groq
    assert llm_quota.remaining() is None and llm_quota.status()["capped"] is False


def test_reserve_counts_until_the_cap(capped):
    assert [llm_quota.reserve() for _ in range(3)] == [2, 1, 0]
    with pytest.raises(llm_quota.QuotaExhausted, match="OPENROUTER_DAILY_MAX_CALLS"):
        llm_quota.reserve()
    assert llm_quota.used() == 3 and llm_quota.remaining() == 0


def test_each_provider_has_its_own_count(capped, monkeypatch):
    llm_quota.reserve()
    monkeypatch.setattr(settings, "llm_provider", "groq")
    assert llm_quota.reserve() == 4
    assert llm_quota.used("openrouter") == 1 and llm_quota.used("groq") == 1
    assert llm_quota.status("groq")["remaining"] == 4 and llm_quota.status("openrouter")["limit"] == 3


def test_old_days_are_deleted(capped):
    llm_quota.reserve()  # creates the file
    with closing(sqlite3.connect(llm_quota._path())) as conn, conn:
        conn.execute("INSERT INTO llm_calls VALUES ('2000-01-01', 'openrouter', 99)")
    assert llm_quota.used() == 1  # yesterday's row never counts
    llm_quota.reserve()
    with closing(sqlite3.connect(llm_quota._path())) as conn:
        days = {d for (d,) in conn.execute("SELECT day FROM llm_calls")}
    assert days == {llm_quota._today()}


def test_exhaust_marks_the_day_used_up(capped):
    llm_quota.exhaust()
    assert llm_quota.remaining() == 0


class _FakeLLM:
    model_name = "m"
    max_tokens = 10

    def __init__(self, fail_times=0):
        self.calls = 0
        self.fail_times = fail_times

    def invoke(self, messages):
        self.calls += 1
        if self.calls <= self.fail_times:
            raise TimeoutError("timeout")
        return "ok"


def test_every_attempt_counts_and_the_cap_stops_sending(capped, monkeypatch):
    monkeypatch.setattr(llm, "_chat_model_info", lambda _llm: ("m", 10))
    monkeypatch.setattr(llm.llm_pacer, "wait_for_budget", lambda *a, **k: 0.0)
    monkeypatch.setattr(settings, "openrouter_max_retries", 1)
    assert llm.max_attempts() == 2
    flaky = _FakeLLM(fail_times=1)
    assert llm.invoke_with_backoff.retry_with(wait=lambda rs: 0)(flaky, []) == "ok"
    assert flaky.calls == 2 and llm_quota.used() == 2  # the retry counted too
    assert llm.invoke_with_backoff(_FakeLLM(), []) == "ok"
    never = _FakeLLM()
    with pytest.raises(llm.LLMRateLimited):
        llm.invoke_with_backoff(never, [])
    assert never.calls == 0  # nothing sent past the cap


def test_switch_provider_and_view(capped):
    view = llm.provider_view()
    assert view["provider"] == "openrouter" and view["quota"]["limit"] == 3
    assert [p["id"] for p in view["providers"]] == ["groq", "openrouter"]
    assert llm.set_provider("groq") == "groq" and settings.llm_provider == "groq"
    assert llm.provider_view()["quota"]["limit"] == 5
    with pytest.raises(ValueError):
        llm.set_provider("other")


def test_switch_api_needs_permission_and_no_running_scan(capped, monkeypatch):
    from fastapi.testclient import TestClient

    from pentest_agent import web_ui, websocket_server

    client = TestClient(websocket_server.app)
    assert client.get("/api/llm").json()["provider"] == "openrouter"
    assert client.post("/api/llm/provider", json={"provider": "nope"}).status_code == 400
    monkeypatch.setattr(web_ui, "_scan_running", lambda: True)
    assert client.post("/api/llm/provider", json={"provider": "groq"}).status_code == 409
    monkeypatch.setattr(web_ui, "_scan_running", lambda: False)
    r = client.post("/api/llm/provider", json={"provider": "groq"})
    assert r.status_code == 200 and r.json()["provider"] == "groq" and r.json()["quota"]["limit"] == 5
