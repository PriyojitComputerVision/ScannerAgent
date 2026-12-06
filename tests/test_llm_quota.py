"""GROQ_DAILY_MAX_CALLS / OPENROUTER_DAILY_MAX_CALLS: one SQLite counter per UTC day and provider for
every process, retries included; the provider switch."""
from __future__ import annotations

import sqlite3
from contextlib import closing, contextmanager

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
        conn.execute("INSERT INTO llm_calls_by_key VALUES ('2000-01-01', 'openrouter', ?, 99)",
                     (llm_quota._current_key("openrouter"),))
    assert llm_quota.used() == 1  # yesterday's row never counts
    llm_quota.reserve()
    with closing(sqlite3.connect(llm_quota._path())) as conn:
        days = {d for (d,) in conn.execute("SELECT day FROM llm_calls_by_key")}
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


def test_switch_api_works_while_scans_run_and_running_scans_keep_their_llm(capped, monkeypatch):
    from fastapi.testclient import TestClient

    from pentest_agent import websocket_server

    client = TestClient(websocket_server.app)
    assert client.get("/api/llm").json()["provider"] == "openrouter"
    assert client.post("/api/llm/provider", json={"provider": "nope"}).status_code == 400
    monkeypatch.setattr(settings, "groq_api_key", "gsk_" + "g" * 40)
    monkeypatch.setattr(settings, "openrouter_api_key", "sk-or-" + "o" * 40)
    running = llm.context_from_state({"llm_mode": "openrouter"})       # a scan started before the switch
    r = client.post("/api/llm/provider", json={"provider": "groq"})     # no 409: allowed mid-run
    assert r.status_code == 200 and r.json()["provider"] == "groq" and r.json()["quota"]["limit"] == 5
    with llm.scan_context(**running):
        assert settings.active_llm_provider == "openrouter" and settings.llm_model == settings.openrouter_model
        assert llm.llm_available()
    with llm.scan_context(**llm.context_from_state({"llm_mode": "groq"})):
        assert settings.active_llm_provider == "groq"
    assert client.post("/api/llm/provider", json={"provider": "none"}).json()["mode"] == "none"
    with llm.scan_context(**running):
        assert llm.llm_available()                                     # turned off for new scans only
    with llm.scan_context(**llm.context_from_state({"llm_mode": "none"})):
        assert not llm.llm_available()
    llm.set_provider("openrouter")
    with llm.scan_context(**llm.context_from_state({"llm_mode": "none"})):
        assert not llm.llm_available()                                 # a No-LLM scan stays without LLM


def test_a_new_api_key_starts_the_daily_count_again(monkeypatch):
    """The cap mirrors the provider's per-key daily quota: a new key brings a fresh one."""
    monkeypatch.setattr(llm_quota.settings, "openrouter_daily_max_calls", 2)
    monkeypatch.setattr(llm_quota.settings, "openrouter_api_key", "sk-or-" + "a" * 40)
    llm_quota.reserve("openrouter")
    llm_quota.reserve("openrouter")
    with pytest.raises(llm_quota.QuotaExhausted):
        llm_quota.reserve("openrouter")
    monkeypatch.setattr(llm_quota.settings, "openrouter_api_key", "sk-or-" + "b" * 40)
    assert llm_quota.used("openrouter") == 0 and llm_quota.remaining("openrouter") == 2
    assert llm_quota.reserve("openrouter") == 1
    monkeypatch.setattr(llm_quota.settings, "openrouter_api_key", "sk-or-" + "b" * 40)  # same key: no reset
    assert llm_quota.used("openrouter") == 1
    assert len(llm_quota.key_id("sk-or-" + "b" * 40)) == 16 and llm_quota.key_id("") == ""


def test_counts_belong_to_a_key_hash_and_old_tables_are_dropped(monkeypatch):
    """Each count row carries the key's hash: switching keys (back and forth) needs no reset, and the
    tables of earlier versions (counts with no key hash) are removed instead of landing on a key."""
    monkeypatch.setattr(llm_quota.settings, "openrouter_daily_max_calls", 50)
    path = llm_quota.settings.llm_calls_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as con, con:
        con.execute("CREATE TABLE IF NOT EXISTS llm_calls (day TEXT, provider TEXT, calls INTEGER)")
        con.execute("INSERT INTO llm_calls VALUES (?, 'openrouter', 50)", (llm_quota._today(),))
    monkeypatch.setattr(llm_quota.settings, "openrouter_api_key", "sk-or-" + "c" * 40)
    assert llm_quota.used("openrouter") == 0 and llm_quota.remaining("openrouter") == 50
    llm_quota.reserve("openrouter")
    llm_quota.reserve("openrouter")
    monkeypatch.setattr(llm_quota.settings, "openrouter_api_key", " sk-or-" + "d" * 40 + " ")
    assert llm_quota.used("openrouter") == 0
    llm_quota.reserve("openrouter")
    monkeypatch.setattr(llm_quota.settings, "openrouter_api_key", "sk-or-" + "c" * 40)  # back to the first key
    assert llm_quota.used("openrouter") == 2
    with closing(sqlite3.connect(path)) as con:
        tables = {n for (n,) in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        kids = {k for (k,) in con.execute("SELECT key_id FROM llm_calls_by_key")}
    assert not {"llm_calls", "llm_keys"} & tables
    assert kids == {llm_quota.key_id("sk-or-" + "c" * 40), llm_quota.key_id("sk-or-" + "d" * 40)}
    assert not any("sk-or-" in k for k in kids)                        # hashes only, never the key


def test_postgres_store_falls_back_to_sqlite_in_auto_mode_and_refuses_in_postgres_mode(monkeypatch):
    """auto: an unreachable Postgres is skipped (the call is counted in SQLite, nothing is lost);
    LLM_CALLS_BACKEND=postgres: the counter refuses (OSError) instead of counting somewhere else."""
    import psycopg
    from pydantic import SecretStr

    monkeypatch.setattr(llm_quota.settings, "checkpoint_postgres_url", SecretStr("postgresql://u@db.invalid/x"))
    monkeypatch.setattr(llm_quota.settings, "llm_calls_backend", "auto")
    monkeypatch.setattr(llm_quota, "_pg_down_until", 0.0)
    assert llm_quota.backend() == "postgres" and llm_quota.store_label() == "postgres://db.invalid/x"

    @contextmanager
    def down(write):
        raise psycopg.OperationalError("connection refused")
        yield  # pragma: no cover

    monkeypatch.setattr(llm_quota, "_pg", down)
    assert llm_quota.reserve("groq") == 99
    assert llm_quota.backend() == "sqlite" and llm_quota.used("groq") == 1     # skipped for a while
    monkeypatch.setattr(llm_quota.settings, "llm_calls_backend", "postgres")
    with pytest.raises(llm_quota.CounterUnavailable):
        llm_quota.reserve("groq")
    monkeypatch.setattr(llm_quota.settings, "llm_calls_backend", "sqlite")
    assert llm_quota.backend() == "sqlite"


def test_both_stores_use_fixed_statements_with_the_same_operations():
    assert set(llm_quota._SQL["sqlite"]) == set(llm_quota._SQL["postgres"])
    pg = " ".join(v if isinstance(v, str) else " ".join(v) for v in llm_quota._SQL["postgres"].values())
    assert "?" not in pg and pg.count("sg_llm_calls_by_") >= 10
