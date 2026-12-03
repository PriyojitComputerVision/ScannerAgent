"""The chat side of the daily LLM caps: same SQLite counter and schema as the scanner."""
from __future__ import annotations

import pytest

import llm_quota


def test_caps_per_provider(tmp_path):
    db = tmp_path / "calls.sqlite"
    assert [llm_quota.reserve(db, "openrouter", 2) for _ in range(2)] == [1, 0]
    with pytest.raises(llm_quota.QuotaExhausted, match="OPENROUTER_DAILY_MAX_CALLS"):
        llm_quota.reserve(db, "openrouter", 2)
    assert llm_quota.reserve(db, "groq", 200) == 199
    assert llm_quota.used(db, "openrouter") == 2 and llm_quota.used(db, "groq") == 1
    assert llm_quota.reserve(db, "groq", 0) == -1  # 0 = no cap


def test_settings_from_env(tmp_path):
    assert llm_quota.limit_from({}, "groq") == 100 and llm_quota.limit_from({}, "openrouter") == 50
    assert llm_quota.limit_from({"GROQ_DAILY_MAX_CALLS": "7"}, "groq") == 7
    assert llm_quota.path_from({"LLM_CALLS_DB": "x/y.sqlite"}, tmp_path) == (tmp_path / "x" / "y.sqlite").resolve()


def test_request_hook_counts_and_blocks(tmp_path):
    import httpx

    db = tmp_path / "calls.sqlite"
    sent = []
    client, _ = llm_quota.http_clients(db, "groq", 1)
    client._transport = httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(200))
    assert client.get("http://llm.invalid/").status_code == 200
    with pytest.raises(llm_quota.QuotaExhausted):
        client.get("http://llm.invalid/")
    assert len(sent) == 1  # nothing sent past the cap


def test_ui_switch_overrides_the_provider_until_restart():
    import conftest
    import scopeguard_common as sc

    real = sc._PROVIDER_OVERRIDE
    try:
        for provider in ("openrouter", "groq"):
            sc.set_provider_override(provider)
            assert conftest._real_load_settings().llm_provider == provider  # whatever LLM_PROVIDER says
        with pytest.raises(ValueError):
            sc.set_provider_override("other")
    finally:
        sc.set_provider_override(real)


def test_llm_view_shows_both_providers_and_todays_calls(tmp_path):
    import dataclasses

    import scopeguard_common as sc

    s = dataclasses.replace(sc.load_settings(), llm_calls_db=tmp_path / "c.sqlite", groq_daily_max_calls=200,
                            openrouter_daily_max_calls=50, llm_provider="openrouter")
    llm_quota.reserve(s.llm_calls_db, "openrouter", 50)
    view = sc.llm_view(s)
    assert view["provider"] == "openrouter" and [p["id"] for p in view["providers"]] == ["groq", "openrouter"]
    assert view["quota"] == {"capped": True, "limit": 50, "used": 1, "remaining": 49,
                             "setting": "OPENROUTER_DAILY_MAX_CALLS"}
    assert next(p for p in view["providers"] if p["id"] == "groq")["quota"]["remaining"] == 200


def test_ui_launcher_forwards_the_llm_switch():
    import importlib.util
    import pathlib

    spec = importlib.util.spec_from_file_location("serve_ui", pathlib.Path(__file__).parents[1] / "ui" / "serve_ui.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert "llm" in mod.API_GET and "llm" in mod.API_POST
