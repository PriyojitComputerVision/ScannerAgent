"""Chatbot tests run with the Groq sizes, whatever LLM_PROVIDER the repo's .env names (the LLM
settings are read only from that file, so the environment cannot override them)."""
from __future__ import annotations

import dataclasses
import os

os.environ.setdefault("SYSTEM_TRUST_STORE", "false")  # tests never depend on this machine's trust store
# The LLM call counter never touches the real Postgres named in the repo's .env (the environment wins).
os.environ["LLM_CALLS_BACKEND"] = "sqlite"
os.environ["ACCOUNTS_POSTGRES_URL"] = ""
os.environ["CHECKPOINT_POSTGRES_URL"] = ""

import pytest

import scopeguard_common as sc

_real_load_settings = sc.load_settings


@pytest.fixture(autouse=True)
def _groq_sizes(monkeypatch):
    monkeypatch.setattr(sc, "load_settings", lambda: dataclasses.replace(_real_load_settings(), llm_provider="groq"))


@pytest.fixture(autouse=True)
def _scanner_llm_default():
    """Every test starts with the UI's Scanner switch at its default (No LLM)."""
    sc.set_scanner_use_llm(False)
    yield
    sc.set_scanner_use_llm(False)


@pytest.fixture(autouse=True)
def _no_offline_model(monkeypatch):
    """No real model behind the MCP-down chat: tests that need one put a fake in build_offline_agent."""
    def refuse(**kw):
        raise RuntimeError("no offline model in tests")
    monkeypatch.setattr(sc, "build_offline_agent", refuse)


@pytest.fixture(autouse=True)
def _fresh_tenancy():
    """Conversation tenants and the ids they own start empty in every test."""
    sc.reset_tenancy()
    yield
    sc.reset_tenancy()


@pytest.fixture(autouse=True)
def _no_spent_keys():
    """Keys marked spent (a provider's daily limit) are forgotten between tests."""
    import llm_quota

    llm_quota._SPENT.clear()
    yield
    llm_quota._SPENT.clear()
