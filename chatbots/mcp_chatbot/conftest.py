"""Chatbot tests run with the Groq sizes, whatever LLM_PROVIDER the repo's .env names (the LLM
settings are read only from that file, so the environment cannot override them)."""
from __future__ import annotations

import dataclasses
import os

os.environ.setdefault("SYSTEM_TRUST_STORE", "false")  # tests never depend on this machine's trust store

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
