"""Chatbot tests run with the Groq sizes, whatever LLM_PROVIDER the repo's .env names (the LLM
settings are read only from that file, so the environment cannot override them)."""
from __future__ import annotations

import dataclasses

import pytest

import scopeguard_common as sc

_real_load_settings = sc.load_settings


@pytest.fixture(autouse=True)
def _groq_sizes(monkeypatch):
    monkeypatch.setattr(sc, "load_settings", lambda: dataclasses.replace(_real_load_settings(), llm_provider="groq"))
