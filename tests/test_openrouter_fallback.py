"""Automatic OpenRouter model switching (OPENROUTER_FALLBACK_MODELS), against a mock OpenRouter."""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from pentest_agent import openrouter_fallback as of

URL = "https://openrouter.ai/api/v1/chat/completions"
DEGRADED = {"error": {"message": "Provider returned error", "code": 400, "metadata": {
    "raw": '{"detail":"Function id \'948fe171\': DEGRADED function cannot be invoked"}', "provider_name": "Nvidia"}}}


def _openrouter(answers: dict[str, tuple[int, dict]], seen: list[str]):
    def handler(request: httpx.Request) -> httpx.Response:
        model = json.loads(request.content)["model"]
        seen.append(model)
        status, body = answers.get(model, (200, {"model": model, "choices": [{"message": {"content": "ok"}}]}))
        return httpx.Response(status, json=body)
    return handler


def _send(transport: httpx.BaseTransport, model: str = "a:free") -> httpx.Response:
    with httpx.Client(transport=transport) as client:
        return client.post(URL, json={"model": model, "messages": [{"role": "user", "content": "hi"}],
                                      "response_format": {"type": "json_schema"}})


def test_a_degraded_model_switches_to_the_next_one():
    seen: list[str] = []
    counted: list[int] = []
    inner = httpx.MockTransport(_openrouter({"a:free": (400, DEGRADED)}, seen))
    response = _send(of.FallbackTransport(inner, [("b:free", None), ("c:free", None)], lambda: counted.append(1) or True))
    assert response.status_code == 200 and response.json()["model"] == "b:free"
    assert seen == ["a:free", "b:free"] and counted == [1]  # the extra request was counted


def test_every_model_is_tried_once_then_the_last_failure_is_returned():
    seen: list[str] = []
    answers = {m: (503, {"error": {"message": "down"}}) for m in ("a:free", "b:free", "c:free")}
    response = _send(of.FallbackTransport(httpx.MockTransport(_openrouter(answers, seen)),
                                          [("b:free", None), ("c:free", None), ("a:free", None)], lambda: True))
    assert response.status_code == 503 and seen == ["a:free", "b:free", "c:free"]


def test_the_rest_of_the_request_is_kept():
    bodies: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(400 if len(bodies) == 1 else 200, json=DEGRADED if len(bodies) == 1 else {})

    _send(of.FallbackTransport(httpx.MockTransport(handler), [("b:free", None)], lambda: True))
    assert bodies[1] == {**bodies[0], "model": "b:free"}  # structured output and messages unchanged


@pytest.mark.parametrize(("status", "body"), [
    (400, {"error": {"message": "invalid messages"}}),  # our own bad request: no provider answer
    (429, {"error": {"message": "Rate limit exceeded: free-models-per-day"}}),  # the account's limit
    (401, {"error": {"message": "No auth credentials found"}}),
])
def test_no_switch_when_another_model_cannot_help(status, body):
    seen: list[str] = []
    response = _send(of.FallbackTransport(httpx.MockTransport(_openrouter({"a:free": (status, body)}, seen)),
                                          [("b:free", None)], lambda: True))
    assert response.status_code == status and seen == ["a:free"]


def test_an_upstream_rate_limit_switches():
    seen: list[str] = []
    limited = {"error": {"message": "Provider returned error", "code": 429,
                         "metadata": {"raw": "a:free is temporarily rate-limited upstream", "provider_name": "Decart"}}}
    _send(of.FallbackTransport(httpx.MockTransport(_openrouter({"a:free": (429, limited)}, seen)),
                               [("b:free", None)], lambda: True))
    assert seen == ["a:free", "b:free"]


def test_no_switch_past_the_daily_cap():
    seen: list[str] = []
    response = _send(of.FallbackTransport(httpx.MockTransport(_openrouter({"a:free": (400, DEGRADED)}, seen)),
                                          [("b:free", None)], lambda: False))
    assert response.status_code == 400 and seen == ["a:free"]


def test_async_switching():
    seen: list[str] = []
    transport = of.AsyncFallbackTransport(httpx.MockTransport(_openrouter({"a:free": (400, DEGRADED)}, seen)),
                                          [("b:free", None)], lambda: True)

    async def go():
        async with httpx.AsyncClient(transport=transport) as client:
            return await client.post(URL, json={"model": "a:free", "messages": []})

    assert asyncio.run(go()).json()["model"] == "b:free" and seen == ["a:free", "b:free"]


def test_parse_and_chain():
    assert of.parse_models(" b:free, ,c:free,b:free ") == ["b:free", "c:free"]
    assert of.parse_entries("b:free=131072, c:free, d:free=0, e:free=x") == [
        ("b:free", 131072), ("c:free", None), ("d:free", None), ("e:free", None)]
    assert of.chain("a", ["a", "b"]) == ["a", "b"]


@pytest.mark.parametrize(("asked", "cap", "full", "sent"), [
    (65536, 131072, 65536, 131072),  # the whole budget: the fallback's own cap
    (65536, 32768, 65536, 32768),    # never above the fallback's cap
    (1024, 131072, 65536, 1024),     # a small request (a summary) keeps its size
    (65536, None, 65536, 65536),     # no cap given: unchanged
])
def test_each_fallback_gets_its_own_token_budget(asked, cap, full, sent):
    bodies: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(400, json=DEGRADED) if len(bodies) == 1 else httpx.Response(200, json={})

    with httpx.Client(transport=of.FallbackTransport(httpx.MockTransport(handler), [("b:free", cap)],
                                                     lambda: True, full)) as client:
        client.post(URL, json={"model": "a:free", "max_tokens": asked, "messages": []})
    assert bodies[0]["max_tokens"] == asked and bodies[1]["max_tokens"] == sent


def test_the_llm_clients_switch_only_when_fallbacks_are_set(monkeypatch):
    from pentest_agent import llm
    from pentest_agent.config import settings

    monkeypatch.setattr(settings, "openrouter_fallback_models", "")
    assert llm.openrouter_fallbacks("a:free") == ()
    monkeypatch.setattr(settings, "openrouter_fallback_models", "a:free, b:free=131072")
    assert llm.openrouter_fallbacks("a:free") == (("b:free", 131072),)
    sync_client, async_client = llm._http_clients("a:free", (("b:free", 131072),))
    assert isinstance(sync_client._transport, of.FallbackTransport)
    assert isinstance(async_client._transport, of.AsyncFallbackTransport)


def test_mcp_and_a2a_scan_policy_show_the_fallback_chain(monkeypatch):
    from pentest_agent import llm
    from pentest_agent.config import settings
    from pentest_agent.scan_service import ScanService

    monkeypatch.setattr(settings, "llm_provider", "openrouter")
    monkeypatch.setattr(settings, "openrouter_model", "a:free")
    monkeypatch.setattr(settings, "openrouter_max_tokens", 65536)
    monkeypatch.setattr(settings, "openrouter_fallback_models", "b:free=131072, c:free")
    chain_view = [{"model": "b:free", "max_tokens": 131072}, {"model": "c:free", "max_tokens": 65536}]
    assert llm.provider_view()["fallback_models"] == chain_view
    assert ScanService._llm_brief()["fallback_models"] == chain_view  # scan_policy.llm (MCP and A2A)
