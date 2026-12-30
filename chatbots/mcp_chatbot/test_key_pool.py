"""The chat model's key pool (llm_quota.pool_from / http_clients): keys used in order, the cap per key,
a key the provider refused with its daily limit hands over to the next one."""
from __future__ import annotations

import httpx

import llm_quota


def _key(n: int) -> str:
    return "sk-or-v1-" + str(n) * 24 + f"k{n:03d}"


KEYS = [_key(1), _key(2), _key(3)]


def test_pool_from_reads_one_comma_separated_setting_in_order():
    env = {"OPENROUTER_API_KEY": f"{KEYS[0]}, {KEYS[1]},your_key_here,{KEYS[0]}", "GROQ_API_KEY": "gsk_" + "x" * 30}
    assert llm_quota.pool_from(env, "openrouter") == [KEYS[0], KEYS[1]]
    assert llm_quota.pool_from(env, "groq") == ["gsk_" + "x" * 30]
    assert llm_quota.pool_from({}, "groq") == []


def _send(client: httpx.Client, status: int = 200, body: bytes = b"{}") -> str:
    request = client.build_request("POST", "https://openrouter.ai/api/v1/chat/completions",
                                   headers={"Authorization": "Bearer built-in"})
    for hook in client.event_hooks["request"]:
        hook(request)
    response = httpx.Response(status, content=body, request=request)
    for hook in client.event_hooks["response"]:
        hook(response)
    return request.headers["Authorization"].removeprefix("Bearer ")


def test_each_request_is_sent_with_the_first_key_with_calls_left(tmp_path):
    client, _ = llm_quota.http_clients(tmp_path / "calls.sqlite", "openrouter", 2, KEYS)
    assert [_send(client) for _ in range(6)] == [KEYS[0]] * 2 + [KEYS[1]] * 2 + [KEYS[2]] * 2
    try:
        _send(client)
    except llm_quota.QuotaExhausted as exc:
        assert "3 key(s)" in str(exc)
    else:
        raise AssertionError("the seventh call must be refused")


def test_a_daily_limit_answer_hands_over_to_the_next_key(tmp_path):
    client, _ = llm_quota.http_clients(tmp_path / "calls.sqlite", "openrouter", 0, KEYS)
    assert _send(client, 429, b'{"error": {"message": "Rate limit exceeded: free-models-per-day"}}') == KEYS[0]
    assert _send(client) == KEYS[1]
    assert _send(client, 429, b'{"error": {"message": "Rate limit exceeded: 20 per minute"}}') == KEYS[1]
    assert _send(client) == KEYS[1]  # a per-minute limit does not spend the key
