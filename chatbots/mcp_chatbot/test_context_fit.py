"""Chat requests fit the model: chunk (10% overlap), summarize recursively, extract; 413 retried smaller."""
from __future__ import annotations

import asyncio
import itertools

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

import context_fit


class TooLarge(Exception):
    status_code = 413

    def __init__(self, limit=8000, requested=9683):
        super().__init__(f"Error code: 413 - Request too large for model: Limit {limit}, Requested {requested}")


def _report(n=600) -> str:
    return "\n".join(f"[S{i}] HIGH: Reflected XSS in q{i} (CWE-79, /search?q{i}=1) scan mcp-1a2b3c" for i in range(1, n))


def test_chunks_overlap_by_ten_percent():
    chunks = context_fit.split_chunks(_report(), 8000)
    assert len(chunks) > 2 and all(len(c) <= 8000 for c in chunks)
    for a, b in itertools.pairwise(chunks):
        first = b.split("\n")[0]
        assert first in a and 0.07 * 8000 <= len(a[a.index(first):]) <= 0.10 * 8000


def test_chunk_size_is_the_scanners_setting():
    class S:
        def __init__(self):
            self.env = {"PROBE_CONTEXT_CHUNK_CHARS": "6000"}

    assert context_fit.chunk_chars(S()) == 6000 and context_fit.chunk_chars(None) == 8000
    s = S()
    s.llm_provider = "openrouter"
    assert context_fit.chunk_chars(s) == 6000 * 125  # 1M-token window / Groq's 8000 per request
    s.env["OPENROUTER_CONTEXT_TOKENS"] = "128000"
    assert context_fit.chunk_chars(s) == 6000 * 16


def test_summarized_recursively_until_it_fits_without_a_model():
    text = _report(3000)
    out = asyncio.run(context_fit.fit_text(text, 4000))
    assert len(out) <= 4000 and "[S1]" in out


def test_extract_drops_invented_ids_and_restores_dropped_ones():
    chunk = "[S1] HIGH: XSS\n[S2] HIGH: XSS\nscan mcp-abcd1234"
    out = context_fit.extract(chunk, "XSS twice [S1] [S99]")
    assert "[S99]" not in out and "[S2]" in out and "mcp-abcd1234" in out


def test_413_shrinks_tool_results_and_retries():
    seen = []

    class Request:
        def __init__(self, messages):
            self.messages = messages
            self.system_message = None

        def override(self, messages):
            return Request(messages)

    async def handler(req):
        seen.append(sum(len(str(m.content)) for m in req.messages))
        if len(seen) == 1:
            raise TooLarge(8000, 12000)
        return AIMessage(content="ok")

    mw = context_fit.fit_model_call_middleware(None, max_tokens=3000)
    req = Request([HumanMessage(content="scan it"), AIMessage(content="", tool_calls=[
        {"name": "get_scan", "args": {}, "id": "c1"}]), ToolMessage(content=_report(800), tool_call_id="c1")])
    out = asyncio.run(mw.awrap_model_call(req, handler))
    assert out.content == "ok" and len(seen) == 2 and seen[1] < seen[0]


def test_413_gives_up_after_three_tries():
    calls = []

    class Request:
        def __init__(self):
            self.messages = [HumanMessage(content="x" * 20000)]
            self.system_message = None

        def override(self, messages):
            return self

    async def handler(_req):
        calls.append(1)
        raise TooLarge()

    mw = context_fit.fit_model_call_middleware(None)
    try:
        asyncio.run(mw.awrap_model_call(Request(), handler))
    except TooLarge:
        pass
    assert len(calls) == context_fit.MAX_FIT_TRIES


def test_summary_calls_keep_the_gap(monkeypatch):
    """At least LLM_SUMMARY_DELAY_SECONDS between two chunk-summary calls; the first never waits."""
    slept = []

    async def fake_sleep(seconds):
        slept.append(seconds)

    class Model:
        async def ainvoke(self, _messages):
            return AIMessage(content="short summary [S1]")

    class S:
        def __init__(self):
            self.env = {"LLM_SUMMARY_DELAY_SECONDS": "60"}

    assert context_fit.summary_delay(S()) == 60 and context_fit.summary_delay(None) == 60
    context_fit.reset_summary_spacing()
    monkeypatch.setattr(context_fit.asyncio, "sleep", fake_sleep)
    asyncio.run(context_fit.fit_text(_report(400), 3000, Model(), delay=60))
    # the fake sleep takes no time, so each call is reserved one more gap after the previous one
    assert slept and slept == pytest.approx([60.0 * (i + 1) for i in range(len(slept))], abs=1)


def test_tool_result_and_history_limits_scale_with_the_context_window(monkeypatch):
    import dataclasses

    import scopeguard_common as sc

    base = sc.load_settings()  # Groq sizes (conftest)
    assert sc.context_scale(base) == 1
    wide = dataclasses.replace(base, llm_provider="openrouter", env={**base.env, "OPENROUTER_CONTEXT_TOKENS": "1000000"})
    assert sc.context_scale(wide) == 125
    assert sc.MAX_TOOL_TEXT * sc.context_scale(wide) == 1_125_000


def test_reply_budget_scales_for_openrouter_up_to_the_endpoint_maximum():
    import dataclasses

    import scopeguard_common as sc

    base = sc.load_settings()  # Groq (conftest)
    assert base.reply_max_tokens == base.groq_max_tokens
    wide = dataclasses.replace(base, llm_provider="openrouter", groq_max_tokens=3000,
                               env={**base.env, "OPENROUTER_CONTEXT_TOKENS": "1000000", "OPENROUTER_MAX_TOKENS": "65536"})
    assert wide.reply_max_tokens == 65536  # 3000 x 125 capped at the endpoint's max output
    small = dataclasses.replace(wide, env={**wide.env, "OPENROUTER_CONTEXT_TOKENS": "128000"})
    assert small.reply_max_tokens == 48000  # 3000 x 16


def test_summary_gap_on_openrouter_is_its_own_setting():
    from types import SimpleNamespace as S

    assert context_fit.summary_delay(S(llm_provider="openrouter", env={"LLM_SUMMARY_DELAY_SECONDS": "60"})) == 3.0
    assert context_fit.summary_delay(S(llm_provider="openrouter", env={"OPENROUTER_SUMMARY_DELAY_SECONDS": "5"})) == 5.0
    assert context_fit.summary_delay(S(llm_provider="groq", env={"LLM_SUMMARY_DELAY_SECONDS": "60"})) == 60.0
