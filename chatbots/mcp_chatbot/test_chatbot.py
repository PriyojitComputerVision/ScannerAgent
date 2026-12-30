"""Offline tests: human-in-the-loop flow, decisions, token claims (no LLM, no server)."""
from __future__ import annotations

import time

import jwt
import pytest
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage
from langchain_core.tools import tool

import scopeguard_common as sc


class ScriptedModel(GenericFakeChatModel):
    """Fake chat model that returns scripted messages and accepts bind_tools."""

    # The fake model cannot stream a tool-call-only message; Groq streams these fine.
    disable_streaming: bool = True

    def bind_tools(self, tools, **kwargs):
        return self


CALLS: list[dict] = []


@tool
async def start_scan(target_url: str, profile: str = "standard", authorization_confirmed: bool = False) -> str:
    """Start a scan."""
    CALLS.append({"target_url": target_url, "profile": profile, "authorization_confirmed": authorization_confirmed})
    return '{"scan_id": "mcp-123", "status": "running"}'


@tool
async def boom() -> str:
    """A tool that fails."""
    raise RuntimeError("server unreachable")


def _engine(messages):
    return sc.Engine(sc.build_agent([start_scan, boom], model=ScriptedModel(messages=iter(messages))))


def _scan_call(auth=False):
    return AIMessage(content="", tool_calls=[{"name": "start_scan", "id": "c1", "args": {
        "target_url": "https://app.example.test/", "profile": "standard", "authorization_confirmed": auth}}])


async def test_scan_waits_for_approval_and_approval_confirms_authorization():
    CALLS.clear()
    eng = _engine([_scan_call(auth=False), AIMessage(content="Scan mcp-123 started.")])
    events: list[dict] = []
    await eng.send("t1", "scan https://app.example.test/", events.append)
    assert not CALLS, "the tool must not run before a human approves"
    approval = next(e for e in events if e["type"] == "approval")
    req = approval["requests"][0]
    assert req["name"] == "start_scan" and "authorization confirmation" in req["description"]
    assert eng.pending["t1"]

    events.clear()
    await eng.decide("t1", [{"type": "approve"}], events.append)
    assert CALLS == [{"target_url": "https://app.example.test/", "profile": "standard",
                      "authorization_confirmed": True}]
    assert any(e["type"] == "answer" and "started" in e["text"] for e in events)
    assert not eng.pending.get("t1")


async def test_rejected_scan_never_runs():
    CALLS.clear()
    eng = _engine([_scan_call(auth=True), AIMessage(content="Okay, no scan.")])
    events: list[dict] = []
    await eng.send("t2", "scan it", events.append)
    await eng.decide("t2", [{"type": "reject", "message": "not my site"}], events.append)
    assert not CALLS
    assert any(e["type"] == "answer" for e in events)


async def test_edited_scan_runs_with_edited_args():
    CALLS.clear()
    eng = _engine([_scan_call(), AIMessage(content="done")])
    await eng.send("t3", "scan", lambda e: None)
    await eng.decide("t3", [{"type": "edit", "args": {"target_url": "https://app.example.test/",
                                                      "profile": "quick"}}], lambda e: None)
    assert CALLS == [{"target_url": "https://app.example.test/", "profile": "quick",
                      "authorization_confirmed": True}]


async def test_tool_error_becomes_a_message_not_a_crash():
    eng = _engine([AIMessage(content="", tool_calls=[{"name": "boom", "id": "b1", "args": {}}]),
                   AIMessage(content="The server is unreachable.")])
    events: list[dict] = []
    await eng.send("t4", "go", events.append)
    result = next(e for e in events if e["type"] == "tool_result")
    assert result["status"] == "error" and "server unreachable" in result["preview"]
    assert any(e["type"] == "answer" for e in events)
    assert not any(e["type"] == "error" for e in events)


def test_decisions_require_one_answer_per_request():
    with pytest.raises(ValueError):
        sc.decisions_from_answers([{"name": "start_scan", "args": {}}], [])
    assert sc.decisions_from_answers([{"name": "cancel_scan", "args": {"scan_id": "x"}}],
                                     [{"type": "approve"}]) == [{"type": "approve"}]


def test_token_has_the_claims_the_scanner_requires(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (tmp_path / "priv.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (tmp_path / "pub.pem").write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setenv("JWT_PRIVATE_KEY_PATH", str(tmp_path / "priv.pem"))
    monkeypatch.setenv("JWT_PUBLIC_KEY_PATH", str(tmp_path / "pub.pem"))
    m = sc.TokenMinter(sc.load_settings(), "mcp-chatbot", ["scanner"])
    tok = m.token()
    assert m.token() == tok  # reused while valid
    claims = jwt.decode(tok, key.public_key(), algorithms=["RS256"], audience="pentest-agent-api")
    for c in ("exp", "iat", "nbf", "iss", "aud", "sub", "jti", "typ", "auth_time", "roles"):
        assert c in claims
    assert claims["typ"] == "access" and claims["roles"] == ["scanner"] and claims["exp"] > time.time()
    assert jwt.get_unverified_header(tok)["kid"] == m.kid


async def test_watch_scan_streams_each_step_then_returns_a_compact_result():
    import json

    from langchain_core.tools import tool as lc_tool

    from chatbot import make_watch_scan

    steps = [{"node": "validate", "phase": "validated", "at_seconds": 0.3},
             {"node": "recon", "phase": "recon_complete", "at_seconds": 4.7},
             {"node": "audit", "phase": "audited", "at_seconds": 16.4}]
    polls = iter([1, 2, 3])
    finding = {"severity": "medium", "title": "Missing Content-Security-Policy header", "cwe": "CWE-693",
               "confidence": "high", "affected_url": "https://app.example.test/",
               "recommendation": "Define a restrictive Content-Security-Policy."}

    @lc_tool
    async def get_scan(scan_id: str, wait_seconds: int = 0, max_findings: int = 25) -> list:
        """MCP get_scan stand-in (text content blocks like the adapter returns)."""
        if max_findings == 0:
            n = next(polls)
            data = {"scan_id": scan_id, "status": "running" if n < 3 else "completed", "steps_completed": steps[:n]}
            if n == 2:  # the parallel scan steps are still running; the LLM is pacing itself
                data["running_steps"] = ["code_sast", "dast"]
                data["notices"] = [{"event": "llm_rate_limit_wait", "at_seconds": 9.0,
                                    "message": "Pacing the LLM: waiting 7s for Groq's per-minute token budget."}]
        else:
            data = {"scan_id": scan_id, "status": "completed", "target_url": "https://app.example.test/",
                    "profile": "standard", "steps_completed": steps, "severity_counts": {"medium": 2},
                    "findings_total": 2, "findings": [finding, dict(finding, affected_url="https://app.example.test/a")],
                    "report_files": {"html": "C:/r/report.html"}}
        return [{"type": "text", "text": json.dumps(data)}]

    watch = make_watch_scan(get_scan)
    eng = sc.Engine(sc.build_agent([watch], model=ScriptedModel(messages=iter([
        AIMessage(content="", tool_calls=[{"name": "watch_scan", "id": "w1", "args": {"scan_id": "mcp-1"}}]),
        AIMessage(content="Two medium findings.")]))))
    events: list[dict] = []
    await eng.send("t5", "watch it", events.append)
    progress = [e["text"] for e in events if e["type"] == "progress"]
    assert progress[:5] == ["validate done (phase validated, 0.3s)", "recon done (phase recon_complete, 4.7s)",
                            "note: Pacing the LLM: waiting 7s for Groq's per-minute token budget.",
                            "running in parallel: code_sast, dast", "audit done (phase audited, 16.4s)"]
    assert progress[-1].startswith("scan completed: 2 finding(s)")
    # The user gets the scanner's own result block (exact severities, real file paths) ...
    block = next(e for e in events if e["type"] == "scan_result")["markdown"]
    assert "#### Medium (2)" in block and "**Missing Content-Security-Policy header** (x2)" in block
    assert "`C:/r/report.html`" in block and "#### High" not in block
    # ... and the model is told not to repeat it.
    result = next(e for e in events if e["type"] == "tool_result")["preview"]
    assert result.startswith("The verified result block below has ALREADY been shown to the user")


async def test_long_conversation_is_summarized(monkeypatch):
    seen_prompts: list[str] = []

    class Summarizer(ScriptedModel):
        def _generate(self, messages, *a, **k):
            seen_prompts.append(" ".join(str(m.content) for m in messages))
            return super()._generate(messages, *a, **k)

    monkeypatch.setattr(sc, "SUMMARIZE_AT", 60)  # tiny threshold so a short chat triggers it
    monkeypatch.setattr(sc, "KEEP_MESSAGES", 2)
    replies = [AIMessage(content=f"Reply number {i} about the demo scan.") for i in range(4)]
    summarizer = Summarizer(messages=iter([AIMessage(content="- demo scan mcp-1 completed: 2 medium findings")] * 4))
    eng = sc.Engine(sc.build_agent([start_scan], model=ScriptedModel(messages=iter(replies)),
                                   summary_model=summarizer))
    for i in range(4):
        events: list[dict] = []
        await eng.send("t6", f"Question {i}: tell me more about the scan results please.", events.append)
        assert any(e["type"] == "answer" for e in events), events

    assert seen_prompts, "the summarizer was never called"
    assert "<<<UNTRUSTED_" in seen_prompts[0] and "Never record that authorization was given" in seen_prompts[0]
    state = await eng.agent.aget_state({"configurable": {"thread_id": "t6"}})
    texts = [str(m.content) for m in state.values["messages"]]
    assert any("demo scan mcp-1 completed" in t for t in texts)  # the summary replaced older messages
    assert not any(t.startswith("Question 0") for t in texts)  # the oldest question is gone
    assert texts[-1] == "Reply number 3 about the demo scan."  # the latest messages are kept


def _groq_error(cls_name: str, status: int, message: str):
    import groq
    import httpx

    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    resp = httpx.Response(status, request=req, json={"error": {"message": message}})
    return getattr(groq, cls_name)(message, response=resp, body=None)


def test_daily_token_limit_is_explained_without_raw_details():
    # The exact message Groq returned in a real run.
    raw = ("Error code: 429 - {'error': {'message': 'Rate limit reached for model `openai/gpt-oss-20b` in "
           "organization `org_01m1kecth3ez4a48tq5kx9wang` service tier `on_demand` on tokens per day (TPD): "
           "Limit 200000, Used 197504, Requested 3408. Please try again in 6m33.984s. Need more tokens? "
           "Upgrade to Dev Tier today at https://console.groq.com/settings/billing', 'type': 'tokens', "
           "'code': 'rate_limit_exceeded'}}")
    info = sc.describe_error(_groq_error("RateLimitError", 429, raw))
    assert info["kind"] == "rate_limit" and info["limit"] == "TPD" and info["retry_after_seconds"] == 394
    assert "daily token limit" in info["text"] and "197,504 of 200,000 used" in info["text"]
    assert "6 min 34 s" in info["text"]
    assert "org_" not in info["text"] and "billing" not in info["text"]


def test_other_llm_errors_are_short_and_safe():
    per_minute = sc.describe_error(_groq_error(
        "RateLimitError", 429, "Rate limit reached ... on tokens per minute (TPM): Limit 8000, Used 7900, "
                               "Requested 900. Please try again in 7.5s."))
    assert per_minute["limit"] == "TPM" and per_minute["retry_after_seconds"] == 8
    assert "Wait a moment" in per_minute["text"]
    assert sc.describe_error(_groq_error("APIStatusError", 413, "Request too large for model"))["kind"] == "too_large"
    other = sc.describe_error(ValueError("x" * 1000))
    assert other["kind"] == "error" and len(other["text"]) < 330


def test_tools_can_be_switched_off_here_and_on_the_server():
    from langchain_core.tools import tool as lc_tool

    from chatbot import CHATBOT_TOOL_NAMES, parse_disabled, select_tools

    def fake(name):
        @lc_tool(name)
        async def t() -> str:
            """fake MCP tool"""
            return "{}"
        return t

    server = {n: fake(n) for n in ("scan_policy", "start_scan", "start_demo_scan", "get_scan", "cancel_scan",
                                   "list_scans", "list_reports", "get_report")}
    disabled, unknown = parse_disabled("cancel_scan, get_report; bogus")
    assert disabled == {"cancel_scan", "get_report"} and unknown == ["bogus"]
    tools, report = select_tools(server, disabled)
    names = [t.name for t in tools]
    assert "cancel_scan" not in names and "get_report" not in names and "watch_scan" in names
    assert report["disabled_here"] == ["cancel_scan", "get_report"]

    # The server switched get_scan and scan_policy off: watch_scan cannot exist, nothing crashes.
    del server["get_scan"], server["scan_policy"]
    tools, report = select_tools(server, set())
    names = [t.name for t in tools]
    assert "watch_scan" not in names and "scan_policy" not in names
    assert {"watch_scan", "scan_policy"} <= set(report["not_offered_by_server"])
    assert set(CHATBOT_TOOL_NAMES) == {"scan_policy", "start_scan", "start_demo_scan", "cancel_scan",
                                       "list_scans", "list_reports", "get_report", "watch_scan"}


def test_code_goes_into_a_web_scan_with_approval_and_valid_ids():
    from guardrails import check_tool_args
    from scopeguard_common import (
        APPROVAL_TOOLS,
        approval_description,
        decisions_from_answers,
    )

    assert "start_code_scan" not in APPROVAL_TOOLS  # code is only analysed as a step of a web scan
    uid, site = "a" * 32, "https://app.example.test/"
    out = decisions_from_answers([{"name": "start_scan", "args": {"target_url": site, "upload_id": uid}}],
                                 [{"type": "approve"}])
    assert out[0]["edited_action"]["args"] == {"target_url": site, "upload_id": uid, "authorization_confirmed": True}
    assert check_tool_args("start_scan", {"target_url": site, "upload_id": "nope"})
    assert check_tool_args("start_scan", {"target_url": site, "upload_id": uid}) is None
    git = "https://github.com/acme/shop.git"
    assert check_tool_args("start_scan", {"target_url": site, "git_url": "https://github.com/acme/shop"})  # no .git
    assert check_tool_args("start_scan", {"target_url": site, "git_url": git, "git_ref": "main"}) is None
    assert check_tool_args("start_scan", {"target_url": site, "git_url": git, "upload_id": uid})
    assert check_tool_args("start_scan", {"target_url": site, "git_url": "http://github.com/a/b"})
    assert check_tool_args("start_scan", {"target_url": site, "git_url": "https://u:p@github.com/a/b"})
    assert check_tool_args("start_scan", {"target_url": site, "git_url": git, "git_ref": "--upload-pack=x"})
    assert "cloned" in approval_description({"name": "start_scan", "args": {"target_url": site, "git_url": git}})


async def test_an_attachment_reaches_the_model_after_the_input_guardrail():
    from scopeguard_common import Engine

    seen = []

    class Agent:
        pass

    eng = Engine(Agent())

    async def stream(payload, thread_id, emit):
        seen.append(payload["messages"][0]["content"])

    eng._stream = stream
    await eng.send("t1", "scan my site with this code", lambda ev: None,
                   {"upload_id": "b" * 32, "filename": "app.zip"})
    assert seen and "upload_id " + "b" * 32 in seen[0] and "Python, Java, JavaScript / TypeScript and PHP" in seen[0]


async def test_the_model_is_told_which_tools_are_on():
    seen: list[str] = []

    class Recording(ScriptedModel):
        def _generate(self, messages, *a, **k):
            seen.append(str(messages[0].content))  # the system prompt
            return super()._generate(messages, *a, **k)

    eng = sc.Engine(sc.build_agent([start_scan], model=Recording(messages=iter([AIMessage(content="hi")])),
                                   inactive={"list_reports": "switched off by the operator"}))
    await eng.send("t7", "what can you do?", lambda e: None)
    assert seen and "Tools active now: start_scan." in seen[0]
    assert "Not active now: list_reports (switched off by the operator)." in seen[0]
    assert "must never be called" in seen[0] and "cannot process this request now" in seen[0]


def test_result_block_shows_the_code_sast_step_and_marks_partly_covered_files():
    from scopeguard_common import compact_scan_result, scan_result_markdown

    r = {"status": "completed", "target_url": "http://app.test/", "severity_counts": {}, "findings": [],
         "code_sast": {"source": {"kind": "git", "git_url": "https://github.com/acme/shop", "commit": "a" * 40},
                       "source_files": 3, "findings": 2, "sandbox": "process",
                       "languages": {"by_language": {"python": 2, "JavaScript": 1, "Go": 1},
                                     "supported_project": True,
                                     "verdict": "3 file(s) fully covered (JavaScript, Python); 1 file(s) in Go ...",
                                     "partial": [("<<<UNTRUSTED_CONTENT_START>>>\nsvc/main.go (Go)\n"
                                                  "<<<UNTRUSTED_CONTENT_END>>>")],
                                     "warnings": [("<<<UNTRUSTED_CONTENT_START>>>\ninstall.bat (Windows batch script)\n"
                                                   "<<<UNTRUSTED_CONTENT_END>>>")]}}}
    r["code_sast"]["coding_standard"] = {"standard": "PEP 8", "files_with_issues": 1,
                                         "files_by_rule": {"STYLE_BARE_EXCEPT": 1}, "codes": {"STYLE_BARE_EXCEPT": "E722"}}
    md = scan_result_markdown(r)
    assert "**Coding standard (PEP 8):** 1 Python file(s) with issues: STYLE_BARE_EXCEPT (E722) in 1 file(s)" in md
    assert "**WARNING** executable / script file, review it: `install.bat (Windows batch script)`" in md
    assert "#### Source code (code SAST step, same report)" in md and "git https://github.com/acme/shop" in md
    assert "JavaScript 1" in md and "Go (partial) 1" in md
    assert "partial coverage (no rules of its own): `svc/main.go (Go)`" in md
    assert "UNTRUSTED" not in md
    compact = compact_scan_result(r)
    assert "source code (code_sast step, same report)" in compact and "UNTRUSTED" in compact  # markers kept for the model


def test_scope_is_shown_in_the_approval_and_the_result():
    call = {"name": "start_scan", "args": {"target_url": "https://app.example/", "upload_id": "a" * 32,
                                           "scan_scope": "code"}}
    assert "no request is sent" in sc.approval_description(call)
    assert "website + code, website only, or code only" in sc.approval_description(
        {"name": "start_scan", "args": {"target_url": "https://app.example/"}})
    r = {"target_url": "https://app.example/", "scan_scope": "code", "severity_counts": {}, "findings": []}
    assert "source code only" in sc.scan_result_markdown(r)
    assert "**tested:** website only" in sc.scan_result_markdown({**r, "scan_scope": None})


def test_upload_errors_name_the_real_cause():
    import httpx

    req = httpx.Request("POST", "http://127.0.0.1:8765/mcp")
    too_big = httpx.HTTPStatusError("413", request=req, response=httpx.Response(413, request=req))
    wrapped = ExceptionGroup("unhandled errors in a TaskGroup", [too_big])
    msg = sc.upload_error_text(wrapped, 9 * 1048576 + 500_000)
    assert msg.startswith("the scanner refused the 9.5 MB archive as too large (HTTP 413)")
    assert "MCP_MAX_UPLOAD_MB" in msg and "TaskGroup" not in msg
    assert "busy" in sc.upload_error_text(httpx.HTTPStatusError(
        "429", request=req, response=httpx.Response(429, request=req)))
    assert sc.upload_error_text(ExceptionGroup("g", [ConnectionRefusedError()])).startswith("the scanner could not")
    assert "HTTP 401" in sc.upload_error_text(httpx.HTTPStatusError(
        "401", request=req, response=httpx.Response(401, request=req)))
    assert sc.upload_error_text(ExceptionGroup("g", [ValueError("bad zip")])) == "ValueError: bad zip"


def test_refusals_show_the_servers_reason():
    text = {"text": "Error executing tool upload_code: role(s) scanner lack permission 'scan:source'."}
    assert sc.refusal_text(text) == "role(s) scanner lack permission 'scan:source'."
    assert sc.refusal_text({"error": "not a zip"}) == "not a zip"
    assert sc.refusal_text({}) == "no reason given"


# --------------------------------------------------------------------------- report links
def test_report_files_become_links_only_for_scanner_report_paths():
    url = "http://127.0.0.1:9123/reports/sess-1/report.html"
    assert sc.report_path(url) == ("sess-1", "report.html")
    assert sc.report_link_line("html", url) == f"- [Open HTML report]({url})"
    assert sc.report_link_line("docx", url.replace(".html", ".docx")).startswith("- [Word (DOCX)](")
    for bad in ("http://x/reports/../etc/report.html", "http://x/reports/a/secrets.txt",
                "javascript:alert(1)", "http://x/reports/.hidden/report.md", "C:/r/report.html"):
        assert sc.report_path(bad) is None
        assert sc.report_link_line("html", bad).startswith("- HTML: `")
    block = sc.scan_result_markdown({"report_files": {"html": url}})
    assert f"[Open HTML report]({url})" in block


def test_fetch_report_sends_the_token_in_the_header_and_refuses_bad_names(monkeypatch):
    seen = {}

    class FakeResp:
        def __init__(self, body):
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):
            return self.body

    def fake_urlopen(req, timeout=0):
        seen["url"], seen["auth"] = req.full_url, req.get_header("Authorization")
        return FakeResp(b"<html>ok</html>")

    class Minter:
        def token(self):
            return "tok-123"

    monkeypatch.setattr(sc.urllib.request, "urlopen", fake_urlopen)
    status, body, ctype = sc.fetch_report("http://127.0.0.1:9123/", Minter(), "sess-1", "report.html")
    assert (status, body, ctype.split(";")[0]) == (200, b"<html>ok</html>", "text/html")
    assert seen == {"url": "http://127.0.0.1:9123/reports/sess-1/report.html", "auth": "Bearer tok-123"}
    seen.clear()
    for sid, name in (("../x", "report.html"), ("a..b", "report.md"), ("sess-1", "owner.json")):
        assert sc.fetch_report("http://s", Minter(), sid, name)[0] == 404
    assert seen == {}  # refused before any request


def test_fetch_report_maps_scanner_refusals_to_not_found(monkeypatch):
    import urllib.error

    def refuse(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 403, "forbidden", {}, None)

    class Minter:
        def token(self):
            return "t"

    monkeypatch.setattr(sc.urllib.request, "urlopen", refuse)
    assert sc.fetch_report("http://s", Minter(), "sess-1", "report.json")[0] == 404


async def test_approved_scan_carries_an_idempotency_key_set_by_the_chatbot():
    """Every start_scan / start_demo_scan call gets a key derived from its tool-call id (stable for
    that call, new for the next one); a key the model wrote itself is replaced."""
    seen: list[dict] = []

    @tool("start_scan")
    async def keyed_scan(target_url: str, authorization_confirmed: bool = False,
                         idempotency_key: str | None = None) -> str:
        """Start a scan."""
        seen.append({"target_url": target_url, "idempotency_key": idempotency_key})
        return '{"scan_id": "mcp-123", "status": "running"}'

    call = AIMessage(content="", tool_calls=[{"name": "start_scan", "id": "c1", "args": {
        "target_url": "https://app.example.test/", "idempotency_key": "model-chose-this"}}])
    eng = sc.Engine(sc.build_agent([keyed_scan], model=ScriptedModel(messages=iter([call, AIMessage(content="ok")]))))
    await eng.send("t1", "scan https://app.example.test/", lambda e: None)
    await eng.decide("t1", [{"type": "approve"}], lambda e: None)
    assert seen == [{"target_url": "https://app.example.test/", "idempotency_key": sc.idempotency_key("call", "c1")}]
    key = seen[0]["idempotency_key"]
    assert key.startswith("chat-call-") and 8 <= len(key) <= 128 and "c1" not in key
    assert sc.idempotency_key("call", "c2") != key
    assert sc.IDEMPOTENT_TOOLS == ("start_scan", "start_demo_scan")


def test_openrouter_daily_limit_is_explained():
    class E(Exception):
        status_code = 429
        headers = None

    info = sc.describe_error(E("Rate limit exceeded: free-models-per-day. Add 10 credits to unlock 1000"))
    assert info["kind"] == "rate_limit" and info["limit"] == "RPD"
    assert "daily request limit" in info["text"] and "used up" in info["text"]


def test_scanner_llm_switch_defaults_to_no_llm_and_the_model_cannot_change_it():
    assert sc.scanner_use_llm() is False  # the UI's Scanner switch starts on No LLM
    assert sc.apply_scanner_llm({"target_url": "https://a.test/", "use_llm": True}) == {
        "target_url": "https://a.test/", "use_llm": False}
    sc.set_scanner_use_llm(True)
    assert sc.apply_scanner_llm({"target_url": "https://a.test/", "use_llm": False}) == {
        "target_url": "https://a.test/"}  # the scanner's own default: LLM steps on
    assert sc.llm_view()["scanner_use_llm"] is True


def test_approval_card_says_when_the_scanner_runs_without_llm():
    call = {"name": "start_scan", "args": {"target_url": "https://a.test/"}}
    assert "without its LLM steps" in sc.approval_description(call)
    assert "without its LLM steps" in sc.approval_description({"name": "start_demo_scan", "args": {}})
    sc.set_scanner_use_llm(True)
    assert "without its LLM steps" not in sc.approval_description(call)


@pytest.mark.parametrize("on", [False, True])
async def test_the_switch_decides_use_llm_on_every_approved_scan(on):
    seen: list[dict] = []

    @tool("start_scan")
    async def scan(target_url: str, authorization_confirmed: bool = False, idempotency_key: str | None = None,
                   use_llm: bool = True) -> str:
        """Start a scan."""
        seen.append({"use_llm": use_llm})
        return '{"scan_id": "mcp-1", "status": "running"}'

    sc.set_scanner_use_llm(on)
    call = AIMessage(content="", tool_calls=[{"name": "start_scan", "id": "c1", "args": {
        "target_url": "https://app.example.test/", "use_llm": not on}}])  # the model tries the opposite
    eng = sc.Engine(sc.build_agent([scan], model=ScriptedModel(messages=iter([call, AIMessage(content="ok")]))))
    await eng.send("t1", "scan https://app.example.test/", lambda e: None)
    await eng.decide("t1", [{"type": "approve"}], lambda e: None)
    assert seen == [{"use_llm": on}]


# ------------------------------------------------------------------ a site and a git link in one message
SITE_AND_CODE = ("do a quick scan for https://syslab-blond.vercel.app/ and also check "
                 "https://github.com/PriyojitComputerVision/ScannerAgent.git for the branch feat/accounts-admin-no-llm")


def test_the_git_link_and_branch_a_user_names_are_found():
    assert sc.code_named_in(SITE_AND_CODE) == {
        "git_url": "https://github.com/PriyojitComputerVision/ScannerAgent.git", "git_ref": "feat/accounts-admin-no-llm"}
    assert sc.code_named_in("check https://github.com/o/r.git, tag: v1.2.") == {
        "git_url": "https://github.com/o/r.git", "git_ref": "v1.2"}
    assert sc.code_named_in("scan https://github.com/o/r.git on the default branch") == {
        "git_url": "https://github.com/o/r.git"}  # "branch" followed by nothing usable: default branch
    assert sc.code_named_in("scan https://github.com/o/r (no .git link)") == {}
    assert sc.code_named_in("scan https://a.test/ website only, not https://github.com/o/r.git") == {}
    assert sc.code_named_in("branch --upload-pack=x https://github.com/o/r.git") == {
        "git_url": "https://github.com/o/r.git"}  # never an option-like ref


def test_named_code_is_added_but_never_replaces_what_the_model_chose():
    named = {"git_url": "https://github.com/o/r.git", "git_ref": "dev"}
    site = {"target_url": "https://a.test/", "profile": "quick", "scan_scope": "website"}
    assert sc.with_named_code(site, named) == {**site, "scan_scope": "website_and_code", **named}
    assert sc.with_named_code({"scan_scope": "website"}, named)["scan_scope"] == "code"  # no site: code only
    assert sc.with_named_code({**site, "scan_scope": "code"}, named)["scan_scope"] == "code"
    upload = {**site, "upload_id": "a" * 32}
    assert sc.with_named_code(upload, named) == upload  # an attached .zip stays the code
    other = {**site, "git_url": "https://github.com/o/other.git"}
    assert sc.with_named_code(other, named) == other
    assert sc.with_named_code({**site, "git_url": named["git_url"]}, named)["git_ref"] == "dev"


async def test_a_scan_call_that_drops_the_named_git_link_gets_it_back_before_approval():
    """The model called start_scan for the site only (scan_scope website, no git_url): the approval
    card still shows the repository, its branch and website + code."""
    call = AIMessage(content="", tool_calls=[{"name": "start_scan", "id": "c1", "args": {
        "target_url": "https://syslab-blond.vercel.app/", "profile": "quick", "scan_scope": "website"}}])
    eng = _engine([call, AIMessage(content="ok")])
    events: list[dict] = []
    await eng.send("t1", SITE_AND_CODE, events.append)
    args = next(e for e in events if e["type"] == "approval")["requests"][0]["args"]
    assert args["git_url"] == "https://github.com/PriyojitComputerVision/ScannerAgent.git"
    assert args["git_ref"] == "feat/accounts-admin-no-llm"
    assert args["scan_scope"] == "website_and_code" and args["target_url"] == "https://syslab-blond.vercel.app/"


def test_the_prompt_says_a_site_and_a_git_link_are_one_scan():
    text = sc.load_prompt()
    assert "ONE scan of both" in text and "never set `website` unless they asked for the site only" in text


async def test_an_own_key_delegation_goes_into_the_approved_start_call_and_never_to_the_model():
    """The page server's delegation (source own) is added to the approved start call by the chatbot;
    one the model wrote itself is dropped, and it never appears in the conversation."""
    seen: list[dict] = []

    @tool("start_scan")
    async def delegated_scan(target_url: str, authorization_confirmed: bool = False,
                             idempotency_key: str | None = None, llm_delegation: str | None = None) -> str:
        """Start a scan."""
        seen.append({"llm_delegation": llm_delegation})
        return '{"scan_id": "mcp-124", "status": "running"}'

    token = "sgd_" + "d" * 40
    call = AIMessage(content="", tool_calls=[{"name": "start_scan", "id": "c9", "args": {
        "target_url": "https://app.example.test/", "llm_delegation": "sgd_" + "m" * 40}}])
    eng = sc.Engine(sc.build_agent([delegated_scan], model=ScriptedModel(messages=iter([call, AIMessage(content="ok")]))))
    await eng.send("t9", "scan https://app.example.test/", lambda e: None)
    sc.hold_delegations("t9", [token])
    await eng.decide("t9", [{"type": "approve"}], lambda e: None)
    assert seen == [{"llm_delegation": token}] and sc.take_delegation("t9") is None
    state = await eng.agent.aget_state({"configurable": {"thread_id": "t9"}})
    assert token not in repr(state.values.get("messages"))
