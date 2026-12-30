"""Log-analyzer sub-agent (create_agent + prompt + read-only tools + summarizer middleware)."""
from __future__ import annotations

import json

from pentest_agent.subagents import log_analyzer as la


def test_detector_tools_run_the_deterministic_rules():
    out = json.loads(la.scan_console_output.invoke({"text": "authorization: Bearer abcdef0123456789"}))
    assert out and out[0]["source"] == "log_analysis"
    code = json.loads(la.scan_code.invoke({"code": "console.log('token', t)"}))
    assert any("console" in f["title"].lower() for f in code)


def test_detect_merges_console_and_code():
    findings = la.detect([("password=\"secretlongvalue\"", "https://x.test/")],
                         [("console.log('auth token', accessToken)", "app.js")])
    titles = {f["title"] for f in findings}
    assert any("Credential value logged" in t for t in titles)
    assert any("Code logs a credential" in t for t in titles)


def test_deterministic_fallback_without_llm():
    # conftest ships a dummy key, so llm_available() is False: analyze_logs takes the fallback.
    analysis = la.analyze_logs(
        console_logs=[("AKIA" + "ABCDEFGHIJKLMNOP", "https://x.test/")],
        code_assets=[("console.log('debug', x)", "a.js")],
        use_llm=True)
    assert analysis.grounded
    assert analysis.issues and analysis.issues[0].severity == "high"  # AWS key sorts first
    assert "issue" in analysis.summary


def test_clean_logs_report_nothing():
    analysis = la.analyze_logs(console_logs=[("page loaded ok", "https://x.test/")], use_llm=True)
    assert analysis.issues == []
    assert "No secrets" in analysis.summary


def test_use_llm_false_never_calls_the_model(monkeypatch):
    called = []
    monkeypatch.setattr(la, "build_log_analyzer_agent", lambda *a, **k: called.append(1))
    la.analyze_logs(console_logs=[("x", "y")], use_llm=False)
    assert called == []


def test_merge_keeps_every_detected_finding_and_flags_model_extras():
    findings = la.detect([("password=\"secretlongvalue\"", "u")], None)
    base = la.LogAnalysis(summary="s", issues=[
        la.LogIssue(title="Made-up anomaly", severity="low", kind="anomaly")])
    merged = la._merge(base, findings)
    assert any("Credential value logged" in i.title for i in merged.issues)  # detector kept
    assert merged.grounded is False  # the model added an issue not from the detectors
