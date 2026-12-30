"""Browser-window security observations (scopeguard logscan + token-storage + mixed-content)."""
from __future__ import annotations

from pentest_agent.tools import browser_signin as bs


def test_console_leak_is_detected_and_redacted():
    out = bs.browser_findings_for(
        console_lines=["authorization: Bearer abcdef0123456789"], storage_names=[],
        insecure_hosts=set(), url="https://x.test/", page_is_https=True)
    assert out and out[0]["source"] == "log_analysis"
    assert "abcdef0123456789" not in out[0]["evidence"]


def test_token_in_js_storage_is_flagged_by_name_only():
    out = bs.browser_findings_for(
        console_lines=[], storage_names=["sb-abcd-auth-token", "access_token"],
        insecure_hosts=set(), url="https://x.test/", page_is_https=True)
    titles = [f["title"] for f in out]
    assert "Auth token kept in JavaScript-accessible browser storage" in titles
    f = next(f for f in out if f["title"].startswith("Auth token"))
    assert "sb-abcd-auth-token" in f["evidence"] and f["cwe"] == "CWE-922"


def test_mixed_content_only_when_page_is_https():
    secure = bs.browser_findings_for(console_lines=[], storage_names=[],
                                     insecure_hosts={"cdn.evil.test"}, url="https://x.test/",
                                     page_is_https=True)
    assert any("Cleartext (http) request" in f["title"] for f in secure)
    # an http page making http requests is not mixed content
    plain = bs.browser_findings_for(console_lines=[], storage_names=[],
                                    insecure_hosts={"cdn.evil.test"}, url="http://x.test/",
                                    page_is_https=False)
    assert not any("Cleartext (http) request" in f["title"] for f in plain)


def test_nothing_observed_is_no_findings():
    assert bs.browser_findings_for(console_lines=["ok"], storage_names=[], insecure_hosts=set(),
                                   url="https://x.test/", page_is_https=True) == []


def test_watch_console_is_bounded():
    collected: list[str] = []

    class Msg:
        text = "line"

    class Ctx:
        def on(self, _event, handler):
            for _ in range(bs._MAX_CONSOLE_LINES + 50):
                handler(Msg())

    bs._watch_console(Ctx(), collected)
    assert len(collected) == bs._MAX_CONSOLE_LINES
