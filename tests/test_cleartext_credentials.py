"""CWE-319: with an https target, no request over plain http carries the target's credentials
(bearer token, session cookie, login form data). Only a target that is itself http:// gets them
over http."""
from __future__ import annotations

import contextlib

import httpx
import pytest

from pentest_agent import http_retry
from pentest_agent.tools import probe_runner as pr
from pentest_agent.tools.probe_models import ProbeCase, ProbeType
from scopeguard import engine

SECRET = "TOPSECRET-token-123"
SESSION = "sid=TOPSECRET-session"


@pytest.fixture
def wire(monkeypatch):
    """Every request the agent sends to the target, as it would leave the machine."""
    sent: list[httpx.Request] = []

    def handler(request):
        sent.append(request)
        if request.url.scheme == "http":
            return httpx.Response(301, headers={"location": str(request.url.copy_with(scheme="https"))})
        return httpx.Response(200, headers={"strict-transport-security": "max-age=63072000"}, text="ok")

    monkeypatch.setattr(http_retry, "pinned_transport", lambda **kw: httpx.MockTransport(handler))
    return sent


def _leaks(sent) -> list[str]:
    return [f"{r.method} {r.url} {h}" for r in sent if r.url.scheme == "http"
            for h in ("authorization", "cookie") if h in r.headers]


def test_insecure_transport_probe_sends_no_credentials_over_http(wire):
    """The reported bug: the downgrade check of an authenticated https scan."""
    with http_retry.cleartext_target("https://app.example.test/"):
        pr.run_probe_plan(target_url="https://app.example.test/", allowed_domains=["app.example.test"],
                          probes=[ProbeCase(probe_type=ProbeType.INSECURE_TRANSPORT, path="/", reason="t")],
                          bearer_token=SECRET, cookie=SESSION)
    plain = [r for r in wire if r.url.scheme == "http"]
    assert plain, "the downgrade check must still be sent"
    assert _leaks(wire) == []
    assert all(SECRET not in str(r.headers) and "TOPSECRET" not in str(r.headers) for r in plain)


def test_https_requests_keep_their_credentials(wire):
    with http_retry.cleartext_target("https://app.example.test/"), \
            http_retry.rate_limited_client(headers={"Authorization": f"Bearer {SECRET}", "Cookie": SESSION}) as c:
        c.get("https://app.example.test/account")
    assert wire[-1].headers["authorization"] == f"Bearer {SECRET}" and wire[-1].headers["cookie"] == SESSION


def test_form_data_to_plain_http_is_refused_unsent(wire):
    with http_retry.cleartext_target("https://app.example.test/"), \
            http_retry.rate_limited_client() as c, pytest.raises(http_retry.CleartextCredentialsRefused):
        c.post("http://app.example.test/login", data={"username": "u", "password": SECRET})
    assert wire == []                                                   # the password never left


def test_an_http_target_keeps_its_credentials(wire):
    """The operator chose a plain-http site: that is the only way to test it signed in."""
    with http_retry.cleartext_target("http://localhost:3000/"), \
            http_retry.rate_limited_client(headers={"Authorization": f"Bearer {SECRET}"}) as c:
        c.get("http://localhost:3000/account")
        c.post("http://localhost:3000/login", data={"password": "p"})
    assert wire[0].headers["authorization"] == f"Bearer {SECRET}" and wire[1].method == "POST"


def test_outside_a_scan_the_default_is_https_only(wire):
    assert http_retry.credentials_https_only()
    with http_retry.rate_limited_client(headers={"Cookie": SESSION}) as c:
        c.get("http://app.example.test/")
    assert _leaks(wire) == []


def test_tool_calls_run_inside_the_targets_scheme(monkeypatch):
    from types import SimpleNamespace

    from pentest_agent import tool_authz
    from pentest_agent.config import settings

    monkeypatch.setattr(settings, "auth_enabled", False)
    seen = []
    fake = SimpleNamespace(invoke=lambda args: seen.append(http_retry.credentials_https_only()))
    for url, https_only in (("https://a.test/", True), ("http://a.test/", False)):
        tool_authz.invoke_tool({"target": {"url": url, "authorization_confirmed": True}}, "recon_and_crawl",
                               fake, {})
        assert seen[-1] is https_only


def test_mfa_code_is_never_sent_to_a_plain_http_form():
    from pentest_agent.tools.auth_flow import submit_mfa_code

    form = {"action": "http://app.example.test/mfa", "field": "code", "method": "get"}
    with http_retry.cleartext_target("https://app.example.test/"):
        ok, cookies, detail = submit_mfa_code(form, {"sid": "x"}, "123456", {"app.example.test"})
    assert not ok and cookies == {} and "plain http" in detail


def test_dast_engine_keeps_credentials_on_https_only():
    https_target = engine.ScopedClient(["app.example.test"], bearer=SECRET, cookie=SESSION)
    assert https_target._credentials("http://app.example.test/") == {}
    assert https_target._credentials("https://app.example.test/") == {
        "Authorization": f"Bearer {SECRET}", "Cookie": SESSION}
    http_target = engine.ScopedClient(["localhost:3000"], bearer=SECRET, https_only_credentials=False)
    assert http_target._credentials("http://localhost:3000/") == {"Authorization": f"Bearer {SECRET}"}
    scanner_https = engine.Scanner("https://app.example.test/", ["app.example.test"], "quick", SECRET, 0)
    scanner_http = engine.Scanner("http://localhost:3000/", ["localhost:3000"], "quick", SECRET, 0)
    assert scanner_https.client.https_only_credentials and not scanner_http.client.https_only_credentials


def test_dast_engine_request_puts_no_credentials_on_the_wire_over_http(monkeypatch):
    client = engine.ScopedClient(["app.example.test"], bearer=SECRET, cookie=SESSION, delay=0)
    seen = []

    class _Resp:
        status = 200

        def __init__(self):
            self.headers = {}

        def read(self, n=-1):
            return b""

        def geturl(self):
            return "http://app.example.test/"

        def close(self):
            pass

    def fake_open(req, timeout=None):
        seen.append({k.lower(): v for k, v in req.header_items()})
        return _Resp()

    monkeypatch.setattr(client._opener, "open", fake_open)
    with contextlib.suppress(Exception):  # only the headers that left matter here
        client.request("GET", "http://app.example.test/", headers={"Cookie": SESSION})
    assert seen and "authorization" not in seen[0] and "cookie" not in seen[0]
