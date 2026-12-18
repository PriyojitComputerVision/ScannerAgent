"""Automatic SSO sign-in: through a form-based identity provider with stored credentials (tools/sso_login.py),
and in a browser window the server opens for the operator, with the session captured afterwards
(tools/browser_signin.py, websocket_server._ask_sign_in). No real network, no real browser."""
from __future__ import annotations

import asyncio
import json
import threading
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest

from pentest_agent import http_retry, totp, websocket_server
from pentest_agent.config import settings
from pentest_agent.schemas import AuthCredentials
from pentest_agent.tools import auth_flow, browser_signin, sso_login

SITE, IDP = "app.example.com", "idp.example.org"
SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
LOGIN_FORM = ('<form method="post" action="/login-actions?session=1"><input type="hidden" name="execution" '
              'value="e1"><input name="username" type="text"><input name="password" type="password"></form>')
USER_FORM = '<form method="post" action="/identifier"><input name="identifier" type="email"></form>'
OTP_FORM = '<form method="post" action="/otp"><input name="otp" autocomplete="one-time-code"></form>'
RELAY = ('<form method="post" action="https://app.example.com/saml/acs"><input type="hidden" name="SAMLResponse" '
         'value="PHNhbWw+"><input type="hidden" name="RelayState" value="/home"></form>')


def _creds(**kw) -> AuthCredentials:
    return AuthCredentials(**{"login_url": f"https://{SITE}/login", "username": "alice", "password": "s3cret!",
                              "idp_hosts": [IDP], **kw})


class FakeSites:
    """The site (app.example.com) and a Keycloak-like IdP (idp.example.org) as one httpx MockTransport."""

    def __init__(self, *, redirect_to=f"https://{IDP}/auth?client_id=app", two_step=False, otp=False):
        self.redirect_to, self.two_step, self.otp = redirect_to, two_step, otp
        self.requests: list[httpx.Request] = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        host, path = req.url.host, req.url.path
        form = {k: v[0] for k, v in parse_qs(req.content.decode()).items()} if req.method == "POST" else {}
        if host == SITE:
            if path == "/login":
                return httpx.Response(302, headers={"location": self.redirect_to})
            if path == "/saml/acs" and form.get("SAMLResponse"):
                return httpx.Response(302, headers={"location": "/home", "set-cookie": "sid=abc123; Path=/; HttpOnly"})
            if path == "/home":
                return httpx.Response(200, text="<h1>Welcome alice</h1><a href='/logout'>Log out</a>")
        if host == IDP:
            if path == "/auth":
                page = USER_FORM if self.two_step else LOGIN_FORM
                return httpx.Response(200, text=page, headers={"set-cookie": "KC_SESSION=idp; Path=/"})
            if path == "/identifier":
                return httpx.Response(200, text=LOGIN_FORM.replace('<input name="username" type="text">', ""))
            if path == "/login-actions":
                ok = form.get("password") == "s3cret!" and (self.two_step or form.get("username") == "alice")
                if not ok:
                    return httpx.Response(200, text=LOGIN_FORM)
                return httpx.Response(200, text=OTP_FORM if self.otp else RELAY)
            if path == "/otp":
                return httpx.Response(200, text=RELAY if form.get("otp") == totp.code(SEED) else OTP_FORM)
        return httpx.Response(404, text="not found")

    def posts_to(self) -> set[str]:
        return {r.url.host for r in self.requests if r.method == "POST"}

    def hosts(self) -> set[str]:
        return {r.url.host for r in self.requests}


@pytest.fixture
def sites(monkeypatch):
    holder = {}

    def client(*a, **kw):
        kw.pop("stats", None)
        return httpx.Client(transport=httpx.MockTransport(holder["sites"]), follow_redirects=False,
                            timeout=kw.get("timeout", 15.0))

    monkeypatch.setattr(http_retry, "rate_limited_client", client)

    def use(**kw) -> FakeSites:
        holder["sites"] = FakeSites(**kw)
        return holder["sites"]
    return use


# ----------------------------------------------------------------------------- credentials
def test_idp_hosts_are_host_names_and_never_consumer_idps():
    assert _creds(idp_hosts=["https://IDP.example.org/realms/x", "idp.example.org"]).idp_hosts == [IDP]
    for bad in ("accounts.google.com", "login.microsoftonline.com", "github.com", "*.example.org", "a b"):
        with pytest.raises(ValueError):
            _creds(idp_hosts=[bad])
    assert AuthCredentials(username="u").idp_hosts == []


# ----------------------------------------------------------------------------- the walk
def test_signs_in_through_the_idp_and_keeps_only_the_sites_cookies(sites):
    fake = sites()
    out = sso_login.sso_login(f"https://{SITE}/login", _creds(), {SITE})
    assert out.ok and out.cookies == {"sid": "abc123"} and out.idp_host == IDP  # never the IdP's KC_SESSION
    assert fake.posts_to() == {IDP, SITE}  # the password went to the IdP, the SAML response to the site
    password_posts = [r for r in fake.requests if b"s3cret" in r.content]
    assert [r.url.host for r in password_posts] == [IDP]
    assert "s3cret" not in out.detail


def test_two_step_idp_and_computed_mfa_code(sites):
    sites(two_step=True)
    assert sso_login.sso_login(f"https://{SITE}/login", _creds(), {SITE}).ok
    sites(otp=True)
    assert sso_login.sso_login(f"https://{SITE}/login", _creds(totp_secret=SEED), {SITE}).ok
    sites(otp=True)
    out = sso_login.sso_login(f"https://{SITE}/login", _creds(), {SITE})
    assert not out.ok and "one-time code" in out.detail and "no TOTP secret" in out.detail


def test_wrong_password_and_unnamed_or_plain_http_idps_send_nothing(sites):
    sites()
    out = sso_login.sso_login(f"https://{SITE}/login", _creds(password="wrong"), {SITE})
    assert not out.ok and "did not accept" in out.detail
    fake = sites(redirect_to="https://evil.example.net/auth")
    out = sso_login.sso_login(f"https://{SITE}/login", _creds(), {SITE})
    assert not out.ok and out.detail.count("evil.example.net") == 1 and "idp_hosts" in out.detail
    assert fake.posts_to() == set() and fake.hosts() == {SITE}
    fake = sites(redirect_to=f"http://{IDP}/auth")
    out = sso_login.sso_login(f"https://{SITE}/login", _creds(), {SITE})
    assert not out.ok and "plain http" in out.detail and fake.hosts() == {SITE}
    fake = sites(redirect_to="https://accounts.google.com/o/oauth2/auth")
    out = sso_login.sso_login(f"https://{SITE}/login", _creds(), {SITE})
    assert not out.ok and "cannot be signed in to automatically" in out.detail and fake.hosts() == {SITE}


def test_a_page_without_a_form_falls_back(sites, monkeypatch):
    fake = sites()
    original = fake.__call__

    def js_only(req):
        if req.url.host == IDP:
            return httpx.Response(200, text="<div id='root'></div><script src='/app.js'></script>")
        return original(req)
    monkeypatch.setattr(FakeSites, "__call__", lambda self, req: js_only(req))
    out = sso_login.sso_login(f"https://{SITE}/login", _creds(), {SITE})
    assert not out.ok and "needs JavaScript" in out.detail


# ----------------------------------------------------------------------------- the auth step
def _authenticate(**kw):
    args = {"login_form_detected": False, "signup_form_detected": False, "allowed_domains": [SITE],
            "sso_hint": {"kind": "sso", "idp_host": IDP, "evidence": "the site redirects to an SSO endpoint",
                         "login_url": f"https://{SITE}/login"}, "target_url": f"https://{SITE}/", **kw}
    return auth_flow.authenticate.invoke(args).update


def test_the_auth_step_signs_in_automatically_when_the_credentials_name_the_idp(monkeypatch):
    calls = []

    def fake_login(url, creds, allowed):
        calls.append((url, creds.idp_hosts, allowed))
        return sso_login.SsoResult(True, {"sid": "abc"}, "signed in", 5, IDP)
    monkeypatch.setattr(sso_login, "sso_login", fake_login)
    monkeypatch.setattr(auth_flow, "verify_session", lambda *a, **k: {"ok": True, "verified": True, "detail": "ok"})
    update = _authenticate(auth_creds=_creds().model_dump(mode="json"))
    assert calls == [(f"https://{SITE}/login", [IDP], {SITE})]
    assert update["auth_performed"] and update["auth_session_cookies"] == {"sid": "abc"}
    ch = update["auth_challenge"]
    assert ch["status"] == "signed_in" and ch["method"] == "automatic" and update["phase"] == "auth_complete"


def test_a_failed_automatic_sign_in_pauses_for_the_operator_or_flags(monkeypatch):
    monkeypatch.setattr(sso_login, "sso_login", lambda *a: sso_login.SsoResult(False, detail="the IdP needs JavaScript"))
    update = _authenticate(auth_creds=_creds().model_dump(mode="json"))
    assert update["auth_challenge"]["status"] == "pending" and "automatic sign-in" in update["auth_challenge"]["evidence"]
    assert any("Automatic SSO sign-in did not work: the IdP needs JavaScript" in f for f in update["red_flags"])
    update = _authenticate(auth_creds=_creds().model_dump(mode="json"), interactive=False)
    assert not update["auth_challenge"] and not update["auth_performed"]
    without = _authenticate()  # no credentials: the pause as before, no automatic attempt
    assert without["auth_challenge"]["status"] == "pending"


# ----------------------------------------------------------------------------- the sign-in window
def test_the_window_is_offered_only_where_the_operator_sees_it(monkeypatch):
    monkeypatch.setattr(settings, "browser_sign_in", True)
    monkeypatch.setattr(settings, "ws_host", "127.0.0.1")
    monkeypatch.setattr(browser_signin.importlib.util, "find_spec", lambda name: object())
    monkeypatch.setattr(browser_signin.sys, "platform", "win32")
    assert browser_signin.available() == (True, "")
    monkeypatch.setattr(settings, "ws_host", "0.0.0.0")  # Docker / a remote server: the window would be elsewhere
    assert browser_signin.available()[0] is False
    monkeypatch.setattr(settings, "browser_sign_in_forwarded_display", True)  # Docker with your display forwarded
    monkeypatch.setattr(browser_signin.sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    assert browser_signin.available() == (True, "")
    monkeypatch.delenv("DISPLAY")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert browser_signin.available() == (False, "no display to open a window on")
    monkeypatch.setattr(browser_signin.sys, "platform", "win32")
    monkeypatch.setattr(settings, "browser_sign_in_forwarded_display", False)
    monkeypatch.setattr(settings, "ws_host", "127.0.0.1")
    monkeypatch.setattr(settings, "browser_sign_in", False)
    assert browser_signin.available() == (False, "BROWSER_SIGN_IN is off")
    monkeypatch.setattr(settings, "browser_sign_in", True)
    monkeypatch.setattr(browser_signin.importlib.util, "find_spec", lambda name: None)
    assert "Playwright is not installed" in browser_signin.available()[1]


def test_only_the_sites_cookies_are_captured():
    context = SimpleNamespace(cookies=lambda: [
        {"name": "sid", "value": "1", "domain": "app.example.com"},
        {"name": "pref", "value": "2", "domain": ".example.com"},
        {"name": "KC", "value": "3", "domain": IDP}])
    hosts = browser_signin._site_hosts("https://app.example.com/")
    assert browser_signin._site_cookies(context, hosts) == {"sid": "1", "pref": "2"}
    assert browser_signin.Capture(True, {"sid": "1", "pref": "2"}).cookie_header() == "sid=1; pref=2"


class FakeSocket:
    def __init__(self):
        self.state = SimpleNamespace(send_lock=None)
        self.query_params = {"session_id": "test"}
        self.sent: list[dict] = []
        self.inbox: asyncio.Queue = asyncio.Queue()

    async def send_text(self, text):
        self.sent.append(json.loads(text))

    async def receive_text(self):
        return await self.inbox.get()


REQUEST = {"type": "sign_in", "kind": "sso", "login_url": f"https://{SITE}/login", "idp_host": IDP,
           "evidence": "SSO", "target_url": f"https://{SITE}/"}


def _window(monkeypatch, result: browser_signin.Capture, opened=True):
    seen = {}

    def capture(login_url, target_url, timeout, cancel: threading.Event, handover: str = "console"):
        seen["args"], seen["cancel"] = (login_url, target_url), cancel
        if not result.ok and result.detail == "wait":
            cancel.wait(5)
            return browser_signin.Capture(False, detail="the sign-in was answered in the console")
        return result
    monkeypatch.setattr(browser_signin, "available", lambda: (opened, "" if opened else "no display"))
    monkeypatch.setattr(browser_signin, "capture", capture)
    return seen


def test_the_console_opens_a_window_and_resumes_with_the_captured_session(monkeypatch):
    seen = _window(monkeypatch, browser_signin.Capture(True, {"sid": "abc"}, "captured", "msedge"))
    ws = FakeSocket()
    answer = asyncio.run(websocket_server._ask_sign_in(ws, "s1", REQUEST))
    assert answer == {"action": "session", "cookie": "sid=abc", "from_window": True}  # window = seen signed in
    assert seen["args"] == (f"https://{SITE}/login", f"https://{SITE}/")
    first = ws.sent[0]
    assert first["type"] == "input_required" and first["request"]["browser"] == {"opened": True, "why": None}
    assert any(m.get("event") == "browser_sign_in" and m.get("ok") for m in ws.sent)
    assert "abc" not in json.dumps(ws.sent)  # the captured session is never echoed


def test_a_closed_window_keeps_the_manual_hand_over_and_a_console_answer_closes_the_window(monkeypatch):
    _window(monkeypatch, browser_signin.Capture(False, detail="the sign-in window was closed"))

    async def closed_then_skip():
        ws = FakeSocket()
        task = asyncio.create_task(websocket_server._ask_sign_in(ws, "s2", REQUEST))
        for _ in range(50):
            await asyncio.sleep(0.02)
            if any(m.get("event") == "browser_sign_in" for m in ws.sent):
                break
        await ws.inbox.put(json.dumps({"type": "auth_response", "action": "skip"}))
        return await task, ws
    answer, ws = asyncio.run(closed_then_skip())
    assert answer == {"action": "skip"}
    failed = next(m for m in ws.sent if m.get("event") == "browser_sign_in")
    assert failed["ok"] is False and "window was closed" in failed["message"]

    seen = _window(monkeypatch, browser_signin.Capture(False, detail="wait"))

    async def console_first():
        ws = FakeSocket()
        await ws.inbox.put(json.dumps({"type": "auth_response", "action": "session", "cookie": "sid=typed"}))
        return await websocket_server._ask_sign_in(ws, "s3", REQUEST)
    assert asyncio.run(console_first()) == {"action": "session", "cookie": "sid=typed"}
    assert seen["cancel"].is_set()  # the window is told to close


def test_no_window_for_mfa_or_when_unavailable(monkeypatch):
    _window(monkeypatch, browser_signin.Capture(True, {"sid": "x"}), opened=False)

    async def run(request):
        ws = FakeSocket()
        await ws.inbox.put(json.dumps({"type": "auth_response", "action": "skip"}))
        await websocket_server._ask_sign_in(ws, "s4", request)
        return ws.sent[0]["request"]["browser"]
    assert asyncio.run(run(REQUEST)) == {"opened": False, "why": "no display"}
    assert asyncio.run(run({**REQUEST, "kind": "mfa"}))["opened"] is False
