"""The chat page's account sign-in (serve_ui.py): the scanner decides, the page holds only a cookie.

The scanner and the chatbot backend are fakes here; the page server runs for real on a free port.
"""
from __future__ import annotations

import base64
import http.client
import importlib.util
import json
import pathlib
import threading
import time

import pytest


def _serve_ui():
    spec = importlib.util.spec_from_file_location("serve_ui_acc", pathlib.Path(__file__).parents[1] / "ui" / "serve_ui.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _jwt(exp: float) -> str:
    body = base64.urlsafe_b64encode(json.dumps({"exp": exp}).encode()).decode().rstrip("=")
    return f"h.{body}.s"


class FakeScanner:
    """Stands in for the scanner's /auth and /api/account routes."""

    def __init__(self):
        self.accounts = {"agent": ["mcp_user"], "plain": ["scanner"], "chief": ["admin"], "mfa": ["mcp_user"]}
        self.calls: list[str] = []
        self.left = {"mcp_message": 1, "mcp_scan": 1}

    def __call__(self, state, method, path, body=None, token=None, timeout=30):
        self.calls.append(path)
        user = (token or "").split("|")[-1]
        for route in (self._auth, self._signup, self._account, self._llm_key, self._usage):
            answer = route(method, path, body, user)
            if answer is not None:
                return answer
        return 404, {}

    def _auth(self, method, path, body, user):
        if path == "/auth/login":
            user = body["username"]
            if user not in self.accounts or body["password"] != "right-password":
                return 401, {"detail": "wrong user name or password"}
            if user == "mfa":
                return 200, {"mfa_required": True, "mfa_token": "scanner-mfa-token"}
            return 200, self._tokens(user)
        if path == "/auth/login/mfa":
            if body["code"] != "123456":
                return 401, {"detail": "wrong code"}
            return 200, self._tokens("mfa")
        if path == "/auth/logout":
            return 200, {}
        return None

    def _signup(self, method, path, body, user):
        if path == "/ui/meta":
            return 200, {"auth_enabled": True, "accounts": {"enabled": True, "signup": getattr(self, "signup_on", True),
                                                            "password_min_length": 14, "users": 3}}
        if path == "/auth/signup":
            self.signups = [*getattr(self, "signups", []), dict(body)]
            if body["username"] in self.accounts:
                return 409, {"detail": "that user name is taken"}
            return 201, {"status": "pending", "username": body["username"]}
        return None

    def _account(self, method, path, body, user):
        if path == "/api/account/llm-delegation":
            if getattr(self, "source", "system") != "own":
                return 200, {"tokens": [], "llm_source": "system"}
            return 200, {"tokens": [f"sgd_{'t' * 30}{i}" for i in range(body["count"])], "llm_source": "own"}
        if path == "/api/account":
            return 200, {"roles": self.accounts.get(user, []), "account": {"username": user},
                         "quota": {"mcp_scan": {"limit": 1, "left": self.left["mcp_scan"]},
                                   "llm_source": getattr(self, "source", "system"), "own_used": {"scan": 2}},
                         "llm_access": {"own_key": True, "server": False},
                         "llm_key": {"provider": "groq", "model": "m", "key_hint": "gsk_...abcd",
                                     "enabled": getattr(self, "source", "system") == "own", "secret": "never"}}
        if path == "/api/account/llm/source":
            self.source = body["source"]
            self.source_via = body.get("set_via")
            return 200, {"llm_source": self.source, "quota": {"llm_source": self.source}}
        return None

    def _llm_key(self, method, path, body, user):
        if path == "/api/account/llm" and method == "DELETE":
            return 204, {}
        if path in ("/api/account/llm/test", "/api/account/llm"):
            self.key_bodies = [*getattr(self, "key_bodies", []), (path, dict(body))]
            good = body["api_key"] == "gsk_" + "g" * 40
            check = {"ok": good, "provider": body["provider"], "model": body["model"],
                     "steps": [{"name": "key", "ok": good, "detail": "accepted" if good else "refused"}]}
            if path.endswith("/test"):
                return 200, {**check, "models": ["m1", "m2"]}
            return (200, {"llm_key": {"provider": "groq"}, "check": check}) if good else (
                422, {"detail": "not saved: the check did not pass", "check": check})
        return None

    def _usage(self, method, path, body, user):
        kind = {"/api/account/usage/mcp-message": "mcp_message", "/api/account/usage/chat-scan": "mcp_scan"}.get(path)
        if kind:
            if self.left[kind] <= 0:
                return 429, {"detail": f"your daily allowance of 1 {kind} is used up"}
            self.left[kind] -= 1
            return 200, {"left": self.left[kind]}
        return None

    @staticmethod
    def _tokens(user):
        # exp lives in the middle part; the user name rides after a "|" so the fake can find it
        return {"access_token": _jwt(time.time() + 900) + "|" + user, "refresh_token": "r-" + user}


@pytest.fixture
def page(monkeypatch):
    mod = _serve_ui()
    fake = FakeScanner()
    forwarded: list[str] = []
    fake.started = 0  # the chatbot backend's scans_started counter for the conversation

    def backend_call(state, method, path, body=None, content_type="application/json", timeout=30):
        forwarded.append(path)
        if path == "/api/decide":
            fake.decide_bodies = [*getattr(fake, "decide_bodies", []), json.loads(body)]
        if path.startswith("/api/pending"):
            return 200, {"tools": ["start_scan"]}
        if path.startswith("/api/events"):
            return 200, {"events": [], "busy": fake.started == 0, "scans_started": fake.started}
        return 200, {"ok": True}

    monkeypatch.setattr(mod, "scanner_call", fake)
    monkeypatch.setattr(mod, "backend_call", backend_call)
    monkeypatch.setattr(mod, "_exp_of", lambda token: time.time() + 900)
    state = mod.State(0, 0, None, "http://127.0.0.1:9")
    server = mod.ThreadingHTTPServer(("127.0.0.1", 0), None)
    port = server.server_address[1]
    state.port = port
    server.RequestHandlerClass = mod.make_handler(state)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield mod, state, port, fake, forwarded
    server.shutdown()


def _req(port, method, path, body=None, cookie=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if cookie:
        headers["Cookie"] = f"sg_chatbot={cookie}"
    c.request(method, path, body=data, headers=headers)
    r = c.getresponse()
    raw = r.read()
    jar = r.getheader("Set-Cookie") or ""
    session = jar.split("=", 1)[1].split(";", 1)[0] if jar.startswith("sg_chatbot=") else None
    return r.status, (json.loads(raw) if raw else {}), session


def test_only_mcp_user_or_admin_accounts_get_in(page):
    _mod, _state, port, fake, _fwd = page
    assert _req(port, "GET", "/api/me")[0] == 401
    status, data, _ = _req(port, "POST", "/login/account", {"username": "plain", "password": "right-password"})
    assert status == 403 and "mcp_user" in data["error"]
    assert "/auth/logout" in fake.calls  # the refused account's fresh session is ended at once
    assert _req(port, "POST", "/login/account", {"username": "agent", "password": "wrong"})[0] == 401
    status, _data, cookie = _req(port, "POST", "/login/account", {"username": "agent", "password": "right-password"})
    assert status == 200 and cookie
    status, me, _ = _req(port, "GET", "/api/me", cookie=cookie)
    assert me == {"kind": "account", "user": "agent", "roles": ["mcp_user"], "admin": False}


def test_daily_message_and_scan_allowances(page):
    _mod, _state, port, fake, forwarded = page
    *_, cookie = _req(port, "POST", "/login/account", {"username": "agent", "password": "right-password"})
    assert _req(port, "POST", "/api/send", {"thread_id": "t", "message": "hi"}, cookie)[0] == 200
    status, data, _ = _req(port, "POST", "/api/send", {"thread_id": "t", "message": "again"}, cookie)
    assert status == 429 and "allowance" in data["error"]
    assert forwarded.count("/api/send") == 1  # the second message never reached the chatbot
    approve = {"thread_id": "t", "answers": [{"type": "approve"}]}
    assert _req(port, "POST", "/api/decide", approve, cookie)[0] == 200
    # nothing is charged until the scanner really started the scan
    time.sleep(2.5)
    assert "/api/account/usage/chat-scan" not in fake.calls and fake.left["mcp_scan"] == 1
    fake.started = 1  # the start went through: now the scan is charged
    deadline = time.time() + 8
    while fake.left["mcp_scan"] and time.time() < deadline:
        time.sleep(0.2)
    assert fake.left["mcp_scan"] == 0
    status, data, _ = _req(port, "POST", "/api/decide", approve, cookie)
    assert status == 429 and "MCP scan" in data["error"] and forwarded.count("/api/decide") == 1
    # a rejection costs nothing
    assert _req(port, "POST", "/api/decide", {"thread_id": "t", "answers": [{"type": "reject"}]}, cookie)[0] == 200


def test_admin_switches_are_for_admins(page):
    _mod, _state, port, _fake, _fwd = page
    *_, user = _req(port, "POST", "/login/account", {"username": "agent", "password": "right-password"})
    for path, body in (("/api/allowlist", {"add": "x.example"}), ("/api/llm", {"provider": "groq"}),
                       ("/api/mcp", {"enabled": False})):
        assert _req(port, "POST", path, body, user)[0] == 403
    *_, chief = _req(port, "POST", "/login/account", {"username": "chief", "password": "right-password"})
    assert _req(port, "GET", "/api/me", cookie=chief)[1]["admin"] is True
    assert _req(port, "POST", "/api/llm", {"provider": "groq"}, chief)[0] == 200


def test_mfa_step_and_logout(page):
    _mod, state, port, _fake, _fwd = page
    status, data, cookie = _req(port, "POST", "/login/account", {"username": "mfa", "password": "right-password"})
    assert status == 200 and data["mfa_required"] and cookie is None
    assert "scanner-mfa-token" not in json.dumps(data)  # the page gets a handle, not the scanner's token
    status, data, _ = _req(port, "POST", "/login/mfa", {"pending": data["pending"], "code": "000000"})
    assert status == 401 and data["pending"]  # a wrong code keeps the step open
    status, _, cookie = _req(port, "POST", "/login/mfa", {"pending": data["pending"], "code": "123456"})
    assert status == 200 and cookie
    assert _req(port, "POST", "/logout", {}, cookie)[0] == 204
    assert _req(port, "GET", "/api/me", cookie=cookie)[0] == 401
    assert not state.sessions


def test_operator_link_is_still_an_admin_session(page):
    _mod, state, port, _fake, _fwd = page
    code = state.arm()
    status, _, cookie = _req(port, "POST", "/login", {"code": code})
    assert status == 204 and cookie
    assert _req(port, "GET", "/api/me", cookie=cookie)[1] == {"kind": "operator", "user": "operator",
                                                               "roles": ["admin"], "admin": True}
    assert _req(port, "POST", "/login", {"code": code})[0] == 403  # single use


def test_profile_shows_allowances_and_saves_the_llm_source(page):
    """The person symbol: today's allowances and the LLM source, stored by the scanner with the
    account's own token (held here); no key ever reaches the page."""
    _mod, _state, port, _fake, forwarded = page
    *_, cookie = _req(port, "POST", "/login/account", {"username": "agent", "password": "right-password"})
    status, prof, _ = _req(port, "GET", "/api/profile", cookie=cookie)
    assert status == 200 and prof["user"] == "agent" and prof["llm_source"] == "system"
    assert prof["llm_key"] == {"provider": "groq", "model": "m", "key_hint": "gsk_...abcd", "enabled": False, "set_via": None}
    assert "never" not in json.dumps(prof)
    assert _req(port, "POST", "/api/profile/llm-source", {"source": "everything"}, cookie)[0] == 400
    status, saved, _ = _req(port, "POST", "/api/profile/llm-source", {"source": "own"}, cookie)
    assert status == 200 and saved["llm_source"] == "own"
    assert _req(port, "GET", "/api/profile", cookie=cookie)[1]["llm_source"] == "own"
    assert not [p for p in forwarded if "profile" in p or "llm/source" in p]   # never via the chatbot backend
    assert _req(port, "GET", "/api/profile")[0] == 401   # no session, no profile


def test_profile_llm_key_settings_go_to_the_scanner_marked_mcp(page):
    """My LLM key on the chat page: test, save (set_via mcp) and delete go to the scanner with the
    account's token; the key never comes back to the page."""
    _mod, _state, port, fake, forwarded = page
    *_, cookie = _req(port, "POST", "/login/account", {"username": "agent", "password": "right-password"})
    good = "gsk_" + "g" * 40
    body = {"provider": "groq", "model": "m1", "api_key": good}
    status, res, _ = _req(port, "POST", "/api/profile/llm-key/test", body, cookie)
    assert status == 200 and res["ok"] and res["models"] == ["m1", "m2"] and good not in json.dumps(res)
    status, res, _ = _req(port, "POST", "/api/profile/llm-key", {**body, "api_key": "bad"}, cookie)
    assert status == 200 and res["ok"] is False and res["error"]
    status, res, _ = _req(port, "POST", "/api/profile/llm-key", body, cookie)
    assert status == 200 and res["ok"]
    saved = [b for p, b in fake.key_bodies if p == "/api/account/llm"]
    assert saved[-1]["set_via"] == "mcp" and saved[-1]["enabled"] is True
    assert _req(port, "POST", "/api/profile/llm-key", {"provider": "other", "model": "m", "api_key": good}, cookie)[0] == 400
    assert _req(port, "POST", "/api/profile/llm-source", {"source": "own"}, cookie)[0] == 200
    assert fake.source_via == "mcp"
    status, res, _ = _req(port, "POST", "/api/profile/llm-key/delete", {}, cookie)
    assert status == 200 and res == {"deleted": True}
    assert not [p for p in forwarded if "llm-key" in p]


def test_own_key_chat_scans_carry_delegations_and_skip_the_allowance(page):
    """Source own: approving a start gets one delegation per start from the scanner and sends it with
    the approval (the scanner counts the scan, no limit); the browser cannot set them itself."""
    _mod, _state, port, fake, _forwarded = page
    *_, cookie = _req(port, "POST", "/login/account", {"username": "agent", "password": "right-password"})
    fake.left["mcp_scan"] = 0   # the system allowance is used up today
    approve = {"thread_id": "t", "answers": [{"type": "approve"}], "llm_delegations": ["sgd_" + "x" * 30]}
    status, _data, _ = _req(port, "POST", "/api/decide", approve, cookie)
    assert status == 429                                  # system source: the allowance applies
    fake.source = "own"
    status, _data, _ = _req(port, "POST", "/api/decide", approve, cookie)
    assert status == 200
    sent = fake.decide_bodies[-1]["llm_delegations"]
    assert sent == ["sgd_" + "t" * 30 + "0"]               # minted by the scanner, the browser's value dropped
    time.sleep(1)
    assert "/api/account/usage/chat-scan" not in fake.calls   # counted by the scanner when it starts the scan


def test_sign_up_asks_the_scanner_for_a_pending_account_marked_mcp(page):
    _mod, _state, port, fake, _fwd = page
    status, info, _ = _req(port, "GET", "/signup/info")  # public: no session cookie needed
    assert status == 200 and info == {"accounts": True, "signup": True, "password_min_length": 14, "reachable": True}
    fake.signup_on = False
    assert _req(port, "GET", "/signup/info")[1]["signup"] is False
    status, data, cookie = _req(port, "POST", "/signup/account",
                                {"username": "newbie", "password": "a-long-password-1", "email": "n@example.org"})
    assert status == 201 and data["status"] == "pending" and "mcp_user" in data["message"]
    assert cookie is None  # asking for an account never signs anyone in
    assert fake.signups[-1] == {"username": "newbie", "password": "a-long-password-1",
                                "email": "n@example.org", "via": "mcp"}
    assert "a-long-password-1" not in json.dumps(data)
    status, data, _ = _req(port, "POST", "/signup/account", {"username": "agent", "password": "x" * 20})
    assert status == 409 and "taken" in data["error"]


def test_sign_up_refuses_other_origins(page):
    _mod, _state, port, fake, _fwd = page
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("POST", "/signup/account", body=b'{"username": "x", "password": "y"}',
              headers={"Host": f"127.0.0.1:{port}", "Origin": "http://evil.example",
                       "Content-Type": "application/json"})
    assert c.getresponse().status == 403
    assert not getattr(fake, "signups", [])


def test_browser_gets_the_404_and_403_pages_and_fetch_keeps_json(page):
    """A browser opening a missing page or a report without a session gets the console's static
    404 / 403 page (same status, page CSP); the page's own fetch calls keep their JSON errors."""
    _mod, _state, port, _fake, _fwd = page

    def get(path, mode):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("GET", path, headers={"Host": f"127.0.0.1:{port}", "Sec-Fetch-Mode": mode, "Accept": "text/html"})
        r = c.getresponse()
        return r.status, r.getheader("Content-Type"), r.getheader("Content-Security-Policy"), r.read().decode()

    status, ctype, csp, body = get("/reports/abc/report.html", "navigate")
    assert status == 401 and ctype.startswith("text/html") and "No access" in body and "script-src 'self'" in csp
    assert "Back to the chat" in body and "abc" not in body
    assert get("/api/me", "navigate")[1].startswith("application/json")
    assert get("/reports/abc/report.html", "cors")[1].startswith("application/json")
    assert get("/ui/error.css", "no-cors")[0] == 200


def test_page_asset_links_carry_the_file_version():
    """Like the console: a changed favicon / app.js gets a new ?v= URL, so browsers never keep the old one."""
    import hashlib

    mod = _serve_ui()
    page = mod.versioned_html(mod.FILES["/"][0].read_bytes()).decode()
    want = hashlib.sha256(mod.FAVICON.read_bytes()).hexdigest()[:12]
    assert f'"/favicon.png?v={want}"' in page
    for url in ("/app.js", "/app.css", "/theme.js", "/about/photo.jpg"):
        assert f'"{url}?v=' in page and f'"{url}"' not in page, url
    error = mod.versioned_html(mod.ERROR_PAGES[404].read_bytes()).decode()
    assert f'"/ui/favicon.png?v={want}"' in error and '"/ui/error.css?v=' in error
