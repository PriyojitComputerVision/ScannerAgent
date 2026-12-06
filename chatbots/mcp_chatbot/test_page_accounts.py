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
        user = (token or "").split("|")[-1]
        if path == "/api/account":
            return 200, {"roles": self.accounts.get(user, []), "account": {"username": user},
                         "quota": {"mcp_scan": {"limit": 1, "left": self.left["mcp_scan"]}}}
        kind = {"/api/account/usage/mcp-message": "mcp_message", "/api/account/usage/chat-scan": "mcp_scan"}.get(path)
        if kind:
            if self.left[kind] <= 0:
                return 429, {"detail": f"your daily allowance of 1 {kind} is used up"}
            self.left[kind] -= 1
            return 200, {"left": self.left[kind]}
        return 404, {}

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
