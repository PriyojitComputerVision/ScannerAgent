"""The chat side of the daily LLM caps: same SQLite counter and schema as the scanner."""
from __future__ import annotations

import json

import pytest

import llm_quota


def test_caps_per_provider(tmp_path):
    db = tmp_path / "calls.sqlite"
    assert [llm_quota.reserve(db, "openrouter", 2) for _ in range(2)] == [1, 0]
    with pytest.raises(llm_quota.QuotaExhausted, match="OPENROUTER_DAILY_MAX_CALLS"):
        llm_quota.reserve(db, "openrouter", 2)
    assert llm_quota.reserve(db, "groq", 100) == 99
    assert llm_quota.used(db, "openrouter") == 2 and llm_quota.used(db, "groq") == 1
    assert llm_quota.reserve(db, "groq", 0) == -1  # 0 = no cap


def test_settings_from_env(tmp_path):
    assert llm_quota.limit_from({}, "groq") == 100 and llm_quota.limit_from({}, "openrouter") == 50
    assert llm_quota.limit_from({"GROQ_DAILY_MAX_CALLS": "7"}, "groq") == 7
    assert llm_quota.path_from({"LLM_CALLS_DB": "x/y.sqlite"}, tmp_path) == (tmp_path / "x" / "y.sqlite").resolve()


def test_request_hook_counts_and_blocks(tmp_path):
    import httpx

    db = tmp_path / "calls.sqlite"
    sent = []
    client, _ = llm_quota.http_clients(db, "groq", 1)
    client._transport = httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(200))
    assert client.get("http://llm.invalid/").status_code == 200
    with pytest.raises(llm_quota.QuotaExhausted):
        client.get("http://llm.invalid/")
    assert len(sent) == 1  # nothing sent past the cap


def test_ui_switch_overrides_the_provider_until_restart():
    import conftest
    import scopeguard_common as sc

    real = sc._PROVIDER_OVERRIDE
    try:
        for provider in ("openrouter", "groq"):
            sc.set_provider_override(provider)
            assert conftest._real_load_settings().llm_provider == provider  # whatever LLM_PROVIDER says
        with pytest.raises(ValueError):
            sc.set_provider_override("other")
    finally:
        sc.set_provider_override(real)


def test_llm_view_shows_both_providers_and_todays_calls(tmp_path):
    import dataclasses

    import scopeguard_common as sc

    s = dataclasses.replace(sc.load_settings(), llm_calls_db=tmp_path / "c.sqlite", groq_daily_max_calls=100,
                            openrouter_daily_max_calls=50, llm_provider="openrouter",
                            openrouter_api_key="sk-or-v1-" + "a" * 40, openrouter_api_keys=[])
    llm_quota.reserve(s.llm_calls_db, "openrouter", 50, llm_quota.key_id(s.openrouter_api_key))
    view = sc.llm_view(s)
    assert view["provider"] == "openrouter" and [p["id"] for p in view["providers"]] == ["groq", "openrouter"]
    assert view["quota"] == {"capped": True, "limit": 50, "used": 1, "remaining": 49,
                             "keys": 1, "setting": "OPENROUTER_DAILY_MAX_CALLS"}
    assert next(p for p in view["providers"] if p["id"] == "groq")["quota"]["remaining"] == 100
    pool = ["sk-or-v1-" + c * 40 for c in "abc"]
    view = sc.llm_view(dataclasses.replace(s, openrouter_api_keys=pool))
    assert view["quota"]["limit"] == 150 and view["quota"]["keys"] == 3 and view["quota"]["used"] == 1


def test_ui_launcher_forwards_the_llm_switch():
    import importlib.util
    import pathlib

    spec = importlib.util.spec_from_file_location("serve_ui", pathlib.Path(__file__).parents[1] / "ui" / "serve_ui.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert "llm" in mod.API_GET and "llm" in mod.API_POST


def test_the_ui_scanner_starts_on_plain_http_and_waits_past_the_sandbox_bring_up(monkeypatch):
    """TLS_MODE=auto/on in the repo .env must not make the private scanner speak https while the
    launcher polls http://127.0.0.1:<port>/healthz (it would never look healthy)."""
    import importlib.util
    import pathlib

    spec = importlib.util.spec_from_file_location("serve_ui", pathlib.Path(__file__).parents[1] / "ui" / "serve_ui.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    seen = {}

    class Proc:
        def poll(self):
            return None

    def popen(cmd, **kw):
        seen["env"] = kw["env"]
        return Proc()

    monkeypatch.setattr(mod.subprocess, "Popen", popen)
    monkeypatch.setattr(mod, "healthy", lambda base: True)
    monkeypatch.setattr(mod, "LOGS", pathlib.Path(__import__("tempfile").mkdtemp()))
    scanner = mod.Scanner(12345, ["demo"], scanner_llm=True)
    scanner.start()
    assert seen["env"]["TLS_MODE"] == "off" and scanner.base.startswith("http://")
    assert mod.SCANNER_START_SECONDS > 180  # K8S_STARTUP_WAIT_SECONDS default


def test_launch_code_travels_in_the_fragment_and_is_swapped_by_a_same_origin_post():
    """The link is /#code=...: the page POSTs the code to /login once and gets an HttpOnly cookie; no
    /start?code= route (a query string lands in logs and history), no token in the browser."""
    import importlib.util
    import pathlib
    import threading
    import urllib.error
    import urllib.request

    spec = importlib.util.spec_from_file_location("serve_ui", pathlib.Path(__file__).parents[1] / "ui" / "serve_ui.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class FakeScanner:
        hosts = ("demo",)

    httpd = mod.ThreadingHTTPServer(("127.0.0.1", 0), None)
    port = httpd.server_address[1]
    state = mod.State(port, 0, FakeScanner(), None)
    httpd.RequestHandlerClass = mod.make_handler(state)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    origin = {"Origin": base, "Content-Type": "application/json"}

    def call(path, data=None, headers=None):
        req = urllib.request.Request(base + path, data=data, headers=headers or {}, method="POST" if data else "GET")
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, dict(r.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers)

    try:
        code = state.arm()
        assert call("/")[0] == 200  # the page holds no data
        status, headers = call(f"/start?code={code}")  # the old query-string route is gone
        assert status in (401, 404) and "Set-Cookie" not in headers
        assert call("/api/allowlist")[0] == 401  # no session, no data
        body = json.dumps({"code": code}).encode()
        assert call("/login", body, {"Origin": "http://evil.example", "Content-Type": "application/json"})[0] == 403
        status, headers = call("/login", body, origin)
        assert status == 204
        cookie = headers["Set-Cookie"]
        assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and code not in cookie
        assert call("/login", body, origin)[0] == 403  # single use
        assert call("/api/allowlist", headers={"Cookie": cookie.split(";")[0]})[0] == 200
        assert call("/login", json.dumps({"code": "nope"}).encode(), origin)[0] == 403
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_ui_is_locked_while_the_scanner_restarts_with_a_new_allowlist():
    """While the scanner restarts after an allowlist change, chat, approvals, uploads and switches are
    refused (503), /api/allowlist says "restarting" (other tabs lock themselves), a second change is
    refused (409); afterwards everything is open again. The page starts locked until the chatbot answers."""
    import importlib.util
    import pathlib
    import threading
    import urllib.error
    import urllib.request

    ui = pathlib.Path(__file__).parents[1] / "ui"
    spec = importlib.util.spec_from_file_location("serve_ui", ui / "serve_ui.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    release, entered = threading.Event(), threading.Event()

    class FakeScanner:
        def __init__(self):
            self.hosts = ["demo"]

        def set_hosts(self, hosts):
            entered.set()
            release.wait(10)
            self.hosts = list(hosts)

    httpd = mod.ThreadingHTTPServer(("127.0.0.1", 0), None)
    port = httpd.server_address[1]
    state = mod.State(port, 0, FakeScanner(), None)
    httpd.RequestHandlerClass = mod.make_handler(state)
    mod.backend_call = lambda st, method, path, body=None, **kw: (200, {"busy": False, "forwarded": path})
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"

    def call(path, payload=None, cookie=None):
        headers = {"Origin": base, "Content-Type": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(base + path, data=data, headers=headers, method="POST" if data else "GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read() or b"{}"), dict(r.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}"), dict(exc.headers)

    try:
        _, _, headers = call("/login", {"code": state.arm()})
        cookie = headers["Set-Cookie"].split(";")[0]
        assert call("/api/allowlist", cookie=cookie)[1]["restarting"] is False
        assert call("/api/send", {"thread_id": "t", "message": "hi"}, cookie)[0] == 200
        result = {}
        worker = threading.Thread(target=lambda: result.update(r=call("/api/allowlist", {"add": "site.example"}, cookie)))
        worker.start()
        assert entered.wait(5)
        assert call("/api/allowlist", cookie=cookie)[1]["restarting"] is True
        for path, payload in (("/api/send", {"thread_id": "t", "message": "hi"}), ("/api/decide", {"answers": []}),
                              ("/api/llm", {"provider": "groq"})):
            status, body, _ = call(path, payload, cookie)
            assert status == 503 and body["restarting"] is True, path
        assert call("/api/allowlist", {"add": "other.example"}, cookie)[0] == 409
        release.set()
        worker.join(10)
        assert result["r"][0] == 200 and result["r"][1]["hosts"] == ["demo", "site.example"]
        assert result["r"][1]["restarting"] is False
        assert call("/api/send", {"thread_id": "t", "message": "hi"}, cookie)[0] == 200
    finally:
        release.set()
        httpd.shutdown()
        httpd.server_close()

    page = (ui / "static" / "app.js").read_text(encoding="utf-8")
    assert "setReady('starting');" in page and "setReady('restarting');" in page and "setReady(null);" in page
    assert "notReady !== null" in page  # Send stays off while locked
    assert 'id="lock-note"' in (ui / "static" / "index.html").read_text(encoding="utf-8")


def test_a_new_api_key_starts_the_daily_count_again(tmp_path):
    db = tmp_path / "calls.sqlite"
    old, new = llm_quota.key_id("sk-or-" + "a" * 40), llm_quota.key_id("sk-or-" + "b" * 40)
    llm_quota.reserve(db, "openrouter", 1, old)
    with pytest.raises(llm_quota.QuotaExhausted):
        llm_quota.reserve(db, "openrouter", 1, old)
    assert llm_quota.reserve(db, "openrouter", 1, new) == 0      # the new key has its own day
    with pytest.raises(llm_quota.QuotaExhausted):
        llm_quota.reserve(db, "openrouter", 1, new)
    assert llm_quota.used(db, "openrouter", old) == 1 and llm_quota.used(db, "openrouter", new) == 1
    assert llm_quota.used(db, "openrouter", llm_quota.key_id("sk-or-" + "c" * 40)) == 0


def test_daily_cap_notice_names_the_provider_and_waits_until_midnight(monkeypatch):
    import scopeguard_common as sc

    monkeypatch.setattr(sc, "load_settings", lambda: type("S", (), {"provider_name": "OpenRouter"})())
    info = sc.describe_error(llm_quota.QuotaExhausted("OpenRouter daily cap reached: 50/50"))
    assert info["provider"] == "OpenRouter" and info["limit"] == "daily_cap"
    assert 0 < info["retry_after_seconds"] <= 86400 and "Groq" not in info["text"]


def test_counter_store_comes_from_the_main_env_and_falls_back_to_sqlite(tmp_path, monkeypatch):
    import contextlib

    import psycopg

    assert llm_quota.backend_from({}) == "auto" and llm_quota.backend_from({"LLM_CALLS_BACKEND": "nope"}) == "auto"
    assert llm_quota.postgres_url_from({"CHECKPOINT_POSTGRES_URL": "postgresql://a/b"}) == "postgresql://a/b"
    assert llm_quota.postgres_url_from({"ACCOUNTS_POSTGRES_URL": "postgresql://c/d",
                                        "CHECKPOINT_POSTGRES_URL": "postgresql://a/b"}) == "postgresql://c/d"
    monkeypatch.setattr(llm_quota, "_down_until", 0.0)
    llm_quota.configure("auto", "postgresql://u@db.invalid/x")
    try:
        assert llm_quota.backend() == "postgres"

        @contextlib.contextmanager
        def down(write):
            raise psycopg.OperationalError("connection refused")
            yield  # pragma: no cover

        monkeypatch.setattr(llm_quota, "_pg", down)
        db = tmp_path / "c.sqlite"
        assert llm_quota.reserve(db, "groq", 5, "k1") == 4                  # counted in SQLite instead
        assert llm_quota.backend() == "sqlite" and llm_quota.used(db, "groq", "k1") == 1
        llm_quota.configure("postgres", "postgresql://u@db.invalid/x")
        with pytest.raises(llm_quota.CounterUnavailable):
            llm_quota.reserve(db, "groq", 5, "k1")
    finally:
        llm_quota.configure("sqlite", "")


def test_settings_read_the_counter_store_only_from_the_main_env():
    import scopeguard_common as sc

    sc.load_settings()
    assert llm_quota.backend() == "sqlite"          # conftest: LLM_CALLS_BACKEND=sqlite in the environment


def test_delegations_are_held_per_conversation_and_taken_once():
    import scopeguard_common as sc

    sc.reset_tenancy()
    good = "sgd_" + "a" * 40
    sc.hold_delegations("t1", [good, "not-a-token", 7])
    assert sc.take_delegation("t2") is None
    assert sc.take_delegation("t1") == good and sc.take_delegation("t1") is None
    sc.hold_delegations("t1", None)
    assert sc.take_delegation("t1") is None
