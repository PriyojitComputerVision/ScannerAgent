"""Browser console (pentest_agent/web_ui.py): static files, demo login, JSON routes, origin check."""
from __future__ import annotations

import json
import re
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from pentest_agent import api_auth, main, web_ui, websocket_server
from pentest_agent.config import settings
from pentest_agent.websocket_server import app


@pytest.fixture
def auth_on(tmp_path, monkeypatch):
    keys = tmp_path / "keys"
    for name, value in {
        "auth_enabled": True,
        "jwt_private_key_path": str(keys / "jwt_private.pem"),
        "jwt_public_key_path": str(keys / "jwt_public.pem"),
        "auth_clients_file": str(keys / "clients.json"),
        "reports_dir": str(tmp_path / "reports"),
    }.items():
        monkeypatch.setattr(settings, name, value)
    api_auth.generate_keypair()
    report = tmp_path / "reports" / "r1"
    report.mkdir(parents=True)
    (report / "report.html").write_text("<p>report</p>", encoding="utf-8")
    (report / "owner.json").write_text('{"v": 1, "sub": "alice"}', encoding="utf-8")  # bearer()'s subject
    (report / "report.json").write_text(json.dumps({
        "target_url": "http://127.0.0.1:9/", "profile": "standard", "pages_crawled": 3,
        "findings": [{"severity": "high"}, {"severity": "low"}, {"severity": "low"}, {"severity": "bogus"}],
    }), encoding="utf-8")
    yield tmp_path
    web_ui.disarm_demo_login()


def bearer(roles=("scanner",), sub="alice") -> dict:
    return {"Authorization": f"Bearer {api_auth.issue_tokens(sub, list(roles)).access_token}"}


# ----------------------------------------------------------------- static files
@pytest.mark.parametrize("path, media", [
    ("/", "text/html"), ("/ui/app.css", "text/css"), ("/ui/app.js", "text/javascript"),
    ("/ui/favicon.png", "image/png"), ("/favicon.ico", "image/png"),
])
def test_ui_files_are_public_with_strict_headers(auth_on, path, media):
    r = TestClient(app).get(path)
    assert r.status_code == 200 and r.headers["content-type"].startswith(media)
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp
    assert "connect-src 'self' ws://testserver wss://testserver" in csp
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "no-referrer"


@pytest.mark.parametrize("path", ["/ui/", "/ui/index.html", "/ui/../pyproject.toml", "/ui/favicon/favicon.png",
                                  "/ui/%2e%2e/web_ui.py", "/webui/app.js"])
def test_only_whitelisted_files_are_served(path):
    assert TestClient(app).get(path).status_code == 404


def test_hostile_host_header_is_not_reflected_into_csp():
    r = TestClient(app).get("/", headers={"host": "evil.example; script-src *"})
    assert "evil" not in r.headers["content-security-policy"]


ABOUT_LINK_HOSTS = {"github.com", "pypi.org", "priyojit-chakraborty-ai-engineer.onrender.com"}


def test_ui_has_no_inline_code_and_no_html_sinks():
    html = (web_ui.UI_DIR / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)", html), "inline <script> breaks the CSP"
    assert not re.search(r"\sstyle=|\son[a-z]+=", html), "inline style/handler attributes break the CSP"
    assert not re.search(r"""\ssrc=["']?(?:https?:)?//""", html), "no third-party resources"
    assert not re.search(r"""<link\b[^>]*href=["']?(?:https?:)?//""", html), "no third-party resources"
    # Plain links (About page) load nothing into the page: only to known hosts, in a new tab, no referrer.
    for tag in re.findall(r"<a\b[^>]*>", html):
        found = re.search(r"""href=["']?((?:https?:)?//[^"' >]+)""", tag)
        if not found:
            continue
        assert found.group(1).startswith("https://"), tag
        assert urlsplit(found.group(1)).hostname in ABOUT_LINK_HOSTS, tag
        assert 'rel="noopener noreferrer"' in tag and 'target="_blank"' in tag, tag
    js = (web_ui.UI_DIR / "app.js").read_text(encoding="utf-8")
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in js, f"{sink} must not be used: render untrusted text with textContent"
    assert "access_token=" not in js, "tokens must never be put in URLs"


@pytest.mark.repo_files  # chatbots/ is not in the Docker image
def test_dark_and_light_theme_switch_on_both_pages():
    """theme.js: one script for the console and the chat page (identical copies), loaded in <head>
    without defer (the theme applies before the first paint), served from the whitelists, a switch
    button on each page and its sign-in screen, a light palette in each stylesheet, no HTML sinks."""
    from pathlib import Path

    chat = Path(web_ui.UI_DIR).parents[2] / "chatbots" / "ui"
    console_js = (web_ui.UI_DIR / "theme.js").read_text(encoding="utf-8")
    assert (chat / "static" / "theme.js").read_text(encoding="utf-8") == console_js
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in console_js
    assert "localStorage" in console_js and "prefers-color-scheme" in console_js
    assert web_ui.UI_FILES["/ui/theme.js"][0] == web_ui.UI_DIR / "theme.js"
    assert '"/theme.js": (STATIC / "theme.js"' in (chat / "serve_ui.py").read_text(encoding="utf-8")
    for html, src in ((web_ui.UI_DIR / "index.html", "/ui/theme.js"), (chat / "static" / "index.html", "/theme.js")):
        text = html.read_text(encoding="utf-8")
        head = text.split("</head>", 1)[0]
        assert re.search(rf'<script src="{re.escape(src)}"></script>', head), html
        assert text.count("data-theme-toggle") == 2, html  # the top bar and the sign-in screen
    for css in (web_ui.UI_DIR / "app.css", chat / "static" / "app.css"):
        text = css.read_text(encoding="utf-8")
        assert ':root[data-theme="light"] {' in text and "color-scheme: light;" in text, css
    with TestClient(app) as client:
        res = client.get("/ui/theme.js")
        assert res.status_code == 200 and res.headers["content-type"].startswith("text/javascript")


def test_asset_links_carry_the_file_version_so_a_new_favicon_shows_at_once(tmp_path, monkeypatch):
    """Browsers keep tab icons in their own cache, keyed by URL: every asset link in a served page
    gets ?v=<SHA-256 of the file>, so a changed favicon (or app.js) has a new URL."""
    import hashlib

    want = hashlib.sha256(web_ui.FAVICON_PATH.read_bytes()).hexdigest()[:12]
    with TestClient(app) as client:
        page = client.get("/").text
        assert page.count(f'"/ui/favicon.png?v={want}"') == 2  # the tab icon and the top-left logo
        for url in ("/ui/app.css", "/ui/app.js", "/ui/theme.js", "/ui/about/photo.jpg"):
            assert re.search(rf'"{re.escape(url)}\?v=[0-9a-f]{{12}}"', page), url
            assert f'"{url}"' not in page
        assert client.get(f"/ui/favicon.png?v={want}").content == web_ui.FAVICON_PATH.read_bytes()
        missing = client.get("/no-such-page", headers={"Sec-Fetch-Mode": "navigate"})
        assert missing.status_code == 404 and f"/ui/favicon.png?v={want}" in missing.text
    # a new file = a new version
    icon = tmp_path / "favicon.png"
    icon.write_bytes(b"one")
    first = web_ui.asset_version(icon)
    icon.write_bytes(b"two!")
    assert web_ui.asset_version(icon) != first


def test_favicon_is_a_png():
    assert web_ui.FAVICON_PATH.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


# ----------------------------------------------------------------- demo login
def test_meta_is_public_and_minimal(auth_on):
    c = TestClient(app)
    meta = c.get("/ui/meta").json()
    assert {k: meta[k] for k in ("auth_enabled", "demo_login")} == {"auth_enabled": True, "demo_login": False}
    assert set(meta) == {"auth_enabled", "demo_login", "accounts"}  # no names, no counts
    assert set(meta["accounts"]) <= {"enabled", "signup", "approval", "password_min_length", "email"}
    web_ui.arm_demo_login(["admin"])
    assert c.get("/ui/meta").json()["demo_login"] is True


def test_demo_code_is_single_use(auth_on):
    c = TestClient(app)
    code = web_ui.arm_demo_login(["scanner"])
    r = c.post("/ui/demo-login", json={"code": code})
    assert r.status_code == 200
    claims = api_auth.verify_token(r.json()["access_token"])
    assert claims["roles"] == ["scanner"] and claims["sub"] == "demo-console"
    assert c.post("/ui/demo-login", json={"code": code}).status_code == 401  # used up


def test_demo_code_rejects_wrong_and_expired(auth_on, monkeypatch):
    c = TestClient(app)
    code = web_ui.arm_demo_login(["admin"])
    assert c.post("/ui/demo-login", json={"code": "x" * 43}).status_code == 401
    assert c.post("/ui/demo-login", json={"code": code, "extra": 1}).status_code == 422
    assert c.post("/ui/demo-login", json={"code": code}).status_code == 200  # a wrong guess does not burn it
    code = web_ui.arm_demo_login(["admin"], ttl=-1)
    assert c.post("/ui/demo-login", json={"code": code}).status_code == 401


def test_demo_login_is_off_without_auth():
    code = web_ui.arm_demo_login(["admin"])
    try:
        assert TestClient(app).post("/ui/demo-login", json={"code": code}).status_code == 404
    finally:
        web_ui.disarm_demo_login()


# ----------------------------------------------------------------- JSON routes
def test_api_routes_need_a_token(auth_on):
    c = TestClient(app)
    for path in ("/api/info", "/api/reports"):
        assert c.get(path).status_code == 401
    assert c.post("/api/report-cookie").status_code == 401


def test_api_reports_lists_report_summaries(auth_on):
    r = TestClient(app).get("/api/reports", headers=bearer(("viewer",)))
    assert r.status_code == 200
    (item,) = r.json()["reports"]
    assert item["name"] == "r1" and item["files"] == ["report.html", "report.json"]
    assert item["severity_counts"] == {"critical": 0, "high": 1, "medium": 0, "low": 2, "info": 0}
    assert item["target_url"] == "http://127.0.0.1:9/" and item["pages_crawled"] == 3
    # another user's reports are not listed
    assert TestClient(app).get("/api/reports", headers=bearer(("scanner",), sub="bob")).json()["reports"] == []


def test_api_info_reports_caller_permissions(auth_on):
    web_ui.set_demo_target("http://127.0.0.1:5555")
    try:
        info = TestClient(app).get("/api/info", headers=bearer(("scanner",))).json()
    finally:
        web_ui.set_demo_target(None)
    assert info["subject"] == "alice" and info["roles"] == ["scanner"]
    assert "scan:run" in info["permissions"] and "scan:aggressive" not in info["permissions"]
    assert info["demo_target"] == "http://127.0.0.1:5555"
    assert "groq_api_key" not in json.dumps(info)


def test_report_cookie_opens_report_views_without_a_token_in_the_url(auth_on):
    c = TestClient(app)
    assert c.get("/reports/r1/").status_code == 401
    r = c.post("/api/report-cookie", headers=bearer(("viewer",)))
    assert r.status_code == 204
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/reports" in cookie
    assert c.get("/reports/r1/").status_code == 200  # cookie only


# ----------------------------------------------------------------- WebSocket origin
@pytest.mark.parametrize("origin, ok", [
    (None, True), ("http://testserver", True), ("https://testserver", True),
    ("http://evil.example", False), ("http://testserver.evil.example", False), ("null", False),
])
def test_cross_origin_error(origin, ok):
    headers = {"host": "testserver", **({"origin": origin} if origin else {})}
    assert (websocket_server.cross_origin_error(SimpleNamespace(headers=headers)) is None) is ok


def test_cross_origin_websocket_is_rejected():
    c = TestClient(app)
    with c.websocket_connect("/ws?session_id=s1", headers={"origin": "http://evil.example"}) as ws:
        msg = json.loads(ws.receive_text())
        assert msg["code"] == 403 and "cross-origin" in msg["message"]
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_text()
    assert exc.value.code == websocket_server.WS_FORBIDDEN_CLOSE_CODE


# ----------------------------------------------------------------- launcher
def test_pentest_agent_starts_the_console(monkeypatch):
    calls = []
    monkeypatch.setattr("pentest_agent.demo.launch", lambda **kw: calls.append(kw) or 0)
    assert main.run([]) == 0
    assert calls[-1] == {"host": settings.ws_host, "port": settings.ws_port,
                         "open_browser": True, "start_target": True}
    main.run(["--no-browser", "--no-target", "--port", "9999"])
    assert calls[-1]["port"] == 9999 and not calls[-1]["open_browser"] and not calls[-1]["start_target"]


def test_live_findings_merge_like_the_report():
    """The console counts one finding per issue + URL, like pentest_agent/dedupe.py: its header
    list must match the report's, and the grade explains its score."""
    from pathlib import Path

    from pentest_agent import dedupe

    js = (Path(web_ui.__file__).parent / "webui" / "app.js").read_text(encoding="utf-8")
    block = js[js.index("const HEADER_KEYS = ["):js.index("];", js.index("const HEADER_KEYS = ["))]
    assert re.findall(r"\['([a-z-]+)'", block) == [key for key, _ in dedupe._HEADER_KEYS]
    assert "missing|absent|no|not set|lacks?" in js and "if (addFinding(f)) addBlip(f);" in js
    assert "Risk score = " in js and "$('grade').title" in js


def test_launcher_opens_the_sign_in_screen_when_user_accounts_are_on(monkeypatch):
    """With accounts the console starts at sign-in / sign-up: no single-use demo code exists at all."""
    from pentest_agent import demo
    from pentest_agent.config import settings

    web_ui.disarm_demo_login()
    monkeypatch.setattr(settings, "auth_enabled", True)
    monkeypatch.setattr(settings, "accounts_enabled", True)
    assert demo.console_url("https://127.0.0.1:8765") == "https://127.0.0.1:8765/"
    assert web_ui._demo is None
    monkeypatch.setattr(settings, "accounts_enabled", False)           # no accounts: the one-time link
    url = demo.console_url("https://127.0.0.1:8765")
    assert url.startswith("https://127.0.0.1:8765/#demo=") and web_ui._demo is not None
    web_ui.disarm_demo_login()


def test_about_page_photo_and_favicon_are_served_without_a_token():
    client = TestClient(app)
    photo = client.get("/ui/about/photo.jpg")
    assert photo.status_code == 200 and photo.headers["content-type"] == "image/jpeg"
    assert photo.content[:3] == b"\xff\xd8\xff"  # a JPEG
    assert client.get("/ui/favicon.png").content[:8] == b"\x89PNG\r\n\x1a\n"
    html = (web_ui.UI_DIR / "index.html").read_text(encoding="utf-8")
    assert html.count('id="about"') == 1 and html.count('id="btn-about"') == 1 and html.count('id="auth-about"') == 1
    assert html.count("https://priyojit-chakraborty-ai-engineer.onrender.com") >= 1


NAV = {"sec-fetch-mode": "navigate", "accept": "text/html"}


def test_browser_gets_readable_404_and_403_pages_and_apis_keep_json(monkeypatch):
    """A browser opening a missing page / a page it may not see gets the static 404 / 403 page (same
    status, strict CSP, no request text in it); fetch calls and API paths keep the JSON answer."""
    client = TestClient(app)
    monkeypatch.setattr(settings, "auth_enabled", False)
    page = client.get("/reports/no-such-report/report.html", headers=NAV)
    assert page.status_code == 404 and page.headers["content-type"].startswith("text/html")
    assert "Page not found" in page.text and "no-such-report" not in page.text
    assert "script-src 'self'" in page.headers["content-security-policy"] and "<script" not in page.text
    api = client.get("/reports/no-such-report/report.html", headers={"sec-fetch-mode": "cors"})
    assert api.status_code == 404 and api.headers["content-type"].startswith("application/json")
    assert client.get("/api/nothing-here", headers=NAV).headers["content-type"].startswith("application/json")
    monkeypatch.setattr(settings, "auth_enabled", True)
    denied = client.get("/reports/", headers={"accept": "text/html,application/xhtml+xml"})
    assert denied.status_code == 401 and "No access" in denied.text and "www-authenticate" in denied.headers
    assert client.get("/reports/").headers["content-type"].startswith("application/json")
    assert client.get("/ui/error.css").status_code == 200
    for status in (403, 404):
        html = web_ui.ERROR_PAGES[status].read_text(encoding="utf-8")
        assert "<script" not in html and "style=" not in html and html.count('href="/"') == 1
