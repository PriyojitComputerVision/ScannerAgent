"""Sign-in pause: the detected way in (window / user name + password / session or JWT), the operator's typed
password filled into the site's own form, the timeout that nobody chose, and the window's browser + countdown."""
from __future__ import annotations

import httpx
import pytest
from pydantic import ValidationError

from pentest_agent import graph
from pentest_agent.schemas import HumanAuthResponse
from pentest_agent.tools import auth_detect, auth_flow, browser_signin
from scopeguard import flag_levels

LOGIN = "https://app.example.com/login"
TARGET = "https://app.example.com/"
FORM = ('<form method="post" action="/login"><input type="hidden" name="csrf" value="t1">'
        '<input type="email" name="email"><input type="password" name="pass"></form>')
MFA_PAGE = '<form method="post" action="/mfa"><input name="otp" autocomplete="one-time-code"></form>'


# ----------------------------------------------------------------------------- which view opens first
def test_the_window_opens_first_when_it_opened():
    views = auth_flow.answer_views({"kind": "sso", "login_url": LOGIN, "methods": ["SSO"]}, browser_opened=True)
    assert views["default"] == "browser" and views["offered"] == ["browser", "token"]


def test_a_password_form_opens_the_password_view_without_a_window():
    views = auth_flow.answer_views({"kind": "session", "login_url": LOGIN, "methods": ["password"]})
    assert views["default"] == "password" and views["offered"] == ["password", "token"]


def test_an_api_that_asks_for_a_bearer_token_opens_the_token_view():
    views = auth_flow.answer_views({"kind": "sso", "login_url": LOGIN, "methods": ["password", "SSO"]},
                                   browser_opened=True, bearer_api=True)
    assert views["default"] == "token" and views["offered"] == ["browser", "password", "token"]
    assert views["why"].count("bearer")


def test_mfa_offers_only_the_code_and_no_login_page_offers_only_the_token():
    assert auth_flow.answer_views({"kind": "mfa", "login_url": LOGIN})["offered"] == ["mfa"]
    assert auth_flow.answer_views({"kind": "sso", "methods": ["password"]})["offered"] == ["token"]


def test_recon_signals_for_the_views():
    class R:
        status_code, headers = 401, {"www-authenticate": 'Bearer realm="api"'}
    assert auth_detect.asks_for_bearer(R())
    R.headers = {"www-authenticate": "Basic"}
    assert not auth_detect.asks_for_bearer(R())
    assert auth_detect.login_field_names(FORM) == ("email", "pass")
    assert auth_detect.login_field_names("<p>no form</p>") is None


def test_mcp_and_a2a_are_never_offered_the_password_view():
    from pentest_agent.scan_service import sign_in_view

    view = sign_in_view({"kind": "session", "login_url": LOGIN, "methods": ["password"]}, "mcp", 300)
    assert "password" not in view["views"]["offered"] and view["views"]["default"] == "token"


# ----------------------------------------------------------------------------- the answer
def test_password_answers_are_strict():
    assert HumanAuthResponse(action="password", username="me@example.com", password="pw").password == "pw"
    for bad in ({"username": "me", "password": ""}, {"username": "me\r\nX-Evil: 1", "password": "pw"},
                {"username": "", "password": "pw"}):
        with pytest.raises(ValidationError):
            HumanAuthResponse(action="password", **bad)
    with pytest.raises(ValidationError):  # a timeout is only ever a skip
        HumanAuthResponse(action="session", cookie="sid=abcdefgh", skip_reason="timeout")


def _site(monkeypatch, after_post: str, status: int = 200, cookie: str = "sid=signed-in"):
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "GET" and request.url.path == "/login":
            return httpx.Response(200, text=FORM, headers={"content-type": "text/html"})
        if request.method == "POST" and request.url.path == "/login":
            return httpx.Response(status, text=after_post, headers={"content-type": "text/html", "set-cookie": cookie})
        return httpx.Response(404)

    def client(**kw):
        kw.pop("timeout", None)
        return httpx.Client(transport=httpx.MockTransport(handler), **kw)

    monkeypatch.setattr(auth_flow, "rate_limited_client", client)
    return seen


def _typed(monkeypatch, after_post, **kw):
    seen = _site(monkeypatch, after_post, **kw)
    answer = {"action": "password", "username": "me@example.com", "password": "s3cret-pass"}
    update = auth_flow.resolve_challenge({"kind": "session", "status": "pending", "login_url": LOGIN,
                                          "methods": ["password"]}, {}, answer, TARGET, ["app.example.com"])
    return update, seen


def test_a_typed_password_signs_in_through_the_sites_own_form(monkeypatch):
    update, seen = _typed(monkeypatch, "<p>Welcome back</p>")
    assert update["auth_challenge"]["status"] == "signed_in" and update["auth_challenge"]["method"] == "password"
    assert update["auth_performed"] is True and update["auth_session_cookies"] == {"sid": "signed-in"}
    body = seen[-1].content.decode()
    assert body.count("email=me%40example.com") and body.count("pass=s3cret-pass") and body.count("csrf=t1")
    assert not str(update).count("s3cret-pass")  # the password goes to the form only, never into the state


def test_a_wrong_password_is_marked_failed_and_never_echoed(monkeypatch):
    update, _ = _typed(monkeypatch, FORM)
    assert update["auth_challenge"]["status"] == "failed" and not update.get("auth_performed")
    flags = " ".join(update["red_flags"])
    assert flags.count("did not go through") and not flags.count("s3cret-pass")


def test_a_typed_password_that_leads_to_mfa_pauses_again(monkeypatch):
    update, _ = _typed(monkeypatch, MFA_PAGE)
    assert update["auth_challenge"]["kind"] == "mfa" and update["auth_challenge"]["status"] == "pending"
    assert update["auth_pending"]["form"]["field"] == "otp" and update["phase"] == "auth_needs_human"


def test_the_graph_pauses_again_for_the_code(monkeypatch):
    mfa = {"auth_challenge": {"kind": "mfa", "status": "pending", "login_url": LOGIN}, "auth_pending": {}}
    monkeypatch.setattr(graph, "interrupt", lambda request: {"action": "password", "username": "u", "password": "p"})
    monkeypatch.setattr(graph, "resolve_challenge", lambda *a, **k: dict(mfa))
    state = {"auth_challenge": {"kind": "session", "status": "pending", "login_url": LOGIN},
             "target": {"url": TARGET, "authorization_confirmed": True}, "session_id": "s-views",
             "allowed_domains": ["app.example.com"]}
    assert graph.auth_challenge_node(state).goto == "auth_challenge"


# ----------------------------------------------------------------------------- nobody answered
def test_a_timeout_is_a_warning_not_the_skip_note():
    update = auth_flow.resolve_challenge(
        {"kind": "sso", "status": "pending"}, {},
        {"action": "skip", "skip_reason": "timeout", "waited_seconds": 300, "window_open": True},
        TARGET, ["app.example.com"])
    flag = update["red_flags"][0]
    assert flag.startswith("Sign-in timed out:") and flag.count("5:00") and flag.count("window was open")
    assert flag_levels.level(flag) == flag_levels.WARN
    assert update["auth_challenge"]["status"] == "skipped" and update["auth_challenge"]["timed_out"] is True
    result = graph.sign_in_result(update, {}, first_step=False)
    assert result["timed_out"] is True and result["outcome"].count("timed out")
    chosen = auth_flow.resolve_challenge({"kind": "sso"}, {}, {"action": "skip"}, TARGET, [])
    assert flag_levels.level(chosen["red_flags"][0]) == flag_levels.NOTE


# ----------------------------------------------------------------------------- the window
def test_the_countdown_script_holds_only_numbers():
    script = browser_signin.timer_script(120, idle_seconds=30, final_seconds=45)
    assert script.count("IDLE_MS = 30000") and script.count("FINAL_MS = 45000")
    assert script.count("attachShadow({ mode: 'closed' })") and not script.count("innerHTML")
    assert not script.count("fetch(") and not script.count("XMLHttpRequest")


def test_any_browser_playwright_drives_is_tried(monkeypatch, tmp_path):
    monkeypatch.setattr(browser_signin, "find_executable", lambda name: None)
    names = [n for n, _, _ in browser_signin.launch_plan("auto")]
    assert names == ["msedge", "chrome", "chromium", "firefox", "webkit"]
    assert [n for n, _, _ in browser_signin.launch_plan("firefox")][:2] == ["firefox", "msedge"]
    exe = tmp_path / "my-browser.exe"
    exe.write_text("x")
    first = browser_signin.launch_plan(str(exe))[0]
    assert first == ("my-browser.exe", "chromium", {"executable_path": str(exe)})
    monkeypatch.setattr(browser_signin, "find_executable", lambda name: f"/opt/{name}" if name == "brave" else None)
    plan = browser_signin.launch_plan("brave")
    assert plan[0] == ("brave", "chromium", {"executable_path": "/opt/brave"})
    assert [n for n, _, _ in browser_signin.launch_plan("no-such-browser")] == [n for n, _, _ in
                                                                                 browser_signin.launch_plan("auto")]


# ----------------------------------------------------------------------------- a page that turns you away
class _Page:
    def __init__(self, url, html="<p>hi</p>"):
        self.url, self.html = url, html

    def is_closed(self):
        return False

    def wait_for_timeout(self, ms):
        return None

    def content(self):
        return self.html

    def evaluate(self, script):
        return []


class _Context:
    def __init__(self, page, cookies):
        self.pages, self._cookies = [page], cookies

    def cookies(self):
        return [{"name": k, "value": v, "domain": "app.example.com"} for k, v in self._cookies.items()]


def test_a_page_that_answers_403_in_the_window_is_not_signed_in(monkeypatch):
    import time

    monkeypatch.setattr(browser_signin, "POLL_SECONDS", 0)
    members = "https://app.example.com/members"  # any page the account may not open
    context = _Context(_Page(members), {"sid": "new"})
    hosts = browser_signin._site_hosts(TARGET)
    deadline = time.monotonic() + 0.2
    result = browser_signin._wait_signed_in(context, hosts, "/login", deadline, None, "msedge",
                                            ({}, set()), {members: 403})
    assert not result.ok and result.timed_out and result.detail.count("/members answered HTTP 403 in the window")
    # the same page answering 200: signed in
    result = browser_signin._wait_signed_in(context, hosts, "/login", time.monotonic() + 5, None, "msedge",
                                            ({}, set()), {members: 200})
    assert result.ok and result.cookies == {"sid": "new"}


# ----------------------------------------------------------------------------- the window's popup
def test_the_timer_never_covers_the_page_and_offers_three_options():
    """Countdown = a small bottom pill that fades near the pointer (clicks pass through); the popup is
    docked in a bottom corner (movable), never centred; three options, one selected, applied by itself."""
    script = browser_signin.timer_script(120, key="ab" * 16, binding="__sgdeadbeef", choice_seconds=20)
    assert not script.count("translate(-50%") and not script.count("top: '50%") and script.count("bottom: '12px'")
    assert script.count("'pointer-events': 'none'") >= 2 and script.count("opacity', close ? '0.12'")
    assert script.count("'Move'") and script.count("role', 'radiogroup'")
    assert script.count("keep: '") == 1 and script.count("skip: '") == 1
    assert script.count("in the ScopeGuard console instead") == 1  # the console option, worded per entry point
    assert script.count("CHOICE_MS = 20000") and script.count("Continues with the selected option in ")
    assert script.count("send(KEY, selected)") and script.count("delete window[BIND]")
    with pytest.raises(ValueError):
        browser_signin.timer_script(120, key="'); alert(1); ('")
    with pytest.raises(ValueError):
        browser_signin.timer_script(120, binding="x; alert(1)")


class _BindingContext:
    def __init__(self):
        self.bound = {}

    def expose_binding(self, name, fn):
        self.bound[name] = fn


def test_only_the_timer_can_pass_a_choice_back():
    ctx, picked = _BindingContext(), {}
    name = browser_signin._choice_binding(ctx, "k" * 32, picked)
    on_choice = ctx.bound[name]
    on_choice(None, "wrong-key", "skip")              # the site's own script, guessing
    on_choice(None, "k" * 32, "drop_database")        # not one of the choices
    assert picked == {}
    on_choice(None, "k" * 32, "skip")
    on_choice(None, "k" * 32, "console")              # the first answer stays
    assert picked == {"choice": "skip"} and name.startswith("__sg")


def test_a_choice_in_the_window_ends_the_wait(monkeypatch):
    import time

    monkeypatch.setattr(browser_signin, "POLL_SECONDS", 0)
    context = _Context(_Page("https://app.example.com/login"), {})
    hosts = browser_signin._site_hosts(TARGET)
    for chosen in ("skip", "console"):
        result = browser_signin._wait_signed_in(context, hosts, "/login", time.monotonic() + 5, None, "msedge",
                                                ({}, set()), {}, {"choice": chosen})
        assert not result.ok and not result.timed_out and result.choice == chosen
        assert result.detail == browser_signin.CHOICE_DETAIL[chosen]


def test_the_popup_names_where_to_hand_over():
    """Console scans point at the console; MCP / A2A scans (no console) point at the agent."""
    console = browser_signin.timer_script(120, key="ab", binding="__sg1")
    agent = browser_signin.timer_script(120, key="ab", binding="__sg1", handover="agent")
    assert console.count("0 === 1") == 1 and agent.count("1 === 1") == 1
    with pytest.raises(ValueError):
        browser_signin.timer_script(120, handover="elsewhere")


def test_a_hand_over_chosen_over_mcp_names_the_agent(monkeypatch):
    import time
    from types import SimpleNamespace

    picked = {"choice": "console"}
    for place, word in (("console", "console"), ("agent", "agent (MCP / A2A)")):
        result = browser_signin._wait_signed_in(SimpleNamespace(pages=[]), {"app.example.com"}, "/login", time.monotonic() + 5,
                                                None, "msedge", ({}, set()), None, picked, place)
        assert result.choice == "console" and result.detail.count(word) == 1
