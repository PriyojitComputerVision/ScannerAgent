"""User accounts: sign-up, login, lockout, TOTP MFA, quotas, personal LLM keys, Neon Auth, admin panel."""
from __future__ import annotations

import base64
import json
import time

import jwt as pyjwt
import pytest
from fastapi.testclient import TestClient

from pentest_agent import (
    account_routes,
    accounts,
    api_auth,
    llm,
    neon_auth,
    pg_lockdown,
    rbac,
    totp,
    websocket_server,
)
from pentest_agent.config import USER_LLM, settings

GOOD = "correct-horse-battery-staple"


@pytest.fixture(autouse=True)
def _fast_scrypt(monkeypatch):
    monkeypatch.setattr(accounts, "SCRYPT_N", 2 ** 10)  # the hash stores N, so verification still works
    accounts._DUMMY_HASH.clear()


@pytest.fixture
def auth_on(tmp_path, monkeypatch):
    keys = tmp_path / "keys"
    for name, value in {"auth_enabled": True, "jwt_private_key_path": str(keys / "jwt_private.pem"),
                        "jwt_public_key_path": str(keys / "jwt_public.pem"),
                        "auth_clients_file": str(keys / "clients.json"), "auth_client_secret": ""}.items():
        monkeypatch.setattr(settings, name, value)
    api_auth.generate_keypair()
    api_auth.revoked_refresh_tokens.clear()
    yield tmp_path
    api_auth.revoked_refresh_tokens.clear()


def _admin(name="boss"):
    return accounts.create_user(name, GOOD + "!a", ["admin"], actor="test")


def _bearer(sub, roles):
    return {"Authorization": f"Bearer {api_auth.issue_tokens(sub, roles).access_token}"}


# --------------------------------------------------------------------------- store
def test_password_policy():
    assert accounts.password_problem("short") is not None
    assert "common" in accounts.password_problem("password1234")
    assert "user name" in accounts.password_problem("alice-is-here-123", "alice")
    assert accounts.password_problem("aaaaaaaaaaaaab") is not None  # too few different characters
    assert accounts.password_problem(GOOD, "alice") is None


def test_scrypt_hash_is_salted_and_verifies():
    a, b = accounts.hash_password(GOOD), accounts.hash_password(GOOD)
    assert a != b and a.startswith("scrypt$")
    assert accounts.verify_password(GOOD, a) and not accounts.verify_password(GOOD + "x", a)
    assert not accounts.verify_password(GOOD, "!neon")


def test_signup_waits_for_approval_then_signs_in():
    user = accounts.signup("alice", GOOD)
    assert user["status"] == "pending" and user["roles"] == ["scanner"]
    with pytest.raises(accounts.AccountInactive, match="approve"):
        accounts.login("alice", GOOD)
    _admin()
    accounts.admin_update("alice", "approve", actor="user:boss")
    login = accounts.login("alice", GOOD)
    assert login.username == "alice" and login.roles == ["scanner"] and login.mfa_token is None
    events = [e["event"] for e in accounts.activity(50, "alice")]
    assert {"user.signup", "login.refused", "admin.approve", "login.ok"} <= set(events)


def test_wrong_password_and_unknown_user_look_the_same_then_lock(monkeypatch):
    monkeypatch.setattr(settings, "accounts_lockout_threshold", 3)
    accounts.create_user("bob", GOOD, ["scanner"])
    with pytest.raises(accounts.LoginFailed) as unknown:
        accounts.login("nobody", GOOD)
    for _ in range(2):
        with pytest.raises(accounts.LoginFailed) as wrong:
            accounts.login("bob", "wrong-password-123")
    assert unknown.value.public == wrong.value.public
    with pytest.raises(accounts.AccountLocked):
        accounts.login("bob", "wrong-password-123")
    with pytest.raises(accounts.AccountLocked):  # even the right password while locked
        accounts.login("bob", GOOD)
    accounts.admin_update("bob", "unlock", actor="user:boss")
    assert accounts.login("bob", GOOD).username == "bob"


def test_user_cap_counts_only_non_admins(monkeypatch):
    monkeypatch.setattr(settings, "accounts_max_users", 2)
    accounts.create_user("uu1", GOOD, ["scanner"])
    accounts.create_user("uu2", GOOD, ["viewer"])
    _admin()  # admins never count
    with pytest.raises(accounts.AccountError, match="at most 2"):
        accounts.signup("uu3", GOOD)
    accounts.admin_update("uu2", "disable", actor="user:boss")  # a disabled account frees its place
    assert accounts.signup("uu3", GOOD)["status"] == "pending"


def test_admin_cannot_lock_themselves_out():
    _admin()
    with pytest.raises(accounts.AccountError, match="own account"):
        accounts.admin_update("boss", "disable", actor="user:boss")
    with pytest.raises(accounts.AccountError, match="own account"):
        accounts.delete_user("boss", actor="user:boss")
    with pytest.raises(accounts.AccountError, match="only the owner"):  # another admin cannot demote it
        accounts.admin_update("boss", "set_roles", roles=["scanner"], actor="user:other")
    with pytest.raises(accounts.AccountError, match="last active admin"):  # nor the CLI, while it is the last
        accounts.admin_update("boss", "set_roles", roles=["scanner"], actor="cli")


# --------------------------------------------------------------------------- tokens follow the store
def test_account_token_roles_and_status_come_from_the_store(auth_on):
    accounts.create_user("carol", GOOD, ["scanner"])
    _admin()
    pair = api_auth.issue_tokens("user:carol", ["scanner"])
    assert api_auth.verify_token(pair.access_token)["roles"] == ["scanner"]
    accounts.admin_update("carol", "set_roles", roles=["viewer"], actor="user:boss")
    assert api_auth.verify_token(pair.access_token)["roles"] == ["viewer"]  # at once, same token
    accounts.admin_update("carol", "disable", actor="user:boss")
    with pytest.raises(api_auth.AuthError, match="disabled"):
        api_auth.verify_token(pair.access_token)
    with pytest.raises(api_auth.AuthError):  # refresh tokens too
        api_auth.refresh_tokens(pair.refresh_token)


def test_sign_out_everywhere_revokes_older_tokens(auth_on, monkeypatch):
    accounts.create_user("dave", GOOD, ["scanner"])
    old = api_auth.issue_tokens("user:dave", ["scanner"]).access_token
    accounts.sign_out_everywhere("dave")
    with pytest.raises(api_auth.AuthError, match="signed out"):
        api_auth.verify_token(old)
    monkeypatch.setattr(time, "time", lambda real=time.time: real() + 5)
    fresh = api_auth.issue_tokens("user:dave", ["scanner"]).access_token
    assert api_auth.verify_token(fresh)["sub"] == "user:dave"


# --------------------------------------------------------------------------- MFA
def _code(secret: str, offset: int = 0) -> str:
    return totp.code(secret.replace(" ", ""), at=time.time() + offset * totp.PERIOD)


def test_mfa_setup_login_replay_and_recovery(monkeypatch):
    # A fixed clock in the middle of a TOTP step: on the live clock a step boundary between enabling MFA and the
    # replay check made the "replayed" code belong to the next step, which is correctly accepted (a CI flake).
    now = (time.time() // totp.PERIOD) * totp.PERIOD + totp.PERIOD / 3
    monkeypatch.setattr(time, "time", lambda: now)
    accounts.create_user("erin", GOOD, ["scanner"])
    setup = accounts.mfa_begin("erin")
    assert setup["otpauth_uri"].startswith("otpauth://totp/ScopeGuard:erin?secret=")
    assert setup["qr"] and set("".join(setup["qr"])) <= {"0", "1"}
    with pytest.raises(accounts.AccountError, match="does not match"):
        accounts.mfa_enable("erin", "000000" if _code(setup["secret"]) != "000000" else "111111")
    codes = accounts.mfa_enable("erin", _code(setup["secret"]))
    assert len(codes) == accounts.RECOVERY_CODES
    first = accounts.login("erin", GOOD)
    assert first.mfa_token and first.username == "erin"
    with pytest.raises(accounts.LoginFailed, match="wrong code"):  # the setup code is used up: no replay
        accounts.complete_mfa(first.mfa_token, _code(setup["secret"]))
    done = accounts.complete_mfa(first.mfa_token, _code(setup["secret"], +1))
    assert done.mfa_token is None and done.username == "erin"
    with pytest.raises(accounts.LoginFailed, match="expired"):  # the mfa token is single use
        accounts.complete_mfa(first.mfa_token, _code(setup["secret"], +1))
    second = accounts.login("erin", GOOD)
    assert accounts.complete_mfa(second.mfa_token, codes[0]).username == "erin"
    third = accounts.login("erin", GOOD)
    with pytest.raises(accounts.LoginFailed):  # a recovery code works once
        accounts.complete_mfa(third.mfa_token, codes[0])
    assert accounts.get_user("erin")["recovery_codes_left"] == accounts.RECOVERY_CODES - 1


def test_totp_seed_is_encrypted_at_rest():
    accounts.create_user("fay", GOOD, ["scanner"])
    setup = accounts.mfa_begin("fay")
    accounts.mfa_enable("fay", _code(setup["secret"]))
    raw = accounts.db_path().read_bytes()
    assert setup["secret"].replace(" ", "").encode() not in raw


def test_mfa_token_allows_at_most_five_codes():
    accounts.create_user("gus", GOOD, ["scanner"])
    setup = accounts.mfa_begin("gus")
    accounts.mfa_enable("gus", _code(setup["secret"]))
    pending = accounts.login("gus", GOOD).mfa_token
    for _ in range(accounts.MFA_TOKEN_MAX_TRIES):
        with pytest.raises((accounts.LoginFailed, accounts.AccountLocked)):
            accounts.complete_mfa(pending, "123456" if _code(setup["secret"]) != "123456" else "654321")
    with pytest.raises((accounts.LoginFailed, accounts.AccountLocked)):
        accounts.complete_mfa(pending, _code(setup["secret"], +1))


# --------------------------------------------------------------------------- daily allowances
def test_one_scan_and_one_mcp_message_a_day_admins_unlimited():
    accounts.create_user("hal", GOOD, ["scanner"])
    _admin()
    assert accounts.take_quota("user:hal", "scan")["left"] == 0
    with pytest.raises(accounts.QuotaExceeded, match="00:00 UTC"):
        accounts.take_quota("user:hal", "scan")
    accounts.take_quota("user:hal", "mcp_message")
    with pytest.raises(accounts.QuotaExceeded):
        accounts.take_quota("user:hal", "mcp_message")
    for _ in range(3):
        accounts.take_quota("user:boss", "scan")
    assert accounts.take_quota("demo-console", "scan") is None  # not an account: not counted
    series = accounts.usage_series(7)
    assert {(r["user"], r["kind"], r["count"]) for r in series["rows"]} >= {("hal", "scan", 1), ("boss", "scan", 3)}


# --------------------------------------------------------------------------- personal LLM keys
def _passed(provider, model):
    return {"ok": True, "provider": provider, "model": model, "steps": [{"name": n, "ok": True, "detail": ""}
                                                                      for n in ("key", "model", "call")]}


def test_the_header_shows_the_accounts_own_llm_and_never_the_key(monkeypatch):
    """GET /api/llm "mine": after a user saves their own key, the console's LLM chip names their
    provider and model (key hint only); switching the key off or deleting it falls back again."""
    from pentest_agent import rbac, web_ui

    monkeypatch.setattr(settings, "accounts_enabled", True)
    accounts.create_user("lia", GOOD, ["scanner"])
    me = rbac.Principal(sub="user:lia", roles=["scanner"])
    monkeypatch.setattr(accounts, "llm_access", lambda sub, roles: {"mode": "own", "own_key": True,
                                                                   "server": False, "why": "no key saved"})
    assert web_ui.my_llm(me) == {"uses": "none", "why": "no key saved"}
    key = "sk-or-" + "y" * 40
    accounts.save_llm_key("lia", "openrouter", "some/model:free", key, check=_passed("openrouter", "some/model:free"))
    mine = web_ui.my_llm(me)
    assert mine["uses"] == "own" and mine["provider"] == "openrouter" and mine["model"] == "some/model:free"
    assert key not in repr(mine) and mine["key_hint"].endswith("yyyy")
    accounts.set_llm_key_enabled("lia", False)
    assert web_ui.my_llm(me)["uses"] == "none"
    assert web_ui.my_llm(rbac.Principal(sub="mcp", roles=["admin"])) is None   # built-in clients: the server's


def test_llm_key_is_saved_only_after_a_passing_check():
    accounts.create_user("ivy", GOOD, ["scanner"])
    key = "gsk_" + "x" * 40
    with pytest.raises(accounts.AccountError, match="not checked"):
        accounts.save_llm_key("ivy", "groq", "openai/gpt-oss-20b", key, check={"ok": False})
    with pytest.raises(accounts.AccountError, match="not checked"):  # a check of another model does not count
        accounts.save_llm_key("ivy", "groq", "openai/gpt-oss-20b", key, check=_passed("groq", "other"))
    view = accounts.save_llm_key("ivy", "groq", "openai/gpt-oss-20b", key, check=_passed("groq", "openai/gpt-oss-20b"))
    assert view["key_hint"] == "gsk_...xxxx" and view["enabled"]
    assert key.encode() not in accounts.db_path().read_bytes()  # sealed at rest
    assert accounts.llm_for_subject("user:ivy") == ("groq", "openai/gpt-oss-20b", key)
    accounts.set_llm_key_enabled("ivy", False)
    assert accounts.llm_for_subject("user:ivy") is None


def test_scan_steps_use_the_users_own_key_and_never_the_servers(monkeypatch):
    monkeypatch.setattr(settings, "llm_enabled", True)
    monkeypatch.setattr(settings, "groq_api_key", "gsk_server_key_000000000000")
    accounts.create_user("joe", GOOD, ["scanner"])
    principal = {"sub": "user:joe", "roles": ["scanner"]}
    with llm.scan_context(principal=principal):  # no own key: the server's key is off limits
        assert not llm.llm_available() and "own LLM key" in llm.llm_off_reason()
    key = "sk-or-v1-" + "a" * 40
    accounts.save_llm_key("joe", "openrouter", "vendor/model:free", key, check=_passed("openrouter", "vendor/model:free"))
    with llm.scan_context(principal=principal):
        assert llm.llm_available() and llm.using_own_key()
        assert settings.llm_model == "vendor/model:free" and settings.llm_api_key == key
        assert llm.provider() == "openrouter"
    assert USER_LLM.get() is None and settings.llm_api_key == "gsk_server_key_000000000000"
    with llm.scan_context(principal={"sub": "user:boss", "roles": ["admin"]}):  # admins may use the server's key
        assert llm.llm_available()


def test_own_key_calls_skip_the_server_cap_and_have_their_own_cooldown(monkeypatch):
    reserved = []
    monkeypatch.setattr(llm.llm_quota, "reserve", lambda *a, **k: reserved.append(a) or 5)
    token = USER_LLM.set(("groq", "m", "gsk_user_" + "k" * 30))
    try:
        llm._take_daily_call("groq")
        llm._extend_cooldown(time.monotonic() + 100)
        assert llm.cooldown_remaining() > 50
    finally:
        USER_LLM.reset(token)
    assert reserved == [] and llm.cooldown_remaining() == 0  # the server's key is not paused


def test_own_key_scans_have_no_daily_limit_and_system_keeps_todays_count():
    """LLM source "own" (the account's own Groq / OpenRouter key in use): scans are not limited and
    counted apart; back on "system" the daily allowance is where it was. The chat page's scans run on
    the server's LLM, so they keep the normal allowance."""
    accounts.create_user("kim", GOOD, ["scanner", "mcp_user"])
    assert accounts.llm_source("user:kim") == "system"
    assert accounts.take_quota("user:kim", "scan")["llm_source"] == "system"   # the one system scan today
    with pytest.raises(accounts.QuotaExceeded):
        accounts.take_quota("user:kim", "scan")
    key = "gsk_" + "k" * 40
    accounts.save_llm_key("kim", "groq", "openai/gpt-oss-20b", key, check=_passed("groq", "openai/gpt-oss-20b"))
    assert accounts.llm_source("user:kim") == "own"
    for _ in range(5):
        taken = accounts.take_quota("user:kim", "scan")
        assert taken["llm_source"] == "own" and taken["limit"] == 0
    assert accounts.take_quota("user:kim", "mcp_scan")["llm_source"] == "own"
    view = accounts.quota_view("kim", ["scanner"])
    assert view["own_used"] == {"scan": 5, "mcp_scan": 1} and view["scan"]["used"] == 1
    assert view["llm_source"] == "own"
    accounts.take_quota("user:kim", "mcp_scan", own_key_applies=False)   # chat page: the system allowance
    with pytest.raises(accounts.QuotaExceeded):
        accounts.take_quota("user:kim", "mcp_scan", own_key_applies=False)
    accounts.set_llm_key_enabled("kim", False)   # profile: "System LLM"
    assert accounts.llm_source("user:kim") == "system"
    with pytest.raises(accounts.QuotaExceeded):   # today's system count as it stood
        accounts.take_quota("user:kim", "scan")
    assert key not in repr(accounts.quota_view("kim", ["scanner"]))


def test_llm_key_and_source_record_where_they_were_set():
    """One row per account in sg_llm_keys: provider, model, sealed key, in use (= LLM source "own")
    and set_via scanner | mcp | a2a (where the key or the source was last set)."""
    accounts.create_user("mae", GOOD, ["scanner"])
    key = "gsk_" + "m" * 40
    view = accounts.save_llm_key("mae", "groq", "openai/gpt-oss-20b", key,
                                 check=_passed("groq", "openai/gpt-oss-20b"), set_via="mcp")
    assert view["set_via"] == "mcp"
    assert accounts.set_llm_key_enabled("mae", False, set_via="a2a")["set_via"] == "a2a"
    assert accounts.set_llm_key_enabled("mae", True, set_via="anything")["set_via"] == "scanner"
    with accounts._db() as con:
        assert len(con.execute("SELECT * FROM sg_llm_keys WHERE username = ?", ("mae",)).fetchall()) == 1


def test_scan_policy_tells_an_account_its_llm_source(monkeypatch):
    from pentest_agent import rbac
    from pentest_agent.scan_service import ScanService

    accounts.create_user("ned", GOOD, ["scanner", "mcp_user"])
    me = rbac.Principal(sub="user:ned", roles=["scanner", "mcp_user"])
    mine = ScanService._my_llm(me)
    assert mine["source"] == "system" and mine["daily_scan_allowance"] is True
    key = "gsk_" + "n" * 40
    accounts.save_llm_key("ned", "groq", "openai/gpt-oss-20b", key, check=_passed("groq", "openai/gpt-oss-20b"))
    mine = ScanService._my_llm(me)
    assert mine["source"] == "own" and mine["daily_scan_allowance"] is False and mine["model"] == "openai/gpt-oss-20b"
    assert key not in repr(mine)
    assert ScanService._my_llm(rbac.Principal(sub="mcp", roles=["admin"])) is None


def test_chat_page_scans_run_on_the_accounts_own_key_through_a_delegation():
    """The MCP chat page's scans run as the chatbot: a single-use delegation (issued only while the
    account's source is own) makes the scan count against the account, unlimited, and use its key."""
    import asyncio

    from pentest_agent import llm_delegation, rbac
    from pentest_agent.scan_service import ScanService

    accounts.create_user("oli", GOOD, ["scanner", "mcp_user"])
    key = "gsk_" + "o" * 40
    accounts.save_llm_key("oli", "groq", "openai/gpt-oss-20b", key, check=_passed("groq", "openai/gpt-oss-20b"))
    chatbot = rbac.Principal(sub="mcp-chatbot", roles=["admin"])
    target = type("T", (), {"target_label": "https://demo.invalid/"})()
    tokens = llm_delegation.issue("user:oli", 3)
    assert len(set(tokens)) == 3 and all(llm_delegation.looks_valid(t) for t in tokens)
    service = ScanService.__new__(ScanService)
    for t in tokens:   # three scans, one allowance a day: all on the own key, none refused
        owner, taken = asyncio.run(service._redeem_delegation(t, chatbot, target))
        assert owner == {"sub": "user:oli", "roles": ["scanner", "mcp_user"]} and taken["llm_source"] == "own"
    assert accounts.quota_view("oli", ["scanner"])["own_used"]["mcp_scan"] == 3
    with pytest.raises(accounts.AccountError, match="unknown, used or expired"):   # single use
        asyncio.run(service._redeem_delegation(tokens[0], chatbot, target))
    with pytest.raises(accounts.AccountError, match="only for the MCP chat page"):   # never by an account
        asyncio.run(service._redeem_delegation(llm_delegation.issue("user:oli")[0],
                                               rbac.Principal(sub="user:oli", roles=["scanner"]), target))
    state = {"principal": chatbot.state_dict(), "llm_owner": {"sub": "user:oli", "roles": ["scanner"]}}
    assert llm.context_from_state(state)["principal"]["sub"] == "user:oli"
    with llm.scan_context(**llm.context_from_state({**state, "llm_source": "own"})):
        assert llm.using_own_key() and settings.llm_api_key == key


def test_delegations_expire(monkeypatch):
    from pentest_agent import llm_delegation

    token = llm_delegation.issue("user:x")[0]
    monkeypatch.setattr(llm_delegation.time, "time", lambda: 10**12)
    assert llm_delegation.redeem(token) is None and llm_delegation.redeem("sgd_short") is None


def test_a_scan_keeps_the_llm_source_it_started_with(monkeypatch):
    monkeypatch.setattr(settings, "llm_enabled", True)
    monkeypatch.setattr(settings, "groq_api_key", "gsk_server_key_000000000000")
    monkeypatch.setattr(accounts, "llm_access", lambda sub, roles: {"mode": "server", "own_key": True,
                                                                   "server": True, "why": ""})
    accounts.create_user("lou", GOOD, ["scanner"])
    principal = {"sub": "user:lou", "roles": ["scanner"]}
    key = "sk-or-v1-" + "b" * 40
    accounts.save_llm_key("lou", "openrouter", "vendor/model:free", key, check=_passed("openrouter", "vendor/model:free"))
    accounts.set_llm_key_enabled("lou", False)   # switched to the system LLM after an own-key scan started
    with llm.scan_context(principal=principal, llm_source="own"):
        assert llm.using_own_key() and settings.llm_api_key == key
    accounts.set_llm_key_enabled("lou", True)    # switched to own after a system scan started
    with llm.scan_context(principal=principal, llm_source="system"):
        assert not llm.using_own_key() and settings.llm_api_key == "gsk_server_key_000000000000"
    accounts.delete_llm_key("lou")                # own-key scan, key deleted: no LLM, never the server's
    with llm.scan_context(principal=principal, llm_source="own"):
        assert not llm.llm_available() and "no longer saved" in llm.llm_off_reason()
    assert llm.context_from_state({"llm_source": "own"})["llm_source"] == "own"
    assert llm.context_from_state({"llm_source": "x"})["llm_source"] is None


# --------------------------------------------------------------------------- Neon Auth
def test_neon_jwt_is_verified_with_the_jwks(monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    monkeypatch.setattr(settings, "neon_auth_url", "https://ep-x.neonauth.example.tech/neondb/auth")
    key = Ed25519PrivateKey.generate()

    class _Key:
        def __init__(self):
            self.key = key.public_key()

    class _Jwks:
        def get_signing_key_from_jwt(self, token):
            return _Key()

    neon_auth._jwks.clear()
    neon_auth._jwks[neon_auth._jwks_url()] = _Jwks()
    origin = "https://ep-x.neonauth.example.tech"
    now = int(time.time())
    claims = {"sub": "neon-1", "email": "a@example.com", "emailVerified": True, "iat": now, "exp": now + 600,
              "iss": origin, "aud": origin}
    good = pyjwt.encode(claims, key, algorithm="EdDSA", headers={"kid": "k1"})
    assert neon_auth.verify_jwt(good)["sub"] == "neon-1"
    with pytest.raises(neon_auth.NeonAuthError, match="verify"):
        neon_auth.verify_jwt(pyjwt.encode({**claims, "emailVerified": False}, key, algorithm="EdDSA"))
    with pytest.raises(neon_auth.NeonAuthError):
        neon_auth.verify_jwt(pyjwt.encode({**claims, "aud": "https://evil.example"}, key, algorithm="EdDSA"))
    other = Ed25519PrivateKey.generate()
    with pytest.raises(neon_auth.NeonAuthError):
        neon_auth.verify_jwt(pyjwt.encode(claims, other, algorithm="EdDSA"))
    with pytest.raises(neon_auth.NeonAuthError, match="algorithm"):
        neon_auth.verify_jwt(pyjwt.encode(claims, "x" * 32, algorithm="HS256"))
    neon_auth._jwks.clear()


def test_neon_login_links_one_local_account_without_a_password(monkeypatch):
    told = []
    monkeypatch.setattr(accounts, "_tell_admins", lambda name, **kw: told.append((name, kw)))
    with pytest.raises(accounts.AccountInactive, match="approve"):  # new accounts always wait
        accounts.neon_login("neon-sub-1", "Kim.Lee@example.com")
    assert told and told[0][0] == "kim.lee" and told[0][1]["email"] == "kim.lee@example.com"
    accounts.admin_update("kim.lee", "approve", actor="cli")
    first = accounts.neon_login("neon-sub-1", "Kim.Lee@example.com")
    again = accounts.neon_login("neon-sub-1", "kim.lee@example.com")
    assert first.username == again.username == "kim.lee" and len(told) == 1
    user = accounts.get_user("kim.lee")
    assert user["sign_in"] == "neon" and user["email"] == "kim.lee@example.com"
    with pytest.raises(accounts.LoginFailed):  # no local password exists
        accounts.login("kim.lee", "!neon")
    with pytest.raises(accounts.AccountError, match="Neon Auth"):
        accounts.change_password("kim.lee", "x", GOOD)


# --------------------------------------------------------------------------- Data API lock-down
def test_lockdown_sql_revokes_data_api_roles():
    for tables in (pg_lockdown.ACCOUNT_TABLES, pg_lockdown.CHECKPOINT_TABLES, pg_lockdown.LLM_CALL_TABLES):
        sql = pg_lockdown.lockdown_sql(tables)
        assert "ENABLE ROW LEVEL SECURITY" in sql and "REVOKE ALL ON public.%I FROM %I" in sql
        assert "'authenticated'" in sql and "'anonymous'" in sql
        assert all(sql.count(f"'{t}'") == 1 for t in tables)       # every table is in the fixed list
        assert all(sql.count(f"'{r}'") == 1 for r in pg_lockdown.DATA_API_ROLES)
    with pytest.raises(ValueError):
        pg_lockdown.lockdown_sql(("users; drop table x",))


# --------------------------------------------------------------------------- HTTP routes
def test_signup_from_the_mcp_chat_page_is_marked_mcp(auth_on, monkeypatch):
    told = []
    monkeypatch.setattr(accounts, "_tell_admins", lambda name, **kw: told.append((name, kw["how"])))
    client = TestClient(websocket_server.app)
    r = client.post("/auth/signup", json={"username": "chatty", "password": GOOD, "via": "mcp"})
    assert r.status_code == 201 and r.json()["status"] == "pending"
    assert told == [("chatty", "user name + password (MCP chat page)")]
    assert accounts.activity(5, "chatty")[0]["via"] == "mcp"
    # only the two known entry points: anything else is refused, never stored
    assert client.post("/auth/signup", json={"username": "odd", "password": GOOD, "via": "x"}).status_code == 422


def test_routes_signup_login_mfa_account_and_admin(auth_on):
    client = TestClient(websocket_server.app)
    r = client.post("/auth/signup", json={"username": "lena", "password": GOOD})
    assert r.status_code == 201 and r.json()["status"] == "pending"
    assert client.post("/auth/login", json={"username": "lena", "password": GOOD}).status_code == 403
    _admin()
    admin = _bearer("user:boss", ["admin"])
    users = client.get("/api/admin/users", headers=admin).json()["users"]
    assert [u["username"] for u in users] == ["lena", "boss"] or {u["username"] for u in users} == {"lena", "boss"}
    approved = client.post("/api/admin/users/lena", headers=admin, json={"action": "approve", "roles": ["mcp_user"]})
    assert approved.status_code == 200 and approved.json()["roles"] == ["mcp_user"]
    tokens = client.post("/auth/login", json={"username": "lena", "password": GOOD}).json()
    me = {"Authorization": f"Bearer {tokens['access_token']}"}
    view = client.get("/api/account", headers=me).json()
    assert view["account"]["username"] == "lena" and view["quota"]["scan"]["limit"] == 1
    assert client.get("/api/admin/users", headers=me).status_code == 403  # scanners have no admin panel
    setup = client.post("/api/account/mfa/setup", headers=me).json()
    codes = client.post("/api/account/mfa/enable", headers=me, json={"code": _code(setup["secret"])}).json()
    assert len(codes["recovery_codes"]) == 10
    step = client.post("/auth/login", json={"username": "lena", "password": GOOD}).json()
    assert step["mfa_required"] and "access_token" not in step
    done = client.post("/auth/login/mfa", json={"mfa_token": step["mfa_token"], "code": codes["recovery_codes"][0]})
    assert done.status_code == 200 and done.json()["username"] == "lena"
    api = client.post("/api/account/api-token", headers=me).json()
    assert api["mcp_config"]["mcpServers"]["scopeguard"]["url"].endswith("/mcp")
    assert api_auth.verify_token(api["token"])["sub"] == "user:lena"
    overview = client.get("/api/admin/overview", headers=admin).json()
    assert overview["accounts"]["total"] == 2 and overview["limits"]["daily_scans"] == 1
    events = client.get("/api/admin/activity?user=lena", headers=admin).json()["activity"]
    assert {"user.signup", "admin.approve", "mfa.enabled", "api_token.issued"} <= {e["event"] for e in events}
    assert client.post("/api/admin/settings", headers=admin, json={"signup_role": "admin"}).status_code == 400
    assert client.post("/api/admin/users/lena", headers=admin, json={"action": "disable"}).status_code == 200
    assert client.get("/api/account", headers=me).status_code == 401  # disabled: refused at once


def test_mcp_message_route_counts_the_chat_allowance(auth_on):
    client = TestClient(websocket_server.app)
    accounts.create_user("moe", GOOD, ["mcp_user"])
    me = _bearer("user:moe", ["mcp_user"])
    assert client.post("/api/account/usage/mcp-message", headers=me).json()["left"] == 0
    second = client.post("/api/account/usage/mcp-message", headers=me)
    assert second.status_code == 429 and "MCP chat message" in second.json()["detail"]


def test_login_routes_are_rate_limited_and_json_only(auth_on):
    client = TestClient(websocket_server.app)
    assert client.post("/auth/login", content="username=a&password=b",
                       headers={"Content-Type": "application/x-www-form-urlencoded"}).status_code == 415
    codes = [client.post("/auth/login", json={"username": "x" * 3, "password": "y"}).status_code for _ in range(12)]
    assert codes[-1] == 429 and 401 in codes


def test_llm_test_route_never_returns_the_key(auth_on, monkeypatch):
    from pentest_agent import llm_check

    client = TestClient(websocket_server.app)
    accounts.create_user("nia", GOOD, ["scanner"])
    me = _bearer("user:nia", ["scanner"])
    key = "gsk_" + "s" * 40

    def fake(provider, model, api_key):
        assert api_key == key
        return {**_passed(provider, model), "key_hint": accounts.key_hint(api_key), "models": [model], "warnings": []}

    monkeypatch.setattr(llm_check, "check", fake)
    body = {"provider": "groq", "model": "openai/gpt-oss-20b", "api_key": key}
    r = client.post("/api/account/llm/test", headers=me, json=body)
    assert r.status_code == 200 and key not in r.text
    saved = client.post("/api/account/llm", headers=me, json=body).json()
    assert saved["llm_key"]["model"] == "openai/gpt-oss-20b" and key not in json.dumps(saved)
    again = client.post("/api/account/llm/test", headers=me, json={"provider": "groq", "model": "openai/gpt-oss-20b"})
    assert again.status_code == 200  # the saved key is re-used for a re-check without retyping it


def test_llm_check_scrubs_the_key_from_provider_errors():
    from pentest_agent import llm_check

    class R:
        status_code = 401
        text = ""

        def json(self):
            return {"error": {"message": "Invalid API Key gsk_secret_value_123456"}}

    assert "gsk_secret_value_123456" not in llm_check._error_text(R(), "gsk_secret_value_123456")


def test_admin_permission_is_admin_only():
    assert rbac.Permission.ACCOUNTS_ADMIN in rbac.permissions_for(["admin"])
    assert rbac.Permission.ACCOUNTS_ADMIN not in rbac.permissions_for(["scanner", "viewer"])


def test_key_file_is_created_owner_only_and_reused():
    first = accounts._encryption_key()
    assert accounts._encryption_key() == first and len(first) == 32
    assert base64.b64decode(settings.accounts_key_path().read_bytes()) == first


def test_public_auth_paths_are_exempt_and_rest_is_not():
    assert account_routes.PUBLIC_AUTH_PATHS <= websocket_server._AUTH_EXEMPT
    assert "/api/account" not in websocket_server._AUTH_EXEMPT


# --------------------------------------------------------------------------- approval, notices, MCP role
def test_new_accounts_always_wait_for_approval_and_admins_are_told(monkeypatch):
    told = []
    monkeypatch.setattr(accounts, "_tell_admins", lambda name, **kw: told.append(name))
    monkeypatch.setattr(settings, "accounts_signup_approval", False)  # an old .env cannot switch it off
    user = accounts.signup("newbie", GOOD, email="New.Bie@example.com")
    assert user["status"] == "pending" and user["email"] == "new.bie@example.com" and told == ["newbie"]
    with pytest.raises(accounts.AccountInactive, match="approve"):
        accounts.login("newbie", GOOD)
    with pytest.raises(accounts.AccountError, match="cannot be switched off"):
        accounts.update_signup_settings({"signup_approval": False}, actor="user:boss")
    assert accounts.signup_settings()["signup_approval"] is True
    assert accounts.counts()["pending_names"] == ["newbie"]


def test_pending_token_is_refused_until_approved(auth_on):
    accounts.create_user("waiter", GOOD, ["scanner"], status="pending")
    client = TestClient(websocket_server.app)
    me = _bearer("user:waiter", ["scanner"])
    assert client.get("/api/account", headers=me).status_code == 401
    assert client.get("/api/info", headers=me).status_code == 401
    accounts.admin_update("waiter", "approve", actor="cli")
    assert client.get("/api/account", headers=_bearer("user:waiter", ["scanner"])).status_code == 200


def test_login_by_email_and_unique_emails():
    accounts.create_user("mail-user", GOOD, ["scanner"], email="Mail.User@example.com")
    assert accounts.login("MAIL.USER@example.com", GOOD).username == "mail-user"
    with pytest.raises(accounts.LoginFailed):
        accounts.login("mail.user@example.com", "wrong password here")
    with pytest.raises(accounts.AccountError, match="another account"):
        accounts.create_user("mail-user2", GOOD, ["scanner"], email="mail.user@example.com")
    with pytest.raises(accounts.AccountError, match="user name"):  # Neon cannot take over a local account
        accounts.neon_login("neon-x", "mail.user@example.com")


def test_signup_and_approval_emails(monkeypatch):
    from pentest_agent import notify

    sent = []
    monkeypatch.setattr(notify, "send_email", lambda to, subject, body: sent.append((to, subject, body)))
    monkeypatch.setattr(notify.threading, "Thread", _Inline)
    monkeypatch.setattr(settings, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(settings, "smtp_from", "scopeguard@example.com")
    monkeypatch.setattr(settings, "accounts_notify_emails", "Ops@example.com; bad-address")
    accounts.create_user("chief", GOOD, ["admin"], email="chief@example.com")
    accounts.signup("joiner", GOOD, email="joiner@example.com")
    to, subject, body = sent[0]
    assert to == ["ops@example.com", "chief@example.com"] and "joiner" in subject and GOOD not in body
    accounts.admin_update("joiner", "approve", actor="user:chief", roles=["mcp_user"])
    assert sent[1][0] == ["joiner@example.com"] and "approved" in sent[1][1] and "API token" in sent[1][2]
    events = {e["event"] for e in accounts.activity(50)}
    assert "notify.email_sent" in events


def test_no_email_without_smtp(monkeypatch):
    from pentest_agent import notify

    monkeypatch.setattr(notify, "send_email", lambda *a: pytest.fail("no SMTP configured"))
    assert notify.new_signup("x", how="test", admin_emails=["a@example.com"]) is False


def test_header_injection_is_stripped():
    from pentest_agent import notify

    assert "\n" not in notify._one_line("a\r\nBcc: evil@example.com") and "Bcc" in notify._one_line("a\nBcc")


def test_mcp_and_a2a_need_the_mcp_user_role_for_accounts(auth_on):
    client = TestClient(websocket_server.app)
    accounts.create_user("plain", GOOD, ["scanner"])
    accounts.create_user("agent", GOOD, ["mcp_user"])
    plain = _bearer("user:plain", ["scanner"])
    for path in ("/mcp", "/a2a"):
        assert client.post(path, headers=plain, json={}).status_code == 403
        assert client.post(path, headers=_bearer("user:agent", ["mcp_user"]), json={}).status_code != 403
    refused = client.post("/api/account/api-token", headers=plain)
    assert refused.status_code == 403 and "mcp_user" in refused.json()["detail"]
    assert client.post("/api/account/usage/mcp-message", headers=plain).status_code == 403
    assert client.get("/api/account", headers=plain).json()["access"]["allowed"] is False


def test_cli_users_add_hashes_the_password(monkeypatch, capsys):
    monkeypatch.setenv("SG_TEST_PW", GOOD)
    assert api_auth.main(["users", "add", "clier", "--roles", "admin", "--email", "c@example.com",
                          "--password-env", "SG_TEST_PW"]) == 0
    out = capsys.readouterr().out
    assert "scrypt" in out and GOOD not in out
    with accounts._db() as con:
        stored = con.execute("SELECT password_hash FROM sg_users WHERE username = 'clier'").fetchone()[0]
    assert stored.startswith("scrypt$") and GOOD not in stored
    assert accounts.login("c@example.com", GOOD).roles == ["admin"]
    assert api_auth.main(["users", "approve", "nobody-here"]) == 1


def test_cli_create_admin_asks_for_name_and_password_and_never_prints_it(monkeypatch, capsys):
    """pip / fresh install: pentest-auth users create-admin asks the user name and the password twice."""
    import builtins
    import getpass

    answers = iter(["firstadmin", "first@example.com"])
    monkeypatch.setattr(builtins, "input", lambda prompt="": next(answers))
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": GOOD)
    assert api_auth.main(["users", "create-admin"]) == 0
    out = capsys.readouterr().out
    assert "created admin firstadmin" in out and GOOD not in out
    assert accounts.login("first@example.com", GOOD).roles == ["admin"]
    typed = iter([GOOD, GOOD + "x"])                                   # the two entries differ
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(typed))
    assert api_auth.main(["users", "create-admin", "second"]) == 1
    assert "differ" in capsys.readouterr().err and accounts.get_user("second") is None


def test_first_admin_setup_only_when_no_admin_exists(monkeypatch):
    monkeypatch.setattr(settings, "auth_enabled", True)
    monkeypatch.setattr(settings, "accounts_enabled", True)
    monkeypatch.delenv("SCOPEGUARD_ADMIN_USERNAME", raising=False)
    assert api_auth.first_admin_setup(interactive=False) == "missing"    # no terminal, no variables
    monkeypatch.setenv("SCOPEGUARD_ADMIN_USERNAME", "dockeradmin")
    monkeypatch.setenv("SCOPEGUARD_ADMIN_PASSWORD", GOOD)               # e.g. Docker
    assert api_auth.first_admin_setup(interactive=False) == "created"
    assert accounts.login("dockeradmin", GOOD).roles == ["admin"]
    assert api_auth.first_admin_setup(interactive=False) == "exists"     # never a second one
    monkeypatch.setattr(settings, "accounts_enabled", False)
    assert api_auth.first_admin_setup(interactive=False) == "skipped"


class _Inline:
    """threading.Thread stand-in that runs the target at start() (deterministic mail tests)."""

    def __init__(self, target, **_kw):
        self._target = target

    def start(self):
        self._target()


def test_admin_chooses_llm_for_user_accounts(monkeypatch):
    accounts.create_user("luke", GOOD, ["mcp_user"])
    sub = "user:luke"
    monkeypatch.setattr(accounts, "llm_for_subject", lambda s: ("groq", "m", "k") if s == sub else None)
    # default (ACCOUNTS_USERS_USE_SERVER_LLM=false): own key yes, server no
    assert accounts.llm_access(sub, ["mcp_user"]) == {**accounts.llm_access(sub, ["mcp_user"]), "own_key": True, "server": False}
    accounts.admin_update("luke", "grant_llm", actor="user:boss")
    assert accounts.server_llm_allowed(sub, ["mcp_user"]) and accounts.get_user("luke")["server_llm"]
    accounts.update_signup_settings({"users_llm": "none"}, actor="user:boss")
    off = accounts.llm_access(sub, ["mcp_user"])
    assert not off["own_key"] and not off["server"] and "No LLM" in off["why"]
    assert accounts.llm_access(sub, ["admin"])["server"]  # admins are never limited
    with llm.scan_context(principal={"sub": sub, "roles": ["mcp_user"]}):
        assert "No LLM" in (llm.llm_off_reason() or "") and not llm.using_own_key()
    accounts.update_signup_settings({"users_llm": "server"}, actor="user:boss")
    accounts.admin_update("luke", "revoke_llm", actor="user:boss")
    assert accounts.server_llm_allowed(sub, ["mcp_user"])
    with pytest.raises(accounts.AccountError):
        accounts.update_signup_settings({"users_llm": "everything"}, actor="user:boss")


def test_settings_route_takes_users_llm(auth_on):
    client = TestClient(websocket_server.app)
    _admin()
    admin = _bearer("user:boss", ["admin"])
    r = client.post("/api/admin/settings", headers=admin, json={"users_llm": "none"})
    assert r.status_code == 200 and r.json()["users_llm"] == "none"
    accounts.create_user("lvov", GOOD, ["scanner"])
    view = client.get("/api/account", headers=_bearer("user:lvov", ["scanner"])).json()
    assert view["llm_access"]["own_key"] is False


def test_admins_make_other_admins_up_to_the_cap(monkeypatch):
    monkeypatch.setattr(settings, "accounts_max_admins", 3)
    monkeypatch.setattr(settings, "accounts_max_users", 10)
    for name in ("adm1", "adm2"):
        accounts.create_user(name, GOOD, ["admin"])
    accounts.create_user("promo", GOOD, ["scanner"])
    assert accounts.admin_update("promo", "set_roles", actor="user:adm1", roles=["admin"])["roles"] == ["admin"]
    accounts.create_user("fourth", GOOD, ["scanner"])
    with pytest.raises(accounts.AccountError, match="at most 3 admin"):
        accounts.admin_update("fourth", "set_roles", actor="user:adm1", roles=["admin"])
    with pytest.raises(accounts.AccountError, match="at most 3 admin"):
        accounts.create_user("adm4", GOOD, ["admin"])
    accounts.create_user("waits", GOOD, ["scanner"], status="pending")
    with pytest.raises(accounts.AccountError, match="at most 3 admin"):
        accounts.admin_update("waits", "approve", actor="user:adm1", roles=["admin"])
    accounts.admin_update("adm2", "disable", actor="cli")  # a disabled admin frees a place
    assert accounts.admin_update("fourth", "set_roles", actor="user:adm1", roles=["admin"])["roles"] == ["admin"]
    with pytest.raises(accounts.AccountError, match="at most 3 admin"):
        accounts.admin_update("adm2", "enable", actor="user:adm1")


def test_only_the_owner_removes_other_admins(monkeypatch):
    monkeypatch.setattr(settings, "accounts_owner", "chief")
    monkeypatch.setattr(settings, "accounts_max_admins", 5)
    for name in ("chief", "second", "third"):
        accounts.create_user(name, GOOD, ["admin"])
    accounts.create_user("plainer", GOOD, ["scanner"])
    # any admin may add an admin
    assert accounts.admin_update("plainer", "set_roles", actor="user:second", roles=["admin"])["roles"] == ["admin"]
    # nobody but the owner removes, demotes or locks out another admin
    for action, extra in (("set_roles", {"roles": ["scanner"]}), ("disable", {}), ("reset_mfa", {}), ("sign_out", {})):
        with pytest.raises(accounts.AccountError, match="only the owner"):
            accounts.admin_update("third", action, actor="user:second", **extra)
    with pytest.raises(accounts.AccountError, match="only the owner"):
        accounts.delete_user("third", actor="user:second")
    with pytest.raises(accounts.AccountError, match="only the owner"):
        accounts.set_password("third", GOOD + "x", actor="user:second")
    with pytest.raises(accounts.AccountError):  # the owner itself is untouchable by other admins
        accounts.admin_update("chief", "disable", actor="user:second")
    # the owner can
    assert accounts.admin_update("third", "set_roles", actor="user:chief", roles=["scanner"])["roles"] == ["scanner"]
    accounts.delete_user("plainer", actor="user:chief")
    # non-admin accounts are still managed by any admin
    assert accounts.admin_update("third", "disable", actor="user:second")["status"] == "disabled"


# --------------------------------------------------------------------------- users at a time
def test_at_most_three_users_at_a_time_admins_never_refused(monkeypatch):
    monkeypatch.setattr(settings, "accounts_max_users", 10)
    monkeypatch.setattr(settings, "accounts_max_active_users", 3)
    for name in ("una", "vic", "wes", "xia"):
        accounts.create_user(name, GOOD, ["scanner"], actor="cli")
    _admin()
    for name in ("una", "vic", "wes"):
        accounts.login(name, GOOD)
    assert accounts.active_usernames() == ["una", "vic", "wes"]
    with pytest.raises(accounts.TooManyActive, match="at most 3 at a time") as exc:
        accounts.login("xia", GOOD)
    assert exc.value.status_code == 429
    assert any(e["event"] == "login.refused" for e in accounts.activity(20, "xia"))
    accounts.login("una", GOOD)          # already one of the three: signs in again
    accounts.login("boss", GOOD + "!a")  # admins are counted, never refused
    accounts.mark_signed_out("una")      # a sign-out frees the place at once
    accounts.mark_signed_out("boss")
    assert accounts.login("xia", GOOD).username == "xia"


def test_idle_account_with_a_valid_token_waits_for_a_free_place(monkeypatch):
    monkeypatch.setattr(settings, "accounts_max_users", 10)
    monkeypatch.setattr(settings, "accounts_max_active_users", 1)
    for name in ("yan", "zed"):
        accounts.create_user(name, GOOD, ["scanner"], actor="cli")
    accounts.login("yan", GOOD)
    auth_time = accounts._now() - 5
    accounts.mark_signed_out("zed")  # idle: last seen long ago
    accounts._CHECK_CACHE.clear()
    with pytest.raises(accounts.TooManyActive):
        accounts.check_token("user:zed", auth_time)
    assert accounts.check_token("user:yan", auth_time) == ["scanner"]
    monkeypatch.setattr(settings, "accounts_max_active_users", 0)  # 0 = no cap
    accounts._CHECK_CACHE.clear()
    assert accounts.check_token("user:zed", auth_time) == ["scanner"]


def test_logout_route_frees_the_place(auth_on, monkeypatch):
    monkeypatch.setattr(settings, "accounts_max_active_users", 1)
    accounts.create_user("ola", GOOD, ["scanner"], actor="cli")
    accounts.create_user("pia", GOOD, ["scanner"], actor="cli")
    client = TestClient(websocket_server.app)
    first = client.post("/auth/login", json={"username": "ola", "password": GOOD})
    assert first.status_code == 200
    refused = client.post("/auth/login", json={"username": "pia", "password": GOOD})
    assert refused.status_code == 429 and "at a time" in refused.json()["detail"]
    assert client.post("/auth/logout", json={"refresh_token": first.json()["refresh_token"]}).status_code == 204
    assert client.post("/auth/login", json={"username": "pia", "password": GOOD}).status_code == 200


# --------------------------------------------------------------------------- runs are private
def test_admins_never_see_another_accounts_runs_or_reports(tmp_path, monkeypatch):
    from pentest_agent import report_access

    ann, boss, root = (rbac.Principal(sub="user:ann", roles=("scanner",)),
                       rbac.Principal(sub="user:boss", roles=("admin",)),
                       rbac.Principal(sub="demo-console", roles=("admin",)))
    for who in (boss, root):
        assert not rbac.may_see_other(who, "user:ann", rbac.Permission.SESSIONS_ANY)
        with pytest.raises(rbac.Forbidden):
            rbac.check_session_access(who, "user:ann")
    assert not rbac.may_see_other(ann, "user:bob", rbac.Permission.SESSIONS_ANY)
    assert not rbac.may_see_other(boss, "mcp-chatbot", rbac.Permission.REPORTS_ANY)  # an account: own only
    assert rbac.may_see_other(root, "mcp-chatbot", rbac.Permission.REPORTS_ANY)       # built-in operator
    rbac.check_session_access(ann, "user:ann")
    monkeypatch.setattr(report_access, "report_owner", lambda folder: "user:ann")
    assert report_access.can_read(ann, tmp_path)
    assert not report_access.can_read(boss, tmp_path) and not report_access.can_read(root, tmp_path)
    monkeypatch.setattr(report_access, "report_owner", lambda folder: None)
    assert not report_access.can_read(boss, tmp_path)


def test_admin_scan_list_shows_only_who_which_site_and_git_link():
    line = account_routes._scan_line({"session_id": "ws-1", "user": "user:ann", "target": "https://u:p@site.example/x?q=1",
                                      "git_url": "https://github.com/o/r.git", "status": "running",
                                      "started_at": "2026-12-06T10:00:00+00:00", "findings": [1, 2]}, "ws")
    assert set(line) == {"user", "via", "website", "git_url", "status", "started_at", "cancel_id"}
    assert line["website"] == "https://site.example/x" and line["git_url"] == "https://github.com/o/r.git"
    assert line["cancel_id"] is None  # console runs are stopped by their own user


def test_postgres_pool_replaces_connections_closed_while_idle(monkeypatch):
    """Neon closes idle connections: the pool must check each one before use, or the next sign-in
    after a quiet spell fails with 503 "account store not reachable"."""
    import psycopg_pool

    seen = {}

    class FakePool:
        check_connection = psycopg_pool.ConnectionPool.check_connection

        def __init__(self, url, **kwargs):
            seen.update(kwargs)

        def close(self):
            pass

    monkeypatch.setattr(psycopg_pool, "ConnectionPool", FakePool)
    monkeypatch.setattr(accounts, "postgres_url", lambda: "postgresql://u@db.invalid/x")
    monkeypatch.setattr(accounts, "_pool", None)
    try:
        accounts._pg_pool()
        assert seen["check"] is psycopg_pool.ConnectionPool.check_connection
    finally:
        monkeypatch.setattr(accounts, "_pool", None)
