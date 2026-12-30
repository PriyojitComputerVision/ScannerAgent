"""LLM key pool: several keys per provider (KEY=key1,key2,... in .env + keys an admin added), used in order,
the daily cap per key; a key's daily limit hands over to the next key. scopeguard.keyguard (KeyGuard) is the
standard-library core, usable on its own."""
from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from pentest_agent import accounts, api_auth, llm, llm_keys, llm_quota, websocket_server
from pentest_agent.config import settings
from scopeguard import keyguard


def _key(n: int) -> str:
    return "sk-or-v1-" + str(n) * 24 + f"k{n:03d}"


KEYS = [_key(1), _key(2), _key(3)]


# --------------------------------------------------------------------------- the library
def test_keys_are_used_in_order_with_the_cap_per_key():
    pool = keyguard.KeyGuard(KEYS, daily_cap=2)
    assert [pool.acquire() for _ in range(6)] == [KEYS[0]] * 2 + [KEYS[1]] * 2 + [KEYS[2]] * 2
    assert pool.remaining() == 0
    with pytest.raises(keyguard.KeysExhausted):
        pool.acquire()


def test_a_spent_key_hands_over_to_the_next_from_there():
    pool = keyguard.KeyGuard(KEYS)  # no cap of our own: only the provider's limit ends a key
    assert pool.acquire() == KEYS[0]
    pool.mark_spent(KEYS[0])
    assert pool.acquire() == KEYS[1] and pool.acquire() == KEYS[1]
    status = pool.status()
    assert [s["spent"] for s in status] == [True, False, False] and [s["used"] for s in status] == [1, 2, 0]
    assert all(k not in repr(status) for k in KEYS)  # hints only


def test_counts_are_shared_through_the_same_file(tmp_path):
    db = tmp_path / "pool.db"
    keyguard.KeyGuard(KEYS, daily_cap=1, path=db).acquire()
    assert keyguard.KeyGuard(KEYS, daily_cap=1, path=db).acquire() == KEYS[1]


def test_keys_from_env_reads_one_comma_separated_setting_in_order(tmp_path):
    env = tmp_path / ".env"
    env.write_text(f"# comment\nOPENROUTER_API_KEY=\"{KEYS[0]}, {KEYS[1]},{KEYS[0]}\"\nGROQ_API_KEY=gsk_{'x' * 30}\n",
                   encoding="utf-8")
    assert keyguard.keys_from_env("OPENROUTER", environ={}, env_file=env) == [KEYS[0], KEYS[1]]  # each key once
    both = f"{KEYS[2]},{_key(9)}"
    assert keyguard.keys_from_env("OPENROUTER", environ={"OPENROUTER_API_KEY": both}, env_file=env) == [KEYS[2], _key(9)]
    assert keyguard.split_keys(f" {KEYS[0]} ;\n{KEYS[1]} ,, changeme") == [KEYS[0], KEYS[1]]
    assert keyguard.keys_from_env("OPENROUTER", environ={"OPENROUTER_API_KEY": "your_key_here"}, env_file=None) == []


def test_the_library_builds_a_pool_from_env_and_never_shows_a_key(tmp_path):
    pool = keyguard.KeyGuard.from_env("OPENROUTER", daily_cap=50, environ={"OPENROUTER_API_KEY": ",".join(KEYS)},
                                    env_file=None, path=tmp_path / "c.db")
    assert len(pool) == 3 and pool.name == "openrouter" and repr(pool).startswith("KeyGuard(") and pool.remaining() == 150
    assert not [k for k in KEYS if repr(pool).count(k) or str(pool.status()).count(k)]


class DailyLimit(Exception):
    pass


def test_call_moves_to_the_next_key_on_a_daily_limit_and_raises_other_errors():
    pool = keyguard.KeyGuard(KEYS)
    sent: list[str] = []

    def send(key: str) -> str:
        sent.append(key)
        if key == KEYS[0]:
            raise DailyLimit("free-models-per-day")
        return "ok"

    assert pool.call(send, is_daily_limit=lambda exc: isinstance(exc, DailyLimit)) == "ok"
    assert sent == [KEYS[0], KEYS[1]] and pool.status()[0]["spent"]
    with pytest.raises(ValueError):
        pool.call(lambda key: (_ for _ in ()).throw(ValueError("bad request")))
    with pytest.raises(keyguard.KeysExhausted):
        keyguard.KeyGuard(KEYS[:1]).call(lambda key: (_ for _ in ()).throw(DailyLimit()),
                                       is_daily_limit=lambda exc: True)


def test_the_status_command_prints_hints_only(tmp_path, capsys, monkeypatch):
    env = tmp_path / ".env"
    env.write_text(f"GROQ_API_KEY={KEYS[0]},{KEYS[1]}\n", encoding="utf-8")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    assert keyguard.main(["GROQ", "--cap", "100", "--env-file", str(env)]) == 0
    out = capsys.readouterr().out
    assert "keys=2" in out and "calls left today: 200" in out and not [k for k in KEYS if out.count(k)]
    assert keyguard.main(["NOPE", "--env-file", str(env)]) == 1


def test_a_pool_needs_a_key():
    with pytest.raises(ValueError):
        keyguard.KeyGuard(["", "changeme"])


# --------------------------------------------------------------------------- the scanner
@pytest.fixture
def three_keys(monkeypatch):
    monkeypatch.setattr(settings, "openrouter_api_key", ",".join(KEYS))  # OPENROUTER_API_KEY=key1,key2,key3
    monkeypatch.setattr(settings, "openrouter_daily_max_calls", 2)
    llm_keys.invalidate()
    yield
    llm_keys.clear()


def test_the_scanner_pool_is_the_cap_times_the_keys(three_keys):
    assert llm_keys.server_keys("openrouter") == KEYS
    ids = [llm_quota.reserve_key("openrouter")[1] for _ in range(6)]
    assert ids == [llm_quota.key_id(k) for k in KEYS for _ in range(2)]
    status = llm_quota.status("openrouter")
    assert status["limit"] == 6 and status["limit_per_key"] == 2 and status["remaining"] == 0
    assert [k["used"] for k in status["per_key"]] == [2, 2, 2]
    with pytest.raises(llm_quota.QuotaExhausted, match="3 keys"):
        llm_quota.reserve_key("openrouter")


def test_each_request_goes_out_with_the_chosen_key(three_keys):
    llm._take_daily_call("openrouter")
    llm._take_daily_call("openrouter")
    llm._take_daily_call("openrouter")  # the third call: key 1 has used its two
    assert llm_keys.chosen() == ("openrouter", KEYS[1])
    to_provider = httpx.Request("POST", "https://openrouter.ai/api/v1/chat/completions",
                                headers={"Authorization": f"Bearer {KEYS[0]}"})
    elsewhere = httpx.Request("GET", "https://example.com/", headers={"Authorization": "Bearer x"})
    llm_keys.request_hook(to_provider)
    llm_keys.request_hook(elsewhere)
    assert to_provider.headers["Authorization"] == f"Bearer {KEYS[1]}"
    assert elsewhere.headers["Authorization"] == "Bearer x"  # never sent to another host


def test_a_model_switch_resends_on_the_same_key(three_keys):
    llm._take_daily_call("openrouter")
    assert llm._count_switch() is True and llm_keys.chosen()[1] == KEYS[0]
    assert llm._count_switch() is False  # key 1 used its two calls: no switch on another key's count


def test_a_key_that_hits_its_daily_limit_hands_over_to_the_next(three_keys, monkeypatch):
    monkeypatch.setattr(llm, "_cooldown_until", 0.0)
    monkeypatch.setattr(settings, "openrouter_daily_max_calls", 0)  # only the provider's own limit
    daily = RuntimeError("Rate limit exceeded: free-models-per-day")
    seen = []
    for _ in KEYS:
        llm._take_daily_call("openrouter")
        seen.append(llm_keys.chosen()[1])
        retry = llm._is_rate_limit_or_transient(daily)
    assert seen == KEYS
    assert retry is False and llm._cooldown_until > 0  # the last key: the LLM pauses until the reset


def test_admin_keys_follow_the_env_keys_and_never_leave_as_keys(three_keys):
    accounts.create_user("boss", "correct-horse-battery-staple!a", ["admin"], actor="test")
    check = {"ok": True, "provider": "openrouter"}
    added = accounts.add_server_llm_key("openrouter", _key(7), check=check, actor="user:boss", label="team")
    assert _key(7) not in repr(added) and added["hint"].endswith("k007")
    with pytest.raises(accounts.AccountError, match="already"):
        accounts.add_server_llm_key("openrouter", _key(7), check=check, actor="user:boss")
    with pytest.raises(accounts.AccountError, match="did not pass"):
        accounts.add_server_llm_key("openrouter", _key(8), check={"ok": False, "provider": "openrouter"}, actor="x")
    llm_keys.invalidate()
    entries = llm_keys.pool("openrouter")
    assert [e["key"] for e in entries] == [*KEYS, _key(7)] and entries[-1]["source"] == "admin"
    views = accounts.server_llm_key_views()
    assert len(views) == 1 and _key(7) not in repr(views)
    assert accounts.delete_server_llm_key(views[0]["id"], actor="user:boss")
    llm_keys.invalidate()
    assert llm_keys.server_keys("openrouter") == KEYS


def test_admin_routes_check_add_and_list_keys_without_the_key(three_keys, tmp_path, monkeypatch):
    from pentest_agent import llm_check

    keys = tmp_path / "keys"
    for name, value in {"auth_enabled": True, "jwt_private_key_path": str(keys / "jwt_private.pem"),
                        "jwt_public_key_path": str(keys / "jwt_public.pem"),
                        "auth_clients_file": str(keys / "clients.json"), "auth_client_secret": ""}.items():
        monkeypatch.setattr(settings, name, value)
    api_auth.generate_keypair()
    monkeypatch.setattr(accounts, "SCRYPT_N", 2 ** 10)
    accounts.create_user("boss", "correct-horse-battery-staple!a", ["admin"], actor="test")
    accounts.create_user("sam", "correct-horse-battery-staple!s", ["scanner"], actor="test")
    monkeypatch.setattr(llm_check, "check", lambda p, m, k: {"ok": True, "provider": p, "model": m, "steps": []})
    admin = {"Authorization": f"Bearer {api_auth.issue_tokens('user:boss', ['admin']).access_token}"}
    user = {"Authorization": f"Bearer {api_auth.issue_tokens('user:sam', ['scanner']).access_token}"}
    client = TestClient(websocket_server.app)
    assert client.get("/api/admin/llm-keys", headers=user).status_code == 403
    r = client.post("/api/admin/llm-keys", headers=admin, json={"provider": "openrouter", "api_key": _key(5)})
    assert r.status_code == 201 and _key(5) not in r.text
    listed = client.get("/api/admin/llm-keys", headers=admin)
    per_key = listed.json()["providers"]["openrouter"]["status"]["per_key"]
    assert [k["source"] for k in per_key] == ["env", "env", "env", "admin"] and all(k not in listed.text for k in KEYS)
    for twice in (KEYS[1], _key(5)):  # already in .env / already added: refused before any provider call
        again = client.post("/api/admin/llm-keys", headers=admin, json={"provider": "openrouter", "api_key": twice})
        assert again.status_code == 400 and "counts once" in again.text and twice not in again.text
    row = per_key[-1]["id"]
    assert client.delete(f"/api/admin/llm-keys/{row}", headers=admin).status_code == 200
    monkeypatch.setattr(llm_check, "check", lambda p, m, k: {"ok": False, "provider": p, "model": m,
                                                             "steps": [{"ok": False, "detail": "invalid key"}]})
    refused = client.post("/api/admin/llm-keys", headers=admin, json={"provider": "groq", "api_key": "gsk_" + "z" * 30})
    assert refused.status_code == 400 and "invalid key" in refused.text


def test_a_duplicate_key_counts_once_everywhere(monkeypatch, tmp_path):
    """The same key twice (on the .env line, or in .env and the admin list) is one key with one cap."""
    monkeypatch.setattr(settings, "openrouter_api_key", f"{KEYS[0]},{KEYS[1]}, {KEYS[0]} ,{KEYS[1]}")
    monkeypatch.setattr(settings, "openrouter_daily_max_calls", 50)
    llm_keys.invalidate()
    assert llm_keys.server_keys("openrouter") == [KEYS[0], KEYS[1]]
    assert llm_quota.pool_size("openrouter") == 2 and llm_quota.pool_limit("openrouter") == 100
    assert len(keyguard.KeyGuard([KEYS[0], KEYS[0], " " + KEYS[0]], daily_cap=50)) == 1


def test_the_0_3_36_names_and_the_pentest_agent_import_still_work():
    import subprocess
    import sys

    from pentest_agent import keyguard as agent_keyguard
    from scopeguard import keypool

    assert keypool.KeyPool is keyguard.KeyGuard is agent_keyguard.KeyGuard
    assert keypool.PoolExhausted is keyguard.KeysExhausted is agent_keyguard.KeysExhausted
    for module in ("scopeguard.keyguard", "scopeguard.keypool"):
        done = subprocess.run([sys.executable, "-m", module, "--help"], capture_output=True, text=True, check=False)
        assert done.returncode == 0 and "PREFIX" in done.stdout.upper()
