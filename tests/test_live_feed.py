"""Live follow: another tab (same account, or an admin) watches a console scan as it runs."""
from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from pentest_agent import api_auth, live_feed, rbac, websocket_server
from pentest_agent.config import settings


@pytest.fixture(autouse=True)
def _clean_feeds():
    live_feed.FEEDS.clear()
    yield
    live_feed.FEEDS.clear()


def _p(sub, *roles):
    return rbac.Principal(sub=sub, roles=tuple(roles or ("scanner",)))


def test_only_display_messages_are_kept_and_pauses_become_status():
    live_feed.start("s1", "user:ann", {"target": "https://example.com"})
    live_feed.publish("s1", {"type": "token_refreshed", "access_token": "eyJ.secret"})
    live_feed.publish("s1", {"type": "phase_update", "node": "recon", "data": {}})
    live_feed.publish("s1", {"type": "input_required", "request": {"type": "sign_in", "login_url": "https://x"}})
    live_feed.publish("other", {"type": "status", "message": "not followed"})
    events = live_feed.FEEDS["s1"].since(0)
    assert [e["type"] for e in events] == ["phase_update", "status"]
    assert "Waiting for the person who started this scan" in events[1]["message"]
    assert "eyJ" not in repr(events)


def test_only_the_owner_lists_and_reads_an_account_scan():
    feed = live_feed.start("s1", "user:ann", {"target": "https://example.com"})
    assert [s["session_id"] for s in live_feed.listing(_p("user:ann"))] == ["s1"]
    assert live_feed.listing(_p("user:boss", "admin")) == []  # admins see analytics, not runs
    assert live_feed.listing(_p("user:bob")) == []
    assert live_feed.visible(_p("user:ann"), feed)
    assert not live_feed.visible(_p("user:boss", "admin"), feed)
    assert not live_feed.visible(_p("demo-console", "admin"), feed)  # nor the operator console


def test_long_poll_wakes_on_a_new_message_and_ends_with_the_scan():
    async def run():
        feed = live_feed.start("s1", "user:ann", {})
        waiter = asyncio.create_task(live_feed.wait_events(feed, 0, 5))
        await asyncio.sleep(0.05)
        live_feed.publish("s1", {"type": "status", "message": "hello"})
        first = await waiter
        assert first["events"][0]["message"] == "hello" and first["next"] == 1 and not first["done"]
        live_feed.end("s1")
        last = await live_feed.wait_events(feed, 1, 5)
        assert last["done"] and last["events"] == []
    asyncio.run(run())


def test_old_messages_are_cut_and_reported_as_missed(monkeypatch):
    monkeypatch.setattr(live_feed, "MAX_EVENTS", 3)
    feed = live_feed.start("s1", "user:ann", {})
    for i in range(5):
        live_feed.publish("s1", {"type": "status", "message": str(i)})
    out = asyncio.run(live_feed.wait_events(feed, 0, 0))
    assert [e["message"] for e in out["events"]] == ["2", "3", "4"] and out["missed"] == 2 and out["next"] == 5


def test_routes_hide_other_users_scans(tmp_path, monkeypatch):
    keys = tmp_path / "keys"
    for name, value in {"auth_enabled": True, "jwt_private_key_path": str(keys / "jwt_private.pem"),
                        "jwt_public_key_path": str(keys / "jwt_public.pem"),
                        "auth_clients_file": str(keys / "clients.json"), "auth_client_secret": ""}.items():
        monkeypatch.setattr(settings, name, value)
    api_auth.generate_keypair()

    def bearer(sub, roles):
        return {"Authorization": f"Bearer {api_auth.issue_tokens(sub, roles).access_token}"}

    live_feed.start("ws-1", "ann", {"target": "https://example.com", "profile": "quick"})
    live_feed.publish("ws-1", {"type": "phase_update", "node": "recon", "data": {}})
    live_feed.end("ws-1")
    client = TestClient(websocket_server.app)
    own = client.get("/api/live/ws-1?after=0", headers=bearer("ann", ["scanner"]))
    assert own.status_code == 200 and own.json()["done"] and own.json()["events"][0]["node"] == "recon"
    assert client.get("/api/live", headers=bearer("ann", ["scanner"])).json()["scans"][0]["session_id"] == "ws-1"
    assert client.get("/api/live/ws-1", headers=bearer("bob", ["scanner"])).status_code == 404
    assert client.get("/api/live", headers=bearer("bob", ["scanner"])).json()["scans"] == []
    assert client.get("/api/live/ws-1?wait=0", headers=bearer("root", ["admin"])).status_code == 200  # built-in clients
    live_feed.start("ws-2", "user:ann", {"target": "https://example.com"})
    assert client.get("/api/live/ws-2?wait=0", headers=bearer("user:boss", ["admin"])).status_code in (401, 404)
    assert client.get("/api/live").status_code == 401
