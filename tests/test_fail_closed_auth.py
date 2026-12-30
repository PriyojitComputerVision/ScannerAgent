"""AUTH_ENABLED=false is accepted only on loopback: the server refuses to start otherwise (fail closed)."""
from __future__ import annotations

import pytest

from pentest_agent import demo, websocket_server
from pentest_agent.config import loopback_host, settings, unauthenticated_bind_problem


@pytest.mark.parametrize("host", ["127.0.0.1", "127.8.9.1", "::1", "[::1]", "localhost", "LOCALHOST"])
def test_loopback_hosts(host):
    assert loopback_host(host)


@pytest.mark.parametrize("host", ["", None, "0.0.0.0", "::", "[::]", "192.168.1.10", "10.0.0.5",
                                  "example.com", "localhost.example.com", "my-laptop"])
def test_every_other_bind_address_is_not_loopback(host):
    assert not loopback_host(host)


def test_problem_only_without_auth_off_loopback():
    assert unauthenticated_bind_problem(True, "0.0.0.0") is None
    assert unauthenticated_bind_problem(False, "127.0.0.1") is None
    text = unauthenticated_bind_problem(False, "0.0.0.0")
    assert text and "AUTH_ENABLED=false" in text and "0.0.0.0" in text
    assert "every interface" in (unauthenticated_bind_problem(False, "") or "")


def test_server_start_refuses_unauthenticated_network_bind(monkeypatch):
    monkeypatch.setattr(settings, "auth_enabled", False)
    monkeypatch.setattr(settings, "ws_host", "0.0.0.0")
    with pytest.raises(RuntimeError, match="only on loopback"):
        websocket_server._check_auth_config()


def test_server_start_allows_unauthenticated_loopback(monkeypatch):
    monkeypatch.setattr(settings, "auth_enabled", False)
    monkeypatch.setattr(settings, "ws_host", "127.0.0.1")
    websocket_server._check_auth_config()  # no exception


def test_launcher_refuses_before_opening_anything(monkeypatch, capsys):
    monkeypatch.setattr(settings, "auth_enabled", False)
    opened = []
    monkeypatch.setattr(demo, "_port_free", lambda *a: opened.append(a) or True)
    # A LAN address (TEST-NET-1, documentation only) is enough to prove the order; the bind-all address
    # itself is covered by the rule tests above, and never reaches a socket call here (CodeQL py/bind-...).
    assert demo.launch(host="192.0.2.10", port=8765, open_browser=False, start_target=False) == 2
    assert opened == []  # refused before the port check, no target, no server
    assert "refused" in capsys.readouterr().err
