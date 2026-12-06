"""Owner bypass headers for bot-protected sites: sent only to that host, only over https, never shown."""
from __future__ import annotations

import contextlib
import types

import httpx
import pytest

from pentest_agent import api_auth, bot_bypass, http_retry
from scopeguard import bypass, challenge, engine

HOST = "app.example.test"
VALUE = "owner-" + "b" * 30  # built at runtime: not a real secret


@pytest.fixture(autouse=True)
def _fresh(tmp_path, monkeypatch):
    monkeypatch.setattr(bot_bypass.settings, "bot_bypass_file", str(tmp_path / "bot_bypass.json"))
    bot_bypass.reset_cache()
    yield
    bot_bypass.reset_cache()


def test_headers_go_only_to_the_host_over_https():
    table = bypass.clean_table({HOST: {"X-ScopeGuard-Bypass": VALUE}})
    assert bypass.headers_for(f"https://{HOST}/a", table) == {"x-scopeguard-bypass": VALUE}
    assert bypass.headers_for(f"https://www.{HOST}/", table) == {"x-scopeguard-bypass": VALUE}
    assert bypass.headers_for(f"http://{HOST}/", table) == {}           # never over plain http
    assert bypass.headers_for("https://other.example.test/", table) == {}
    assert bypass.headers_for(f"https://{HOST}.evil.test/", table) == {}


@pytest.mark.parametrize("name, value", [("authorization", VALUE), ("cookie", VALUE), ("host", VALUE),
                                         ("bad name", VALUE), ("x-ok", "short"), ("x-ok", "has space " * 3)])
def test_bad_headers_are_refused(name, value):
    with pytest.raises(bypass.BypassError):
        bypass.check_header(name, value)
    assert bypass.clean_table({HOST: {name: value}}) == {}


def test_store_add_list_remove_never_shows_the_value():
    host, header, made = bot_bypass.add(f"https://{HOST.upper()}/x")
    assert host == HOST and header == bypass.DEFAULT_HEADER and len(made) >= 32
    assert bot_bypass.table() == {HOST: {header: made}}
    assert bot_bypass.summary() == [{"host": HOST, "headers": [header]}]
    assert made not in repr(bot_bypass.summary())
    assert bot_bypass.remove(HOST) and bot_bypass.table() == {} and not bot_bypass.remove(HOST)


def test_cli_writes_the_value_to_a_file_and_never_prints_it(capsys, monkeypatch):
    assert api_auth.main(["bypass", "add", HOST]) == 0
    out = capsys.readouterr().out
    made = bot_bypass.table()[HOST][bypass.DEFAULT_HEADER]
    assert made not in out and "Firewall" in out and "WAF" in out
    files = list(bot_bypass.path().parent.glob("bypass-*.secret"))
    assert len(files) == 1 and files[0].read_text(encoding="utf-8").strip() == made
    monkeypatch.setenv("SG_VERCEL_AUTOMATION", VALUE)
    assert api_auth.main(["bypass", "add", HOST, "--header", bypass.VERCEL_AUTOMATION_HEADER,
                          "--value-env", "SG_VERCEL_AUTOMATION"]) == 0
    assert VALUE not in capsys.readouterr().out
    assert api_auth.main(["bypass", "list"]) == 0
    listing = capsys.readouterr().out
    assert listing.count(HOST) == 1 and VALUE not in listing and made not in listing
    assert api_auth.main(["bypass", "add", HOST, "--header", "cookie"]) == 1


def test_agent_transport_adds_the_header_for_that_host_only(monkeypatch):
    bot_bypass.add(HOST, value=VALUE)
    seen = []

    def handler(request):
        seen.append((request.url.host, request.url.scheme, request.headers.get("x-scopeguard-bypass")))
        return httpx.Response(200, text="ok", headers={"content-type": "text/html"})

    monkeypatch.setattr(http_retry, "pinned_transport", lambda **kw: httpx.MockTransport(handler))
    with http_retry.rate_limited_client() as client:
        client.get(f"https://{HOST}/")
        client.get(f"http://{HOST}/")
        client.get("https://other.example.test/")
    assert seen == [(HOST, "https", VALUE), (HOST, "http", None), ("other.example.test", "https", None)]


def test_sandboxed_engine_sends_the_header(monkeypatch):
    client = engine.ScopedClient([HOST], delay=0, bypass_headers={HOST: {"x-scopeguard-bypass": VALUE}})
    seen = []

    def fake_open(req, timeout=None):
        seen.append({k.lower(): v for k, v in req.header_items()})
        return types.SimpleNamespace(status=200, headers={}, read=lambda n=-1: b"", geturl=lambda: req.full_url,
                                     close=lambda: None)

    monkeypatch.setattr(client._opener, "open", fake_open)
    for url in (f"https://{HOST}/", f"http://{HOST}/"):
        with contextlib.suppress(Exception):
            client.request("GET", url)
    assert seen[0].get("x-scopeguard-bypass") == VALUE
    assert "x-scopeguard-bypass" not in seen[1]


def test_challenge_flag_names_the_bypass_or_a_rule_that_does_not_match():
    plain = challenge.red_flag(challenge.VERCEL, 1, 1)
    assert "pentest-auth bypass add" in plain and "does not try to get around it" in plain
    sent = challenge.red_flag(challenge.VERCEL, 1, 1, where="DAST", bypass_sent=True)
    assert "was sent with every request" in sent and "pentest-auth bypass add" not in sent


def test_bypass_module_ships_to_the_sandbox():
    from scopeguard import k8s

    assert "bypass" in k8s.ANALYZER_MODULES
    assert bypass.redact(f"x {VALUE} y", {HOST: {"h": VALUE}}) == "x [redacted] y"
