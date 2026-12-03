"""DNS is resolved once per scan and each host keeps one endpoint: a rebind (in-scope name moved to an
internal address) has no effect, and the scan never moves to another address mid-run."""
from __future__ import annotations

import httpcore
import pytest

from pentest_agent import http_retry, tool_authz
from scopeguard import netpolicy

PUBLIC, LOOPBACK, METADATA = "93.184.215.14", "127.0.0.1", "169.254.169.254"


class _Stream:
    def __init__(self, ip):
        self.ip, self.closed = ip, False

    def close(self):
        self.closed = True


class _Inner:
    """Records which IP each connection went to (no real sockets); ``down`` refuses those IPs."""

    def __init__(self, down=()):
        self.connected: list[str] = []
        self.down = set(down)
        self.streams: list[_Stream] = []

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        if host in self.down:
            raise httpcore.ConnectError(f"{host} refused")
        self.connected.append(host)
        self.streams.append(_Stream(host))
        return self.streams[-1]


@pytest.fixture
def rebinding_dns(monkeypatch):
    """First lookup: a public address. Every later lookup: the attacker's internal address."""
    answers = [[PUBLIC]]
    calls = []

    def resolve(host, port=None):
        calls.append(host)
        return answers[0] if len(calls) == 1 else [LOOPBACK]

    monkeypatch.setattr(netpolicy, "resolve", resolve)
    return calls


def _connect_twice(backend_factory):
    inner = _Inner()
    for _ in range(2):  # a new backend per client, as each tool builds its own client
        backend_factory(inner).connect_tcp("app.example.com", 443)
    return inner.connected


def _backend(inner, **kw):
    return http_retry.PinnedNetworkBackend(block_private=False, inner=inner, **kw)


def test_inside_a_scan_the_first_checked_answer_is_reused(rebinding_dns):
    with http_retry.pinned_scan("scan-1"):
        connected = _connect_twice(_backend)
    assert connected == [PUBLIC, PUBLIC]  # the rebind to 127.0.0.1 was never used
    assert rebinding_dns == ["app.example.com"]  # one DNS lookup for the whole scan
    assert http_retry.scan_pins_for("scan-1").hosts() == {"app.example.com": PUBLIC}


def test_outside_a_scan_every_connection_resolves_again(rebinding_dns):
    assert _connect_twice(_backend) == [PUBLIC, LOOPBACK]  # the old per-connection behaviour
    assert len(rebinding_dns) == 2


def test_a_rebind_to_a_blocked_address_is_refused_even_outside_a_scan(monkeypatch):
    seq = iter([[PUBLIC], [METADATA]])
    monkeypatch.setattr(netpolicy, "resolve", lambda host, port=None: next(seq))
    inner = _Inner()
    _backend(inner).connect_tcp("app.example.com", 443)
    with pytest.raises(httpcore.ConnectError, match="network policy"):
        _backend(inner).connect_tcp("app.example.com", 443)
    assert inner.connected == [PUBLIC]


def test_a_blocked_first_answer_is_refused_and_never_pinned(monkeypatch):
    monkeypatch.setattr(netpolicy, "resolve", lambda host, port=None: [METADATA])
    with http_retry.pinned_scan("scan-2"), pytest.raises(httpcore.ConnectError, match="network policy"):
        _backend(_Inner()).connect_tcp("app.example.com", 443)
    assert http_retry.scan_pins_for("scan-2").hosts() == {}


def test_scans_do_not_share_pins_and_end_with_their_run(monkeypatch):
    answers = iter([[PUBLIC], ["93.184.215.15"]])
    monkeypatch.setattr(netpolicy, "resolve", lambda host, port=None: next(answers))
    inner = _Inner()
    with http_retry.pinned_scan("scan-a"):
        _backend(inner).connect_tcp("app.example.com", 443)
    with http_retry.pinned_scan("scan-b"):
        _backend(inner).connect_tcp("app.example.com", 443)
    assert inner.connected == [PUBLIC, "93.184.215.15"]
    http_retry.clear_scan_pins("scan-a")
    assert http_retry.scan_pins_for("scan-a").hosts() == {}
    assert http_retry.scan_pins_for("scan-b").hosts() == {"app.example.com": "93.184.215.15"}


def test_host_names_are_pinned_case_and_dot_insensitive(rebinding_dns):
    inner = _Inner()
    with http_retry.pinned_scan("scan-3"):
        _backend(inner).connect_tcp("App.Example.com.", 443)
        _backend(inner).connect_tcp("app.example.com", 443)
    assert inner.connected == [PUBLIC, PUBLIC] and len(rebinding_dns) == 1


def test_every_graph_tool_call_runs_inside_its_scans_pins(monkeypatch):
    monkeypatch.setattr(tool_authz, "authorize", lambda *a, **k: None)

    class _Tool:
        def invoke(self, args):
            return http_retry.PinnedNetworkBackend()._pins

    pins = tool_authz.invoke_tool({"session_id": "scan-tool", "target": {"url": "https://app.example.com"}},
                                  "recon_and_crawl", _Tool(), {})
    assert pins is http_retry.scan_pins_for("scan-tool")
    assert http_retry.PinnedNetworkBackend()._pins is None  # outside the call: no scan


def test_one_endpoint_per_host_the_address_that_answered(monkeypatch):
    """A CDN answers with several addresses: the scan keeps the one that accepted the first connection."""
    monkeypatch.setattr(netpolicy, "resolve", lambda host, port=None: ["93.184.215.20", "93.184.215.21"])
    inner = _Inner(down={"93.184.215.20"})
    with http_retry.pinned_scan("scan-cdn"):
        for _ in range(3):
            _backend(inner).connect_tcp("app.example.com", 443)
    assert inner.connected == ["93.184.215.21"] * 3
    assert http_retry.scan_pins_for("scan-cdn").hosts() == {"app.example.com": "93.184.215.21"}


def test_a_down_endpoint_is_not_swapped_for_another_address(monkeypatch):
    monkeypatch.setattr(netpolicy, "resolve", lambda host, port=None: ["93.184.215.20", "93.184.215.21"])
    inner = _Inner()
    with http_retry.pinned_scan("scan-down"):
        _backend(inner).connect_tcp("app.example.com", 443)  # pins .20
        inner.down.add("93.184.215.20")
        with pytest.raises(httpcore.ConnectError, match="93.184.215.20 refused"):
            _backend(inner).connect_tcp("app.example.com", 443)
    assert inner.connected == ["93.184.215.20"]  # never moved to .21


def test_a_racing_first_connection_joins_the_winner(monkeypatch):
    """Two fetches resolve at once and reach different addresses: the scan still uses one endpoint."""
    monkeypatch.setattr(netpolicy, "resolve", lambda host, port=None: ["93.184.215.21"])
    pins = http_retry.scan_pins_for("scan-race")
    pins.pin("app.example.com", "93.184.215.20")  # the other fetch won a moment earlier
    inner = _Inner()
    with http_retry.pinned_scan("scan-race"):
        racer = http_retry.PinnedNetworkBackend(block_private=False, inner=inner)
    monkeypatch.setattr(pins, "get", lambda host: None)  # this fetch checked before the pin existed
    stream = racer.connect_tcp("app.example.com", 443)
    assert inner.connected == ["93.184.215.21", "93.184.215.20"]
    assert inner.streams[0].closed and stream.ip == "93.184.215.20"
