"""HTTPS for the local server (pentest_agent/local_tls.py): local CA, localhost certificate, clients."""
from __future__ import annotations

import datetime as dt
import socket
import ssl
import threading

import pytest
from cryptography import x509

from pentest_agent import local_tls
from pentest_agent.config import settings


@pytest.fixture
def tls_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "tls_cert_file", "")
    monkeypatch.setattr(settings, "tls_key_file", "")
    monkeypatch.setattr(settings, "tls_ca_file", str(tmp_path / "ca.pem"))
    monkeypatch.setattr(local_tls, "DEFAULT_CERT", str(tmp_path / "localhost.pem"))
    monkeypatch.setattr(local_tls, "DEFAULT_KEY", str(tmp_path / "localhost-key.pem"))
    return tmp_path


def test_creates_a_loopback_only_ca_and_a_localhost_certificate(tls_dir):
    cert, key, created = local_tls.ensure()
    assert len(created) == 2 and cert.is_file() and key.is_file() and local_tls.ca_key_path().is_file()
    ca = x509.load_pem_x509_certificate(local_tls.ca_path().read_bytes())
    nc = ca.extensions.get_extension_for_class(x509.NameConstraints)
    assert nc.critical and {str(getattr(n, "value", n)) for n in nc.value.permitted_subtrees} == {
        "localhost", "127.0.0.0/8", "::1/128"}
    leaf = x509.load_pem_x509_certificate(cert.read_bytes())
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert set(san.get_values_for_type(x509.DNSName)) == {"localhost"}
    assert {str(i) for i in san.get_values_for_type(x509.IPAddress)} == {"127.0.0.1", "::1"}
    assert leaf.issuer == ca.subject
    assert (leaf.not_valid_after_utc - leaf.not_valid_before_utc).days <= local_tls.LEAF_DAYS
    assert local_tls.ensure()[2] == []                                  # up to date: nothing new


def test_an_expiring_certificate_is_renewed_with_the_same_ca(tls_dir, monkeypatch):
    local_tls.ensure()
    ca_before = local_tls.ca_path().read_bytes()
    later = dt.datetime.now(dt.UTC) + dt.timedelta(days=local_tls.LEAF_DAYS - 10)
    monkeypatch.setattr(local_tls, "_now", lambda: later)
    assert local_tls.ensure()[2] == [f"localhost certificate {local_tls.cert_path()}"]
    assert local_tls.ca_path().read_bytes() == ca_before


def test_own_certificate_is_used_as_is(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "tls_cert_file", str(tmp_path / "mine.pem"))
    monkeypatch.setattr(settings, "tls_key_file", str(tmp_path / "mine-key.pem"))
    with pytest.raises(local_tls.TlsError):
        local_tls.ensure()                                              # missing: refused, never generated
    (tmp_path / "mine.pem").write_text("x")
    (tmp_path / "mine-key.pem").write_text("y")
    assert local_tls.ensure() == (tmp_path / "mine.pem", tmp_path / "mine-key.pem", [])


def _handshake(cert, key, client_ctx) -> str:
    """One TLS handshake against a throwaway loopback server using the generated certificate."""
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    srv = socket.create_server(("127.0.0.1", 0))

    def serve():
        conn, _ = srv.accept()
        try:
            with server_ctx.wrap_socket(conn, server_side=True) as s:
                s.recv(1)
        except (ssl.SSLError, OSError):
            pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        with socket.create_connection(srv.getsockname()[:2]) as raw,                 client_ctx.wrap_socket(raw, server_hostname="127.0.0.1") as s:
            s.send(b"x")
            return s.version() or ""
    finally:
        t.join(5)
        srv.close()


def test_a_client_trusting_the_local_ca_completes_a_handshake(tls_dir):
    cert, key, _ = local_tls.ensure()
    assert _handshake(cert, key, local_tls.client_context()) in ("TLSv1.2", "TLSv1.3")
    # a client that verifies but does not know the local CA refuses the certificate
    # (not the system store: once the CA is trusted for this user, Windows would accept it)
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(cert, key, ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))


def test_base_url_and_schemes_follow_tls_enabled(monkeypatch):
    monkeypatch.setattr(settings, "ws_host", "127.0.0.1")
    monkeypatch.setattr(settings, "ws_port", 8765)
    monkeypatch.setattr(settings, "public_base_url", "")
    monkeypatch.setattr(settings, "tls_enabled", False)
    assert settings.base_url() == "http://127.0.0.1:8765" and local_tls.ws_scheme() == "ws"
    monkeypatch.setattr(settings, "tls_enabled", True)
    assert settings.base_url() == "https://127.0.0.1:8765" and local_tls.ws_scheme() == "wss"
