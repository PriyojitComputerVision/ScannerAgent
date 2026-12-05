"""SYSTEM_TRUST_STORE: TLS client verification against the OS trust store (truststore), for company
laptops whose SSL-inspection root certificate is only in the operating system's store. Server-side TLS
(uvicorn's HTTPS) must keep working: only client contexts change."""
from __future__ import annotations

import socket
import ssl
import sys
import threading

import pytest
import truststore

from pentest_agent import config, local_tls
from pentest_agent.config import settings


@pytest.fixture
def restore_ssl():
    saved = (ssl.create_default_context, ssl._create_default_https_context, ssl.SSLContext)
    yield
    ssl.create_default_context, ssl._create_default_https_context, ssl.SSLContext = saved


def test_client_contexts_use_the_os_trust_store(restore_ssl):
    assert config.use_system_trust_store(True) is True
    ctx = ssl.create_default_context()
    assert isinstance(ctx, truststore.SSLContext) and ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert isinstance(ssl._create_default_https_context(), truststore.SSLContext)   # urllib too
    assert config.use_system_trust_store(True) is True                              # idempotent


def test_server_side_tls_is_left_alone(restore_ssl, tmp_path, monkeypatch):
    """uvicorn builds ssl.SSLContext(...) for HTTPS: that class must stay Python's own."""
    original = ssl.SSLContext
    config.use_system_trust_store(True)
    assert ssl.SSLContext is original
    assert not isinstance(ssl.create_default_context(ssl.Purpose.CLIENT_AUTH), truststore.SSLContext)

    monkeypatch.setattr(settings, "tls_cert_file", "")
    monkeypatch.setattr(settings, "tls_key_file", "")
    monkeypatch.setattr(settings, "tls_ca_file", str(tmp_path / "ca.pem"))
    monkeypatch.setattr(local_tls, "DEFAULT_CERT", str(tmp_path / "localhost.pem"))
    monkeypatch.setattr(local_tls, "DEFAULT_KEY", str(tmp_path / "localhost-key.pem"))
    cert, key, _ = local_tls.ensure()
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)  # as uvicorn does
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(cert, key)
    srv = socket.create_server(("127.0.0.1", 0))

    def serve():
        conn, _ = srv.accept()
        with server_ctx.wrap_socket(conn, server_side=True) as s:
            s.recv(1)
            s.sendall(b"y")  # the client waits for this, so it never closes mid-handshake (busy machine)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.minimum_version = ssl.TLSVersion.TLSv1_2
    client.load_verify_locations(cafile=str(local_tls.ca_path()))
    with socket.create_connection(srv.getsockname()[:2]) as raw, \
            client.wrap_socket(raw, server_hostname="127.0.0.1") as s:
        s.send(b"x")
        assert s.recv(1) == b"y"
        assert s.version() in ("TLSv1.2", "TLSv1.3")                              # the server still works
    t.join(5)
    srv.close()


def test_off_leaves_python_alone(restore_ssl):
    before = ssl.create_default_context
    assert config.use_system_trust_store(False) is False and ssl.create_default_context is before


def test_a_missing_package_is_never_fatal(restore_ssl, monkeypatch):
    monkeypatch.setitem(sys.modules, "truststore", None)  # import fails
    assert config.use_system_trust_store(True) is False
