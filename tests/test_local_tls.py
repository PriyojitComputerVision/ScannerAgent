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
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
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
    stranger = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    stranger.minimum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(cert, key, stranger)


def test_base_url_and_schemes_follow_tls_enabled(monkeypatch):
    monkeypatch.setattr(settings, "ws_host", "127.0.0.1")
    monkeypatch.setattr(settings, "ws_port", 8765)
    monkeypatch.setattr(settings, "public_base_url", "")
    monkeypatch.setattr(settings, "tls_enabled", False)
    assert settings.base_url() == "http://127.0.0.1:8765" and local_tls.ws_scheme() == "ws"
    monkeypatch.setattr(settings, "tls_enabled", True)
    assert settings.base_url() == "https://127.0.0.1:8765" and local_tls.ws_scheme() == "wss"


# ---------------------------------------------------------------- TLS_MODE=auto: managed device or not
def _no_install(*a, **k):
    raise AssertionError("must not try to install a certificate here")


def test_auto_on_a_managed_device_serves_http_and_installs_nothing(tls_dir, monkeypatch):
    monkeypatch.setattr(settings, "tls_mode", "auto")
    monkeypatch.setattr(local_tls, "managed_signals", lambda: ["enrolled in device management (MDM, e.g. Intune)"])
    monkeypatch.setattr(local_tls, "auto_trust", _no_install)
    monkeypatch.setattr(local_tls, "trust", _no_install)
    use_tls, notes = local_tls.decide("127.0.0.1")
    assert use_tls is False and "plain http on loopback" in notes[0] and "MDM" in notes[0]
    assert not local_tls.ca_path().exists()                              # not even a CA file is made


def test_auto_on_an_unmanaged_machine_trusts_once_then_serves_https(tls_dir, monkeypatch):
    monkeypatch.setattr(settings, "tls_mode", "auto")
    monkeypatch.setattr(settings, "tls_auto_trust", True)
    monkeypatch.setattr(local_tls, "managed_signals", list)
    calls = []
    monkeypatch.setattr(local_tls, "is_trusted", lambda: bool(calls))
    monkeypatch.setattr(local_tls, "auto_trust", lambda timeout=None: calls.append(1) or (True, "trusted"))
    assert local_tls.decide("127.0.0.1")[0] is True and calls == [1]
    assert local_tls.decide("127.0.0.1")[0] is True and calls == [1]    # already trusted: no second dialog


def test_auto_falls_back_to_http_when_trusting_is_declined(tls_dir, monkeypatch):
    monkeypatch.setattr(settings, "tls_mode", "auto")
    monkeypatch.setattr(settings, "tls_auto_trust", True)
    monkeypatch.setattr(local_tls, "managed_signals", list)
    monkeypatch.setattr(local_tls, "is_trusted", lambda: False)
    monkeypatch.setattr(local_tls, "auto_trust", lambda timeout=None: (False, "declined; accept in the browser"))
    use_tls, notes = local_tls.decide("127.0.0.1")
    assert use_tls is False and "plain http" in notes[-1]


def test_on_never_touches_a_managed_devices_trust_store(tls_dir, monkeypatch):
    monkeypatch.setattr(settings, "tls_mode", "on")
    monkeypatch.setattr(local_tls, "managed_signals", lambda: ["joined to an Active Directory domain"])
    monkeypatch.setattr(local_tls, "is_trusted", lambda: False)
    monkeypatch.setattr(local_tls, "auto_trust", _no_install)
    use_tls, notes = local_tls.decide("127.0.0.1")
    assert use_tls is True and "browser" in notes[-1]


def test_off_is_plain_http(monkeypatch):
    monkeypatch.setattr(settings, "tls_mode", "off")
    monkeypatch.setattr(local_tls, "managed_signals", _no_install)
    assert local_tls.decide("127.0.0.1") == (False, [])


def test_the_managed_check_is_read_only(monkeypatch):
    import subprocess as sp

    monkeypatch.setattr(sp, "run", _no_install)
    monkeypatch.setattr(sp, "Popen", _no_install)
    assert isinstance(local_tls.managed_signals(), list)               # registry / files only, no process


def test_clients_detect_whether_the_server_speaks_tls(tls_dir):
    cert, key, _ = local_tls.ensure()
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(cert, key)
    tls_srv, plain_srv = socket.create_server(("127.0.0.1", 0)), socket.create_server(("127.0.0.1", 0))

    def serve(srv, wrap):
        conn, _ = srv.accept()
        try:
            if wrap:
                with server_ctx.wrap_socket(conn, server_side=True):
                    pass
            else:
                conn.recv(10)
                conn.close()
        except (ssl.SSLError, OSError):
            pass

    for srv, wrap in ((tls_srv, True), (plain_srv, False)):
        threading.Thread(target=serve, args=(srv, wrap), daemon=True).start()
    try:
        assert local_tls.server_speaks_tls("127.0.0.1", tls_srv.getsockname()[1]) is True
        assert local_tls.server_speaks_tls("127.0.0.1", plain_srv.getsockname()[1]) is False
    finally:
        tls_srv.close()
        plain_srv.close()


# ---------------------------------------------------------------- your own certificate, in any form
def _own_cert(tmp_path, names=("scopeguard.corp.example",)):
    """A certificate as an organisation's PKI would issue it (private CA, not the local one)."""
    import ipaddress

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = dt.datetime.now(dt.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Corp Issuing CA")])
    key = ec.generate_private_key(ec.SECP256R1())
    san = [x509.IPAddress(ipaddress.ip_address(n)) if n[0].isdigit() else x509.DNSName(n) for n in names]
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName(san), critical=False).sign(ca_key, hashes.SHA256()))
    return cert, key


def _pem(cert, key, password=None):
    from cryptography.hazmat.primitives import serialization

    enc = (serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption())
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc))


@pytest.fixture
def own_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(local_tls, "OWN_DIR", str(tmp_path / "own"))
    return tmp_path


def test_use_two_pem_files(own_dir):
    cert, key = _own_cert(own_dir)
    c, k = _pem(cert, key)
    (own_dir / "c.pem").write_bytes(c)
    (own_dir / "k.pem").write_bytes(k)
    lines = local_tls.use_own(str(own_dir / "c.pem"), str(own_dir / "k.pem"))
    assert lines[0] == "TLS_MODE=on" and any(line.startswith("TLS_CERT_FILE=") for line in lines)
    assert local_tls.check_certificate(own_dir / "own" / "cert.pem",
                                       own_dir / "own" / "key.pem")["names"] == ["scopeguard.corp.example"]


def test_use_one_pem_file_holding_both(own_dir):
    cert, key = _own_cert(own_dir)
    c, k = _pem(cert, key)
    (own_dir / "both.pem").write_bytes(c + k)
    local_tls.use_own(str(own_dir / "both.pem"))
    assert (own_dir / "own" / "key.pem").is_file()


def test_use_an_encrypted_key_needs_its_password(own_dir):
    cert, key = _own_cert(own_dir)
    c, k = _pem(cert, key, password=b"s3cret")
    (own_dir / "c.pem").write_bytes(c)
    (own_dir / "k.pem").write_bytes(k)
    with pytest.raises(local_tls.TlsError, match="encrypted"):
        local_tls.use_own(str(own_dir / "c.pem"), str(own_dir / "k.pem"))
    local_tls.use_own(str(own_dir / "c.pem"), str(own_dir / "k.pem"), password=b"s3cret")
    assert b"ENCRYPTED" not in (own_dir / "own" / "key.pem").read_bytes()   # the server can read it


def test_use_a_pfx_bundle(own_dir):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12

    cert, key = _own_cert(own_dir, names=("scopeguard.corp.example", "10.1.2.3"))
    pfx = pkcs12.serialize_key_and_certificates(b"scopeguard", key, cert, None,
                                                serialization.BestAvailableEncryption(b"pfxpass"))
    (own_dir / "mine.pfx").write_bytes(pfx)
    with pytest.raises(local_tls.TlsError, match="password"):
        local_tls.use_own(str(own_dir / "mine.pfx"), password=b"wrong")
    local_tls.use_own(str(own_dir / "mine.pfx"), password=b"pfxpass")
    info = local_tls.check_certificate(own_dir / "own" / "cert.pem", own_dir / "own" / "key.pem")
    assert info["names"] == ["scopeguard.corp.example", "10.1.2.3"]


def test_a_key_that_does_not_match_is_refused(own_dir):
    cert, _key = _own_cert(own_dir)
    _other, other_key = _own_cert(own_dir)
    c, _ = _pem(cert, _key)
    _, k = _pem(cert, other_key)
    (own_dir / "c.pem").write_bytes(c)
    (own_dir / "k.pem").write_bytes(k)
    with pytest.raises(local_tls.TlsError, match="does not belong"):
        local_tls.use_own(str(own_dir / "c.pem"), str(own_dir / "k.pem"))
    assert not (own_dir / "own" / "cert.pem").exists()                  # nothing half-installed


def test_own_certificate_gives_https_even_on_a_managed_device(own_dir, monkeypatch):
    cert, key = _own_cert(own_dir)
    c, k = _pem(cert, key)
    (own_dir / "c.pem").write_bytes(c)
    (own_dir / "k.pem").write_bytes(k)
    monkeypatch.setattr(settings, "tls_mode", "auto")
    monkeypatch.setattr(settings, "tls_cert_file", str(own_dir / "c.pem"))
    monkeypatch.setattr(settings, "tls_key_file", str(own_dir / "k.pem"))
    monkeypatch.setattr(local_tls, "managed_signals", lambda: ["joined to Microsoft Entra ID (Azure AD)"])
    monkeypatch.setattr(local_tls, "auto_trust", _no_install)
    use_tls, notes = local_tls.decide("127.0.0.1")
    assert use_tls is True and notes[0].count("scopeguard.corp.example")
    monkeypatch.setattr(settings, "tls_enabled", True)
    assert local_tls.browser_host("127.0.0.1") == "scopeguard.corp.example"  # open it by its name


def test_browser_host_keeps_loopback_or_any_interface_when_the_certificate_covers_127(monkeypatch):
    monkeypatch.setattr(local_tls.settings, "tls_enabled", True)
    monkeypatch.setattr(local_tls, "own_certificate", lambda: True)
    monkeypatch.setattr(local_tls, "cert_names", lambda: ["scanner.example", "127.0.0.1"])
    for host in ("127.0.0.1", "0.0.0.0", "::", "[::]"):  # nosec B104 - test values, nothing is bound
        assert local_tls.browser_host(host) == host
    assert local_tls.browser_host("10.0.0.5") == "scanner.example"
