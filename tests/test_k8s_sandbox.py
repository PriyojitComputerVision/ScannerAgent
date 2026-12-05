"""Kubernetes sandbox: the network-isolation probe (k8s._PROBE) run locally."""
from __future__ import annotations

import pytest

from scopeguard import k8s as _k8s

# The real function, taken before conftest's _no_kubectl replaces it for every test.
_REAL_BOOTSTRAP = _k8s.bootstrap


def test_isolation_probe_catches_a_hole_fast_and_waits_only_seconds_when_blocked():
    """The probe's attempts run in parallel: one reachable address = "connected" (not isolated); with
    everything blocked it ends after the last attempt (3.5 s) + one 3 s timeout, not ~27 s."""
    import socket
    import subprocess
    import sys
    import time

    from scopeguard import k8s

    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)
        port = srv.getsockname()[1]
        code = k8s._PROBE.replace("('1.1.1.1',443)", f"('127.0.0.1',{port})")
        start = time.monotonic()
        out = subprocess.run([sys.executable, "-I", "-c", code], check=True, capture_output=True, text=True, timeout=60,
                             env={**__import__("os").environ, "KUBERNETES_SERVICE_HOST": "127.0.0.1",
                                  "KUBERNETES_SERVICE_PORT": "1"})  # port 1: refused, i.e. blocked
        took = time.monotonic() - start
    line = next(x for x in out.stdout.splitlines() if x.startswith("SCOPEGUARD_PROBE "))
    result = __import__("json").loads(line.split(" ", 1)[1])
    assert result["internet"] == "connected"
    assert result["api"].startswith("blocked:")
    assert took < 15, took


@pytest.mark.parametrize("code", [0xC000013A, 0xC000013A - (1 << 32), 130, -2])
def test_ctrl_c_ending_kubectl_is_an_interruption_not_a_cluster_fault(monkeypatch, code):
    """Ctrl+C in the server's console also ends the kubectl it runs: bring-up reports "interrupted"
    (logged quietly while the server stops), never "Kubernetes sandbox not available"."""
    import subprocess

    from scopeguard import k8s

    monkeypatch.setattr(k8s, "_kubectl", lambda: "kubectl")
    monkeypatch.setattr(k8s.subprocess, "run",
                        lambda args, **kw: subprocess.CompletedProcess(args, code, b"", b""))
    with pytest.raises(k8s.CommandInterrupted):
        k8s._run(["kubectl", "version"])
    result = _REAL_BOOTSTRAP(k8s.K8sConfig())
    assert result["ready"] is False and result["interrupted"] is True
    assert "interrupted (Ctrl+C)" in result["reason"]


def test_a_failure_without_an_error_message_names_its_exit_code():
    import subprocess

    from scopeguard import k8s

    assert k8s._failure(subprocess.CompletedProcess([], 1, b"", b"")) == "exit code 1, no error message"
    assert k8s._failure(subprocess.CompletedProcess([], 1, b"", b"Error from server (Forbidden)\n")) == \
        "Error from server (Forbidden)"
