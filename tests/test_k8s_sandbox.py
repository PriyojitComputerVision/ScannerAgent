"""Kubernetes sandbox: the network-isolation probe (k8s._PROBE) run locally."""
from __future__ import annotations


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
