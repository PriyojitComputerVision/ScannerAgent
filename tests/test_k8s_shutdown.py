"""Server exit closes the Kubernetes sandbox at once: running kubectl / kind / docker commands end,
this server's Jobs and pods are deleted, a half-made kind cluster is removed, and the kind node is
stopped when no other ScopeGuard server on this host uses it (no real cluster: commands are faked)."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time

import pytest

from scopeguard import k8s
from scopeguard.container import owner_id

_REAL_BOOTSTRAP = k8s.bootstrap  # taken at import: conftest replaces k8s.bootstrap per test


def test_a_running_command_is_ended_at_once_and_no_new_one_starts():
    result: dict = {}

    def long_command():
        try:
            k8s._exec([sys.executable, "-c", "import time; time.sleep(60)"], capture_output=True, timeout=90)
        except Exception as exc:  # noqa: BLE001 - recorded for the assertion
            result["exc"] = exc

    worker = threading.Thread(target=long_command)
    worker.start()
    for _ in range(100):
        if k8s._PROCS:
            break
        time.sleep(0.05)
    started = time.monotonic()
    assert k8s.stop_commands() == 1
    worker.join(20)
    assert not worker.is_alive() and time.monotonic() - started < 20
    assert isinstance(result.get("exc"), k8s.CommandInterrupted)
    with pytest.raises(k8s.CommandInterrupted, match="not started"):
        k8s._exec([sys.executable, "-c", "pass"], capture_output=True, timeout=10)


def test_a_failure_after_the_stop_signal_is_an_interruption_not_a_cluster_fault(monkeypatch):
    monkeypatch.setattr(k8s, "_kubectl", lambda: "kubectl")
    k8s.mark_stopping()
    result = _REAL_BOOTSTRAP(k8s.K8sConfig())
    assert result["interrupted"] is True and result["ready"] is False


class FakeCluster:
    def __init__(self, own=("scopeguard-job-mine",), other=("scopeguard-job-theirs",)):
        self.calls: list[list[str]] = []
        self.jobs = ([{"metadata": {"name": n, "annotations": {k8s.OWNER_ANNOTATION: owner_id()}}} for n in own]
                     + [{"metadata": {"name": n, "annotations": {k8s.OWNER_ANNOTATION: "otherhost:1"}}}
                        for n in other])

    def run(self, args, input_=None, timeout=60.0):
        self.calls.append(list(args))
        if "/readyz" in args:
            return subprocess.CompletedProcess(args, 0, b"ok", b"")
        if args[-4:-1] == ["get", "jobs", "-l"] or ("get" in args and "jobs" in args):
            return subprocess.CompletedProcess(args, 0, json.dumps({"items": self.jobs}).encode(), b"")
        if "delete" in args:
            return subprocess.CompletedProcess(args, 0, b"", b"")
        raise AssertionError(args)

    def exec_(self, args, **kw):
        self.calls.append(list(args))
        return subprocess.CompletedProcess(args, 0, "", "")


@pytest.fixture
def cluster(monkeypatch):
    fake = FakeCluster()
    monkeypatch.setattr(k8s, "_run", fake.run)
    monkeypatch.setattr(k8s, "_exec", fake.exec_)
    monkeypatch.setattr(k8s, "_kubectl", lambda: "kubectl")
    monkeypatch.setattr(k8s, "_kind", lambda: "kind")
    monkeypatch.setattr(k8s.shutil, "which", lambda name: name)
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    return fake


def _deleted(fake):
    return [c[c.index("--field-selector") + 1] for c in fake.calls if "delete" in c and "--field-selector" in c]


def test_only_this_servers_jobs_are_deleted_and_the_unused_node_is_stopped(cluster, tmp_path):
    k8s.register_user(str(tmp_path))
    report = k8s.shutdown(k8s.K8sConfig(), kind_cluster="scopeguard", stop_node=True, cache_dir=str(tmp_path))
    assert report["jobs_deleted"] == ["scopeguard-job-mine"]
    assert _deleted(cluster) == ["metadata.name=scopeguard-job-mine"]
    assert report["node"] == "scopeguard-control-plane stopped"
    assert ["docker", "stop", "-t", "2", "scopeguard-control-plane"] in cluster.calls
    assert not os.listdir(tmp_path / "k8s-users")  # this server's marker is gone


def test_the_node_stays_while_another_scopeguard_server_uses_it(cluster, tmp_path):
    users = tmp_path / "k8s-users"
    users.mkdir()
    (users / f"{socket.gethostname()}-{os.getppid()}").write_text("x", encoding="utf-8")  # a live process
    (users / f"{socket.gethostname()}-999999999").write_text("x", encoding="utf-8")  # a dead one: removed
    report = k8s.shutdown(k8s.K8sConfig(), kind_cluster="scopeguard", stop_node=True, cache_dir=str(tmp_path))
    assert report["node"].startswith("kept: 1 other")
    assert not any(c[:2] == ["docker", "stop"] for c in cluster.calls)
    assert sorted(os.listdir(users)) == [f"{socket.gethostname()}-{os.getppid()}"]


def test_stop_node_off_keeps_the_node(cluster, tmp_path):
    report = k8s.shutdown(k8s.K8sConfig(), kind_cluster="scopeguard", stop_node=False, cache_dir=str(tmp_path))
    assert report["node"] == "kept" and report["jobs_deleted"] == ["scopeguard-job-mine"]


def test_a_half_made_cluster_is_deleted(cluster, tmp_path):
    k8s._CREATING["scopeguard"] = True
    report = k8s.shutdown(k8s.K8sConfig(), kind_cluster="scopeguard", stop_node=True, cache_dir=str(tmp_path))
    assert report["node"] == "half-made cluster deleted"
    assert ["kind", "delete", "cluster", "--name", "scopeguard"] in cluster.calls


def test_shutdown_without_kubectl_only_stops_commands(monkeypatch, tmp_path):
    monkeypatch.setattr(k8s, "_kubectl", lambda: None)
    assert k8s.shutdown(k8s.K8sConfig(), cache_dir=str(tmp_path)) == {
        "commands_stopped": 0, "jobs_deleted": [], "node": "kept"}


def test_the_server_cleans_the_sandbox_on_exit():
    import inspect

    from pentest_agent import websocket_server as ws

    life = inspect.getsource(ws.lifespan)
    assert "await _shut_down()" in life[life.index("finally:"):]  # every exit path runs the shutdown
    shut = inspect.getsource(ws._shut_down)
    assert shut.index("k8s.stop_commands()") < shut.index("pending.cancel()")  # commands stop first
    assert "code_upload.shutdown_sandbox" in shut
    assert "_stop_sandbox_on_signals()" in inspect.getsource(ws._start_sandbox)


def _fake_exec(answers: dict, calls: list):
    """_exec stand-in: the first matching key (joined argv contains it) gives (returncode, stdout)."""
    def run(args, **kw):
        line = " ".join(str(a) for a in args)
        calls.append(line)
        for key, (code, out) in answers.items():
            if key in line:
                return subprocess.CompletedProcess(args, code, out, "")
        return subprocess.CompletedProcess(args, 0, "", "")
    return run


def test_a_restarted_kind_node_gets_its_new_api_port_in_the_kubeconfig(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(k8s, "_kubectl", lambda: "kubectl")
    monkeypatch.setattr(k8s, "_exec", _fake_exec({
        "port scopeguard-control-plane": (0, "127.0.0.1:60545\n"),
        "config view": (0, "https://127.0.0.1:63328"),
    }, calls))
    assert k8s._refresh_kind_server("scopeguard", "docker") == "https://127.0.0.1:60545"
    assert calls[-1] == "kubectl config set-cluster kind-scopeguard --server=https://127.0.0.1:60545"


def test_the_kubeconfig_is_left_alone_when_right_or_not_a_kind_entry(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(k8s, "_kubectl", lambda: "kubectl")
    monkeypatch.setattr(k8s, "_exec", _fake_exec({
        "port scopeguard-control-plane": (0, "127.0.0.1:60545\n"),
        "config view": (0, "https://127.0.0.1:60545"),
    }, calls))
    assert k8s._refresh_kind_server("scopeguard", "docker") is None
    monkeypatch.setattr(k8s, "_exec", _fake_exec({
        "port scopeguard-control-plane": (0, "127.0.0.1:60545\n"), "config view": (0, "")}, calls))
    assert k8s._refresh_kind_server("scopeguard", "docker") is None
    assert not any("set-cluster" in c for c in calls)


def test_a_half_made_kind_node_is_reported_at_once_and_recreated_with_auto_create(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(k8s, "_kubectl", lambda: "kubectl")
    monkeypatch.setattr(k8s, "_kind", lambda: "kind")
    monkeypatch.setattr(k8s, "_on_host", lambda: True)
    monkeypatch.setattr(k8s.shutil, "which", lambda name: name)
    monkeypatch.setattr(k8s, "_api_ready", lambda cfg, timeout=5: False)
    monkeypatch.setattr(k8s, "_exec", _fake_exec({
        "inspect": (0, "true\n"),
        "test -f /var/lib/kubelet/config.yaml": (1, ""),
    }, calls))
    started = time.monotonic()
    outcome = k8s._start_kind_node("scopeguard", 120, k8s.K8sConfig())
    assert outcome.startswith(k8s.HALF_MADE_NODE) and time.monotonic() - started < 5  # no 120 s wait
    created: list[str] = []
    monkeypatch.setattr(k8s, "_create_kind_cluster", lambda *a, **kw: created.append("create") or "not ready")
    result = _REAL_BOOTSTRAP(k8s.K8sConfig(), kind_cluster="scopeguard", auto_create=True, wait_seconds=1)
    assert "kind delete cluster --name scopeguard" in calls and created == ["create"]
    assert any("half-made node deleted" in a for a in result["actions"]) and result["ready"] is False
