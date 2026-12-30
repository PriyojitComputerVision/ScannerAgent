"""The Python library: pentest_agent.ScopeGuard / create_env / use_env_file (the whole agent through ScanService,
entry point "library") and scopeguard.scan / demo (standard library only). The graph and the checkpointer are
stubbed: no network, no LLM, no sandbox."""
from __future__ import annotations

import asyncio
import contextlib
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest

from pentest_agent import abac, library, scan_service
from pentest_agent.config import settings
from scopeguard import audit

FINDING = {"id": "f1", "source": "dast_native", "category": "Cross-Site Scripting", "severity": "high",
           "title": "Reflected input", "description": "Parameter q is reflected.",
           "affected_url": "https://app.example.com/search?q=x", "evidence": "<p>x</p>", "cwe": "CWE-79",
           "confidence": "medium", "recommendation": "Encode output."}


class FakeGraph:
    def __init__(self, final: dict):
        self.final, self.inputs = final, None

    async def astream(self, inputs, config=None, stream_mode=None):
        self.inputs = inputs
        for node in ("validate", "recon", "dast", "report", "audit"):
            await asyncio.sleep(0)
            yield {node: {"phase": f"{node}_done"}}

    async def aget_state(self, config):
        return SimpleNamespace(values=self.final)


@pytest.fixture
def fake_graph(monkeypatch, tmp_path):
    md = tmp_path / "report.md"
    md.write_text("# report", encoding="utf-8")
    final = {"phase": "report_complete", "report_md_path": str(md), "findings": [FINDING],
             "_final_report_json": json.dumps({
                 "findings": [{**FINDING, "id": "f2", "severity": "low"}, FINDING],
                 "executive_summary": "One high issue [S1].", "red_flags": [{"reason": "rate limited"}]})}
    graph = FakeGraph(final)

    @contextlib.asynccontextmanager
    async def fake_checkpointer(_path=None):
        yield None

    monkeypatch.setattr(scan_service.graph_module, "build_graph", lambda checkpointer=None: graph)
    monkeypatch.setattr(scan_service, "async_main_checkpointer", fake_checkpointer)
    monkeypatch.setattr(settings, "sandbox_backend", settings.sandbox_backend)  # restored after the test
    return graph


def _key(n: int) -> str:
    return "sk-or-v1-" + str(n) * 30


# --------------------------------------------------------------------------- create_env / use_env_file
def test_create_env_writes_a_new_file_with_the_keys_on_one_line(tmp_path, capsys):
    path = tmp_path / "prod.env"
    path.write_text("KEEP_ME=1\n", encoding="utf-8")
    library.create_env(path, provider="openrouter", api_keys=[_key(1), _key(2), _key(1)], model="some/model:free",
                       allowed_targets=["app.example.com", "localhost:3000"], values={"tls_mode": "off"})
    text = path.read_text(encoding="utf-8")
    assert "KEEP_ME=1" in text.splitlines()
    assert f"OPENROUTER_API_KEY={_key(1)},{_key(2)}" in text.splitlines()  # a duplicate counts once
    assert {"LLM_PROVIDER=openrouter", "LLM_ENABLED=true", "OPENROUTER_MODEL=some/model:free", "TLS_MODE=off",
            "MCP_ALLOWED_TARGETS=app.example.com,localhost:3000"} <= set(text.splitlines())
    assert _key(1) not in capsys.readouterr().out


def test_create_env_without_an_llm_and_its_refusals(tmp_path):
    path = library.create_env(tmp_path / ".env", provider="none")
    assert {"LLM_PROVIDER=groq", "LLM_ENABLED=false"} <= set(path.read_text(encoding="utf-8").splitlines())
    with pytest.raises(FileExistsError):
        library.create_env(path, provider="none", exist_ok=False)
    with pytest.raises(ValueError):
        library.create_env(tmp_path / "a.env", api_keys=[_key(1)])            # keys need a provider
    with pytest.raises(ValueError):
        library.create_env(tmp_path / "b.env", provider="claude")
    with pytest.raises(ValueError):
        library.create_env(tmp_path / "c.env", values={"X": "line\nINJECTED=1"})


def test_use_env_file_applies_a_file_to_the_loaded_settings(tmp_path, monkeypatch):
    snapshot = {name: getattr(settings, name) for name in type(settings).model_fields}
    monkeypatch.delenv("SCOPEGUARD_ENV_FILE", raising=False)
    monkeypatch.delenv("CACHE_TTL_SECONDS", raising=False)
    path = library.create_env(tmp_path / "other.env", values={"CACHE_TTL_SECONDS": "123"})
    try:
        library.use_env_file(path)
        assert settings.cache_ttl_seconds == 123
    finally:
        for name, value in snapshot.items():
            setattr(settings, name, value)
    with pytest.raises(FileNotFoundError):
        library.use_env_file(tmp_path / "missing.env")


# --------------------------------------------------------------------------- ScopeGuard
def test_a_scan_runs_through_the_library_entry_point_and_returns_every_finding(fake_graph):
    steps: list[str] = []
    sg = library.ScopeGuard(llm=False, sandbox="process", progress=steps.append)
    r = sg.scan("https://app.example.com/", i_have_authorization=True)
    assert r.ok and r.scan_id.startswith("library-") and steps
    assert [f["severity"] for f in r.findings] == ["high", "low"]  # most severe first, none cut
    assert r.severity_counts["high"] == 1 and r.severity_counts["low"] == 1
    assert r.report_files == {"md": fake_graph.final["report_md_path"]} and r.red_flags == ["rate limited"]
    assert fake_graph.inputs["client"]["via"] == "library"
    assert fake_graph.inputs["target"].get("use_llm") is False and settings.sandbox_backend == "process"


def test_the_library_refuses_without_authorization_and_outside_allowed_targets(fake_graph):
    sg = library.ScopeGuard(llm=False, sandbox="process")
    with pytest.raises(library.ScanRefused, match="i_have_authorization=True"):
        sg.scan("https://app.example.com/")
    narrow = library.ScopeGuard(llm=False, sandbox="process", allowed_targets=["app.example.com"])
    with pytest.raises(library.ScanRefused):
        narrow.scan("https://other.example.com/", i_have_authorization=True)
    outcomes = [r.get("outcome") for r in audit.read(settings.audit_log_path)]
    assert outcomes[-2:] == ["refused", "rejected"]  # both refusals are audited


def test_an_access_rules_file_without_the_library_names_the_fix(fake_graph, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "abac_subjects_file", str(tmp_path / "old_abac_subjects.json"))
    abac.subjects_file().write_text(json.dumps({"default": {"allowed_via": ["ws", "mcp", "a2a"]},
                                                "subjects": {}}), encoding="utf-8")
    abac.clear_cache()
    sg = library.ScopeGuard(llm=False, sandbox="process")
    with pytest.raises(library.ScanRefused, match="attrs set library --via library"):
        sg.scan("https://app.example.com/", i_have_authorization=True)
    abac.clear_cache()


def test_a_new_access_rules_file_allows_the_library():
    from pentest_agent.config import ABAC_DEFAULTS

    assert ABAC_DEFAULTS["subjects"]["library"]["allowed_via"] == ["library"]
    assert "library" in ABAC_DEFAULTS["default"]["allowed_via"] and "library" in abac.VIA


def test_scan_code_uploads_a_folder_and_sends_no_request(fake_graph, tmp_path):
    src = tmp_path / "app"
    src.mkdir()
    (src / "main.py").write_text("print('hello')\n", encoding="utf-8")
    sg = library.ScopeGuard(llm=False, sandbox="process")
    r = sg.scan_code(src, i_have_authorization=True)
    target = fake_graph.inputs["target"]
    assert r.ok and target["scan_scope"] == "code" and target["upload_id"] and not target.get("url")
    with pytest.raises(library.ScanRefused, match="not a folder"):
        sg.scan_code(tmp_path / "nothing-here.txt", i_have_authorization=True)


def test_the_blocking_methods_refuse_inside_an_event_loop(fake_graph):
    sg = library.ScopeGuard(llm=False, sandbox="process")

    async def inside() -> None:
        with pytest.raises(RuntimeError, match="ascan"):
            sg.scan("https://app.example.com/", i_have_authorization=True)
        r = await sg.ascan("https://app.example.com/", i_have_authorization=True)
        assert r.ok

    asyncio.run(inside())


def test_the_options_are_checked():
    with pytest.raises(ValueError):
        library.ScopeGuard(llm="claude")
    with pytest.raises(ValueError):
        library.ScopeGuard(sandbox="docker")


def test_importing_pentest_agent_reads_no_settings_and_exports_the_library():
    code = ("import sys, pentest_agent; print('pentest_agent.config' in sys.modules); "
            "from pentest_agent import ScopeGuard, create_env, KeyGuard; print(ScopeGuard.__name__, KeyGuard.__name__)")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert done.returncode == 0 and done.stdout.split() == ["False", "ScopeGuard", "KeyGuard"]


# --------------------------------------------------------------------------- scopeguard (stdlib)
def test_the_stdlib_scan_refuses_without_authorization_and_audits_it(tmp_path, monkeypatch):
    import scopeguard
    from scopeguard import api

    monkeypatch.setattr(audit, "log_path", lambda: tmp_path / "audit.jsonl")
    with pytest.raises(scopeguard.ScanRefused) as refused:
        scopeguard.scan("http://localhost:3000")
    assert refused.value.exit_code == 3
    with pytest.raises(api.ScanRefused, match="git"):
        api.scan("https://github.com/owner/repo.git", i_have_authorization=True)
    with pytest.raises(ValueError):
        api.scan("http://localhost:3000", i_have_authorization=True, profile="loud")
    records = audit.read(tmp_path / "audit.jsonl")
    assert [r["client"]["via"] for r in records] == ["library", "library"]
    assert all(r["outcome"] == "refused" for r in records)  # the profile check fails before anything starts


def test_the_stdlib_scan_reports_an_unreachable_target(monkeypatch, tmp_path):
    from scopeguard import api, cli

    monkeypatch.setattr(audit, "log_path", lambda: tmp_path / "audit.jsonl")
    monkeypatch.setattr(cli, "_reachable", lambda host, port, timeout=3.0: False)
    with pytest.raises(api.TargetUnreachable) as gone:
        api.scan("http://localhost:3999", i_have_authorization=True)
    assert gone.value.exit_code == 4
