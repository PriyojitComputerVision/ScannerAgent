"""Code tool findings are all kept, most severe first (there is no per-tool cap any more), and lock files
reach pip-audit also when the code comes as a git link or as single files (once only a .zip kept them)."""
from __future__ import annotations

import io
import zipfile

import pytest

from pentest_agent import code_source, code_tools
from scopeguard import codescan


def _f(rid: str, severity: str) -> dict:
    return {"title": f"{rid}: x", "severity": severity}


def test_the_cap_keeps_the_most_severe_findings_first():
    found = [_f(f"C{i}", "info") for i in range(5)] + [_f("D1", "low"), _f("H1", "high"), _f("D2", "low")]
    ordered = code_tools.most_severe_first(found)
    assert [f["title"][:2] for f in ordered[:3]] == ["H1", "D1", "D2"]
    assert [f["title"][:2] for f in ordered[3:]] == ["C0", "C1", "C2", "C3", "C4"]  # stable within a severity


def test_run_code_tools_keeps_every_finding_most_severe_first(monkeypatch, tmp_path):
    """No per-tool cap: a cap of 150 once dropped every low-severity B311 weak-random hit of bandit on
    OWASP BenchmarkPython (docs/BENCHMARK.md)."""
    many = [_f(f"RADON_C{i}", "info") for i in range(6)] + [_f("RADON_D", "low")]
    monkeypatch.setattr(code_tools, "enabled_tools", lambda: ["radon"])
    monkeypatch.setattr(code_tools, "_extract", lambda data, work: code_tools.Workspace(
        work=tmp_path, src=tmp_path, py_files=1, dependencies={}))
    monkeypatch.setattr(code_tools, "_safe_run", lambda tool, ws: code_tools.ToolRun("ok", findings=list(many),
                                                                                      detail="7 function(s)"))
    out = code_tools.run_for_archive(b"PK")
    titles = [f["title"] for f in out["findings"]]
    assert titles[0].startswith("RADON_D") and len(titles) == 7
    assert "capped_at" not in out["tools"]["radon"]
    assert "most severe kept" not in out["tools"]["radon"]["detail"]


def test_a_git_clone_is_packed_with_its_lock_and_requirements_files(tmp_path):
    src = tmp_path / "repo"
    (src / "app").mkdir(parents=True)
    (src / "app" / "main.py").write_text("print(1)\n", encoding="utf-8")
    (src / "uv.lock").write_text('version = 1\n\n[[package]]\nname = "flask"\nversion = "2.0.0"\n', encoding="utf-8")
    (src / "Pipfile.lock").write_text("{}", encoding="utf-8")
    (src / "requirements.txt").write_text("flask==2.0.0\n", encoding="utf-8")
    (src / "logo.png").write_bytes(b"\x89PNG")  # still left out
    with zipfile.ZipFile(io.BytesIO(codescan.pack_dirs(str(src), None))) as z:
        names = set(z.namelist())
    assert {"source/app/main.py", "source/uv.lock", "source/Pipfile.lock", "source/requirements.txt"} <= names
    assert "source/logo.png" not in names


@pytest.mark.parametrize("name", ["uv.lock", "chatbots/mcp_chatbot/uv.lock", "poetry.lock", "Pipfile.lock",
                                  "pdm.lock", "pylock.toml", "requirements-dev.txt"])
def test_single_code_files_accept_dependency_files(name):
    assert code_source.check_file_name(name) == name


def test_single_code_files_still_refuse_other_files():
    with pytest.raises(ValueError):
        code_source.check_file_name("tool.exe")
    with pytest.raises(ValueError):
        code_source.check_file_name("data.lock.bin")
