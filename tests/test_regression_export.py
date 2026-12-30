"""scopeguard-tests: copies a report's generated tests out for the operator; never runs them."""
from __future__ import annotations

import json

from pentest_agent import regression_export

GOOD = 'import os\n\nimport pytest\n\nTARGET = os.environ.get("SCOPEGUARD_TARGET", "")\n\n\ndef test_x():\n    assert TARGET is not None\n'


def _report(tmp_path, files):
    folder = tmp_path / "scan1"
    folder.mkdir()
    (folder / "report.json").write_text(json.dumps({"target": "https://shop.test/", "regression_tests": {
        "files": files, "never_run": True}}), encoding="utf-8")
    return folder


def test_export_writes_only_checked_files_inside_the_folder(tmp_path):
    folder = _report(tmp_path, [{"name": "test_ok.py", "content": GOOD},
                                {"name": "../test_escape.py", "content": GOOD},
                                {"name": "test_bad.py", "content": "import subprocess\n"}])
    out = tmp_path / "out"
    result = regression_export.export(folder, out)
    assert result["written"] == ["test_ok.py"] and sorted(p.name for p in out.iterdir()) == ["test_ok.py"]
    assert not (tmp_path / "test_escape.py").exists()
    assert len(result["refused"]) == 2 and any("subprocess" in r for r in result["refused"])


def test_export_keeps_existing_files_unless_forced(tmp_path):
    folder = _report(tmp_path, [{"name": "test_ok.py", "content": GOOD}])
    out = tmp_path / "out"
    out.mkdir()
    (out / "test_ok.py").write_text("# mine\n", encoding="utf-8")
    assert regression_export.export(folder, out)["kept"] == ["test_ok.py"]
    assert (out / "test_ok.py").read_text(encoding="utf-8") == "# mine\n"
    assert regression_export.export(folder, out, force=True)["written"] == ["test_ok.py"]


def test_cli_prints_how_to_run_and_never_runs(tmp_path, capsys, monkeypatch):
    import subprocess
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("ran")))
    folder = _report(tmp_path, [{"name": "test_ok.py", "content": GOOD}])
    assert regression_export.main(["export", str(folder), "--out", str(tmp_path / "out")]) == 0
    text = capsys.readouterr().out
    assert "did not run them" in text and "SCOPEGUARD_TARGET=https://shop.test/ pytest -m integration" in text
    assert regression_export.main(["list", str(folder / "report.json")]) == 0


def test_cli_without_tests_is_an_error(tmp_path, capsys):
    folder = tmp_path / "scan2"
    folder.mkdir()
    (folder / "report.json").write_text("{}", encoding="utf-8")
    assert regression_export.main(["list", str(folder)]) == 2
    assert "no generated regression tests" in capsys.readouterr().err
