"""The code SAST step's pytest check: the project's pytest tests are counted statically (never run);
no tests = a finding and a red flag, tests without pytest declared = an info finding."""
from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from pentest_agent import code_guardrails, code_tools
from pentest_agent.config import settings
from scopeguard import flag_levels
from scopeguard.tools_extract import pytest_inventory

TESTS = ("import pytest\n\ndef test_login():\n    assert True\n\nasync def test_async():\n    pass\n\n"
         "class TestApi:\n    def test_get(self):\n        pass\n\ndef helper_test():\n    pass\n")


def _zip(entries) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def _ws(tests: dict, packages=(), py_files=3) -> code_tools.Workspace:
    return code_tools.Workspace(work=Path("."), src=Path("src"), py_files=py_files,
                                dependencies={"packages": [{"name": n} for n in packages]}, tests=tests)


def test_inventory_counts_test_modules_functions_conftest_and_config():
    data = _zip([("app/main.py", "def test_not_a_test_module(): pass\n"), ("tests/test_app.py", TESTS),
                 ("tests/api_test.py", "def test_one():\n    pass\n"), ("tests/conftest.py", "import pytest\n"),
                 ("pyproject.toml", "[project]\nname='x'\n[tool.pytest.ini_options]\naddopts='-q'\n"),
                 (".venv/lib/site-packages/pkg/test_vendored.py", "def test_vendored(): pass\n"),
                 ("README.md", "def test_in_docs(): pass\n")])
    inv = pytest_inventory(data)
    assert inv["test_files"] == 2 and inv["conftest_files"] == 1
    assert inv["test_functions"] == 4  # test_login, test_async, TestApi.test_get, test_one; not helper_test
    assert inv["config_files"] == ["pyproject.toml"]
    assert sorted(inv["examples"]) == ["tests/api_test.py", "tests/test_app.py"]


def test_inventory_finds_nothing_in_a_project_without_tests():
    inv = pytest_inventory(_zip([("app/main.py", "print('hi')\n"), ("setup.cfg", "[metadata]\nname = x\n")]))
    assert inv == {"test_files": 0, "test_functions": 0, "conftest_files": 0, "config_files": [], "examples": []}


def test_no_tests_is_a_finding():
    run = code_tools.run_pytest(_ws({"test_files": 0, "test_functions": 0}))
    assert run.status == "ok" and run.extra["no_tests"] is True and run.version is None
    (finding,) = run.findings
    assert finding["title"].startswith("PYTEST_NO_TESTS") and finding["severity"] == "low"
    assert finding["affected_url"] is None and "def test_" in finding["recommendation"]


def test_test_files_without_test_functions_still_count_as_no_tests():
    run = code_tools.run_pytest(_ws({"test_files": 2, "test_functions": 0}, packages=["pytest"]))
    assert run.extra["no_tests"] and "2 test file(s) but no test functions" in run.findings[0]["description"]


def test_tests_with_pytest_declared_are_clean():
    run = code_tools.run_pytest(_ws({"test_files": 2, "test_functions": 9, "conftest_files": 1,
                                     "config_files": ["pytest.ini"]}, packages=["pytest", "flask"]))
    assert run.findings == [] and run.extra["declared"] and not run.extra["no_tests"]
    assert run.detail == "9 test function(s) in 2 test file(s); pytest declared"
    assert run.extra["files"] == ["pytest.ini"]


def test_tests_without_pytest_declared_is_an_info_finding():
    run = code_tools.run_pytest(_ws({"test_files": 1, "test_functions": 3}, packages=["flask"]))
    (finding,) = run.findings
    assert finding["title"].startswith("PYTEST_NOT_DECLARED") and finding["severity"] == "info"


def test_no_python_files_is_skipped_and_a_read_error_is_failed():
    assert code_tools.run_pytest(_ws({}, py_files=0)).status == "skipped"
    assert code_tools.run_pytest(_ws({"error": "BadZipFile"})).status == "failed"


def test_pytest_is_built_in_and_on_by_default(monkeypatch):
    assert "pytest" in code_tools.TOOLS and "pytest" in code_tools.BUILT_IN
    assert "pytest" in settings.model_fields["code_tools"].default.split(",")
    monkeypatch.setattr(settings, "code_tools_enabled", True)
    assert code_tools.runtime_status()["tools"]["pytest"]["installed"] is True


@pytest.fixture
def pytest_only(monkeypatch):
    monkeypatch.setattr(settings, "code_tools_enabled", True)
    monkeypatch.setattr(settings, "code_tools", "pytest")


def test_a_project_without_tests_gets_a_red_flag(pytest_only):
    out = code_tools.run_for_archive(_zip([("app/main.py", "print('hi')\n")]))
    assert out["tools"]["pytest"]["status"] == "ok" and out["tools"]["ruff"]["status"] == "disabled"
    flag = next(f for f in out["red_flags"] if f.startswith(code_tools.NO_TESTS_FLAG))
    assert flag_levels.level(flag) == "warn"  # a warning, not a "could not run" note
    assert [f["title"].split(":")[0] for f in out["findings"]] == ["PYTEST_NO_TESTS"]
    # the guardrail keeps the pytest fields and the finding
    findings, _recs, summary, _deps, _checks, flags = code_guardrails.post_tools(out)
    assert summary["pytest"]["no_tests"] is True and summary["pytest"]["test_functions"] == 0
    assert any(f["title"].startswith("PYTEST_NO_TESTS") for f in findings)
    assert any(f.startswith(code_tools.NO_TESTS_FLAG) for f in flags)


def test_a_tested_project_gets_no_flag_and_its_tests_are_never_run(pytest_only, tmp_path):
    marker = tmp_path / "ran.txt"
    evil = f"open({str(marker)!r}, 'w').write('ran')\n\ndef test_x():\n    assert True\n"
    out = code_tools.run_for_archive(_zip([("app/main.py", "print('hi')\n"), ("tests/test_x.py", evil),
                                           ("requirements-dev.txt", "pytest==8.3.0\n")]))
    info = out["tools"]["pytest"]
    assert info["test_functions"] == 1 and info["declared"] is True and info["findings"] == 0
    assert not any(f.startswith(code_tools.NO_TESTS_FLAG) for f in out["red_flags"])
    assert not marker.exists()  # counted from the text, never imported or run
