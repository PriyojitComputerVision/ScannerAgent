"""Generated pytest files pass a static safety check before they reach a report (ast only, never run)."""
from __future__ import annotations

import pytest

from pentest_agent.subagents import test_generator, test_safety
from pentest_agent.subagents.test_generator import GeneratedTestFile, GeneratedTests

GOOD = '''"""Header check."""
import os

import httpx
import pytest

TARGET = os.environ.get("SCOPEGUARD_TARGET", "")


@pytest.mark.integration
def test_hsts():
    r = httpx.get(TARGET + "/", follow_redirects=False)
    assert "strict-transport-security" in r.headers
    assert httpx.head("https://shop.test/login").status_code < 500
'''


def test_a_read_only_test_passes():
    assert test_safety.problems(GOOD, "https://shop.test/") == []


@pytest.mark.parametrize(("code", "why"), [
    ("import subprocess\n", "import of subprocess"),
    ("from os import system\n", "import of os.system"),  # a name on its own escapes the os. check
    ("from httpx import post\n", "import of httpx.post"),
    ("from requests import *\n", "import of requests.*"),
    ("import os\nX = os.system\n", "os.system"),
    ("import httpx\ndef test_x():\n    httpx.post('/x')\n", ".post()"),
    ("import requests\ndef test_x():\n    requests.request('DELETE', '/x')\n", ".request()"),
    ("def test_x():\n    eval('1')\n", "eval()"),
    ("def test_x():\n    open('/etc/passwd')\n", "open()"),
    ("def test_x():\n    ().__class__.__bases__\n", "attribute __"),
    ("import httpx\nhttpx.get('/')\n", "runs on import"),
    ("X = 'https://evil.example/collect'\n", "another host (evil.example)"),
    ("def test_x(:\n", "line 1"),
])
def test_unsafe_or_broken_files_are_named(code, why):
    found = test_safety.problems(code, "https://shop.test/")
    assert found and any(why in p for p in found), found


def test_the_deterministic_skeleton_passes_the_check():
    findings = [{"title": 'Missing "HSTS" header', "severity": "medium", "affected_url": "https://shop.test/",
                 "recommendation": "Send Strict-Transport-Security."}]
    tests = test_generator._deterministic(findings, "https://shop.test/")
    assert all(test_safety.problems(f.content, "https://shop.test/") == [] for f in tests.files)


def test_validated_drops_an_unsafe_file_and_says_why():
    model = GeneratedTests(summary="s", files=[GeneratedTestFile(name="test_ok.py", content=GOOD),
                                               GeneratedTestFile(name="test_bad.py", content="import subprocess\n")])
    out = test_generator._validated(model, [{"title": "t"}], "https://shop.test/")
    assert [f.name for f in out.files] == ["test_ok.py"]
    assert out.rejected == ["test_bad.py: line 1: import of subprocess is not allowed"]


def test_only_unsafe_files_fall_back_to_the_skeleton_keeping_the_reasons():
    model = GeneratedTests(summary="s", files=[GeneratedTestFile(name="test_bad.py", content="eval('x')\n")])
    out = test_generator._validated(model, [{"title": "t"}], "https://shop.test/")
    assert [f.name for f in out.files] == ["test_scan_regressions.py"] and out.rejected


def test_the_agents_check_tool_reports_the_safety_problems():
    import json
    answer = json.loads(test_generator.check_python_syntax.invoke({"code": "import socket\n"}))
    assert answer["ok"] is False and "socket" in answer["error"]
    assert json.loads(test_generator.check_python_syntax.invoke({"code": GOOD})) == {"ok": True}
