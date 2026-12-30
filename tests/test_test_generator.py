"""Test-generator sub-agent (create_agent + prompt + read-only syntax tool). Nothing is executed."""
from __future__ import annotations

import ast
import json

from pentest_agent.subagents import test_generator as tg

FINDINGS = [
    {"title": "Missing Content-Security-Policy header", "severity": "medium",
     "affected_url": "https://x.test/", "recommendation": "Add a strict CSP."},
    {"title": "Cookie without Secure flag", "severity": "low",
     "affected_url": "https://x.test/login", "recommendation": "Set Secure and HttpOnly."},
]


def test_syntax_tool_validates_without_executing():
    assert json.loads(tg.check_python_syntax.invoke({"code": "def f():\n    return 1\n"}))["ok"]
    bad = json.loads(tg.check_python_syntax.invoke({"code": "def ("}))
    assert bad["ok"] is False and "line" in bad["error"]


def test_deterministic_skeleton_is_valid_python():
    out = tg.generate_tests(findings=FINDINGS, target_url="https://x.test/", use_llm=True)
    assert out.files and out.valid
    code = out.files[0].content
    ast.parse(code)  # parses
    assert "SCOPEGUARD_TARGET" in code and "import pytest" in code
    assert "test_fixed_" in code


def test_no_findings_yields_no_files():
    out = tg.generate_tests(findings=[], target_url="https://x.test/")
    assert out.files == [] and "No findings" in out.summary


def test_no_secret_value_is_embedded():
    findings = [{"title": "Token leak", "severity": "high", "affected_url": "https://x.test/",
                 "recommendation": "rotate", "evidence": "api_key=SUPERSECRETVALUE123"}]
    out = tg.generate_tests(findings=findings, use_llm=True)
    assert "SUPERSECRETVALUE123" not in out.files[0].content


def test_each_finding_gets_a_unique_test_name():
    dupes = [{"title": "Missing header", "severity": "low"},
             {"title": "Missing header", "severity": "low"}]
    out = tg.generate_tests(findings=dupes, use_llm=True)
    names = [line for line in out.files[0].content.splitlines() if line.startswith("def test_")]
    assert len(names) == len(set(names)) == 2


def test_validated_drops_unparseable_files():
    bad = tg.GeneratedTests(summary="s", files=[
        tg.GeneratedTestFile(name="test_ok.py", content="def test_a():\n    assert True\n"),
        tg.GeneratedTestFile(name="test_bad.py", content="def ("),
    ])
    out = tg._validated(bad, FINDINGS, "https://x.test/")
    assert [f.name for f in out.files] == ["test_ok.py"]
