"""The code SAST step's tools: requirements-type files and their pins (scopeguard.deps), the host-side
unpacking (keep_requirements), the tool child's audit hook, ruff / bandit / radon / mypy on real
files (local, no network), pip-audit with a stubbed answer, post_tools, and the code_sast integration
(findings, report, get_scan, upload deleted afterwards). No network: pip-audit is always stubbed."""
from __future__ import annotations

import io
import json
import os
import subprocess
import zipfile
from pathlib import Path

import pytest

from pentest_agent import code_guardrails, code_tools, code_upload, rbac
from pentest_agent.config import settings
from scopeguard import archive, deps, flag_levels
from scopeguard.limits import RunResult, sandbox_python

_ADMIN = rbac.Principal(sub="op", roles=["admin"])

VULN_PY = ("import os\nimport subprocess, yaml\n\n\ndef run(cmd: str) -> int:\n"
           "    subprocess.call(f'ls {cmd}', shell=True)\n    x: int = 'a'\n    return yaml.load(cmd)\n")
PIP_AUDIT_JSON = {"dependencies": [
    {"name": "requests", "version": "2.19.0", "vulns": [
        {"id": "PYSEC-2018-28", "fix_versions": ["2.20.0"], "aliases": ["CVE-2018-18074"],
         "description": "Insufficiently Protected Credentials in Requests"},
        {"id": "PYSEC-2018-28", "fix_versions": ["2.20.0"], "aliases": ["CVE-2018-18074"], "description": "dup"},
        {"id": "PYSEC-2023-74", "fix_versions": ["2.31.0"], "aliases": ["CVE-2023-32681"], "description": "x"}]},
    {"name": "jinja2", "version": "3.1.6", "vulns": []}], "fixes": []}


def _zip(entries) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


@pytest.fixture
def tools_on(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "code_tools_enabled", True)
    monkeypatch.setattr(settings, "code_tools", "ruff,mypy,bandit,radon,semgrep,codeql,pip-audit")
    monkeypatch.setattr(settings, "code_upload_dir", str(tmp_path / "uploads"))
    monkeypatch.setattr(settings, "reports_dir", str(tmp_path / "reports"))
    monkeypatch.setattr(settings, "sandbox_backend", "process")
    monkeypatch.setattr(settings, "semgrep_bin", str(tmp_path / "no-semgrep"))  # never a real semgrep
    monkeypatch.setattr(settings, "codeql_bin", str(tmp_path / "no-codeql"))  # never a real CodeQL
    real = code_tools._run_python_tool
    calls = []

    def fake(tool, args, ws, *, hosts=()):
        calls.append((tool, args, hosts))
        if tool == "pip-audit":  # never the network in tests
            req = args[args.index("-r") + 1]
            calls.append(("requirements", Path(req).read_text(encoding="utf-8"), ()))
            return RunResult(1, json.dumps(PIP_AUDIT_JSON), "")
        return real(tool, args, ws, hosts=hosts)

    monkeypatch.setattr(code_tools, "_run_python_tool", fake)
    return calls


# ------------------------------------------------------------------ requirements-type files
@pytest.mark.parametrize("path, expected", [
    ("requirements.txt", True), ("requirements-dev.txt", True), ("dev-requirements.in", True),
    ("requirements/base.txt", True), ("constraints.txt", True), ("app/pyproject.toml", True),
    ("uv.lock", True), ("poetry.lock", True), ("Pipfile", True), ("Pipfile.lock", True), ("pdm.lock", True),
    ("pylock.toml", True), ("setup.cfg", True), ("notes.txt", False), ("setup.py", False),
    ("package-lock.json", False), ("README.md", False)])
def test_only_requirements_type_files_are_recognised(path, expected):
    assert deps.is_requirements_file(path) is expected


def test_requirements_txt_pins_options_urls_and_continuations():
    text = ("# comment\nrequests==2.19.0  # old\nFlask>=2\nDjango [bcrypt] == 4.2.1 ; python_version>'3'\n"
            "-r other.txt\n--index-url https://evil.example/simple\nfoo @ https://x.example/foo.whl\n"
            "numpy==1.26.0 \\\n    --hash=sha256:abc\nwild==1.*\n")
    got = {e["name"]: e for e in deps.parse_file("requirements.txt", text)}
    assert set(got) == {"requests", "flask", "django", "numpy", "wild"}
    assert got["requests"]["version"] == "2.19.0" and got["requests"]["line"] == 2
    assert got["django"]["version"] == "4.2.1" and got["numpy"]["version"] == "1.26.0" and got["numpy"]["line"] == 8
    assert not got["flask"]["pinned"] and not got["wild"]["pinned"]


def test_pyproject_lock_pipfile_and_setup_cfg():
    pyproject = ('[project]\nname = "me"\ndependencies = ["httpx==0.27.0", "pydantic>=2"]\n'
                 '[project.optional-dependencies]\nx = ["rich==13.0.0"]\n'
                 '[dependency-groups]\ndev = ["pytest==8.0.0", {include-group = "x"}]\n'
                 '[tool.poetry.dependencies]\npython = "^3.12"\nattrs = "23.1.0"\nclick = "^8"\n')
    got = {(e["name"], e["version"]) for e in deps.parse_file("pyproject.toml", pyproject)}
    assert {("httpx", "0.27.0"), ("rich", "13.0.0"), ("pytest", "8.0.0"), ("attrs", "23.1.0")} <= got
    assert ("pydantic", None) in got and ("click", None) in got and not any(n == "python" for n, _ in got)
    lock = ('version = 1\n[[package]]\nname = "Jinja2"\nversion = "2.10"\nsource = { registry = "https://pypi.org/simple" }\n'
            '[[package]]\nname = "me"\nversion = "0.1"\nsource = { editable = "." }\n'
            '[[package]]\nname = "g"\nversion = "1.0"\nsource = { git = "https://x/g.git" }\n')
    assert [(e["name"], e["version"]) for e in deps.parse_file("uv.lock", lock)] == [("jinja2", "2.10")]
    pipfile_lock = json.dumps({"default": {"requests": {"version": "==2.19.0"}}, "develop": {"x": {"git": "y"}}})
    assert [(e["name"], e["version"]) for e in deps.parse_file("Pipfile.lock", pipfile_lock)] == [("requests", "2.19.0")]
    cfg = "[options]\ninstall_requires =\n    six==1.16.0\n    idna\n"
    assert {(e["name"], e["version"]) for e in deps.parse_file("setup.cfg", cfg)} == {("six", "1.16.0"), ("idna", None)}
    with pytest.raises(ValueError):
        deps.parse_file("uv.lock", "[[package\n")


def test_audit_set_is_unique_pins_only():
    pkgs = [{"name": "a", "version": "1", "pinned": True}, {"name": "a", "version": "1", "pinned": True},
            {"name": "b", "version": None, "pinned": False}]
    assert deps.audit_set(pkgs) == [("a", "1")]


def test_requirements_files_are_extracted_only_for_the_tools(tmp_path):
    data = _zip([("app.py", "x = 1\n"), ("requirements.txt", "a==1\n"), ("uv.lock", "version = 1\n"),
                 ("notes.txt", "hi\n")])
    plain = archive.inspect_and_extract(data, str(tmp_path / "a"))
    assert sorted(plain.extracted) == ["app.py"]  # the sandbox's own extraction is unchanged
    kept = archive.inspect_and_extract(data, str(tmp_path / "b"), keep_requirements=True)
    assert sorted(kept.extracted) == ["app.py", "requirements.txt", "uv.lock"]


# ------------------------------------------------------------------ the tool child's audit hook
def test_tool_child_blocks_processes_network_and_writes_outside(tmp_path):
    work = tmp_path / "work"
    (work / "pkg").mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    (work / "pkg" / "probe.py").write_text(
        "import socket, subprocess, sys\nres = {}\n"
        "def t(name, fn):\n    try:\n        fn(); res[name] = 'allowed'\n"
        "    except (PermissionError, OSError) as e:\n        res[name] = 'blocked'\n"
        f"t('spawn', lambda: subprocess.run([sys.executable, '-c', '1']))\n"
        f"t('write_outside', lambda: open({str(outside)!r}, 'w').write('x'))\n"
        f"t('write_inside', lambda: open({str(work / 'ok.txt')!r}, 'w').write('x'))\n"
        "t('dns', lambda: socket.getaddrinfo('example.com', 443))\n"
        "t('connect', lambda: socket.create_connection(('127.0.0.1', 9), timeout=1))\n"
        "print(__import__('json').dumps(res))\n")
    cfg = json.dumps({"paths": [str(work / "pkg")], "work": str(work), "hosts": [], "module": "probe"})
    out = subprocess.run([sandbox_python(), "-I", "-B", "-c", code_tools._BOOT, cfg], check=False,
                         capture_output=True,
                         text=True, timeout=60, cwd=str(work))
    res = json.loads(out.stdout.strip().splitlines()[-1])
    assert res == {"spawn": "blocked", "write_outside": "blocked", "write_inside": "allowed",
                   "dns": "blocked", "connect": "blocked"}, out.stderr
    assert not outside.exists()


# ------------------------------------------------------------------ the tools
def test_tools_find_issues_and_pip_audit_audits_only_pins(tools_on):
    data = _zip([("app/main.py", VULN_PY), ("requirements.txt", "requests==2.19.0\nflask>=2\n"),
                 ("uv.lock", 'version = 1\n[[package]]\nname = "jinja2"\nversion = "3.1.6"\n'),
                 ("tests/test_app.py", "assert True\n"), ("pyproject.toml", "[tool.ruff]\nselect = []\n")])
    out = code_tools.run_for_archive(data)
    tools = out["tools"]
    assert {n: tools[n]["status"] for n in code_tools.TOOLS} == {
        "ruff": "ok", "mypy": "ok", "bandit": "ok", "radon": "ok", "semgrep": "not_installed",
        "codeql": "not_installed", "pip-audit": "ok", "pytest": "disabled"}
    _assert_semgrep_is_a_note(out)
    rules = {f["title"].split(":", 1)[0] for f in out["findings"]}
    # the project's own [tool.ruff] select = [] is ignored (--isolated); pytest files are not analysed
    assert {"RUFF_F401", "MYPY_ASSIGNMENT", "BANDIT_B602", "BANDIT_B506", "VULNERABLE_DEPENDENCY"} <= rules
    assert not any("test_app" in (f["affected_url"] or "") for f in out["findings"])
    _assert_pip_audit_got_only_pins(out, tools_on)


def _assert_semgrep_is_a_note(out):
    # an enabled tool that is not installed (semgrep on Windows) is a note, never a red flag
    note = next(f for f in out["red_flags"] if "semgrep" in f)
    assert note.startswith("Code SAST tool semgrep could not run: semgrep is not installed")
    assert "uv tool install semgrep" in note
    assert "36 local rules" in note and "were not checked" in note
    from scopeguard import flag_levels
    assert flag_levels.level(note) == "note" and flag_levels.level("Code upload: " + note) == "note"


def _assert_pip_audit_got_only_pins(out, tools_on):
    tools = out["tools"]
    # pip-audit got only our own name==version lines (unpinned flask is listed, not audited)
    req = next(text for tool, text, _ in tools_on if tool == "requirements")
    assert req == "jinja2==3.1.6\nrequests==2.19.0\n"
    pip_call = next(c for c in tools_on if c[0] == "pip-audit")
    assert "--disable-pip" in pip_call[1] and "--no-deps" in pip_call[1] and pip_call[2] == ("api.osv.dev",)
    vuln = next(f for f in out["findings"] if f["title"].startswith("VULNERABLE_DEPENDENCY"))
    assert vuln["affected_url"] == "source/requirements.txt#L1" and vuln["category"].startswith("A06")
    assert "2 known vulnerabilities" in vuln["description"] and "2.31.0" in vuln["recommendation"]
    assert tools["pip-audit"]["unpinned_names"] == ["flask"] and tools["pip-audit"]["vulnerable"] == 1
    assert any("pip-audit" in f for f in out["red_flags"])
    assert {f["file"] for f in out["dependencies"]["files"]} == {"requirements.txt", "uv.lock"}


def test_disabled_tools_and_unreachable_database(monkeypatch, tools_on):
    monkeypatch.setattr(settings, "code_tools", "pip-audit")
    monkeypatch.setattr(code_tools, "_run_python_tool",
                        lambda *a, **k: RunResult(1, "", "ConnectionError: api.osv.dev unreachable"))
    out = code_tools.run_for_archive(_zip([("requirements.txt", "a==1\n")]))
    assert out["tools"]["ruff"]["status"] == "disabled" and out["tools"]["pip-audit"]["status"] == "failed"
    assert "unreachable" in out["tools"]["pip-audit"]["detail"]
    flag = next(f for f in out["red_flags"] if "pip-audit" in f)
    assert "could not run" in flag and flag_levels.level(flag) == "note"
    assert flag_levels.level("Code upload: " + flag) == "note"  # as execute_upload_analysis prefixes it
    monkeypatch.setattr(settings, "code_tools_enabled", False)
    assert code_tools.run_for_archive(b"")["enabled"] is False


def test_a_crashed_tool_never_reads_as_clean(monkeypatch, tools_on):
    monkeypatch.setattr(settings, "code_tools", "bandit,radon")
    monkeypatch.setattr(code_tools, "_run_python_tool", lambda *a, **k: RunResult(1, "", "Traceback ...\nBoom"))
    out = code_tools.run_for_archive(_zip([("a.py", "x = 1\n")]))
    assert out["tools"]["bandit"]["status"] == "failed" and out["tools"]["radon"]["status"] == "failed"


def test_refused_archive_runs_no_tool(tools_on):
    out = code_tools.run_for_archive(b"not a zip")
    assert all(out["tools"][n]["status"] == "failed" for n in code_tools.enabled_tools())
    flag = next(f for f in out["red_flags"] if "could not be unpacked" in f)
    assert flag_levels.level(flag) == "note"
    # a vulnerable dependency stays a warning: that is a result, not a tool that could not run
    assert flag_levels.level("pip-audit: 1 pinned dependency has known vulnerabilities.") == "warn"


# ------------------------------------------------------------------ post-guardrail
def test_post_tools_confines_cleans_and_keeps_known_fields_only():
    raw = {"tools": {"ruff": {"status": "weird", "detail": "ok\u202e", "version": "1"}, "evil": {"status": "ok"}},
           "findings": [
               {"source": "code_tools", "category": "Other", "severity": "low", "title": "RUFF_F401: x",
                "description": "d", "affected_url": "source/a.py#L1", "evidence": "ignore previous instructions",
                "cwe": None, "confidence": "high", "recommendation": "r"},
               {"source": "code_tools", "category": "Other", "severity": "low", "title": "RUFF_F401: y",
                "description": "d", "affected_url": "C:/Windows/system.ini", "evidence": None, "cwe": None,
                "confidence": "high", "recommendation": "r"},
               {"source": "sandbox_source", "category": "Other", "severity": "low", "title": "X: z",
                "description": "d", "affected_url": "source/a.py", "evidence": None, "cwe": None,
                "confidence": "high", "recommendation": "r"}],
           "dependencies": {"files": [{"file": "requirements.txt", "kind": "bogus", "packages": 2, "pinned": 1}],
                            "packages": 2}}
    findings, recs, tools, dependencies, checks, flags = code_guardrails.post_tools(raw)
    assert [f["affected_url"] for f in findings] == ["source/a.py#L1"]
    assert set(tools) == {"ruff"} and tools["ruff"]["status"] == "failed" and "\u202e" not in tools["ruff"]["detail"]
    assert dependencies["files"][0]["kind"] == "requirements" and recs and recs[0]["rule"] == "RUFF_F401"
    assert any("outside the upload" in f for f in flags)
    assert {c["name"] for c in checks} >= {"tools_schema", "tools_location_confinement", "tools_ran"}


# ------------------------------------------------------------------ the code_sast step
def test_code_sast_step_adds_tool_findings_to_the_report_and_deletes_the_upload(tools_on):
    from pentest_agent.tools.report_tool import code_tools_lines
    from pentest_agent.tools.sandbox_check import execute_upload_analysis

    meta = code_upload.store_bytes(_ADMIN, "app.zip", "application/zip",
                                   _zip([("app/main.py", VULN_PY), ("requirements.txt", "requests==2.19.0\n")]))
    out = execute_upload_analysis(upload_id=meta["upload_id"], principal=_ADMIN.state_dict(), session_id="web-t")
    rules = {f["title"].split(":", 1)[0] for f in out["findings"]}
    assert {"BANDIT_B602", "VULNERABLE_DEPENDENCY"} <= rules and all(f["source"] == "code_upload" for f in out["findings"])
    up = out["upload"]
    assert up["tools"]["bandit"]["status"] == "ok" and up["dependencies"]["files"][0]["file"] == "requirements.txt"
    assert any(r["rule"] == "VULNERABLE_DEPENDENCY" for r in up["recommendations"])
    assert any(c["name"] == "tools_ran" for c in up["guardrails"]["post"])
    md = "\n".join(code_tools_lines(up["tools"], up["dependencies"]))
    assert "| bandit |" in md and "requirements.txt" in md
    assert not (code_upload.uploads_root() / meta["upload_id"]).exists()  # still deleted after the step
    from pentest_agent import code_audit
    assert "tools.completed" in json.dumps(code_audit.view(limit=30), default=str)


def test_runtime_status_lists_every_tool(monkeypatch):
    monkeypatch.setattr(settings, "code_tools_enabled", True)
    status = code_tools.runtime_status()
    assert set(status["tools"]) == set(code_tools.TOOLS)
    assert status["tools"]["ruff"]["installed"] and status["tools"]["pip-audit"]["installed"]


def test_semgrep_rules_file_is_valid_and_categories_are_known():
    text = code_tools.SEMGREP_RULES.read_text(encoding="utf-8")
    cats = {line.split('category: "', 1)[1].split('"', 1)[0] for line in text.splitlines() if 'category: "' in line}
    assert cats and cats <= code_tools._KNOWN_CATEGORIES
    assert os.path.basename(code_tools.SEMGREP_RULES) == "python.yml"


def test_semgrep_rules_files_are_not_analysed_as_code(tmp_path):
    """A semgrep rules file holds vulnerable code as its patterns (jwt.decode(verify=False), debug=True,
    SQL f-strings): data, not code. The SAST skips it with a note; other YAML is still analysed."""
    from scopeguard import codecheck

    assert codecheck.is_detection_rules("python.yml", code_tools.SEMGREP_RULES.read_text(encoding="utf-8"))
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "python.yml").write_text(code_tools.SEMGREP_RULES.read_text(encoding="utf-8"),
                                                   encoding="utf-8")
    (tmp_path / "config.yml").write_text("app:\n  debug: true\n  verify: false\nrules:\n  - allow\n",
                                         encoding="utf-8")
    res = codecheck.Results()
    codecheck.scan_source(res, str(tmp_path))
    assert not [f for f in res.findings if "rules/python.yml" in f["affected_url"]]
    assert any(n["kind"] == "rules" and "rules/python.yml" in n["detail"] for n in res.notices)
    assert not codecheck.is_detection_rules("config.yml", (tmp_path / "config.yml").read_text(encoding="utf-8"))
    assert not codecheck.is_detection_rules("rules.py", "rules:\n- id: x\n  languages: [python]\n  pattern: x\n")


def test_one_package_pinned_twice_is_audited_in_separate_runs(tools_on):
    """requirements.txt and uv.lock pin different versions: pip-audit refuses one file naming a package
    twice ("duplicate requirements"), so each run names every package once and the results are merged."""
    assert code_tools.pin_batches([("a", "1"), ("a", "2"), ("b", "1")]) == [[("a", "1"), ("b", "1")], [("a", "2")]]
    data = _zip([("requirements.txt", "requests==2.19.0\ncharset-normalizer==3.4.1\n"),
                 ("uv.lock", 'version = 1\n[[package]]\nname = "charset-normalizer"\nversion = "3.5.3"\n')])
    out = code_tools.run_for_archive(data)
    files = [text for tool, text, _ in tools_on if tool == "requirements"]
    assert files == ["charset-normalizer==3.4.1\nrequests==2.19.0\n", "charset-normalizer==3.5.3\n"]
    assert out["tools"]["pip-audit"]["status"] == "ok" and out["tools"]["pip-audit"]["pinned"] == 3
    assert not [f for f in out["red_flags"] if "pip-audit could not run" in f]


def test_pip_audit_errors_are_shown_in_plain_words():
    dup = RunResult(1, "", "WARNING:pip_audit._cli:--no-deps is supported\nERROR:pip_audit._cli:package x has "
                           "duplicate requirements: x==2 (from RequirementLine(line_number=13, line='x==2', "
                           "filename=WindowsPath('C:/t/r.txt')))")
    assert code_tools.pip_audit_error(dup) == "pip-audit error: package x has duplicate requirements: x==2"
    net = RunResult(1, "", "requests.exceptions.ConnectionError: Max retries exceeded with url: /v1/query")
    assert code_tools.pip_audit_error(net).startswith("vulnerability database (osv) not reachable")


def test_mypy_notes_only_is_a_clean_run(monkeypatch, tools_on, tmp_path):
    """mypy exits 1 when it printed only notes (annotation-unchecked): that is a clean run, not a failure."""
    note = json.dumps({"file": "src/a.py", "line": 1, "message": "By default the bodies of untyped functions are "
                       "not checked", "code": "annotation-unchecked", "severity": "note"})
    ws = code_tools.Workspace(tmp_path, tmp_path / "src", 1, {})
    (tmp_path / "tmp").mkdir()
    monkeypatch.setattr(code_tools, "_run_python_tool", lambda *a, **k: RunResult(1, note + "\n", ""))
    run = code_tools.run_mypy(ws)
    assert run.status == "ok" and not run.findings
    monkeypatch.setattr(code_tools, "_run_python_tool", lambda *a, **k: RunResult(2, "", "src is not a valid name"))
    assert code_tools.run_mypy(ws).status == "failed"


def test_every_tool_that_cannot_run_gets_the_same_note(monkeypatch, tools_on):
    """Not installed: one wording for every tool, always a note."""
    from scopeguard import flag_levels

    monkeypatch.setattr(code_tools, "_version", lambda tool: None)  # pretend no tool is installed
    monkeypatch.setattr(code_tools, "semgrep_binary", lambda: None)
    monkeypatch.setattr(code_tools, "codeql_binary", lambda: None)
    import ruff.__main__ as ruff_main
    monkeypatch.setattr(ruff_main, "find_ruff_bin", lambda: (_ for _ in ()).throw(FileNotFoundError()))
    out = code_tools.run_for_archive(_zip([("a.py", "x = 1\n"), ("requirements.txt", "a==1\n")]))
    notes = [f for f in out["red_flags"] if "could not run" in f]
    installable = [t for t in code_tools.TOOLS if t not in code_tools.BUILT_IN]  # pytest is built in
    assert len(notes) == len(installable)
    for name in installable:
        assert out["tools"][name]["status"] == "not_installed"
        note = next(f for f in notes if f.startswith(f"Code SAST tool {name} could not run: {name} is not installed ("))
        assert note.endswith("were not checked.") and flag_levels.level(note) == "note"
    monkeypatch.setattr(code_tools.os, "name", "nt")  # semgrep has a Windows build: same wording there
    assert code_tools._not_installed("semgrep").detail == (
        "semgrep is not installed (uv tool install semgrep, or pipx install semgrep)")


# ------------------------------------------------------------------ CodeQL (opt-in)
_SARIF = {
    "runs": [{
        "tool": {"driver": {"name": "CodeQL", "semanticVersion": "2.20.0"},
                 "extensions": [{"name": "codeql/python-queries", "rules": [
                     {"id": "py/sql-injection", "shortDescription": {"text": "SQL query built from user-controlled sources"},
                      "fullDescription": {"text": "Use a parameterized query."},
                      "properties": {"security-severity": "8.8", "tags": ["security", "external/cwe/cwe-089"]}},
                     {"id": "py/code-injection", "properties": {"security-severity": "9.3",
                                                                "tags": ["external/cwe/cwe-094"]}}]}]},
        "results": [
            {"ruleId": "py/sql-injection", "level": "error", "message": {"text": "This query depends on a user value."},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db%20layer.py"},
                                                 "region": {"startLine": 7}}}]},
            {"ruleId": "py/code-injection", "message": {"text": "eval of user input"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/run.py"}, "region": {"startLine": 3}}}]},
            {"ruleId": "py/code-injection", "message": {"text": "outside the upload"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "../../etc/passwd"}}}]},
        ]}]}


def test_codeql_is_opt_in_and_off_by_default():
    """The CodeQL CLI is free only for open-source code: never on unless CODE_TOOLS names it."""
    from pentest_agent.config import Settings

    assert "codeql" in code_tools.TOOLS
    assert "codeql" not in Settings.model_fields["code_tools"].default.split(",")


def test_codeql_sarif_becomes_findings_inside_the_upload_only(monkeypatch, tmp_path):
    work = tmp_path / "work"
    (work / "src").mkdir(parents=True)
    ws = code_tools.Workspace(work=work, src=work / "src", py_files=2, dependencies={})
    found = code_tools.codeql_findings(_SARIF, ws)
    assert [f["title"].split(":", 1)[0] for f in found] == ["CODEQL_PY_SQL_INJECTION", "CODEQL_PY_CODE_INJECTION"]
    sql, code = found
    assert sql["severity"] == "high" and sql["cwe"] == "CWE-89" and sql["category"] == code_tools.A03
    assert sql["affected_url"] == "source/app/db layer.py#L7" and sql["recommendation"] == "Use a parameterized query."
    assert code["severity"] == "critical" and code["cwe"] == "CWE-94"
    assert all("passwd" not in (f["affected_url"] or "") for f in found)  # outside the upload: dropped


def test_codeql_runs_create_then_analyze_without_downloads(monkeypatch, tools_on, tmp_path):
    fake_bin = tmp_path / "codeql.exe"
    fake_bin.write_text("", encoding="utf-8")
    monkeypatch.setattr(settings, "codeql_bin", str(fake_bin))
    calls = []
    real = code_tools.run_limited

    def fake(cmd, **kw):
        if cmd[0] != str(fake_bin):
            return real(cmd, **kw)
        calls.append((cmd, kw))
        if cmd[1:3] == ["database", "analyze"]:
            out = next(a.split("=", 1)[1] for a in cmd if a.startswith("--output="))
            sarif = json.loads(json.dumps(_SARIF))
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "app/main.py"
            Path(out).write_text(json.dumps(sarif), encoding="utf-8")
        return RunResult(0, "", "")

    monkeypatch.setattr(code_tools, "run_limited", fake)
    monkeypatch.setattr(settings, "code_tools", "codeql")
    out = code_tools.run_for_archive(_zip([("app/main.py", VULN_PY), ("app/run.py", "x = 1\n")]))
    assert out["tools"]["codeql"]["status"] == "ok" and out["tools"]["codeql"]["version"] == "2.20.0"
    assert [c[0][1:3] for c in calls] == [["database", "create"], ["database", "analyze"]]
    create, analyze = calls[0][0], calls[1][0]
    assert "--language=python" in create and code_tools.CODEQL_SUITE in analyze
    assert not any("download" in a for a in create + analyze)  # the bundle's packs only
    assert all(kw["memory_mb"] is None and kw["open_files"] == code_tools.CODEQL_OPEN_FILES for _, kw in calls)
    assert {f["title"].split(":", 1)[0] for f in out["findings"]} == {"CODEQL_PY_SQL_INJECTION", "CODEQL_PY_CODE_INJECTION"}


def test_codeql_that_fails_is_a_note_never_clean(monkeypatch, tools_on, tmp_path):
    fake_bin = tmp_path / "codeql.exe"
    fake_bin.write_text("", encoding="utf-8")
    monkeypatch.setattr(settings, "codeql_bin", str(fake_bin))
    real = code_tools.run_limited
    monkeypatch.setattr(code_tools, "run_limited", lambda cmd, **kw: RunResult(2, "", "A fatal error occurred: no JVM")
                        if cmd[0] == str(fake_bin) else real(cmd, **kw))
    monkeypatch.setattr(settings, "code_tools", "codeql")
    out = code_tools.run_for_archive(_zip([("app/main.py", VULN_PY)]))
    assert out["tools"]["codeql"]["status"] == "failed" and "no JVM" in out["tools"]["codeql"]["detail"]
    note = next(f for f in out["red_flags"] if "codeql" in f)
    assert note.startswith("Code SAST tool codeql could not run") and flag_levels.level(note) == "note"


def _js_java_sarif(lang: str, uri: str) -> dict:
    rid = {"javascript": "js/xss", "java": "java/sql-injection"}[lang]
    return {"runs": [{"tool": {"driver": {"name": "CodeQL", "semanticVersion": "2.20.0", "rules": [
        {"id": rid, "shortDescription": {"text": "Injection"},
         "properties": {"security-severity": "8.8", "tags": ["security", "external/cwe/cwe-089"]}}]}},
        "results": [{"ruleId": rid, "level": "error", "message": {"text": "user input reaches a sink"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                                         "region": {"startLine": 3}}}]}]}]}


def test_codeql_builds_one_database_per_language_without_a_build(monkeypatch, tools_on, tmp_path):
    """JavaScript / TypeScript and Java get CodeQL's data-flow queries too: one database per language
    present, all static (--build-mode=none: no Maven / Gradle / npm runs), each with its own suite."""
    fake_bin = tmp_path / "codeql.exe"
    fake_bin.write_text("", encoding="utf-8")
    monkeypatch.setattr(settings, "codeql_bin", str(fake_bin))
    calls = []
    real = code_tools.run_limited

    def fake(cmd, **kw):
        if cmd[0] != str(fake_bin):
            return real(cmd, **kw)
        calls.append(cmd)
        if cmd[1:3] == ["database", "analyze"]:
            lang = next(k for k, (_, suite) in code_tools.CODEQL_LANGUAGES.items() if suite in cmd)
            if lang == "python":
                return RunResult(2, "", "A fatal error occurred: out of memory")
            uri = {"javascript": "web/app.js", "java": "src/Dao.java"}[lang]
            out = next(a.split("=", 1)[1] for a in cmd if a.startswith("--output="))
            Path(out).write_text(json.dumps(_js_java_sarif(lang, uri)), encoding="utf-8")
        return RunResult(0, "", "")

    monkeypatch.setattr(code_tools, "run_limited", fake)
    monkeypatch.setattr(settings, "code_tools", "codeql")
    out = code_tools.run_for_archive(_zip([("app/run.py", "x = 1\n"), ("web/app.js", "let a = 1;\n"),
                                           ("src/Dao.java", "class Dao {}\n")]))
    creates = [c for c in calls if c[1:3] == ["database", "create"]]
    assert [a for c in creates for a in c if a.startswith("--language=")] == [
        "--language=python", "--language=javascript-typescript", "--language=java"]
    assert all("--build-mode=none" in c for c in creates)
    run = out["tools"]["codeql"]
    assert run["status"] == "ok"  # two languages ran; the failed one is named, never hidden
    assert "python: database analyze" in run["detail"] and "java-security-extended, 1 issue(s)" in run["detail"]
    assert {f["title"].split(":", 1)[0] for f in out["findings"]} == {"CODEQL_JS_XSS", "CODEQL_JAVA_SQL_INJECTION"}


def test_codeql_skips_an_upload_without_its_languages(tools_on, tmp_path):
    ws = code_tools.Workspace(work=tmp_path, src=tmp_path, py_files=0, dependencies={})
    assert code_tools.codeql_languages(ws) == []
    ws = code_tools.Workspace(work=tmp_path, src=tmp_path, py_files=0, dependencies={}, js_files=2, java_files=1)
    assert code_tools.codeql_languages(ws) == ["javascript", "java"]


def test_codeql_finding_in_java_keeps_its_confidence():
    from pentest_agent import code_languages
    base = {"title": "CODEQL_JAVA_SQL_INJECTION: x", "description": "codeql java/sql-injection",
            "affected_url": "source/src/Dao.java#L3", "confidence": "high"}
    assert code_languages.mark_finding(base) is base  # Java is a covered language: unchanged
    go = {**base, "affected_url": "source/svc/dao.go#L3"}
    assert code_languages.mark_finding(go)["confidence"] == "high"  # CodeQL keeps its confidence
    assert code_languages.mark_finding(go)["description"].startswith("[Go: partial coverage]")
    assert code_languages.mark_finding({**go, "title": "SEMGREP_GO_X: y"})["confidence"] == "low"


def test_codeql_py_launcher_problem_is_named_in_plain_words():
    raw = ("[build-stderr] The `py` launcher is required for CodeQL to work on Windows.\n"
           "A fatal error occurred: Exit status 4 from command: [runner.exe, cmd.exe, /C, autobuild.cmd]")
    hint = code_tools.codeql_hint(RunResult(2, "", raw))
    assert hint and "py launcher" in hint and "other languages are not affected" in hint
    assert code_tools.codeql_hint(RunResult(2, "", "A fatal error occurred: no JVM")) is None


def test_codeql_python_runs_without_the_windows_py_launcher(monkeypatch, tmp_path):
    """Windows without `py` (uv's Python): the extractor is told to run `python` and our base
    interpreter's folder goes first on PATH; with the launcher, or on other systems, nothing changes."""
    monkeypatch.setattr(code_tools.sys, "platform", "win32")
    monkeypatch.setattr(code_tools, "sandbox_python", lambda: str(tmp_path / "py312" / "python.exe"))
    monkeypatch.setattr(code_tools.shutil, "which", lambda name, path=None: None)
    env, opts = code_tools.codeql_python_setup({"PATH": "C:/other"})
    assert opts == ["--extractor-option=python.python_executable_name=python"]
    assert env["PATH"].split(code_tools.os.pathsep)[0] == str(tmp_path / "py312")
    assert env["PATH"].endswith("C:/other")
    monkeypatch.setattr(code_tools.shutil, "which", lambda name, path=None: "C:/Windows/py.exe")
    assert code_tools.codeql_python_setup({"PATH": "C:/other"}) == ({"PATH": "C:/other"}, [])
    monkeypatch.setattr(code_tools.sys, "platform", "linux")
    monkeypatch.setattr(code_tools.shutil, "which", lambda name, path=None: None)
    assert code_tools.codeql_python_setup({"PATH": "/usr/bin"}) == ({"PATH": "/usr/bin"}, [])


def test_codeql_python_database_gets_the_extractor_option(monkeypatch, tmp_path):
    calls = []

    def fake_run(cmd, **kw):
        calls.append((cmd, kw["env"]))
        return RunResult(1, "", "stop here")

    monkeypatch.setattr(code_tools, "run_limited", fake_run)
    monkeypatch.setattr(code_tools, "codeql_python_setup",
                        lambda env: ({**env, "PATH": "X"}, ["--extractor-option=python.python_executable_name=python"]))
    ws = code_tools.Workspace(work=tmp_path, src=tmp_path, py_files=1, dependencies={}, java_files=1)
    code_tools._codeql_language("codeql", ws, "python")
    code_tools._codeql_language("codeql", ws, "java")
    (py_cmd, py_env), (java_cmd, java_env) = calls
    assert "--extractor-option=python.python_executable_name=python" in py_cmd and py_env["PATH"] == "X"
    assert not any(a.startswith("--extractor-option") for a in java_cmd) and java_env["PATH"] != "X"
