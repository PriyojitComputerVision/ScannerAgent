"""Benchmark harness (scripts/benchmark.py): OWASP scoring, CWE families, published-result loaders, the
planted-issue matcher for the website benchmark, ranking and the Excel scorecard. The real run is
``uv run pytest tests/test_benchmark.py --benchmark`` (OWASP BenchmarkPython, fetched into data/benchmarks/)."""
from __future__ import annotations

import importlib.util
import json
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def bench():
    spec = importlib.util.spec_from_file_location("benchmark", ROOT / "scripts" / "benchmark.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["benchmark"] = module  # dataclasses look their module up while the file runs
    try:
        spec.loader.exec_module(module)
        yield module
    finally:
        sys.modules.pop("benchmark", None)


def _cases(bench):
    return [bench.Case("BenchmarkTest00001", "xxe", True, 611), bench.Case("BenchmarkTest00002", "xxe", False, 611),
            bench.Case("BenchmarkTest00003", "cmdi", True, 78), bench.Case("BenchmarkTest00004", "cmdi", False, 78)]


def test_owasp_score_strict_and_relaxed(bench):
    findings = [{"affected_url": "source/testcode/BenchmarkTest00001.py#L9", "cwe": "CWE-776"},
                {"affected_url": "source/testcode/BenchmarkTest00003.py#L4", "cwe": "CWE-78"},
                {"affected_url": "source/testcode/BenchmarkTest00004.py#L4", "cwe": "CWE-78"}]
    strict = bench.score(_cases(bench), findings, relaxed=False)
    relaxed = bench.score(_cases(bench), findings, relaxed=True)
    assert strict["categories"]["xxe"]["tp"] == 0  # CWE-776 is not CWE-611 ...
    assert relaxed["categories"]["xxe"]["tp"] == 1  # ... but the same weakness family
    cmdi = relaxed["categories"]["cmdi"]
    assert (cmdi["tp"], cmdi["fp"], cmdi["score"]) == (1, 1, 0.0)  # flagging the safe case costs the score
    assert relaxed["average"]["score"] == pytest.approx((1.0 + 0.0) / 2)


def test_findings_map_to_test_cases_by_file_or_url(bench):
    assert bench.test_of({"affected_url": "testcode/BenchmarkTest01234.py#L3"}) == "BenchmarkTest01234"
    assert bench.test_of({"affected_url": "http://h:8443/benchmark/xss-00/BenchmarkTest00042?x=1"}) == "BenchmarkTest00042"
    assert bench.test_of({"affected_url": "http://h/benchmark/xss-00/BenchmarkTest00042.html"}) == "BenchmarkTest00042"
    assert bench.test_of({"affected_url": "source/helpers/utils.py#L1"}) is None
    assert bench.cwe_number("CWE-079") == 79 and bench.cwe_number("22") == 22 and bench.cwe_number(None) is None


def test_halves_split_cases_without_overlap(bench):
    cases = _cases(bench)
    tune, hold = bench.select_half(cases, "tune"), bench.select_half(cases, "holdout")
    assert {c.name for c in tune} & {c.name for c in hold} == set()
    assert len(tune) + len(hold) == len(cases)


def test_published_loaders(bench, tmp_path):
    sarif = {"runs": [{"tool": {"driver": {"rules": [{"id": "B324", "properties": {"tags": ["external/cwe/cwe-328"]}}]}},
                       "results": [{"ruleId": "B324", "locations": [{"physicalLocation": {
                           "artifactLocation": {"uri": "testcode/BenchmarkTest00007.py"}, "region": {"startLine": 5}}}]}]}]}
    (tmp_path / "b.sarif").write_text(json.dumps(sarif), encoding="utf-8")
    assert bench.load_sarif(tmp_path / "b.sarif") == [
        {"title": "B324", "cwe": "CWE-328", "affected_url": "testcode/BenchmarkTest00007.py#L5", "snippet": None}]
    bearer = {"findings": [{"id": "python_lang_weak_random", "cwe_ids": ["327", "330"],
                            "filename": "testcode/BenchmarkTest00029.py", "line_number": 56}]}
    (tmp_path / "b.json").write_text(json.dumps(bearer), encoding="utf-8")
    assert [f["cwe"] for f in bench.load_bearer(tmp_path / "b.json")] == ["CWE-327", "CWE-330"]
    current = {"critical": [{"id": "python_lang_avoid_pickle", "cwe_ids": ["502"],
                             "filename": "testcode/BenchmarkTest00078.py", "line_number": 53}], "low": []}
    (tmp_path / "c.json").write_text(json.dumps(current), encoding="utf-8")  # today's layout: by severity
    assert [f["cwe"] for f in bench.load_bearer(tmp_path / "c.json")] == ["CWE-502"]


def test_stale_published_results_are_detected(bench, tmp_path):
    (tmp_path / "testcode").mkdir()
    (tmp_path / "testcode" / "BenchmarkTest00001.py").write_text("a = 1\nvalue = secrets.randbelow(9)\n", encoding="utf-8")
    old = [{"affected_url": "testcode/BenchmarkTest00001.py#L2", "snippet": "value = random.random()\n"}]
    new = [{"affected_url": "/tmp/scan/testcode/BenchmarkTest00001.py#L2", "snippet": "  value = secrets.randbelow(9)"}]
    assert bench.current_match_ratio(old, tmp_path) == 0.0  # made on another version of the file
    assert bench.current_match_ratio(new, tmp_path) == 1.0
    assert bench.current_match_ratio([{"affected_url": "x.py#L1"}], tmp_path) is None  # no snippets: unknown


def test_semgrep_loader_reads_cwe_lists(bench, tmp_path):
    data = {"results": [{"check_id": "python.lang.security.audit.eval-detected", "path": "/src/testcode/BenchmarkTest00009.py",
                         "start": {"line": 3}, "extra": {"metadata": {"cwe": ["CWE-95: Eval Injection"]}}}]}
    (tmp_path / "s.json").write_text(json.dumps(data), encoding="utf-8")
    assert bench.load_semgrep(tmp_path / "s.json") == [
        {"title": "eval-detected", "cwe": "CWE-95", "affected_url": "/src/testcode/BenchmarkTest00009.py#L3"}]


def test_zap_report_and_planted_matching(bench, tmp_path):
    zap = {"site": [{"alerts": [
        {"alert": "Cross Site Scripting (Reflected)", "cweid": "79", "instances": [{"uri": "http://t/search?q=x"}]},
        {"alert": "Content Security Policy (CSP) Header Not Set", "cweid": "693", "instances": [{"uri": "http://t/"}]},
        {"alert": "SQL Injection", "cweid": "89", "instances": [{"uri": "http://t/other"}]}]}]}
    (tmp_path / "zap.json").write_text(json.dumps(zap), encoding="utf-8")
    result = bench.score_simulated(bench.load_zap(tmp_path / "zap.json"))
    assert result["planted"]["Reflected XSS"] and result["planted"]["Missing CSP"]
    assert not result["planted"]["SQL injection"]  # right CWE, wrong page: not the planted issue
    assert result["expected"] == len(bench.PLANTED) == 14


def test_scopeguard_titles_match_every_planted_issue(bench):
    """The findings ScopeGuard reports on the built-in app (titles, CWEs, URLs as in its report) cover
    all 14 planted issues, so the tool-neutral matcher agrees with scopeguard.cli's self-test."""
    base = "http://127.0.0.1:1"
    findings = [("CWE-79", "Reflected input without output encoding (possible XSS)", "/search?q=%3Cm%3E"),
                ("CWE-89", "Possible SQL injection (database error on quote)", "/product"),
                ("CWE-601", "Open redirect", "/redirect"), ("CWE-22", "Path traversal", "/download"),
                ("CWE-538", "Exposed environment file (.env)", "/.env"),
                ("CWE-548", "Directory listing enabled", "/static/"),
                ("CWE-942", "CORS reflects arbitrary Origin with credentials", "/api/data"),
                ("CWE-319", "Password form served over plaintext HTTP", "/login"),
                ("CWE-95", "JS_EVAL: potentially unsafe JavaScript pattern", "/app.js#L5"),
                ("CWE-79", "JS_INNERHTML: potentially unsafe JavaScript pattern", "/app.js#L4"),
                ("CWE-798", "AWS_ACCESS_KEY: potentially unsafe JavaScript pattern", "/app.js#L3"),
                ("CWE-693", "Missing Content-Security-Policy header", ""),
                ("CWE-1004", "Cookie 'sessionid' missing HttpOnly attribute", ""),
                ("CWE-693", "HTTP TRACE method enabled", "/")]
    result = bench.score_simulated([{"cwe": c, "title": t, "affected_url": base + u} for c, t, u in findings])
    assert result["missing"] == []


def test_ranking_shares_positions_on_ties(bench):
    rows = {"a": {"s": 0.5}, "b": {"s": 0.7}, "c": {"s": 0.5}}
    assert [(p, n) for p, n, _ in bench.rank(rows, lambda r: r["s"])] == [(1, "b"), (2, "a"), (2, "c")]


def test_scorecard_workbook_opens(bench, tmp_path):
    path = bench.write_xlsx(tmp_path / "b.xlsx", [("SAST ranking", ["Position", "Engine"], [["1", "x"]]),
                                                  ("Website built-in", ["Tool"], [["=cmd"]])])
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        sheet2 = z.read("xl/worksheets/sheet2.xml").decode()
    assert "xl/worksheets/sheet1.xml" in names and "xl/workbook.xml" in names
    assert "<f>" not in sheet2  # inline strings only, never formulas


def _web_row(bench, fpr):
    avg = {"tpr": 0.01, "fpr": fpr, "score": 0.01 - fpr}
    return {"tool": {"relaxed": {"average": avg}, "strict": {"average": avg}, "tests_with_findings": 3,
                     "findings": 9, "seconds": 1.0}}


def test_a_run_saved_under_its_own_label_gets_a_table_and_a_sheet(bench):
    # A local false-positive check saved with --label benchpy-local used to give a scorecard with only its title.
    rows = {"benchpy-local": _web_row(bench, 0.0), bench.WEB_LABEL: _web_row(bench, 0.2), bench.SIM_LABEL: {}}
    assert bench.web_labels(rows) == [bench.WEB_LABEL, "benchpy-local"]
    md = "\n".join(bench.website_markdown(rows))
    assert md.count("## Website (DAST): OWASP BenchmarkPython web app") == 2
    assert md.count("run `benchpy-local`") == 1
    sheets = [name for name, _, _ in bench.xlsx_tables(None, rows)]
    assert sheets == ["Website BenchmarkPython", "Website benchpy-local"]


def test_sheet_names_are_valid_for_any_label(bench):
    name = bench.web_sheet_name("a/b:c[d]?e*f'g-and-a-very-long-label-indeed")
    assert len(name) <= 31 and not set("\\/?*[]:'") & set(name)


@pytest.mark.benchmark
def test_owasp_benchmark_python(bench):
    """The real run: OWASP BenchmarkPython, our rules + bandit + semgrep, ranked with the published tools."""
    if not (bench.OWASP_PY_DIR / bench.EXPECTED_CSV).exists():
        assert bench.fetch() == 0
    res = bench.sast("all", list(bench.DEFAULT_TOOLS))
    print("\n".join(bench.sast_markdown(res)))
    assert res["coverage"]["not_read_total"] == 0, res["coverage"]
    ranking = {name: pos for pos, name, _ in bench.sast_ranking(res)}
    # Everything ScopeGuard reports together ranks first among the engines scored on the current files.
    assert ranking[bench.OURS] == 1, ranking
    # A published result made on an older version of the test files is never ranked.
    for name, row in res["engines"].items():
        if row.get("published") and row.get("stale"):
            assert name not in ranking


def test_benchmark_runs_leave_the_active_checks_a_request_budget(bench, tmp_path):
    assert bench.dast_budget(60) == 500
    assert bench.dast_budget(1500) == 6000
    env = bench.server_env(tmp_path, 1, False, "x", 1500)
    assert env["DAST_MAX_REQUESTS"] == "6000" and env["MAX_CRAWL_PAGES"] == "1500"
