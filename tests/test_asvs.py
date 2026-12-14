"""OWASP ASVS 5.0.0 mapping (scopeguard.asvs): the requirement table, rule / title / CWE mapping of
every check, per-scan coverage, and the ASVS data in findings, reports, get_scan and the console."""
from __future__ import annotations

import json
from pathlib import Path

import docx
import pytest
from test_report_tool import _sample_report

from pentest_agent import graph
from pentest_agent.scan_service import ScanService
from pentest_agent.schemas import Finding, OwaspCategory, Severity
from pentest_agent.tools.report_tool import (
    _render_markdown,
    render_report_docx,
    render_report_html,
    render_report_pdf,
)
from scopeguard import asvs, codecheck, engine
from scopeguard.report import write_reports

ROOT = Path(__file__).resolve().parent.parent


def _f(title: str, cwe: str | None = None, severity: str = "medium") -> dict:
    return {"title": title, "cwe": cwe, "severity": severity}


# ---------------------------------------------------------------- the requirement table

def test_level_table_is_the_whole_asvs_5_0_0():
    levels = list(asvs.LEVEL_OF.values())
    assert len(asvs.LEVEL_OF) == 345
    assert (levels.count(1), levels.count(2), levels.count(3)) == (70, 183, 92)
    assert {rid.split(".")[0] for rid in asvs.LEVEL_OF} == set(asvs.CHAPTERS)


def test_every_mapped_id_exists_and_has_a_summary():
    used = {i for ids in asvs.RULES.values() for i in ids} | {i for ids in asvs.CWE.values() for i in ids}
    used |= {i for _p, ids, _a in asvs.TITLE_RULES for i in ids}
    assert used <= set(asvs.LEVEL_OF)
    assert used == set(asvs.SUMMARIES)  # no requirement without a summary, no unused summary
    assert all(len(text) <= 90 for text in asvs.SUMMARIES.values())


def test_every_rule_is_mapped_or_deliberately_unmapped():
    rules = ({r[0] for r in engine.JS_RULES} | {r[0] for r in codecheck.BACKEND_RULES}
             | set(codecheck.RECOMMENDATIONS))
    missing = sorted(r for r in rules if r not in asvs.RULES and r not in asvs.UNMAPPED_RULES
                     and not r.startswith(asvs.UNMAPPED_PREFIXES))
    assert not missing, f"add these rules to scopeguard.asvs.RULES or UNMAPPED_RULES: {missing}"
    assert not set(asvs.RULES) & asvs.UNMAPPED_RULES


def test_website_rules_are_the_engine_js_rules():
    assert asvs.WEBSITE_RULES == {r[0] for r in engine.JS_RULES}


# ---------------------------------------------------------------- one finding

@pytest.mark.parametrize(("title", "cwe", "ids"), [
    ("Missing Content-Security-Policy header", "CWE-693", ["V3.4.3"]),
    ("Weak Content-Security-Policy", "CWE-693", ["V3.4.3"]),
    ("Missing X-Content-Type-Options header", "CWE-693", ["V3.4.4"]),
    ("Missing clickjacking protection (X-Frame-Options/frame-ancestors)", "CWE-693", ["V3.4.6"]),
    ("Missing Strict-Transport-Security (HSTS) header", "CWE-523", ["V3.4.1"]),
    ("Cookie 'sessionid' missing HttpOnly attribute", "CWE-1004", ["V3.3.4"]),
    ("Cookie 'sessionid' missing SameSite attribute", "CWE-614", ["V3.3.2"]),
    ("Cookie missing Secure flag", "CWE-614", ["V3.3.1"]),
    ("CORS reflects arbitrary Origin with credentials", "CWE-942", ["V3.4.2"]),
    ("CORS preflight allows untrusted origins to send DELETE", "CWE-942", ["V3.5.2"]),
    ("HTTP TRACE method enabled", "CWE-693", ["V13.4.4"]),
    ("Exposed .git repository metadata", "CWE-538", ["V13.4.1"]),
    ("Exposed environment file (.env)", "CWE-538", ["V13.3.1", "V13.4.7"]),
    ("Possible SQL injection (database error on quote)", "CWE-89", ["V1.2.4"]),
    ("Missing Permissions-Policy header", "CWE-693", []),  # ASVS 5.0 has no such requirement
    ("JS_EVAL: potentially unsafe JavaScript pattern", "CWE-95", ["V1.3.2"]),
    ("[JavaScript, not Python: partial coverage] SQL_STRING_BUILD: SQL built from strings", "CWE-89", ["V1.2.4"]),
    ("STYLE_LINE_TOO_LONG: line longer than 79", "CWE-1078", []),
    ("CONTAINER_RUNS_AS_ROOT: Container image runs as root.", "CWE-250", []),
])
def test_requirements_for_a_finding(title, cwe, ids):
    assert asvs.requirements_for(_f(title, cwe)) == ids


def test_tool_findings_map_by_cwe_not_by_title_words():
    # bandit's description mentions plain HTTP, but its CWE (shell injection) decides
    assert asvs.requirements_for(_f("BANDIT_B602: subprocess over plain HTTP shell=True", "CWE-78")) == ["V1.2.5"]
    assert asvs.requirements_for(_f("SEMGREP_X: something", None)) == []


def test_every_exposed_file_check_maps_to_a_requirement():
    for _path, _sig, _sev, title, cwe in engine.SENSITIVE_PATHS:
        assert asvs.requirements_for(_f(title, cwe)), title


def test_finding_model_fills_keeps_and_checks_asvs():
    base = {"source": "dast_native", "category": OwaspCategory.A05_SECURITY_MISCONFIG, "severity": Severity.LOW,
            "description": "d"}
    assert Finding(title="Missing X-Content-Type-Options header", **base).asvs == ["V3.4.4"]
    assert Finding(title="x", asvs=["V14.2.1"], **base).asvs == ["V14.2.1"]
    assert Finding(title="x", asvs=["V99.1.1", "<b>"], **base).asvs == []  # unknown ids dropped
    reloaded = Finding.model_validate_json(Finding(title="Directory listing enabled", **base).model_dump_json())
    assert reloaded.asvs == ["V13.4.3"]


# ---------------------------------------------------------------- coverage of a scan

def test_coverage_counts_findings_checked_and_not_checked():
    findings = [_f("Missing Content-Security-Policy header", "CWE-693", "medium"),
                _f("Weak Content-Security-Policy", "CWE-693", "high"),
                _f("Missing Permissions-Policy header", "CWE-693", "info")]
    cov = asvs.coverage(findings, ["website"])
    first = cov["requirements"][0]
    assert first == {"id": "V3.4.3", "level": 2, "chapter": "V3 Web Frontend Security",
                     "summary": asvs.SUMMARIES["V3.4.3"], "status": "findings", "findings": 2, "worst": "high"}
    assert all(r["status"] == "checked" for r in cov["requirements"][1:])
    assert cov["mapped_findings"] == 2 and cov["unmapped_findings"] == 1
    assert cov["not_checked"] == 345 - len(cov["requirements"])
    assert sum(x["with_findings"] for x in cov["levels"]) == 1
    assert cov["note"] == asvs.NOTE


def test_quick_profile_does_not_claim_active_checks():
    quick = {r["id"] for r in asvs.coverage([], ["website"], "quick")["requirements"]}
    standard = {r["id"] for r in asvs.coverage([], ["website"], "standard")["requirements"]}
    assert "V3.4.3" in quick and "V1.2.4" not in quick and "V1.2.4" in standard


def test_aggressive_only_checks_count_only_on_aggressive_profiles():
    def checked(profile):
        return {r["id"] for r in asvs.coverage([], ["website"], profile)["requirements"]}
    assert "V1.2.5" not in checked("standard") and "V5.3.1" not in checked("standard")
    assert {"V1.2.5", "V5.3.1", "V5.2.2"} <= checked("aggressive") and "V1.2.5" in checked("auth_deep")


def test_hsts_is_counted_only_for_https_targets():
    def checked(target):
        return {r["id"] for r in asvs.coverage([], ["website"], "standard", target)["requirements"]}
    assert "V3.4.1" in checked("https://example.com")
    assert "V3.4.1" not in checked("http://127.0.0.1:8080")
    assert "V3.4.1" in checked(None)  # unknown scheme: as before
    # a finding always counts, whatever the scheme
    hsts = [_f("Missing Strict-Transport-Security (HSTS) header", "CWE-523")]
    assert asvs.coverage(hsts, ["website"], "standard", "http://x.test")["requirements"][0]["id"] == "V3.4.1"


def test_code_layer_adds_code_rules_and_nothing_ran_checks_nothing():
    website = {r["id"] for r in asvs.coverage([], ["website"])["requirements"]}
    both = {r["id"] for r in asvs.coverage([], ["website", "code"])["requirements"]}
    assert "V9.1.1" in both and "V9.1.1" not in website  # JWT verification: only the source-code rules
    assert asvs.coverage([], [])["requirements"] == []


def test_graph_layers_follow_the_scope_and_the_code_step():
    assert graph.asvs_layers({"scan_scope": "website"}) == ["website"]
    assert graph.asvs_layers({"scan_scope": "website_and_code", "code_report": {"findings": 2}}) == ["website", "code"]
    assert graph.asvs_layers({"scan_scope": "code", "code_report": {"status": "not analysed"}}) == []


# ---------------------------------------------------------------- where it shows

def _report_with_coverage():
    report = _sample_report()
    report.asvs = asvs.coverage(report.findings, ["website"])
    return report


def test_agent_reports_carry_asvs(tmp_path):
    report = _report_with_coverage()
    md = _render_markdown(report)
    assert "## OWASP ASVS 5.0.0 coverage" in md and "**OWASP ASVS 5.0.0:** V3.4.1 (L1)" in md
    html = render_report_html(report)
    assert "OWASP ASVS 5.0.0 coverage" in html and "ASVS: V3.4.1 (L1)" in html
    text = "\n".join(p.text for p in docx.Document(str(render_report_docx(report, tmp_path / "r.docx"))).paragraphs)
    assert "OWASP ASVS 5.0.0 coverage" in text
    assert render_report_pdf(report, tmp_path / "r.pdf").read_bytes().startswith(b"%PDF-")


def test_reports_without_coverage_leave_the_section_out():
    report = _sample_report()  # e.g. a report.json written before the ASVS mapping existed
    assert "ASVS 5.0.0 coverage" not in _render_markdown(report)
    assert "ASVS 5.0.0 coverage" not in render_report_html(report)


def test_cli_reports_carry_asvs(tmp_path):
    result = {"findings": [{"id": "a1", "source": "dast_native", "category": "Other", "severity": "low",
                            "title": "Directory listing enabled", "description": "d", "confidence": "high",
                            "affected_url": "http://127.0.0.1:8080/x", "cwe": "CWE-548"}],
              "crawled_pages": ["http://127.0.0.1:8080/"], "red_flags": [], "external_links_blocked": [],
              "requests_made": 3, "profile": "standard", "duration_seconds": 1.0}
    paths = write_reports(str(tmp_path / "live-1"), "http://127.0.0.1:8080", result, "live")
    data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert data["findings"][0]["asvs"] == ["V13.4.3"]
    assert data["asvs"]["requirements"][0]["id"] == "V13.4.3"
    assert "**ASVS:** V13.4.3 (L2)" in Path(paths["md"]).read_text(encoding="utf-8")
    assert "OWASP ASVS 5.0.0 coverage" in Path(paths["html"]).read_text(encoding="utf-8")


def test_agent_api_findings_and_summary_carry_asvs():
    view = ScanService._finding({"title": "HTTP TRACE method enabled", "severity": "medium", "cwe": "CWE-693"})
    assert view["asvs"] == ["V13.4.4"]
    summary = asvs.summary(asvs.coverage([_f("HTTP TRACE method enabled")], ["website"]))
    assert summary["with_findings"] == ["V13.4.4"] and summary["version"] == "5.0.0"
    assert asvs.summary({}) == {}


def test_console_shows_only_well_formed_asvs_ids():
    app = (ROOT / "src" / "pentest_agent" / "webui" / "app.js").read_text(encoding="utf-8")
    assert "function asvsIds(f)" in app and "OWASP ASVS 5.0" in app
    assert r"/^V\d{1,2}\.\d{1,2}\.\d{1,2}$/" in app
