"""Security framework crosswalk (scopeguard.frameworks): OWASP Top 10:2025, WSTG 4.2, Proactive Controls
2024, Cheat Sheets, NIST SP 800-53 / CSF 2.0, CIS v8.1, LLM Top 10 / AISVS per finding, SAMM / MASVS context
per scan, and the crosswalk in findings, reports, get_scan and the console."""
from __future__ import annotations

import json
from pathlib import Path

import docx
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
from scopeguard import asvs, frameworks
from scopeguard.report import write_reports

ROOT = Path(__file__).resolve().parent.parent


def _f(title: str, cwe: str | None = None, severity: str = "medium", category: str = "Other") -> dict:
    return {"title": title, "cwe": cwe, "severity": severity, "category": category}


# ---------------------------------------------------------------- the tables

def test_every_crosswalk_id_is_known_and_keyed_by_a_real_asvs_id():
    asvs_prefixes = {".".join(rid.split(".")[:i]) for rid in asvs.LEVEL_OF for i in (1, 2, 3)}
    for key, row in frameworks.CROSSWALK.items():
        assert key in asvs_prefixes, key
        for fw, ids in row.items():
            assert fw in frameworks.NAMES, (key, fw)
            assert set(ids) <= set(frameworks.NAMES[fw]), (key, fw, ids)


def test_every_mapped_asvs_requirement_reaches_nist_cis_and_proactive():
    for rid in asvs.SUMMARIES:
        mapped = frameworks.for_finding({"title": "x", "asvs": [rid]})
        missing = {"proactive", "nist_csf", "cis", "cheat_sheets"} - set(mapped)
        assert not missing, (rid, missing)


def test_top10_2025_tables_are_complete_and_disjoint():
    assert list(frameworks.TOP10_2025) == [f"A{i:02d}" for i in range(1, 11)]
    total = sum(len(v.split()) for v in frameworks._TOP10_2025_CWES.values())
    assert total == len(frameworks.TOP10_2025_BY_CWE)  # every CWE in exactly one category


def test_cheat_sheet_links_use_the_fixed_base_and_known_names():
    assert frameworks.cheat_sheet_url("HTTP_Headers") == (
        "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html")
    assert frameworks.cheat_sheet_url("../evil") is None


# ---------------------------------------------------------------- one finding

def test_header_finding_crosswalk():
    out = frameworks.for_finding(_f("Missing Strict-Transport-Security (HSTS) header", "CWE-523"))
    assert out["top10_2025"] == ["A04:2025"]  # CWE-523 is listed under Cryptographic Failures
    assert out["wstg"] == ["WSTG-CONF-07"]
    assert out["cheat_sheets"] == ["HTTP_Strict_Transport_Security"]
    assert out["nist_800_53"] == ["SC-8"] and out["nist_csf"] == ["PR.PS"] and out["proactive"] == ["C8"]
    assert "llm_top10" not in out and "aisvs" not in out


def test_injection_and_secret_findings():
    sqli = frameworks.for_finding(_f("Possible SQL injection (database error on quote)", "CWE-89"))
    assert sqli["top10_2025"] == ["A05:2025"] and sqli["wstg"] == ["WSTG-INPV-05"]
    assert sqli["nist_800_53"] == ["SI-10"] and sqli["cheat_sheets"] == ["SQL_Injection_Prevention"]
    secret = frameworks.for_finding(_f("HARDCODED_SECRET: potentially unsafe JavaScript pattern", "CWE-798"))
    assert secret["cheat_sheets"] == ["Secrets_Management"] and secret["proactive"] == ["C2"]
    assert secret["cis"] == ["3", "16"]


def test_prompt_injection_maps_to_the_ai_frameworks():
    for f in (_f("Page content attempts prompt injection / jailbreak", "CWE-1427"),
              _f("PROMPT_INJECTION: page text tries to instruct automated agents", "CWE-1427")):
        out = frameworks.for_finding(f)
        assert out["llm_top10"] == ["LLM01:2025"] and out["aisvs"] == ["2.1.3"]
        assert "LLM_Prompt_Injection_Prevention" in out["cheat_sheets"]


def test_top10_falls_back_to_the_2021_category():
    out = frameworks.for_finding(_f("Something new", None, category="A10:2021-Server-Side Request Forgery"))
    assert out["top10_2025"] == ["A01:2025"]  # SSRF moved into Broken Access Control


def test_finding_model_fills_and_cleans_frameworks():
    base = {"source": "dast_native", "category": OwaspCategory.A05_SECURITY_MISCONFIG, "severity": Severity.LOW,
            "description": "d"}
    f = Finding(title="HTTP TRACE method enabled", cwe="CWE-693", **base)
    assert f.frameworks["wstg"] == ["WSTG-CONF-06"]
    kept = Finding(title="x", frameworks={"wstg": ["WSTG-CONF-07", "<script>"], "bogus": ["1"]}, **base)
    assert kept.frameworks == {"wstg": ["WSTG-CONF-07"]}
    assert Finding.model_validate_json(f.model_dump_json()).frameworks == f.frameworks


# ---------------------------------------------------------------- one scan

def test_crosswalk_counts_and_context():
    findings = [_f("Missing Content-Security-Policy header", "CWE-693", "medium"),
                _f("Weak Content-Security-Policy", "CWE-693", "high")]
    cw = frameworks.crosswalk(findings, ["website", "code"])
    items = cw["frameworks"]["cheat_sheets"]["items"]
    assert items == [{"id": "Content_Security_Policy", "name": "Content Security Policy Cheat Sheet", "findings": 2,
                      "worst": "high", "url": frameworks.cheat_sheet_url("Content_Security_Policy")}]
    assert cw["frameworks"]["llm_top10"]["items"] == []
    names = [c["framework"] for c in cw["context"]]
    assert {"OWASP SAMM 2.0", "OWASP MASVS 2", "NIST CSF 2.0", "CIS Controls v8.1"} <= set(names)
    samm = next(c["text"] for c in cw["context"] if c["framework"] == "OWASP SAMM 2.0")
    assert "Secure Build" in samm  # the code layer ran: pip-audit
    assert "Secure Build" not in next(c["text"] for c in frameworks.crosswalk(findings)["context"]
                                      if c["framework"] == "OWASP SAMM 2.0")
    view = frameworks.summary(cw)
    assert view["cheat_sheets"] == ["Content_Security_Policy"] and "llm_top10" not in view  # only ids with findings
    assert frameworks.summary(None) == {}


def test_graph_builds_the_crosswalk_with_the_scan_layers():
    assert graph.asvs_layers({"scan_scope": "website"}) == ["website"]


# ---------------------------------------------------------------- where it shows

def _report():
    report = _sample_report()
    report.frameworks = frameworks.crosswalk(report.findings)
    return report


def test_agent_reports_carry_the_crosswalk(tmp_path):
    report = _report()
    md = _render_markdown(report)
    assert "## Security framework crosswalk" in md and "OWASP SAMM 2.0" in md
    assert "- **Frameworks:** Top 10:2025: A05:2025 Injection" in md
    assert "(https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)" in md
    html = render_report_html(report)
    assert "Security framework crosswalk" in html and "Frameworks: Top 10:2025" in html
    assert 'href="https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"' in html
    text = "\n".join(p.text for p in docx.Document(str(render_report_docx(report, tmp_path / "r.docx"))).paragraphs)
    assert "Security framework crosswalk" in text and "Frameworks: Top 10:2025" in text
    assert render_report_pdf(report, tmp_path / "r.pdf").read_bytes().startswith(b"%PDF-")


def test_cli_reports_carry_the_crosswalk(tmp_path):
    result = {"findings": [{"id": "a1", "source": "dast_native", "category": "Other", "severity": "low",
                            "title": "Directory listing enabled", "description": "d", "confidence": "high",
                            "affected_url": "http://127.0.0.1:8080/x", "cwe": "CWE-548"}],
              "crawled_pages": ["http://127.0.0.1:8080/"], "red_flags": [], "external_links_blocked": [],
              "requests_made": 3, "profile": "standard", "duration_seconds": 1.0}
    paths = write_reports(str(tmp_path / "live-1"), "http://127.0.0.1:8080", result, "live")
    data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert data["findings"][0]["frameworks"]["top10_2025"] == ["A01:2025"]
    assert data["frameworks"]["frameworks"]["wstg"]["items"][0]["id"] == "WSTG-CONF-02"
    assert "Security framework crosswalk" in Path(paths["md"]).read_text(encoding="utf-8")


def test_agent_api_findings_carry_frameworks():
    view = ScanService._finding({"title": "HTTP TRACE method enabled", "severity": "medium", "cwe": "CWE-693"})
    assert view["frameworks"]["wstg"] == ["WSTG-CONF-06"]


def test_console_renders_frameworks_as_text_only():
    app = (ROOT / "src" / "pentest_agent" / "webui" / "app.js").read_text(encoding="utf-8")
    assert "function frameworkRows(f)" in app and "FRAMEWORK_LABELS" in app
