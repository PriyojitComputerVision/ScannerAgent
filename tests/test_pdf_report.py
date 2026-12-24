"""PDF report (scopeguard.pdf_report) and the author note in every report format."""
from __future__ import annotations

import re
from pathlib import Path

import docx
import pytest
from test_report_tool import _sample_report

from pentest_agent.tools import report_tool
from pentest_agent.tools.report_tool import (
    _render_markdown,
    render_final_report,
    render_report_html,
    render_report_pdf,
)
from scopeguard import pdf_report
from scopeguard.report import AUTHOR, REPORT_NOTE, write_reports


def _pages(data: bytes) -> int:
    return len(re.findall(rb"/Type\s*/Page[^s]", data))


def test_note_names_the_author():
    assert AUTHOR == "Priyojit Chakraborty"
    assert REPORT_NOTE.startswith("Note: ") and REPORT_NOTE.count(AUTHOR) == 1


def test_pdf_report_is_a_pdf_with_logo_links_and_metadata(tmp_path):
    out = render_report_pdf(_sample_report(), tmp_path / "report.pdf")
    data = out.read_bytes()
    assert data.startswith(b"%PDF-") and data.rstrip().endswith(b"%%EOF")
    assert _pages(data) >= 2  # cover + detailed findings
    assert b"/Author (Priyojit Chakraborty)" in data
    assert b"/Creator (ScopeGuard Scanner)" in data
    assert b"/Subtype /Image" in data  # the console favicon on the cover and page headers
    assert b"/URI (https://cwe.mitre.org/data/definitions/79.html)" in data
    assert b"/Dest" in data  # [Sn] citations jump to their source entry


def test_logo_is_the_console_favicon():
    logo = pdf_report.default_logo()
    assert logo is not None and logo.parts[-3:] == ("webui", "favicon", "favicon.png")


def test_pdf_without_logo_still_builds(tmp_path, monkeypatch):
    monkeypatch.setattr(pdf_report, "default_logo", lambda: None)
    data = render_report_pdf(_sample_report(), tmp_path / "report.pdf").read_bytes()
    assert data.startswith(b"%PDF-") and b"/Subtype /Image" not in data


def test_pdf_survives_hostile_content(tmp_path):
    report = _sample_report()
    report.findings[0].evidence = "nul\x00 bell\x07 <script>alert(1)</script> <font size=99> & 中文"
    report.findings[0].title = "<b>bold</b> & <link href='javascript:alert(1)'>x</link>"
    report.findings[0].affected_url = "javascript:alert(1)"
    report.executive_summary = "See [S1] and [S99] <a href='javascript:x'>y</a>"
    data = render_report_pdf(report, tmp_path / "report.pdf").read_bytes()
    assert data.startswith(b"%PDF-")
    assert b"/URI (javascript:" not in data


def test_every_report_format_carries_the_note(tmp_path, monkeypatch):
    monkeypatch.setattr(report_tool.settings, "reports_dir", str(tmp_path))
    report = _sample_report()
    assert _render_markdown(report).rstrip().endswith(f"_{REPORT_NOTE}_")
    assert REPORT_NOTE in render_report_html(report)
    cmd = render_final_report.invoke({"final_report_json": report.model_dump_json()})
    pdf_path = Path(cmd.update["report_pdf_path"])
    assert pdf_path.name == "report.pdf" and pdf_path.read_bytes().startswith(b"%PDF-")
    document = docx.Document(cmd.update["report_docx_path"])
    assert REPORT_NOTE in [p.text for p in document.paragraphs]
    assert document.core_properties.author == AUTHOR
    html = Path(cmd.update["report_html_path"]).read_text(encoding="utf-8")
    assert 'href="report.pdf" download="s1.pdf"' in html


def test_cli_reports_include_pdf_and_note(tmp_path):
    result = {"findings": [{"severity": "high", "title": "Reflected XSS", "category": "A03:2021-Injection",
                            "confidence": "high", "source": "dast_native", "description": "d",
                            "affected_url": "http://127.0.0.1:8080/x", "cwe": "CWE-79"}],
              "crawled_pages": ["http://127.0.0.1:8080/"], "red_flags": [], "external_links_blocked": [],
              "requests_made": 3, "profile": "standard", "duration_seconds": 1.0}
    paths = write_reports(str(tmp_path / "live-1"), "http://127.0.0.1:8080", result, "live")
    assert Path(paths["pdf"]).read_bytes().startswith(b"%PDF-")
    assert Path(paths["md"]).read_text(encoding="utf-8").rstrip().endswith(f"_{REPORT_NOTE}_")
    assert REPORT_NOTE in Path(paths["html"]).read_text(encoding="utf-8")


@pytest.mark.repo_files  # chatbots/ is not in the Docker image
def test_every_place_that_lists_report_files_knows_the_pdf():
    """The PDF is wired everywhere a report file is named: state, audit hashes, agent API, WS links,
    viewers, the console and the chatbot."""
    from pentest_agent import audit_log, scan_service, schemas, websocket_server
    from scopeguard import report

    assert "report.pdf" in report.DOWNLOADABLE and "report.pdf" in report.REPORT_FILE_NAMES
    assert ("PDF", "report.pdf") in report.HTML_DOWNLOADS
    assert audit_log._REPORT_KEYS["report_pdf_path"] == "report.pdf"
    assert scan_service._REPORT_PATH_KEYS["pdf"] == "report_pdf_path"
    assert schemas.REPORT_LINK_FILES["report_pdf_url"] == "report.pdf"
    assert "report_pdf_url" in schemas.ReportLinks.model_fields
    assert "report_pdf_path" in websocket_server._REPORT_PATH_KEYS  # never streamed as a server path
    assert websocket_server._REPORT_FILES["report.pdf"] == "application/pdf"
    root = Path(__file__).resolve().parents[1]
    console = (root / "src/pentest_agent/webui/app.js").read_text(encoding="utf-8")
    assert "pdf: 'report.pdf'" in console and "'report_pdf_url'" in console
    assert console.count(r"report\.(html|md|json|docx|pdf|xlsx|csv)$") == 2
    for chat in ("chatbots/ui/serve_ui.py", "chatbots/mcp_chatbot/scopeguard_common.py", "chatbots/ui/static/app.js"):
        assert "docx|pdf|xlsx|csv)" in (root / chat).read_text(encoding="utf-8"), chat


def test_web_ui_lists_the_pdf_of_a_report(tmp_path, monkeypatch):
    from pentest_agent import web_ui

    monkeypatch.setattr(web_ui.settings, "reports_dir", str(tmp_path))
    folder = tmp_path / "sess-7"
    folder.mkdir()
    for name in ("report.html", "report.pdf", "report.md"):
        (folder / name).write_text("x", encoding="utf-8")
    assert web_ui._summarize_report(folder)["files"] == ["report.html", "report.pdf", "report.md"]


def test_audit_record_hashes_the_pdf(tmp_path):
    from pentest_agent import audit_log

    pdf = tmp_path / "report.pdf"
    pdf.write_bytes(b"%PDF-1.4 test")
    rec = audit_log.record_from_state({"session_id": "s1", "report_pdf_path": str(pdf)})
    assert "report.pdf" in str(rec)


def test_the_about_section_and_the_closing_note_stay_on_one_page():
    """The note once landed alone on the last page: About + note are one KeepTogether block."""
    from scopeguard.pdf_writer import KeepTogether

    d = pdf_report._Pdf()
    flow = pdf_report._closing(d, pdf_report.default_logo())
    last = flow[-1]
    assert isinstance(last, KeepTogether)
    inner = last.items
    assert inner[-1] is not None and len(inner) >= 3  # heading, about row, gap, note
