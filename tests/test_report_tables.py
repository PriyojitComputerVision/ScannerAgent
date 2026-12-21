"""Excel + CSV reports, the report logo and the "About the author" section (every format)."""

from __future__ import annotations

import csv
import io
import zipfile
from pathlib import Path

import pytest
from test_report_tool import _sample_report

from scopeguard import branding, report, table_report

HEADERS = [name for name, _width in table_report.COLUMNS]

FINDINGS = [
    {"title": "Missing CSP", "severity": "low", "category": "A05", "cwe": "CWE-693",
     "affected_url": "https://example.com/", "description": "No header.", "evidence": "none",
     "recommendation": "Add one."},
    {"title": "=HYPERLINK(\"http://evil\")", "severity": "critical", "category": "A03",
     "affected_url": "https://example.com/x", "description": "+cmd|' /C calc'!A0",
     "evidence": "@SUM(1)", "recommendation": "-1+1"},
]
META = [("Target", "https://example.com/"), ("Profile", "standard")]


def _csv_rows(path: Path) -> list[list[str]]:
    text = path.read_bytes().decode("utf-8-sig")
    return list(csv.reader(io.StringIO(text)))


def test_csv_lists_every_finding_most_severe_first_and_ends_with_about(tmp_path):
    path = table_report.build_csv(tmp_path / "report.csv", findings=FINDINGS)
    assert path.read_bytes().startswith(b"\xef\xbb\xbf")  # BOM: Excel opens it as UTF-8
    rows = _csv_rows(path)
    assert rows[0] == HEADERS
    assert rows[1][1].lower() == "critical" and rows[2][1].lower() == "low"
    flat = [c for r in rows for c in r]
    assert flat.count(branding.AUTHOR) >= 1 and flat.count(branding.WEBSITE) == 1


def test_csv_never_starts_a_cell_with_a_formula(tmp_path):
    rows = _csv_rows(table_report.build_csv(tmp_path / "report.csv", findings=FINDINGS))
    for cell in (c for r in rows for c in r):
        assert not cell or cell[0] not in "=+-@\t\r", cell
    critical = rows[1]
    assert critical[2].startswith("'=") and critical[-3].startswith("'+") and critical[-2].startswith("'@")


def test_xlsx_is_a_valid_workbook_with_four_sheets(tmp_path):
    path = table_report.build_xlsx(tmp_path / "report.xlsx", title="T", target="https://example.com/",
                                   meta=META, findings=FINDINGS,
                                   sources={"S1": {"title": "Missing CSP", "url": "https://example.com/"}},
                                   red_flags=["Recon slowed down"])
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        assert {"[Content_Types].xml", "xl/workbook.xml", "xl/styles.xml", "docProps/core.xml"} <= names
        assert {f"xl/worksheets/sheet{i}.xml" for i in range(1, 5)} <= names
        book = z.read("xl/workbook.xml").decode()
        for sheet in ("Summary", "Findings", "Sources", "About"):
            assert book.count(f'name="{sheet}"') == 1
        findings = z.read("xl/worksheets/sheet2.xml").decode()
        assert findings.count("autoFilter") == 1 and findings.count('t="inlineStr"') > 0
        assert findings.count("<f>") == 0  # never a formula cell
        about = z.read("xl/worksheets/sheet4.xml").decode()
        assert about.count(branding.AUTHOR) >= 1
        assert z.read("docProps/core.xml").decode().count(branding.AUTHOR) == 1


def test_xlsx_has_bold_borders_colours_and_the_about_box_with_photo_and_links(tmp_path):
    import re

    path = table_report.build_xlsx(tmp_path / "r.xlsx", title="T", target="https://example.com/", meta=META,
                                   findings=FINDINGS, red_flags=["Recon slowed down"])
    with zipfile.ZipFile(path) as z:
        styles = z.read("xl/styles.xml").decode()
        summary = z.read("xl/worksheets/sheet1.xml").decode()
        findings = z.read("xl/worksheets/sheet2.xml").decode()
        about = z.read("xl/worksheets/sheet4.xml").decode()
        names = set(z.namelist())
        rels = z.read("xl/worksheets/_rels/sheet4.xml.rels").decode()
    # bold (medium / thick) navy borders on headers and the title, thin lines on every other cell
    assert styles.count('style="medium"') >= 4 and styles.count('style="thick"') == 1
    assert styles.count('style="thin"') >= 4
    for fill in table_report.SEVERITY_FILL.values():  # the severities are coloured like the Word / PDF badges
        assert styles.count(f'rgb="FF{fill}"') == 1
    # severity cells use their badge style
    crit = table_report.SEVERITY_STYLE["critical"]
    assert re.search(rf'<c r="B2" t="inlineStr" s="{crit}"><is><t>critical</t>', findings)
    # About: on the Summary sheet and on its own sheet, with clickable links and the photo
    for sheet in (summary, about):
        assert sheet.count(branding.AUTHOR) >= 1 and sheet.count("<hyperlink ") == len(branding.ABOUT_LINKS)
    for _label, url in branding.ABOUT_LINKS:
        assert rels.count(f'Target="{url}"') == 1
    if branding.logo_path() is not None:
        assert "xl/media/author.jpeg" in names and about.count("<drawing ") == 1
        assert summary.count("<drawing ") == 1


def test_xlsx_is_deterministic(tmp_path):
    kw = {"title": "T", "target": "https://example.com/", "meta": META, "findings": FINDINGS}
    a = table_report.build_xlsx(tmp_path / "a.xlsx", **kw).read_bytes()
    b = table_report.build_xlsx(tmp_path / "b.xlsx", **kw).read_bytes()
    assert a == b


def test_xlsx_drops_control_characters(tmp_path):
    bad = [{**FINDINGS[0], "evidence": "a\x00b\x1bc"}]
    path = table_report.build_xlsx(tmp_path / "r.xlsx", title="T", target="t", meta=[], findings=bad)
    with zipfile.ZipFile(path) as z:
        xml = z.read("xl/worksheets/sheet2.xml").decode()
    assert xml.count("\x00") == 0 and xml.count("\x1b") == 0 and xml.count("abc") == 1


def test_report_tables_list_the_new_files():
    for name in ("report.xlsx", "report.csv"):
        assert name in report.REPORT_FILE_NAMES and name in report.DOWNLOADABLE and name in report.MEDIA_TYPES
    assert ("Excel", "report.xlsx") in report.HTML_DOWNLOADS and ("CSV", "report.csv") in report.HTML_DOWNLOADS


def test_report_viewers_allow_only_inline_images():
    from pentest_agent import websocket_server

    assert report.REPORT_CSP.count("img-src data:") == 1 and report.REPORT_CSP.count("script-src") == 0
    assert websocket_server._VIEW_HEADERS["Content-Security-Policy"] == report.REPORT_CSP
    assert websocket_server._REPORT_FILES["report.xlsx"] == report.MEDIA_TYPES["report.xlsx"]
    assert {"report_xlsx_path", "report_csv_path"} <= websocket_server._REPORT_PATH_KEYS


def test_html_report_shows_the_logo_and_ends_with_about():
    html = report.render_html(title="T", meta=META, summary="s", findings=FINDINGS, sources={},
                              red_flags=[], blocked=[])
    uri = branding.logo_data_uri()
    assert uri.startswith("data:image/") and html.count(uri) >= 1
    about = html.index(branding.ABOUT_HEADING)
    assert about < html.index(report.REPORT_NOTE)
    for _label, url in branding.ABOUT_LINKS:
        assert html.count(url) >= 1


def test_markdown_report_ends_with_about():
    md = "\n".join(branding.about_markdown())
    assert md.count(branding.ABOUT_HEADING) == 1 and md.count(branding.WEBSITE) == 1


def test_agent_report_writes_every_format_with_about(tmp_path, monkeypatch):
    from pentest_agent.tools import report_tool

    monkeypatch.setattr(report_tool.settings, "reports_dir", str(tmp_path))
    rep = _sample_report()
    xlsx, csv_path = report_tool.render_report_tables(rep, tmp_path)
    assert zipfile.is_zipfile(xlsx) and _csv_rows(csv_path)[0] == HEADERS
    assert report_tool._render_markdown(rep).count(branding.ABOUT_HEADING) == 1


def test_word_report_has_logo_and_about(tmp_path):
    pytest.importorskip("docx")
    from scopeguard.docx_report import build_docx

    path = build_docx(tmp_path / "r.docx", title="T", target="https://example.com/", meta=META, summary="s",
                      findings=FINDINGS, sources={}, red_flags=[], blocked=[])
    with zipfile.ZipFile(path) as z:
        media = [n for n in z.namelist() if n.startswith("word/media/")]
        body = z.read("word/document.xml").decode()
        header = "".join(z.read(n).decode() for n in z.namelist() if n.startswith("word/header"))
    assert media, "the logo is embedded"
    assert body.count(branding.ABOUT_HEADING) == 1 and header.count("<pic:pic") == 1
    assert body.index(branding.ABOUT_HEADING) < body.index("generated by ScopeGuard Scanner")


def test_word_tables_have_bold_borders_and_about_is_a_framed_box(tmp_path):
    pytest.importorskip("docx")
    import re

    from scopeguard.docx_report import ABOUT_LINE, ACCENT, build_docx

    path = build_docx(tmp_path / "r.docx", title="T", target="https://example.com/", meta=META, summary="s",
                      findings=FINDINGS, sources={}, red_flags=["Recon slowed down"], blocked=[])
    with zipfile.ZipFile(path) as z:
        body = z.read("word/document.xml").decode()
    tables = re.findall(r"<w:tbl>.*?</w:tbl>", body, flags=re.DOTALL)
    assert len(tables) >= 4
    for t in tables:  # every table: a bold (>= 1.5 pt) outer border, placed where Word's schema wants it
        pr = re.search(r"<w:tblPr>.*?</w:tblPr>", t, flags=re.DOTALL).group(0)
        top = re.search(r'<w:top w:val="single" w:sz="(\d+)"', pr)
        assert top and int(top.group(1)) >= 12
        if "<w:tblCellMar>" in pr:
            assert pr.index("<w:tblBorders>") < pr.index("<w:tblCellMar>")
        if "<w:tblLook" in pr and "<w:tblCellMar>" in pr:
            assert pr.index("<w:tblCellMar>") < pr.index("<w:tblLook")
    assert sum(t.count(f'w:color="{ACCENT}"') >= 4 for t in tables) >= 3
    about = [t for t in tables if t.count(branding.AUTHOR)]
    assert len(about) == 1 and about[0].count(f'w:color="{ABOUT_LINE}"') >= 4
    if branding.logo_path() is not None:
        assert about[0].count("<pic:pic") == 1


def test_pdf_report_ends_with_about(tmp_path):
    pytest.importorskip("reportlab")
    from scopeguard.pdf_report import build_pdf

    path = build_pdf(tmp_path / "r.pdf", title="T", target="https://example.com/", meta=META, summary="s",
                     findings=FINDINGS, sources={}, red_flags=[], blocked=[])
    data = path.read_bytes()
    assert data.count(branding.WEBSITE.encode()) >= 1


def test_cli_reports_include_excel_and_csv(tmp_path):
    result = {"findings": [{**f, "id": f"f{i}", "source": "dast_native", "confidence": "high"}
                           for i, f in enumerate(FINDINGS)],
              "crawled_pages": ["https://example.com/"], "red_flags": [], "external_links_blocked": [],
              "requests_made": 3, "profile": "standard", "duration_seconds": 1.0}
    paths = report.write_reports(str(tmp_path / "live-1"), "https://example.com", result, "live")
    assert Path(paths["xlsx"]).name == "report.xlsx" and Path(paths["csv"]).name == "report.csv"



def test_pdf_about_shows_the_photo():
    pytest.importorskip("reportlab")
    from scopeguard import pdf_report

    d = pdf_report._Pdf()
    with_photo = pdf_report._about(d, pdf_report.default_logo())
    without = pdf_report._about(d, None)
    assert len(with_photo) == 2 and type(with_photo[1]).__name__ == "Table"  # photo beside the text
    assert len(without) == 4  # heading, name, text, links


def test_word_findings_built_in_staging_keep_their_order_links_and_section(tmp_path):
    """Findings and sources are built in a staging body and moved into the document (linear time):
    the blocks keep their order, the section properties stay last, and every link still resolves."""
    pytest.importorskip("docx")
    import re

    import docx

    from scopeguard import citations
    from scopeguard.docx_report import build_docx

    findings = [{"title": f"Issue {i:03d}", "severity": ("high", "low")[i % 2], "cwe": "CWE-79",
                 "affected_url": f"https://example.com/p{i}", "description": "d", "evidence": "e",
                 "recommendation": "r"} for i in range(40)]
    sources = citations.build_sources(findings)
    path = build_docx(tmp_path / "r.docx", title="T", target="https://example.com/", meta=META, summary="s [S1]",
                      findings=findings, sources=sources, red_flags=[], blocked=[])
    document = docx.Document(str(path))
    body = document.element.body
    assert body[-1].tag.endswith("}sectPr"), "the section properties stay the body's last child"
    headings = [p.text for p in document.paragraphs if p.style.name == "Heading 3"]
    ranked = [f["title"] for f in sorted(findings, key=lambda f: f["severity"] != "high")]
    assert [re.sub(r"^.*F-\d+\s+|\s+\[S\d+\]$", "", h) for h in headings] == ranked
    assert len(document.tables) >= len(findings), "every finding keeps its detail grid"
    with zipfile.ZipFile(path) as z:
        xml = z.read("word/document.xml").decode()
        rels = z.read("word/_rels/document.xml.rels").decode()
    for rid in set(re.findall(r'<w:hyperlink r:id="(rId\d+)"', xml)):
        assert rels.count(f'Id="{rid}"') == 1, rid
    bookmarks = set(re.findall(r'w:bookmarkStart w:id="\d+" w:name="(src_S\d+)"', xml))
    assert bookmarks == {f"src_{sid}" for sid in sources}
    assert set(re.findall(r'w:anchor="(src_S\d+)"', xml)) <= bookmarks
