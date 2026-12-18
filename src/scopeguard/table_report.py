"""Excel (.xlsx) and CSV reports: the findings as a table (stdlib only, no openpyxl).

Same inputs as ``docx_report.build_docx`` / ``pdf_report.build_pdf``. Text from scanned sites is
untrusted, so:

* every cell is plain text: the xlsx writes inline strings (never formulas), and the CSV prefixes a
  value that a spreadsheet would read as a formula (``= + - @``, tab, CR) with ``'`` (CWE-1236);
* control characters that XML 1.0 cannot hold are dropped, and every cell is cut to Excel's limit.

The workbook has four sheets: Summary (meta, severity counts, red flags), Findings (one row per
finding, header frozen, filter on), Sources (the [Sn] citations) and About (the author block). The
CSV holds the Findings table, then the About rows after an empty line.
"""
from __future__ import annotations

import csv
import html
import io
import re
import zipfile
from collections.abc import Sequence
from pathlib import Path

from scopeguard import asvs, branding, flag_levels, frameworks


def escape(text: str) -> str:
    """XML text escaping (& < >), the same as xml.sax.saxutils.escape without importing an XML module."""
    return html.escape(text, quote=False)


ORDER = ["critical", "high", "medium", "low", "info"]
MAX_CELL = 32_000  # Excel holds 32,767 characters in a cell
COLUMNS: tuple[tuple[str, float], ...] = (  # header, column width (characters)
    ("#", 5), ("Severity", 10), ("Title", 44), ("Category", 22), ("CWE", 10), ("ASVS", 18),
    ("Frameworks", 34), ("Confidence", 11), ("Source", 14), ("Affected URL", 44), ("Description", 60),
    ("Evidence", 50), ("Recommendation", 60),
)
_BAD_XML = re.compile("[^\t\n\r -퟿-�]")
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _val(x, key):
    return x.get(key) if isinstance(x, dict) else getattr(x, key, None)


def _text(value) -> str:
    if value is None:
        return ""
    if hasattr(value, "value"):  # enums
        value = value.value
    return _BAD_XML.sub("", str(value))[:MAX_CELL]


def csv_safe(value) -> str:
    """A cell value a spreadsheet will not run as a formula (CWE-1236)."""
    text = _text(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def _sev(f) -> str:
    return _text(_val(f, "severity")).lower()


def finding_rows(findings: list) -> list[list[str]]:
    """One row per finding, most severe first, in :data:`COLUMNS` order."""
    ranked = sorted(findings, key=lambda f: ORDER.index(_sev(f)) if _sev(f) in ORDER else 9)
    rows = []
    for i, f in enumerate(ranked, 1):
        cwe = _val(f, "cwe")
        rows.append([str(i), _sev(f), _text(_val(f, "title")), _text(_val(f, "category")),
                     _text(cwe) if cwe else "", ", ".join(asvs.ids_of(f)),
                     frameworks.compact_text(f), _text(_val(f, "confidence")),
                     _text(_val(f, "source")), _text(_val(f, "affected_url")), _text(_val(f, "description")),
                     _text(_val(f, "evidence")), _text(_val(f, "recommendation"))])
    return rows


def build_csv(path: str | Path, *, findings: list, **_ignored) -> Path:
    """The findings table as CSV (UTF-8 with BOM, so Excel shows accents), then the About rows."""
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow([h for h, _ in COLUMNS])
    for row in finding_rows(findings):
        w.writerow([csv_safe(v) for v in row])
    w.writerow([])
    w.writerow([csv_safe(branding.ABOUT_HEADING)])
    for label, value in branding.about_rows():
        w.writerow([csv_safe(label), csv_safe(value)])
    path = Path(path)
    path.write_text(out.getvalue(), encoding="utf-8-sig", newline="")
    return path


# ----------------------------------------------------------------------------------------- xlsx
def _col(n: int) -> str:
    """0 -> A, 25 -> Z, 26 -> AA."""
    name = ""
    n += 1
    while n:
        n, r = divmod(n - 1, 26)
        name = chr(65 + r) + name
    return name


def _cell(ref: str, value: str, style: int = 0) -> str:
    text = escape(_text(value))
    space = ' xml:space="preserve"' if text != text.strip() or "\n" in text else ""
    return f'<c r="{ref}" t="inlineStr" s="{style}"><is><t{space}>{text}</t></is></c>'


def _sheet(rows: Sequence[Sequence[str]], widths: Sequence[float], *, header: bool = False,
           styles: Sequence[Sequence[int]] | None = None) -> str:
    cols = "".join(f'<col min="{i + 1}" max="{i + 1}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths))
    body = []
    for r, row in enumerate(rows, 1):
        cells = "".join(_cell(f"{_col(c)}{r}", v, (styles[r - 1][c] if styles and c < len(styles[r - 1]) else 0))
                        for c, v in enumerate(row))
        body.append(f'<row r="{r}">{cells}</row>')
    view = ('<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" '
            'state="frozen"/></sheetView></sheetViews>') if header else ""
    last = f"{_col(max(len(widths), 1) - 1)}{max(len(rows), 1)}"
    filt = f'<autoFilter ref="A1:{last}"/>' if header and len(rows) > 1 else ""
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f"{view}<cols>{cols}</cols><sheetData>{''.join(body)}</sheetData>{filt}</worksheet>")


# Styles: 0 = wrapped text (top), 1 = header (bold white on navy), 2 = bold, 3 = title (bold, larger).
_STYLES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
    '<fonts count="4"><font><sz val="11"/><name val="Calibri"/></font>'
    '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
    '<font><b/><sz val="11"/><name val="Calibri"/></font>'
    '<font><b/><sz val="14"/><name val="Calibri"/></font></fonts>'
    '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FF1F3A5F"/><bgColor indexed="64"/></patternFill></fill></fills>'
    '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    '<cellXfs count="4">'
    '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
    '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="center"/></xf>'
    '<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
    '<xf numFmtId="0" fontId="3" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
    "</cellXfs></styleSheet>"
)


def _summary_rows(title: str, target: str, meta: list[tuple[str, str]], findings: list,
                  red_flags: list[str]) -> tuple[list[list[str]], list[list[int]]]:
    rows: list[list[str]] = [[title], ["Target", target]]
    styles: list[list[int]] = [[3], [2, 0]]
    for k, v in meta:
        rows.append([k, v])
        styles.append([2, 0])
    rows.append([])
    styles.append([])
    rows.append(["Severity", "Findings"])
    styles.append([1, 1])
    for s in ORDER:
        rows.append([s, str(sum(1 for f in findings if _sev(f) == s))])
        styles.append([2, 0])
    if red_flags:
        rows.append([])
        styles.append([])
        rows.append(["Level", "Red flags and notes"])
        styles.append([1, 1])
        for flag in flag_levels.ordered(red_flags):
            rows.append([flag_levels.label(flag), flag])
            styles.append([2, 0])
    return rows, styles


def build_xlsx(path: str | Path, *, title: str, target: str, meta: list[tuple[str, str]], findings: list,
               sources: dict[str, dict] | None = None, red_flags: list[str] | None = None, **_ignored) -> Path:
    """The workbook: Summary, Findings, Sources, About."""
    summary, summary_styles = _summary_rows(title, target, meta, findings, red_flags or [])
    table = [[h for h, _ in COLUMNS], *finding_rows(findings)]
    table_styles = [[1] * len(COLUMNS)] + [[0] * len(COLUMNS)] * (len(table) - 1)
    src_rows = [["Id", "Severity", "Title", "Link", "CWE"]] + [
        [sid, _text(s.get("severity")), _text(s.get("title")), _text(s.get("url")), _text(s.get("cwe"))]
        for sid, s in (sources or {}).items()]
    about = [[branding.ABOUT_HEADING], *[[k, v] for k, v in branding.about_rows()]]
    sheets = [
        ("Summary", _sheet(summary, (28, 90), styles=summary_styles)),
        ("Findings", _sheet(table, [w for _, w in COLUMNS], header=True, styles=table_styles)),
        ("Sources", _sheet(src_rows, (8, 10, 50, 60, 12), header=True,
                           styles=[[1] * 5] + [[0] * 5] * (len(src_rows) - 1))),
        ("About", _sheet(about, (14, 100), styles=[[3]] + [[2, 0]] * (len(about) - 1))),
    ]
    files = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
            + "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                      for i in range(1, len(sheets) + 1))
            + '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
            "</Types>"),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
            "</Relationships>"),
        "docProps/core.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            f"<dc:title>{escape(_text(title))[:250]}</dc:title><dc:creator>{escape(branding.AUTHOR)}</dc:creator>"
            "<dc:subject>Automated web security assessment</dc:subject></cp:coreProperties>"),
        "xl/workbook.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
            + "".join(f'<sheet name="{name}" sheetId="{i}" r:id="rId{i}"/>' for i, (name, _) in enumerate(sheets, 1))
            + "</sheets></workbook>"),
        "xl/_rels/workbook.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>'
                      for i in range(1, len(sheets) + 1))
            + f'<Relationship Id="rId{len(sheets) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
            "</Relationships>"),
        "xl/styles.xml": _STYLES,
        **{f"xl/worksheets/sheet{i}.xml": xml for i, (_, xml) in enumerate(sheets, 1)},
    }
    path = Path(path)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, text.encode("utf-8"))
    return path
