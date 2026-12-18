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


# Cell styles (the cellXfs index in _STYLES). Every table cell has a border; headers and the title
# have a bold (medium / thick) navy one; severities are coloured badges like in the Word and PDF reports.
PLAIN, HEADER, KEY, TITLE, BODY, BODY_ALT, LINK, ABOUT_TITLE, ABOUT_TEXT = 0, 1, 2, 3, 4, 5, 6, 7, 8
SEVERITY_STYLE = {"critical": 9, "high": 10, "medium": 11, "low": 12, "info": 13}
SEVERITY_FILL = {"critical": "7B1E1E", "high": "C0392B", "medium": "D68910", "low": "2E86C1", "info": "7F8C8D"}
LEVEL_SEVERITY = {"error": "high", "warn": "medium", "note": "low"}  # red-flag level -> badge colour
NAVY, LINE, KEY_FILL, ZEBRA, ABOUT_FILL = "1F3A5F", "8A94A6", "E8EDF3", "F5F7FA", "EAF7F2"


def _border(color: str, weight: str, sides: tuple[str, ...] = ("left", "right", "top", "bottom")) -> str:
    parts = "".join(f'<{s} style="{weight}"><color rgb="FF{color}"/></{s}>' if s in sides else f"<{s}/>"
                    for s in ("left", "right", "top", "bottom"))
    return f"<border>{parts}<diagonal/></border>"


def _fill(color: str) -> str:
    return f'<fill><patternFill patternType="solid"><fgColor rgb="FF{color}"/><bgColor indexed="64"/></patternFill></fill>'


def _xf(font: int, fill: int, border: int, align: str = '<alignment vertical="top" wrapText="1"/>') -> str:
    return (f'<xf numFmtId="0" fontId="{font}" fillId="{fill}" borderId="{border}" xfId="0" applyFont="1" '
            f'applyFill="1" applyBorder="1" applyAlignment="1">{align}</xf>')


_CENTER = '<alignment horizontal="center" vertical="center" wrapText="1"/>'
_FONTS = ('<font><sz val="11"/><name val="Calibri"/></font>'                                        # 0 text
          '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'             # 1 on colour
          f'<font><b/><sz val="11"/><color rgb="FF{NAVY}"/><name val="Calibri"/></font>'          # 2 key
          f'<font><b/><sz val="16"/><color rgb="FF{NAVY}"/><name val="Calibri"/></font>'          # 3 title
          '<font><u/><sz val="11"/><color rgb="FF0563C1"/><name val="Calibri"/></font>')            # 4 link
_FILLS = ('<fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
          + _fill(NAVY) + _fill(KEY_FILL) + _fill(ZEBRA) + _fill(ABOUT_FILL)                       # 2..5
          + "".join(_fill(SEVERITY_FILL[s]) for s in ORDER))                                       # 6..10
_BORDERS = ('<border><left/><right/><top/><bottom/><diagonal/></border>'                            # 0 none
            + _border(LINE, "thin")                                                                # 1 cells
            + _border(NAVY, "medium")                                                              # 2 headers
            + _border(NAVY, "thick", ("bottom",))                                                  # 3 title
            + _border("2FD6A3", "medium"))                                                         # 4 about
_CELL_XFS = [('<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1">'
             '<alignment vertical="top" wrapText="1"/></xf>'),                                      # PLAIN
             _xf(1, 2, 2, _CENTER),                                                                # HEADER
             _xf(2, 3, 1),                                                                         # KEY
             _xf(3, 0, 3, '<alignment vertical="center"/>'),                                       # TITLE
             _xf(0, 0, 1),                                                                         # BODY
             _xf(0, 4, 1),                                                                         # BODY_ALT
             _xf(4, 0, 1),                                                                         # LINK
             _xf(3, 5, 4, '<alignment vertical="center"/>'),                                       # ABOUT_TITLE
             _xf(0, 5, 4)]                                                                         # ABOUT_TEXT
_CELL_XFS += [_xf(1, 6 + i, 2, _CENTER) for i in range(len(ORDER))]                               # severities
_STYLES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
    f'<fonts count="5">{_FONTS}</fonts><fills count="{6 + len(ORDER)}">{_FILLS}</fills>'
    f'<borders count="5">{_BORDERS}</borders>'
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    f'<cellXfs count="{len(_CELL_XFS)}">{"".join(_CELL_XFS)}</cellXfs></styleSheet>'
)

_R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_REL_LINK = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"
_REL_DRAWING = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing"
_REL_IMAGE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image"
PHOTO_PX = 110  # the author's photo, square


class _Sheet:
    """One worksheet: rows with a style per cell, fixed (branding) hyperlinks and an optional photo."""

    def __init__(self, name: str, widths: Sequence[float], *, header: bool = False):
        self.name, self.widths, self.header = name, widths, header
        self.rows: list[list[str]] = []
        self.styles: list[list[int]] = []
        self.heights: dict[int, float] = {}
        self.links: list[tuple[str, str]] = []   # (cell ref, https url from branding)
        self.photo: tuple[int, int] | None = None  # (column, row), 0-based

    def add(self, row: Sequence[str], styles: Sequence[int], height: float | None = None) -> int:
        self.rows.append(list(row))
        self.styles.append(list(styles))
        if height:
            self.heights[len(self.rows)] = height
        return len(self.rows)

    def rels(self, drawing: int | None) -> str:
        items = [f'<Relationship Id="rIdL{i}" Type="{_REL_LINK}" Target="{escape(url)}" TargetMode="External"/>'
                 for i, (_, url) in enumerate(self.links, 1)]
        if drawing is not None:
            items.append(f'<Relationship Id="rIdD1" Type="{_REL_DRAWING}" Target="../drawings/drawing{drawing}.xml"/>')
        return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                + "".join(items) + "</Relationships>")

    def xml(self, with_photo: bool) -> str:
        cols = "".join(f'<col min="{i + 1}" max="{i + 1}" width="{w}" customWidth="1"/>'
                       for i, w in enumerate(self.widths))
        body = []
        for r, (row, styles) in enumerate(zip(self.rows, self.styles, strict=True), 1):
            cells = "".join(_cell(f"{_col(c)}{r}", v, styles[c] if c < len(styles) else BODY)
                            for c, v in enumerate(row))
            ht = f' ht="{self.heights[r]}" customHeight="1"' if r in self.heights else ""
            body.append(f'<row r="{r}"{ht}>{cells}</row>')
        view = ('<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" '
                'state="frozen"/></sheetView></sheetViews>') if self.header else \
            '<sheetViews><sheetView workbookViewId="0" showGridLines="0"/></sheetViews>'
        last = f"{_col(max(len(self.widths), 1) - 1)}{max(len(self.rows), 1)}"
        filt = f'<autoFilter ref="A1:{last}"/>' if self.header and len(self.rows) > 1 else ""
        links = ("<hyperlinks>" + "".join(f'<hyperlink ref="{ref}" r:id="rIdL{i}"/>'
                                          for i, (ref, _) in enumerate(self.links, 1)) + "</hyperlinks>"
                 if self.links else "")
        drawing = '<drawing r:id="rIdD1"/>' if with_photo else ""
        return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="{_R_NS}">'
                f"{view}<cols>{cols}</cols><sheetData>{''.join(body)}</sheetData>{filt}{links}{drawing}</worksheet>")


def _drawing(col: int, row: int) -> str:
    """The photo, anchored at one cell (no text from the scan in it)."""
    emu = PHOTO_PX * 9525
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            f'<xdr:oneCellAnchor><xdr:from><xdr:col>{col}</xdr:col><xdr:colOff>95250</xdr:colOff>'
            f'<xdr:row>{row}</xdr:row><xdr:rowOff>95250</xdr:rowOff></xdr:from><xdr:ext cx="{emu}" cy="{emu}"/>'
            '<xdr:pic><xdr:nvPicPr><xdr:cNvPr id="2" name="Author photo" descr="'
            f'{escape(branding.AUTHOR)}"/><xdr:cNvPicPr><a:picLocks noChangeAspect="1"/></xdr:cNvPicPr></xdr:nvPicPr>'
            f'<xdr:blipFill><a:blip xmlns:r="{_R_NS}" r:embed="rIdI1"/><a:stretch><a:fillRect/></a:stretch></xdr:blipFill>'
            f'<xdr:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{emu}" cy="{emu}"/></a:xfrm>'
            '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom><a:ln w="19050"><a:solidFill><a:srgbClr val="2FD6A3"/>'
            '</a:solidFill></a:ln></xdr:spPr></xdr:pic><xdr:clientData/></xdr:oneCellAnchor></xdr:wsDr>')


def _about_block(sheet: _Sheet, *, photo_col: int) -> None:
    """The "About the author" box: bold green-bordered, the photo beside it, links clickable."""
    first = sheet.add([branding.ABOUT_HEADING, ""], [ABOUT_TITLE, ABOUT_TITLE], height=28)
    for label, value in branding.about_rows():
        r = sheet.add([label, value], [KEY, LINK if value.startswith("https://") else ABOUT_TEXT],
                      height=48 if label == "About" else None)
        if value.startswith("https://"):
            sheet.links.append((f"B{r}", value))
    if branding.logo_path() is not None:
        sheet.photo = (photo_col, first - 1)


def _summary_sheet(title: str, target: str, meta: list[tuple[str, str]], findings: list,
                   red_flags: list[str]) -> _Sheet:
    sheet = _Sheet("Summary", (28, 90, 22))
    sheet.add([title, ""], [TITLE, TITLE], height=30)
    sheet.add(["Target", target], [KEY, BODY])
    for k, v in meta:
        sheet.add([k, v], [KEY, BODY])
    sheet.add([], [])
    sheet.add(["Severity", "Findings"], [HEADER, HEADER])
    for s in ORDER:
        sheet.add([s, str(sum(1 for f in findings if _sev(f) == s))], [SEVERITY_STYLE[s], BODY])
    if red_flags:
        sheet.add([], [])
        sheet.add(["Level", "Red flags and notes"], [HEADER, HEADER])
        for i, flag in enumerate(flag_levels.ordered(red_flags)):
            level = flag_levels.label(flag)
            badge = SEVERITY_STYLE[LEVEL_SEVERITY.get(level.lower(), "info")]
            sheet.add([level, flag], [badge, BODY_ALT if i % 2 else BODY])
    sheet.add([], [])
    _about_block(sheet, photo_col=2)
    return sheet


def _table_sheet(name: str, header: Sequence[str], rows: list[list[str]], widths: Sequence[float],
                 severity_col: int | None) -> _Sheet:
    sheet = _Sheet(name, widths, header=True)
    sheet.add(header, [HEADER] * len(header), height=22)
    for i, row in enumerate(rows):
        styles = [BODY_ALT if i % 2 else BODY] * len(row)
        if severity_col is not None and row[severity_col] in SEVERITY_STYLE:
            styles[severity_col] = SEVERITY_STYLE[row[severity_col]]
        sheet.add(row, styles)
    return sheet


def build_xlsx(path: str | Path, *, title: str, target: str, meta: list[tuple[str, str]], findings: list,
               sources: dict[str, dict] | None = None, red_flags: list[str] | None = None, **_ignored) -> Path:
    """The workbook: Summary (with the About box), Findings, Sources, About."""
    src_rows = [[sid, _text(s.get("severity")).lower(), _text(s.get("title")), _text(s.get("url")),
                 _text(s.get("cwe"))] for sid, s in (sources or {}).items()]
    about = _Sheet("About", (14, 90, 22))
    _about_block(about, photo_col=2)
    sheets = [
        _summary_sheet(title, target, meta, findings, red_flags or []),
        _table_sheet("Findings", [h for h, _ in COLUMNS], finding_rows(findings), [w for _, w in COLUMNS], 1),
        _table_sheet("Sources", ["Id", "Severity", "Title", "Link", "CWE"], src_rows, (8, 10, 50, 60, 12), 1),
        about,
    ]
    photo = branding.logo_path()
    drawings: dict[int, int] = {}  # sheet number -> drawing number
    for i, sheet in enumerate(sheets, 1):
        if sheet.photo is not None and photo is not None:
            drawings[i] = len(drawings) + 1
    files = _package(title, sheets, drawings)
    path = Path(path)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            _write(z, name, text.encode("utf-8"))
        if drawings and photo is not None:
            _write(z, "xl/media/author.jpeg", photo.read_bytes())
    return path


def _package(title: str, sheets: list[_Sheet], drawings: dict[int, int]) -> dict[str, str]:
    """Every XML part of the workbook, by name in the zip."""
    files = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Default Extension="jpeg" ContentType="image/jpeg"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
            + "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                      for i in range(1, len(sheets) + 1))
            + "".join(f'<Override PartName="/xl/drawings/drawing{d}.xml" ContentType="application/vnd.openxmlformats-officedocument.drawing+xml"/>'
                      for d in drawings.values())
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
            f'<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="{_R_NS}"><sheets>'
            + "".join(f'<sheet name="{s.name}" sheetId="{i}" r:id="rId{i}"/>' for i, s in enumerate(sheets, 1))
            + "</sheets></workbook>"),
        "xl/_rels/workbook.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>'
                      for i in range(1, len(sheets) + 1))
            + f'<Relationship Id="rId{len(sheets) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
            "</Relationships>"),
        "xl/styles.xml": _STYLES,
    }
    for i, sheet in enumerate(sheets, 1):
        files[f"xl/worksheets/sheet{i}.xml"] = sheet.xml(i in drawings)
        if sheet.links or i in drawings:
            files[f"xl/worksheets/_rels/sheet{i}.xml.rels"] = sheet.rels(drawings.get(i))
        if i in drawings and sheet.photo is not None:
            d = drawings[i]
            files[f"xl/drawings/drawing{d}.xml"] = _drawing(*sheet.photo)
            files[f"xl/drawings/_rels/drawing{d}.xml.rels"] = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                f'<Relationship Id="rIdI1" Type="{_REL_IMAGE}" Target="../media/author.jpeg"/></Relationships>')
    return files


def _write(z: zipfile.ZipFile, name: str, data: bytes) -> None:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))  # fixed time: the same input, the same bytes
    info.compress_type = zipfile.ZIP_DEFLATED
    z.writestr(info, data)
