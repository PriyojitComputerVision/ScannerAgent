"""PDF report built from structured scan data (the same data as the Word report).

Requires the optional ``reportlab`` package (imported lazily, so the rest of scopeguard stays
stdlib-only). Layout:

* cover: navy band with the ScopeGuard logo (the console favicon), title, target, key facts, severity strip
* executive summary with clickable ``[Sn]`` citations (internal links to the Sources)
* findings overview, red flags, source-code fixes and guardrails
* detailed findings, most severe first: severity badge, details grid, description, evidence, fix
* sources (anchored), out-of-scope links, disclaimer and the author note
* every page after the cover: header with logo and target, footer "Page X of Y" + author note

Text from the target or a model is escaped for reportlab's paragraph markup, stripped of control
characters and limited to the built-in fonts' character set; only ``citations.safe_url`` URLs
become external links.
"""
from __future__ import annotations

import re
from collections.abc import Sequence
from html import escape
from pathlib import Path

from scopeguard import branding, citations, flag_levels
from scopeguard.docx_report import ORDER, SEV_COLORS, _sev, _val
from scopeguard.report import (
    ASVS_LEVEL_HEADER,
    ASVS_REQ_HEADER,
    FRAMEWORK_HEADER,
    FRAMEWORK_HEADING,
    REPORT_NOTE,
    asvs_footer,
    asvs_heading,
    asvs_rows,
    asvs_text,
    cheat_sheet_links,
    distinct_steps,
    frameworks_text,
    location_lines,
    where_heading,
)


def default_logo() -> Path | None:
    """The console's favicon (``pentest_agent/webui/favicon/favicon.png``), found without importing
    pentest_agent; None when that package is not installed (the PDF is then drawn without a logo)."""
    import importlib.util

    spec = importlib.util.find_spec("pentest_agent")
    for folder in (spec.submodule_search_locations or []) if spec else []:
        logo = Path(folder) / "webui" / "favicon" / "favicon.png"
        if logo.is_file():
            return logo
    return None

NAVY = "#0E1A2B"
ACCENT = "#1F3A5F"
TEAL = "#2FD6A3"
INK = "#1D2330"
MUTED = "#5B6475"
LINE = "#D9DEE8"
SOFT = "#F3F5F9"
CODE_FILL = "#F3F4F6"
FIX = "#1E7B4F"
FLAG_COLOURS = {"error": "#9B2C2C", "warn": "#9A5B0B", "note": MUTED}

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _plain(text) -> str:
    """Printable text the built-in PDF fonts can draw (WinAnsi); anything else becomes '?'."""
    s = _CONTROL.sub("", "" if text is None else str(text))
    return s.encode("cp1252", "replace").decode("cp1252")


def _x(text) -> str:
    """Escaped for reportlab paragraph markup."""
    return escape(_plain(text))


def _hex(c: str) -> str:
    return c if c.startswith("#") else f"#{c}"


class _Pdf:
    """Styles and small builders shared by the sections."""

    def __init__(self):
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import cm
        from reportlab.platypus import Paragraph, Spacer, Table, TableStyle

        self.colors, self.cm = colors, cm
        self.Paragraph, self.Spacer, self.Table, self.TableStyle = Paragraph, Spacer, Table, TableStyle
        base = getSampleStyleSheet()["Normal"]

        def style(name, **kw):
            kw.setdefault("parent", base)
            return ParagraphStyle(name, **kw)

        c = colors.HexColor
        self.body = style("body", fontName="Helvetica", fontSize=9.6, leading=13.4, textColor=c(INK),
                          spaceAfter=4)
        self.small = style("small", parent=self.body, fontSize=8.4, leading=11, textColor=c(MUTED))
        self.cell = style("cell", parent=self.body, fontSize=8.6, leading=11.2, spaceAfter=0)
        self.key = style("key", parent=self.cell, fontName="Helvetica-Bold")
        self.mono = style("mono", parent=self.cell, fontName="Courier", fontSize=8, leading=10.4,
                          wordWrap="CJK")
        self.h1 = style("h1", fontName="Helvetica-Bold", fontSize=15, leading=19, textColor=c(ACCENT),
                        spaceBefore=12, spaceAfter=6)
        self.h2 = style("h2", fontName="Helvetica-Bold", fontSize=11.8, leading=15, textColor=c(ACCENT),
                        spaceBefore=10, spaceAfter=4)
        self.h3 = style("h3", fontName="Helvetica-Bold", fontSize=10.6, leading=14, textColor=c(INK),
                        spaceBefore=8, spaceAfter=4)
        self.label = style("label", parent=self.body, fontName="Helvetica-Bold", fontSize=9,
                           textColor=c(ACCENT), spaceBefore=4, spaceAfter=2)
        self.centre = style("centre", parent=self.cell, alignment=TA_CENTER)
        self.note = style("note", parent=self.small, fontName="Helvetica-Oblique")

    def p(self, markup: str, st=None):
        return self.Paragraph(markup, st or self.body)

    def gap(self, h=6):
        return self.Spacer(1, h)

    def link(self, url, text=None, mono=False) -> str:
        u = citations.safe_url(url)
        shown = _x(text or u or url or "n/a")
        if mono:
            shown = f'<font face="Courier">{shown}</font>'
        return f'<link href="{escape(u)}" color="#1F5FBF">{shown}</link>' if u else shown

    def badge(self, sev: str) -> str:
        fill, _fg = SEV_COLORS[sev]
        return (f'<font backColor="#{fill}" color="#FFFFFF" size="7.5"><b>&nbsp;{sev.upper()}&nbsp;</b></font>'
                "&nbsp;&nbsp;")

    def cited(self, text: str, sources: dict) -> str:
        """Plain text with [Sn] markers turned into internal links to the Sources section."""
        out, pos = [], 0
        for m in citations.CITATION_RE.finditer(text or ""):
            out.append(_x(text[pos:m.start()]))
            ids = [i for i in citations.citation_ids(m.group(1)) if i in sources]
            if ids:
                out.append("[" + ", ".join(f'<a href="#src_{i}" color="#1F5FBF"><b>{i}</b></a>' for i in ids) + "]")
            pos = m.end()
        out.append(_x((text or "")[pos:]))
        return "".join(out)

    def grid(self, rows: Sequence[tuple[str, ...]], widths: Sequence[float], *, head: bool = False):
        """A table of already-built markup; ``head`` = first row is a navy header."""
        c = self.colors.HexColor
        data = [[self.p(v, self.key if (j % 2 == 0 and not head) else self.cell) for j, v in enumerate(r)]
                for r in rows]
        t = self.Table(data, colWidths=[w * self.cm for w in widths], repeatRows=1 if head else 0)
        cmds = [("GRID", (0, 0), (-1, -1), 0.4, c(LINE)), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6)]
        if head:
            cmds.append(("BACKGROUND", (0, 0), (-1, 0), c(ACCENT)))
        else:
            cmds += [("BACKGROUND", (j, 0), (j, -1), c(SOFT)) for j in range(0, len(widths), 2)]
        t.setStyle(self.TableStyle(cmds))
        return t


def _cover(d: _Pdf, title: str, target: str, meta: list[tuple[str, str]], counts: dict[str, int]) -> list:
    from reportlab.platypus import Table, TableStyle

    c = d.colors.HexColor
    flow = [d.gap(4.2 * d.cm),  # room for the navy band drawn on the canvas
            d.p(f'<font color="{MUTED}" size="8"><b>CONFIDENTIAL · AUTHORIZED SECURITY ASSESSMENT</b></font>'),
            d.p(f'<font size="9.5"><b>Target:</b> {d.link(target)}</font>'), d.gap(4)]
    flow.append(d.grid([(_x(k), _x(v)) for k, v in meta], (4.6, 12.4)))
    flow.append(d.gap(12))
    cells = [[d.p(f'<font color="#FFFFFF" size="17"><b>{counts[s]}</b></font>', d.centre) for s in ORDER],
             [d.p(f'<font color="#FFFFFF" size="7.5"><b>{s.upper()}</b></font>', d.centre) for s in ORDER]]
    strip = Table(cells, colWidths=[3.4 * d.cm] * len(ORDER), rowHeights=[0.95 * d.cm, 0.55 * d.cm])
    strip.setStyle(TableStyle([("BACKGROUND", (i, 0), (i, -1), c("#" + SEV_COLORS[s][0])) for i, s in enumerate(ORDER)]
                              + [("LINEAFTER", (0, 0), (-2, -1), 2, c("#FFFFFF")),
                                 ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    flow += [strip, d.gap(6)]
    return flow


def _overview(d: _Pdf, findings: list, counts: dict[str, int]) -> list:
    rows = [("<font color='#FFFFFF'><b>Severity</b></font>", "<font color='#FFFFFF'><b>Count</b></font>",
             "<font color='#FFFFFF'><b>Findings</b></font>")]
    for s in ORDER:
        titles = sorted({_plain(_val(f, "title")) for f in findings if _sev(f) == s})
        shown = ", ".join(titles[:6]) + (f" (+{len(titles) - 6} more)" if len(titles) > 6 else "")
        rows.append((d.badge(s), str(counts[s]), _x(shown or "-")))
    from reportlab.platypus import KeepTogether

    return [KeepTogether([d.p("Findings Overview", d.h1), d.grid(rows, (2.6, 1.6, 12.8), head=True)])]


def _red_flags(d: _Pdf, red_flags: list[str]) -> list:
    if not red_flags:
        return []
    flow = [d.p("Red Flags and Notes", d.h2)]
    for rf in flag_levels.ordered(red_flags):
        colour = FLAG_COLOURS[flag_levels.level(rf)]
        flow.append(d.p(f'<font color="{colour}"><b>{_x(flag_levels.label(rf).upper())}</b></font>&nbsp;&nbsp;'
                        f'<font color="{colour if flag_levels.level(rf) != "note" else MUTED}">{_x(rf)}</font>',
                        d.cell))
        flow.append(d.gap(3))
    return flow


def _recommendations(d: _Pdf, recommendations: list[dict] | None) -> list:
    if not recommendations:
        return []
    flow = [d.p("Source Code: How to Fix (per rule)", d.h2)]
    for rec in recommendations[:40]:
        rem = rec.get("remediation") or {}
        sev = str(rec.get("severity") or "info").lower()
        cwe = f" ({_x(rec.get('cwe'))})" if rec.get("cwe") else ""
        flow.append(d.p(f"{d.badge(sev if sev in ORDER else 'info')}<b>{_x(rec.get('rule'))}</b> "
                        f"x{int(rec.get('count') or 0)}{cwe}", d.h3))
        flow.append(d.p(f"<i>{_x(where_heading(rec))}:</i>", d.small))
        for file, lines in location_lines(rec, max_files=30):
            name = f'<font face="Courier">{_x(file)}</font>' if file else ""
            flow.append(d.p(f"&bull; {name}{': ' if file and lines else ''}{_x(lines)}", d.small))
        summary = _plain(rem.get("summary") or rec.get("recommendation") or "")
        if summary:
            flow.append(d.p(_x(summary)))
        for i, step in enumerate(distinct_steps(rem, summary)[:10], 1):
            flow.append(d.p(f"{i}. {_x(step)}", d.cell))
        example = rem.get("example") or {}
        if example.get("after"):
            flow += [d.p(f"<i>Fixed ({_x(example.get('language'))}):</i>", d.small),
                     _code_box(d, str(example["after"])[:2000])]
        for ref in (rem.get("references") or [])[:4]:
            flow.append(d.p(d.link(ref), d.small))
    return flow


def _head_row(header: Sequence[str]) -> tuple[str, ...]:
    return tuple(f"<font color='#FFFFFF'><b>{_x(h)}</b></font>" for h in header)


def _asvs(d: _Pdf, cov: dict | None) -> list:
    """OWASP ASVS coverage: per-level counts, then every requirement checked (with findings first)."""
    levels, reqs = asvs_rows(cov)
    if not levels or not cov:
        return []
    from scopeguard import asvs

    flow = [d.p(_x(asvs_heading(cov)), d.h2), d.p(f"<i>{_x(asvs.NOTE)}</i>", d.small), d.gap(3),
            d.grid([_head_row(ASVS_LEVEL_HEADER), *[tuple(_x(c) for c in r) for r in levels]],
                   (2.0, 5.0, 5.0, 5.0), head=True),
            d.gap(3), d.p(_x(asvs_footer(cov)), d.small), d.gap(3)]
    if reqs:
        flow.append(d.grid([_head_row(ASVS_REQ_HEADER), *[tuple(_x(c) for c in r) for r in reqs]],
                           (2.1, 1.3, 3.8, 6.4, 3.4), head=True))
    return flow


def _frameworks(d: _Pdf, cw: dict | None) -> list:
    """Security framework crosswalk: ids with findings per framework, then the scan-level context."""
    if not cw or not cw.get("frameworks"):
        return []
    from scopeguard import frameworks

    flow = [d.p(_x(FRAMEWORK_HEADING), d.h2), d.p(f"<i>{_x(cw.get('note'))}</i>", d.small), d.gap(3)]
    rows = frameworks.rows(cw)
    if rows:
        flow.append(d.grid([_head_row(FRAMEWORK_HEADER), *[tuple(_x(c) for c in r) for r in rows]],
                           (4.0, 1.6, 11.4), head=True))
    flow += [d.gap(4), d.p("How this scan relates to each framework", d.label)]
    flow += [d.p(f"&bull; <b>{_x(c.get('framework'))}:</b> {_x(c.get('text'))}", d.cell)
             for c in cw.get("context") or []]
    return flow


def _guardrails(d: _Pdf, guardrails: dict | None) -> list:
    if not guardrails:
        return []
    rows = [(f"{_x(stage)} · {_x(c.get('name'))}",
             f"{'passed' if c.get('passed') else '<font color=\"#9B2C2C\"><b>FAILED</b></font>'}: {_x(c.get('detail'))}")
            for stage in ("pre", "post") for c in (guardrails.get(stage) or [])][:40]
    return [d.p("Source Code: Guardrails", d.h2), d.grid(rows, (5.2, 11.8))] if rows else []


def _code_box(d: _Pdf, text: str):
    c = d.colors.HexColor
    body = "<br/>".join(_x(line) for line in _plain(text).splitlines()) or "&nbsp;"
    t = d.Table([[d.p(body, d.mono)]], colWidths=[17 * d.cm])
    t.setStyle(d.TableStyle([("BACKGROUND", (0, 0), (-1, -1), c(CODE_FILL)),
                             ("BOX", (0, 0), (-1, -1), 0.4, c(LINE)),
                             ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                             ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    return t


def _findings(d: _Pdf, findings: list, sources: dict[str, dict]) -> list:
    from reportlab.platypus import CondPageBreak, KeepTogether, PageBreak

    flow: list = [PageBreak(), d.p("Detailed Findings", d.h1)]
    if not findings:
        flow.append(d.p("<i>The scan produced no findings.</i>", d.small))
    ranked = sorted(enumerate(findings), key=lambda t: (ORDER.index(_sev(t[1])), t[0]))
    for n, (_, f) in enumerate(ranked, 1):
        sev = _sev(f)
        sid = citations.source_for_finding(sources, f)
        ref = f'&nbsp;&nbsp;<a href="#src_{sid}" color="#1F5FBF">[{sid}]</a>' if sid else ""
        head = d.p(f"{d.badge(sev)}F-{n:02d}&nbsp;&nbsp;{_x(_val(f, 'title'))}{ref}", d.h3)
        cwe = _val(f, "cwe")
        cid = citations.cwe_id(cwe)
        cwe_cell = d.link(citations.cwe_url(cwe), f"CWE-{cid}") if cid else "n/a"
        url = _val(f, "affected_url")
        where = "Affected URL" if str(url or "").startswith(("http://", "https://")) else "File and line"
        details = d.grid([("Category", _x(_val(f, "category") or "n/a"), "CWE", cwe_cell),
                          ("Confidence", _x(str(_val(f, "confidence") or "n/a").capitalize()),
                           "Detected by", _x(_val(f, "source") or "n/a")),
                          ("OWASP ASVS", _x(asvs_text(f)), "Finding ID", _x(_val(f, "id") or "n/a"))],
                         (2.7, 5.8, 2.7, 5.8))
        location = d.grid([(where, d.link(url, mono=True) if url else "n/a")], (2.7, 14.3))
        location.setStyle(d.TableStyle([("LINEABOVE", (0, 0), (-1, 0), 0, d.colors.white)]))
        block = [head, details, location, d.gap(4)]
        if _val(f, "description"):
            block += [d.p("Description", d.label), d.p(_x(_val(f, "description")))]
        if _val(f, "evidence"):
            block.append(KeepTogether([d.p("Evidence", d.label), _code_box(d, str(_val(f, "evidence"))[:1500])]))
        if _val(f, "recommendation"):
            block += [d.gap(3), d.p(f'<font color="{FIX}"><b>Recommendation:</b></font> {_x(_val(f, "recommendation"))}')]
        links = " · ".join(d.link(u, t) for t, u in cheat_sheet_links(f))
        block += [d.gap(2), d.p(f"<b>Frameworks:</b> {_x(frameworks_text(f))}" + (f"<br/>{links}" if links else ""),
                                d.small)]
        block.append(d.gap(8))
        flow += [CondPageBreak(4.5 * d.cm), KeepTogether(block[:3])]
        flow += block[3:]
    return flow


def _sources(d: _Pdf, sources: dict[str, dict]) -> list:
    if not sources:
        return []
    flow = [d.p("Sources", d.h1),
            d.p("<i>Citations [Sn] in this report link to the entries below. Links are taken from scan data and "
                "validated; nothing here was written by a language model.</i>", d.small)]
    for sid, src in sources.items():
        sev = src["severity"] if src["severity"] in ORDER else "info"
        parts = [f'<a name="src_{sid}"/><b>[{sid}]</b> {d.badge(sev)}{_x(src["title"])}']
        if src.get("url"):
            parts.append(d.link(src["url"], mono=True))
        if src.get("cwe_url"):
            parts.append(d.link(src["cwe_url"], src.get("cwe") or "CWE"))
        flow.append(d.p(" &middot; ".join(parts), d.cell))
        flow.append(d.gap(3))
    return flow


def _blocked(d: _Pdf, blocked: list[str]) -> list:
    if not blocked:
        return []
    flow = [d.p("Out-of-Scope Links (never fetched)", d.h2)]
    flow += [d.p(f'&bull; <font face="Courier">{_x(u)}</font>', d.small) for u in blocked[:200]]
    if len(blocked) > 200:
        flow.append(d.p(f"<i>... and {len(blocked) - 200} more.</i>", d.small))
    return flow


def _closing(d: _Pdf, logo: Path | None = None) -> list:
    from reportlab.platypus import KeepTogether

    c = d.colors.HexColor
    note = d.Table([[d.p(f'<font color="{ACCENT}"><b>{_x(REPORT_NOTE)}</b></font>', d.cell)]],
                   colWidths=[17 * d.cm])
    note.setStyle(d.TableStyle([("LINEBEFORE", (0, 0), (0, -1), 3, c(TEAL)),
                                ("BACKGROUND", (0, 0), (-1, -1), c(SOFT)),
                                ("LEFTPADDING", (0, 0), (-1, -1), 10), ("TOPPADDING", (0, 0), (-1, -1), 7),
                                ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
    return [d.p("Disclaimer", d.h2),
            d.p("This report was generated automatically by non-destructive checks against a target the operator "
                "confirmed they are authorized to test. Findings, especially from pattern-based and active checks, "
                "can include false positives and must be triaged by a qualified reviewer before remediation or "
                "disclosure. Absence of findings does not prove the application is secure.", d.small),
            # the About section and the closing note stay on one page (the note never ends up alone)
            KeepTogether([*_about(d, logo), d.gap(10), note])]


def _about(d: _Pdf, logo: Path | None) -> list:
    """The "About the author" section: the report's logo (the author's photo), name, text and links."""
    links = " &nbsp;·&nbsp; ".join(d.link(url, label) for label, url in branding.ABOUT_LINKS)
    text = [d.p(f"<b>{_x(branding.AUTHOR)}</b>"), d.p(_x(branding.ABOUT_TEXT), d.small), d.p(links, d.small)]
    if logo is None or not Path(logo).is_file():
        return [d.p(_x(branding.ABOUT_HEADING), d.h2), *text]
    from reportlab.platypus import Image

    row = d.Table([[Image(str(logo), width=2 * d.cm, height=2 * d.cm), text]], colWidths=[2.6 * d.cm, 14.4 * d.cm])
    row.setStyle(d.TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0)]))
    return [d.p(_x(branding.ABOUT_HEADING), d.h2), row]


def _page_decor(title: str, target: str, logo_path: Path | None):
    """Canvas callbacks: the cover band, then a slim header and footer on every later page."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm

    width, height = A4
    logo = str(logo_path) if logo_path and Path(logo_path).is_file() else None
    c = colors.HexColor

    def cover(canvas, _doc):
        canvas.saveState()
        canvas.setFillColor(c(NAVY))
        canvas.rect(0, height - 5.6 * cm, width, 5.6 * cm, stroke=0, fill=1)
        canvas.setFillColor(c(TEAL))
        canvas.rect(0, height - 5.6 * cm, width, 0.12 * cm, stroke=0, fill=1)
        x = 2 * cm
        if logo:
            canvas.drawImage(logo, x, height - 4.1 * cm, 2.4 * cm, 2.4 * cm, mask="auto")
            x += 3.0 * cm
        canvas.setFillColor(c(TEAL))
        canvas.setFont("Helvetica-Bold", 9)
        canvas.drawString(x, height - 2.15 * cm, "SCOPEGUARD SCANNER")
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 24)
        canvas.drawString(x, height - 3.05 * cm, _plain(title)[:48])
        canvas.setFont("Helvetica", 10)
        canvas.setFillColor(c("#B8C2D6"))
        canvas.drawString(x, height - 3.75 * cm, _plain(target)[:90])
        _footer(canvas)
        canvas.restoreState()

    def later(canvas, _doc):
        canvas.saveState()
        if logo:
            canvas.drawImage(logo, 2 * cm, height - 1.55 * cm, 0.65 * cm, 0.65 * cm, mask="auto")
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(c(ACCENT))
        canvas.drawString(2.85 * cm, height - 1.25 * cm, "ScopeGuard security report")
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(c(MUTED))
        canvas.drawRightString(width - 2 * cm, height - 1.25 * cm, _plain(target)[:80])
        canvas.setStrokeColor(c(LINE))
        canvas.setLineWidth(0.5)
        canvas.line(2 * cm, height - 1.75 * cm, width - 2 * cm, height - 1.75 * cm)
        _footer(canvas)
        canvas.restoreState()

    def _footer(canvas):
        canvas.setStrokeColor(c(LINE))
        canvas.setLineWidth(0.5)
        canvas.line(2 * cm, 1.55 * cm, width - 2 * cm, 1.55 * cm)
        canvas.setFont("Helvetica-Oblique", 7.5)
        canvas.setFillColor(c(MUTED))
        canvas.drawString(2 * cm, 1.05 * cm, _plain(REPORT_NOTE))

    return cover, later


def _numbered_canvas():
    """A canvas that writes "Page X of Y" once the page count is known."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm
    from reportlab.pdfgen.canvas import Canvas

    class Numbered(Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._pages: list[dict] = []

        def showPage(self):  # noqa: N802 - overrides reportlab's Canvas.showPage, called by that name
            self._pages.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._pages)
            for state in self._pages:
                self.__dict__.update(state)
                self.setFont("Helvetica", 7.5)
                self.setFillColorRGB(0.357, 0.392, 0.459)
                self.drawRightString(A4[0] - 2 * cm, 1.05 * cm, f"Page {self._pageNumber} of {total}")
                super().showPage()
            super().save()

    return Numbered


def build_pdf(path: str | Path, *, title: str, target: str, meta: list[tuple[str, str]],
              summary: str | None, findings: list, sources: dict[str, dict], red_flags: list[str],
              blocked: list[str], summary_heading: str = "Executive Summary",
              recommendations: list[dict] | None = None, guardrails: dict | None = None,
              logo: Path | None = None, asvs_coverage: dict | None = None,
              frameworks_crosswalk: dict | None = None) -> Path:
    """Write the PDF report to ``path`` (same inputs as ``docx_report.build_docx``; ``logo`` defaults
    to the console favicon). Raises ImportError without reportlab."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm
    from reportlab.platypus import SimpleDocTemplate

    from scopeguard.report import AUTHOR

    logo = logo or default_logo()
    d = _Pdf()
    counts = {s: sum(1 for f in findings if _sev(f) == s) for s in ORDER}
    flow = _cover(d, title, target, meta, counts)
    flow.append(d.p(_x(summary_heading), d.h1))
    flow.append(d.p(d.cited(summary, sources)) if summary else d.p("<i>No summary available.</i>", d.small))
    flow += _overview(d, findings, counts)
    flow += _red_flags(d, red_flags)
    flow += _asvs(d, asvs_coverage)
    flow += _frameworks(d, frameworks_crosswalk)
    flow += _recommendations(d, recommendations)
    flow += _guardrails(d, guardrails)
    flow += _findings(d, findings, sources)
    flow += _sources(d, sources)
    flow += _blocked(d, blocked)
    flow += _closing(d, logo)

    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(out), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
                            topMargin=2.3 * cm, bottomMargin=2.1 * cm, title=_plain(f"{title}: {target}")[:250],
                            author=AUTHOR, subject="Automated web security assessment",
                            creator="ScopeGuard Scanner", keywords="security, DAST, SAST, OWASP, ASVS")
    cover, later = _page_decor(title, target, logo)
    doc.build(flow, onFirstPage=cover, onLaterPages=later, canvasmaker=_numbered_canvas())
    return out
