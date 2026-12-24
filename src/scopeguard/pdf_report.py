"""PDF report built from structured scan data (the same data as the Word report).

Standard library only: the file is written by ``scopeguard.pdf_writer`` (no reportlab, so no Pillow),
and the stdlib CLI writes it too. Layout:

* cover: navy band with the ScopeGuard logo (the console favicon), title, target, key facts, severity strip
* executive summary with clickable ``[Sn]`` citations (internal links to the Sources)
* findings overview, red flags, source-code fixes and guardrails
* detailed findings, most severe first: severity badge, details grid, description, evidence, fix
* sources (anchored), out-of-scope links, disclaimer and the author note
* every page after the cover: header with logo and target, footer "Page X of Y" + author note

Text from the target or a model is only ever drawn as text: stripped of control characters, limited
to the core fonts' character set and escaped by the writer. Only ``citations.safe_url`` URLs become
external links.
"""
from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from scopeguard import branding, citations, flag_levels
from scopeguard.docx_report import ORDER, SEV_COLORS, _sev, _val
from scopeguard.pdf_writer import (
    CM,
    LINK,
    Canvas,
    CondPageBreak,
    Document,
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    Run,
    Spacer,
    Style,
    Table,
    TableStyle,
)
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
WHITE = "#FFFFFF"
FLAG_COLOURS = {"error": "#9B2C2C", "warn": "#9A5B0B", "note": MUTED}
BOLD, ITALIC, MONO = "Helvetica-Bold", "Helvetica-Oblique", "Courier"

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
Runs = list[Run]


def _plain(text) -> str:
    """Printable text the core PDF fonts can draw (WinAnsi); anything else becomes '?'."""
    s = _CONTROL.sub("", "" if text is None else str(text))
    return s.encode("cp1252", "replace").decode("cp1252")


def _one_line(text) -> str:
    """One line: every run of ASCII whitespace becomes one space (a space at either end is kept)."""
    return re.sub(r"[ \t\r\n\f\v]+", " ", _plain(text))  # not \s: no-break spaces stay


class _Pdf:
    """Styles and small builders shared by the sections."""

    def __init__(self):
        self.cm = CM
        self.body = Style(size=9.6, leading=13.4, colour=INK, after=4)
        self.small = Style(size=8.4, leading=11, colour=MUTED, after=4)
        self.cell = Style(size=8.6, leading=11.2, colour=INK, after=0)
        self.key = Style(font=BOLD, size=8.6, leading=11.2, colour=INK, after=0)
        self.mono = Style(font=MONO, size=8, leading=10.4, colour=INK, after=0)
        self.h1 = Style(font=BOLD, size=15, leading=19, colour=ACCENT, before=12, after=6)
        self.h2 = Style(font=BOLD, size=11.8, leading=15, colour=ACCENT, before=10, after=4)
        self.h3 = Style(font=BOLD, size=10.6, leading=14, colour=INK, before=8, after=4)
        self.label = Style(font=BOLD, size=9, leading=13.4, colour=ACCENT, before=4, after=2)
        self.centre = Style(size=8.6, leading=11.2, colour=INK, after=0, align="center")
        self.note = Style(font=ITALIC, size=8.4, leading=11, colour=MUTED, after=4)

    @staticmethod
    def t(text, *, font: str | None = None, colour: str | None = None, size: float | None = None,
          url: str | None = None, dest: str | None = None, back: str | None = None) -> Run:
        return Run(_one_line(text) if "\n" not in str(text or "") else _plain(text), font=font, size=size,
                   colour=colour, url=url, dest=dest, back=back)

    def p(self, runs: Runs | str, st: Style | None = None, anchor: str | None = None) -> Paragraph:
        return Paragraph([self.t(runs)] if isinstance(runs, str) else runs, st or self.body, anchor)

    def gap(self, h=6) -> Spacer:
        return Spacer(h)

    def link(self, url, text=None, mono=False) -> Runs:
        u = citations.safe_url(url)
        shown = text or u or url or "n/a"
        font = MONO if mono else None
        return [self.t(shown, font=font, colour=LINK, url=u)] if u else [self.t(shown, font=font)]

    def badge(self, sev: str) -> Runs:
        fill, _fg = SEV_COLORS[sev]
        return [self.t(f"\u00a0{sev.upper()}\u00a0", font=BOLD, colour=WHITE, size=7.5, back=f"#{fill}"),
                self.t("\u00a0\u00a0 ")]

    def cited(self, text: str, sources: dict) -> Runs:
        """Plain text with [Sn] markers turned into internal links to the Sources section."""
        out: Runs = []
        pos = 0
        for m in citations.CITATION_RE.finditer(text or ""):
            out.append(self.t(text[pos:m.start()]))
            ids = [i for i in citations.citation_ids(m.group(1)) if i in sources]
            if ids:
                out.append(self.t("["))
                for k, i in enumerate(ids):
                    if k:
                        out.append(self.t(", "))
                    out.append(self.t(i, font=BOLD, colour=LINK, dest=f"src_{i}"))
                out.append(self.t("]"))
            pos = m.end()
        out.append(self.t((text or "")[pos:]))
        return out

    def grid(self, rows: Sequence[Sequence[Runs | str]], widths: Sequence[float], *, head: bool = False) -> Table:
        """A table of cells (runs or plain text); ``head`` = the first row is a navy header."""
        cells = [[[self.p(v, self.key if (j % 2 == 0 and not head) else self.cell)] for j, v in enumerate(r)]
                 for r in rows]
        if head:
            backs = {(0, j): ACCENT for j in range(len(widths))}
        else:
            backs = {(-1, j): SOFT for j in range(0, len(widths), 2)}
        return Table(cells, [w * CM for w in widths], header_rows=1 if head else 0, backs=backs)


def _head_row(header: Sequence[str]) -> list[Runs]:
    return [[_Pdf.t(h, font=BOLD, colour=WHITE)] for h in header]


def _cover(d: _Pdf, title: str, target: str, meta: list[tuple[str, str]], counts: dict[str, int]) -> list:
    flow: list = [d.gap(4.2 * CM),  # room for the navy band drawn on the page
                  d.p([d.t("CONFIDENTIAL · AUTHORIZED SECURITY ASSESSMENT", font=BOLD, colour=MUTED, size=8)]),
                  d.p([d.t("Target: ", font=BOLD, size=9.5), *d.link(target)]), d.gap(4)]
    flow.append(d.grid([(k, v) for k, v in meta], (4.6, 12.4)))
    flow.append(d.gap(12))
    numbers = [[d.p([d.t(str(counts[s]), font=BOLD, colour=WHITE, size=17)],
                    Style(size=17, leading=20, after=0, align="center"))] for s in ORDER]
    names = [[d.p([d.t(s.upper(), font=BOLD, colour=WHITE, size=7.5)],
                  Style(size=7.5, leading=9, after=0, align="center"))] for s in ORDER]
    backs = {(-1, i): "#" + SEV_COLORS[s][0] for i, s in enumerate(ORDER)}
    flow += [Table([numbers, names], [3.4 * CM] * len(ORDER), backs=backs, heights=[0.95 * CM, 0.55 * CM],
                   style=TableStyle(grid=None, pad=(2, 2, 2, 2), valign="middle", separators=(WHITE, 2))),
             d.gap(6)]
    return flow


def _overview(d: _Pdf, findings: list, counts: dict[str, int]) -> list:
    rows: list[Sequence[Runs | str]] = [_head_row(("Severity", "Count", "Findings"))]
    for s in ORDER:
        titles = sorted({_one_line(_val(f, "title")) for f in findings if _sev(f) == s})
        shown = ", ".join(titles[:6]) + (f" (+{len(titles) - 6} more)" if len(titles) > 6 else "")
        rows.append((d.badge(s), str(counts[s]), shown or "-"))
    return [KeepTogether([d.p("Findings Overview", d.h1), d.grid(rows, (2.6, 1.6, 12.8), head=True)])]


def _red_flags(d: _Pdf, red_flags: list[str]) -> list:
    if not red_flags:
        return []
    flow: list = [d.p("Red Flags and Notes", d.h2)]
    for rf in flag_levels.ordered(red_flags):
        level = flag_levels.level(rf)
        colour = FLAG_COLOURS[level]
        flow.append(d.p([d.t(flag_levels.label(rf).upper(), font=BOLD, colour=colour), d.t("\u00a0\u00a0 "),
                         d.t(rf, colour=colour if level != "note" else MUTED)], d.cell))
        flow.append(d.gap(3))
    return flow


def _recommendation(d: _Pdf, rec: dict) -> list:
    rem = rec.get("remediation") or {}
    sev = str(rec.get("severity") or "info").lower()
    cwe = f" ({_one_line(rec.get('cwe'))})" if rec.get("cwe") else ""
    flow: list = [d.p([*d.badge(sev if sev in ORDER else "info"), d.t(rec.get("rule"), font=BOLD),
                       d.t(f" x{int(rec.get('count') or 0)}{cwe}")], d.h3),
                  d.p([d.t(f"{where_heading(rec)}:", font=ITALIC)], d.small)]
    for file, lines in location_lines(rec, max_files=30):
        name = [d.t(file, font=MONO)] if file else []
        flow.append(d.p([d.t("• "), *name, d.t(f"{': ' if file and lines else ''}{lines}")], d.small))
    summary = _plain(rem.get("summary") or rec.get("recommendation") or "")
    if summary:
        flow.append(d.p(summary))
    for i, step in enumerate(distinct_steps(rem, summary)[:10], 1):
        flow.append(d.p(f"{i}. {_one_line(step)}", d.cell))
    example = rem.get("example") or {}
    if example.get("after"):
        flow += [d.p([d.t(f"Fixed ({_one_line(example.get('language'))}):", font=ITALIC)], d.small),
                 _code_box(d, str(example["after"])[:2000])]
    for ref in (rem.get("references") or [])[:4]:
        flow.append(d.p(d.link(ref), d.small))
    return flow


def _recommendations(d: _Pdf, recommendations: list[dict] | None) -> list:
    if not recommendations:
        return []
    flow: list = [d.p("Source Code: How to Fix (per rule)", d.h2)]
    for rec in recommendations[:40]:
        flow += _recommendation(d, rec)
    return flow


def _asvs(d: _Pdf, cov: dict | None) -> list:
    """OWASP ASVS coverage: per-level counts, then every requirement checked (with findings first)."""
    levels, reqs = asvs_rows(cov)
    if not levels or not cov:
        return []
    from scopeguard import asvs

    flow: list = [d.p(asvs_heading(cov), d.h2), d.p([d.t(asvs.NOTE, font=ITALIC)], d.small), d.gap(3),
                  d.grid([_head_row(ASVS_LEVEL_HEADER), *[tuple(str(c) for c in r) for r in levels]],
                         (2.0, 5.0, 5.0, 5.0), head=True),
                  d.gap(3), d.p(asvs_footer(cov), d.small), d.gap(3)]
    if reqs:
        flow.append(d.grid([_head_row(ASVS_REQ_HEADER), *[tuple(str(c) for c in r) for r in reqs]],
                           (2.1, 1.3, 3.8, 6.4, 3.4), head=True))
    return flow


def _frameworks(d: _Pdf, cw: dict | None) -> list:
    """Security framework crosswalk: ids with findings per framework, then the scan-level context."""
    if not cw or not cw.get("frameworks"):
        return []
    from scopeguard import frameworks

    flow: list = [d.p(FRAMEWORK_HEADING, d.h2), d.p([d.t(cw.get("note"), font=ITALIC)], d.small), d.gap(3)]
    rows = frameworks.rows(cw)
    if rows:
        flow.append(d.grid([_head_row(FRAMEWORK_HEADER), *[tuple(str(c) for c in r) for r in rows]],
                           (4.0, 1.6, 11.4), head=True))
    flow += [d.gap(4), d.p("How this scan relates to each framework", d.label)]
    flow += [d.p([d.t("• "), d.t(f"{c.get('framework')}:", font=BOLD), d.t(f" {c.get('text')}")], d.cell)
             for c in cw.get("context") or []]
    return flow


def _guardrails(d: _Pdf, guardrails: dict | None) -> list:
    if not guardrails:
        return []
    rows: list[Sequence[Runs | str]] = []
    for stage in ("pre", "post"):
        for c in guardrails.get(stage) or []:
            verdict = d.t("passed") if c.get("passed") else d.t("FAILED", font=BOLD, colour="#9B2C2C")
            rows.append((f"{stage} · {_one_line(c.get('name'))}", [verdict, d.t(f": {_one_line(c.get('detail'))}")]))
    rows = rows[:40]
    return [d.p("Source Code: Guardrails", d.h2), d.grid(rows, (5.2, 11.8))] if rows else []


def _code_box(d: _Pdf, text: str) -> Table:
    body = "\n".join(_plain(line) for line in _plain(text).splitlines()) or " "
    return Table([[[Paragraph([Run(body)], d.mono)]]], [17 * CM], backs={(-1, 0): CODE_FILL},
                 style=TableStyle(pad=(5, 7, 5, 7)))


def _finding(d: _Pdf, n: int, f, sources: dict[str, dict]) -> list:
    sev = _sev(f)
    sid = citations.source_for_finding(sources, f)
    ref = [d.t("\u00a0\u00a0"), d.t(f"[{sid}]", colour=LINK, dest=f"src_{sid}")] if sid else []
    head = d.p([*d.badge(sev), d.t(f"F-{n:02d}\u00a0\u00a0"), d.t(_val(f, "title")), *ref], d.h3)
    cwe = _val(f, "cwe")
    cid = citations.cwe_id(cwe)
    cwe_cell: Runs | str = d.link(citations.cwe_url(cwe), f"CWE-{cid}") if cid else "n/a"
    url = _val(f, "affected_url")
    where = "Affected URL" if str(url or "").startswith(("http://", "https://")) else "File and line"
    details = d.grid([("Category", _val(f, "category") or "n/a", "CWE", cwe_cell),
                      ("Confidence", str(_val(f, "confidence") or "n/a").capitalize(),
                       "Detected by", _val(f, "source") or "n/a"),
                      ("OWASP ASVS", asvs_text(f), "Finding ID", _val(f, "id") or "n/a")],
                     (2.7, 5.8, 2.7, 5.8))
    location = d.grid([(where, d.link(url, mono=True) if url else "n/a")], (2.7, 14.3))
    block: list = [head, details, location, d.gap(4)]
    if _val(f, "description"):
        block += [d.p("Description", d.label), d.p(_plain(_val(f, "description")))]
    if _val(f, "evidence"):
        block.append(KeepTogether([d.p("Evidence", d.label), _code_box(d, str(_val(f, "evidence"))[:1500])]))
    if _val(f, "recommendation"):
        block += [d.gap(3), d.p([d.t("Recommendation: ", font=BOLD, colour=FIX), d.t(_val(f, "recommendation"))])]
    links: Runs = []
    for title, link_url in cheat_sheet_links(f):
        links += ([d.t(" · ")] if links else []) + d.link(link_url, title)
    block += [d.gap(2), d.p([d.t("Frameworks: ", font=BOLD), d.t(frameworks_text(f)),
                             *([d.t("\n"), *links] if links else [])], d.small), d.gap(8)]
    return [CondPageBreak(4.5 * CM), KeepTogether(block[:3]), *block[3:]]


def _findings(d: _Pdf, findings: list, sources: dict[str, dict]) -> list:
    flow: list = [PageBreak(), d.p("Detailed Findings", d.h1)]
    if not findings:
        flow.append(d.p([d.t("The scan produced no findings.", font=ITALIC)], d.small))
    ranked = sorted(enumerate(findings), key=lambda t: (ORDER.index(_sev(t[1])), t[0]))
    for n, (_, f) in enumerate(ranked, 1):
        flow += _finding(d, n, f, sources)
    return flow


def _sources(d: _Pdf, sources: dict[str, dict]) -> list:
    if not sources:
        return []
    flow: list = [d.p("Sources", d.h1),
                  d.p([d.t("Citations [Sn] in this report link to the entries below. Links are taken from scan data "
                           "and validated; nothing here was written by a language model.", font=ITALIC)], d.small)]
    for sid, src in sources.items():
        sev = src["severity"] if src["severity"] in ORDER else "info"
        runs: Runs = [d.t(f"[{sid}] ", font=BOLD), *d.badge(sev), d.t(src["title"])]
        if src.get("url"):
            runs += [d.t(" · "), *d.link(src["url"], mono=True)]
        if src.get("cwe_url"):
            runs += [d.t(" · "), *d.link(src["cwe_url"], src.get("cwe") or "CWE")]
        flow += [d.p(runs, d.cell, anchor=f"src_{sid}"), d.gap(3)]
    return flow


def _blocked(d: _Pdf, blocked: list[str]) -> list:
    if not blocked:
        return []
    flow: list = [d.p("Out-of-Scope Links (never fetched)", d.h2)]
    flow += [d.p([d.t("• "), d.t(u, font=MONO)], d.small) for u in blocked[:200]]
    if len(blocked) > 200:
        flow.append(d.p([d.t(f"... and {len(blocked) - 200} more.", font=ITALIC)], d.small))
    return flow


def _closing(d: _Pdf, logo: Path | None = None) -> list:
    note = Table([[[d.p([d.t(REPORT_NOTE, font=BOLD, colour=ACCENT)], d.cell)]]], [17 * CM],
                 backs={(-1, 0): SOFT}, style=TableStyle(grid=None, pad=(7, 6, 7, 10), left_bar=(TEAL, 3)))
    return [d.p("Disclaimer", d.h2),
            d.p("This report was generated automatically by non-destructive checks against a target the operator "
                "confirmed they are authorized to test. Findings, especially from pattern-based and active checks, "
                "can include false positives and must be triaged by a qualified reviewer before remediation or "
                "disclosure. Absence of findings does not prove the application is secure.", d.small),
            # the About section and the closing note stay on one page (the note never ends up alone)
            KeepTogether([*_about(d, logo), d.gap(10), note])]


def _about(d: _Pdf, logo: Path | None) -> list:
    """The "About the author" section: the report's logo (the author's photo), name, text and links."""
    links: Runs = []
    for label, url in branding.ABOUT_LINKS:
        links += ([d.t("\u00a0 · \u00a0")] if links else []) + d.link(url, label)
    text = [d.p([d.t(branding.AUTHOR, font=BOLD)]), d.p(branding.ABOUT_TEXT, d.small), d.p(links, d.small)]
    if logo is None or not Path(logo).is_file():
        return [d.p(branding.ABOUT_HEADING, d.h2), *text]
    row = Table([[[Image(Path(logo), 2 * CM, 2 * CM)], text]], [2.6 * CM, 14.4 * CM],
                style=TableStyle(grid=None, pad=(0, 6, 0, 0)))
    return [d.p(branding.ABOUT_HEADING, d.h2), row]


def _decorate(title: str, target: str, logo_path: Path | None):
    """Draws the cover band on page 1, a slim header on every later page, and every page's footer."""
    width, height = 595.2756, 841.8898
    logo = Path(logo_path) if logo_path and Path(logo_path).is_file() else None

    def footer(page: Canvas, page_no: int, total: int) -> None:
        page.line(2 * CM, 1.55 * CM, width - 2 * CM, 1.55 * CM, LINE)
        page.text(2 * CM, 1.05 * CM, _plain(REPORT_NOTE), ITALIC, 7.5, MUTED)
        page.text_right(width - 2 * CM, 1.05 * CM, f"Page {page_no} of {total}", "Helvetica", 7.5, MUTED)

    def cover(page: Canvas) -> None:
        page.rect(0, height - 5.6 * CM, width, 5.6 * CM, NAVY)
        page.rect(0, height - 5.6 * CM, width, 0.12 * CM, TEAL)
        x = 2 * CM
        if logo:
            page.image(logo, x, height - 4.1 * CM, 2.4 * CM, 2.4 * CM)
            x += 3.0 * CM
        page.text(x, height - 2.15 * CM, "SCOPEGUARD SCANNER", BOLD, 9, TEAL)
        page.text(x, height - 3.05 * CM, _one_line(title)[:48], BOLD, 24, WHITE)
        page.text(x, height - 3.75 * CM, _one_line(target)[:90], "Helvetica", 10, "#B8C2D6")

    def header(page: Canvas) -> None:
        if logo:
            page.image(logo, 2 * CM, height - 1.55 * CM, 0.65 * CM, 0.65 * CM)
        page.text(2.85 * CM, height - 1.25 * CM, "ScopeGuard security report", BOLD, 8, ACCENT)
        page.text_right(width - 2 * CM, height - 1.25 * CM, _one_line(target)[:80], "Helvetica", 8, MUTED)
        page.line(2 * CM, height - 1.75 * CM, width - 2 * CM, height - 1.75 * CM, LINE)

    def decorate(page: Canvas, page_no: int, total: int) -> None:
        (cover if page_no == 1 else header)(page)
        footer(page, page_no, total)

    return decorate


def build_pdf(path: str | Path, *, title: str, target: str, meta: list[tuple[str, str]],
              summary: str | None, findings: list, sources: dict[str, dict], red_flags: list[str],
              blocked: list[str], summary_heading: str = "Executive Summary",
              recommendations: list[dict] | None = None, guardrails: dict | None = None,
              logo: Path | None = None, asvs_coverage: dict | None = None,
              frameworks_crosswalk: dict | None = None) -> Path:
    """Write the PDF report to ``path`` (same inputs as ``docx_report.build_docx``; ``logo`` defaults
    to the console favicon)."""
    from scopeguard.report import AUTHOR

    logo = logo or default_logo()
    d = _Pdf()
    counts = {s: sum(1 for f in findings if _sev(f) == s) for s in ORDER}
    flow = _cover(d, title, target, meta, counts)
    flow.append(d.p(summary_heading, d.h1))
    flow.append(d.p(d.cited(summary, sources)) if summary else d.p([d.t("No summary available.", font=ITALIC)], d.small))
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

    doc = Document(margins=(2.3 * CM, 2 * CM, 2.1 * CM, 2 * CM))
    doc.build(flow)
    info = {"Title": _one_line(f"{title}: {target}")[:250], "Author": AUTHOR,
            "Subject": "Automated web security assessment", "Creator": "ScopeGuard Scanner",
            "Producer": "ScopeGuard Scanner", "Keywords": "security, DAST, SAST, OWASP, ASVS"}
    return doc.save(path, info=info, decorate=_decorate(title, target, logo))
