"""A small PDF 1.4 writer for the reports (standard library only).

It knows what the reports need and nothing more: the four core fonts (Helvetica, Helvetica-Bold,
Helvetica-Oblique, Courier; WinAnsi, metrics in ``pdf_fonts``), paragraphs of styled runs wrapped to a
width, tables (grid lines, cell backgrounds, header rows repeated on every page, rows split across
pages), keep-together blocks, page breaks, JPEG and 8-bit PNG images (alpha as a soft mask), external
links (``/URI``), internal links to named anchors (``/Dest``), and page decorations drawn once the page
count is known ("Page X of Y"). The output is deterministic: no dates, no random ids.

It replaces reportlab, which needs Pillow for every import. Text is drawn, never interpreted: a
string is encoded to cp1252 (anything else becomes "?") and escaped, so scanned content cannot inject
PDF operators.
"""
from __future__ import annotations

import re
import struct
import zlib
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

from scopeguard.pdf_fonts import ASCENT_DESCENT, WIDTHS

CM = 72 / 2.54
A4 = (595.2756, 841.8898)
FONTS = ("Helvetica", "Helvetica-Bold", "Helvetica-Oblique", "Courier")
_FONT_KEY = {name: f"F{i}" for i, name in enumerate(FONTS, 1)}
LINK = "#1F5FBF"
_TOKEN = re.compile(r"\n|[ \t]+|[^ \t\n]+")


def _num(v: float) -> str:
    """A PDF number: at most two decimals, no trailing zeros."""
    text = f"{v:.2f}".rstrip("0").rstrip(".")
    return "0" if text in ("", "-0") else text


def rgb(colour: str) -> str:
    """'#RRGGBB' -> 'r g b' (0..1) for the rg / RG operators."""
    c = colour.lstrip("#")
    return " ".join(_num(int(c[i:i + 2], 16) / 255) for i in (0, 2, 4))


def encode(text: str) -> bytes:
    return text.encode("cp1252", "replace")


def text_width(text: str, font: str, size: float) -> float:
    widths = WIDTHS[font]
    return sum(widths[b] for b in encode(text)) * size / 1000


def escape_bytes(data: bytes) -> bytes:
    """Bytes for a PDF literal string (..): backslash and both parentheses escaped, CR as \\r."""
    return data.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)").replace(b"\r", b"\\r")


def pdf_text_string(text: str) -> bytes:
    """A text string for the document information: literal when printable ASCII, else UTF-16BE hex."""
    if all(32 <= ord(ch) < 127 for ch in text):
        return b"(" + escape_bytes(text.encode("ascii")) + b")"
    return b"<FEFF" + text.encode("utf-16-be").hex().upper().encode("ascii") + b">"


# --------------------------------------------------------------------------- text
@dataclass(frozen=True)
class Style:
    font: str = "Helvetica"
    size: float = 9.6
    leading: float = 13.4
    colour: str = "#1D2330"
    before: float = 0.0
    after: float = 4.0
    align: str = "left"


@dataclass(frozen=True)
class Run:
    """A piece of text with its look. Unset font / size / colour come from the paragraph's style."""

    text: str
    font: str | None = None
    size: float | None = None
    colour: str | None = None
    url: str | None = None   # external link
    dest: str | None = None  # internal link to an anchor
    back: str | None = None  # background (severity badges)

    def resolved(self, style: Style) -> Run:
        return replace(self, font=self.font or style.font, size=self.size or style.size,
                       colour=self.colour or style.colour)


@dataclass(frozen=True)
class Frag:
    run: Run
    text: str
    width: float


def _width(run: Run, text: str) -> float:
    return text_width(text, run.font or "Helvetica", run.size or 9.6)


def _tokens(runs: Sequence[Run]) -> Iterator[tuple[Run, str]]:
    for run in runs:
        for tok in _TOKEN.findall(run.text):
            yield run, tok


def _trim(line: list[Frag]) -> list[Frag]:
    while line and line[-1].text.isspace():
        line.pop()
    return line


def _split_word(run: Run, word: str, room: float) -> tuple[str, str]:
    """The longest head of ``word`` that fits ``room`` (at least one character) and the rest."""
    cut, used = 0, 0.0
    for ch in word:
        w = _width(run, ch)
        if used + w > room and cut:
            break
        used += w
        cut += 1
    return word[:cut], word[cut:]


class _LineBuilder:
    def __init__(self, width: float):
        self.width = width
        self.lines: list[list[Frag]] = []
        self.line: list[Frag] = []
        self.used = 0.0

    def flush(self) -> None:
        self.lines.append(_trim(self.line))
        self.line, self.used = [], 0.0

    def space(self, run: Run, tok: str) -> None:
        if self.line:  # a space at the start of a line is dropped
            w = _width(run, tok)
            self.line.append(Frag(run, tok, w))
            self.used += w

    def word(self, run: Run, tok: str) -> None:
        w = _width(run, tok)
        if self.used + w > self.width and self.line:
            self.flush()
        while w > self.width:  # longer than a whole line (URLs, code): break it by characters
            head, tok = _split_word(run, tok, self.width)
            self.line.append(Frag(run, head, _width(run, head)))
            self.flush()
            w = _width(run, tok)
        if tok:
            self.line.append(Frag(run, tok, w))
            self.used += w


def wrap(runs: Sequence[Run], width: float) -> list[list[Frag]]:
    """Runs -> lines of fragments no wider than ``width`` (``\\n`` forces a break)."""
    b = _LineBuilder(width)
    for run, tok in _tokens(runs):
        if tok == "\n":
            b.flush()
        elif tok.isspace():
            b.space(run, tok)
        else:
            b.word(run, tok)
    if b.line or not b.lines:
        b.flush()
    return b.lines


# --------------------------------------------------------------------------- drawing
class Canvas:
    """The operators and links of one page (PDF coordinates: origin bottom left, points)."""

    def __init__(self, size: tuple[float, float] = A4):
        self.width, self.height = size
        self.ops: list[str] = []
        self.links: list[tuple[tuple[float, float, float, float], str | None, str | None]] = []
        self.images: set[str] = set()  # files drawn on this page

    def rect(self, x: float, y: float, w: float, h: float, fill: str) -> None:
        self.ops.append(f"{rgb(fill)} rg {_num(x)} {_num(y)} {_num(w)} {_num(h)} re f")

    def line(self, x1: float, y1: float, x2: float, y2: float, colour: str, width: float = 0.5) -> None:
        self.ops.append(f"{rgb(colour)} RG {_num(width)} w {_num(x1)} {_num(y1)} m {_num(x2)} {_num(y2)} l S")

    def text(self, x: float, y: float, text: str, font: str = "Helvetica", size: float = 9.6,
             colour: str = "#1D2330") -> None:
        body = escape_bytes(encode(text)).decode("latin-1")
        self.ops.append(f"BT /{_FONT_KEY[font]} {_num(size)} Tf {rgb(colour)} rg {_num(x)} {_num(y)} Td ({body}) Tj ET")

    def text_right(self, x_right: float, y: float, text: str, font: str = "Helvetica", size: float = 9.6,
                   colour: str = "#1D2330") -> None:
        self.text(x_right - text_width(text, font, size), y, text, font, size, colour)

    def image(self, path: str | Path, x: float, y: float, w: float, h: float) -> None:
        key = image_key(path)
        self.images.add(str(path))
        self.ops.append(f"q {_num(w)} 0 0 {_num(h)} {_num(x)} {_num(y)} cm /{key} Do Q")


    def link(self, box: tuple[float, float, float, float], url: str | None = None, dest: str | None = None) -> None:
        self.links.append((box, url, dest))


def image_key(path: str | Path) -> str:
    """A placeholder name for an image file in the page operators (replaced by /ImN when written)."""
    return "img" + str(path).encode("utf-8").hex()


# --------------------------------------------------------------------------- images
@dataclass(frozen=True)
class ImageData:
    width: int
    height: int
    colours: int          # 1 = gray, 3 = RGB
    data: bytes           # DCT (JPEG) or zlib-compressed samples
    jpeg: bool
    alpha: bytes | None   # zlib-compressed 8-bit alpha, or None


def _jpeg(data: bytes) -> ImageData | None:
    """Width, height and components from a JPEG's frame header (the bytes are embedded as they are)."""
    if data[:2] != b"\xff\xd8":
        return None
    pos = 2
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        marker = data[pos + 1]
        length = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            _bits, height, width, comps = struct.unpack(">BHHB", data[pos + 4:pos + 10])
            return ImageData(width, height, comps, data, True, None) if comps in (1, 3) else None
        pos += 2 + length
    return None


def _png_chunks(data: bytes) -> tuple[tuple[int, ...] | None, bytes]:
    pos, header, idat = 8, None, []
    while pos + 8 <= len(data):
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", body)
        elif kind == b"IDAT":
            idat.append(body)
        elif kind == b"IEND":
            break
    return header, b"".join(idat)


def _sub(line: bytearray, _prev: bytearray, bpp: int) -> None:
    for i in range(bpp, len(line)):
        line[i] = (line[i] + line[i - bpp]) & 0xFF


def _up(line: bytearray, prev: bytearray, _bpp: int) -> None:
    for i in range(len(line)):
        line[i] = (line[i] + prev[i]) & 0xFF


def _average(line: bytearray, prev: bytearray, bpp: int) -> None:
    for i in range(len(line)):
        left = line[i - bpp] if i >= bpp else 0
        line[i] = (line[i] + ((left + prev[i]) >> 1)) & 0xFF


def _paeth(line: bytearray, prev: bytearray, bpp: int) -> None:
    for i in range(len(line)):
        a = line[i - bpp] if i >= bpp else 0
        b = prev[i]
        c = prev[i - bpp] if i >= bpp else 0
        p = a + b - c
        pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
        line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 0xFF


_UNFILTER: dict[int, Callable[[bytearray, bytearray, int], None]] = {
    0: lambda _line, _prev, _bpp: None, 1: _sub, 2: _up, 3: _average, 4: _paeth}


def _unfilter(raw: bytes, width: int, height: int, bpp: int) -> bytes | None:
    stride, pos = width * bpp, 0
    prev, out = bytearray(stride), bytearray()
    for _ in range(height):
        kind = raw[pos]
        line = bytearray(raw[pos + 1:pos + 1 + stride])
        pos += 1 + stride
        if kind not in _UNFILTER or len(line) != stride:
            return None
        _UNFILTER[kind](line, prev, bpp)
        out += line
        prev = line
    return bytes(out)


def _png(data: bytes) -> ImageData | None:
    """An 8-bit, non-interlaced gray / RGB PNG, with or without alpha; anything else -> None."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    header, idat = _png_chunks(data)
    if header is None:
        return None
    width, height, depth, ctype, _c, _f, interlace = header
    channels = {0: 1, 2: 3, 4: 2, 6: 4}.get(ctype)
    if depth != 8 or interlace or channels is None:
        return None
    try:
        pixels = _unfilter(zlib.decompress(idat), width, height, channels)
    except zlib.error:
        return None
    if pixels is None:
        return None
    colours = 1 if ctype in (0, 4) else 3
    if channels == colours:
        return ImageData(width, height, colours, zlib.compress(pixels), False, None)
    alpha = pixels[channels - 1::channels]
    colour = bytearray(width * height * colours)
    for c in range(colours):
        colour[c::colours] = pixels[c::channels]
    return ImageData(width, height, colours, zlib.compress(bytes(colour)), False, zlib.compress(alpha))


@lru_cache(maxsize=8)
def _load_image(path: str, _mtime: float) -> ImageData | None:
    data = Path(path).read_bytes()
    return _jpeg(data) or _png(data)


def load_image(path: str | Path) -> ImageData | None:
    """A JPEG or PNG image ready to embed, cached per file and modification time; None if unusable."""
    p = Path(path)
    try:
        return _load_image(str(p), p.stat().st_mtime)
    except OSError:
        return None


# --------------------------------------------------------------------------- flowables
class Paragraph:
    def __init__(self, runs: Sequence[Run], style: Style, anchor: str | None = None,
                 lines: list[list[Frag]] | None = None):
        self.style = style
        self.runs = [r.resolved(style) for r in runs]
        self.anchor = anchor
        self._lines = lines
        self._width: float | None = None if lines is None else -1.0

    def lines(self, width: float) -> list[list[Frag]]:
        if self._lines is None or (self._width != -1.0 and self._width != width):
            self._lines, self._width = wrap(self.runs, width), width
        return self._lines

    def height(self, width: float, top: bool = False) -> float:
        before = 0.0 if top else self.style.before
        return before + len(self.lines(width)) * self.style.leading + self.style.after

    def split(self, width: float, room: float, top: bool = False) -> tuple[Paragraph, Paragraph] | None:
        """The lines that fit ``room`` and the rest, or None when not even one line fits."""
        lines = self.lines(width)
        before = 0.0 if top else self.style.before
        n = int((room - before) // self.style.leading)
        if n < 1 or n >= len(lines):
            return None
        first = Paragraph([], replace(self.style, after=0.0), self.anchor, lines[:n])
        rest = Paragraph([], replace(self.style, before=0.0), None, lines[n:])
        return first, rest

    def draw(self, page: Canvas, anchors: dict, page_no: int, x: float, y: float, width: float,
             top: bool = False) -> None:
        st = self.style
        y -= 0.0 if top else st.before
        if self.anchor:
            anchors.setdefault(self.anchor, (page_no, y))
        for line in self.lines(width):
            used = sum(f.width for f in line)
            lx = x + ((width - used) / 2 if st.align == "center" else 0.0)
            baseline = y - (st.leading - st.size) / 2 - st.size * ASCENT_DESCENT["Helvetica"][0] / 1000 - 0.4
            _draw_line(page, line, lx, baseline)
            y -= st.leading


def _draw_line(page: Canvas, line: list[Frag], x: float, baseline: float) -> None:
    bx = x  # backgrounds first, so a badge's padding never covers the text before it
    for frag in line:
        if frag.run.back:
            size = frag.run.size or 9.6
            page.rect(bx - 1.5, baseline - size * 0.28, frag.width + 3, size * 1.18, frag.run.back)
        bx += frag.width
    _draw_text(page, line, x, baseline)
    link: list = []  # [x0, x1, size, url, dest] of the link being drawn: one annotation per link and line
    for frag in line:
        run = frag.run
        size = run.size or 9.6
        target = (run.url, run.dest) if (run.url or run.dest) else None
        if link and (target is None or (link[3], link[4]) != target):
            _add_link(page, link, baseline)
            link = []
        if target:
            link = [link[0] if link else x, x + frag.width, max(size, link[2] if link else 0), *target]
        x += frag.width
    if link:
        _add_link(page, link, baseline)


def _draw_text(page: Canvas, line: list[Frag], x: float, baseline: float) -> None:
    """One text operator per run of pieces with the same font, size and colour (spaces included)."""
    start = x
    parts: list[str] = []
    look: tuple[str, float, str] | None = None
    for frag in line:
        key = (frag.run.font or "Helvetica", frag.run.size or 9.6, frag.run.colour or "#1D2330")
        if key != look and parts and look:
            if "".join(parts).strip():
                page.text(start, baseline, "".join(parts), *look)
            parts = []
        if not parts:
            start, look = x, key
        parts.append(frag.text)
        x += frag.width
    if parts and look and "".join(parts).strip():
        page.text(start, baseline, "".join(parts), *look)


def _add_link(page: Canvas, link: list, baseline: float) -> None:
    x0, x1, size, url, dest = link
    page.link((x0, baseline - size * 0.25, x1, baseline + size * 0.85), url, dest)


@dataclass
class Spacer:
    height: float


@dataclass
class Image:
    path: Path
    width: float
    height: float


class PageBreak:
    pass


@dataclass
class CondPageBreak:
    height: float


@dataclass
class KeepTogether:
    items: list


Item = Paragraph | Spacer | Image
Cell = Sequence[Item]
Row = Sequence[Cell]


@dataclass
class TableStyle:
    grid: str | None = "#D9DEE8"   # inner and outer lines
    grid_width: float = 0.4
    pad: tuple[float, float, float, float] = (4, 6, 4, 6)  # top, right, bottom, left
    valign: str = "top"
    left_bar: tuple[str, float] | None = None       # a thick line before the first column
    separators: tuple[str, float] | None = None     # lines between columns (in place of the grid)


class Table:
    """Rows of cells; a cell is a list of Paragraph / Spacer / Image, with an optional background."""

    def __init__(self, rows: Sequence[Row], widths: Sequence[float], *, header_rows: int = 0,
                 backs: dict[tuple[int, int], str] | None = None, heights: Sequence[float] | None = None,
                 style: TableStyle | None = None):
        self.rows: list[Row] = list(rows)
        self.widths = list(widths)
        self.header_rows, self.backs = header_rows, backs or {}
        self.fixed = list(heights) if heights else None
        self.style = style or TableStyle()

    def _inner(self, col: int) -> float:
        return self.widths[col] - self.style.pad[1] - self.style.pad[3]

    def cell_height(self, items: Cell, col: int) -> float:
        return sum(_item_height(it, self._inner(col)) for it in items)

    def row_height(self, r: int, row: Row) -> float:
        if self.fixed and r < len(self.fixed):
            return self.fixed[r]
        pad = self.style.pad[0] + self.style.pad[2]
        return max((self.cell_height(items, c) for c, items in enumerate(row)), default=0.0) + pad

    def height(self) -> float:
        return sum(self.row_height(r, row) for r, row in enumerate(self.rows))

    def split_row(self, row: Row, room: float) -> tuple[Row, Row] | None:
        """Cut ``row`` so its first part fits ``room``; None when nothing of it fits."""
        inner = room - self.style.pad[0] - self.style.pad[2]
        first: list[list[Item]] = []
        rest: list[list[Item]] = []
        progressed = False
        for c, items in enumerate(row):
            head, tail = _split_items(items, self._inner(c), inner)
            first.append(head)
            rest.append(tail)
            progressed = progressed or bool(head)
        return (first, rest) if progressed else None

    def draw_row(self, page: Canvas, anchors: dict, page_no: int, r: int, row: Row,
                 x: float, y: float, height: float) -> None:
        st = self.style
        cx = x
        for c, items in enumerate(row):
            w = self.widths[c]
            back = self.backs.get((r, c)) or self.backs.get((-1, c))
            if back:
                page.rect(cx, y - height, w, height, back)
            content = self.cell_height(items, c)
            cy = y - st.pad[0] - ((height - st.pad[0] - st.pad[2] - content) / 2 if st.valign == "middle" else 0)
            for it in items:
                _draw_item(page, anchors, page_no, it, cx + st.pad[3], cy, self._inner(c))
                cy -= _item_height(it, self._inner(c))
            cx += w
        self._lines(page, x, y, height)

    def _lines(self, page: Canvas, x: float, y: float, height: float) -> None:
        st = self.style
        total = sum(self.widths)
        if st.grid:
            page.line(x, y, x + total, y, st.grid, st.grid_width)
            page.line(x, y - height, x + total, y - height, st.grid, st.grid_width)
            cx = x
            for w in [0.0, *self.widths]:
                cx += w
                page.line(cx, y, cx, y - height, st.grid, st.grid_width)
        if st.separators:
            cx = x
            for w in self.widths[:-1]:
                cx += w
                page.line(cx, y, cx, y - height, st.separators[0], st.separators[1])
        if st.left_bar:
            page.line(x, y, x, y - height, st.left_bar[0], st.left_bar[1])


def _split_items(items: Cell, width: float, room: float) -> tuple[list[Item], list[Item]]:
    head: list[Item] = []
    for i, it in enumerate(items):
        h = _item_height(it, width)
        if h <= room:
            head.append(it)
            room -= h
            continue
        parts = it.split(width, room) if isinstance(it, Paragraph) else None
        if parts:
            return [*head, parts[0]], [parts[1], *items[i + 1:]]
        return head, list(items[i:])
    return head, []


def _item_height(it: Item, width: float) -> float:
    if isinstance(it, Paragraph):
        return it.height(width)
    return it.height


def _draw_item(page: Canvas, anchors: dict, page_no: int, it: Item, x: float, y: float, width: float) -> None:
    if isinstance(it, Paragraph):
        it.draw(page, anchors, page_no, x, y, width)
    elif isinstance(it, Image):
        page.image(it.path, x, y - it.height, it.width, it.height)


# --------------------------------------------------------------------------- page layout
class Document:
    """Places flowables on pages, then writes the file."""

    def __init__(self, *, margins: tuple[float, float, float, float], size: tuple[float, float] = A4):
        self.size = size
        self.top, self.right, self.bottom, self.left = margins
        self.width = size[0] - self.left - self.right
        self.pages: list[Canvas] = []
        self.anchors: dict[str, tuple[int, float]] = {}
        self.y = 0.0
        self.new_page()

    # -- placement
    @property
    def fresh(self) -> bool:
        return self.y >= self.size[1] - self.top - 0.01

    @property
    def room(self) -> float:
        return self.y - self.bottom

    @property
    def full(self) -> float:
        return self.size[1] - self.top - self.bottom

    def new_page(self) -> None:
        self.pages.append(Canvas(self.size))
        self.y = self.size[1] - self.top

    def build(self, flow: Sequence) -> None:
        for item in flow:
            self.add(item)

    def add(self, item) -> None:
        if isinstance(item, PageBreak):
            if not self.fresh:
                self.new_page()
        elif isinstance(item, CondPageBreak):
            if self.room < item.height and not self.fresh:
                self.new_page()
        elif isinstance(item, Spacer):
            self.y -= min(item.height, self.room)
        elif isinstance(item, KeepTogether):
            self._keep_together(item.items)
        elif isinstance(item, Table):
            self._table(item)
        elif isinstance(item, Paragraph):
            self._paragraph(item)

    def _height(self, item) -> float:
        if isinstance(item, Paragraph):
            return item.height(self.width)
        if isinstance(item, Table):
            return item.height()
        if isinstance(item, KeepTogether):
            return sum(self._height(i) for i in item.items)
        return getattr(item, "height", 0.0)

    def _keep_together(self, items: list) -> None:
        total = sum(self._height(i) for i in items)
        if total > self.room and total <= self.full and not self.fresh:
            self.new_page()
        for it in items:
            self.add(it)

    def _paragraph(self, p: Paragraph) -> None:
        while True:
            top = self.fresh
            h = p.height(self.width, top)
            if h <= self.room:
                p.draw(self.pages[-1], self.anchors, len(self.pages), self.left, self.y, self.width, top)
                self.y -= h
                return
            parts = p.split(self.width, self.room, top)
            if parts is None:
                if top:  # a single line taller than a page: draw it anyway
                    p.draw(self.pages[-1], self.anchors, len(self.pages), self.left, self.y, self.width, top)
                    self.y -= min(h, self.room)
                    return
                self.new_page()
                continue
            parts[0].draw(self.pages[-1], self.anchors, len(self.pages), self.left, self.y, self.width, top)
            self.new_page()
            p = parts[1]

    def _header(self, t: Table) -> None:
        for r in range(t.header_rows):
            h = t.row_height(r, t.rows[r])
            t.draw_row(self.pages[-1], self.anchors, len(self.pages), r, t.rows[r], self.left, self.y, h)
            self.y -= h

    def _table(self, t: Table) -> None:
        head_h = sum(t.row_height(r, t.rows[r]) for r in range(t.header_rows))
        first = t.row_height(t.header_rows, t.rows[t.header_rows]) if len(t.rows) > t.header_rows else 0.0
        if head_h + min(first, self.full / 3) > self.room and not self.fresh:
            self.new_page()
        self._header(t)
        for r in range(t.header_rows, len(t.rows)):
            self._row(t, r)

    def _row(self, t: Table, r: int) -> None:
        row = t.rows[r]
        while True:
            h = t.row_height(r, row) if row is t.rows[r] else _cells_height(t, row)
            if h <= self.room:
                t.draw_row(self.pages[-1], self.anchors, len(self.pages), r, row, self.left, self.y, h)
                self.y -= h
                return
            parts = t.split_row(row, self.room)
            if parts is not None:
                h0 = _cells_height(t, parts[0])
                t.draw_row(self.pages[-1], self.anchors, len(self.pages), r, parts[0], self.left, self.y, h0)
                row = parts[1]
            elif self.fresh:  # nothing fits even on an empty page: draw it and move on
                t.draw_row(self.pages[-1], self.anchors, len(self.pages), r, row, self.left, self.y, h)
                self.y -= min(h, self.room)
                return
            self.new_page()
            self._header(t)

    # -- output
    def save(self, path: str | Path, *, info: dict[str, str],
             decorate: Callable[[Canvas, int, int], None] | None = None) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(_Writer(self, info, decorate).render())
        return out


def _cells_height(t: Table, row: Row) -> float:
    pad = t.style.pad[0] + t.style.pad[2]
    return max((t.cell_height(items, c) for c, items in enumerate(row)), default=0.0) + pad


# --------------------------------------------------------------------------- file output
class _Writer:
    def __init__(self, doc: Document, info: dict[str, str], decorate):
        self.doc, self.info, self.decorate = doc, info, decorate
        self.objects: dict[int, bytes] = {}
        self.count = 0

    def alloc(self) -> int:
        self.count += 1
        return self.count

    def put(self, num: int, body: bytes) -> None:
        self.objects[num] = body

    def stream(self, num: int, header: str, data: bytes) -> None:
        self.put(num, f"<< {header} /Length {len(data)} >>\nstream\n".encode() + data + b"\nendstream")

    def render(self) -> bytes:
        catalog, pages = self.alloc(), self.alloc()
        fonts = {name: self.alloc() for name in FONTS}
        for name, num in fonts.items():
            self.put(num, f"<< /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >>".encode())
        decorated = self._decorate()
        images = self._images(decorated)
        page_nums = [self.alloc() for _ in decorated]
        resources = ("<< /Font << " + " ".join(f"/{_FONT_KEY[n]} {num} 0 R" for n, num in fonts.items()) + " >> "
                     "/XObject << " + " ".join(f"/{key} {num} 0 R" for key, num in images.values()) + " >> >>")
        for i, (page, ops) in enumerate(decorated):
            self._page(page_nums[i], pages, page, ops, images, resources, page_nums)
        kids = " ".join(f"{n} 0 R" for n in page_nums)
        self.put(pages, f"<< /Type /Pages /Kids [{kids}] /Count {len(page_nums)} >>".encode())
        self.put(catalog, f"<< /Type /Catalog /Pages {pages} 0 R >>".encode())
        info = self.alloc()
        self.put(info, b"<< " + b" ".join(f"/{k} ".encode() + pdf_text_string(v) for k, v in self.info.items()) + b" >>")
        return self._file(catalog, info)

    def _decorate(self) -> list[tuple[Canvas, list[str]]]:
        total = len(self.doc.pages)
        out = []
        for i, page in enumerate(self.doc.pages, 1):
            under = Canvas(self.doc.size)
            if self.decorate:
                self.decorate(under, i, total)
            page.links[:0] = under.links
            page.images |= under.images
            out.append((page, under.ops + page.ops))
        return out

    def _images(self, decorated: list[tuple[Canvas, list[str]]]) -> dict[str, tuple[str, int]]:
        """Placeholder key -> (resource name, object number) for every usable image drawn."""
        found: dict[str, tuple[str, int]] = {}
        for path in sorted({p for page, _ops in decorated for p in page.images}):
            img = load_image(path)
            if img is not None:
                found[image_key(path)] = (f"Im{len(found) + 1}", self._image(img))
        return found

    def _image(self, img: ImageData) -> int:
        num = self.alloc()
        space = "/DeviceRGB" if img.colours == 3 else "/DeviceGray"
        extra = ""
        if img.alpha is not None:
            mask = self.alloc()
            self.stream(mask, f"/Type /XObject /Subtype /Image /Width {img.width} /Height {img.height} "
                              "/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode", img.alpha)
            extra = f" /SMask {mask} 0 R"
        filt = "/DCTDecode" if img.jpeg else "/FlateDecode"
        self.stream(num, f"/Type /XObject /Subtype /Image /Width {img.width} /Height {img.height} "
                         f"/ColorSpace {space} /BitsPerComponent 8 /Filter {filt}{extra}", img.data)
        return num

    def _page(self, num: int, parent: int, page: Canvas, ops: list[str], images: dict[str, tuple[str, int]],
              resources: str, page_nums: list[int]) -> None:
        content = "\n".join(_image_ops(op, images) for op in ops).encode("latin-1")
        cnum = self.alloc()
        self.stream(cnum, "/Filter /FlateDecode", zlib.compress(content, 6))
        annots = [n for n in (self._annot(box, url, dest, page_nums) for box, url, dest in page.links) if n]
        refs = f" /Annots [{' '.join(f'{n} 0 R' for n in annots)}]" if annots else ""
        self.put(num, (f"<< /Type /Page /Parent {parent} 0 R /MediaBox [0 0 {_num(page.width)} {_num(page.height)}] "
                       f"/Resources {resources} /Contents {cnum} 0 R{refs} >>").encode())

    def _annot(self, box, url: str | None, dest: str | None, page_nums: list[int]) -> int | None:
        rect = " ".join(_num(v) for v in box)
        if url:
            safe = quote(url, safe=":/?#[]@!$&'()*+,;=%~")
            action = b"/A << /S /URI /URI (" + escape_bytes(safe.encode("ascii")) + b") >>"
        elif dest and dest in self.doc.anchors:
            page_no, y = self.doc.anchors[dest]
            action = f"/Dest [{page_nums[page_no - 1]} 0 R /XYZ 0 {_num(y)} 0]".encode()
        else:
            return None
        num = self.alloc()
        self.put(num, f"<< /Type /Annot /Subtype /Link /Rect [{rect}] /Border [0 0 0] ".encode() + action + b" >>")
        return num

    def _file(self, catalog: int, info: int) -> bytes:
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = {}
        for num in sorted(self.objects):
            offsets[num] = len(out)
            out += f"{num} 0 obj\n".encode() + self.objects[num] + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {self.count + 1}\n0000000000 65535 f \n".encode()
        out += "".join(f"{offsets.get(n, 0):010d} 00000 n \n" for n in range(1, self.count + 1)).encode()
        out += (f"trailer\n<< /Size {self.count + 1} /Root {catalog} 0 R /Info {info} 0 R >>\n"
                f"startxref\n{xref}\n%%EOF\n").encode()
        return bytes(out)


_IMAGE_OP = re.compile(r"/(img[0-9a-f]+) Do Q$")


def _image_ops(op: str, images: dict[str, tuple[str, int]]) -> str:
    """An image operator with its resource name; dropped when the image could not be read."""
    m = _IMAGE_OP.search(op) if op.startswith("q ") else None
    if not m:
        return op
    found = images.get(m.group(1))
    return op[:m.start()] + f"/{found[0]} Do Q" if found else ""
