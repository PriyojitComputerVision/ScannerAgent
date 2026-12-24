"""The stdlib PDF writer behind the PDF report (scopeguard.pdf_writer): no reportlab, no Pillow."""
from __future__ import annotations

import re
import struct
import zlib
from pathlib import Path

import pytest

from scopeguard import pdf_report, pdf_writer
from scopeguard.pdf_writer import CM, Document, Paragraph, Run, Style, Table, wrap

MARGINS = (2 * CM, 2 * CM, 2 * CM, 2 * CM)


def _streams(data: bytes) -> list[bytes]:
    out = []
    for m in re.finditer(rb"stream\n(.*?)\nendstream", data, re.DOTALL):
        try:
            out.append(zlib.decompress(m.group(1)))
        except zlib.error:
            continue
    return out


def _png(width: int, height: int, ctype: int, pixels: bytes, filters: list[int]) -> bytes:
    """A PNG with the given filter per row (the inverse of the writer's unfiltering)."""
    bpp = {0: 1, 2: 3, 4: 2, 6: 4}[ctype]
    stride, raw, prev = width * bpp, bytearray(), bytes(width * bpp)
    for r in range(height):
        line = pixels[r * stride:(r + 1) * stride]
        kind = filters[r % len(filters)]
        out = bytearray()
        for i, x in enumerate(line):
            a = line[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            p = a + b - c
            pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
            pred = [0, a, b, (a + b) >> 1, a if pa <= pb and pa <= pc else b if pb <= pc else c][kind]
            out.append((x - pred) & 0xFF)
        raw += bytes([kind]) + out
        prev = line

    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, ctype, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(raw))) + chunk(b"IEND", b""))


def _doc(flow) -> bytes:
    doc = Document(margins=MARGINS)
    doc.build(flow)
    return pdf_writer._Writer(doc, {"Title": "t"}, None).render()


def test_the_report_needs_neither_reportlab_nor_pillow():
    import importlib.util
    import sys

    assert importlib.util.find_spec("reportlab") is None and importlib.util.find_spec("PIL") is None
    for module in (pdf_writer, pdf_report):
        imports = re.findall(r"^\s*(?:from|import) ([\w.]+)", Path(module.__file__).read_text(encoding="utf-8"), re.MULTILINE)
        assert all(name.split(".")[0] in sys.stdlib_module_names or name.startswith(("scopeguard", "__future__"))
                   for name in imports), imports


def test_same_input_same_bytes(tmp_path):
    flow = [Paragraph([Run("Hello "), Run("link", url="https://example.com/")], Style())]
    assert _doc(flow) == _doc(flow)


@pytest.mark.parametrize(("hostile", "written"), [
    (") Tj ET BT /F1 99 Tf (pwned", b"(\\) Tj ET BT /F1 99 Tf \\(pwned) Tj"),
    ("back\\slash ( )", b"(back\\\\slash \\( \\)) Tj"),
    ("nul\x00 bell\x07 <x>", b"(nul bell <x>) Tj"),
])
def test_text_is_only_ever_a_string(hostile, written):
    """Scanned text cannot end the string literal and add operators: parentheses and backslashes are
    escaped, control characters dropped."""
    data = _doc([Paragraph([Run(pdf_report._one_line(hostile))], Style())])
    content = b"".join(_streams(data))
    assert written in content.replace(b") Tj ET\nBT", b"").replace(b"\n", b" ") or written in content


def test_wrapped_lines_never_exceed_the_width():
    runs = [Run("word " * 40), Run("x" * 300), Run("\nafter a break")]
    lines = wrap([r.resolved(Style()) for r in runs], 200)
    assert len(lines) > 5
    assert all(sum(f.width for f in line) <= 200.01 for line in lines)
    assert any(f.text == "after" for f in lines[-1])


@pytest.mark.parametrize("ctype", [0, 2, 4, 6])
def test_png_decoding_round_trip_for_every_filter(ctype):
    bpp = {0: 1, 2: 3, 4: 2, 6: 4}[ctype]
    w, h = 7, 6
    pixels = bytes((i * 37 + (i // 5) * 11) & 0xFF for i in range(w * h * bpp))
    img = pdf_writer._png(_png(w, h, ctype, pixels, [0, 1, 2, 3, 4]))
    assert img is not None and (img.width, img.height) == (w, h)
    colours = 1 if ctype in (0, 4) else 3
    expect_colour = bytes(b for i, b in enumerate(pixels) if i % bpp < colours)
    assert zlib.decompress(img.data) == expect_colour
    if bpp != colours:
        assert zlib.decompress(img.alpha) == pixels[bpp - 1::bpp]
    else:
        assert img.alpha is None


def test_jpeg_header_and_unusable_images():
    photo = Path(pdf_report.default_logo()).parents[1] / "about" / "photo.jpg"
    img = pdf_writer._jpeg(photo.read_bytes())
    assert img is not None and (img.width, img.height, img.colours, img.jpeg) == (192, 192, 3, True)
    assert pdf_writer._png(b"not a png") is None and pdf_writer._jpeg(b"\xff\xd8garbage") is None
    palette = _png(2, 2, 2, bytes(12), [0]).replace(b"IHDR" + struct.pack(">II", 2, 2) + b"\x08\x02",
                                                     b"IHDR" + struct.pack(">II", 2, 2) + b"\x08\x03")
    assert pdf_writer._png(palette) is None  # palette PNGs are not supported: the image is left out


def test_an_unreadable_image_is_left_out(tmp_path):
    bad = tmp_path / "logo.png"
    bad.write_bytes(b"\x89PNG\r\n\x1a\nbroken")
    data = _doc([Table([[[pdf_writer.Image(bad, 20, 20)], [Paragraph([Run("x")], Style())]]], [40, 100])])
    assert b"/Subtype /Image" not in data and data.startswith(b"%PDF-1.4")


def test_long_rows_split_across_pages_and_keep_every_line():
    lines = "\n".join(f"line {i:03d}" for i in range(300))
    code = Table([[[Paragraph([Run(lines)], Style(font="Courier", size=8, leading=10.4, after=0))]]], [17 * CM])
    data = _doc([Paragraph([Run("Header")], Style()), code])
    assert len(re.findall(rb"/Type /Page[^s]", data)) >= 4
    text = b"".join(_streams(data))
    assert all(f"(line {i:03d})".encode() in text for i in range(300))


def test_links_internal_and_external():
    flow = [Paragraph([Run("jump", dest="src_S1"), Run(" "), Run("nowhere", dest="src_S9"),
                       Run(" "), Run("ext", url="https://example.com/ü?a=(1)")], Style()),
            pdf_writer.PageBreak(), Paragraph([Run("[S1] target")], Style(), anchor="src_S1")]
    data = _doc(flow)
    assert data.count(b"/Dest [") == 1  # the unknown anchor gets no link
    assert b"/URI (https://example.com/%C3%BC?a=\\(1\\))" in data


def test_document_information_strings():
    assert pdf_writer.pdf_text_string("Priyojit Chakraborty") == b"(Priyojit Chakraborty)"
    assert pdf_writer.pdf_text_string("a (b) \\") == b"(a \\(b\\) \\\\)"
    assert pdf_writer.pdf_text_string("Café").startswith(b"<FEFF")
