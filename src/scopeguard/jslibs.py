"""Well-known third-party JavaScript libraries served by a website (standard library only).

A library such as jQuery uses ``innerHTML``, ``eval`` or ``document.write`` inside its own code by design;
reporting those lines as the site's XSS sinks is noise the site owner cannot act on. A script counts as a
known library only when BOTH hold:

- its file name (last URL path segment) names the library (``jquery.min.js``, ``jquery-3.7.1.js``), and
- the file starts with that library's own banner comment (``/*! jQuery v3.7.1 | (c) OpenJS Foundation``).

So the site's own bundle, or a file merely *named* like a library, keeps every check. Secret rules still run
on library files (a key pasted into a vendored file is still a leak); only the pattern rules for dangerous
sinks and the console-logging checks are left out. Callers record the skipped file in their coverage notes.
"""
from __future__ import annotations

import re
import urllib.parse as up

# name -> (file-name regex, banner regex on the first BANNER_CHARS characters, after the comment opener)
_VERSIONED = r"(?:[.-]v?\d[\w.-]*)?(?:[.-](?:min|slim|bundle|esm|umd|prod|production))*\.js"
_OPENER = r"(?:/\*\*?!?|//!?)\s*(?:\*\s*)?"  # /*! , /** , // , //! and a leading " * " line
LIBRARIES: dict[str, tuple[re.Pattern[str], re.Pattern[str]]] = {
    name: (re.compile(rf"^{file}{_VERSIONED}$", re.IGNORECASE), re.compile(_OPENER + banner, re.IGNORECASE))
    for name, file, banner in (
        ("jQuery", r"jquery", r"jQuery\s+(?:JavaScript Library\s+)?v?\d"),
        ("jQuery UI", r"jquery-ui", r"jQuery UI\s*-\s*v?\d"),
        ("jQuery Migrate", r"jquery-migrate", r"jQuery Migrate\s*-?\s*v?\d"),
        ("Bootstrap", r"bootstrap", r"Bootstrap\s+v\d"),
        ("Popper", r"popper", r"(?:@popperjs/core|Popper\.js)\s+v?\d"),
        ("React", r"react(?:-dom)?", r"@license React\b"),
        ("Vue", r"vue", r"Vue\.js\s+v\d"),
        ("AngularJS", r"angular", r"@license AngularJS\s+v\d"),
        ("Lodash", r"lodash", r"@license\s+(?:\*\s*)?Lodash\b"),
        ("Underscore", r"underscore", r"Underscore\.js\s+\d"),
        ("Moment", r"moment(?:-with-locales)?", r"moment\.js\b"),
        ("D3", r"d3", r"https://d3js\.org\s+v\d"),
        ("Chart.js", r"chart", r"Chart\.js\s+v\d"),
        ("Axios", r"axios", r"Axios\s+v\d"),
        ("Modernizr", r"modernizr", r"modernizr\s+\d"),
        ("Handlebars", r"handlebars(?:\.runtime)?", r"(?:@license\s+)?handlebars\s+v\d"),
        ("DOMPurify", r"purify", r"@license DOMPurify\s+\d"),
    )
}
BANNER_CHARS = 600


def file_name(url: str) -> str:
    """The last path segment of a URL or path, without query / fragment / line anchor."""
    path = up.urlsplit(url).path if "://" in url else url.split("?", 1)[0].split("#", 1)[0]
    return path.rstrip("/").rsplit("/", 1)[-1]


def known_library(url: str, code: str) -> str | None:
    """The library's name when the file name AND its opening banner both say so, else None."""
    name = file_name(url)
    if not name.lower().endswith(".js"):
        return None
    head = code.lstrip("\ufeff \t\r\n")[:BANNER_CHARS]
    for lib, (file_rx, banner_rx) in LIBRARIES.items():
        if file_rx.match(name) and banner_rx.match(head):
            return lib
    return None


def note(url: str, lib: str) -> str:
    """The coverage note for a skipped library file."""
    return (f"{file_name(url)[:80]}: third-party library ({lib}) recognised by name and banner; "
            "its own internals are not reported as the site's sinks (secret rules still ran)")
