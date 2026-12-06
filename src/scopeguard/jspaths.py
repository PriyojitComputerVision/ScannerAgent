"""Paths named inside a site's own JavaScript (stdlib only).

Single-page and script-driven sites often have no ``<a href>`` links at all: index.html loads a
module that decides the page at run time (``location.replace("/login.html")``,
``fetch("/auth/me")``, ``import ... from "../api.js"``). A crawler that reads only HTML links then
sees one page. This module reads the site's own script text and returns

- ``scripts``: modules it imports (``import ... from "./x.js"``, ``import("./y.js")``), resolved
  against the script's URL;
- ``pages``: absolute-path string literals (``"/dashboard.html"``, ``"/auth/me"``), resolved
  against the origin.

Only the text is read; nothing is executed. The caller decides what is in scope and fetches with
GET only, within its usual page budget.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

MAX_PATHS_PER_SCRIPT = 200
SCRIPT_EXT = (".js", ".mjs")

_IMPORT_FROM = re.compile(r"""\b(?:import|export)\b[^'"`;]*?\bfrom\s*(["'])([^"'\s]{1,300})\1""")
_IMPORT_BARE = re.compile(r"""\bimport\s*\(?\s*(["'])([^"'\s]{1,300})\1""")
# '/x', "/x/y.html", `/api/z` (no "//" = protocol-relative, no ${...}, no spaces)
_ABS_PATH = re.compile(r"""(?<![A-Za-z0-9_$\\])(["'`])(/[A-Za-z0-9_~%-][A-Za-z0-9_~%./-]{0,200})\1""")
_NOT_A_PAGE = re.compile(r"\.(?:css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|json)$", re.IGNORECASE)


def _is_script(path: str) -> bool:
    return urlsplit(path).path.lower().endswith(SCRIPT_EXT)


def extract(text: str, script_url: str) -> dict[str, list[str]]:
    """``{"scripts": [...], "pages": [...]}`` as absolute URLs (deduplicated, in order of appearance)."""
    scripts: list[str] = []
    pages: list[str] = []
    seen: set[str] = set()

    def add(bucket: list[str], url: str) -> None:
        url = url.split("#", 1)[0]
        if url and url not in seen and len(scripts) + len(pages) < MAX_PATHS_PER_SCRIPT:
            seen.add(url)
            bucket.append(url)

    body = str(text or "")
    for rx in (_IMPORT_FROM, _IMPORT_BARE):
        for m in rx.finditer(body):
            spec = m.group(2)
            if spec.startswith(("./", "../", "/")) and not spec.startswith("//"):
                add(scripts, urljoin(script_url, spec))
    for m in _ABS_PATH.finditer(body):
        path = m.group(2)
        if "//" in path or path.endswith("/.") or _NOT_A_PAGE.search(urlsplit(path).path):
            continue
        add(scripts if _is_script(path) else pages, urljoin(script_url, path))
    return {"scripts": scripts, "pages": pages}


def script_sources(html_scripts: list[tuple[str | None, str]], page_url: str) -> tuple[list[str], list[str]]:
    """From a page's ``<script>`` tags as ``(src, inline_text)``: (script URLs to fetch, page URLs named
    by the inline scripts)."""
    fetch: list[str] = []
    pages: list[str] = []
    for src, inline in html_scripts:
        if src:
            if not src.strip().startswith("//"):
                fetch.append(urljoin(page_url, src.strip()))
        elif inline:
            found = extract(inline, page_url)
            fetch.extend(found["scripts"])
            pages.extend(found["pages"])
    return fetch, pages
