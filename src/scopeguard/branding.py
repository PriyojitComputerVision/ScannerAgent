"""The author block and logo every report carries (stdlib only).

``ABOUT_*`` is the "About the author" section at the end of each report (Markdown, HTML, Word, PDF,
Excel, CSV); fixed text and fixed https links, never data from a scan. ``logo_path`` finds the
console's images inside the installed ``pentest_agent`` package without importing it (the CLI works
without the logo when that package is absent).
"""
from __future__ import annotations

import base64
import functools
import importlib.util
from pathlib import Path

AUTHOR = "Priyojit Chakraborty"
WEBSITE = "https://priyojit-chakraborty-ai-engineer.onrender.com"
GITHUB = "https://github.com/PriyojitComputerVision"
PROJECT = "https://github.com/PriyojitComputerVision/ScannerAgent"
PYPI = "https://pypi.org/project/pentest-agent/"

ABOUT_HEADING = "About the author"
ABOUT_TEXT = (f"{AUTHOR} is the author and maintainer of ScopeGuard Scanner (pentest-agent on PyPI), "
              "released under the Apache License 2.0. Contributions are welcome; questions and bug "
              "reports go to the project's GitHub issues.")
# (label, url): every one https and fixed here.
ABOUT_LINKS: tuple[tuple[str, str], ...] = (
    ("Website", WEBSITE),
    ("GitHub", GITHUB),
    ("Project", PROJECT),
    ("PyPI", PYPI),
)

# The images, relative to the pentest_agent package: the small photo (HTML / Word / Excel reports, a few
# KB inline) and the favicon (PDF cover, drawn from the file).
PHOTO = ("webui", "about", "photo.jpg")
FAVICON = ("webui", "favicon", "favicon.png")


def logo_path(parts: tuple[str, ...] = PHOTO) -> Path | None:
    """The image file inside the installed pentest_agent package, or None."""
    spec = importlib.util.find_spec("pentest_agent")
    for folder in (spec.submodule_search_locations or []) if spec else []:
        path = Path(folder).joinpath(*parts)
        if path.is_file():
            return path
    return None


@functools.cache
def logo_data_uri() -> str:
    """The photo as a ``data:image/jpeg;base64,...`` URI for the self-contained HTML report ("" if absent)."""
    path = logo_path(PHOTO)
    if path is None:
        return ""
    return "data:image/jpeg;base64," + base64.b64encode(path.read_bytes()).decode("ascii")


def about_markdown() -> list[str]:
    """The About section as Markdown lines."""
    links = " · ".join(f"[{label}]({url})" for label, url in ABOUT_LINKS)
    return [f"## {ABOUT_HEADING}", "", ABOUT_TEXT, "", links, ""]


def about_rows() -> list[tuple[str, str]]:
    """The About section as (label, value) rows (Excel, CSV)."""
    return [("Author", AUTHOR), ("About", ABOUT_TEXT), *ABOUT_LINKS]
