# Copyright 2026 Priyojit Chakraborty
# SPDX-License-Identifier: Apache-2.0
"""Says when a newer ScopeGuard release is on PyPI (stdlib only).

One anonymous GET to PyPI's public JSON page for the package, at most once a day: no account, no
machine id, nothing about the user or the scans; PyPI is the only address contacted. The answer is
cached on disk, so later starts read it without a request. Offline, blocked or slow (``TIMEOUT``
seconds) = no notice and no error; the last known answer is kept and shown with its date. It never
blocks or slows a start (``start`` runs it in a background thread) and prints only to stderr (stdout
is the stdio MCP channel).

Off with ``UPDATE_CHECK=false`` (environment or ``.env``), and automatically in CI (``CI`` set) and in
the Docker image (``SCOPEGUARD_IN_DOCKER``; an image is updated by pulling a new one, not with pip).

The notice names the Python versions the new release runs on (from its PyPI classifiers) and warns
when the Python in use is not one of them.
"""
from __future__ import annotations

import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path

PACKAGE = "pentest-agent"
PRODUCT = "ScopeGuard Scanner"
URL = f"https://pypi.org/pypi/{PACKAGE}/json"
INTERVAL_SECONDS = 24 * 60 * 60  # one request a day at most, also after a failed one
TIMEOUT = 3.0
MAX_BYTES = 8 * 1024 * 1024  # the page lists every release; never read more than this
OFF_VALUES = frozenset({"0", "false", "no", "off"})
_VERSION_RE = re.compile(r"^\d{1,4}(\.\d{1,4}){1,3}$")
_PYTHON_RE = re.compile(r"^Programming Language :: Python :: (3\.\d{1,2})$")


def _setting(name: str) -> str:
    """The environment, else a NAME=value line in .env / SCOPEGUARD_ENV_FILE (as the CLI reads it)."""
    from scopeguard.audit import _dotenv_value

    return _dotenv_value(name)


def disabled_reason(setting: str | None = None) -> str:
    """Why no check runs ('' = it runs). ``setting``: an explicit UPDATE_CHECK value (the agent's settings)."""
    value = (setting if setting is not None else _setting("UPDATE_CHECK")).strip().lower()
    if value in OFF_VALUES:
        return "UPDATE_CHECK is off"
    if os.environ.get("CI"):
        return "CI"
    if os.environ.get("SCOPEGUARD_IN_DOCKER"):
        return "Docker image (pull a new image to update)"
    return ""


def current_version() -> str | None:
    """The installed package's version (None when not installed, e.g. a bare source tree)."""
    from importlib import metadata

    try:
        return metadata.version(PACKAGE)
    except metadata.PackageNotFoundError:
        return None


def parse(version: str | None) -> tuple[int, ...] | None:
    """'0.3.28' -> (0, 3, 28); None for anything that is not a plain release number."""
    if not version or not _VERSION_RE.match(version):
        return None
    return tuple(int(n) for n in version.split("."))


def cache_path() -> Path:
    custom = os.environ.get("UPDATE_CHECK_CACHE")
    return Path(custom) if custom else Path.home() / ".cache" / "scopeguard" / "update-check.json"


def _read_cache(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_cache(path: Path, data: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass  # a read-only home: check again next time, never fail


def _context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def fetch(timeout: float = TIMEOUT) -> dict:
    """{'latest': '0.3.29', 'pythons': ['3.12', ...]} from PyPI. Raises OSError / ValueError on any failure."""
    agent = f"{PACKAGE}/{current_version() or 'unknown'} update-check"
    req = urllib.request.Request(URL, headers={"User-Agent": agent, "Accept": "application/json"})
    # A fixed https URL (pypi.org), never user input.
    with urllib.request.urlopen(req, timeout=timeout, context=_context()) as resp:  # nosec B310 - fixed https URL
        body = resp.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("PyPI answer too large")
    info = json.loads(body).get("info") or {}
    latest = str(info.get("version") or "")
    if parse(latest) is None:
        raise ValueError("PyPI answer has no release number")
    pythons = sorted({m.group(1) for c in info.get("classifiers") or [] if (m := _PYTHON_RE.match(str(c)))},
                     key=lambda v: tuple(int(n) for n in v.split(".")))
    return {"latest": latest, "pythons": pythons}


def check(*, now: float | None = None, fetcher: Callable[[], dict] = fetch, path: Path | None = None,
          current: str | None = None) -> dict:
    """The newest release known: from the cache when it is under a day old, else asked once.

    {current, latest, pythons, newer, checked_at, as_of (when the newest answer is older than a day:
    the last request failed), error}. Never raises."""
    now = time.time() if now is None else now
    path = path or cache_path()
    current = current if current is not None else current_version()
    cached = _read_cache(path)
    error = ""
    if now - float(cached.get("checked_at") or 0) >= INTERVAL_SECONDS:
        try:
            got = fetcher()
            cached = {"checked_at": now, "answered_at": now, "latest": got["latest"], "pythons": got["pythons"]}
        except (OSError, ValueError, KeyError, TypeError) as exc:
            error = type(exc).__name__
            cached = {**cached, "checked_at": now}  # keep the last answer; no new request for a day
        _write_cache(path, cached)
    return _view(cached, current, now, error)


def _view(cached: dict, current: str | None, now: float, error: str = "") -> dict:
    latest = cached.get("latest") if parse(cached.get("latest")) else None
    answered = float(cached.get("answered_at") or 0)
    have, new = parse(current), parse(latest)
    stale = bool(answered) and now - answered >= INTERVAL_SECONDS
    return {"current": current, "latest": latest, "pythons": list(cached.get("pythons") or []),
            "newer": bool(have and new and new > have), "checked_at": cached.get("checked_at"),
            "as_of": time.strftime("%Y-%m-%d", time.gmtime(answered)) if stale else "", "error": error}


def cached(path: Path | None = None, current: str | None = None) -> dict:
    """What the last check found, without any request (for the console)."""
    current = current if current is not None else current_version()
    return _view(_read_cache(path or cache_path()), current, time.time())


def python_list(pythons: list[str]) -> str:
    """['3.12', '3.13', '3.14'] -> 'Python 3.12, 3.13 and 3.14'."""
    if not pythons:
        return ""
    if len(pythons) == 1:
        return f"Python {pythons[0]}"
    return f"Python {', '.join(pythons[:-1])} and {pythons[-1]}"


def notice(info: dict, python: tuple[int, ...] | None = None) -> str:
    """The message for a newer release ('' when there is none)."""
    if not info.get("newer"):
        return ""
    text = f"A new version of {PRODUCT} is available: {info['latest']} (you have {info['current']})"
    if info.get("as_of"):
        text += f", as of {info['as_of']}"
    text += "."
    pythons = info.get("pythons") or []
    if pythons:
        text += f" It runs on {python_list(pythons)}."
        here = ".".join(str(n) for n in tuple(python or sys.version_info)[:2])
        if here not in pythons:
            text += f" Your Python {here} is not one of them: install a supported Python first."
    return text + f" Update with: pip install -U {PACKAGE}"


def _can_encode(text: str, stream) -> bool:
    try:
        text.encode(getattr(stream, "encoding", None) or "ascii")
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def _colour(stream) -> bool:
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def banner(info: dict, stream=None, python: tuple[int, ...] | None = None) -> str:
    """The notice as a framed box for a terminal ('' when there is no newer release).

    Box-drawing characters and colour only where the stream can show them (a Windows code page or a
    file gets ASCII; NO_COLOR, a pipe or TERM=dumb get no colour)."""
    if not info.get("newer"):
        return ""
    stream = stream or sys.stderr
    here = ".".join(str(n) for n in tuple(python or sys.version_info)[:2])
    pythons = info.get("pythons") or []
    lines = [(f"New version of {PRODUCT} available" + (f" (as of {info['as_of']})" if info.get("as_of") else ""), "title"),
             (f"{info['current']}  ->  {info['latest']}", "version")]
    if pythons:
        lines.append((f"Runs on {python_list(pythons)}", ""))
        if here not in pythons:
            lines.append((f"Your Python {here} is not one of them: install a supported Python first.", "warn"))
    lines.append((f"Update:  pip install -U {PACKAGE}", "cmd"))
    fancy = _can_encode("\u256d\u2500\u256e\u2502\u2570\u256f\u2191\u2192", stream)
    tl, h, tr, v, bl, br = ("\u256d", "\u2500", "\u256e", "\u2502", "\u2570", "\u256f") if fancy else ("+", "-", "+", "|", "+", "+")
    if fancy:
        lines[0] = ("\u2191 " + lines[0][0], "title")
        lines[1] = (lines[1][0].replace("->", "\u2192"), "version")
    width = max(len(text) for text, _ in lines) + 4
    paint = _colour(stream)
    codes = {"title": "1;32", "version": "1;36", "warn": "33", "cmd": "1"}

    def row(text: str, kind: str) -> str:
        pad = " " * (width - 4 - len(text))
        body = f"\x1b[{codes[kind]}m{text}\x1b[0m" if paint and kind in codes else text
        return f"{v}  {body}{pad}  {v}"

    return "\n".join([tl + h * width + tr, *(row(t, k) for t, k in lines), bl + h * width + br])


def start(print_to: Callable[[str], None] | None = None, setting: str | None = None,
          style: str = "box") -> threading.Thread | None:
    """Show the newest release known, then refresh it in the background when it is over a day old.

    The cached answer is printed at once (no request), so even a short command shows it; a background
    request runs only when the cache is stale and prints only a release not shown yet. None when the
    check is off. ``print_to`` defaults to stderr; ``style`` "box" (a framed box) or "line" (one line,
    for logs)."""
    if disabled_reason(setting):
        return None
    out = print_to or (lambda line: print(line, file=sys.stderr, flush=True))
    show = banner if style == "box" else (lambda info: notice(info))
    shown: set = set()

    def emit(info: dict) -> None:
        text = show(info)
        if text and info.get("latest") not in shown:
            shown.add(info.get("latest"))
            out(text)

    try:
        emit(cached())
    except (OSError, ValueError, RuntimeError):  # a hint only: it must never break a start
        pass

    def run() -> None:
        try:
            emit(check())
        except (OSError, ValueError, RuntimeError):
            return

    thread = threading.Thread(target=run, name="update-check", daemon=True)
    thread.start()
    return thread
