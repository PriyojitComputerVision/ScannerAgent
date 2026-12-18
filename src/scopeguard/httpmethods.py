"""HTTP methods in an ``Allow`` header: which ones are risky (stdlib).

WSTG-CONF-06 (Test HTTP Methods) is about methods a page should not accept: on a page meant to be
read, GET / HEAD / OPTIONS (and POST for forms) are expected, so an ``Allow`` header listing only
those is correct and never a finding. Only state-changing, tracing or WebDAV methods count.
"""
from __future__ import annotations

import re

RISKY_METHODS = ("PUT", "DELETE", "PATCH", "TRACE", "TRACK", "CONNECT", "DEBUG",
                 "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK")
_TOKEN = re.compile(r"[A-Za-z][A-Za-z-]*")


def allowed_methods(allow: str) -> list[str]:
    """The method names in an ``Allow`` header, upper-case, in order, each once."""
    seen: list[str] = []
    for token in _TOKEN.findall(allow or ""):
        name = token.upper()
        if name not in seen:
            seen.append(name)
    return seen


def risky_methods(allow: str) -> list[str]:
    """The risky methods an ``Allow`` header lists (whole names, never a substring match)."""
    return [m for m in allowed_methods(allow) if m in RISKY_METHODS]
