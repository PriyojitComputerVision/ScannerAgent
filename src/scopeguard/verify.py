"""Deterministic verification gate for active (payload) findings. Standard library only.

An active check that sees its indicator (a reflected payload, a database error, an evaluated
template, an injected header, a redirect, a file signature) does not report it at once. The
engine first runs differential requests and reports the finding only when they agree:

- **replay**: the same test with a fresh random marker shows the indicator again, so it is caused
  by this input and is reproducible, not a cached page or a one-off;
- **control**: a harmless value of the same shape (no quote, no template, no CR/LF, the original
  value) must *not* show it, so the payload is the cause and not the page itself;
- **context**: a reflection only inside markup that never runs (an HTML comment, ``<textarea>``,
  ``<title>``, ``<noscript>``, ``<xmp>``, ``<plaintext>``) is not reported as XSS.

No LLM takes part. A finding that fails is dropped with one of the fixed ``REASONS`` and counted in
``Verification.as_dict()`` (engine result ``verification`` and the "Finding verification" row of
the attack coverage), so a report says what was dropped and why.
"""
from __future__ import annotations

import re
import uuid

REASONS = {
    "not_reproduced": "a replay with a fresh marker did not show it again",
    "control_matched": "a harmless control value showed the same result, so the payload is not the cause",
    "inert_context": "reflected only inside markup that never runs (comment, textarea, title, noscript, xmp)",
    "unstable_baseline": "the page changes between two identical requests, so the difference proves nothing",
}

COVERAGE_CHECK = "Finding verification (differential replay)"
MAX_DROPS_KEPT = 50

# Markup whose content a browser never runs as HTML / script.
_INERT = re.compile(
    r"<!--.*?-->|<(textarea|title|noscript|xmp|plaintext|iframe|noembed|noframes)\b[^>]*>.*?</\1\s*>",
    re.IGNORECASE | re.DOTALL)


def fresh_marker(prefix: str = "sg") -> str:
    """A random alphanumeric marker, new for every request."""
    return f"{prefix}{uuid.uuid4().hex[:8]}"


def inert_spans(body: str) -> list[tuple[int, int]]:
    return [m.span() for m in _INERT.finditer(body)]


def reflected_live(body: str, needle: str) -> bool:
    """True when ``needle`` occurs at least once outside inert markup."""
    spans = inert_spans(body)
    start = body.find(needle)
    while start >= 0:
        if not any(a <= start < b for a, b in spans):
            return True
        start = body.find(needle, start + 1)
    return False


def ssti_second(payload: str) -> tuple[str, str]:
    """The same template payload with another product (7*191 = 1337): a page that merely contains
    the first answer cannot match the second one."""
    return payload.replace("7*7", "7*191"), "sg1337sg"


def similar_length(a: int, b: int) -> bool:
    """Two answers to the same request whose sizes agree (dynamic tokens, dates allowed)."""
    return abs(a - b) <= max(50, 0.03 * max(a, b))


def not_confirmed(check: str, url: str, param: str | None, reason: str) -> str:
    """The red-flag sentence for a finding the gate dropped (a note, never an error)."""
    return f"Finding not confirmed: {check} (parameter {param} at {url}) was dropped: {REASONS[reason]}"


class Verification:
    """Counts of the gate: findings checked, confirmed, dropped (with reasons)."""

    def __init__(self) -> None:
        self.checked = 0
        self.confirmed = 0
        self.dropped: list[dict] = []

    def decide(self, check: str, url: str, param: str | None, reason: str | None) -> bool:
        """Record one verdict. ``reason`` None = confirmed; else one of ``REASONS``."""
        if reason is not None and reason not in REASONS:
            raise ValueError(f"unknown verification reason {reason!r}")
        self.checked += 1
        if reason is None:
            self.confirmed += 1
            return True
        if len(self.dropped) < MAX_DROPS_KEPT:
            self.dropped.append({"check": check, "url": url, "param": param, "reason": reason})
        return False

    def as_dict(self) -> dict:
        reasons: dict[str, int] = {}
        for d in self.dropped:
            reasons[d["reason"]] = reasons.get(d["reason"], 0) + 1
        return {"checked": self.checked, "confirmed": self.confirmed,
                "dropped": self.checked - self.confirmed, "reasons": reasons,
                "dropped_findings": list(self.dropped)}

    def red_flags(self) -> list[str]:
        """One note-level red flag per dropped finding (``flag_levels``: "Finding not confirmed")."""
        return [not_confirmed(d["check"], d["url"], d["param"], d["reason"]) for d in self.dropped]

    def coverage_notes(self) -> list[str]:
        return [f"dropped {d['check']} (param {d['param']} at {d['url']}): {REASONS[d['reason']]}"
                for d in self.dropped]
