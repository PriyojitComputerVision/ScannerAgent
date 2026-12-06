"""Owner bypass headers for bot protection (stdlib only).

A site behind Vercel's Security Checkpoint or a Cloudflare challenge answers the scanner with a
challenge page instead of the app. The scanner never solves or evades a challenge. The owner can
let it in on purpose: they create a secret header value (``pentest-auth bypass add HOST``), add a
firewall rule on their site that skips the challenge when that header carries that value, and the
scanner then sends the header, only to that host, only over https.

- Vercel: Firewall -> Custom rule -> "Request Header" ``x-scopeguard-bypass`` "Equals" <value> ->
  action "Bypass". (Vercel's own "Protection Bypass for Automation" secret also works for
  Deployment Protection: header ``x-vercel-protection-bypass``.)
- Cloudflare: Security -> WAF -> Custom rule -> field "Header" ``x-scopeguard-bypass`` equals
  <value> -> action "Skip" (all remaining custom rules, managed challenge / Bot Fight Mode).

A table is ``{host: {header_name: value}}``. Values are secrets: they are never logged, audited or
written to a report.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from urllib.parse import urlsplit

DEFAULT_HEADER = "x-scopeguard-bypass"
VERCEL_AUTOMATION_HEADER = "x-vercel-protection-bypass"

HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
VALUE_RE = re.compile(r"^[\x21-\x7e]{16,256}$")  # visible ASCII, no spaces, long enough to be a secret
HOST_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")

# Headers the scanner sets itself or that carry credentials / routing: never a bypass header.
RESERVED = frozenset({
    "authorization", "proxy-authorization", "cookie", "host", "content-length", "content-type",
    "transfer-encoding", "connection", "upgrade", "te", "trailer", "accept-encoding", "user-agent",
    "origin", "referer", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-real-ip",
})


class BypassError(ValueError):
    """An invalid host, header name or value."""


def normalize_host(host: str) -> str:
    """``https://Example.com:443/x`` or ``Example.com`` -> ``example.com`` (raises BypassError)."""
    text = str(host or "").strip()
    if "://" in text:
        text = urlsplit(text).hostname or ""
    text = text.split("/", 1)[0].split(":", 1)[0].strip().lower().rstrip(".")
    if not HOST_RE.match(text):
        raise BypassError(f"not a host name: {host!r}")
    return text


def check_header(name: str, value: str) -> tuple[str, str]:
    """A valid (lower-case name, value) pair, or BypassError naming the problem (never the value)."""
    name = str(name or "").strip().lower()
    if not HEADER_NAME_RE.match(name):
        raise BypassError("the header name may hold only letters, digits and '-' (at most 64)")
    if name in RESERVED:
        raise BypassError(f"{name} cannot be a bypass header (the scanner sets it itself or it is a credential)")
    if not VALUE_RE.match(str(value or "")):
        raise BypassError("the value must be 16-256 visible ASCII characters without spaces")
    return name, str(value)


def clean_table(raw: Mapping | None) -> dict[str, dict[str, str]]:
    """Keep only valid entries of ``{host: {name: value}}`` (invalid ones are dropped silently)."""
    out: dict[str, dict[str, str]] = {}
    for host, headers in (raw or {}).items():
        try:
            key = normalize_host(host)
        except BypassError:
            continue
        if not isinstance(headers, Mapping):
            continue
        for name, value in headers.items():
            try:
                n, v = check_header(name, value)
            except BypassError:
                continue
            out.setdefault(key, {})[n] = v
    return out


def headers_for(url: str, table: Mapping[str, Mapping[str, str]] | None) -> dict[str, str]:
    """The bypass headers for this request: only for https URLs of a host in the table (its ``www.``
    twin included), never over plain http (the value is a secret)."""
    if not table:
        return {}
    parts = urlsplit(str(url))
    if parts.scheme.lower() != "https" or not parts.hostname:
        return {}
    host = parts.hostname.lower().rstrip(".")
    twin = host[4:] if host.startswith("www.") else "www." + host
    return dict(table.get(host) or table.get(twin) or {})


def hosts(table: Mapping | None) -> list[str]:
    return sorted(table or {})


def redact(text: str, table: Mapping[str, Mapping[str, str]] | None) -> str:
    """``text`` with every bypass value replaced (for anything shown or stored)."""
    out = str(text)
    for headers in (table or {}).values():
        for value in headers.values():
            if value:
                out = out.replace(value, "[redacted]")
    return out


def rule_help(host: str, header: str = DEFAULT_HEADER) -> list[str]:
    """Where to add the firewall rule (the value itself is shown only by the command that made it)."""
    vercel = (f"Vercel ({host}): Project -> Firewall -> Configure -> New rule: If 'Request Header' '{header}' "
              "'Equals' <the value> -> Then 'Bypass'. Save and publish.")
    cloudflare = (f"Cloudflare ({host}): Security -> WAF -> Custom rules -> Create rule: field 'Header', name "
                  f"'{header}', operator 'equals', value <the value> -> action 'Skip' (all remaining custom "
                  "rules, and Bot Fight Mode / managed challenge where offered).")
    return [vercel, cloudflare]
