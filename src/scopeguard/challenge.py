"""Bot-protection challenge pages (stdlib only).

Hosting firewalls answer automated clients with an interstitial instead of the site: Vercel's
Security Checkpoint (``x-vercel-mitigated: challenge``, 403 + Retry-After), Cloudflare's managed
challenge (``cf-mitigated: challenge``, "Just a moment..."). Such a page has no links and its headers
belong to the firewall, so a crawl that only sees it covers nothing of the app. The scanner reports
that plainly and never tries to get around the challenge (no solving, no evasion): the owner allows
the scanner in the firewall (an IP rule, or an owner bypass header: :mod:`scopeguard.bypass`), or waits
and scans again.
"""
from __future__ import annotations

from collections.abc import Mapping

VERCEL = "Vercel Security Checkpoint"
CLOUDFLARE = "Cloudflare challenge"

_HEADER_SIGNS = (("x-vercel-mitigated", VERCEL), ("cf-mitigated", CLOUDFLARE))
_BODY_SIGNS = (
    ("vercel.link/security-checkpoint", VERCEL),
    ("challenges.cloudflare.com/cdn-cgi/challenge-platform", CLOUDFLARE),
    ("/cdn-cgi/challenge-platform/", CLOUDFLARE),
)
_CHALLENGE_STATUS = {403, 429, 503}
BODY_SNIFF = 64 * 1024

HOW_TO_FIX = {
    VERCEL: ("in the Vercel project turn off Attack Challenge Mode or add a Firewall bypass rule for the "
             "scanner's IP address"),
    CLOUDFLARE: "in Cloudflare add a WAF skip rule for the scanner's IP address",
}
OWNER_BYPASS = ("or give the scanner an owner bypass header (`pentest-auth bypass add <host>` creates the "
                "secret and shows the firewall rule that skips the challenge for it)")


def bot_challenge(status: int | None, headers: Mapping[str, str] | None, body: str = "") -> str | None:
    """The protection's name when a response is a bot-protection challenge, else None."""
    lowered = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    for name, provider in _HEADER_SIGNS:
        if lowered.get(name, "").strip() in ("challenge", "deny", "block"):
            return provider
    if status in _CHALLENGE_STATUS and body:
        head = body[:BODY_SNIFF].lower()
        for needle, provider in _BODY_SIGNS:
            if needle in head:
                return provider
    return None


def red_flag(provider: str, challenged: int, fetched: int, where: str = "Recon", bypass_sent: bool = False) -> str:
    """One plain sentence for the report (an error: the site's firewall refused the scan)."""
    if bypass_sent:  # the owner's header went out and the firewall still challenged: the rule does not match
        fix = ("check the firewall rule for the owner bypass header: it was sent with every request, but no rule "
               "skipped the challenge for it (header name and value must match exactly, and the rule must be "
               "published)")
    else:
        fix = HOW_TO_FIX.get(provider, "allow the scanner's IP address in the site's firewall") + ", " + OWNER_BYPASS
    return (f"{where}: the site answered {challenged} of {fetched} page request(s) with a bot-protection "
            f"challenge ({provider}), so its firewall refused the scan: the app itself was not crawled and "
            f"no findings were taken from the challenge page. To scan it, {fix}, or wait until the "
            f"challenge ends and scan again. The scanner does not try to get around it.")
