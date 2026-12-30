"""Deterministic analysis of a website's browser *console output* and the ``console.*`` calls in the
JavaScript found on it. Standard library only (so it runs in the sandbox and the engine).

The JS SAST rules (``engine.JS_RULES``) look at code for dangerous sinks and hardcoded secrets.
This module is the runtime-log counterpart: what the site actually *prints* to the browser console,
and the logging statements in its code, which routinely leak tokens, credentials, stack traces and
internal paths. It is a detector, not a decision: every match is a plain finding dict with the same
fields ``engine.Findings.add`` uses, and the LLM log-analyzer sub-agent builds its summary on top of
these (never instead of them).

No value of a matched secret is ever put in the evidence (``_redact``).
"""
from __future__ import annotations

import re

# OWASP category / severity labels, kept identical to engine's so findings merge and map to ASVS.
A02 = "A02:2021-Cryptographic Failures"
A05 = "A05:2021-Security Misconfiguration"
A09 = "A09:2021-Security Logging and Monitoring Failures"

# Every title this module reports (the log analyzer picks the scan's log findings by them, whatever
# step found them: the engine's JS check, the sandbox check, the sign-in window).
TITLES = frozenset({
    "Secret or token written to the browser console",
    "Credential value logged to the browser console",
    "Stack trace or internal path exposed in the browser console",
    "Code logs a credential or token to the console",
    "Debug console logging left in client code",
})

# A JWT (three base64url segments) printed or stored anywhere.
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
BEARER_RE = re.compile(r"(?i)\bauthorization\b\s*[:=]\s*['\"]?\s*(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
# Common secret shapes (a subset of engine.JS_RULES, enough to catch them in log *output* too).
_SECRET_PATTERNS = (
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("JS_API_TOKEN", re.compile(r"\b(?:ghp|gho|github_pat|glpat|xox[baprs]|sk_live|rk_live)_[A-Za-z0-9_]{16,}")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("JWT", JWT_RE),
    ("BEARER", BEARER_RE),
)
# A credential-looking key printed with a non-trivial value: password=..., "secret": "...".
_CRED_VALUE_RE = re.compile(
    r"""(?i)\b(?:password|passwd|pwd|api[_-]?key|secret|client[_-]?secret|access[_-]?token|"""
    r"""refresh[_-]?token|session[_-]?id|private[_-]?key)\b\s*[:=]\s*['"]?"""
    r"""(?!(?-i:[a-z]+(?:[_.-][a-z]+)*)['"\s,}])\S{6,}""")
# A server-side stack trace or internal path leaking into the browser.
_STACKTRACE_RE = re.compile(r"(?i)\b(?:traceback \(most recent call last\)|exception in thread|"
                            r"\bat [\w$.]+\s*\((?:/|[A-Za-z]:\\)|caused by:|nullpointerexception|"
                            r"java\.lang\.|org\.springframework\.|werkzeug|django\.|node_modules[/\\])")
_INTERNAL_PATH_RE = re.compile(r"(?:/(?:home|var|usr|opt|app|srv|root)/[\w./-]{2,}|[A-Za-z]:\\\\?[\w\\./-]{3,})")
# A console.* call in code whose argument mentions a credential/token: a logging leak in the source.
# A console.* call; its argument list is read up to the closing parenthesis on the same line.
_CONSOLE_CALL_RE = re.compile(r"\bconsole\s*\.\s*(?:log|info|debug|warn|error|trace|dir)\s*\(([^;\n]{0,300})")
# A sensitive *identifier* passed as an argument (after string text and comments are blanked):
# camelCase / snake_case names that hold a credential. Bare "token" / "session" are not on the list:
# a lexer token, a "Session closed" message or a session object are not credentials.
_SENSITIVE_IDENT_RE = re.compile(
    r"""(?<![\w$])(?:password|passwd|pwd|passphrase|secret|client_?secret|api_?key|apikey|"""
    r"""access_?token|refresh_?token|id_?token|auth_?token|bearer_?token|jwt|bearer|authorization|"""
    r"""credentials?|session_?id|private_?key|secret_?key)(?![\w$])""", re.IGNORECASE)
_CONSOLE_ANY_RE = re.compile(r"\bconsole\s*\.\s*(?:log|info|debug|dir|trace)\s*\(")
# String literals (text blanked, ${...} interpolations kept: they are code) and comments.
# In a template literal a "$" either opens a complete ${...} (no backtick inside) or is a plain "$": the
# branches never overlap, so a run of "${}" has one parse (no exponential backtracking, CodeQL py/redos).
_STRING_RE = re.compile(r"""'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|"""
                        r"""`(?:\\.|\$\{[^}`]*\}|\$(?!\{[^}`]*\})|[^`\\$])*`""")
_COMMENT_RE = re.compile(r"/\*.*?\*/|(?<![:\\])//[^\n]*", re.DOTALL)
_INTERP_RE = re.compile(r"\$\{([^}]*)\}")

MAX_FINDINGS = 0  # no cap (consistent with the code step; ordering only)


def _redact(text: str) -> str:
    """Mask any secret-looking run so the evidence never carries the value."""
    out = text
    for _name, rx in _SECRET_PATTERNS:
        out = rx.sub("<redacted>", out)
    out = _CRED_VALUE_RE.sub(lambda m: m.group(0).split("=")[0].split(":")[0] + "=<redacted>", out)
    return out


def _f(*, severity, category, title, description, url, evidence, cwe, recommendation,
       confidence="medium", rule=None):
    return {"source": "log_analysis", "category": category, "severity": severity, "title": title,
            "description": description, "url": url, "evidence": evidence[:300], "cwe": cwe,
            "confidence": confidence, "recommendation": recommendation,
            **({"rule_id": rule} if rule else {})}


def console_log_findings(lines, url: str = "") -> list[dict]:
    """Findings from the browser console output of one page (``lines``: text or a list of lines)."""
    if isinstance(lines, str):
        lines = lines.splitlines()
    out: list[dict] = []
    seen: set[tuple] = set()

    def add(key, finding):
        if key not in seen:
            seen.add(key)
            out.append(finding)

    for raw in lines:
        line = str(raw)
        for name, rx in _SECRET_PATTERNS:
            if rx.search(line):
                add((name, "console"), _f(
                    severity="high", category=A02, cwe="CWE-532",
                    title="Secret or token written to the browser console",
                    description=("The page printed a credential or token to the JavaScript console, "
                                 "where any script on the page (or an attacker reading the logs) can read it."),
                    url=url, evidence=_redact(line), rule=name,
                    recommendation="Never log tokens, keys or credentials; strip debug logging from production."))
        if _CRED_VALUE_RE.search(line):
            add(("cred", "console"), _f(
                severity="high", category=A09, cwe="CWE-532",
                title="Credential value logged to the browser console",
                description="A password or credential appears in console output.",
                url=url, evidence=_redact(line),
                recommendation="Remove credential logging; log identifiers, never secrets."))
        if _STACKTRACE_RE.search(line) or _INTERNAL_PATH_RE.search(line):
            add(("stack", "console"), _f(
                severity="low", category=A09, cwe="CWE-209", confidence="medium",
                title="Stack trace or internal path exposed in the browser console",
                description=("A server stack trace or internal file path reached the browser console, "
                             "revealing framework, versions and directory layout."),
                url=url, evidence=_redact(line)[:200],
                recommendation="Return generic client errors; keep stack traces in server logs only."))
    return out


def _code_only(args: str) -> str:
    """The argument text with string contents blanked (``${...}`` interpolations kept: they are code)."""
    def blank(m: re.Match) -> str:
        s = m.group(0)
        if s.startswith("`"):
            return " ".join(_INTERP_RE.findall(s)) or '""'
        return '""'
    return _STRING_RE.sub(blank, args)


def _sensitive_console_call(code: str) -> tuple[str, str] | None:
    """(the console call text, the sensitive identifier) of the first console.* call that passes a
    credential-holding identifier as an argument; None if there is none."""
    for m in _CONSOLE_CALL_RE.finditer(code):
        hit = _SENSITIVE_IDENT_RE.search(_code_only(m.group(1)))
        if hit:
            return m.group(0), hit.group(0)
    return None


def code_console_findings(code: str, where: str = "") -> list[dict]:
    """Findings from ``console.*`` logging statements in a piece of JavaScript ``code``.

    Comments are ignored, and only an *identifier* that holds a credential counts (a word inside a
    log message, a lexer token or a session object does not). Type declaration files (``.d.ts``)
    hold no runtime code and are skipped."""
    if str(where).split("#", 1)[0].lower().endswith(".d.ts"):
        return []
    code = _COMMENT_RE.sub(" ", code)
    out: list[dict] = []
    sensitive = _sensitive_console_call(code)
    if sensitive:
        call, ident = sensitive
        out.append(_f(
            severity="medium", category=A09, cwe="CWE-532",
            title="Code logs a credential or token to the console",
            description=(f"A console logging statement passes `{ident}` (a password, token, secret or "
                         "Authorization value); it will leak at runtime."),
            url=where, evidence=_redact(call)[:200],
            recommendation="Remove sensitive data from console.* calls; never log secrets."))
    elif _CONSOLE_ANY_RE.search(code):
        out.append(_f(
            severity="info", category=A05, cwe="CWE-489", confidence="low",
            title="Debug console logging left in client code",
            description="console.log/debug statements remain in the shipped JavaScript.",
            url=where, evidence="console.* call(s) present",
            recommendation="Strip debug logging from production builds (e.g. a bundler drop_console)."))
    return out
