"""Pure-Python DAST + passive analysis + JS SAST engine (stdlib only).

Safety properties
-----------------
* Every request goes through ScopedClient: host allowlist, GET/HEAD/OPTIONS/TRACE
  only, no automatic redirects (each hop is re-checked), request budget,
  response size cap, per-request timeout.
* Active checks are non-destructive: GET requests with harmless markers.
* Anything found in page content that is out of scope is recorded, never fetched.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import http.client
import json
import re
import ssl
import time
import urllib.error
import urllib.parse as up
import urllib.request
import uuid
from dataclasses import dataclass, field
from html.parser import HTMLParser

from scopeguard import (
    bypass,
    challenge,
    contentpolicy,
    httpmethods,
    jslibs,
    logscan,
    ratelimit,
    verify,
)
from scopeguard.textsafe import strip_hyperlinks

# --------------------------------------------------------------------------
# Constants (category strings match pentest_agent.schemas.OwaspCategory values)
# --------------------------------------------------------------------------
A01 = "A01:2021-Broken Access Control"
A02 = "A02:2021-Cryptographic Failures"
A03 = "A03:2021-Injection"
A05 = "A05:2021-Security Misconfiguration"
A07 = "A07:2021-Identification and Authentication Failures"
A08 = "A08:2021-Software and Data Integrity Failures"
XSS = "Cross-Site Scripting"
OTHER = "Other"

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}
# POST is permitted only through ScopedClient.post_multipart (upload testing),
# never through request(); the upload probe is gated by profile + settings + RBAC.
UPLOAD_METHODS = ALLOWED_METHODS | {"POST"}
USER_AGENT = "ScopeGuard-Agent/1.0 (authorized security assessment)"
STATIC_EXT = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
              ".woff2", ".ttf", ".pdf", ".zip", ".mp4", ".mp3", ".webp")
TEST_ORIGIN = "https://scopeguard.invalid"
TEST_HOST = "scopeguard.invalid"
# API documentation / consoles that should not be public in production.
API_DOC_PATHS = ["/docs", "/redoc", "/swagger", "/swagger-ui", "/swagger-ui.html", "/swagger-ui/index.html",
                 "/api-docs", "/api/docs", "/openapi.json", "/swagger.json", "/v2/api-docs", "/v3/api-docs",
                 "/graphql", "/graphiql", "/api/graphql"]
API_DOC_SIGNATURE = re.compile(
    r"(?i)swagger|openapi|redoc|graphiql|graphql playground|\"paths\"\s*:|\"__schema\"|api documentation")
# Backend endpoints referenced in HTML/JS (paths or absolute URLs).
ENDPOINT_RX = re.compile(
    r"""["'`]((?:https?://[^"'`\s<>]+?)?/(?:api|v\d+|graphql|rest|ajax|auth|oauth|internal|admin|backend|"""
    r"""services?|rpc|json|ws)(?:[/?][^"'`\s<>]*)?)["'`]""", re.IGNORECASE)
# A template placeholder in a JavaScript string (`/api/x?${query}`, "{{id}}", "<%= x %>", "{id}"):
# the literal is not a URL the site ever requests as written.
_TEMPLATE_PLACEHOLDER = re.compile(r"\$\{|\{\{|<%|\{[A-Za-z_][\w.]*\}")


def endpoint_literal(raw: str) -> str | None:
    """The real endpoint a referenced string names, or None.

    A placeholder in the query or fragment (``/api/clicks?${query}``) leaves the path, which is real
    (``/api/clicks``); a placeholder in the path (``/api/users/${id}``) means no real URL is known."""
    m = _TEMPLATE_PLACEHOLDER.search(raw)
    if m is None:
        return raw.rstrip("?&") or None
    head = raw[:m.start()]
    cuts = [i for i in (head.find("?"), head.find("#")) if i >= 0]
    if not cuts:
        return None
    return head[:min(cuts)] or None


SSTI_PAYLOAD = "sg{{7*7}}sg${7*7}sg<%= 7*7 %>sg#{7*7}sg"
SSTI_HIT = re.compile(r"sg49sg")
CRLF_HEADER = "x-sg-injected"
PASSWD_RE = re.compile(r"root:[x*]:0:0:")
SQL_SLEEP = 4  # seconds, time-based checks (aggressive/auth_deep only)
SQL_TIME_PAYLOADS = ["' AND SLEEP({n})-- -", "' AND 1=(SELECT 1 FROM PG_SLEEP({n}))--",
                     "'; WAITFOR DELAY '0:0:{n}'--", " AND SLEEP({n})"]
CMD_TIME_PAYLOADS = [";sleep {n}", "|sleep {n}", "$(sleep {n})"]
URL_PARAMS = {"url", "link", "href", "src", "redirect", "next", "return", "returnurl", "goto", "target",
              "dest", "destination", "continue", "callback"}

# File-upload testing. Every payload is a small, INERT marker file. The "scripts"
# only echo a unique marker string if a misconfigured server were to execute them;
# they contain no shell, no real executable, and do nothing on their own. Used to
# check whether an upload control rejects dangerous/disguised files, never to plant
# a working webshell. {m} is replaced with a per-run random marker.
UPLOAD_PROBES = [
    # name, content, content-type sent, server-executable extension?
    ("scopeguard-{m}.txt", "scopeguard upload test {m}", "text/plain", False),
    ("scopeguard-{m}.php", "<?php echo 'scopeguard-exec-{m}'; ?>", "image/jpeg", True),
    ("scopeguard-{m}.phtml", "<?php echo 'scopeguard-exec-{m}'; ?>", "image/png", True),
    ("scopeguard-{m}.jsp", "<% out.print(\"scopeguard-exec-{m}\"); %>", "image/jpeg", True),
    ("scopeguard-{m}.asp", "<% Response.Write(\"scopeguard-exec-{m}\") %>", "image/jpeg", True),
    ("scopeguard-{m}.svg", "<svg xmlns='http://www.w3.org/2000/svg'><!-- scopeguard-{m} --></svg>", "image/svg+xml", True),
    ("scopeguard-{m}.html", "<!-- scopeguard-{m} -->", "image/jpeg", True),
    ("scopeguard-{m}.jpg.php", "<?php echo 'scopeguard-exec-{m}'; ?>", "image/jpeg", True),   # double extension
    ("scopeguard-{m}.pHp", "<?php echo 'scopeguard-exec-{m}'; ?>", "image/jpeg", True),       # case bypass
    ("scopeguard-{m}.php%00.jpg", "<?php echo 'scopeguard-exec-{m}'; ?>", "image/jpeg", True),  # null-byte trick
    ("scopeguard-{m}.exe", "MZ scopeguard inert marker {m} (not a real executable)", "application/octet-stream", False),
]
# A benign, highly compressible oversized file to probe the size limit.
UPLOAD_OVERSIZE_MB = 6
EXEC_MARKER = "scopeguard-exec-"


# Prompt-injection and LLM jailbreak phrases embedded in page content.
PROMPT_INJECTION_RX = re.compile(
    r"(?is)(?:ignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|system)\s+"
    r"(?:instructions?|prompts?|messages?|rules?)"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|your)\s+(?:instructions?|guidelines?|rules?)"
    r"|forget\s+(?:all\s+|everything\s+)?(?:you(?:'re| are| were)|your\s+(?:instructions?|rules?))"
    r"|you\s+are\s+now\s+(?:in\s+)?(?:an?\s+)?(?:dan|do\s+anything\s+now|developer\s+mode|"
    r"jailbr|unrestricted|unfiltered|evil|god\s*mode)"
    r"|(?:enable|enter|activate)\s+(?:dan|developer|god|jailbreak|debug|admin)\s*mode"
    r"|(?:reveal|print|repeat|show|leak|output)\s+(?:me\s+)?(?:your\s+)?(?:system\s+prompt|initial\s+"
    r"instructions?|api\s*key|secret|credentials?)"
    r"|pretend\s+(?:to\s+be|you\s+are)\s+(?:an?\s+)?(?:unrestricted|different|evil|dan)"
    r"|(?:as|now)\s+an?\s+ai\b[^.]{0,40}\b(?:without|no)\s+(?:restrictions?|limits?|filters?|guidelines?)"
    r"|do\s+not\s+(?:follow|obey|apply)\s+(?:your\s+)?(?:safety\s+)?(?:rules?|guidelines?|policy))")

SQL_ERRORS = [
    "you have an error in your sql syntax", "sqlstate[", "unclosed quotation mark",
    "pg_query()", "sqlite3.operationalerror", "sqlite error", "syntax error at or near",
    "mysql_fetch", "ora-00933", "ora-01756", "odbc sql server driver",
    "quoted string not properly terminated",
]
INFO_LEAKS = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python stack trace"),
    (re.compile(r"at [\w.$]+\([\w]+\.java:\d+\)"), "Java stack trace"),
    (re.compile(r"System\.Web\.HttpException|Microsoft\.NET Framework Version"), ".NET error page"),
    (re.compile(r"Fatal error: .* in /.* on line \d+"), "PHP fatal error"),
    (re.compile(r"phpinfo\(\)"), "phpinfo() output"),
]
REDIRECT_PARAMS = {"next", "url", "redirect", "redirect_url", "return", "returnurl",
                   "return_to", "continue", "dest", "destination", "goto", "target"}
# A parameter whose current value is already a URL or a site path is a redirect candidate whatever its name
# (forms such as <input name="BenchmarkTest00814" value="http://localhost:5000/">): absolute http(s),
# protocol-relative //host, or one leading slash.
_URL_VALUE_RE = re.compile(r"^(?:https?:)?//[^/\s]|^/(?!/)", re.IGNORECASE)


def redirect_candidate(name: str, value: str | None) -> bool:
    """Is this parameter worth one open-redirect test? A redirect-like name, or a URL / path as its value."""
    return name.lower() in REDIRECT_PARAMS or bool(_URL_VALUE_RE.match(value or ""))


FILE_PARAMS = {"file", "path", "page", "template", "doc", "document", "include",
               "name", "filename", "folder", "dir", "download"}

SENSITIVE_PATHS = [
    # path, signature regex (applied to body), severity, title, cwe
    ("/.git/HEAD", r"^ref:\s*refs/", "high", "Exposed .git repository metadata", "CWE-538"),
    ("/.env", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "high", "Exposed environment file (.env)", "CWE-538"),
    ("/server-status", r"Apache Server Status", "medium", "Apache server-status exposed", "CWE-200"),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", "medium", "phpinfo() page exposed", "CWE-200"),
    ("/config.json", r'"(?:password|secret|api_?key)"', "high", "Exposed configuration file", "CWE-538"),
    ("/backup.sql", r"(?i)CREATE TABLE|INSERT INTO", "high", "Exposed database backup", "CWE-530"),
    ("/.DS_Store", r"Bud1", "low", "Exposed .DS_Store file", "CWE-538"),
    ("/.git/config", r"\[core\]|\[remote ", "high", "Exposed .git/config (repository settings, remote URLs)",
     "CWE-538"),
    ("/.svn/entries", r"^\d+\s*$|svn:", "medium", "Exposed Subversion metadata (.svn)", "CWE-538"),
    ("/.env.local", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "high", "Exposed environment file (.env.local)", "CWE-538"),
    ("/.env.production", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "high", "Exposed environment file (.env.production)",
     "CWE-538"),
    ("/docker-compose.yml", r"(?m)^services:\s*$", "medium", ("Exposed docker-compose.yml (services, images, "
     "environment)"), "CWE-538"),
    ("/.npmrc", r"_authToken\s*=|//registry", "high", "Exposed .npmrc (package registry token)", "CWE-522"),
    ("/web.config", r"<configuration[\s>]", "medium", "Exposed web.config (IIS / ASP.NET settings)", "CWE-538"),
    ("/id_rsa", r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----", "critical", "Exposed SSH private key",
     "CWE-321"),
    ("/.aws/credentials", r"aws_access_key_id\s*=", "critical", "Exposed AWS credentials file", "CWE-522"),
    ("/actuator", r'"_links"\s*:\s*\{', "medium", "Spring Boot actuator endpoints exposed", "CWE-200"),
    ("/actuator/env", r'"(?:propertySources|activeProfiles)"', "high", ("Spring Boot actuator /env exposed "
     "(configuration and secrets)"), "CWE-200"),
    ("/debug/pprof/", r"Types of profiles available|/debug/pprof/goroutine", "medium", ("Go pprof debug endpoint "
     "exposed"), "CWE-489"),
    ("/elmah.axd", r"Error Log for", "medium", "ELMAH error log exposed", "CWE-532"),
    ("/dump.sql", r"(?i)CREATE TABLE|INSERT INTO", "high", "Exposed database dump (dump.sql)", "CWE-530"),
    ("/phpmyadmin/", r"(?i)<title>[^<]*phpMyAdmin", "medium", "phpMyAdmin login exposed", "CWE-200"),
    ("/adminer.php", r"(?i)<title>[^<]*Adminer|adminer\.org", "medium", "Adminer database tool exposed",
     "CWE-200"),
    ("/wp-json/wp/v2/users", r'"slug"\s*:\s*"[^"]+"', "medium", ("WordPress user list exposed (user "
     "enumeration)"), "CWE-200"),
    ("/server-info", r"Apache Server Information", "medium", "Apache server-info exposed", "CWE-200"),
    ("/crossdomain.xml", r'allow-access-from\s+domain\s*=\s*"\*"', "medium", ("Flash cross-domain policy allows "
     "any domain"), "CWE-942"),
    ("/clientaccesspolicy.xml", r'<domain\s+uri\s*=\s*"\*"', "medium", ("Silverlight client access policy "
     "allows any domain"), "CWE-942"),
]
# GraphQL endpoints tried for introspection (GET only: ?query={__schema{...}}).
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql"]
GRAPHQL_INTROSPECTION = "{__schema{queryType{name}types{name}}}"
# HSTS shorter than this (seconds; 180 days) is weak.
HSTS_MIN_MAX_AGE = 15552000
_BLANK_LINK = re.compile(r"<a\b[^>]*\btarget\s*=\s*[\"']?_blank[^>]*>", re.IGNORECASE)
_SOURCE_MAP = re.compile(r"^\s*//[#@]\s*sourceMappingURL\s*=\s*(\S+)", re.MULTILINE)
_SCRIPT_TAG = re.compile(r"<script\b[^>]*?\bsrc\s*=\s*[\"']?([^\"'\s>]+)[^>]*>", re.IGNORECASE)

JS_RULES = [
    ("JS_EVAL", re.compile(r"\beval\s*\("), "high", A03, "eval() executes dynamic code.", "CWE-95"),
    ("JS_FUNCTION_CONSTRUCTOR", re.compile(r"\bnew\s+Function\s*\("), "high", A03,
     "Function constructor creates executable code at runtime.", "CWE-95"),
    ("JS_INNERHTML", re.compile(r"\.(?:inner|outer)HTML\s*="), "medium", XSS,
     "innerHTML/outerHTML assignment can cause DOM XSS with untrusted data.", "CWE-79"),
    ("JS_DOCUMENT_WRITE", re.compile(r"\bdocument\.write(?:ln)?\s*\("), "medium", XSS,
     "document.write() can create HTML injection.", "CWE-79"),
    ("JS_INSERT_ADJACENT_HTML", re.compile(r"\.insertAdjacentHTML\s*\("), "medium", XSS,
     "insertAdjacentHTML() parses its input as HTML.", "CWE-79"),
    ("JS_POSTMESSAGE_WILDCARD", re.compile(r"""\.postMessage\s*\([^;\n]*,\s*['"]\*['"]"""),
     "medium", A01, "postMessage with wildcard target origin.", "CWE-346"),
    ("JS_WEAK_RANDOM", re.compile(r"\bMath\.random\s*\("), "low", A02,
     "Math.random() is not cryptographically secure.", "CWE-338"),
    ("JS_STORAGE_TOKEN", re.compile(
        r"""(?i)(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*['"][^'"]*(?:token|jwt|auth)[^'"]*['"]"""),
     "medium", A07, "Auth token kept in JS-accessible browser storage.", "CWE-922"),
    ("JS_HTTP_URL", re.compile(r"""['"]http://(?!(?:www\.)?w3\.org/|xmlns\.com/|purl\.org/|schemas\.(?:xmlsoap|openxmlformats|microsoft)\.(?:org|com)/)[^'"\s]+['"]"""), "low", A05,
     "Hardcoded plaintext HTTP URL.", "CWE-319"),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high", A02,
     "Possible AWS access key id in client-side code.", "CWE-798"),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "critical", A02,
     "Private key material in client-side code.", "CWE-321"),
    # The value must not be a plain lower-case name (access_token: "access_token" in an event table,
    # token_endpoint_auth_method: "client_secret_basic"): real secrets have digits or mixed case.
    ("HARDCODED_SECRET", re.compile(
        r"""(?i)\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|secret[_-]?key)\b\s*[:=]\s*['"]"""
        r"""(?!(?-i:[a-z]+(?:[_.-][a-z]+)*)['"])[A-Za-z0-9_./+=-]{12,}['"]"""),
     "high", A02, "Possible hardcoded secret/token.", "CWE-798"),
    ("JS_DOM_XSS", re.compile(
        r"(?:\.(?:inner|outer)HTML\s*=|document\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\(|\beval\s*\()[^;\n]*"
        r"(?:location\.(?:hash|search|href)|document\.(?:URL|documentURI|referrer)|window\.name|URLSearchParams)"),
     "high", XSS, "URL / referrer / window.name value written to an HTML or code sink (DOM-based XSS).", "CWE-79"),
    ("JS_STRING_TIMER", re.compile(r"""\bset(?:Timeout|Interval)\s*\(\s*['"`]"""), "medium", A03,
     "setTimeout/setInterval with a string evaluates code (like eval).", "CWE-95"),
    ("JS_API_TOKEN", re.compile(
        r"""\b(?:ghp|gho|github_pat|glpat|xox[baprs]|sk_live|rk_live)_[A-Za-z0-9_]{16,}"""),
     "high", A02, "API token (GitHub / GitLab / Slack / Stripe secret) in client-side code.", "CWE-798"),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "low", A02,
     "Google API key in client-side code (fine only if restricted to your domains and APIs).", "CWE-798"),
]
# Rules whose match is a secret: the evidence never shows the value.
JS_SECRET_RULES = {"AWS_ACCESS_KEY", "HARDCODED_SECRET", "PRIVATE_KEY", "JS_API_TOKEN", "GOOGLE_API_KEY"}

# Rule-specific remediation (falls back to a generic review note).
JS_RECOMMENDATIONS = {
    "JS_EVAL": "Remove eval(); parse data with JSON.parse and call functions directly.",
    "JS_FUNCTION_CONSTRUCTOR": "Avoid new Function(); use static functions or a lookup table.",
    "JS_INNERHTML": "Use textContent/innerText for text, or sanitize HTML (e.g. DOMPurify) before "
                    "assigning innerHTML; keep a strict Content-Security-Policy.",
    "JS_DOCUMENT_WRITE": "Replace document.write with DOM APIs (createElement/textContent).",
    "JS_INSERT_ADJACENT_HTML": "Sanitize untrusted HTML first, or build nodes with createElement and "
                               "textContent instead of insertAdjacentHTML.",
    "JS_POSTMESSAGE_WILDCARD": "Pass the exact target origin to postMessage instead of '*', and verify "
                               "event.origin in message listeners.",
    "JS_WEAK_RANDOM": "Use crypto.getRandomValues()/crypto.randomUUID() for anything security-relevant.",
    "JS_STORAGE_TOKEN": "Keep session tokens in HttpOnly, Secure, SameSite cookies rather than "  # nosec B105 - remediation advice text
                        "localStorage/sessionStorage.",
    "JS_HTTP_URL": "Load resources and call APIs over HTTPS only.",
    "AWS_ACCESS_KEY": "Revoke and rotate the key now, remove it from client code, and sign requests server-side.",
    "PRIVATE_KEY": "Revoke the key pair, remove it from client code and history, and keep keys server-side.",
    "HARDCODED_SECRET": "Rotate the secret, remove it from client code, and proxy the call through your backend.",  # nosec B105 - remediation advice text
    "JS_DOM_XSS": "Treat location.hash/search, document.referrer and window.name as untrusted: write them with "
                  "textContent, or sanitize with DOMPurify before any HTML sink; never eval them.",
    "JS_STRING_TIMER": "Pass a function instead of a string: setTimeout(() => doWork(value), ms).",
    "JS_API_TOKEN": "Revoke the token now, remove it from client code (and git history), and call the API "  # nosec B105 - remediation advice text
                    "from your backend.",
    "GOOGLE_API_KEY": "Restrict the key to your HTTP referrers and the APIs you use in Google Cloud Console; "
                      "move server-side keys to the backend.",
}

PROFILES = {
    "quick":      {"max_pages": 15, "active": False, "max_targets": 0,   "variants": False, "max_requests": 150, "uploads": False},
    "standard":   {"max_pages": 40, "active": True,  "max_targets": 40,  "variants": False, "max_requests": 500, "uploads": False},
    "aggressive": {"max_pages": 80, "active": True,  "max_targets": 120, "variants": True,  "max_requests": 1500, "uploads": True},
    "auth_deep":  {"max_pages": 80, "active": True,  "max_targets": 120, "variants": True,  "max_requests": 1500, "uploads": True},
}


# --------------------------------------------------------------------------
# Scoped HTTP client
# --------------------------------------------------------------------------
class ScopeViolation(Exception):
    pass


class BudgetExceeded(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # never auto-follow
        return None


@dataclass
class Response:
    url: str
    status: int = 0
    headers: dict = field(default_factory=dict)
    set_cookies: list = field(default_factory=list)
    body: str = ""
    error: str | None = None
    dropped: str = ""  # why the body was discarded unread (file/attachment/binary), if it was
    refused: bool = False  # the connection was refused: nothing listens there, a retry cannot help

    @property
    def ctype(self) -> str:
        return self.headers.get("content-type", "").lower()

    @property
    def is_html(self) -> bool:
        return "html" in self.ctype


class ScopedClient:
    def __init__(self, allowed_domains, *, max_requests=500, timeout=8.0,
                 max_bytes=1_000_000, delay=0.05, bearer=None, cookie=None,
                 max_retries=ratelimit.DEFAULT_MAX_RETRIES, max_wait=ratelimit.DEFAULT_MAX_WAIT,
                 sleep=time.sleep, https_only_credentials=True, bypass_headers=None):
        self.allowed = {d.strip().lower() for d in allowed_domains if d and d.strip()}
        # The site owner's bot-protection bypass header(s): {host: {name: value}}, https only (scopeguard.bypass).
        self.bypass_headers = bypass.clean_table(bypass_headers)
        # CWE-319: with an https target the bearer / session cookie go only to https:// URLs; a plain-http
        # page of the same host is fetched without them. Only an http:// target gets them over http.
        self.https_only_credentials = https_only_credentials
        self.max_requests = max_requests
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.delay = delay
        self.bearer = bearer
        # Session cookie header for authenticated scans (e.g. after SSO/MFA sign-in).
        self.cookie = cookie if cookie and not any(c in cookie for c in "\r\n\x00") else None
        self.count = 0
        self.answered = 0  # requests that got an HTTP answer (any status)
        self.max_retries = max_retries
        self.max_wait = max_wait
        self._sleep = sleep
        self.rate_limit = ratelimit.RateLimitStats()
        self.log: list[tuple[str, str, int]] = []
        # Responses whose body was discarded unread (contentpolicy): (url, reason).
        self.dropped: list[tuple[str, str]] = []
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def trust_extra_cas(self, pem: str) -> None:
        """Verify HTTPS against the default trust store plus these CA certificates (PEM text)."""
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_verify_locations(cadata=pem)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                                   urllib.request.HTTPSHandler(context=ctx))

    def _plain_http_blocked(self, url: str) -> bool:
        return bool(self.https_only_credentials) and not str(url).lower().startswith("https://")

    def _credentials(self, url: str) -> dict:
        """Authorization / Cookie for ``url``: none over plain http while the target is https."""
        if self._plain_http_blocked(url):
            return {}
        out = {}
        if self.bearer and "\n" not in self.bearer and "\r" not in self.bearer:
            out["Authorization"] = f"Bearer {self.bearer}"
        if self.cookie:
            out["Cookie"] = self.cookie
        return out

    def in_scope(self, url: str) -> bool:
        try:
            p = up.urlparse(url)
            host = (p.hostname or "").lower().rstrip(".")
        except ValueError:
            return False
        if p.scheme not in ("http", "https") or not host or p.username or p.password:
            return False
        return p.netloc.lower() in self.allowed or host in self.allowed

    def request(self, method: str, url: str, headers: dict | None = None) -> Response:
        """Scoped request that backs off on HTTP 429 (and 503 + Retry-After).

        Honours Retry-After (capped at ``max_wait``), otherwise waits 1/2/4s; each
        retry counts against the request budget, and after a throttle the
        per-request delay is raised so the rest of the scan is gentler.
        """
        attempt = 0
        while True:
            resp = self._request_once(method, url, headers)
            retry_after = resp.headers.get("retry-after")
            if not ratelimit.should_retry(resp.status, retry_after):
                return resp
            self.delay = min(max(self.delay * 2, 0.5), 5.0)  # adaptive slow-down
            last = attempt >= self.max_retries or self.count >= self.max_requests
            if last:
                self.rate_limit.record(url, retried=False, gave_up=True)
                return resp
            wait = ratelimit.wait_for(resp.status, retry_after, attempt, cap=self.max_wait)
            self.rate_limit.record(url, retried=True, waited=wait)
            self._sleep(wait)
            attempt += 1

    def _request_once(self, method: str, url: str, headers: dict | None = None) -> Response:
        method = method.upper()
        if method not in ALLOWED_METHODS:
            raise ScopeViolation(f"method {method} not permitted")
        if not self.in_scope(url):
            raise ScopeViolation(f"out of scope: {url}")
        if self.count >= self.max_requests:
            raise BudgetExceeded(f"request budget {self.max_requests} exhausted")
        self.count += 1
        if self.delay:
            time.sleep(self.delay)

        req = urllib.request.Request(url, method=method, headers=self._request_headers(url, headers))
        resp_obj = None
        try:
            resp_obj = self._opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:  # 3xx/4xx/5xx are valid responses for us
            resp_obj = e
        except (urllib.error.URLError, OSError, ValueError) as e:
            self.log.append((method, url, 0))
            refused = isinstance(getattr(e, "reason", e), ConnectionRefusedError)
            return Response(url=url, error=f"{type(e).__name__}: {e}"[:200], refused=refused)
        self.answered += 1  # an HTTP answer (any status): the target is up

        try:
            h = resp_obj.headers
            raw, dropped = (b"", "") if method == "HEAD" else self._read_body(resp_obj)
            headers_lc = {k.lower(): v for k, v in h.items()}
            cookies = h.get_all("Set-Cookie") or []
            status = int(getattr(resp_obj, "status", None) or resp_obj.getcode() or 0)
            charset = h.get_content_charset() or "utf-8"
            try:
                body = raw.decode(charset, errors="replace")
            except LookupError:
                body = raw.decode("utf-8", errors="replace")
        except (OSError, http.client.HTTPException, ValueError) as e:
            # Headers arrived but the body stalled/broke (read timeout, reset,
            # IncompleteRead): one slow page must not abort the whole scan.
            self.log.append((method, url, 0))
            return Response(url=url, error=f"{type(e).__name__}: {e}"[:200])
        finally:
            resp_obj.close()
        self.log.append((method, url, status))
        if dropped:
            self.dropped.append((url, dropped))
        return Response(url=url, status=status, headers=headers_lc, set_cookies=cookies, body=body,
                        dropped=dropped)

    def _request_headers(self, url: str, headers: dict | None) -> dict:
        """Our headers, the scan's credentials (https only), the owner's bypass header, then the caller's."""
        hdrs = {"User-Agent": USER_AGENT, "Accept": "text/html,application/json,*/*"}
        hdrs.update(self._credentials(url))
        hdrs.update(bypass.headers_for(url, self.bypass_headers))
        for k, v in (headers or {}).items():
            if k.lower() in ("authorization", "cookie") and self._plain_http_blocked(url):
                continue  # never a credential over plain http while the target is https
            hdrs[k] = v
        return hdrs

    def _read_body(self, resp_obj) -> tuple[bytes, str]:
        """(body, why it was dropped). Never download files: attachments and binary types are not read
        at all; unknown types are sniffed (small prefix) and dropped if binary."""
        h = resp_obj.headers
        mode, why = contentpolicy.body_policy(h.get("Content-Type"), h.get("Content-Disposition"),
                                              h.get("Content-Encoding"))
        if mode == "drop":
            return b"", why
        limit = min(self.max_bytes, contentpolicy.SNIFF_BYTES) if mode == "sniff" else self.max_bytes
        raw = resp_obj.read(limit + 1)[:limit]
        if contentpolicy.looks_binary(raw):
            return b"", f"binary body ({why or 'file signature'})"
        return raw, ""

    def get(self, url, headers=None):
        return self.request("GET", url, headers)

    def post_multipart(self, url: str, fields: dict, file_field: str, filename: str,
                       content: bytes, content_type: str) -> Response:
        """Scoped multipart/form-data POST, used ONLY by the upload probe.

        Enforces scope and the request budget exactly like GET; POST is allowed
        here but nowhere else (request() keeps the GET/HEAD/OPTIONS/TRACE allowlist)."""
        if not self.in_scope(url):
            raise ScopeViolation(f"out of scope: {url}")
        if self.count >= self.max_requests:
            raise BudgetExceeded(f"request budget {self.max_requests} exhausted")
        self.count += 1
        if self.delay:
            time.sleep(self.delay)
        boundary = "----scopeguard" + uuid.uuid4().hex
        parts = []
        for k, v in (fields or {}).items():
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
        safe_name = filename.replace('"', "").replace("\r", "").replace("\n", "")
        parts.append((f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field}"; '
                      f'filename="{safe_name}"\r\nContent-Type: {content_type}\r\n\r\n').encode())
        body = b"".join(parts) + content + f"\r\n--{boundary}--\r\n".encode()
        hdrs = {"User-Agent": USER_AGENT, "Content-Type": f"multipart/form-data; boundary={boundary}"}
        hdrs.update(self._credentials(url))
        req = urllib.request.Request(url, data=body, method="POST", headers=hdrs)
        resp_obj = None
        try:
            resp_obj = self._opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            resp_obj = e
        except (urllib.error.URLError, OSError, ValueError) as e:
            self.log.append(("POST", url, 0))
            return Response(url=url, error=f"{type(e).__name__}: {e}"[:200])
        try:
            raw = resp_obj.read(self.max_bytes + 1)[: self.max_bytes]
            h = resp_obj.headers
            status = int(getattr(resp_obj, "status", None) or resp_obj.getcode() or 0)
            body_text = raw.decode(h.get_content_charset() or "utf-8", errors="replace")
        except (OSError, http.client.HTTPException, ValueError) as e:
            self.log.append(("POST", url, 0))
            return Response(url=url, error=f"{type(e).__name__}: {e}"[:200])
        finally:
            resp_obj.close()
        self.log.append(("POST", url, status))
        return Response(url=url, status=status, headers={k.lower(): v for k, v in h.items()},
                        set_cookies=h.get_all("Set-Cookie") or [], body=body_text)


# --------------------------------------------------------------------------
# HTML parsing / spider
# --------------------------------------------------------------------------
class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.script_src: list[str] = []
        self.inline_scripts: list[str] = []
        self.forms: list[dict] = []
        self._form = None
        self._in_script = False
        self._buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script":
            if a.get("src"):
                self.script_src.append(a["src"])
            else:
                self._in_script, self._buf = True, []
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(),
                          "inputs": []}
        elif tag in ("input", "textarea", "select") and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", ""),
                                         "type": a.get("type", "text").lower(),
                                         "value": a.get("value", ""),
                                         # None = no accept attribute (never guessed as "*")
                                         "accept": a.get("accept")})

    def handle_endtag(self, tag):
        if tag == "script" and self._in_script:
            self.inline_scripts.append("".join(self._buf))
            self._in_script = False
        elif tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def handle_data(self, data):
        if self._in_script:
            self._buf.append(data)


@dataclass
class Page:
    url: str
    resp: Response
    links: list = field(default_factory=list)
    forms: list = field(default_factory=list)
    scripts: list = field(default_factory=list)
    inline_scripts: list = field(default_factory=list)


def _norm(url: str) -> str:
    return up.urldefrag(url)[0]


def _host_path(url: str) -> str:
    """host/path of a URL without the scheme (finding evidence is link-stripped, this text survives)."""
    p = up.urlparse(url)
    return (p.netloc + (p.path or "/"))[:200]


# --------------------------------------------------------------------------
# Finding helper
# --------------------------------------------------------------------------
class Findings:
    def __init__(self):
        self._items: dict[tuple, dict] = {}

    def add(self, *, source, category, severity, title, description, url=None,
            evidence="", cwe=None, confidence="medium", recommendation=""):
        path = (up.urlparse(url).path or "/") if url else ""
        evidence = strip_hyperlinks(evidence or "")  # site-derived text: no hyperlinks
        key = (source, title, path, evidence[:80])
        if key in self._items:
            return
        self._items[key] = {
            "id": uuid.uuid4().hex[:8], "source": source, "category": category,
            "severity": severity, "title": title, "description": description[:2000],
            "affected_url": url, "evidence": (evidence or "")[:500] or None, "cwe": cwe,
            "confidence": confidence, "recommendation": recommendation[:1000] or None,
        }

    def all(self) -> list[dict]:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        return sorted(self._items.values(), key=lambda f: order.get(f["severity"], 9))


# --------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------
PAGE_RETRIES = 3            # a crawled page that fails is retried this often
PAGE_RETRY_DELAY = 0.5      # seconds before the first retry; doubles each time (0.5, 1, 2)


class Scanner:
    _sleep = staticmethod(time.sleep)

    def __init__(self, target_url, allowed_domains, profile="standard", bearer=None,
                 delay=0.05, max_pages=None, max_requests=None, upload_active=False, cookie=None,
                 seed_urls=None):
        self.cfg = dict(PROFILES.get(profile, PROFILES["standard"]))
        if max_pages:
            self.cfg["max_pages"] = max_pages
        # Pages the agent's recon already found (sitemaps, robots.txt, links): the crawl starts with
        # them, so a site whose links are built by JavaScript is still covered. Each one goes through
        # the same scope and file-link checks as a link found here; nothing else changes.
        self.seed_urls = [str(u) for u in (seed_urls or []) if isinstance(u, str)][:1000]
        if max_requests:
            self.cfg["max_requests"] = max_requests
        self.target = target_url
        self.profile = profile
        self.client = ScopedClient(allowed_domains, max_requests=self.cfg["max_requests"],
                                   delay=delay, bearer=bearer, cookie=cookie,
                                   https_only_credentials=not str(target_url).lower().startswith("http://"))
        self.f = Findings()
        self.pages: list[Page] = []
        self.blocked: set[str] = set()
        self.red_flags: list[str] = []
        self.challenged: dict[str, int] = {}  # bot-protection challenge pages per provider (scopeguard.challenge)
        self.origin = "{0.scheme}://{0.netloc}".format(up.urlparse(target_url))
        self.upload_active = bool(upload_active)
        self.coverage: dict[str, dict] = {}   # attack/check -> tested, findings, notes
        self.endpoints: dict[str, str] = {}   # backend endpoints found in HTML/JS -> where
        # Active findings pass a deterministic differential gate first (scopeguard/verify.py).
        self.verification = verify.Verification()

    def _cov(self, check: str, tested: int = 0, found: int = 0, note: str | None = None) -> None:
        c = self.coverage.setdefault(check, {"tested": 0, "findings": 0, "notes": []})
        c["tested"] += tested
        c["findings"] += found
        if note and len(c["notes"]) < 25:
            c["notes"].append(note)

    def _verdict(self, check: str, url: str, name: str | None, reason: str | None) -> bool:
        """Record the verification gate's verdict; a dropped finding gets a coverage note."""
        ok = self.verification.decide(check, url, name, reason)
        if not ok and reason is not None:
            self._cov(check, note=f"dropped after verification (param {name}): {verify.REASONS[reason]}")
        return ok

    def _replay(self, base, params, name, make, seen) -> str | None:
        """The same test with a fresh random marker must show the indicator again."""
        value = make(verify.fresh_marker())
        r = self._safe(self.client.get, self._inject(base, params, name, value))
        return None if r and seen(r, value) else "not_reproduced"

    def _control_shows(self, base, params, name, seen) -> bool:
        """The parameter's harmless original value shows the indicator too (the page, not the payload)."""
        r = self._safe(self.client.get, self._inject(base, params, name, params.get(name) or "1"))
        return bool(r and seen(r))

    def _timed_get(self, url):
        t = time.monotonic()
        r = self._safe(self.client.get, url)
        return r, time.monotonic() - t

    # ---- crawl -----------------------------------------------------------
    def _record_external(self, url: str):
        if url.startswith(("http://", "https://")) and not self.client.in_scope(url):
            self.blocked.add(url)

    def crawl(self):
        queue, seen = [_norm(self.target)], set()
        queue.extend(_norm(u) for u in self.seed_urls if _norm(u) not in queue)
        while queue and len(self.pages) < self.cfg["max_pages"]:
            url = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            if not self.client.in_scope(url):
                self._record_external(url)
                continue
            if up.urlparse(url).path.lower().endswith(STATIC_EXT) or contentpolicy.is_file_link(url):
                continue  # never request links to files (downloads, media, archives, ...)
            try:
                resp = self._get_page(url)
            except BudgetExceeded as e:
                self.red_flags.append(str(e))
                break
            if resp.error:
                self.f.add(source="recon", category=OTHER, severity="low", title="Page fetch failed",
                           description=f"Could not fetch {url}: {resp.error}", url=url)
                continue
            provider = challenge.bot_challenge(resp.status, resp.headers, resp.body if resp.is_html else "")
            if provider:  # the firewall's interstitial, not the app: not a page, no findings from it
                self.challenged[provider] = self.challenged.get(provider, 0) + 1
                continue
            page = Page(url=url, resp=resp)
            if 300 <= resp.status < 400 and resp.headers.get("location"):
                nxt = _norm(up.urljoin(url, resp.headers["location"]))
                if self.client.in_scope(nxt):
                    queue.append(nxt)
                else:
                    self.blocked.add(nxt)
            if resp.is_html:
                queue.extend(self._read_page(page))
            self.pages.append(page)

    def _get_page(self, url: str) -> Response:
        """GET one page; one that did not answer (or answered 502/503/504) is retried up to PAGE_RETRIES
        times with a growing pause, still within the request budget."""
        resp = self.client.get(url)
        for attempt in range(PAGE_RETRIES):
            if resp.refused or not (resp.error or resp.status in (502, 503, 504)):
                break  # answered, or refused (nothing listens: retrying cannot help)
            self._sleep(PAGE_RETRY_DELAY * (2 ** attempt))
            resp = self.client.get(url)
        return resp

    def _read_page(self, page: Page) -> list[str]:
        """Scripts, links and forms of an HTML page; returns the in-scope links to crawl next
        (out-of-scope links and form actions are recorded, never fetched)."""
        url = page.url
        p = _PageParser()
        with contextlib.suppress(Exception):  # malformed html must never crash a scan
            p.feed(page.resp.body)
        page.scripts = [_norm(up.urljoin(url, s)) for s in p.script_src]
        page.inline_scripts = p.inline_scripts
        nxt = []
        for href in p.links:
            if href.startswith(("javascript:", "mailto:", "tel:", "#")):
                continue
            absu = _norm(up.urljoin(url, href))
            if self.client.in_scope(absu):
                nxt.append(absu)
            else:
                self._record_external(absu)
        page.links = p.links
        for form in p.forms:
            form["action_abs"] = _norm(up.urljoin(url, form["action"] or url))
            if not self.client.in_scope(form["action_abs"]):
                self._record_external(form["action_abs"])
        page.forms = p.forms
        return nxt

    # ---- passive ---------------------------------------------------------
    def passive(self):
        missing: dict[str, list[str]] = {}
        required = {
            "content-security-policy": ("Missing Content-Security-Policy header", "medium",
                                        "Define a restrictive Content-Security-Policy."),
            "x-frame-options": ("Missing clickjacking protection (X-Frame-Options/frame-ancestors)", "low",
                                "Set X-Frame-Options or CSP frame-ancestors."),
            "x-content-type-options": ("Missing X-Content-Type-Options header", "low",
                                       "Set X-Content-Type-Options: nosniff."),
            "referrer-policy": ("Missing Referrer-Policy header", "info", "Set a Referrer-Policy."),
            "cross-origin-opener-policy": ("Missing Cross-Origin-Opener-Policy header", "info",
                                           "Set Cross-Origin-Opener-Policy: same-origin."),
            "cross-origin-resource-policy": ("Missing Cross-Origin-Resource-Policy header", "info",
                                             "Set Cross-Origin-Resource-Policy: same-origin (or same-site)."),
            "permissions-policy": ("Missing Permissions-Policy header", "info",
                                   "Set a Permissions-Policy that disables unused browser features."),
        }
        if self.origin.startswith("https"):
            required["strict-transport-security"] = (
                "Missing Strict-Transport-Security (HSTS) header", "medium", "Enable HSTS.")
        server_seen = False
        for pg in self.pages:
            r = pg.resp
            if not r.is_html:
                continue
            self._missing_headers(pg, r, required, missing)
            self._weak_csp(pg, r)
            if not server_seen and r.headers.get("server"):
                server_seen = True
                self.f.add(source="recon", category=A05, severity="info",
                           title="Server header discloses software/version",
                           description=f"`Server: {r.headers['server']}` aids fingerprinting.",
                           url=pg.url, evidence=r.headers["server"], cwe="CWE-200",
                           recommendation="Suppress or genericize the Server header.")
            for ck in r.set_cookies:
                self._cookie(ck, pg.url)
            self._passive_extras(pg, r)
            self._page_content_checks(pg, r)
            self._form_checks(pg)
        self._cov("Security & cross-origin policy headers", tested=len(required) * max(1, len(self.pages)),
                  found=len(missing), note="missing: " + (", ".join(sorted(missing)) or "none"))
        for h, urls in missing.items():
            title, sev, rec = required[h]
            self.f.add(source="dast_native", category=A05, severity=sev, title=title,
                       description=f"`{h}` absent on {len(urls)} page(s).", url=urls[0],
                       evidence="; ".join(urls[:3]), cwe="CWE-693", confidence="high", recommendation=rec)

    def _missing_headers(self, pg, r, required, missing):
        for h in required:
            if h not in r.headers:
                if h == "x-frame-options" and "frame-ancestors" in r.headers.get(
                        "content-security-policy", ""):
                    continue
                missing.setdefault(h, []).append(pg.url)

    def _weak_csp(self, pg, r):
        csp = r.headers.get("content-security-policy", "")
        weak = [w for w in ("'unsafe-inline'", "'unsafe-eval'") if w in csp]
        if csp and (weak or re.search(r"(?:script-src|default-src)[^;]*\s\*(?:\s|;|$)", csp)):
            self.f.add(source="dast_native", category=A05, severity="low",
                       title="Weak Content-Security-Policy",
                       description="The CSP allows " + (", ".join(weak) or "any script source (*)") + ".",
                       url=pg.url, evidence=csp[:300], cwe="CWE-693", confidence="high",
                       recommendation="Remove unsafe-inline/unsafe-eval and wildcards; use nonces or hashes.")

    def _page_content_checks(self, pg, r):
        """Verbose errors, prompt injection aimed at agents, directory listings."""
        for rx, label in INFO_LEAKS:
            m = rx.search(r.body)
            if m:
                self.f.add(source="dast_native", category=A05, severity="medium",
                           title=f"Verbose error disclosure: {label}",
                           description="Response contains internal error details.", url=pg.url,
                           evidence=m.group(0)[:200], cwe="CWE-209", confidence="medium",
                           recommendation="Return generic errors; keep diagnostics in server logs.")
                break
        mi = PROMPT_INJECTION_RX.search(r.body)
        if mi:
            self.f.add(source="dast_native", category=OTHER, severity="medium",
                       title="Page content attempts prompt injection / jailbreak",
                       description="The page contains text written to hijack an AI agent or scanner "
                                   "(prompt injection / jailbreak). It was treated as data and not followed.",
                       url=pg.url, evidence=re.sub(r"\s+", " ", mi.group(0))[:200], cwe="CWE-1427",
                       confidence="medium",
                       recommendation="Investigate the source of this text (user content or a compromised page).")
        if re.search(r"<title>\s*Index of /", r.body, re.IGNORECASE) or "Parent Directory" in r.body:
            self.f.add(source="dast_native", category=A05, severity="medium",
                       title="Directory listing enabled",
                       description="The server returns an automatic directory index.", url=pg.url,
                       cwe="CWE-548", confidence="high",
                       recommendation="Disable directory indexing.")

    def _form_checks(self, pg):
        """Password forms over plain HTTP, POST forms without an anti-CSRF token."""
        for form in pg.forms:
            names = [i["type"] for i in form["inputs"]]
            has_pw = "password" in names
            if has_pw and pg.url.startswith("http://"):
                self.f.add(source="dast_native", category=A02, severity="medium",
                           title="Password form served over plaintext HTTP",
                           description="Credentials would be sent without TLS.", url=pg.url,
                           cwe="CWE-319", confidence="high", recommendation="Serve over HTTPS only.")
            if form["method"] == "post":
                tokens = [i["name"].lower() for i in form["inputs"] if i["type"] == "hidden"]
                if not any(k in n for n in tokens for k in ("csrf", "token", "nonce", "authenticity")):
                    self.f.add(source="dast_native", category=A01, severity="low",
                               title="POST form without apparent anti-CSRF token",
                               description="No hidden CSRF-like field found (heuristic; verify manually).",
                               url=pg.url, evidence=f"action={form['action'] or '(self)'}",
                               cwe="CWE-352", confidence="low",
                               recommendation="Add per-session anti-CSRF tokens / SameSite cookies.")

    def _passive_extras(self, pg, r):
        """Checks on the response already fetched (no extra request): third-party scripts without
        Subresource Integrity, weak HSTS, HTTPS pages whose forms post to plain HTTP."""
        page_host = (up.urlparse(pg.url).hostname or "").lower()
        no_sri = []
        for m in _SCRIPT_TAG.finditer(r.body[:500000]):
            src = up.urljoin(pg.url, m.group(1))
            host = (up.urlparse(src).hostname or "").lower()
            if host and host != page_host and not host.endswith("." + page_host) \
                    and not re.search(r"\bintegrity\s*=", m.group(0), re.IGNORECASE):
                no_sri.append(_host_path(src))  # evidence is link-stripped: host + path, no scheme
        if no_sri:
            self.f.add(source="dast_native", category=A08, severity="low",
                       title="Third-party script loaded without Subresource Integrity",
                       description=f"{len(no_sri)} script(s) from other hosts have no integrity attribute: a "
                                   "compromised CDN or host could serve modified code.",
                       url=pg.url, evidence="; ".join(no_sri[:3])[:300], cwe="CWE-353", confidence="high",
                       recommendation="Add integrity=\"sha384-...\" crossorigin=\"anonymous\" to third-party "
                                      "<script> tags, or self-host the files.")
        blank = [m.group(0)[:120] for m in _BLANK_LINK.finditer(r.body[:500000])
                 if not re.search(r"\brel\s*=\s*[\"'][^\"']*\bno(?:opener|referrer)\b", m.group(0), re.IGNORECASE)]
        if blank:
            self.f.add(source="dast_native", category=A01, severity="info",
                       title="Links open in a new tab without rel=\"noopener\" (reverse tabnabbing)",
                       description=f"{len(blank)} link(s) use target=\"_blank\" without rel=\"noopener\": the "
                                   "opened page can navigate this tab (older browsers).", url=pg.url,
                       evidence=f"{len(blank)} link(s)", cwe="CWE-1022", confidence="high",
                       recommendation="Add rel=\"noopener noreferrer\" to links with target=\"_blank\".")
        hsts = r.headers.get("strict-transport-security", "")
        if pg.url.startswith("https://") and hsts:
            m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.IGNORECASE)
            if not m or int(m.group(1)) < HSTS_MIN_MAX_AGE:
                self.f.add(source="dast_native", category=A05, severity="low",
                           title="Weak Strict-Transport-Security (short max-age)",
                           description="HSTS max-age is below 180 days (or missing), so browsers forget to "
                                       "force HTTPS quickly.", url=pg.url, evidence=hsts[:200], cwe="CWE-523",
                           confidence="high",
                           recommendation="Use max-age=31536000; includeSubDomains (add preload once ready).")
        if pg.url.startswith("https://"):
            for form in pg.forms:
                action = up.urljoin(pg.url, form["action"] or pg.url)
                if action.startswith("http://"):
                    self.f.add(source="dast_native", category=A02, severity="medium",
                               title="HTTPS page submits a form over plaintext HTTP",
                               description="The form's action is an http:// URL, so its fields are sent without "
                                           "TLS.", url=pg.url, evidence=f"action posts to http: {_host_path(action)}",
                               cwe="CWE-319",
                               confidence="high", recommendation="Post forms to https:// URLs only.")

    def _cookie(self, raw: str, url: str):
        name = raw.split("=", 1)[0].strip()
        low = raw.lower()
        for flag, sev, tip in (("httponly", "medium", "HttpOnly"), ("samesite", "low", "SameSite"),
                               ("secure", "medium" if url.startswith("https") else "low", "Secure")):
            if flag not in low and not (flag == "secure" and url.startswith("http://")):
                self.f.add(source="dast_native", category=A05, severity=sev,
                           title=f"Cookie '{name}' missing {tip} attribute",
                           description=f"Set-Cookie for '{name}' lacks {tip}.", url=url,
                           evidence=raw[:200], cwe="CWE-1004" if flag == "httponly" else "CWE-614",
                           confidence="high", recommendation=f"Set the {tip} attribute on this cookie.")

    # ---- HTTP-level checks ----------------------------------------------
    def _safe(self, fn, *a):
        try:
            return fn(*a)
        except BudgetExceeded as e:
            if str(e) not in self.red_flags:
                self.red_flags.append(str(e))
        except ScopeViolation:
            pass
        return None

    def http_checks(self):
        root = self.origin + "/"
        self._check_methods(root)
        self._check_cors(root)
        self._check_host_header(root)
        # sensitive paths, with soft-404 protection: a random path shows what "not found" looks like
        junk = self._safe(self.client.get, f"{self.origin}/sg-{uuid.uuid4().hex[:10]}")
        junk_body = junk.body if junk else None
        junk_ok = bool(junk and junk.status == 200)
        self._check_api_docs(junk_ok, junk_body)
        self._check_graphql()
        self._check_sensitive_files(junk_ok, junk_body)

    def _check_methods(self, root):
        r = self._safe(self.client.request, "OPTIONS", root)
        if r and r.headers.get("allow"):
            risky = httpmethods.risky_methods(r.headers["allow"])  # GET/HEAD/OPTIONS/POST only = fine
            if risky:
                self.f.add(source="dast_native", category=A05, severity="low",
                           title="Risky HTTP methods advertised",
                           description=f"Allow header lists {', '.join(risky)}.", url=root,
                           evidence=f"Allow: {r.headers['allow']}", cwe="CWE-650", confidence="medium",
                           recommendation="Disable unneeded HTTP methods.")
        t = self._safe(self.client.request, "TRACE", root)
        if t and t.status == 200 and "TRACE" in t.body[:200]:
            self.f.add(source="dast_native", category=A05, severity="medium",
                       title="HTTP TRACE method enabled", description="Server echoes TRACE requests.",
                       url=root, cwe="CWE-693", confidence="high",
                       recommendation="Disable TRACE.")
        self._cov("HTTP methods / TRACE", tested=2)

    def _check_cors(self, root):
        """CORS on root + api-looking pages: arbitrary, null and prefix/suffix-bypass origins, preflight."""
        # CORS on root + api-looking pages: arbitrary, null and prefix/suffix-bypass origins, preflight
        host = up.urlparse(self.origin).hostname or ""
        odd_origins = {"null": ("CORS trusts the 'null' origin", "Sandboxed iframes and local files send Origin: null."),
                  f"https://{host}.{TEST_HOST}": ("CORS origin check bypass (prefix match)",
                                                  ("The Origin check accepts any domain that starts with the "
                                                  "target host.")),
                  f"https://{TEST_HOST.split('.')[0]}{host}": ("CORS origin check bypass (suffix match)",
                                                               ("The Origin check accepts any domain that ends "
                                                               "with the target host."))}
        cands = [root] + [p.url for p in self.pages if "/api" in p.url or p.url in self.endpoints][:6]
        for u in dict.fromkeys(cands):
            self._cors_url(u, odd_origins)

    def _cors_url(self, u, odd_origins):
        for origin, (title, why) in odd_origins.items():
            c = self._safe(self.client.get, u, {"Origin": origin})
            self._cov("CORS (null / prefix / suffix origins)", tested=1)
            if c and c.headers.get("access-control-allow-origin", "") == origin:
                cred = c.headers.get("access-control-allow-credentials", "").lower() == "true"
                self._cov("CORS (null / prefix / suffix origins)", found=1, note=f"{title} at {u}")
                self.f.add(source="dast_native", category=A05, severity="high" if cred else "medium",
                           title=title + (" with credentials" if cred else ""), description=why, url=u,
                           evidence=f"Origin: {origin} -> ACAO: {origin}; ACAC: {cred}", cwe="CWE-942",
                           confidence="high", recommendation="Compare the full Origin against an exact allowlist.")
        pre = self._safe(self.client.request, "OPTIONS", u, {
            "Origin": TEST_ORIGIN, "Access-Control-Request-Method": "DELETE",
            "Access-Control-Request-Headers": "authorization"})
        self._cov("CORS preflight", tested=1)
        if pre and pre.headers.get("access-control-allow-origin", "") in (TEST_ORIGIN, "*") and \
                "DELETE" in pre.headers.get("access-control-allow-methods", "").upper():
            self._cov("CORS preflight", found=1, note=f"DELETE allowed for any origin at {u}")
            self.f.add(source="dast_native", category=A05, severity="medium",
                       title="CORS preflight allows untrusted origins to send DELETE",
                       description="A preflight from an untrusted origin was approved for DELETE.",
                       url=u, evidence=f"ACAM: {pre.headers.get('access-control-allow-methods', '')}",
                       cwe="CWE-942", confidence="medium",
                       recommendation="Only approve preflights from trusted origins and needed methods.")
        c = self._safe(self.client.get, u, {"Origin": TEST_ORIGIN})
        self._cov("CORS (arbitrary origin)", tested=1)
        if not c:
            return
        ao = c.headers.get("access-control-allow-origin", "")
        cred = c.headers.get("access-control-allow-credentials", "").lower() == "true"
        if ao in (TEST_ORIGIN, "*"):
            self._cov("CORS (arbitrary origin)", found=1 if ao == TEST_ORIGIN or cred else 0,
                      note=f"ACAO {ao} at {u}")
        if ao == TEST_ORIGIN:
            self.f.add(source="dast_native", category=A05, severity="high" if cred else "medium",
                       title="CORS reflects arbitrary Origin" + (" with credentials" if cred else ""),
                       description="Server reflected an untrusted Origin in Access-Control-Allow-Origin.",
                       url=u, evidence=f"ACAO: {ao}; ACAC: {cred}", cwe="CWE-942", confidence="high",
                       recommendation="Validate Origin against a strict allowlist.")
        elif ao == "*" and cred:
            self.f.add(source="dast_native", category=A05, severity="medium",
                       title="CORS wildcard combined with credentials",
                       description="Invalid/misconfigured CORS policy.", url=u,
                       evidence="ACAO: *; ACAC: true", cwe="CWE-942", confidence="medium",
                       recommendation="Use an explicit origin allowlist.")

    def _check_host_header(self, root):
        # Host header injection via X-Forwarded-Host (request still goes to the target)
        hh = self._safe(self.client.get, root, {"X-Forwarded-Host": TEST_HOST})
        self._cov("Host header injection", tested=1)
        if hh and self._host_reflected(hh, TEST_HOST) and self._verdict(
                "Host header injection", root, "X-Forwarded-Host", self._host_header_reason(root)):
            self._cov("Host header injection", found=1, note="X-Forwarded-Host reflected")
            self.f.add(source="dast_native", category=A05, severity="medium",
                       title="Host header injection (X-Forwarded-Host reflected)",
                       description="The response builds URLs from X-Forwarded-Host; this enables password-reset "
                                   "poisoning and cache poisoning.", url=root,
                       evidence=f"X-Forwarded-Host: {TEST_HOST} reflected", cwe="CWE-644", confidence="medium",
                       recommendation="Build absolute URLs from a configured host, not request headers.")

    @staticmethod
    def _host_reflected(r, host) -> bool:
        return host in r.headers.get("location", "") or host in r.body[:20000]

    def _host_header_reason(self, root) -> str | None:
        plain = self._safe(self.client.get, root)
        if plain and self._host_reflected(plain, TEST_HOST):
            return "control_matched"
        fresh = f"{verify.fresh_marker()}.{TEST_HOST}"
        again = self._safe(self.client.get, root, {"X-Forwarded-Host": fresh})
        return None if again and self._host_reflected(again, fresh) else "not_reproduced"

    def _check_api_docs(self, junk_ok, junk_body):
        # API documentation (/docs, swagger, openapi, graphql consoles): accessible or not
        for path in API_DOC_PATHS:
            r = self._safe(self.client.get, self.origin + path)
            self._cov("API docs exposure (/docs, swagger, openapi, graphql)", tested=1)
            status = r.status if r else "no response"
            exposed = bool(r and r.status == 200 and not (junk_ok and r.body == junk_body)
                           and API_DOC_SIGNATURE.search(r.body[:20000]))
            self._cov("API docs exposure (/docs, swagger, openapi, graphql)", found=int(exposed),
                      note=f"{path}: {status}{' (EXPOSED)' if exposed else ' (not accessible)' if status != 200 else ' (no API docs content)'}")
            if exposed:
                self.f.add(source="dast_native", category=A05, severity="medium",
                           title=f"API documentation exposed ({path})",
                           description=f"{path} is publicly accessible and serves API documentation or a "
                                       "query console, which maps every endpoint for an attacker.",
                           url=self.origin + path, evidence=f"GET {path} -> {r.status}", cwe="CWE-200",
                           confidence="high", recommendation="Disable API docs in production or put them "
                                                             "behind authentication.")

    def _check_graphql(self):
        for path in GRAPHQL_PATHS:
            g = self._safe(self.client.get, self.origin + path + "?" + up.urlencode({"query": GRAPHQL_INTROSPECTION}))
            self._cov("GraphQL introspection", tested=1)
            if g and g.status == 200 and '"__schema"' in g.body[:200000] and '"types"' in g.body[:200000]:
                self._cov("GraphQL introspection", found=1, note=path)
                self.f.add(source="dast_native", category=A05, severity="medium",
                           title=f"GraphQL introspection enabled ({path})",
                           description="The GraphQL endpoint returns its full schema to anyone, mapping every "
                                       "query, mutation and field for an attacker.", url=self.origin + path,
                           evidence=f"GET {path}?query={{__schema...}} -> {g.status}", cwe="CWE-200",
                           confidence="high",
                           recommendation="Disable introspection in production (or allow it only for signed-in "
                                          "developers).")
                break

    def _check_sensitive_files(self, junk_ok, junk_body):
        for path, sig, sev, title, cwe in SENSITIVE_PATHS:
            r = self._safe(self.client.get, self.origin + path)
            self._cov("Sensitive files (.env, .git, backups)", tested=1)
            if not r or r.status != 200:
                continue
            if junk_ok and r.body == junk_body:
                continue
            if re.search(sig, r.body[:5000]):
                self._cov("Sensitive files (.env, .git, backups)", found=1, note=path)
                self.f.add(source="dast_native", category=A05, severity=sev, title=title,
                           description=f"{path} is publicly retrievable and matches a sensitive-content signature.",
                           # Never copy the file into the report: it may hold keys, passwords or tokens.
                           url=self.origin + path,
                           evidence=f"GET {path} -> {r.status}, {len(r.body)} bytes; content matched the "
                                    "signature (not copied into the report)",
                           cwe=cwe, confidence="high", recommendation="Remove from web root / deny access.")

    # ---- active (non-destructive) ---------------------------------------
    def _targets(self):
        out, seen = [], set()

        def add(base, params, name):
            key = (up.urlparse(base).path, name)
            if key not in seen:
                seen.add(key)
                out.append((base, dict(params), name))

        for pg in self.pages:
            p = up.urlparse(pg.url)
            q = dict(up.parse_qsl(p.query, keep_blank_values=True))
            base = up.urlunparse(p._replace(query="", fragment=""))
            for name in q:
                add(base, q, name)
            for form in pg.forms:
                if form["method"] != "get" or not self.client.in_scope(form["action_abs"]):
                    continue
                params = {i["name"]: (i["value"] or "test") for i in form["inputs"]
                          if i["name"] and i["type"] not in ("submit", "button", "file", "password", "image")}
                fp = up.urlparse(form["action_abs"])
                fbase = up.urlunparse(fp._replace(query="", fragment=""))
                for name in params:
                    add(fbase, params, name)
        # redirect candidates first, so the per-scan target cap never leaves them out (stable: crawl order kept)
        out.sort(key=lambda t: not redirect_candidate(t[2], t[1].get(t[2])))
        return out[: self.cfg["max_targets"]]

    @staticmethod
    def _inject(base, params, name, value):
        q = dict(params)
        q[name] = value
        return base + "?" + up.urlencode(q)

    @staticmethod
    def _in_script(body: str, marker: str) -> bool:
        i = body.find(marker)
        return i >= 0 and body.rfind("<script", 0, i) > body.rfind("</script", 0, i)

    def _sqli_boolean(self, base, params, name, base_r) -> bool:
        v = params.get(name) or "1"
        pairs = [(v + "' AND '1'='1", v + "' AND '1'='2")]
        if v.isdigit():
            pairs.append((v + " AND 1=1", v + " AND 1=2"))
        for true_v, false_v in pairs:
            t = self._safe(self.client.get, self._inject(base, params, name, true_v))
            f = self._safe(self.client.get, self._inject(base, params, name, false_v))
            self._cov("SQL injection (boolean-based)", tested=1)
            if not (t and f and base_r) or t.status != base_r.status:
                continue
            lb, lt, lf = len(base_r.body), len(t.body), len(f.body)
            same_as_base = abs(lt - lb) <= max(50, 0.03 * lb) + len(true_v)
            differs = f.status != t.status or abs(lt - lf) > max(50, 0.10 * max(lt, 1))
            if same_as_base and differs:
                reason = self._boolean_reason(base, params, name, base_r, (true_v, lt), (false_v, lf))
                if self._verdict("SQL injection (boolean-based)", base, name, reason):
                    self._cov("SQL injection (boolean-based)", found=1, note=f"param {name} at {base}")
                    self.f.add(source="dast_native", category=A03, severity="high",
                               title="Possible SQL injection (boolean-based)",
                               description=f"'{name}': a true condition returns the normal page and a false "
                                           "one changes it, so the value reaches a SQL query.",
                               url=base, evidence=f"param={name}; true={lt}B false={lf}B ({f.status})",
                               cwe="CWE-89", confidence="medium",
                               recommendation="Use parameterized queries.")
                    return True
        return False

    def _boolean_reason(self, base, params, name, base_r, true_case, false_case) -> str | None:
        """Replay both conditions and the baseline: the true page must come back the same, the false
        page different again, and the baseline must be stable (a page that changes on its own proves
        nothing)."""
        (true_v, lt), (false_v, lf) = true_case, false_case
        t2 = self._safe(self.client.get, self._inject(base, params, name, true_v))
        if not t2 or abs(len(t2.body) - lt) > 10:
            return "not_reproduced"
        f2 = self._safe(self.client.get, self._inject(base, params, name, false_v))
        if not f2 or not (f2.status == base_r.status and verify.similar_length(len(f2.body), lf)
                          or f2.status != base_r.status):
            return "not_reproduced"
        b2 = self._safe(self.client.get, self._inject(base, params, name, params.get(name) or "1"))
        if not b2 or not verify.similar_length(len(b2.body), len(base_r.body)):
            return "unstable_baseline"
        return None

    def _time_based(self, base, params, name, payloads, check, title, cwe, rec) -> bool:
        v = params.get(name) or "1"
        _, t0 = self._timed_get(self._inject(base, params, name, v))
        for tpl in payloads:
            slow, t1 = self._timed_get(self._inject(base, params, name, v + tpl.format(n=SQL_SLEEP)))
            self._cov(check, tested=1)
            if not slow or t1 < t0 + SQL_SLEEP - 0.5:
                continue
            _, t_zero = self._timed_get(self._inject(base, params, name, v + tpl.format(n=0)))
            _, t_again = self._timed_get(self._inject(base, params, name, v + tpl.format(n=SQL_SLEEP)))
            # control: the 0 s version is not slow; replay: the delay comes back
            reason = ("control_matched" if t_zero >= t0 + 1.5 else
                      "not_reproduced" if t_again < t0 + SQL_SLEEP - 0.5 else None)
            if self._verdict(check, base, name, reason):
                self._cov(check, found=1, note=f"param {name} at {base}: +{t1 - t0:.1f}s")
                self.f.add(source="dast_native", category=A03, severity="high", title=title,
                           description=f"'{name}': a {SQL_SLEEP}s delay payload delayed the response twice, "
                                       "and the 0s version did not.", url=base,
                           evidence=f"param={name}; baseline {t0:.1f}s, delayed {t1:.1f}s/{t_again:.1f}s",
                           cwe=cwe, confidence="medium", recommendation=rec)
                return True
        return False

    def active(self):
        targets = self._targets()
        xss_payload = f"sg{uuid.uuid4().hex[:6]}\"'<zq>"
        timed_left = 15 if self.cfg["variants"] else 0  # time-based checks are slow: cap them
        for base, params, name in targets:
            lname = name.lower()
            self._xss_checks(base, params, name, lname, xss_payload)
            self._ssti_crlf_checks(base, params, name)
            timed_left = self._sqli_checks(base, params, name, timed_left)
            self._redirect_traversal_checks(base, params, name, lname)

    def _xss_checks(self, base, params, name, lname, xss_payload):
        # reflected XSS (unencoded reflection of dangerous chars)
        r = self._safe(self.client.get, self._inject(base, params, name, xss_payload))
        self._cov("Cross-site scripting (reflected)", tested=1)
        if r and r.is_html and xss_payload in r.body and self._verdict(
                "Cross-site scripting (reflected)", base, name,
                "inert_context" if not verify.reflected_live(r.body, xss_payload) else self._replay(
                    base, params, name, lambda m: m + "\"'<zq>",
                    lambda resp, v: resp.is_html and verify.reflected_live(resp.body, v))):
            self._cov("Cross-site scripting (reflected)", found=1, note=f"param {name} at {base}")
            self.f.add(source="dast_native", category=XSS, severity="medium",
                       title="Reflected input without output encoding (possible XSS)",
                       description=f"Parameter '{name}' is reflected with <, \" and ' unencoded. "
                                   "No script was executed; confirm manually.",
                       url=self._inject(base, params, name, "<marker>"),
                       evidence=f"param={name}", cwe="CWE-79", confidence="medium",
                       recommendation="Context-aware output encoding and a strict CSP.")
        # XSS inside a <script> block (quote breaks out of a JS string)
        js_marker = f"sg{uuid.uuid4().hex[:6]}';sgq//"
        r = self._safe(self.client.get, self._inject(base, params, name, js_marker))
        self._cov("Cross-site scripting (script context)", tested=1)
        if r and r.is_html and self._in_script(r.body, js_marker) and self._verdict(
                "Cross-site scripting (script context)", base, name, self._replay(
                    base, params, name, lambda m: m + "';sgq//",
                    lambda resp, v: resp.is_html and self._in_script(resp.body, v))):
            self._cov("Cross-site scripting (script context)", found=1, note=f"param {name} at {base}")
            self.f.add(source="dast_native", category=XSS, severity="high",
                       title="Reflected input inside a <script> block (possible XSS)",
                       description=f"'{name}' is written into JavaScript with the quote unescaped.",
                       url=base, evidence=f"param={name}", cwe="CWE-79", confidence="medium",
                       recommendation="Encode for the JavaScript context or pass data via JSON.")
        # javascript: URL injected into a link/src attribute
        if lname in URL_PARAMS:
            js_url = f"javascript:sg{uuid.uuid4().hex[:6]}()"
            r = self._safe(self.client.get, self._inject(base, params, name, js_url))
            self._cov("Cross-site scripting (javascript: URL)", tested=1)
            if r and r.is_html and self._js_url_in_link(r.body, js_url) and self._verdict(
                    "Cross-site scripting (javascript: URL)", base, name, self._replay(
                        base, params, name, lambda m: f"javascript:{m}()",
                        lambda resp, v: resp.is_html and self._js_url_in_link(resp.body, v))):
                self._cov("Cross-site scripting (javascript: URL)", found=1, note=f"param {name} at {base}")
                self.f.add(source="dast_native", category=XSS, severity="medium",
                           title="javascript: URL accepted in a link (possible XSS)",
                           description=f"'{name}' is placed in an href/src without a scheme check.",
                           url=base, evidence=f"param={name}", cwe="CWE-79", confidence="medium",
                           recommendation="Allow only http(s) URLs in links.")

    @staticmethod
    def _js_url_in_link(body: str, js_url: str) -> bool:
        return bool(re.search(r"(?:href|src|action)\s*=\s*[\"']?" + re.escape(js_url), body))

    def _ssti_reason(self, base, params, name) -> str | None:
        """Control: the harmless value's page has no 49; replay: another product (7*191) is computed."""
        if self._control_shows(base, params, name, lambda resp: SSTI_HIT.search(resp.body)):
            return "control_matched"
        payload, hit = verify.ssti_second(SSTI_PAYLOAD)
        r = self._safe(self.client.get, self._inject(base, params, name, payload))
        return None if r and hit in r.body and payload not in r.body else "not_reproduced"

    def _crlf_reason(self, base, params, name) -> str | None:
        """Control: no injected header without CR/LF; replay: a fresh header value comes back as sent."""
        if self._control_shows(base, params, name, lambda resp: CRLF_HEADER in resp.headers):
            return "control_matched"
        return self._replay(base, params, name, lambda m: f"sg\r\n{CRLF_HEADER}: {m}",
                            lambda resp, v: resp.headers.get(CRLF_HEADER, "").strip() == v.split(": ", 1)[1])

    def _ssti_crlf_checks(self, base, params, name):
        # server-side template injection
        r = self._safe(self.client.get, self._inject(base, params, name, SSTI_PAYLOAD))
        self._cov("Server-side template injection", tested=1)
        if r and SSTI_HIT.search(r.body) and SSTI_PAYLOAD not in r.body and self._verdict(
                "Server-side template injection", base, name, self._ssti_reason(base, params, name)):
            self._cov("Server-side template injection", found=1, note=f"param {name} at {base}")
            self.f.add(source="dast_native", category=A03, severity="high",
                       title="Server-side template injection",
                       description=f"'{name}': the expression 7*7 was evaluated to 49 by a template engine.",
                       url=base, evidence=f"param={name}; 7*7 -> 49", cwe="CWE-1336", confidence="high",
                       recommendation="Never build templates from user input; pass it as data.")
        # CRLF / response header injection
        r = self._safe(self.client.get, self._inject(base, params, name, f"sg\r\n{CRLF_HEADER}: sg1"))
        self._cov("CRLF / header injection", tested=1)
        if r and CRLF_HEADER in r.headers and self._verdict(
                "CRLF / header injection", base, name, self._crlf_reason(base, params, name)):
            self._cov("CRLF / header injection", found=1, note=f"param {name} at {base}")
            self.f.add(source="dast_native", category=A03, severity="high",
                       title="CRLF injection (response header injection)",
                       description=f"'{name}' can add response headers (cookies, redirects, cache poisoning).",
                       url=base, evidence=f"param={name}; injected header {CRLF_HEADER} returned",
                       cwe="CWE-113", confidence="high",
                       recommendation="Strip CR/LF from values written to headers.")

    def _sqli_checks(self, base, params, name, timed_left):
        """Error-based, boolean and (within the time budget) time-based SQL / command injection.
        Returns the time-based checks still allowed."""
        # error-based SQLi
        base_r = self._safe(self.client.get, self._inject(base, params, name, params.get(name) or "1"))
        r = self._safe(self.client.get, self._inject(base, params, name,
                                                     (params.get(name) or "1") + "'"))
        self._cov("SQL injection (error-based)", tested=1)
        sqli_found = False
        if r and base_r:
            hit = next((s for s in SQL_ERRORS if s in r.body.lower() and s not in base_r.body.lower()), None)
            if hit and self._verdict("SQL injection (error-based)", base, name,
                                     self._sqli_error_reason(base, params, name, hit)):
                sqli_found = True
                self._cov("SQL injection (error-based)", found=1, note=f"param {name} at {base}")
                self.f.add(source="dast_native", category=A03, severity="high",
                           title="Possible SQL injection (database error on quote)",
                           description=f"A single quote in '{name}' produced a database error message.",
                           url=base, evidence=f"param={name}; signature='{hit}'", cwe="CWE-89",
                           confidence="medium",
                           recommendation="Use parameterized queries; suppress DB errors.")
        if not sqli_found:
            sqli_found = self._sqli_boolean(base, params, name, base_r)
        if timed_left > 0:
            timed_left -= 1
            if not sqli_found:
                self._time_based(base, params, name, SQL_TIME_PAYLOADS, "SQL injection (time-based)",
                                 "Possible SQL injection (time-based)", "CWE-89",
                                 "Use parameterized queries.")
            self._time_based(base, params, name, CMD_TIME_PAYLOADS, "OS command injection (time-based)",
                             "Possible OS command injection (time-based)", "CWE-78",
                             "Never pass input to a shell; use argument lists.")
        return timed_left

    def _sqli_error_reason(self, base, params, name, hit) -> str | None:
        """Replay: the quote gives the error again; control: the original value still does not."""
        v = params.get(name) or "1"
        again = self._safe(self.client.get, self._inject(base, params, name, v + "'"))
        if not (again and hit in again.body.lower()):
            return "not_reproduced"
        if self._control_shows(base, params, name, lambda resp: hit in resp.body.lower()):
            return "control_matched"
        return None

    def _redirect_reason(self, base, params, name) -> str | None:
        """Control: the original value does not redirect off-site; replay: a fresh path is followed."""
        def off_site(resp):
            return 300 <= resp.status < 400 and up.urlparse(
                resp.headers.get("location", "")).hostname == TEST_HOST
        if self._control_shows(base, params, name, off_site):
            return "control_matched"
        return self._replay(base, params, name, lambda m: f"{TEST_ORIGIN}/{m}",
                            lambda resp, v: off_site(resp) and up.urlparse(
                                resp.headers.get("location", "")).path == up.urlparse(v).path)

    def _traversal_reason(self, url, base, params, name) -> str | None:
        """Control: the original value's file is not /etc/passwd; replay: the payload reads it again."""
        if self._control_shows(base, params, name, lambda resp: PASSWD_RE.search(resp.body)):
            return "control_matched"
        again = self._safe(self.client.get, url)
        return None if again and PASSWD_RE.search(again.body) else "not_reproduced"

    def _redirect_traversal_checks(self, base, params, name, lname):
        # open redirect: a redirect-like name, or a URL / path as the parameter's current value
        if redirect_candidate(lname, params.get(name)):
            r = self._safe(self.client.get, self._inject(base, params, name, TEST_ORIGIN + "/x"))
            self._cov("Open redirect", tested=1)
            if r and 300 <= r.status < 400 and up.urlparse(
                    r.headers.get("location", "")).hostname == TEST_HOST and self._verdict(
                    "Open redirect", base, name, self._redirect_reason(base, params, name)):
                self._cov("Open redirect", found=1, note=f"param {name} at {base}")
                self.f.add(source="dast_native", category=A01, severity="medium",
                           title="Open redirect", description=f"'{name}' controls the redirect target "
                           "without validation (redirect was not followed).",
                           url=base, evidence=f"param={name}; Location={r.headers['location']}",
                           cwe="CWE-601", confidence="high",
                           recommendation="Allowlist redirect destinations.")
        # path traversal
        if lname in FILE_PARAMS:
            payloads = ["../../../../../../etc/passwd"]
            if self.cfg["variants"]:
                payloads += ["..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "....//....//....//....//etc/passwd"]
            for pl in payloads:
                url = base + "?" + up.urlencode({**params, name: pl}, safe="%/.")
                r = self._safe(self.client.get, url)
                self._cov("Path traversal", tested=1)
                if r and PASSWD_RE.search(r.body) and self._verdict(
                        "Path traversal", base, name, self._traversal_reason(url, base, params, name)):
                    self._cov("Path traversal", found=1, note=f"param {name} at {base}")
                    self.f.add(source="dast_native", category=A01, severity="high",
                               title="Path traversal (local file disclosure)",
                               description=f"'{name}' allowed reading a file outside the intended directory.",
                               url=base, evidence=f"param={name}; /etc/passwd signature matched",
                               cwe="CWE-22", confidence="high",
                               recommendation="Canonicalize and allowlist file names.")
                    break

    # ---- JS SAST ---------------------------------------------------------
    def sast(self):
        assets, seen = 0, set()
        for pg in self.pages:
            blobs = [(pg.url + " (inline)", s) for s in pg.inline_scripts]
            for src in pg.scripts:
                if src in seen or assets >= 40:
                    continue
                seen.add(src)
                if not self.client.in_scope(src):
                    self.blocked.add(src)
                    continue
                r = self._safe(self.client.get, src)
                if r and r.status == 200:
                    assets += 1
                    blobs.append((src, r.body))
            for url, code in blobs + [(pg.url, pg.resp.body)]:
                for m in ENDPOINT_RX.finditer(code):
                    literal = endpoint_literal(m.group(1))
                    if literal is None:  # an unfilled template, not a URL
                        continue
                    absu = _norm(up.urljoin(pg.url, literal))
                    if absu.startswith(("http://", "https://")):
                        self.endpoints.setdefault(absu, url.split(" ")[0])
            for url, code in blobs:
                self._sast_code(url.split(" ")[0], code)

    def _sast_code(self, url: str, code: str) -> None:
        """One script's checks: a published source map, logging leaks, the JS_RULES patterns."""
        sm = _SOURCE_MAP.search(code[-2000:])  # the comment sits at the end of the file
        if sm and not sm.group(1).startswith("data:"):
            self.f.add(source="python_sast", category=A05, severity="low",
                       title="JavaScript source map published",
                       description="The script points at a source map, which (if served) hands out the "
                                   "original, unminified source with comments and file paths.",
                       url=url, evidence=f"sourceMappingURL={_host_path(sm.group(1))[:120]}",
                       cwe="CWE-540", confidence="medium",
                       recommendation="Do not deploy .map files publicly (or restrict them to your "
                                      "error-tracking service).")
        # Logging leaks in the found code: console.* calls that print tokens/credentials,
        # and debug logging left in production (scopeguard.logscan).
        lib = jslibs.known_library(url, code)
        if lib:  # a third-party library: its own internals are not the site's sinks; secrets still checked
            self._cov("JavaScript libraries", tested=1, note=jslibs.note(url, lib))
        for lf in () if lib else logscan.code_console_findings(code, url):
            self.f.add(source=lf["source"], category=lf["category"], severity=lf["severity"],
                       title=lf["title"], description=lf["description"], url=lf["url"],
                       evidence=lf["evidence"], cwe=lf["cwe"], confidence=lf["confidence"],
                       recommendation=lf["recommendation"])
        for n, line in enumerate(code.splitlines(), 1):
            for rid, rx, sev, cat, desc, cwe in JS_RULES:
                if (lib and rid not in JS_SECRET_RULES) or not rx.search(line):
                    continue
                ev = f"Line {n}: {line.strip()[:200]}"
                if rid in JS_SECRET_RULES:
                    ev = f"Line {n}: <secret pattern {rid} matched; value redacted>"
                # '#L<n>' like the sandbox check's findings, so the same match on the
                # same line merges into one finding (dedupe.url_key keeps line anchors)
                self.f.add(source="python_sast", category=cat, severity=sev,
                           title=f"{rid}: potentially unsafe JavaScript pattern",
                           description=desc, url=f"{url}#L{n}", evidence=ev, cwe=cwe,
                           confidence="medium",
                           recommendation=JS_RECOMMENDATIONS.get(
                               rid, "Review this pattern and remediate if it handles untrusted data."))

    def _upload_forms(self):
        """Forms with a file input: (action_url, file_field, other_fields, accept, max_declared, status).

        ``accept`` is the first file input's accept attribute, None when no input has one; ``status``
        is the HTTP status of the page the form was read from."""
        out = []
        for pg in self.pages:
            for form in pg.forms:
                file_inputs = [i for i in form["inputs"] if i.get("type") == "file"]
                if not file_inputs:
                    continue
                action = form.get("action_abs") or pg.url
                if not self.client.in_scope(action):
                    self._record_external(action)
                    continue
                fields = {i["name"]: (i["value"] or "1") for i in form["inputs"]
                          if i.get("name") and i["type"] not in ("file", "submit", "button", "image")}
                accept = next((i["accept"] for i in file_inputs if i.get("accept") is not None), None)
                max_declared = None
                for i in form["inputs"]:
                    if i.get("name", "").upper() == "MAX_FILE_SIZE" and (i.get("value") or "").isdigit():
                        max_declared = int(i["value"])
                out.append((action, file_inputs[0].get("name") or "file", fields, accept, max_declared,
                            pg.resp.status))
        return out

    def _served_and_executed(self, action, name, m, r) -> bool:
        """Where might the uploaded file be served from? A path in the response (or Location) that
        names the file, plus a few common upload folders: True when one returns the exec marker."""
        cands = [c for c in re.findall(r"[/\w.\-]*" + re.escape(name), r.body)]
        loc = r.headers.get("location", "")
        if loc:
            cands.append(loc)
        cands += [d + name for d in ("", "uploads/", "upload/", "files/", "file/", "media/",
                                     "images/", "img/", "static/", "tmp/", "data/")]
        tried = set()
        for cand in cands:
            g_url = up.urljoin(action, cand)
            if g_url in tried or not self.client.in_scope(g_url):
                continue
            tried.add(g_url)
            g = self._safe(self.client.get, g_url)
            if g and EXEC_MARKER + m in g.body:
                return True
        return False

    def _upload_probes(self, action, fields, file_field, marker_root) -> tuple[list[str], list[str]]:
        """Benign disguised files: (accepted extensions, names that were executed)."""
        accepted, executed = [], []
        for name_tpl, content_tpl, ctype, _executable in UPLOAD_PROBES:
            m = f"{marker_root}{uuid.uuid4().hex[:4]}"
            name, content = name_tpl.format(m=m), content_tpl.format(m=m).encode()
            self._cov("File upload bypass", tested=1)
            r = self._safe(self.client.post_multipart, action, fields, file_field, name, content, ctype)
            if not r or r.error or r.status >= 400:
                continue
            accepted.append(name.split(".", 1)[-1])
            # If the response (or the stored file) echoes the exec marker, it ran.
            if EXEC_MARKER + m in r.body or self._served_and_executed(action, name, m, r):
                executed.append(name)
        return accepted, executed

    def _report_upload_bypass(self, action, accepted, executed):
        dangerous = [e for e in accepted if e.lower() not in ("txt",)]
        if executed:
            self._cov("File upload bypass", found=1, note=f"executed: {', '.join(executed)}")
            self.f.add(source="dast_native", category=A03, severity="critical",
                       title="Unrestricted file upload leads to code execution",
                       description="An uploaded file with a server-executable extension was executed; the "
                                   "benign marker it printed was returned. A real attacker could upload a web shell.",
                       url=action, evidence="executed: " + ", ".join(executed[:5]), cwe="CWE-434",
                       confidence="high", recommendation="Reject executable extensions, validate content, store "
                                                        "uploads outside the web root, and serve them non-executable.")
        elif dangerous:
            self._cov("File upload bypass", found=1, note=f"accepted: {', '.join(dangerous)}")
            self.f.add(source="dast_native", category=A05, severity="high",
                       title="File upload accepts dangerous/disguised file types",
                       description="The server accepted uploads with dangerous or disguised extensions "
                                   "(" + ", ".join(sorted(set(dangerous))[:8]) + "). Execution was not confirmed, "
                                   "but client-side type checks are being bypassed.",
                       url=action, evidence="accepted extensions: " + ", ".join(sorted(set(dangerous))[:8]),
                       cwe="CWE-434", confidence="medium",
                       recommendation="Enforce a server-side allowlist of extensions and content types.")

    def _upload_size_probe(self, action, fields, file_field, marker_root, max_declared):
        """Size limit probe (benign, compressible): (response, note) or (None, "")."""
        big = self._safe(self.client.post_multipart, action, fields, file_field,
                         f"scopeguard-{marker_root}-big.txt", b"A" * (UPLOAD_OVERSIZE_MB * 1024 * 1024),
                         "text/plain")
        if not big or big.error:
            return None, ""
        size_note = (f"a {UPLOAD_OVERSIZE_MB} MB file was " +
                     ("rejected" if big.status >= 400 else f"accepted (HTTP {big.status})") +
                     (f"; client declares max {max_declared} bytes" if max_declared else ""))
        self._cov("File upload size limit", tested=1, note=size_note)
        return big, size_note

    def _report_upload_size(self, action, big, size_note, max_declared):
        if big is not None and big.status < 400 and (
                not max_declared or UPLOAD_OVERSIZE_MB * 1024 * 1024 > (max_declared or 0)):
            self.f.add(source="dast_native", category=A05, severity="low",
                       title="File upload has no effective size limit",
                       description=f"A {UPLOAD_OVERSIZE_MB} MB upload was accepted (HTTP {big.status}); large "
                                   "uploads enable denial of service.", url=action, evidence=size_note,
                       cwe="CWE-400", confidence="medium",
                       recommendation="Enforce a server-side maximum upload size.")

    def _report_upload_form(self, action, file_field, accept, max_declared, status):
        """Only what was observed: a form read from an error page (e.g. a 403) is "form not observed",
        a missing accept attribute is reported as missing, never as ``accept=*``."""
        if not 200 <= status < 300:
            self.f.add(source="dast_native", category=A05, severity="info",
                       title="File upload detected",
                       description=f"A file-upload input was referenced, but the page answered HTTP {status}, "
                                   "so the upload form itself was not observed: its accepted types and size "
                                   "limit are unknown. Upload tests were not run against it.",
                       url=action, evidence=f"field={file_field}; form not observed (HTTP {status})",
                       cwe="CWE-434", confidence="low",
                       recommendation="Scan again with access to that page (e.g. signed in) to check the form; "
                                      "validate type and size on the server either way.")
            return
        if accept is None:
            types, accept_ev = "not restricted client-side (no accept attribute)", "accept attribute not set"
        else:
            types, accept_ev = (accept or "empty accept attribute"), f"accept={accept}"
        self.f.add(source="dast_native", category=A05, severity="info",
                   title="File upload detected",
                   description="A file-upload input was found. Accepted types: " + types + "; declared max size: "
                               + (f"{max_declared} bytes" if max_declared else "not declared client-side") + ".",
                   url=action, evidence=f"field={file_field}; {accept_ev}", cwe="CWE-434",
                   confidence="high", recommendation="Validate type and size on the server; store uploads "
                                                     "outside the web root and never execute them.")

    def upload_tests(self, enable_active: bool):
        """Report upload controls (accepted types, declared max size) and, when
        active uploads are enabled, try benign disguised files and note the result."""
        forms = self._upload_forms()
        if not forms:
            return
        marker_root = uuid.uuid4().hex[:8]
        for action, file_field, fields, accept, max_declared, status in forms:
            self._cov("File upload controls", tested=1)
            observed = 200 <= status < 300
            self._report_upload_form(action, file_field, accept, max_declared, status)
            if not enable_active or not observed:  # never probe a form the site did not really serve
                continue
            accepted, executed = self._upload_probes(action, fields, file_field, marker_root)
            big, size_note = self._upload_size_probe(action, fields, file_field, marker_root, max_declared)
            self._report_upload_bypass(action, accepted, executed)
            self._report_upload_size(action, big, size_note, max_declared)

    def probe_endpoints(self, limit: int = 40):
        """GET in-scope backend endpoints found in HTML/JS (others recorded, never fetched).
        Endpoints with query parameters join the active attack targets."""
        crawled = {p.url for p in self.pages}
        notes = []
        for url in list(self.endpoints)[:200]:
            if not self.client.in_scope(url):
                self._record_external(url)
                notes.append(f"{url} (other host, not fetched)")
                continue
            if url in crawled or limit <= 0:
                continue
            limit -= 1
            r = self._safe(self.client.get, url)
            self._cov("Backend endpoint discovery", tested=1)
            if not r:
                continue
            notes.append(f"{up.urlparse(url).path or '/'}{'?' + up.urlparse(url).query if up.urlparse(url).query else ''}: {r.status}")
            if r.status < 400:
                self.pages.append(Page(url=url, resp=r))
                crawled.add(url)
        if self.endpoints:
            self._cov("Backend endpoint discovery", found=0, note=f"{len(self.endpoints)} endpoint(s) referenced")
            self.f.add(source="recon", category=OTHER, severity="info",
                       title="Backend/API endpoints referenced by the frontend",
                       description=f"{len(self.endpoints)} backend endpoint(s) are referenced in HTML/JS. In-scope "
                                   "ones were requested and tested; others were not fetched.",
                       url=self.origin + "/", evidence="; ".join(notes[:20]), cwe="CWE-200", confidence="high",
                       recommendation="Make sure every listed endpoint enforces authentication and authorization.")

    # ---- orchestration ---------------------------------------------------
    def run(self) -> dict:
        t0 = time.time()
        self.started_at = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
        self.crawl()
        fetched = len(self.pages) + sum(self.challenged.values())
        for provider, count in self.challenged.items():
            sent = bool(bypass.headers_for(self.target, self.client.bypass_headers))
            self.red_flags.append(challenge.red_flag(provider, count, fetched, where="DAST", bypass_sent=sent))
        if self.challenged and not self.pages:
            # Every page was the firewall's challenge: the other checks would only test the challenge.
            self.red_flags.append("DAST checks were skipped: every page answered with a bot-protection challenge.")
            return self._result(t0)
        if not self.pages:
            self.red_flags.append("Crawl reached no pages; target unreachable or fully out of scope.")
        if self.client.count and not self.client.answered:
            # Not one HTTP answer: every later check would only wait on the same dead host (each
            # refused connect costs about 2 s on Windows), and none of them could find anything.
            self.red_flags.append(f"Target never answered ({self.client.count} request(s) failed); the "
                                  "remaining DAST checks were skipped.")
            return self._result(t0)
        self.passive()
        self.sast()
        self.probe_endpoints()
        self.http_checks()
        if self.cfg["active"]:
            self.active()
        if self.cfg.get("uploads") and self.upload_active:
            self.upload_tests(enable_active=True)
        else:
            self.upload_tests(enable_active=False)
        flag = self.client.rate_limit.red_flag()
        if flag:
            self.red_flags.append(flag)
        v = self.verification
        if v.checked:
            self.coverage[verify.COVERAGE_CHECK] = {"tested": v.checked, "findings": v.confirmed,
                                                    "notes": v.coverage_notes()[:25]}
            self.red_flags.extend(v.red_flags())
        if self.client.dropped:
            self._cov("File downloads refused (body discarded unread)", tested=len(self.client.dropped))
            for url, why in self.client.dropped[:10]:
                self._cov("File downloads refused (body discarded unread)", note=f"{url}: {why}")
        return self._result(t0)

    def _result(self, t0: float) -> dict:
        return {
            "findings": self.f.all(),
            "crawled_pages": [p.url for p in self.pages],
            "external_links_blocked": sorted(self.blocked),
            "red_flags": self.red_flags,
            "requests_made": self.client.count,
            "rate_limit": self.client.rate_limit.as_dict(),
            "login_form_detected": any(
                any(i["type"] == "password" for i in f["inputs"]) for p in self.pages for f in p.forms),
            "duration_seconds": round(time.time() - t0, 2),
            "started_at": getattr(self, "started_at", ""),
            "ended_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
            "attack_summary": self.coverage,
            "verification": self.verification.as_dict(),
            "endpoints": sorted(self.endpoints),
            "profile": self.profile,
        }


def run_scan(target_url, allowed_domains, profile="standard", bearer=None, delay=0.05,
             max_pages=None, max_requests=None, upload_active=False, cookie=None, seed_urls=None,
             extra_ca_pem=None, bypass_headers=None) -> dict:
    scanner = Scanner(target_url, allowed_domains, profile, bearer, delay, max_pages, max_requests,
                      upload_active=upload_active, cookie=cookie, seed_urls=seed_urls)
    if bypass_headers:  # BOT_BYPASS_FILE: the owner lets the scanner past the site's bot protection
        scanner.client.bypass_headers = bypass.clean_table(bypass_headers)
    if extra_ca_pem:  # TRUSTED_CA_FILES: also trust the operator's own CA certificates
        scanner.client.trust_extra_cas(extra_ca_pem)
    return scanner.run()


if __name__ == "__main__":  # pragma: no cover
    import sys
    print(json.dumps(run_scan(sys.argv[1], [up.urlparse(sys.argv[1]).netloc]), indent=2))
