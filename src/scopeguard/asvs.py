"""OWASP ASVS 5.0.0 mapping (stdlib only).

The OWASP Application Security Verification Standard (ASVS) lists what a secure web application
must do, in requirements such as ``V3.4.3`` (chapter 3, section 4, requirement 3), each assigned to
level 1, 2 or 3 (a level includes every requirement of the levels below it). This module maps the
scanner's findings to those requirements and summarises a scan as ASVS coverage:

* :func:`requirements_for` gives the ASVS requirement ids of one finding (dict or pydantic model):
  first by rule id (``RULE_ID: ...`` titles of the JavaScript / source-code rules), then by title
  (website checks whose CWE is too generic, e.g. every missing header is CWE-693), then by CWE
  (code tools: bandit, semgrep, CodeQL). A finding with no matching requirement maps to ``[]``:
  some checks (PEP 8 style, container settings, security.txt) have no ASVS requirement, and they
  are never forced onto one.
* :func:`coverage` gives, for one scan, the requirements with findings, the requirements the scan
  checked automatically without a finding, and how many requirements were not checked at all.
  Most of ASVS (documentation, business logic, authentication flows) needs a human: an automated
  scan never "passes" ASVS, and the report says so.

Data: requirement ids and levels from the official ASVS 5.0.0 release
(``5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json`` in
github.com/OWASP/ASVS, commit 55c2dab2cbfc9b80c8e838c114febf3b9dea733d). The summaries below are
our own short wording, not the standard's text (ASVS is CC BY-SA 4.0, OWASP Foundation). The
mapping is curated here, because the CWE export of the ASVS project is incomplete (it was dropped
during the 5.0 renumbering).
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

STANDARD = "OWASP ASVS"
VERSION = "5.0.0"
PROJECT_URL = "https://owasp.org/www-project-application-security-verification-standard/"
LEVELS = (1, 2, 3)

CHAPTERS = {
    "V1": "Encoding and Sanitization", "V2": "Validation and Business Logic", "V3": "Web Frontend Security",
    "V4": "API and Web Service", "V5": "File Handling", "V6": "Authentication", "V7": "Session Management",
    "V8": "Authorization", "V9": "Self-contained Tokens", "V10": "OAuth and OIDC", "V11": "Cryptography",
    "V12": "Secure Communication", "V13": "Configuration", "V14": "Data Protection",
    "V15": "Secure Coding and Architecture", "V16": "Security Logging and Error Handling", "V17": "WebRTC",
}

# Every ASVS 5.0.0 requirement id (without the leading "V"), by level: 70 + 183 + 92 = 345.
_IDS_BY_LEVEL = {
    1: ("1.2.1 1.2.2 1.2.3 1.2.4 1.2.5 1.3.1 1.3.2 1.5.1 2.1.1 2.2.1 2.2.2 2.3.1 3.2.1 3.2.2 3.3.1 3.4.1 "
        "3.4.2 3.5.1 3.5.2 3.5.3 4.1.1 4.4.1 5.2.1 5.2.2 5.3.1 5.3.2 6.1.1 6.2.1 6.2.2 6.2.3 6.2.4 6.2.5 "
        "6.2.6 6.2.7 6.2.8 6.3.1 6.3.2 6.4.1 6.4.2 7.2.1 7.2.2 7.2.3 7.2.4 7.4.1 7.4.2 8.1.1 8.2.1 8.2.2 "
        "8.3.1 9.1.1 9.1.2 9.1.3 9.2.1 10.4.1 10.4.2 10.4.3 10.4.4 10.4.5 11.3.1 11.3.2 11.4.1 12.1.1 12.2.1 "
        "12.2.2 13.4.1 14.2.1 14.3.1 15.1.1 15.2.1 15.3.1"),
    2: ("1.1.1 1.1.2 1.2.6 1.2.7 1.2.8 1.2.9 1.3.3 1.3.4 1.3.5 1.3.6 1.3.7 1.3.8 1.3.9 1.3.10 1.3.11 1.4.1 "
        "1.4.2 1.4.3 1.5.2 2.1.2 2.1.3 2.2.3 2.3.2 2.3.3 2.3.4 2.4.1 3.3.2 3.3.3 3.3.4 3.4.3 3.4.4 3.4.5 "
        "3.4.6 3.5.4 3.5.5 3.7.1 3.7.2 4.1.2 4.1.3 4.2.1 4.3.1 4.3.2 4.4.2 4.4.3 4.4.4 5.1.1 5.2.3 5.4.1 "
        "5.4.2 5.4.3 6.1.2 6.1.3 6.2.9 6.2.10 6.2.11 6.2.12 6.3.3 6.3.4 6.4.3 6.4.4 6.5.1 6.5.2 6.5.3 6.5.4 "
        "6.5.5 6.6.1 6.6.2 6.6.3 6.8.1 6.8.2 6.8.3 6.8.4 7.1.1 7.1.2 7.1.3 7.3.1 7.3.2 7.4.3 7.4.4 7.4.5 "
        "7.5.1 7.5.2 7.6.1 7.6.2 8.1.2 8.2.3 8.4.1 9.2.2 9.2.3 9.2.4 10.1.1 10.1.2 10.2.1 10.2.2 10.3.1 "
        "10.3.2 10.3.3 10.3.4 10.4.6 10.4.7 10.4.8 10.4.9 10.4.10 10.4.11 10.5.1 10.5.2 10.5.3 10.5.4 10.5.5 "
        "10.6.1 10.6.2 10.7.1 10.7.2 10.7.3 11.1.1 11.1.2 11.2.1 11.2.2 11.2.3 11.3.3 11.4.2 11.4.3 11.4.4 "
        "11.5.1 11.6.1 12.1.2 12.1.3 12.3.1 12.3.2 12.3.3 12.3.4 13.1.1 13.2.1 13.2.2 13.2.3 13.2.4 13.2.5 "
        "13.3.1 13.3.2 13.4.2 13.4.3 13.4.4 13.4.5 14.1.1 14.1.2 14.2.2 14.2.3 14.2.4 14.3.2 14.3.3 15.1.2 "
        "15.1.3 15.2.2 15.2.3 15.3.2 15.3.3 15.3.4 15.3.5 15.3.6 15.3.7 16.1.1 16.2.1 16.2.2 16.2.3 16.2.4 "
        "16.2.5 16.3.1 16.3.2 16.3.3 16.3.4 16.4.1 16.4.2 16.4.3 16.5.1 16.5.2 16.5.3 17.1.1 17.2.1 17.2.2 "
        "17.2.3 17.2.4 17.3.1 17.3.2"),
    3: ("1.2.10 1.3.12 1.5.3 2.3.5 2.4.2 3.1.1 3.2.3 3.3.5 3.4.7 3.4.8 3.5.6 3.5.7 3.5.8 3.6.1 3.7.3 3.7.4 "
        "3.7.5 4.1.4 4.1.5 4.2.2 4.2.3 4.2.4 4.2.5 5.2.4 5.2.5 5.2.6 5.3.3 6.3.5 6.3.6 6.3.7 6.3.8 6.4.5 "
        "6.4.6 6.5.6 6.5.7 6.5.8 6.6.4 6.7.1 6.7.2 7.5.3 8.1.3 8.1.4 8.2.4 8.3.2 8.3.3 8.4.2 10.2.3 10.3.5 "
        "10.4.12 10.4.13 10.4.14 10.4.15 10.4.16 11.1.3 11.1.4 11.2.4 11.2.5 11.3.4 11.3.5 11.5.2 11.6.2 "
        "11.7.1 11.7.2 12.1.4 12.1.5 12.3.5 13.1.2 13.1.3 13.1.4 13.2.6 13.3.3 13.3.4 13.4.6 13.4.7 14.2.5 "
        "14.2.6 14.2.7 14.2.8 15.1.4 15.1.5 15.2.4 15.2.5 15.4.1 15.4.2 15.4.3 15.4.4 16.5.4 17.1.2 17.2.5 "
        "17.2.6 17.2.7 17.2.8"),
}
LEVEL_OF: dict[str, int] = {f"V{rid}": level for level, ids in _IDS_BY_LEVEL.items() for rid in ids.split()}

# The requirements this scanner can check automatically, in our own words: id -> summary.
SUMMARIES = {
    "V1.2.1": "Output is encoded for its context (HTML, HTTP response, XML)",
    "V1.2.2": "URLs built from untrusted data are encoded; only safe URL schemes (no javascript:)",
    "V1.2.4": "Database queries are parameterized (SQL, NoSQL)",
    "V1.2.5": "OS commands are not built from untrusted input",
    "V1.2.6": "LDAP queries are protected against injection",
    "V1.2.7": "XPath queries are protected against injection",
    "V1.2.9": "Untrusted input is escaped before use in a regular expression",
    "V1.3.2": "No eval() or other dynamic code execution on untrusted data",
    "V1.3.6": "Outbound requests to user-supplied URLs are allowlisted (SSRF)",
    "V1.3.7": "Templates are never built from untrusted input (template injection)",
    "V1.3.12": "Regular expressions avoid catastrophic backtracking (ReDoS)",
    "V1.5.1": "XML parsers do not resolve external entities (XXE)",
    "V1.5.2": "Untrusted data is deserialized only with safe, restricted types",
    "V3.2.2": "Text is rendered with safe functions (textContent), not as HTML",
    "V3.3.1": "Cookies have the Secure attribute",
    "V3.3.2": "Cookies set SameSite according to their purpose",
    "V3.3.4": "Session cookies have the HttpOnly attribute",
    "V3.4.1": "Strict-Transport-Security is sent on every response",
    "V3.4.2": "CORS Access-Control-Allow-Origin is a fixed value or an allowlist",
    "V3.4.3": "A Content-Security-Policy restricts scripts and other resources",
    "V3.4.4": "X-Content-Type-Options: nosniff is sent on every response",
    "V3.4.5": "A Referrer-Policy keeps sensitive URL data from third parties",
    "V3.4.6": "CSP frame-ancestors prevents framing (clickjacking)",
    "V3.4.8": "Cross-Origin-Opener-Policy isolates documents (tabnabbing)",
    "V3.5.1": "Cross-site requests to sensitive functions are rejected (anti-CSRF)",
    "V3.5.2": "CORS preflight does not allow untrusted origins",
    "V3.5.5": "postMessage data from untrusted origins is discarded",
    "V3.5.8": "Cross-Origin-Resource-Policy limits cross-origin embedding",
    "V3.6.1": "Externally hosted scripts use Subresource Integrity",
    "V3.7.1": "No obsolete client technology (Flash, Silverlight)",
    "V3.7.2": "No automatic redirects to untrusted hosts (open redirect)",
    "V4.1.3": "Proxy-set headers (X-Forwarded-*) cannot be overridden by users",
    "V4.1.4": "Only the HTTP methods the application uses are allowed",
    "V4.3.2": "GraphQL introspection is disabled in production",
    "V5.2.1": "Uploads and request bodies have a size limit",
    "V5.2.2": "Uploaded files are checked against allowed types",
    "V5.3.1": "Uploaded files are never executed as server-side code",
    "V5.3.2": "File paths are not built from user input (path traversal)",
    "V5.3.3": "Archive extraction ignores member paths (Zip Slip)",
    "V6.3.1": "Login, reset and OTP routes resist brute force (rate limiting)",
    "V6.3.8": "Valid user names cannot be enumerated",
    "V8.2.1": "Function-level access needs explicit permission",
    "V8.2.2": "Data-level access is checked per object (no IDOR)",
    "V9.1.1": "Self-contained tokens (JWT) have their signature verified",
    "V9.1.2": "Token algorithms are allowlisted (never 'none')",
    "V11.2.4": "Secrets are compared in constant time",
    "V11.3.1": "No ECB mode or weak padding",
    "V11.3.2": "Only approved ciphers and modes (e.g. AES-GCM)",
    "V11.3.4": "Nonces and IVs are never reused",
    "V11.4.1": "Only approved hash functions (no MD5 / SHA-1)",
    "V11.4.2": "Passwords are stored with a slow password hash",
    "V11.5.1": "Non-guessable values come from a cryptographically secure RNG",
    "V12.1.1": "Only TLS 1.2 and 1.3 are enabled",
    "V12.2.1": "TLS for all client connections, no fallback to plain HTTP",
    "V12.3.1": "Outbound connections from the application use TLS",
    "V12.3.2": "TLS clients validate server certificates",
    "V13.3.1": "Secrets are kept in a secrets manager, never in source code",
    "V13.4.1": "No source control metadata (.git, .svn) is deployed",
    "V13.4.2": "Debug modes are disabled in production",
    "V13.4.3": "No directory listings",
    "V13.4.4": "HTTP TRACE is not supported",
    "V13.4.5": "Internal documentation and monitoring endpoints are not exposed",
    "V13.4.6": "No detailed version information about backend components",
    "V13.4.7": "Only intended file types are served (no backups, configs, source)",
    "V14.3.2": "Sensitive responses send Cache-Control: no-store",
    "V14.3.3": "No sensitive data in browser storage (localStorage, sessionStorage)",
    "V15.2.1": "Third-party components have no known vulnerabilities past their fix window",
    "V15.2.2": "Defences against resource-hungry requests (CPU, memory exhaustion)",
    "V15.2.3": "No extraneous functionality (admin tools, test code) in production",
    "V15.2.4": "Third-party code comes from the expected, verified source",
    "V15.3.3": "Mass assignment is prevented (allowed fields per action)",
    "V15.3.6": "JavaScript is written to prevent prototype pollution",
    "V15.4.2": "No time-of-check / time-of-use races on resources",
    "V16.2.5": "Sensitive data is not written to logs",
    "V16.5.1": "Errors return a generic message (no stack traces)",
    "V16.5.2": "Calls to external resources fail safely (timeouts)",
}

# Rule ids of the JavaScript / source-code rules (codecheck, engine.JS_RULES, code tools) -> ids.
_SECRET = ("V13.3.1",)
_XSS_SERVER = ("V1.2.1",)
_XSS_DOM = ("V3.2.2", "V1.2.1")
_EVAL = ("V1.3.2",)
_SQL = ("V1.2.4",)
_CMD = ("V1.2.5",)
RULES: dict[str, tuple[str, ...]] = {
    # website JavaScript (engine.JS_RULES), also applied to uploaded code
    "JS_EVAL": _EVAL, "JS_FUNCTION_CONSTRUCTOR": _EVAL, "JS_STRING_TIMER": _EVAL,
    "JS_INNERHTML": _XSS_DOM, "JS_DOCUMENT_WRITE": _XSS_DOM, "JS_INSERT_ADJACENT_HTML": _XSS_DOM,
    "JS_DOM_XSS": _XSS_DOM, "JS_POSTMESSAGE_WILDCARD": ("V3.5.5",), "JS_WEAK_RANDOM": ("V11.5.1",),
    "JS_STORAGE_TOKEN": ("V14.3.3",), "JS_HTTP_URL": ("V12.2.1",),
    "AWS_ACCESS_KEY": _SECRET, "PRIVATE_KEY": _SECRET, "HARDCODED_SECRET": _SECRET, "JS_API_TOKEN": _SECRET,
    "GOOGLE_API_KEY": _SECRET,
    # source code (codecheck.BACKEND_RULES, scan_routes, scan_file_level)
    "PY_EVAL_EXEC": _EVAL, "STRING_TIMER_EVAL": _EVAL, "NODE_VM_RUN": _EVAL,
    "PY_SHELL_TRUE": _CMD, "PY_OS_SYSTEM": _CMD, "NODE_CHILD_PROCESS": _CMD, "COMMAND_INJECTION_INPUT": _CMD,
    "PY_PICKLE_LOAD": ("V1.5.2",), "PY_YAML_UNSAFE_LOAD": ("V1.5.2",), "INSECURE_DESERIALIZATION": ("V1.5.2",),
    "SQL_STRING_BUILD": _SQL, "NODE_SQL_TEMPLATE": _SQL, "SQL_CONCAT_REQUEST": _SQL,
    "SQLALCHEMY_TEXT_FORMAT": _SQL, "NOSQL_INJECTION": _SQL,
    "DEBUG_ENABLED": ("V13.4.2",), "BIND_ALL_INTERFACES_DEBUG": ("V13.4.2",),
    "TLS_VERIFY_DISABLED": ("V12.3.2",), "OLD_TLS_VERSION": ("V12.1.1",),
    "PY_HTTP_PLAINTEXT_CALL": ("V12.3.1",),
    "WEAK_HASH": ("V11.4.1",), "FAST_HASH_PASSWORD": ("V11.4.2",), "WEAK_CIPHER": ("V11.3.1", "V11.3.2"),
    "STATIC_IV": ("V11.3.4",), "TIMING_UNSAFE_COMPARE": ("V11.2.4",), "WEAK_RANDOM_SECRET": ("V11.5.1",),
    "JWT_NO_VERIFY": ("V9.1.1", "V9.1.2"),
    "CORS_WILDCARD": ("V3.4.2",),
    "PASSWORD_LITERAL": _SECRET, "GENERIC_TOKEN": _SECRET, "HARDCODED_JWT_SECRET": _SECRET,
    "DB_URL_WITH_PASSWORD": _SECRET,
    "XSS_REFLECTED_RESPONSE": _XSS_SERVER, "XSS_FSTRING_RESPONSE": _XSS_SERVER, "XSS_MARK_SAFE": _XSS_SERVER,
    "XSS_TEMPLATE_UNESCAPED": _XSS_SERVER, "XSS_AUTOESCAPE_OFF": _XSS_SERVER, "XSS_ANGULAR_BYPASS": _XSS_SERVER,
    "XSS_REACT_DANGEROUS_HTML": _XSS_DOM, "XSS_VUE_SVELTE_RAW_HTML": _XSS_DOM, "XSS_JQUERY_HTML": _XSS_DOM,
    "DOM_XSS_SOURCE_TO_SINK": _XSS_DOM, "DOM_JS_URL_INJECTION": ("V1.2.2",),
    "SSTI_TEMPLATE_FROM_INPUT": ("V1.3.7",),
    "IDOR_DIRECT_OBJECT_LOOKUP": ("V8.2.2",), "IDOR_ROUTE_NO_OWNERSHIP_CHECK": ("V8.2.2",),
    "ADMIN_ROUTE_NO_AUTH": ("V8.2.1",), "MASS_ASSIGNMENT": ("V15.3.3",),
    "OPEN_REDIRECT": ("V3.7.2",), "DOM_OPEN_REDIRECT": ("V3.7.2",),
    "PATH_TRAVERSAL": ("V5.3.2",), "PY_ARCHIVE_EXTRACTALL": ("V5.3.3",),
    "CSRF_PROTECTION_DISABLED": ("V3.5.1",), "LOGIN_ROUTE_NO_RATE_LIMIT": ("V6.3.1",),
    "POSTMESSAGE_NO_ORIGIN_CHECK": ("V3.5.5",),
    "LDAP_XPATH_INJECTION": ("V1.2.6", "V1.2.7"), "SSRF_REQUEST_URL": ("V1.3.6",),
    "XXE_EXTERNAL_ENTITIES": ("V1.5.1",), "XML_ENTITY_EXPANSION": ("V1.5.1",),
    "INSECURE_COOKIE": ("V3.3.1", "V3.3.2", "V3.3.4"), "LOG_SENSITIVE_DATA": ("V16.2.5",),
    "NPM_INSTALL_SCRIPT": ("V15.2.4",), "PIPE_TO_SHELL": ("V15.2.4",), "UNPINNED_REMOTE_ADD": ("V15.2.4",),
    "PROTOTYPE_POLLUTION": ("V15.3.6",),
    "REDOS_NESTED_QUANTIFIER": ("V1.3.12",), "REGEX_FROM_INPUT": ("V1.3.12", "V1.2.9"),
    "LARGE_BODY_LIMIT": ("V5.2.1", "V15.2.2"), "LOOP_SIZE_FROM_INPUT": ("V15.2.2",),
    "HTTP_CALL_NO_TIMEOUT": ("V16.5.2",), "PY_TEMPFILE_MKTEMP": ("V15.4.2",),
    # Java (JVM) specific (codecheck.BACKEND_RULES, JAVA_EXT)
    "JAVA_RUNTIME_EXEC": _CMD, "JAVA_DESERIALIZE": ("V1.5.2",), "JAVA_SQL_CONCAT": _SQL,
    "JAVA_XXE": ("V1.5.1",), "JAVA_WEAK_HASH": ("V11.4.1",), "JAVA_TRUST_ALL_CERTS": ("V12.3.2",),
    "JAVA_PRINT_STACK_TRACE": ("V16.2.5",),
    # PHP specific (codecheck.BACKEND_RULES, PHP_EXT)
    "PHP_EVAL": _EVAL, "PHP_COMMAND_EXEC": _CMD, "PHP_SQL_CONCAT": _SQL, "PHP_UNSERIALIZE": ("V1.5.2",),
    "PHP_FILE_INCLUDE": ("V5.3.2",), "PHP_EXTRACT_INPUT": ("V15.3.3",), "PHP_WEAK_PASSWORD_HASH": ("V11.4.2",),
    "PHP_TLS_VERIFY_OFF": ("V12.3.2",), "PHP_XXE_NOENT": ("V1.5.1",), "PHP_DISPLAY_ERRORS": ("V13.4.2",),
    # code tools
    "VULNERABLE_DEPENDENCY": ("V15.2.1",),
}
# Rules with no ASVS requirement: style and test hygiene, supply-chain tampering signs, container
# and file-permission settings, a security assert, Django ALLOWED_HOSTS. Listed so that "unmapped"
# is a decision, never an oversight (tests/test_asvs.py checks every rule is in one of the two).
UNMAPPED_RULES = frozenset({
    "OBFUSCATED_CODE", "TROJAN_SOURCE_BIDI", "CONTAINER_RUNS_AS_ROOT", "K8S_PRIVILEGED", "WORLD_WRITABLE",
    "PY_ASSERT_SECURITY", "DJANGO_ALLOWED_HOSTS_ALL", "PYTEST_NO_TESTS", "PYTEST_NOT_DECLARED",
})
UNMAPPED_PREFIXES = ("STYLE_",)
# Rule ids that the website scan runs (the site's own JavaScript): engine.JS_RULES.
WEBSITE_RULES = frozenset({
    "JS_EVAL", "JS_FUNCTION_CONSTRUCTOR", "JS_INNERHTML", "JS_DOCUMENT_WRITE", "JS_INSERT_ADJACENT_HTML",
    "JS_POSTMESSAGE_WILDCARD", "JS_WEAK_RANDOM", "JS_STORAGE_TOKEN", "JS_HTTP_URL", "AWS_ACCESS_KEY",
    "PRIVATE_KEY", "HARDCODED_SECRET", "JS_DOM_XSS", "JS_STRING_TIMER", "JS_API_TOKEN", "GOOGLE_API_KEY",
})

# Website checks by finding title (case-insensitive, first match wins): (pattern, ids, profiles).
# ``profiles`` = the lowest profile that runs the check: "all" (passive, also quick), "standard"
# (active payloads) or "aggressive" (time-based command injection, upload tests: aggressive / auth_deep).
_TITLE_RULES: list[tuple[str, tuple[str, ...], str]] = [
    (r"Content-Security-Policy", ("V3.4.3",), "all"),
    (r"clickjacking|X-Frame-Options|frame-ancestors", ("V3.4.6",), "all"),
    (r"X-Content-Type-Options", ("V3.4.4",), "all"),
    (r"Referrer-Policy", ("V3.4.5",), "all"),
    (r"Cross-Origin-Opener-Policy|noopener|tabnabbing", ("V3.4.8",), "all"),
    (r"Cross-Origin-Resource-Policy", ("V3.5.8",), "all"),
    ((r"Permissions-Policy|security\.txt|prompt injection|robots\.txt|Page fetch failed|"
      r"endpoints referenced|File upload detected"), (), "all"),
    (r"Strict-Transport-Security|HSTS", ("V3.4.1",), "all"),
    (r"Subresource Integrity", ("V3.6.1",), "all"),
    (r"plaintext HTTP|plain HTTP|mixed content", ("V12.2.1",), "all"),
    (r"HttpOnly", ("V3.3.4",), "all"),
    (r"SameSite", ("V3.3.2",), "all"),
    (r"Cookie\b.*\bSecure\b", ("V3.3.1",), "all"),
    (r"phpinfo|pprof", ("V13.4.2",), "all"),
    (r"server-status|server-info|actuator|ELMAH|API documentation", ("V13.4.5",), "all"),
    (r"error disclosure|stack trace", ("V16.5.1",), "all"),
    (r"Directory listing", ("V13.4.3",), "all"),
    (r"anti-CSRF", ("V3.5.1",), "all"),
    (r"Server header|version disclosed|software/version", ("V13.4.6",), "all"),
    (r"\bTRACE\b", ("V13.4.4",), "all"),
    (r"HTTP methods", ("V4.1.4",), "all"),
    (r"preflight", ("V3.5.2",), "all"),
    (r"\bCORS\b|origin reflected", ("V3.4.2",), "all"),
    (r"Host header injection", ("V4.1.3",), "all"),
    (r"GraphQL introspection", ("V4.3.2",), "all"),
    (r"\.git\b|\.svn\b|Subversion", ("V13.4.1",), "all"),
    (r"\.env\b|configuration file|docker-compose|web\.config|\.npmrc|AWS credentials|private key",
     ("V13.3.1", "V13.4.7"), "all"),
    (r"database (?:backup|dump)|\.DS_Store|source map", ("V13.4.7",), "all"),
    (r"phpMyAdmin|Adminer", ("V15.2.3",), "all"),
    (r"user list|enumeration", ("V6.3.8",), "all"),
    (r"crossdomain\.xml|clientaccesspolicy|Flash|Silverlight", ("V3.7.1",), "all"),
    (r"may be cached|response.*cached", ("V14.3.2",), "all"),
    (r"javascript: URL", ("V1.2.2",), "standard"),
    (r"template injection", ("V1.3.7",), "standard"),
    (r"CRLF|header injection|Reflected input|XSS|input marker reflected", ("V1.2.1",), "standard"),
    (r"SQL injection", ("V1.2.4",), "standard"),
    (r"command injection", ("V1.2.5",), "aggressive"),
    (r"Open redirect", ("V3.7.2",), "standard"),
    (r"Path traversal", ("V5.3.2",), "standard"),
    (r"upload.*code execution", ("V5.3.1",), "aggressive"),
    (r"upload.*(?:dangerous|disguised)", ("V5.2.2",), "aggressive"),
    (r"upload.*size limit", ("V5.2.1",), "aggressive"),
]
TITLE_RULES = [(re.compile(p, re.IGNORECASE), ids, tier) for p, ids, tier in _TITLE_RULES]
# How far each scan profile reaches (engine.PROFILES: quick is passive, aggressive / auth_deep add
# payload variants, time-based checks and upload tests).
PROFILE_TIER = {"quick": 0, "standard": 1, "aggressive": 2, "auth_deep": 2}
TIER = {"all": 0, "standard": 1, "aggressive": 2}
# Checked only on https targets (the engine asks for HSTS only there).
HTTPS_ONLY = frozenset({"V3.4.1"})

# CWE number -> ids, for findings without a known rule id or title (bandit, semgrep, CodeQL).
CWE: dict[int, tuple[str, ...]] = {
    79: _XSS_DOM, 80: _XSS_SERVER, 113: _XSS_SERVER, 89: _SQL, 943: _SQL, 78: _CMD, 77: _CMD,
    90: ("V1.2.6",), 643: ("V1.2.7",), 94: _EVAL, 95: _EVAL, 1336: ("V1.3.7",), 918: ("V1.3.6",),
    611: ("V1.5.1",), 776: ("V1.5.1",), 502: ("V1.5.2",), 1333: ("V1.3.12",), 22: ("V5.3.2",),
    23: ("V5.3.2",), 73: ("V5.3.2",), 434: ("V5.2.2",), 601: ("V3.7.2",), 352: ("V3.5.1",),
    346: ("V3.5.5",), 942: ("V3.4.2",), 614: ("V3.3.1",), 1004: ("V3.3.4",), 1275: ("V3.3.2",),
    523: ("V3.4.1",), 829: ("V3.6.1",), 319: ("V12.2.1",), 295: ("V12.3.2",), 327: ("V11.3.2", "V11.4.1"),
    328: ("V11.4.1",), 916: ("V11.4.2",), 329: ("V11.3.4",), 330: ("V11.5.1",), 338: ("V11.5.1",),
    208: ("V11.2.4",), 259: _SECRET, 321: _SECRET, 522: _SECRET, 798: _SECRET, 347: ("V9.1.1",),
    639: ("V8.2.2",), 862: ("V8.2.1",), 285: ("V8.2.1",), 915: ("V15.3.3",), 1321: ("V15.3.6",),
    400: ("V15.2.2",), 770: ("V15.2.2",), 532: ("V16.2.5",), 209: ("V16.5.1",), 489: ("V13.4.2",),
    215: ("V13.4.2",), 548: ("V13.4.3",), 530: ("V13.4.7",), 538: ("V13.4.7",), 307: ("V6.3.1",),
    922: ("V14.3.3",), 377: ("V15.4.2",), 367: ("V15.4.2",), 494: ("V15.2.4",), 1395: ("V15.2.1",),
    1104: ("V15.2.1",), 1035: ("V15.2.1",),
}

# "RULE_ID: ..." titles, also behind the language prefix "[Go: partial coverage] ".
_RULE_ID = re.compile(r"^(?:\[[^\]]*\]\s*)?([A-Z][A-Z0-9_]{2,}):")
_CWE_NUM = re.compile(r"(\d{1,5})")


def _get(f: Any, key: str) -> Any:
    if isinstance(f, Mapping):
        return f.get(key)
    value = getattr(f, key, None)
    return getattr(value, "value", value)


def rule_id(title: str | None) -> str | None:
    """``"JS_EVAL"`` from ``"JS_EVAL: eval() ..."`` (also behind a language prefix in brackets)."""
    m = _RULE_ID.match(str(title or "").strip())
    return m.group(1) if m else None


def _title_match(title: str) -> tuple[str, ...] | None:
    for pattern, ids, _active in TITLE_RULES:
        if pattern.search(title):
            return ids
    return None


def cwe_number(cwe: Any) -> int | None:
    m = _CWE_NUM.search(str(cwe or ""))
    return int(m.group(1)) if m else None


def requirements_for(finding: Any) -> list[str]:
    """ASVS 5.0.0 requirement ids for one finding (dict or model), lowest id first; [] when none."""
    title = str(_get(finding, "title") or "")
    rid = rule_id(title)
    if rid and (rid in UNMAPPED_RULES or rid.startswith(UNMAPPED_PREFIXES)):
        return []
    ids = RULES.get(rid) if rid else _title_match(title)
    if ids is None:  # a tool's rule (BANDIT_*, SEMGREP_*, CODEQL_*) or an unknown title: by CWE only
        ids = CWE.get(cwe_number(_get(finding, "cwe")) or -1, ())
    return sort_ids(ids)


def ids_of(finding: Any) -> list[str]:
    """The finding's stored ``asvs`` ids when it carries them, else :func:`requirements_for`."""
    stored = _get(finding, "asvs")
    if isinstance(stored, (list, tuple)) and stored:
        return [str(x) for x in stored if str(x) in LEVEL_OF]
    return requirements_for(finding)


def _key(rid: str) -> tuple[int, ...]:
    return tuple(int(p) for p in rid[1:].split("."))


def sort_ids(ids: Iterable[str]) -> list[str]:
    return sorted(set(ids), key=_key)


def chapter(rid: str) -> str:
    """``"V3 Web Frontend Security"`` for ``"V3.4.3"``."""
    ch = rid.split(".")[0]
    return f"{ch} {CHAPTERS.get(ch, '')}".strip()


def label(rid: str) -> str:
    """``"V3.4.3 (L2)"``."""
    return f"{rid} (L{LEVEL_OF.get(rid, '?')})"


def checked_requirements(layers: Iterable[str], profile: str | None = "standard",
                         https: bool | None = None) -> set[str]:
    """Requirements the given layers check automatically: ``website`` (DAST, probes, the site's
    JavaScript; each title check only from its profile tier up; HSTS only on an https target, when
    ``https`` is known) and ``code`` (source-code SAST and the code tools)."""
    layers = set(layers)
    reach = PROFILE_TIER.get(str(profile or "standard"), 1)
    out: set[str] = set()
    if "website" in layers:
        for _pattern, ids, tier in TITLE_RULES:
            if TIER[tier] <= reach:
                out.update(ids)
        if https is False:
            out -= HTTPS_ONLY
        for rid in WEBSITE_RULES:
            out.update(RULES.get(rid, ()))
    if "code" in layers:
        for ids in RULES.values():
            out.update(ids)
    return out


_SEVERITIES = ("critical", "high", "medium", "low", "info")


def _worst(a: str | None, b: str) -> str:
    if a is None:
        return b
    rank = {s: i for i, s in enumerate(_SEVERITIES)}
    return a if rank.get(a, 9) <= rank.get(b, 9) else b


NOTE = ("Automated checks cover only part of ASVS: documentation, business logic, authentication and "
        "session flows need a human review. 'Checked, nothing found' is not a pass, and requirements "
        "with findings need triage (findings can be false positives).")


def coverage(findings: Iterable[Any], layers: Iterable[str], profile: str | None = "standard",
             target: str | None = None) -> dict:
    """ASVS view of one scan.

    ``layers``: the scan's parts that ran (``website``, ``code``); ``target``: the scanned URL (an
    ``http://`` target is not checked for HSTS). Returns
    ``{standard, version, layers, levels: [{level, total, checked, with_findings}], requirements:
    [{id, level, chapter, summary, status: findings|checked, findings, worst}], not_checked,
    mapped_findings, unmapped_findings, note}``."""
    layers = sorted(set(layers))
    hits: dict[str, dict] = {}
    mapped = unmapped = 0
    for f in findings:
        ids = ids_of(f)
        if not ids:
            unmapped += 1
            continue
        mapped += 1
        sev = str(_get(f, "severity") or "info").lower()
        for rid in ids:
            h = hits.setdefault(rid, {"findings": 0, "worst": None})
            h["findings"] += 1
            h["worst"] = _worst(h["worst"], sev)
    https = None if not target or "://" not in str(target) else str(target).lower().startswith("https://")
    checked = checked_requirements(layers, profile, https) | set(hits)
    rows = [{"id": rid, "level": LEVEL_OF[rid], "chapter": chapter(rid), "summary": SUMMARIES.get(rid, ""),
             "status": "findings" if rid in hits else "checked",
             "findings": hits.get(rid, {}).get("findings", 0), "worst": hits.get(rid, {}).get("worst")}
            for rid in sort_ids(r for r in checked if r in LEVEL_OF)]
    rows.sort(key=lambda r: (r["status"] != "findings", _key(r["id"])))
    levels = [{"level": lv, "total": sum(1 for x in LEVEL_OF.values() if x == lv),
               "checked": sum(1 for r in rows if r["level"] == lv),
               "with_findings": sum(1 for r in rows if r["level"] == lv and r["status"] == "findings")}
              for lv in LEVELS]
    return {"standard": STANDARD, "version": VERSION, "layers": layers, "profile": profile, "levels": levels,
            "requirements": rows, "not_checked": len(LEVEL_OF) - len(rows), "mapped_findings": mapped,
            "unmapped_findings": unmapped, "note": NOTE}


def summary(cov: Mapping[str, Any] | None) -> dict:
    """Compact view for APIs (get_scan): counts plus the ids with findings."""
    if not cov:
        return {}
    return {"version": cov.get("version"), "levels": cov.get("levels"),
            "with_findings": [r["id"] for r in cov.get("requirements") or [] if r.get("status") == "findings"],
            "checked": sum(1 for _ in cov.get("requirements") or []), "not_checked": cov.get("not_checked"),
            "unmapped_findings": cov.get("unmapped_findings")}


def _cell(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "/").replace("\n", " ")


def markdown_lines(cov: Mapping[str, Any] | None) -> list[str]:
    """``## OWASP ASVS 5.0.0 coverage`` block (empty list without coverage data)."""
    if not cov or not cov.get("levels"):
        return []
    lines = [f"## {STANDARD} {cov.get('version')} coverage", "",
             f"_{NOTE}_", "",
             "| Level | Requirements in ASVS | Checked by this scan | With findings |", "|---|---|---|---|"]
    lines += [f"| L{x['level']} | {x['total']} | {x['checked']} | {x['with_findings']} |" for x in cov["levels"]]
    lines += ["", footer(cov), ""]
    rows = cov.get("requirements") or []
    if rows:
        lines += ["| Requirement | Level | Chapter | What it asks | Result |", "|---|---|---|---|---|"]
        for r in rows:
            lines.append(f"| {r['id']} | L{r['level']} | {_cell(r['chapter'])} | {_cell(r['summary'])} | "
                         f"{result_text(r)} |")
        lines.append("")
    return lines


def footer(cov: Mapping[str, Any]) -> str:
    return (f"Not checked automatically: {cov.get('not_checked')} requirement(s). "
            f"Findings with no ASVS requirement: {cov.get('unmapped_findings', 0)}.")


def result_text(row: Mapping[str, Any]) -> str:
    if row.get("status") == "findings":
        return f"{row.get('findings')} finding(s), worst {row.get('worst')}"
    return "checked, nothing found"
