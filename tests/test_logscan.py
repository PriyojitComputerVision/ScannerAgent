"""Deterministic console-log / code logging analysis (scopeguard/logscan.py)."""
from __future__ import annotations

from scopeguard import logscan


def _titles(findings):
    return {f["title"] for f in findings}


def test_jwt_in_console_is_a_high_finding_without_the_value():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.s1gnatureVALUE_abcdef"
    out = logscan.console_log_findings([f"user session {jwt}"], url="https://x.test/")
    assert any(f["severity"] == "high" for f in out)
    assert all(jwt not in f["evidence"] for f in out)  # never leaks the token value
    assert "<redacted>" in out[0]["evidence"]


def test_credential_value_logged():
    out = logscan.console_log_findings(['password="hunter2longvalue"'])
    assert "Credential value logged to the browser console" in _titles(out)
    assert "hunter2longvalue" not in out[0]["evidence"]


def test_stack_trace_and_internal_path():
    out = logscan.console_log_findings([
        "Traceback (most recent call last): File /home/app/server/main.py line 42"])
    assert "Stack trace or internal path exposed in the browser console" in _titles(out)


def test_plain_log_lines_are_not_findings():
    assert logscan.console_log_findings(["page loaded", "clicked button", "token_type is a label"]) == []


def test_each_signal_reported_once_across_lines():
    out = logscan.console_log_findings(["AKIA" + "ABCDEFGHIJKLMNOP", "AKIA" + "ABCDEFGHIJKLMNOP"])
    assert sum(f["rule_id"] == "AWS_ACCESS_KEY" for f in out if f.get("rule_id")) == 1


def test_code_logging_a_token_is_a_medium_finding():
    out = logscan.code_console_findings("function f(){ console.log('auth', accessToken); }", where="app.js")
    assert "Code logs a credential or token to the console" in _titles(out)
    assert out[0]["severity"] == "medium" and "accessToken" in out[0]["description"]


SENSITIVE = ['console.log("login", password)', "console.log(`token: ${accessToken}`)",
             "console.debug(user.apiKey)", 'console.info("hdr", req.headers.authorization)',
             "console.log({jwt})", "console.log(sessionId)", 'console.log("x", creds.client_secret)']
# False positives found by the sweep over real code (Playwright's Node bundles) and their kin.
NOT_SENSITIVE = ["console.error(`Session closed`)", "console.dir(token)", 'console.log("enter your password")',
                 "// console.log(password)", "/* console.log(apiKey) */", "console.log(tokenizer.next())",
                 'console.log("apiKey missing")', "console.warn(session.id)",
                 "console.error(`Error: session ${name} not found`)"]


def test_every_sensitive_identifier_is_caught():
    for code in SENSITIVE:
        out = logscan.code_console_findings(code, where="a.js")
        assert out and out[0]["severity"] == "medium", code


def test_words_in_messages_lexer_tokens_and_comments_are_not_credentials():
    for code in NOT_SENSITIVE:
        out = logscan.code_console_findings(code, where="a.js")
        assert all(f["severity"] != "medium" for f in out), code


def test_type_declaration_files_are_skipped():
    assert logscan.code_console_findings("/** console.log(x) */ declare const a: string;", "types.d.ts") == []


def test_plain_debug_logging_is_info():
    out = logscan.code_console_findings("console.log('rendered', count);", where="app.js")
    assert out and out[0]["severity"] == "info"


def test_code_without_console_calls_has_no_finding():
    assert logscan.code_console_findings("const x = add(1, 2);", where="a.js") == []


def test_findings_have_engine_shape():
    out = logscan.console_log_findings(["authorization: Bearer abcdef0123456789"])
    f = out[0]
    assert set(f) >= {"source", "category", "severity", "title", "description", "url",
                      "evidence", "cwe", "confidence", "recommendation"}
    assert f["source"] == "log_analysis"


def test_template_literal_regex_has_no_exponential_backtracking():
    """CodeQL py/redos: a run of "${}" once had two parses per "$" (interpolation or plain text)."""
    import time

    from scopeguard import logscan
    start = time.perf_counter()
    assert logscan._STRING_RE.search("`" + "${}" * 50 + "x") is None  # unterminated: must fail fast
    assert logscan._STRING_RE.search("`" + "${}" * 5000 + "`")
    assert time.perf_counter() - start < 1.0
    assert logscan._STRING_RE.fullmatch("`a ${b} $c ${d.e}`")
    assert logscan._STRING_RE.fullmatch("`unclosed ${x`")  # a "$" without its "}" is plain text
