"""A client-side secret is reported once and only when it looks like one: an event table entry such as
access_token: "access_token" (Supabase realtime) is a name, not a secret; the DAST engine's JS check and
the sandbox check name the same rule on the same line, which dedupe merges into one finding."""
from __future__ import annotations

from pathlib import Path

import pytest

from pentest_agent.dedupe import dedupe_findings, issue_key
from pentest_agent.schemas import Finding, OwaspCategory, Severity
from scopeguard import engine

RULE = next(rx for rid, rx, *_ in engine.JS_RULES if rid == "HARDCODED_SECRET")


@pytest.mark.parametrize("line", [
    'z={close:"phx_close",error:"phx_error",access_token:"access_token"}',
    'token_endpoint_auth_method:"client_secret_basic",client_secret:"client_secret_basic"',
    "apiKey: 'api-key-header-name'",
])
def test_plain_lower_case_names_are_not_secrets(line):
    assert not RULE.search(line)


@pytest.mark.parametrize("line", [
    'var API_KEY = "sk_live_' + 'FAKEFAKEFAKEFAKE1234";',  # the simulated target's planted key
    'apiKey: "AIza' + 'SyD-abcdefghijklmnop"',
    'api_key="ABCDEFGHIJKLMNOP"',
    'secret_key="abcdefghijklmn0p"',
])
def test_real_looking_values_are_still_reported(line):
    assert RULE.search(line)


def test_one_rule_is_one_issue_whatever_the_wording():
    assert issue_key("HARDCODED_SECRET: Possible hardcoded secret/token.") == \
        issue_key("HARDCODED_SECRET: potentially unsafe JavaScript pattern") == "rule:HARDCODED_SECRET"
    assert issue_key("Missing Content-Security-Policy header") == "missing-header:content-security-policy"


def test_engine_and_sandbox_check_findings_on_one_line_merge():
    url = "https://app.example.test/_next/static/chunks/a.js#L6"

    def finding(source, title, severity):
        return Finding(source=source, category=OwaspCategory.A02_CRYPTO_FAILURES, severity=severity, title=title,
                       description="Possible hardcoded secret/token.", affected_url=url)

    out = dedupe_findings([finding("sandbox_site", "HARDCODED_SECRET: Possible hardcoded secret/token.", Severity.HIGH),
                           finding("python_sast", "HARDCODED_SECRET: potentially unsafe JavaScript pattern",
                                   Severity.HIGH)])
    assert len(out) == 1 and "Also reported by" in out[0].description


def test_engine_js_findings_carry_the_line_anchor():
    src = Path(engine.__file__).read_text(encoding="utf-8")
    # the script's URL without the " (inline)" label, then the line anchor (Scanner._sast_code)
    assert 'self._sast_code(url.split(" ")[0], code)' in src
    assert 'url=f"{url}#L{n}"' in src


def test_console_mirrors_the_rule_key():
    app = (Path(__file__).parents[1] / "src" / "pentest_agent" / "webui" / "app.js").read_text(encoding="utf-8")
    assert "return `rule:${rule[1]}`;" in app
