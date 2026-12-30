"""Deterministic differential verification gate for active DAST findings (scopeguard/verify.py).

A fake client answers each request from its query string, so every case is a real, reproducible
server behaviour: a true positive must stay, each kind of false positive must be dropped with its
reason, and a drop must be visible (coverage note, verification counts, note-level red flag).
"""
from __future__ import annotations

import urllib.parse as up

from scopeguard import engine, flag_levels, verify
from scopeguard.engine import Response, Scanner

BASE = "https://shop.test/item"


class FakeClient:
    def __init__(self, answer):
        self.answer = answer
        self.count = 0

    def get(self, url, headers=None):
        self.count += 1
        q = dict(up.parse_qsl(up.urlparse(url).query))
        return self.answer(q.get("q", ""), headers or {})


def _html(body, headers=None):
    return Response(url=BASE, status=200, headers={"content-type": "text/html", **(headers or {})}, body=body)


def _scanner(answer) -> Scanner:
    s = Scanner("https://shop.test/", ["shop.test"])
    s.client = FakeClient(answer)
    return s


def _titles(s: Scanner) -> set[str]:
    return {f["title"] for f in s.f.all()}


# ---------------------------------------------------------------- verify.py helpers
def test_reflection_in_inert_markup_is_not_live():
    assert not verify.reflected_live("<!-- sg1\"'<zq> --><p>x</p>", "sg1\"'<zq>")
    assert not verify.reflected_live("<textarea>sg1\"'<zq></textarea>", "sg1\"'<zq>")
    assert verify.reflected_live("<!-- sg1 --><p>sg1</p>", "sg1")  # one live copy is enough


def test_unknown_reason_is_refused():
    v = verify.Verification()
    try:
        v.decide("x", BASE, "q", "made_up")
    except ValueError:
        return
    raise AssertionError("an unknown reason must raise")


def test_counts_and_red_flags_are_notes():
    v = verify.Verification()
    assert v.decide("XSS", BASE, "q", None)
    assert not v.decide("SSTI", BASE, "q", "control_matched")
    d = v.as_dict()
    assert (d["checked"], d["confirmed"], d["dropped"]) == (2, 1, 1)
    assert d["reasons"] == {"control_matched": 1}
    flag = v.red_flags()[0]
    assert flag.startswith("Finding not confirmed:") and flag_levels.level(flag) == flag_levels.NOTE


# ---------------------------------------------------------------- engine checks
def test_real_reflected_xss_is_confirmed():
    s = _scanner(lambda q, h: _html(f"<p>Results for {q}</p>"))
    s._xss_checks(BASE, {"q": "a"}, "q", "q", "sgabc\"'<zq>")
    assert "Reflected input without output encoding (possible XSS)" in _titles(s)
    assert s.verification.confirmed >= 1


def test_xss_reflected_only_in_a_comment_is_dropped():
    s = _scanner(lambda q, h: _html(f"<!-- search: {q} --><p>ok</p>"))
    s._xss_checks(BASE, {"q": "a"}, "q", "q", "sgabc\"'<zq>")
    assert "Reflected input without output encoding (possible XSS)" not in _titles(s)
    assert s.verification.as_dict()["reasons"].get("inert_context") == 1


def test_xss_that_does_not_reproduce_is_dropped():
    seen = []

    def answer(q, h):  # reflects only the first request (a cached or one-off page)
        seen.append(q)
        return _html(f"<p>{q}</p>" if len(seen) == 1 else "<p>nothing</p>")

    s = _scanner(answer)
    s._xss_checks(BASE, {"q": "a"}, "q", "q", "sgabc\"'<zq>")
    assert "Reflected input without output encoding (possible XSS)" not in _titles(s)
    assert s.verification.as_dict()["reasons"].get("not_reproduced", 0) >= 1


def test_static_49_on_the_page_is_not_ssti():
    s = _scanner(lambda q, h: _html("<p>price sg49sg</p>"))  # the page always shows it
    s._ssti_crlf_checks(BASE, {"q": "a"}, "q")
    assert "Server-side template injection" not in _titles(s)
    assert s.verification.as_dict()["reasons"].get("control_matched") == 1


def test_real_ssti_computes_the_second_product():
    def answer(q, h):
        return _html(q.replace("{{7*7}}", "49").replace("{{7*191}}", "1337"))
    s = _scanner(answer)
    s._ssti_crlf_checks(BASE, {"q": "a"}, "q")
    assert "Server-side template injection" in _titles(s)


def test_header_the_server_always_sends_is_not_crlf():
    s = _scanner(lambda q, h: _html("ok", {engine.CRLF_HEADER: "x"}))
    s._ssti_crlf_checks(BASE, {"q": "a"}, "q")
    assert "CRLF injection (response header injection)" not in _titles(s)


def test_passwd_shown_for_every_value_is_not_traversal():
    s = _scanner(lambda q, h: Response(url=BASE, status=200, headers={}, body="root:x:0:0:root:/root"))
    s._redirect_traversal_checks(BASE, {"file": "a.txt"}, "file", "file")
    assert "Path traversal (local file disclosure)" not in _titles(s)
    assert s.verification.as_dict()["reasons"].get("control_matched", 0) >= 1


def test_error_page_for_every_value_is_not_sqli():
    calls = []

    def answer(q, h):  # first request clean, then the site errors for everything (flaky backend)
        calls.append(q)
        err = "You have an error in your SQL syntax" if len(calls) > 1 else "ok"
        return _html(err)

    s = _scanner(answer)
    s._sqli_checks(BASE, {"q": "1"}, "q", 0)
    assert "Possible SQL injection (database error on quote)" not in _titles(s)


def test_real_error_based_sqli_is_confirmed():
    def answer(q, h):
        return _html("You have an error in your SQL syntax" if "'" in q else "Product 1")
    s = _scanner(answer)
    s._sqli_checks(BASE, {"q": "1"}, "q", 0)
    assert "Possible SQL injection (database error on quote)" in _titles(s)


def test_drops_reach_coverage_and_red_flags():
    s = _scanner(lambda q, h: _html(f"<!-- {q} -->"))
    s._xss_checks(BASE, {"q": "a"}, "q", "q", "sgabc\"'<zq>")
    notes = s.coverage["Cross-site scripting (reflected)"]["notes"]
    assert any(n.startswith("dropped after verification") for n in notes)
    assert s.verification.red_flags() == [verify.not_confirmed(
        "Cross-site scripting (reflected)", BASE, "q", "inert_context")]
