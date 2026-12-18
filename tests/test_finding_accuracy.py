"""Findings state only what was observed: upload forms (accept), HTTP methods (WSTG-CONF-06), endpoints."""
from __future__ import annotations

import httpx
import pytest

from pentest_agent.tools import probe_runner
from scopeguard import engine, httpmethods


def _scanner() -> engine.Scanner:
    return engine.Scanner("https://app.example.test/", ["app.example.test"], "quick", None, 0)


def _page(url: str, status: int, html: str) -> engine.Page:
    p = engine._PageParser()
    p.feed(html)
    page = engine.Page(url=url, resp=engine.Response(url=url, status=status, body=html,
                                                     headers={"content-type": "text/html"}))
    for form in p.forms:
        form["action_abs"] = engine._norm(engine.up.urljoin(url, form["action"] or url))
    page.forms = p.forms
    return page


def _upload_findings(scanner: engine.Scanner) -> list[dict]:
    return [f for f in scanner.f.all() if f["title"] == "File upload detected"]


# ---- F-99: upload forms ------------------------------------------------------------------------

def test_parser_keeps_the_accept_attribute_and_tells_missing_from_empty():
    p = engine._PageParser()
    p.feed('<form><input type="file" name="a" accept="image/png"><input type="file" name="b">'
           '<input type="file" name="c" accept=""></form>')
    accepts = [i["accept"] for i in p.forms[0]["inputs"]]
    assert accepts == ["image/png", None, ""]


def test_observed_form_reports_its_real_accept_value():
    s = _scanner()
    s.pages = [_page("https://app.example.test/up", 200,
                     '<form action="/up" method="post"><input type="file" name="doc" accept=".pdf,.png"></form>')]
    s.upload_tests(enable_active=False)
    (f,) = _upload_findings(s)
    assert f["evidence"] == "field=doc; accept=.pdf,.png"
    assert f["description"].count(".pdf,.png") == 1 and f["confidence"] == "high"


def test_missing_accept_is_reported_as_missing_never_as_a_wildcard():
    s = _scanner()
    s.pages = [_page("https://app.example.test/up", 200,
                     '<form action="/up" method="post"><input type="file" name="doc"></form>')]
    s.upload_tests(enable_active=False)
    (f,) = _upload_findings(s)
    assert f["evidence"].count("accept=*") == 0
    assert f["evidence"] == "field=doc; accept attribute not set"


@pytest.mark.parametrize("status", [401, 403, 404, 500])
def test_form_on_an_error_page_is_not_observed_and_not_probed(status, monkeypatch):
    s = _scanner()
    s.pages = [_page("https://app.example.test/admin/upload", status,
                     '<form action="/admin/upload" method="post"><input type="file" name="f"></form>')]
    probed = []
    monkeypatch.setattr(s, "_upload_probes", lambda *a: probed.append(a) or ([], []))
    s.upload_tests(enable_active=True)
    (f,) = _upload_findings(s)
    assert f["evidence"] == f"field=f; form not observed (HTTP {status})"
    assert f["evidence"].count("accept=") == 0 and f["confidence"] == "low"
    assert probed == []


# ---- WSTG-CONF-06: HTTP methods ----------------------------------------------------------------

@pytest.mark.parametrize("allow, risky", [
    ("GET", []),
    ("GET, HEAD, OPTIONS", []),
    ("GET,POST", []),
    ("GET, PUT, DELETE", ["PUT", "DELETE"]),
    ("OPTIONS, TRACE", ["TRACE"]),
    ("get, propfind", ["PROPFIND"]),
    ("X-DELETE-ME, GETPATCH", []),  # whole names only, never a substring
])
def test_risky_methods(allow, risky):
    assert httpmethods.risky_methods(allow) == risky


def test_single_method_allow_header_is_not_a_finding():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Allow": "GET"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert probe_runner.analyze_http_methods(client.options("https://app.example.test/"),
                                                 "https://app.example.test/") == []


def test_risky_methods_are_a_finding():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Allow": "GET, HEAD, PUT, DELETE"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        (f,) = probe_runner.analyze_http_methods(client.options("https://app.example.test/x"),
                                                 "https://app.example.test/x")
    assert f.title == "Risky HTTP methods advertised"
    assert f.description.count("PUT, DELETE") == 1 and f.evidence == "Allow: GET, HEAD, PUT, DELETE"


# ---- F-98: endpoints from JavaScript -----------------------------------------------------------

@pytest.mark.parametrize("raw, expected", [
    ("/api/clicks", "/api/clicks"),
    ("/api/clicks?${query}", "/api/clicks"),
    ("/api/items?id=${id}&page=2", "/api/items"),
    ("/api/users/${id}", None),
    ("/api/users/{{ user.id }}/posts", None),
    ("/api/users/{id}", None),
    ("/api/x?<%= q %>", "/api/x"),
    ("/api/search?", "/api/search"),
    ("https://app.example.test/api/v1/orders?limit=10", "https://app.example.test/api/v1/orders?limit=10"),
])
def test_endpoint_literal(raw, expected):
    assert engine.endpoint_literal(raw) == expected


def test_template_placeholders_never_reach_the_endpoint_list():
    code = ('fetch(`/api/clicks?${query}`); fetch(`/api/users/${id}`); fetch("/api/health");'
            "axios.get('/api/items?id={{id}}')")
    found = set()
    for m in engine.ENDPOINT_RX.finditer(code):
        literal = engine.endpoint_literal(m.group(1))
        if literal is not None:
            found.add(literal)
    assert found == {"/api/clicks", "/api/health", "/api/items"}
    assert all(x.count("${") == 0 and x.count("{{") == 0 for x in found)
