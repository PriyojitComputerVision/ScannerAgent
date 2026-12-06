"""Pages named only inside the site's own JavaScript are crawled too (scopeguard.jspaths + recon).
Local server only; scripts are read, never executed, and never counted as pages."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from pentest_agent.tools import polite_fetch, recon
from scopeguard import jspaths

PAGES = {
    "/": ("text/html", ('<html><body><script src="/js/zoom.js"></script>'
                        '<script type="module" src="/js/pages/index.js"></script>'
                        '<script>window.next = "/help.html";</script></body></html>')),
    "/js/zoom.js": ("application/javascript", "document.body.style.zoom = 1;"),
    "/js/pages/index.js": ("application/javascript",
                           ('import { api } from "../api.js";\n'
                            'const me = await api("/auth/me");\n'
                            'location.replace(me ? "/dashboard.html" : "/login.html");\n'
                            'const cdn = "//cdn.other.test/x.js"; const img = "/img/logo.png";\n'
                            'const away = "https://other.test/steal.html";\n')),
    "/js/api.js": ("application/javascript", 'export const api = (p) => fetch(p); const pend = "/pending.html";'),
    "/auth/me": ("application/json", '{"user": null}'),
    "/dashboard.html": ("text/html", "<html><body>dash</body></html>"),
    "/login.html": ("text/html", "<html><body><form><input type=password></form></body></html>"),
    "/pending.html": ("text/html", "<html><body>pending</body></html>"),
    "/help.html": ("text/html", "<html><body>help</body></html>"),
}


@pytest.fixture
def site():
    hits: list[str] = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def do_GET(self):
            hits.append(self.path)
            ctype, body = PAGES.get(self.path, ("text/plain", "not found"))
            raw = body.encode()
            self.send_response(200 if self.path in PAGES else 404)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{server.server_address[1]}"
    yield f"http://{host}/", host, hits
    server.shutdown()


def test_extract_reads_imports_and_path_literals_only():
    found = jspaths.extract(PAGES["/js/pages/index.js"][1], "https://a.test/js/pages/index.js")
    assert found["scripts"] == ["https://a.test/js/api.js"]
    assert found["pages"] == ["https://a.test/auth/me", "https://a.test/dashboard.html", "https://a.test/login.html"]
    assert jspaths.extract('re = /a\\/b/g; s = "//cdn.x/y.js"; t = "/a b"', "https://a.test/m.js") == {
        "scripts": [], "pages": []}


def test_pages_named_only_in_scripts_are_crawled(site, monkeypatch):
    url, host, hits = site
    monkeypatch.setattr(polite_fetch, "default_width", lambda: 2)
    monkeypatch.setattr(recon.settings, "max_crawl_pages", 60)
    update = recon.recon_and_crawl.invoke({"target_url": url, "allowed_domains": [host]}).update
    paths = {p.split(host, 1)[1] for p in update["crawled_pages"]}
    assert {"/", "/dashboard.html", "/login.html", "/pending.html", "/help.html", "/auth/me"} <= paths
    assert not any(p.endswith(".js") for p in paths)          # scripts are read, not counted as pages
    assert update["login_form_detected"] is True              # found on a page only a script named
    js = update["js_discovery"]
    assert {u.split(host, 1)[1] for u in js["scripts_read"]} == {"/js/zoom.js", "/js/pages/index.js", "/js/api.js"}
    assert "/img/logo.png" not in hits                         # files are never requested
    assert sum(h.count("other.test") for h in hits) == 0
    assert hits.count("/js/api.js") == 1 and hits.count("/dashboard.html") == 1


def test_script_reading_stays_within_the_page_budget(site, monkeypatch):
    url, host, _hits = site
    monkeypatch.setattr(recon.settings, "max_crawl_pages", 2)
    update = recon.recon_and_crawl.invoke({"target_url": url, "allowed_domains": [host]}).update
    assert len(update["crawled_pages"]) <= 2


def test_pages_crawled_counts_only_real_pages(site, monkeypatch):
    """A path a script names that answers 404 (or a redirect, or a challenge) costs a request of the
    MAX_CRAWL_PAGES budget but is not a page: the scan shows the pages really crawled, never the cap."""
    url, host, hits = site
    monkeypatch.setitem(PAGES, "/js/zoom.js", ("application/javascript", 'go("/gone.html"); go("/also-gone.html");'))
    monkeypatch.setattr(recon.settings, "max_crawl_pages", 60)
    update = recon.recon_and_crawl.invoke({"target_url": url, "allowed_domains": [host]}).update
    paths = {p.split(host, 1)[1] for p in update["crawled_pages"]}
    assert "/gone.html" in hits and "/also-gone.html" in hits      # requested (named by a script)
    assert "/gone.html" not in paths and "/also-gone.html" not in paths
    assert len(update["crawled_pages"]) == len(paths) == 6         # /, help, auth/me, dashboard, login, pending
