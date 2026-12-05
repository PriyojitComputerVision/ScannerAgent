"""A site behind a bot-protection challenge (Vercel Security Checkpoint, Cloudflare managed challenge)
is reported as such: the challenge page is not crawled as the app, gives no findings, and a red flag
(error level) says why and how the owner can let the scanner in. Nothing tries to get around it.
Local server only."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from pentest_agent.tools import polite_fetch, recon
from scopeguard import challenge, engine, flag_levels, k8s

CHECKPOINT = ('<html><head><title>Vercel Security Checkpoint</title></head><body>'
              '<a href="https://vercel.link/security-checkpoint">Learn more</a></body></html>')


@pytest.mark.parametrize("status, headers, body, expected", [
    (403, {"X-Vercel-Mitigated": "challenge"}, "", challenge.VERCEL),
    (403, {"cf-mitigated": "challenge"}, "", challenge.CLOUDFLARE),
    (403, {"content-type": "text/html"}, CHECKPOINT, challenge.VERCEL),
    (503, {}, '<script src="/cdn-cgi/challenge-platform/h/b/orchestrate/jsch/v1"></script>', challenge.CLOUDFLARE),
    (200, {}, CHECKPOINT, None),                     # a page that only links to the docs is not a challenge
    (403, {"x-vercel-mitigated": "none"}, "", None),
    (404, {}, "not found", None),
])
def test_detector(status, headers, body, expected):
    assert challenge.bot_challenge(status, headers, body) == expected


def test_red_flag_is_an_error_and_says_how_to_let_the_scanner_in():
    text = challenge.red_flag(challenge.VERCEL, 1, 1)
    assert flag_levels.level(text) == flag_levels.ERROR
    assert "Vercel Security Checkpoint" in text and "Attack Challenge Mode" in text
    assert "does not try to get around it" in text


@pytest.fixture
def checkpoint_site():
    hits: list[str] = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def do_GET(self):
            hits.append(self.path)
            body = CHECKPOINT.encode()
            self.send_response(403)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Vercel-Mitigated", "challenge")
            self.send_header("Retry-After", "30")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{server.server_address[1]}"
    yield f"http://{host}/", host, hits
    server.shutdown()


def test_recon_reports_the_challenge_instead_of_findings_from_it(checkpoint_site, monkeypatch):
    url, host, _hits = checkpoint_site
    monkeypatch.setattr(polite_fetch, "default_width", lambda: 1)
    update = recon.recon_and_crawl.invoke({"target_url": url, "allowed_domains": [host]}).update
    assert not [f for f in update["findings"] if f["affected_url"] == url]  # no header findings from it
    # a challenged security.txt request proves nothing: no "No security.txt" claim
    assert not [f for f in update["findings"] if f["title"] == "No security.txt"]
    flags = [f for f in update.get("red_flags", []) if "bot-protection challenge" in f]
    assert len(flags) == 1 and "Vercel Security Checkpoint" in flags[0]
    assert flag_levels.level(flags[0]) == flag_levels.ERROR


def test_dast_skips_its_checks_when_every_page_is_the_challenge(checkpoint_site):
    url, host, hits = checkpoint_site
    result = engine.Scanner(url, [host], "standard", None, 0, None, None).run()
    assert result["crawled_pages"] == [] and result["findings"] == []
    assert any("bot-protection challenge" in f for f in result["red_flags"])
    assert any("DAST checks were skipped" in f for f in result["red_flags"])
    assert len(hits) <= 3  # the crawl only: no attack requests against the challenge


def test_sandbox_modules_include_the_detector():
    assert "challenge" in k8s.ANALYZER_MODULES
