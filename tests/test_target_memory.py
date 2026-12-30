"""Memory per target (pentest_agent/target_memory.py): kept per account and site, compared with the next
scan (new / still open / not seen, never "fixed"), and the pages it remembers seed recon after the site's
own pages, within the scope check and the page budget."""
from __future__ import annotations

import json

from pentest_agent import target_memory as tm
from pentest_agent.schemas import Finding
from pentest_agent.tools import recon
from tests.test_js_paths import site  # noqa: F401 - the local test site fixture


def _state(url="https://www.shop.test/app", sub="user:alice", pages=()):
    return {"target": {"url": url}, "principal": {"sub": sub}, "crawled_pages": list(pages)}


def _report(sid, findings, profile="standard", scope="website"):
    return json.dumps({"session_id": sid, "started_at": "2026-12-30T10:00:00+00:00",
                       "finished_at": "2026-12-30T10:05:00+00:00", "profile": profile,
                       "scan_scope": scope, "findings": findings})


def _f(title, url, severity="medium"):
    return {"title": title, "severity": severity, "affected_url": url}


def test_site_key_folds_www_and_ignores_path():
    assert tm.site_of(_state("https://www.shop.test/app?x=1")) == "https://shop.test"
    assert tm.site_of(_state("http://shop.test:8080/")) == "http://shop.test:8080"
    assert tm.site_of({"target": {}, "code_source": {"git_url": "https://github.com/o/r.git"}}) == \
        "git:https://github.com/o/r.git"
    assert tm.site_of({"target": {}}) is None  # an upload: nothing stable to key on


def test_first_scan_has_no_history_then_the_next_compares():
    state = _state(pages=["https://shop.test/", "https://shop.test/cart?token=abc"])
    assert tm.history_for(state, [], profile="standard", scope="website") == {}
    tm.remember_scan(state, _report("s1", [_f("Missing CSP header", "https://shop.test/?q=1"),
                                           _f("Reflected XSS", "https://shop.test/search", "high")]))
    now = [Finding(source="dast_native", category="Other", severity="medium", title="Missing CSP header",
                   description="d", affected_url="https://shop.test/?q=2"),
           Finding(source="dast_native", category="Other", severity="low", title="Server banner",
                   description="d", affected_url="https://shop.test/")]
    h = tm.history_for(state, now, profile="standard", scope="website")
    assert h["counts"] == {"new": 1, "still_open": 1, "not_seen": 1}
    assert [i["title"] for i in h["not_seen"]] == ["Reflected XSS"]
    assert h["comparable"] is True and "not mean fixed" in h["note"]
    assert h["previous"]["session_id"] == "s1" and h["scans_remembered"] == 1


def test_different_profile_is_flagged_not_comparable():
    state = _state()
    tm.remember_scan(state, _report("s1", [], profile="quick"))
    h = tm.history_for(state, [], profile="standard", scope="website")
    assert h["comparable"] is False and "profile quick then, standard now" in h["why_not_comparable"]


def test_memory_is_per_account():
    tm.remember_scan(_state(sub="user:alice"), _report("s1", [_f("A", "https://shop.test/")]))
    assert tm.history_for(_state(sub="user:bob"), [], profile="standard", scope="website") == {}
    assert tm.history_for(_state(sub="user:alice"), [], profile="standard", scope="website")


def test_only_titles_severities_and_query_free_urls_are_kept():
    state = _state(pages=["https://shop.test/cart?token=abc", "https://shop.test/a/../b"])
    path = tm.remember_scan(state, _report("s1", [
        {**_f("A", "https://shop.test/x?session=secret#frag"), "evidence": "secret-value", "description": "d"}]))
    text = path.read_text(encoding="utf-8")
    assert "secret" not in text and "evidence" not in text and "token=abc" not in text
    scan = json.loads(text)["scans"][0]
    assert scan["findings"] == [{"title": "A", "severity": "medium", "url": "https://shop.test/x"}]
    assert scan["pages"] == ["/cart"]  # ".." paths are never remembered


def test_keeps_only_the_newest_scans(monkeypatch):
    monkeypatch.setattr(tm.settings, "target_memory_keep_scans", 2)
    state = _state()
    for i in range(4):
        tm.remember_scan(state, _report(f"s{i}", []))
    assert [s["session_id"] for s in tm.load(tm.owner_of(state), tm.site_of(state))] == ["s2", "s3"]


def test_a_hand_edited_file_cannot_seed_another_site_or_inject_markup():
    state = _state()
    path = tm.remember_scan(state, _report("s1", []))
    data = json.loads(path.read_text(encoding="utf-8"))
    data["scans"][0]["pages"] = ["//evil.test/x", "https://evil.test/", "/ok", "/../etc/passwd"]
    data["scans"][0]["findings"] = [{"title": "<script>x</script>", "severity": "high", "url": "javascript:x"}]
    path.write_text(json.dumps(data), encoding="utf-8")
    assert tm.seed_urls(tm.owner_of(state), tm.site_of(state)) == ["https://shop.test/ok"]
    h = tm.history_for(state, [], profile="standard", scope="website")
    assert h["not_seen"] == [{"title": "script x /script", "severity": "high", "url": ""}]


def test_memory_off_keeps_nothing(monkeypatch):
    monkeypatch.setattr(tm.settings, "target_memory_enabled", False)
    assert tm.remember_scan(_state(), _report("s1", [])) is None
    assert tm.seed_urls("user:alice", "https://shop.test") == []


def test_remembered_pages_are_crawled_after_the_sites_own(site, monkeypatch):  # noqa: F811
    url, host, hits = site
    monkeypatch.setattr(recon.settings, "max_crawl_pages", 60)
    seeds = [f"http://{host}/old-page.html", f"http://{host}/help.html", "http://other.test/x"]
    update = recon.recon_and_crawl.invoke({"target_url": url, "allowed_domains": [host],
                                           "seed_urls": seeds}).update
    assert "/old-page.html" in hits                       # a remembered page is visited
    assert hits.index("/old-page.html") > hits.index("/help.html")  # after the site's own pages
    assert sum(h.count("other.test") for h in hits) == 0   # never out of scope
    assert update["memory_seeds"] == {"queued": 1, "crawled": 0}  # /help.html was already found; old page 404s
