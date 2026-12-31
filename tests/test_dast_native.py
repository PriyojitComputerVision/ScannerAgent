from __future__ import annotations

from pentest_agent.tools.dast_native import execute_native_dast
from scopeguard.simulated_target import SimulatedTarget


def test_native_dast_end_to_end_against_simulated_target():
    with SimulatedTarget() as t:
        update = execute_native_dast(t.url, "standard", [t.netloc])
    assert update["phase"] == "dast_complete"
    titles = " | ".join(f["title"] for f in update["findings"])
    for expected in ("Possible SQL injection", "Open redirect", "Path traversal"):
        assert expected in titles
    # every finding must already satisfy the strict Finding schema (validated inside)
    assert all(f["severity"] in {"critical", "high", "medium", "low", "info"} for f in update["findings"])


def test_native_dast_rejects_unknown_profile():
    update = execute_native_dast("http://127.0.0.1:1", "nope", ["127.0.0.1:1"])
    assert update["phase"] == "dast_failed"


def test_native_dast_reports_unreachable_target_as_red_flag():
    update = execute_native_dast("http://127.0.0.1:9", "quick", ["127.0.0.1:9"])
    assert update["phase"] == "dast_complete"
    assert any("unreachable" in r.lower() or "no pages" in r.lower() for r in update["red_flags"])


def test_a_target_that_never_answers_is_not_hammered():
    """Nothing listens: a refused page is not retried and the later checks are skipped, so a dead
    target costs seconds, not minutes (each refused connect takes about 2 s on Windows)."""
    from scopeguard import engine

    res = engine.run_scan("http://127.0.0.1:9", ["127.0.0.1:9"], "standard", delay=0)
    assert res["requests_made"] == 1  # the start page once: refused, no retry, nothing else sent
    assert res["crawled_pages"] == []
    assert any("never answered" in r for r in res["red_flags"])
    assert any("unreachable" in r for r in res["red_flags"])


def test_an_answering_target_still_gets_every_check():
    from scopeguard import engine

    with SimulatedTarget() as t:
        res = engine.run_scan(t.url, [t.netloc], "quick", delay=0)
    assert res["crawled_pages"] and not any("never answered" in r for r in res["red_flags"])


def test_request_budget_is_the_profiles_unless_dast_max_requests_is_set(monkeypatch):
    from pentest_agent.config import settings
    from pentest_agent.tools import dast_native

    sent = []

    def fake_scan(args, **_kw):
        sent.append(args.get("max_requests"))
        return {"findings": [], "red_flags": [], "requests_made": 0, "crawled_pages": []}

    monkeypatch.setattr(dast_native, "run_sandboxed_scan", fake_scan)
    execute_native_dast("http://127.0.0.1:1", "standard", ["127.0.0.1:1"])
    monkeypatch.setattr(settings, "dast_max_requests", 6000)
    execute_native_dast("http://127.0.0.1:1", "standard", ["127.0.0.1:1"])
    assert sent == [None, 6000]  # None = the engine uses the profile's own budget (standard 500)
