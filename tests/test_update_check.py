"""The once-a-day "new version available" check (scopeguard/update_check.py): no real request to PyPI."""
from __future__ import annotations

import json
import threading

import pytest

from scopeguard import update_check as uc

DAY = uc.INTERVAL_SECONDS
PYTHONS = ["3.12", "3.13", "3.14"]


def _fetcher(calls: list, latest="0.3.29", pythons=PYTHONS):
    def fetch():
        calls.append(1)
        return {"latest": latest, "pythons": list(pythons)}
    return fetch


def _failing(calls: list):
    def fetch():
        calls.append(1)
        raise OSError("offline")
    return fetch


def test_a_newer_release_gives_a_notice_with_the_python_versions(tmp_path):
    info = uc.check(now=10 * DAY, fetcher=_fetcher([]), path=tmp_path / "c.json", current="0.3.28")
    assert info["newer"] and info["latest"] == "0.3.29"
    text = uc.notice(info, python=(3, 13))
    assert "A new version of ScopeGuard Scanner is available: 0.3.29 (you have 0.3.28)." in text
    assert "It runs on Python 3.12, 3.13 and 3.14." in text
    assert text.endswith("Update with: pip install -U pentest-agent")
    assert "not one of them" not in text


def test_the_notice_warns_when_the_python_in_use_is_not_supported_by_the_new_release(tmp_path):
    info = uc.check(now=10 * DAY, fetcher=_fetcher([], pythons=["3.13", "3.14"]), path=tmp_path / "c.json",
                    current="0.3.28")
    assert "Your Python 3.12 is not one of them" in uc.notice(info, python=(3, 12))


@pytest.mark.parametrize("latest", ["0.3.28", "0.3.27"])
def test_no_notice_when_up_to_date_or_ahead(tmp_path, latest):
    info = uc.check(now=10 * DAY, fetcher=_fetcher([], latest=latest), path=tmp_path / "c.json", current="0.3.28")
    assert not info["newer"] and uc.notice(info) == ""


def test_versions_compare_as_numbers_not_text(tmp_path):
    info = uc.check(now=10 * DAY, fetcher=_fetcher([], latest="0.3.100"), path=tmp_path / "c.json", current="0.3.28")
    assert info["newer"]


def test_at_most_one_request_a_day_the_answer_is_cached(tmp_path):
    calls: list = []
    path = tmp_path / "c.json"
    uc.check(now=10 * DAY, fetcher=_fetcher(calls), path=path, current="0.3.28")
    again = uc.check(now=10 * DAY + DAY - 1, fetcher=_fetcher(calls), path=path, current="0.3.28")
    assert len(calls) == 1 and again["newer"]
    uc.check(now=11 * DAY, fetcher=_fetcher(calls), path=path, current="0.3.28")
    assert len(calls) == 2


def test_offline_means_no_notice_and_no_error(tmp_path):
    calls: list = []
    info = uc.check(now=10 * DAY, fetcher=_failing(calls), path=tmp_path / "c.json", current="0.3.28")
    assert info["latest"] is None and not info["newer"] and info["error"] == "OSError"
    assert uc.notice(info) == ""
    uc.check(now=10 * DAY + 60, fetcher=_failing(calls), path=tmp_path / "c.json", current="0.3.28")
    assert len(calls) == 1  # a failed request is not retried on every start


def test_blocked_after_one_answer_keeps_the_last_answer_with_its_date(tmp_path):
    path = tmp_path / "c.json"
    uc.check(now=10 * DAY, fetcher=_fetcher([]), path=path, current="0.3.28")
    info = uc.check(now=12 * DAY, fetcher=_failing([]), path=path, current="0.3.28")
    assert info["newer"] and info["latest"] == "0.3.29" and info["as_of"] == "1970-01-11"
    assert ", as of 1970-01-11." in uc.notice(info)


def test_a_broken_or_foreign_cache_file_is_ignored(tmp_path):
    path = tmp_path / "c.json"
    path.write_text('{"latest": "<script>", "checked_at": 0}', encoding="utf-8")
    assert uc.cached(path=path, current="0.3.28")["latest"] is None
    path.write_text("not json", encoding="utf-8")
    assert uc.cached(path=path, current="0.3.28")["newer"] is False


def test_cached_never_sends_a_request(tmp_path, monkeypatch):
    monkeypatch.setattr(uc, "fetch", lambda *a, **k: pytest.fail("no request from cached()"))
    path = tmp_path / "c.json"
    path.write_text(json.dumps({"checked_at": 1, "answered_at": 1, "latest": "9.0.0", "pythons": PYTHONS}),
                    encoding="utf-8")
    assert uc.cached(path=path, current="0.3.28")["newer"]


@pytest.mark.parametrize(("env", "setting", "why"), [
    ({}, "false", "UPDATE_CHECK is off"),
    ({}, "0", "UPDATE_CHECK is off"),
    ({"CI": "true"}, "true", "CI"),
    ({"SCOPEGUARD_IN_DOCKER": "1"}, "true", "Docker image"),
])
def test_it_is_off_by_setting_in_ci_and_in_docker(monkeypatch, env, setting, why):
    for name in ("CI", "SCOPEGUARD_IN_DOCKER"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert uc.disabled_reason(setting).startswith(why)
    assert uc.start(setting=setting) is None


def _on(monkeypatch):
    for name in ("CI", "SCOPEGUARD_IN_DOCKER"):
        monkeypatch.delenv(name, raising=False)


NEWER = {"newer": True, "latest": "0.3.29", "current": "0.3.28", "pythons": PYTHONS, "as_of": ""}


def test_start_shows_the_cached_answer_at_once_without_a_request(monkeypatch):
    _on(monkeypatch)
    monkeypatch.setattr(uc, "cached", lambda: dict(NEWER))
    monkeypatch.setattr(uc, "check", lambda: dict(NEWER))  # fresh cache: same answer, printed once
    lines: list[str] = []
    thread = uc.start(print_to=lines.append, setting="true", style="line")
    assert len(lines) == 1  # before the thread had any chance: a short CLI command still shows it
    assert isinstance(thread, threading.Thread) and thread.daemon
    thread.join(5)
    assert len(lines) == 1 and lines[0].count("0.3.29") == 1


def test_start_prints_a_release_found_by_the_background_request(monkeypatch):
    _on(monkeypatch)
    monkeypatch.setattr(uc, "cached", lambda: {**NEWER, "newer": False, "latest": None})
    monkeypatch.setattr(uc, "check", lambda: dict(NEWER))
    lines: list[str] = []
    uc.start(print_to=lines.append, setting="true", style="line").join(5)
    assert len(lines) == 1 and lines[0].startswith("A new version of ScopeGuard Scanner")


def test_start_never_raises_when_the_check_fails(monkeypatch):
    _on(monkeypatch)

    def boom():
        raise OSError("disk")
    monkeypatch.setattr(uc, "cached", boom)
    monkeypatch.setattr(uc, "check", boom)
    lines: list[str] = []
    uc.start(print_to=lines.append, setting="true").join(5)
    assert lines == []


class _Stream:
    def __init__(self, encoding, tty):
        self.encoding, self._tty = encoding, tty

    def isatty(self):
        return self._tty


def test_the_terminal_box_names_versions_pythons_and_the_command(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    box = uc.banner(dict(NEWER), stream=_Stream("utf-8", False), python=(3, 12))
    rows = box.splitlines()
    assert rows[0].startswith("\u256d") and rows[-1].startswith("\u2570")
    assert len({len(r) for r in rows}) == 1  # every row as wide as the frame
    text = "\n".join(rows)
    assert "New version of ScopeGuard Scanner available" in text
    assert "0.3.28  \u2192  0.3.29" in text
    assert "Runs on Python 3.12, 3.13 and 3.14" in text and "pip install -U pentest-agent" in text
    assert "\x1b[" not in text  # not a terminal: no colour codes


def test_the_box_falls_back_to_ascii_on_a_code_page_and_colours_only_a_terminal(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("TERM", raising=False)
    plain = uc.banner(dict(NEWER), stream=_Stream("cp1252", False), python=(3, 12))
    plain.encode("cp1252")
    assert plain.splitlines()[0].startswith("+-") and "0.3.28  ->  0.3.29" in plain
    coloured = uc.banner(dict(NEWER), stream=_Stream("utf-8", True), python=(3, 12))
    assert coloured.count("\x1b[") >= 2
    monkeypatch.setenv("NO_COLOR", "1")
    assert "\x1b[" not in uc.banner(dict(NEWER), stream=_Stream("utf-8", True), python=(3, 12))


def test_the_box_warns_when_the_python_in_use_is_not_supported_by_the_new_release():
    box = uc.banner({**NEWER, "pythons": ["3.13", "3.14"]}, stream=_Stream("utf-8", False), python=(3, 12))
    assert "Your Python 3.12 is not one of them" in box
    assert uc.banner({**NEWER, "newer": False}) == ""


def test_fetch_reads_the_version_and_python_classifiers(monkeypatch):
    body = json.dumps({"info": {"version": "0.3.29", "classifiers": [
        "Programming Language :: Python :: 3.14", "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3", "Programming Language :: Python :: 3.13",
        "License :: OSI Approved :: Apache Software License"]}}).encode()
    seen = {}

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, n):
            return body[:n]

    def urlopen(req, timeout, context):
        seen.update(url=req.full_url, agent=req.get_header("User-agent"), timeout=timeout,
                    tls=context.minimum_version)
        return Resp()

    monkeypatch.setattr(uc.urllib.request, "urlopen", urlopen)
    assert uc.fetch() == {"latest": "0.3.29", "pythons": PYTHONS}
    assert seen["url"] == "https://pypi.org/pypi/pentest-agent/json"
    assert seen["agent"].startswith("pentest-agent/") and seen["timeout"] == uc.TIMEOUT
    assert seen["tls"] == uc.ssl.TLSVersion.TLSv1_2


def test_fetch_refuses_an_answer_without_a_release_number(monkeypatch):
    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, n):
            return b'{"info": {"version": "latest"}}'

    monkeypatch.setattr(uc.urllib.request, "urlopen", lambda *a, **k: Resp())
    with pytest.raises(ValueError):
        uc.fetch()


def test_scan_policy_shows_the_version_without_a_request(tmp_path, monkeypatch):
    from pentest_agent import scan_service

    path = tmp_path / "c.json"
    path.write_text(json.dumps({"checked_at": 1, "answered_at": 1, "latest": "99.0.0", "pythons": PYTHONS}),
                    encoding="utf-8")
    monkeypatch.setenv("UPDATE_CHECK_CACHE", str(path))
    monkeypatch.setattr(uc, "fetch", lambda *a, **k: pytest.fail("no request from scan_policy"))
    view = scan_service.version_view()
    assert view["newer"] and view["latest"] == "99.0.0"
    assert view["runs_on"] == "Python 3.12, 3.13 and 3.14"
    assert view["notice"].count("99.0.0") == 1
    assert view["latest_pythons"] == PYTHONS and view["python_supported_by_latest"] is True
    assert view["update_check"].startswith("off")  # tests/conftest.py sets UPDATE_CHECK=false



def test_the_notice_is_for_the_terminal_and_agents_not_the_console():
    from pentest_agent import web_ui

    for name in ("app.js", "index.html"):
        text = (web_ui.UI_DIR / name).read_text(encoding="utf-8")
        assert "New version" not in text and "latest_pythons" not in text
