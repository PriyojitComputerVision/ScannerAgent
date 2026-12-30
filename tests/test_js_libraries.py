"""Third-party JavaScript libraries served by a site (scopeguard/jslibs.py).

jQuery and friends use innerHTML / eval inside their own code. Those lines are not the site's sinks, so a
file recognised by BOTH its name and its opening banner gets only the secret rules. The site's own code,
or a file that is only *named* like a library, keeps every check.
"""
from __future__ import annotations

import json

import pytest

from scopeguard import codecheck, jslibs
from scopeguard.engine import Scanner

JQUERY = ("/*! jQuery v3.7.1 | (c) OpenJS Foundation and other contributors | jquery.org/license */\n"
          "!function(e){e.innerHTML='<p>';document.write(e)}(window);\n")
APP = "const box = document.getElementById('out');\nbox.innerHTML = location.hash;\n"
KEY = "AIza" + "SyD" + "x" * 32  # built at runtime: no secret in the repo


@pytest.mark.parametrize(("url", "code", "lib"), [
    ("https://shop.test/js/jquery-3.7.1.min.js", JQUERY, "jQuery"),
    ("https://shop.test/js/jquery.min.js?v=3", JQUERY, "jQuery"),
    ("https://shop.test/react-dom.production.min.js", "/**\n * @license React\n * react-dom", "React"),
    ("https://shop.test/bootstrap.bundle.min.js", "/*!\n  * Bootstrap v5.3.3 (https://getbootstrap.com/)", "Bootstrap"),
    ("https://shop.test/lodash.min.js", "/**\n * @license\n * Lodash <https://lodash.com/>", "Lodash"),
    ("https://shop.test/d3.v7.min.js", "// https://d3js.org v7.8.5 Copyright 2010-2023 Mike Bostock", "D3"),
    # the name alone, or the banner alone, is not enough
    ("https://shop.test/js/jquery.js", APP, None),
    ("https://shop.test/js/app.js", JQUERY, None),
    ("https://shop.test/static/main.4f2a.js", "/*! For license information please see main.js.LICENSE.txt */", None),
    # a library's banner further down a bundle (the site's code first) does not count
    ("https://shop.test/jquery.min.js", APP + JQUERY, None),
    ("https://shop.test/jquery.css", JQUERY, None),
])
def test_known_library_needs_name_and_banner(url, code, lib):
    assert jslibs.known_library(url, code) == lib


def _engine_findings(url: str, code: str) -> tuple[list[dict], dict]:
    s = Scanner("https://shop.test/", ["shop.test"])
    s._sast_code(url, code)
    return s.f.all(), s.coverage


def test_engine_skips_sink_rules_in_a_known_library_and_notes_it():
    found, coverage = _engine_findings("https://shop.test/js/jquery-3.7.1.min.js", JQUERY)
    assert not [f for f in found if f["title"].startswith(("JS_INNERHTML", "JS_DOCUMENT_WRITE"))]
    notes = coverage["JavaScript libraries"]["notes"]
    assert notes and "jQuery" in notes[0] and coverage["JavaScript libraries"]["tested"] == 1


def test_engine_still_reports_the_sites_own_code_and_a_renamed_file():
    for url, code in (("https://shop.test/js/app.js", APP), ("https://shop.test/js/jquery.js", APP)):
        found, coverage = _engine_findings(url, code)
        assert [f for f in found if f["title"].startswith("JS_INNERHTML")], url
        assert "JavaScript libraries" not in coverage


def test_engine_still_finds_a_secret_in_a_library_file():
    found, _ = _engine_findings("https://shop.test/js/jquery.min.js", JQUERY + f'var k="{KEY}";\n')
    assert [f for f in found if f["title"].startswith("GOOGLE_API_KEY") and "redacted" in f["evidence"]]


def _site(tmp_path, files: list[tuple[str, str, str]]) -> codecheck.Results:
    entries = []
    for i, (url, code, kind) in enumerate(files):
        rel = f"scripts/{i:04d}.js"
        (tmp_path / "scripts").mkdir(exist_ok=True)
        (tmp_path / rel).write_text(code, encoding="utf-8")
        entries.append({"path": rel, "url": url, "kind": kind})
    (tmp_path / "manifest.json").write_text(json.dumps({"files": entries}), encoding="utf-8")
    res = codecheck.Results()
    codecheck.scan_site(res, str(tmp_path), {"shop.test"})
    return res


def test_sandbox_site_check_treats_libraries_the_same_way(tmp_path):
    res = _site(tmp_path, [("https://shop.test/js/jquery-3.7.1.min.js", JQUERY, "js"),
                           ("https://shop.test/js/app.js", APP, "js")])
    sinks = [f for f in res.findings if str(f.get("title", "")).startswith("JS_INNERHTML")]
    assert sinks and all("app.js" in f["affected_url"] for f in sinks)
    assert [n for n in res.notices if n["kind"] == "library" and "jQuery" in n["detail"]]


def test_library_notice_is_a_scan_note_not_a_red_flag():
    from pentest_agent import code_upload
    assert "library" in code_upload.INFO_NOTICE_KINDS
