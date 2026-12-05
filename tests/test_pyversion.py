"""Python version policy: 3.12-3.14 supported, 3.15+ work in progress, 3.11 and older refused."""
from __future__ import annotations

import io
import re
from pathlib import Path

import pytest

from scopeguard import pyversion


@pytest.mark.parametrize("version", [(3, 12, 0), (3, 13, 5), (3, 14, 0)])
def test_supported_versions_have_no_message(version):
    assert pyversion.status(version) == "supported" and pyversion.message(version) == ""


@pytest.mark.parametrize("version", [(3, 15, 0), (3, 16, 1), (4, 0, 0)])
def test_newer_versions_are_work_in_progress_and_open_to_contributions(version):
    text = pyversion.message(version)
    assert pyversion.status(version) == "future"
    assert "does not meet the requirements" in text and "work in progress" in text and "contributions" in text


@pytest.mark.parametrize("version", [(3, 11, 9), (3, 10, 0), (2, 7, 18)])
def test_older_versions_are_not_accepted_for_further_development(version):
    text = pyversion.message(version)
    assert pyversion.status(version) == "old"
    assert "does not meet the requirements" in text and "not accepted for further development" in text


def test_warning_goes_to_stderr_only_when_unsupported(monkeypatch):
    out = io.StringIO()
    monkeypatch.setattr(pyversion.sys, "version_info", (3, 15, 0, "alpha", 1))
    assert pyversion.warn_if_unsupported(out) is False and "WARNING" in out.getvalue()
    out = io.StringIO()
    monkeypatch.setattr(pyversion.sys, "version_info", (3, 13, 1, "final", 0))
    assert pyversion.warn_if_unsupported(out) is True and out.getvalue() == ""


def test_policy_matches_requires_python_and_classifiers():
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert 'requires-python = ">=3.12,<3.15"' in text
    classifiers = set(re.findall(r'"Programming Language :: Python :: (3\.\d+)"', text))
    assert classifiers == {f"{a}.{b}" for a, b in pyversion.SUPPORTED}
    assert 'scopeguard-pycheck = "scopeguard.pyversion:main"' in text
