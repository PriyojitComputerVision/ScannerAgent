"""A git clone link is source code, not a website: it is refused as a website scan target everywhere."""
from __future__ import annotations

import subprocess
import sys

import pytest
from pydantic import ValidationError

from pentest_agent.schemas import TargetInput
from scopeguard import netpolicy


@pytest.mark.parametrize("url", [
    "https://github.com/owner/repo.git",
    "https://github.com/owner/repo.git/",
    "https://gitlab.com/group/sub/project.GIT",
    "https://example.com/.git/",
    "https://example.com/app/.git/HEAD",
    "https://example.com/repo%2Egit",
])
def test_git_links_are_not_website_targets(url):
    assert netpolicy.git_link_reason(url) == netpolicy.GIT_LINK_MESSAGE


@pytest.mark.parametrize("url", [
    "https://github.com/owner/repo", "https://example.com/", "https://example.com/digit",
    "https://git.example.com/", "https://example.com/docs/git-guide", "http://127.0.0.1:3000",
])
def test_normal_sites_are_fine(url):
    assert netpolicy.git_link_reason(url) is None


def _target(**extra):
    return TargetInput.model_validate({"url": "https://example.com", "authorization_confirmed": True,
                                       "session_id": "s-git-1", **extra})


def test_scan_request_refuses_a_git_link_as_the_website():
    with pytest.raises(ValidationError, match="git repository link"):
        _target(url="https://github.com/owner/repo.git")
    with pytest.raises(ValidationError, match="git repository link"):
        _target(url="https://github.com/owner/repo.git", scan_scope="website_and_code",
                git_url="https://github.com/owner/repo.git")


def test_code_only_scan_may_label_its_report_with_the_repository():
    t = _target(url="https://github.com/owner/repo.git", scan_scope="code", git_url="https://github.com/owner/repo.git")
    assert str(t.url).endswith("repo.git")
    assert _target(scan_scope="website_and_code", git_url="https://github.com/owner/repo.git").git_url


def test_cli_refuses_a_git_link_url():
    out = subprocess.run([sys.executable, "-m", "scopeguard.cli", "--url", "https://github.com/owner/repo.git",
                          "--i-have-authorization"], check=False, capture_output=True, text=True, timeout=60)
    assert out.returncode == 2 and "git repository link" in out.stderr
