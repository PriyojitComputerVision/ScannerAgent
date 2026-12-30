"""The repository's git hooks (.githooks/pre-commit, .githooks/commit-msg), run in a throwaway repo."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOOKS = ROOT / ".githooks"
SH = shutil.which("sh")
GIT = shutil.which("git")

pytestmark = [
    pytest.mark.repo_files,
    pytest.mark.skipif(not (SH and GIT), reason="needs sh and git"),
]

PERSON = {"GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "1+dev@users.noreply.github.com",
          "GIT_COMMITTER_NAME": "Dev", "GIT_COMMITTER_EMAIL": "1+dev@users.noreply.github.com"}


def _env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "ALLOW_MAIN_COMMIT"}
    env.update(PERSON)
    env.update(extra)
    return env


def _git(repo: Path, *args: str) -> None:
    subprocess.run([str(GIT), *args], cwd=repo, check=True, capture_output=True, env=_env())


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q", "-b", "work")
    _git(tmp_path, "config", "user.email", PERSON["GIT_AUTHOR_EMAIL"])
    _git(tmp_path, "config", "user.name", "Dev")
    return tmp_path


def _pre_commit(repo: Path, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(SH), str(HOOKS / "pre-commit")], check=False, cwd=repo,
                          capture_output=True, text=True, env=_env(**env))


def _stage(repo: Path, name: str, text: str) -> None:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    _git(repo, "add", "--", name)


def _commit_msg(tmp_path: Path, message: str) -> subprocess.CompletedProcess[str]:
    msg = tmp_path / "MSG"
    msg.write_text(message, encoding="utf-8")
    return subprocess.run([str(SH), str(HOOKS / "commit-msg"), str(msg)], check=False,
                          capture_output=True, text=True)


def test_hooks_keep_lf_line_endings():
    for name in ("pre-commit", "commit-msg", "pre-push"):
        data = (HOOKS / name).read_bytes()
        assert data.startswith(b"#!/bin/sh\n") and b"\r\n" not in data


def test_commit_msg_accepts_a_plain_message(tmp_path):
    assert _commit_msg(tmp_path, "Add PHP rules\n\nTen rules and tests.\n").returncode == 0


@pytest.mark.parametrize("line", [
    "Co-Authored-By: Claude <noreply@anthropic.com>",
    "co-authored-by: Claude Opus <someone@example.com>",
    "Generated with [Claude Code](https://claude.com/claude-code)",
])
def test_commit_msg_refuses_ai_attribution(tmp_path, line):
    result = _commit_msg(tmp_path, f"Fix a bug\n\n{line}\n")
    assert result.returncode == 1 and "attribution" in result.stderr


def test_commit_msg_refuses_an_empty_message(tmp_path):
    assert _commit_msg(tmp_path, "# only a comment\n\n").returncode == 1


def test_pre_commit_passes_an_ordinary_change(repo):
    _stage(repo, "docs/notes.md", "hello\n")
    result = _pre_commit(repo)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("name", [".env", "keys/api.secret", "certs/site.pem", "data/reports/x.json",
                                  ".env.production"])
def test_pre_commit_refuses_secret_and_local_files(repo, name):
    _stage(repo, name, "x\n")
    result = _pre_commit(repo)
    assert result.returncode == 1 and name in result.stderr


def test_pre_commit_allows_the_env_example(repo):
    _stage(repo, ".env.example", "GROQ_API_KEY=\n")
    assert _pre_commit(repo).returncode == 0


def test_pre_commit_refuses_a_private_key_in_the_change(repo):
    header = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
    _stage(repo, "notes.txt", f"{header}\nabc\n")
    result = _pre_commit(repo)
    assert result.returncode == 1 and "private key" in result.stderr


def test_pre_commit_refuses_conflict_markers(repo):
    _stage(repo, "a.txt", "<" * 7 + " HEAD\nmine\n" + "=" * 7 + "\ntheirs\n" + ">" * 7 + " other\n")
    result = _pre_commit(repo)
    assert result.returncode == 1 and "conflict" in result.stderr


def test_pre_commit_blocks_main_unless_allowed(repo):
    _git(repo, "switch", "-q", "-c", "main")
    _stage(repo, "a.txt", "x\n")
    assert _pre_commit(repo).returncode == 1
    assert _pre_commit(repo, ALLOW_MAIN_COMMIT="1").returncode == 0


def test_pre_commit_refuses_an_ai_author(repo):
    _stage(repo, "a.txt", "x\n")
    result = _pre_commit(repo, GIT_AUTHOR_NAME="Claude", GIT_AUTHOR_EMAIL="noreply@anthropic.com")
    assert result.returncode == 1 and "must be a person" in result.stderr
