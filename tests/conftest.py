"""Pytest bootstrap.

Everything in this module's top level runs before pytest collects any test
module, which is what lets us point `pentest_agent.config.settings` at a
throwaway temp directory and a dummy Groq key *before* `pentest_agent.config`
(a module-level singleton) gets imported anywhere. No test in this suite
makes a real network call, hits a real Groq/LangSmith endpoint, or needs a
running Docker daemon -- external interactions are monkeypatched or the
underlying pure-logic helper is tested directly instead of the tool wrapper.
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
import time
from pathlib import Path

_TMP_PREFIX = "pentest-agent-test-"
_STALE_TMP_SECONDS = 6 * 3600  # never a folder of a run that may still be going


def _remove_stale_test_dirs() -> None:
    """Folders left by earlier runs that were killed (no atexit): older than 6 h, ours by prefix."""
    cutoff = time.time() - _STALE_TMP_SECONDS
    for old in Path(tempfile.gettempdir()).glob(f"{_TMP_PREFIX}*"):
        try:
            if old.is_dir() and not old.is_symlink() and old.stat().st_mtime < cutoff:
                shutil.rmtree(old, ignore_errors=True)
        except OSError:
            pass


_remove_stale_test_dirs()
_TMP_ROOT = Path(tempfile.mkdtemp(prefix=_TMP_PREFIX))
# One folder per test process (each pytest-xdist worker has its own); removed when the process
# exits, so runs never leave checkpoints, reports, keys or logs behind in the system temp folder.
atexit.register(shutil.rmtree, _TMP_ROOT, ignore_errors=True)

os.environ.setdefault("GROQ_API_KEY", "test-key-not-a-real-credential")
os.environ["TLS_MODE"] = "off"  # a local .env with HTTPS on must not change the tests
os.environ["SYSTEM_TRUST_STORE"] = "false"  # tests never depend on this machine's trust store
os.environ["UPDATE_CHECK"] = "false"  # no request to PyPI from tests (tests/test_update_check.py fakes it)
os.environ["UPDATE_CHECK_CACHE"] = str(_TMP_ROOT / "update-check.json")  # never the real ~/.cache file
os.environ["BROWSER_SIGN_IN"] = "false"  # tests never open a real sign-in window (they fake browser_signin)
os.environ["LLM_PROVIDER"] = "groq"  # a local .env set to openrouter must not change the tests
os.environ["OPENROUTER_API_KEY"] = ""
os.environ["LLM_CALLS_DB"] = str(_TMP_ROOT / "llm" / "llm_calls.sqlite")  # never the real counter
os.environ["LLM_CALLS_BACKEND"] = "sqlite"  # never the real Postgres counter
os.environ.setdefault("LLM_SUMMARY_DELAY_SECONDS", "0")  # tests that need the gap set it themselves
os.environ.setdefault("LANGCHAIN_TRACING_V2", "false")
os.environ["LANGSMITH_TRACING"] = "false"
os.environ["LANGSMITH_API_KEY"] = ""
os.environ.setdefault("CHECKPOINT_DB_PATH", str(_TMP_ROOT / "checkpoints" / "main.sqlite"))
os.environ.setdefault("SUBAGENT_CHECKPOINT_DB_PATH", str(_TMP_ROOT / "checkpoints" / "subagents.sqlite"))
# Checkpoints in the temp SQLite files above: a local .env pointing at Postgres must not reach the tests
# (tests/test_checkpointer_backends.py switches backends itself).
os.environ["CHECKPOINT_BACKEND"] = "auto"
os.environ["CHECKPOINT_POSTGRES_URL"] = ""
os.environ.setdefault("REPORTS_DIR", str(_TMP_ROOT / "reports"))
# Tests never touch the real audit log or use the real HMAC key from .env.
os.environ["AUDIT_LOG_PATH"] = str(_TMP_ROOT / "audit" / "audit.jsonl")
os.environ["CODE_AUDIT_LOG_PATH"] = str(_TMP_ROOT / "audit" / "code_audit.jsonl")
os.environ["AUDIT_HMAC_KEY"] = ""
os.environ.setdefault("LOG_FILE", str(_TMP_ROOT / "logs" / "pentest-agent.log"))
# API auth is tested explicitly in test_api_auth.py; other tests run without it.
os.environ["AUTH_ENABLED"] = "false"
os.environ.setdefault("JWT_PRIVATE_KEY_PATH", str(_TMP_ROOT / "keys" / "jwt_private.pem"))
os.environ.setdefault("JWT_PUBLIC_KEY_PATH", str(_TMP_ROOT / "keys" / "jwt_public.pem"))
os.environ.setdefault("AUTH_CLIENTS_FILE", str(_TMP_ROOT / "keys" / "clients.json"))
os.environ["ABAC_SUBJECTS_FILE"] = str(_TMP_ROOT / "keys" / "abac_subjects.json")  # never the real one
os.environ["TARGET_MEMORY_DIR"] = str(_TMP_ROOT / "target_memory")  # memory per target: emptied per test
os.environ["BOT_BYPASS_FILE"] = str(_TMP_ROOT / "keys" / "bot_bypass.json")  # never the real one
os.environ["AUTH_CLIENT_SECRET"] = ""
# User accounts: a temp SQLite store and key file, never the real (Neon) store; no Neon Auth.
os.environ["ACCOUNTS_BACKEND"] = "sqlite"
os.environ["ACCOUNTS_POSTGRES_URL"] = ""
os.environ["ACCOUNTS_DB"] = str(_TMP_ROOT / "accounts" / "accounts.sqlite3")
os.environ["ACCOUNTS_KEY_FILE"] = str(_TMP_ROOT / "keys" / "accounts.key")
os.environ["NEON_AUTH_URL"] = ""
os.environ["NEON_AUTH_JWKS_URL"] = ""
for _name, _value in {"ACCOUNTS_ENABLED": "true", "ACCOUNTS_SIGNUP_ENABLED": "true", "ACCOUNTS_SIGNUP_ROLE": "scanner",
                      "ACCOUNTS_SIGNUP_APPROVAL": "true", "ACCOUNTS_MAX_USERS": "3", "ACCOUNTS_DAILY_SCANS": "1",
                      "ACCOUNTS_DAILY_MCP_MESSAGES": "1", "ACCOUNTS_USERS_USE_SERVER_LLM": "false"}.items():
    os.environ[_name] = _value  # a local .env must not change the account tests
os.environ["CODE_UPLOAD_DIR"] = str(_TMP_ROOT / "uploads")
# Code checks and uploads use the process sandbox in tests; never a real cluster.
os.environ["SANDBOX_BACKEND"] = "process"
# The code SAST step's tools (ruff, mypy, bandit, radon, semgrep, codeql, pip-audit) are off in tests: pip-audit
# would reach the vulnerability database. tests/test_code_tools.py turns them on with stubs.
os.environ["CODE_TOOLS_ENABLED"] = "false"
os.environ.setdefault("SQUID_CONF_PATH", str(_TMP_ROOT / "squid" / "squid.conf"))
os.environ.setdefault("SQUID_ACL_TARGET_FILE", str(_TMP_ROOT / "squid" / "allowed_target.acl"))

# The real prompts/ folder is gitignored; tests use stub prompts so they pass on
# any checkout. GOLDEN_LIVE=1 (live LLM judge) uses the real ./prompts instead.
if not os.environ.get("GOLDEN_LIVE"):
    _PROMPTS = _TMP_ROOT / "prompts"
    _PROMPTS.mkdir()
    for _name in ("run_summary", "executive_summary", "probe_plan_system", "golden_judge", "probe_context_summary",
                  "sources_digest", "log_analysis_system", "test_generation_system"):
        (_PROMPTS / f"{_name}.md").write_text(f"stub {_name} prompt", encoding="utf-8")
    (_PROMPTS / "content_injection_reminder.md").write_text(
        "stub reminder {{start}} {{end}}", encoding="utf-8")
    os.environ.setdefault("PROMPTS_DIR", str(_PROMPTS))

import pytest


def pytest_configure(config) -> None:
    # Tests that read repository files outside the Docker image (docs/, chatbots/, Dockerfile, docker/,
    # .github/): the image build runs pytest -m "not repo_files"; the Tests workflow runs them all.
    config.addinivalue_line("markers", "repo_files: reads repository files that the Docker image does not contain")
    # The real benchmark run (OWASP BenchmarkPython, scripts/benchmark.py): only with --benchmark.
    config.addinivalue_line("markers", "benchmark: runs a real benchmark suite (needs --benchmark)")


def pytest_addoption(parser) -> None:
    parser.addoption("--benchmark", action="store_true", default=False,
                     help="also run the real benchmark (OWASP BenchmarkPython; fetched into data/benchmarks/)")


def pytest_collection_modifyitems(config, items) -> None:
    if config.getoption("--benchmark"):
        return
    skip = pytest.mark.skip(reason="real benchmark: run with --benchmark")
    for item in items:
        if "benchmark" in item.keywords:
            item.add_marker(skip)


@pytest.fixture
def valid_target_dict() -> dict:
    """Minimal, authorized, schema-valid TargetInput payload."""
    return {
        "url": "https://example.com",
        "session_id": "test-session-1",
        "authorization_confirmed": True,
        "profile": "quick",
    }


@pytest.fixture
def tmp_data_root(tmp_path) -> Path:
    return tmp_path


@pytest.fixture(autouse=True)
def _offline_dns(monkeypatch):
    """The network policy resolves host names (scopeguard.netpolicy.resolve).
    Tests make no real DNS lookups: localhost is 127.0.0.1, names under the
    reserved .invalid TLD do not resolve, and any other name resolves to a
    public documentation-style address, unless a test patches ``resolve``."""
    import socket

    from scopeguard import netpolicy

    def fake_resolve(host, port=None):
        name = str(host).lower().rstrip(".")
        if name == "localhost":
            return ["127.0.0.1"]
        if name.endswith(".invalid"):
            raise socket.gaierror(f"no DNS in tests: {host}")
        return ["93.184.215.14"]

    monkeypatch.setattr(netpolicy, "resolve", fake_resolve)


@pytest.fixture(autouse=True)
def _no_kubectl(monkeypatch):
    """kubectl may be installed on the test machine: tests never reach a real cluster
    (k8s tests fake ``scopeguard.k8s._run`` / ``cluster_status`` themselves)."""
    from scopeguard import k8s

    monkeypatch.setattr(k8s, "remove_leftover_jobs", lambda *a, **k: [])
    monkeypatch.setattr(k8s, "bootstrap", lambda cfg, **k: {"ready": False, "reason": "no cluster in tests",
                                                           "actions": []})
    monkeypatch.setattr(k8s, "cluster_status", lambda cfg: (False, "no cluster in tests"))


@pytest.fixture(autouse=True)
def _no_real_git(monkeypatch):
    """git may be installed on the test machine: tests never reach a real repository. Every
    ``git ls-remote`` answers "reachable, default branch main, every ref asked for exists"; any other
    git command fails. Tests that need other answers or a clone fake ``code_source._run_git`` themselves."""
    import subprocess

    from pentest_agent import code_source

    def offline(args, *, cwd, env, watch, limit, timeout):
        if args and args[0] == "ls-remote":
            wanted = [a for a in args if a.startswith("refs/")]
            out = b"ref: refs/heads/main\tHEAD\n" + b"a" * 40 + b"\tHEAD\n"
            out += b"".join(b"a" * 40 + b"\t" + r.encode() + b"\n" for r in wanted)
            return subprocess.CompletedProcess(args, 0, out, b"")
        return subprocess.CompletedProcess(args, 128, b"", b"fatal: no real git in tests\n")

    monkeypatch.setattr(code_source, "_run_git", offline)


@pytest.fixture(autouse=True)
def _reset_backend_rate_limits():
    """Each test starts with fresh per-client backend limits (all TestClient
    requests share the 'testclient' key)."""
    from pentest_agent import llm, websocket_server

    websocket_server.http_limiter.reset()
    from pentest_agent import account_routes, accounts

    account_routes.reset_limits()
    accounts.reset_caches()
    store = accounts.db_path()
    for suffix in ("", "-wal", "-shm"):  # every test starts with an empty account store
        Path(f"{store}{suffix}").unlink(missing_ok=True)
    websocket_server.LIVE_WS_SCANS.clear()
    websocket_server.ws_queue.reset()
    websocket_server.http_queue.reset()
    llm.reset_rate_limit_cooldown()
    from scopeguard import k8s

    k8s._STOPPING.clear()  # a TestClient lifespan's shutdown marks the k8s helpers as stopping
    k8s._CREATING.clear()
    import shutil

    from pentest_agent import browser_analysis
    from pentest_agent.config import settings as _settings

    shutil.rmtree(_settings.target_memory_path(), ignore_errors=True)  # no scan remembers an earlier test's
    browser_analysis._held.clear()


@pytest.fixture(autouse=True)
def _clear_ttl_caches():
    """No cached LLM answer, probe result or scan leaks between tests."""
    from pentest_agent import abac, llm_budget, llm_pacer, report_access, ttl_cache

    llm_budget.reset()
    llm_pacer.reset()
    from pentest_agent import llm_delegation

    llm_delegation.reset()
    from pentest_agent import llm_quota

    llm_quota.reset()
    from pentest_agent import llm as _llm

    _llm.reset_summary_spacing()
    ttl_cache.clear_all()
    report_access.clear_cache()
    abac.clear_cache()
    from pentest_agent import http_retry

    http_retry.clear_scan_pins()  # no scan's pinned DNS answers leak into another test
    from pentest_agent import checkpointer

    checkpointer.reset_memory_saver()  # no in-memory checkpoint leaks into another test
    yield
    ttl_cache.clear_all()
    report_access.clear_cache()
    abac.clear_cache()
