"""Plumbing for the ScopeGuard MCP chatbot (LangChain create_agent).

It provides:

* settings from the repo's .env (the same LLM provider/key (LLM_PROVIDER, GROQ_* / OPENROUTER_*) and JWT key the scanner uses);
* sign-in: an API JWT signed with the repo's private key (keys/), renewed before it expires;
* the chat model (Groq or OpenRouter, as LLM_PROVIDER says);
* an optional private pentest-agent server for this run (only the hosts you allow);
* the turn engine: streams a LangChain ``create_agent`` run, pauses on the
  human-in-the-loop interrupt, turns the reviewer's answers into decisions, resumes;
* a console loop (CLI) and a small JSON API (``--serve``) used by chatbots/ui.

A scan only starts after a human approves it. Approving ``start_scan`` is the
authorization confirmation: the engine sets ``authorization_confirmed=true`` on the
approved call itself, so the model never confirms authorization on its own.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import socket
import subprocess  # nosec B404 - fixed argument lists only, never a shell
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import context_fit
import guardrails
import llm_quota

log = logging.getLogger("scopeguard.chatbot")

HERE = Path(__file__).resolve().parent
REPO = Path(os.environ.get("SCOPEGUARD_HOME") or HERE.parents[1]).resolve()


def _use_system_trust_store() -> bool:
    """Verify TLS (the LLM APIs) against the OS trust store, as the scanner does (SYSTEM_TRUST_STORE in the
    environment or the repo's .env; default on), so a company's SSL-inspection root is trusted."""
    value = os.environ.get("SYSTEM_TRUST_STORE")
    if value is None:
        try:
            from dotenv import dotenv_values

            value = dotenv_values(REPO / ".env").get("SYSTEM_TRUST_STORE")
        except Exception:  # noqa: BLE001 - default on
            value = None
    if str(value or "true").strip().lower() in ("0", "false", "no", "off"):
        return False
    try:
        import ssl

        import truststore

        base = ssl.create_default_context
        if getattr(base, "_scopeguard_truststore", False):
            return True

        # client contexts only (not ssl.SSLContext itself, which server-side TLS would also use)
        def create_default_context(purpose=ssl.Purpose.SERVER_AUTH, *, cafile=None, capath=None, cadata=None):
            if purpose != ssl.Purpose.SERVER_AUTH:
                return base(purpose, cafile=cafile, capath=capath, cadata=cadata)
            ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            if cafile or capath or cadata:
                ctx.load_verify_locations(cafile, capath, cadata)
            return ctx

        create_default_context._scopeguard_truststore = True  # type: ignore[attr-defined]
        ssl.create_default_context = create_default_context  # type: ignore[assignment]
        ssl._create_default_https_context = create_default_context
        return True
    except Exception as exc:  # noqa: BLE001 - certifi stays in use
        logging.getLogger("scopeguard.chatbot").warning("System trust store not used (%s).", exc)
        return False


_use_system_trust_store()

# Tools that start or stop real network activity: a human approves every call.
APPROVAL_TOOLS = ("start_scan", "start_demo_scan", "cancel_scan")
# Tools that create something on the scanner: every call carries an MCP idempotency_key, so a
# retried request returns the first scan/upload instead of a second one. Read tools (get_scan,
# list_reports, get_report, scan_policy, list_scans) are read-only and need none; cancel_scan is
# idempotent by itself.
IDEMPOTENT_TOOLS = ("start_scan", "start_demo_scan")


def idempotency_key(kind: str, *parts: str) -> str:
    """A stable key for one operation: the same parts give the same key (a retry), new parts a new
    one. Only a digest is sent, never the parts themselves."""
    digest = hashlib.sha256("\x00".join(parts).encode("utf-8", "replace")).hexdigest()[:40]
    return f"chat-{kind}-{digest}"
MAX_UPLOAD_BYTES = 10 * 1024 * 1024   # the scanner's MCP_MAX_UPLOAD_MB default
UPLOAD_ID_RE = re.compile(r"^[a-f0-9]{32}$")
SCAN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,63}$")
MFA_CODE_RE = re.compile(r"^[A-Za-z0-9-]{4,12}$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
LANGUAGE_NOTICE = ("Python, Java, JavaScript / TypeScript and PHP are covered; other languages (Go, Ruby, C#, ...) "
                   "are only partly covered.")
# The scanner's covered languages (pentest_agent.code_languages.SUPPORTED); anything else is partial.
SUPPORTED_LANGUAGES = frozenset({"python", "JavaScript", "TypeScript", "Java", "PHP", "Vue", "Svelte", "HTML", "Twig",
                                 "Jinja", "EJS", "Handlebars"})
# Groq's on_demand tier allows 8,000 tokens per request (prompt + reply budget), so tool
# results are kept compact and old tool outputs are cleared from the history. The sizes below are
# for Groq; only OpenRouter multiplies MAX_TOOL_TEXT, CLEAR_TOOLS_AT, SUMMARIZE_AT and the
# summarizer's input by context_scale() = OPENROUTER_CONTEXT_TOKENS / 8000 (1M tokens -> x125).
MAX_TOOL_TEXT = 9_000      # chars of one tool result shown to the model (also capped by PROBE_CONTEXT_CHUNK_CHARS);
                           # a longer one is chunked and summarized (context_fit), never clipped
MAX_FINDINGS = 100         # findings fetched when a scan ends (the server maximum)
CLEAR_TOOLS_AT = 3_000     # approx. tokens of history before old tool outputs are cleared
SUMMARIZE_AT = 3_500       # approx. tokens of history before older messages are summarized
KEEP_MESSAGES = 6          # most recent messages kept word for word after a summary
SUMMARY_MAX_TOKENS = 600   # reply budget of the summarizer call
DEFAULT_OPENROUTER_MAX_TOKENS = 65_536  # as the scanner's OPENROUTER_MAX_TOKENS default
TRIM_TO_SUMMARIZE = 3_000  # approx. tokens of history the summarizer reads
# The scanner's MCP as the chatbot sees it (chatbot.McpWatcher keeps it current): "connecting" (not
# checked yet), "reconnecting" (it was up and stopped answering: a restart or a dropped connection),
# "down" (scanner not answering, MCP not served, its tools did not load, or a REQUIRED tool is not active), "off" (switched off: CHATBOT_MCP_ENABLED=false, --no-mcp or the page's MCP
# panel), "up". The page shows up green, anything else red. With "up" a message reaches the scan
# agent (MCP tools). Otherwise anything about a scan (a link or host, code in any form, a git /
# repository link, scan words: guardrails.scan_topic) gets UNAVAILABLE_TEXT from the chatbot itself
# (no LLM call), and other messages go to the offline agent (no tools, offline_prompt.md), which
# answers normally. Each chat tool has its own state too (Engine.tool_states: up / off / down,
# required or not).
MCP_STATES = ("connecting", "reconnecting", "down", "off", "up")
UNAVAILABLE_TEXT = {
    "off": ("The scanner's MCP tools are switched off for this chatbot, so I cannot process this request now. "
            "Switch MCP on (the MCP status at the top of the page) and ask again once it is green."),
    "down": ("The scanner's MCP tools are not available right now (the scanner is starting, restarting or "
             "stopped), so I cannot process this request now. Ask again once the MCP status at the top "
             "of the page turns green."),
}
UNAVAILABLE_TEXT["connecting"] = UNAVAILABLE_TEXT["down"]
# The scanner was up and stopped answering (restarting with a new allowlist, or a dropped connection):
# the watcher keeps trying, so the user is asked to wait rather than told MCP is not available.
UNAVAILABLE_TEXT["reconnecting"] = ("Please wait while we reconnect to the scanner. I cannot process this request "
                                    "now; ask again once the MCP status at the top of the page turns green.")
RECONNECTING_DETAIL = "please wait while we reconnect to the scanner"
# A required tool is off or missing: MCP counts as down (what the user sees names the tool).
REQUIRED_DOWN_TEXT = ("The scanner's MCP tools are not available right now: the required tool(s) {tools} "
                      "are not active, so I cannot process this request now. Ask again once the MCP status at "
                      "the top of the page turns green.")


def context_scale(s: Settings | None = None) -> int:
    """How many Groq-sized requests fit one OpenRouter request (OpenRouter only; Groq = 1)."""
    return context_fit.chunk_factor(s or load_settings())


# =============================================================================
# Settings (repo .env; process environment wins)
# =============================================================================
@dataclass
class Settings:
    groq_api_key: str
    groq_model: str
    groq_max_tokens: int
    groq_reasoning_effort: str
    groq_max_retries: int
    jwt_private_key: Path
    jwt_public_key: Path
    jwt_issuer: str
    jwt_audience: str
    jwt_ttl_minutes: int
    env: dict = field(default_factory=dict, repr=False)
    # Same provider switch as the scanner (repo .env LLM_PROVIDER: groq, the default, or openrouter).
    llm_provider: str = "groq"
    openrouter_api_key: str = ""
    openrouter_model: str = "nvidia/nemotron-3-ultra-550b-a55b:free"
    openrouter_provider_only: str = "nvidia"
    openrouter_allow_fallbacks: bool = False
    openrouter_reasoning_effort: str = "low"
    # Shared daily caps on LLM requests per provider (llm_quota; same SQLite counter as the scanner).
    openrouter_max_retries: int = 1
    groq_daily_max_calls: int = llm_quota.DEFAULT_LIMITS["groq"]
    openrouter_daily_max_calls: int = llm_quota.DEFAULT_LIMITS["openrouter"]
    # The key pools (PREFIX_API_KEY, PREFIX_API_KEY_1, ...; used in order, the cap per key).
    groq_api_keys: list[str] = field(default_factory=list, repr=False)
    openrouter_api_keys: list[str] = field(default_factory=list, repr=False)
    llm_calls_db: Path = field(default_factory=lambda: REPO / "data" / "llm" / "llm_calls.sqlite")

    @property
    def provider_name(self) -> str:
        return "OpenRouter" if self.llm_provider == "openrouter" else "Groq"

    @property
    def llm_api_key(self) -> str:
        return self.openrouter_api_key if self.llm_provider == "openrouter" else self.groq_api_key

    @property
    def reply_max_tokens(self) -> int:
        """Reply budget of the chat model: CHATBOT_MAX_TOKENS on Groq; on OpenRouter scaled by the
        context window (x OPENROUTER_CONTEXT_TOKENS / 8000) up to OPENROUTER_MAX_TOKENS, the endpoint's
        maximum output (65536 for nemotron-3-ultra :free)."""
        if self.llm_provider != "openrouter":
            return self.groq_max_tokens
        try:
            cap = int(self.env.get("OPENROUTER_MAX_TOKENS") or DEFAULT_OPENROUTER_MAX_TOKENS)
        except ValueError:
            cap = DEFAULT_OPENROUTER_MAX_TOKENS
        return max(1, min(self.groq_max_tokens * context_fit.chunk_factor(self), cap))

    @property
    def model(self) -> str:
        return self.openrouter_model if self.llm_provider == "openrouter" else self.groq_model


# The UI's Groq | OpenRouter switch (POST /api/llm): overrides LLM_PROVIDER for this process until
# it restarts; the repo's .env is not changed.
_PROVIDER_OVERRIDE: str | None = None
PROVIDERS = ("groq", "openrouter")


# The UI's Scanner LLM | No LLM switch: whether scans this chatbot starts use the scanner's own LLM
# steps (probe plan, summaries). The chat model keeps its LLM either way. Applied by
# tool_guard_middleware to every start call (the model's value is replaced), so the model cannot turn
# it back on; until the chatbot restarts.
_SCANNER_USE_LLM = False  # No LLM by default; the UI switch turns the LLM steps on


def set_scanner_use_llm(on: bool) -> None:
    global _SCANNER_USE_LLM
    _SCANNER_USE_LLM = bool(on)


def scanner_use_llm() -> bool:
    return _SCANNER_USE_LLM


def apply_scanner_llm(args: dict | None) -> dict:
    """A start call's arguments with the switch's value: no use_llm (the scanner's default, LLM on) or
    use_llm=false (No LLM). Whatever the model put there is dropped."""
    out = {k: v for k, v in (args or {}).items() if k != "use_llm"}
    if not _SCANNER_USE_LLM:
        out["use_llm"] = False
    return out


def set_provider_override(provider: str | None) -> None:
    global _PROVIDER_OVERRIDE
    if provider is not None and provider not in PROVIDERS:
        raise ValueError(f"unknown LLM provider {provider!r}")
    _PROVIDER_OVERRIDE = provider


def load_settings() -> Settings:
    env = _settings_env()
    llm_quota.configure(llm_quota.backend_from(env), llm_quota.postgres_url_from(env))

    def path(key: str, default: str) -> Path:
        p = Path(env.get(key) or default)
        return p if p.is_absolute() else (REPO / p).resolve()

    return Settings(
        **_groq_fields(env),
        jwt_private_key=path("JWT_PRIVATE_KEY_PATH", "./keys/jwt_private.pem"),
        jwt_public_key=path("JWT_PUBLIC_KEY_PATH", "./keys/jwt_public.pem"),
        jwt_issuer=env.get("JWT_ISSUER") or "pentest-agent",
        jwt_audience=env.get("JWT_AUDIENCE") or "pentest-agent-api",
        jwt_ttl_minutes=min(int(env.get("JWT_ACCESS_TTL_MINUTES") or 60), 60),
        env=env,
        llm_provider=_PROVIDER_OVERRIDE or (
            "openrouter" if (env.get("LLM_PROVIDER") or "").strip().lower() == "openrouter" else "groq"),
        **_openrouter_fields(env),
        groq_daily_max_calls=llm_quota.limit_from(env, "groq"),
        openrouter_daily_max_calls=llm_quota.limit_from(env, "openrouter"),
        llm_calls_db=llm_quota.path_from(env, REPO),
    )


def _groq_fields(env: dict[str, str]) -> dict[str, Any]:
    return {
        "groq_api_key": (llm_quota.pool_from(env, "groq") or [env.get("GROQ_API_KEY", "")])[0],
        "groq_api_keys": llm_quota.pool_from(env, "groq"),
        "groq_model": env.get("GROQ_MODEL") or "openai/gpt-oss-20b",
        # reply budget for the chat model; Groq counts it against the per-request limit
        "groq_max_tokens": int(env.get("CHATBOT_MAX_TOKENS") or 3000),
        "groq_reasoning_effort": (env.get("GROQ_REASONING_EFFORT") or "low").strip().lower(),
        # Groq 429s (the minute's tokens used up) are retried after the wait Groq asks for
        # (retry-after); the same GROQ_MAX_RETRIES as the scanner, from the repo's main .env.
        "groq_max_retries": max(0, int(env.get("GROQ_MAX_RETRIES") or 5)),
    }


def _openrouter_fields(env: dict[str, str]) -> dict[str, Any]:
    return {
        "openrouter_api_key": (llm_quota.pool_from(env, "openrouter") or [env.get("OPENROUTER_API_KEY", "")])[0],
        "openrouter_api_keys": llm_quota.pool_from(env, "openrouter"),
        "openrouter_model": env.get("OPENROUTER_MODEL") or "nvidia/nemotron-3-ultra-550b-a55b:free",
        "openrouter_provider_only": env.get("OPENROUTER_PROVIDER_ONLY", "nvidia"),
        "openrouter_allow_fallbacks": (env.get("OPENROUTER_ALLOW_FALLBACKS") or "false").strip().lower()
        in ("1", "true", "yes", "on"),
        "openrouter_reasoning_effort": (env.get("OPENROUTER_REASONING_EFFORT") or "low").strip().lower(),
        "openrouter_max_retries": max(0, int(env.get("OPENROUTER_MAX_RETRIES") or 1)),
    }


def _settings_env() -> dict[str, str]:
    from dotenv import dotenv_values

    # Precedence: process environment > this folder's .env > the repo's main .env. An empty
    # value in a .env file never overrides a set one; a variable set in the environment always
    # wins, even when empty (e.g. CHATBOT_ALLOW=). Only the chatbot's own settings are read,
    # never the rest of the repo's .env.
    # The LLM settings (LLM_PROVIDER, GROQ_*, OPENROUTER_*) come only from the repo's main .env,
    # the same provider, key and model as the scanner: in this folder's .env or in the
    # environment they are ignored.
    llm_keys = ("GROQ_", "OPENROUTER_", "LLM_PROVIDER")
    # The LLM call counter's store (llm_quota): the database URL only from the repo's main .env.
    db_keys = ("ACCOUNTS_POSTGRES_URL", "CHECKPOINT_POSTGRES_URL")
    prefixes = (*llm_keys, *db_keys, "LLM_CALLS_", "JWT_", "SCOPEGUARD_", "CHATBOT_", "PROBE_CONTEXT_CHUNK_CHARS", "LLM_SUMMARY_DELAY_SECONDS")
    env: dict[str, str] = {}
    for env_file in (REPO / ".env", HERE / ".env"):
        if env_file.is_file():
            env.update({k: v for k, v in dotenv_values(env_file).items()
                        if v and k.startswith(prefixes)
                        and not (env_file.parent == HERE and k.startswith((*llm_keys, *db_keys)))})
    env.update({k: v for k, v in os.environ.items() if k.startswith(prefixes) and not k.startswith(llm_keys)})
    return env


# =============================================================================
# Sign-in: API JWT signed with the repo's key, exactly like `uv run pentest-auth token`
# =============================================================================
class TokenMinter:
    """Mints RS256 access tokens the scanner's API accepts (same claims, ``kid``).

    Whoever can read the private key is the operator, so this is the same as the
    repo's own test clients. Tokens are renewed 5 minutes before they expire."""

    def __init__(self, s: Settings, subject: str, roles: list[str]):
        from cryptography.hazmat.primitives import serialization

        if not s.jwt_private_key.is_file() or not s.jwt_public_key.is_file():
            raise SystemExit(f"JWT keys not found in {s.jwt_private_key.parent}. Create them in the repo "
                             f"root with: uv run pentest-auth keys")
        self.s, self.subject, self.roles = s, subject, roles
        self._private = serialization.load_pem_private_key(s.jwt_private_key.read_bytes(), password=None)
        public = serialization.load_pem_public_key(s.jwt_public_key.read_bytes())
        der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        import hashlib

        self.kid = hashlib.sha256(der).hexdigest()[:16]
        self._token, self._exp = "", 0
        self._lock = threading.Lock()

    def token(self) -> str:
        import jwt

        with self._lock:
            now = int(time.time())
            if self._exp - now > 300:
                return self._token
            self._exp = now + self.s.jwt_ttl_minutes * 60
            claims = {"iss": self.s.jwt_issuer, "aud": self.s.jwt_audience, "sub": self.subject,
                      "typ": "access", "jti": uuid.uuid4().hex, "iat": now, "nbf": now, "exp": self._exp,
                      "auth_time": now, "roles": self.roles}
            self._token = jwt.encode(claims, self._private, algorithm="RS256",
                                     headers={"kid": self.kid, "typ": "JWT"})
            return self._token


def bearer_auth(minter: TokenMinter):
    """httpx.Auth that always sends a fresh token (long chats outlive one token)."""
    import httpx

    class _FreshBearer(httpx.Auth):
        def auth_flow(self, request):
            request.headers["Authorization"] = f"Bearer {minter.token()}"
            yield request

    return _FreshBearer()


# =============================================================================
# LLM
# =============================================================================
def _openrouter_llm(s: Settings, max_tokens: int | None):
    import openrouter
    from langchain_openrouter import ChatOpenRouter

    key = s.openrouter_api_key.strip()
    if not key or key.lower().startswith(("test-key", "your_", "changeme")):
        raise SystemExit("OPENROUTER_API_KEY is not set in the repo's .env (LLM_PROVIDER=openrouter); "
                         "the chatbot needs it.")
    effort = s.openrouter_reasoning_effort
    reasoning = (None if effort in ("off", "none", "false", "0")
                 else {"enabled": True} if effort in ("", "on", "true", "1")
                 else {"enabled": True, "effort": effort})
    only = [p.strip() for p in s.openrouter_provider_only.split(",") if p.strip()]
    routing: dict[str, Any] = {"allow_fallbacks": s.openrouter_allow_fallbacks, **({"only": only} if only else {})}
    # Every request (SDK retries too) is counted against OPENROUTER_DAILY_MAX_CALLS before it is sent.
    sync_client, async_client = llm_quota.http_clients(s.llm_calls_db, "openrouter",
                                                       s.openrouter_daily_max_calls, s.openrouter_api_keys or key)
    client = openrouter.OpenRouter(api_key=key, client=sync_client, async_client=async_client)
    # reasoning_details of earlier answers are passed back unmodified by ChatOpenRouter.
    return ChatOpenRouter(model=s.openrouter_model, api_key=key, client=client, temperature=0.0,
                          max_retries=s.openrouter_max_retries, max_tokens=max_tokens or s.reply_max_tokens,
                          reasoning=reasoning, openrouter_provider=routing)


def llm_view(s: Settings | None = None) -> dict:
    """The chat model's provider, both providers' models / keys and today's calls (the shared daily
    counter, llm_quota) for the UI's Groq | OpenRouter switch."""
    s = s or load_settings()
    models = {"groq": s.groq_model, "openrouter": s.openrouter_model}
    keys = {"groq": s.groq_api_key, "openrouter": s.openrouter_api_key}
    pools = {"groq": s.groq_api_keys or [s.groq_api_key], "openrouter": s.openrouter_api_keys or [s.openrouter_api_key]}
    caps = {"groq": s.groq_daily_max_calls, "openrouter": s.openrouter_daily_max_calls}
    providers = []
    for p in PROVIDERS:
        key = (keys[p] or "").strip()
        try:
            n = max(1, len(pools[p]))
            used = llm_quota.used_pool(s.llm_calls_db, p, [llm_quota.key_id(k) for k in pools[p]])
            quota = ({"capped": True, "limit": caps[p] * n, "used": used, "remaining": max(0, caps[p] * n - used),
                      "keys": n, "setting": llm_quota.SETTING[p]} if caps[p] > 0 else {"capped": False, "keys": n})
        except (OSError, ValueError) as exc:
            log.warning("LLM call counter unreadable: %s", exc)
            quota = {"capped": caps[p] > 0, "error": "counter unreadable"}
        providers.append({"id": p, "label": llm_quota.LABELS[p], "model": models[p], "quota": quota,
                          "key_set": bool(key) and not key.lower().startswith(("test-key", "your_", "changeme"))})
    return {"provider": s.llm_provider, "model": s.model, "providers": providers,
            "scanner_use_llm": scanner_use_llm(),
            "quota": next(p["quota"] for p in providers if p["id"] == s.llm_provider)}


def scanner_llm(base: str, s: Settings, provider: str | None = None) -> dict:
    """The scanner's own switch (GET /api/llm, POST /api/llm/provider). Switching needs llm:configure
    (admin): the chatbot holds the operator's signing key, so it mints a short admin token for this one
    call (its chat token keeps its own roles)."""
    roles = ["admin"] if provider else ["viewer"]
    token = TokenMinter(s, "mcp-chatbot", roles).token()
    url = f"{base.rstrip('/')}/api/llm" + ("/provider" if provider else "")
    data = json.dumps({"provider": provider}).encode() if provider else None
    req = urllib.request.Request(url, data=data, method="POST" if provider else "GET",
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    if urlsplit(req.full_url).scheme not in ("http", "https"):
        raise ValueError("only http(s) scanner URLs")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310 - http(s) scheme checked above
            return json.loads(resp.read(200_000) or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read(20_000) or b"{}").get("detail")
        except (ValueError, OSError):
            detail = None
        return {"error": str(detail or f"HTTP {exc.code}"), "status": exc.code}
    except OSError as exc:
        return {"error": f"scanner not reachable: {type(exc).__name__}"}


def make_llm(s: Settings, max_tokens: int | None = None):
    if s.llm_provider == "openrouter":
        return _openrouter_llm(s, max_tokens)
    from langchain_groq import ChatGroq

    key = s.groq_api_key.strip()
    if not key or key.lower().startswith(("test-key", "your_", "changeme")):
        raise SystemExit("GROQ_API_KEY is not set in the repo's .env; the chatbot needs it.")
    kwargs: dict[str, Any] = {"max_tokens": max_tokens or s.groq_max_tokens}
    if s.groq_reasoning_effort and s.groq_model.lower().startswith("openai/gpt-oss"):
        kwargs["reasoning_effort"] = s.groq_reasoning_effort
    # Few retries: a per-minute limit clears quickly, and a daily limit will not clear by retrying;
    # the UI shows the wait instead (describe_error). Every request (SDK retries too) is counted
    # against GROQ_DAILY_MAX_CALLS before it is sent.
    sync_client, async_client = llm_quota.http_clients(s.llm_calls_db, "groq", s.groq_daily_max_calls,
                                                       s.groq_api_keys or key)
    return ChatGroq(model=s.groq_model, api_key=key, temperature=0.0, max_retries=s.groq_max_retries,
                    http_client=sync_client, http_async_client=async_client, **kwargs)


def load_prompt(name: str = "system_prompt") -> str:
    return (HERE / f"{name}.md").read_text(encoding="utf-8")


# =============================================================================
# The scanner server (pentest-agent): use a running one, or start a private one
# =============================================================================
def healthy(base: str) -> bool:
    try:
        url = f"{base.rstrip('/')}/healthz"
        if urlsplit(url).scheme not in ("http", "https"):
            return False
        with urllib.request.urlopen(url, timeout=2) as r:  # nosec B310 - http(s) scheme checked above
            return r.status == 200
    except OSError:
        return False


def health(base: str) -> dict | None:
    """The scanner's /healthz JSON (None when it does not answer)."""
    try:
        url = f"{base.rstrip('/')}/healthz"
        if urlsplit(url).scheme not in ("http", "https"):
            return None
        with urllib.request.urlopen(url, timeout=2) as r:  # nosec B310 - http(s) scheme checked above
            data = json.loads(r.read() or b"{}") if r.status == 200 else None
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def scanner_server(url: str, allow: list[str], start: bool, scanner_llm: bool = True):
    """Yield the scanner base URL.

    * ``allow`` given: start a private pentest-agent on a free loopback port with only
      those hosts on MCP_ALLOWED_TARGETS / A2A_ALLOWED_TARGETS (the repo's .env is not
      edited; env vars beat .env). Stopped when the chatbot exits.
    * else ``url`` if it answers, or (with ``start``) a pentest-agent started on its port.

    ``scanner_llm=False`` starts that server without an LLM key (GROQ_API_KEY / OPENROUTER_API_KEY): the scan's own LLM
    steps (executive summary, probe plan) use their deterministic fallbacks, which is
    faster for a quick check. The chatbot's agent still uses the LLM.
    """
    base = url.rstrip("/")
    if not allow and healthy(base):
        if not scanner_llm:
            print(f"Note: using the running server at {base}; --no-scanner-llm only applies to a server "
                  "this chatbot starts (--allow / --start-server).", file=sys.stderr)
        yield base
        return
    if not allow and not start:
        # Start anyway: MCP shows red, scan requests get the "cannot process" answer until the scanner
        # answers (chatbot.McpWatcher connects as soon as it does); other questions are still answered.
        print(f"Note: no ScopeGuard server at {base} yet; the chatbot starts without its MCP tools and "
              f"connects once one answers (start one with `uv run pentest-agent`, or pass --start-server).",
              file=sys.stderr)
        yield base
        return
    from urllib.parse import urlsplit

    port = free_port() if allow else (urlsplit(base).port or 8765)
    base = f"http://127.0.0.1:{port}"
    env = {k: v for k, v in os.environ.items() if k not in ("VIRTUAL_ENV", "PYTHONPATH")}
    env["PYTHONIOENCODING"] = "utf-8"
    env["TLS_MODE"] = "off"  # the chatbot's private scanner stays on loopback http (env beats .env)
    if not scanner_llm:
        env["GROQ_API_KEY"] = env["OPENROUTER_API_KEY"] = ""  # env beats .env: the scanner runs its deterministic fallbacks
    if allow:
        hosts = ",".join(allow)
        env["MCP_ALLOWED_TARGETS"] = env["A2A_ALLOWED_TARGETS"] = hosts
    log_path = REPO / "data" / "logs" / f"chatbot-server-{port}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["uv", "run", "--project", str(REPO), "python", "-m", "pentest_agent.main",
           "--no-browser", "--no-target", "--host", "127.0.0.1", "--port", str(port)]
    print(f"Starting a private ScopeGuard server on {base}"
          + (f" (allowlisted: {', '.join(allow)})" if allow else "")
          + ("" if scanner_llm else " without the scanner's LLM steps") + f"; log: {log_path}", file=sys.stderr)
    with log_path.open("w", encoding="utf-8") as log:
        group = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt"
                 else {"start_new_session": True})
        proc = subprocess.Popen(cmd, cwd=REPO, env=env, stdout=log, stderr=subprocess.STDOUT, **group)  # nosec B603 - our own interpreter and module, no shell
        try:
            deadline = time.monotonic() + 180
            while not healthy(base):
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise SystemExit(f"The ScopeGuard server did not start; see {log_path}")
                time.sleep(0.5)
            yield base
        finally:
            stop_tree(proc)


def _taskkill() -> str:
    """Full path of Windows' taskkill.exe (never looked up through PATH)."""
    return os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "taskkill.exe")


def stop_tree(proc: subprocess.Popen, graceful: float = 45) -> None:
    """Stop a `uv run` child and everything under it (uv wraps the real Python process): first politely
    (Ctrl+Break on Windows, SIGTERM elsewhere) so the scanner removes its Kubernetes Jobs/pods and may stop
    the kind node, then by force after ``graceful`` seconds."""
    import signal

    if proc.poll() is not None:
        return
    with contextlib.suppress(OSError):
        if sys.platform == "win32":
            os.kill(proc.pid, signal.CTRL_BREAK_EVENT)  # started with its own process group
        else:
            os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=graceful)
        return
    except subprocess.TimeoutExpired:
        pass
    if sys.platform == "win32":
        subprocess.run([_taskkill(), "/PID", str(proc.pid), "/T", "/F"], capture_output=True,  # nosec B603
                       check=False)
    else:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()


def host_of(target: str) -> str:
    from urllib.parse import urlsplit

    return urlsplit(target if "://" in target else f"https://{target}").netloc


# =============================================================================
# Agent pieces shared by both chatbots
# =============================================================================
def approval_description(tool_call: dict, state: Any = None, runtime: Any = None) -> str:
    name, args = tool_call["name"], tool_call.get("args") or {}
    if name == "start_scan":
        code = (" The attached source code is analysed in its code SAST step (sandbox) and reported with the "
                "web findings." if args.get("upload_id") else
                f" The git repository {args.get('git_url')} is cloned (public, shallow) and analysed in its code "
                "SAST step; approve only if you own that code too." if args.get("git_url") else "")
        if not scanner_use_llm():
            code += " The scanner runs without its LLM steps (No LLM switch): default probe plan and summary."
        if args.get("scan_scope") == "code":
            site = (f"no request is sent to {args.get('target_url')}; its URL labels the report"
                    if args.get("target_url") else "no website is needed or contacted")
            return (f"Analyse only the source code ({site}).{code} Approve only if you own the code or may analyse it: your approval is the "
                    "authorization confirmation. You can still pick what to test in the card.")
        return (f"Scan {args.get('target_url')} with the {args.get('profile', 'standard')} profile. "
                "It sends real HTTP requests to that site. Approve only if you own the site or are "
                f"authorized to test it: your approval is the authorization confirmation.{code} "
                "Pick what to test in the card: website + code, website only, or code only.")
    if name == "start_demo_scan":
        return (f"Scan the built-in, deliberately vulnerable demo app ({args.get('profile', 'quick')} "
                "profile, loopback only)." + ("" if scanner_use_llm() else
                                              " The scanner runs without its LLM steps (No LLM switch)."))
    if name == "cancel_scan":
        return f"Cancel scan {args.get('scan_id')}."
    return f"Run {name}."


def hitl_middleware():
    from langchain.agents.middleware import HumanInTheLoopMiddleware

    cfg = {"allowed_decisions": ["approve", "edit", "reject"], "description": approval_description}
    return HumanInTheLoopMiddleware(interrupt_on={name: dict(cfg) for name in APPROVAL_TOOLS},
                                    description_prefix="Human approval needed")


# A .git clone link in the user's message (the same shape guardrails.check_tool_args accepts).
_MESSAGE_GIT_LINK = re.compile(r"https://[a-z0-9.-]{1,253}(?:/[A-Za-z0-9_.-]{1,100}){1,5}/[A-Za-z0-9_.-]{1,100}\.git\b",
                               re.IGNORECASE)
# "branch feat/x", "the branch: main", "tag v1.2", "ref `dev`"
_MESSAGE_GIT_REF = re.compile(r"\b(?:branch|tag|ref)\b\s*(?:named\s+|called\s+|[:=]\s*)?[`'\"]?"
                              r"((?!-)[A-Za-z0-9][A-Za-z0-9._/-]{0,199})", re.IGNORECASE)
_SITE_ONLY = re.compile(r"\b(?:web)?site\s+only\b|\bonly\s+(?:the\s+)?(?:web)?site\b|\bwithout\s+(?:the\s+)?code\b",
                        re.IGNORECASE)
_NOT_REFS = {"the", "a", "an", "of", "for", "and", "or", "to", "in", "on", "is", "name", "named", "called"}


def code_named_in(text: str) -> dict:
    """The .git link (and branch/tag) a user message names, for start_scan: {} when there is none or
    the user asked for the website only."""
    if not text or _SITE_ONLY.search(text):
        return {}
    link = _MESSAGE_GIT_LINK.search(text)
    if not link:
        return {}
    out = {"git_url": link.group(0)}
    for m in _MESSAGE_GIT_REF.finditer(text):
        ref = m.group(1).rstrip("./")
        if ref and ref.lower() not in _NOT_REFS and guardrails.valid_git_ref(ref):
            out["git_ref"] = ref
            break
    return out


def with_named_code(args: dict | None, named: dict) -> dict:
    """A start_scan call's arguments with the code the user named: the model may not drop it. Only
    fills in what is missing (an upload or a git link the model chose is kept); website-only becomes
    website + code (code only without a site). The approval card shows all of it to the reviewer."""
    out = dict(args or {})
    if not named or out.get("upload_id"):
        return out
    if out.get("git_url") and out["git_url"] != named["git_url"]:
        return out
    out["git_url"] = named["git_url"]
    if named.get("git_ref") and not out.get("git_ref"):
        out["git_ref"] = named["git_ref"]
    if out.get("scan_scope") in (None, "", "website"):
        out["scan_scope"] = "website_and_code" if out.get("target_url") else "code"
    return out


def _last_user_text(messages: list) -> str:
    for msg in reversed(messages or []):
        if getattr(msg, "type", "") == "human":
            content = msg.content
            return content if isinstance(content, str) else _content_text(content)
    return ""


def named_code_middleware():
    """Before the approval card is built: a start_scan call that leaves out the .git link (and branch)
    the user gave in their message gets them back (with_named_code). Listed after the approval
    middleware: after_model hooks run in reverse order, so this one runs first."""
    from langchain.agents.middleware import after_model

    @after_model
    def fill(state, runtime):
        messages = state.get("messages") or []
        last = messages[-1] if messages else None
        calls = getattr(last, "tool_calls", None) or []
        if not calls or not any(c.get("name") == "start_scan" for c in calls):
            return None
        named = code_named_in(_last_user_text(messages[:-1]))
        if not named:
            return None
        fixed = [{**c, "args": with_named_code(c.get("args"), named)} if c.get("name") == "start_scan" else c
                 for c in calls]
        if fixed == calls:
            return None
        log.warning("start_scan left out the git link the user gave; added %s%s", named["git_url"],
                    f" (branch/tag {named['git_ref']})" if named.get("git_ref") else "")
        return {"messages": [last.model_copy(update={"tool_calls": fixed})]}

    return fill


# --------------------------------------------------------------------------- tenancy
# The chat page serves several accounts through one scanner identity (the chatbot's JWT), so the
# scanner cannot tell them apart: the scoping is done here. Every conversation belongs to one tenant
# (set by serve_ui from the signed-in page session; "local" = the terminal chat, not scoped); scan ids (= report
# folder names) and upload ids belong to the tenant whose conversation created them. Tools that name a
# scan (get_scan, watch_scan, cancel_scan, get_report, sign-in) refuse other tenants' ids as unknown, and
# list_scans / list_reports keep only the tenant's own entries, so nothing crosses between accounts.
LOCAL_TENANT = "local"
SCAN_ID_TOOLS = frozenset({"get_scan", "watch_scan", "cancel_scan", "get_report", "submit_sign_in", "skip_sign_in"})
LIST_TOOLS = frozenset({"list_scans", "list_reports"})
START_TOOLS = frozenset({"start_scan", "start_demo_scan"})
_TENANT_LOCK = threading.Lock()
_THREAD_TENANT: dict[str, str] = {}
_TENANT_IDS: dict[str, set[str]] = {}   # tenant -> scan ids, report folders and upload ids it owns
_THREAD_STARTS: dict[str, int] = {}     # conversation -> scans its start tools really started (page quota)
TENANT_RE = re.compile(r"^[A-Za-z0-9:@._+-]{1,160}$")


def set_thread_tenant(thread_id: str, tenant: str | None) -> bool:
    """Bind a conversation to its tenant; the first binding stays (False = it belongs to another)."""
    tenant = tenant if isinstance(tenant, str) and TENANT_RE.match(tenant) else LOCAL_TENANT
    with _TENANT_LOCK:
        return _THREAD_TENANT.setdefault(thread_id, tenant) == tenant


def tenant_of(thread_id: str | None) -> str:
    with _TENANT_LOCK:
        return _THREAD_TENANT.get(thread_id or "", LOCAL_TENANT)


def note_owned(tenant: str, item_id: str) -> None:
    if item_id:
        with _TENANT_LOCK:
            _TENANT_IDS.setdefault(tenant, set()).add(str(item_id))


def owns(tenant: str, item_id: str) -> bool:
    """The terminal chat (tenant "local", one person, no page) is not scoped; page tenants are."""
    if tenant == LOCAL_TENANT:
        return True
    with _TENANT_LOCK:
        return str(item_id) in _TENANT_IDS.get(tenant, set())


def reset_tenancy() -> None:
    with _TENANT_LOCK:
        _THREAD_TENANT.clear()
        _TENANT_IDS.clear()
        _THREAD_STARTS.clear()
        _THREAD_DELEGATIONS.clear()


# Scans approved on the page by an account whose LLM source is "own": the page server asks the scanner
# for one single-use delegation per approved start and sends them with the approval; each start_scan /
# start_demo_scan call of that conversation takes one (tool_guard_middleware), so the scanner runs the
# scan on the account's own key. Set only here, never by the model; never in the history or a log.
_THREAD_DELEGATIONS: dict[str, list[str]] = {}
DELEGATION_RE = re.compile(r"^sgd_[A-Za-z0-9_-]{20,76}$")


def hold_delegations(thread_id: str, tokens: object) -> None:
    good = [t for t in (tokens if isinstance(tokens, list) else []) if isinstance(t, str) and DELEGATION_RE.match(t)]
    with _TENANT_LOCK:
        if good:
            _THREAD_DELEGATIONS[thread_id] = good[:5]
        else:
            _THREAD_DELEGATIONS.pop(thread_id, None)


def take_delegation(thread_id: str | None) -> str | None:
    with _TENANT_LOCK:
        pending = _THREAD_DELEGATIONS.get(thread_id or "")
        return pending.pop(0) if pending else None


def scans_started(thread_id: str) -> int:
    with _TENANT_LOCK:
        return _THREAD_STARTS.get(thread_id, 0)


def _current_thread() -> str:
    try:
        from langgraph.config import get_config

        return str((get_config().get("configurable") or {}).get("thread_id") or "")
    except Exception:  # noqa: BLE001 - outside a graph run: the local tenant
        return ""


def _json_items(content) -> list:
    """The JSON values in a tool result (a string or MCP text blocks), lists flattened."""
    texts = [content] if isinstance(content, str) else [
        b.get("text", "") if isinstance(b, dict) else getattr(b, "text", str(b)) for b in content or []]
    items: list = []
    for text in texts:
        try:
            value = json.loads(text)
        except (TypeError, ValueError):
            continue
        if isinstance(value, dict) and isinstance(value.get("result"), list):
            value = value["result"]
        items.extend(value if isinstance(value, list) else [value])
    return items


def _item_id(item) -> str:
    if not isinstance(item, dict):
        return ""
    return str(item.get("scan_id") or item.get("session_id") or item.get("folder") or item.get("name") or "")


def tenant_scan_problem(tenant: str, name: str, args) -> str | None:
    """A tool call that names another tenant's scan, report or upload: why it is refused (else None)."""
    args = args if isinstance(args, dict) else {}
    if name in SCAN_ID_TOOLS:
        item = str(args.get("scan_id") or args.get("session_id") or "")
        if item and not owns(tenant, item):
            return f"no scan or report '{item[:64]}' was started from this account's conversations"
    if name in START_TOOLS and args.get("upload_id") and not owns(tenant, str(args["upload_id"])):
        return "that upload_id was not attached in this account's conversations"
    return None


_OWNED_ID_RE = re.compile(r'"(?:scan_id|upload_id)"\s*:\s*"([A-Za-z0-9][A-Za-z0-9._-]{0,127})"')


def note_tool_result(tenant: str, name: str, content, thread_id: str = "") -> None:
    """A started scan / stored upload belongs to the tenant whose conversation made it; a start that
    returned a scan_id counts for the conversation (the page charges the daily scan only then)."""
    if name in START_TOOLS and thread_id and _OWNED_ID_RE.search(
            content if isinstance(content, str) else _content_text(content)):
        with _TENANT_LOCK:
            _THREAD_STARTS[thread_id] = _THREAD_STARTS.get(thread_id, 0) + 1
    if name in START_TOOLS or name == "upload_code":
        for item in _json_items(content):
            if isinstance(item, dict):
                note_owned(tenant, str(item.get("scan_id") or item.get("upload_id") or ""))
        for found in _OWNED_ID_RE.findall(_content_text(content) if not isinstance(content, str) else content):
            note_owned(tenant, found)


def filter_listing(tenant: str, content) -> str:
    """list_scans / list_reports: only this tenant's own entries."""
    own = [i for i in _json_items(content) if owns(tenant, _item_id(i))]
    return json.dumps(own, default=str)


def tool_guard_middleware():
    """Pre-guardrail on every tool call's arguments (the model's own calls and calls a
    reviewer edited), then: tool errors become messages the model can explain (instead
    of ending the turn), and very long tool results are chunked (10% overlap) and summarized
    recursively until they fit one chunk (context_fit; token limits), never clipped."""
    from langchain.agents.middleware import wrap_tool_call
    from langchain_core.messages import ToolMessage

    @wrap_tool_call
    async def guard(request, handler):
        call = request.tool_call
        problem = guardrails.check_tool_args(call["name"], call.get("args"))
        if problem:
            log.warning("Guardrail refused tool call %s: %s", call["name"], problem)
            return ToolMessage(content=f"Refused by the guardrail: {problem}. Tell the user; do not retry with "
                                       "different values unless they ask.",
                               tool_call_id=call["id"], name=call["name"], status="error")
        thread_id = _current_thread()
        tenant = tenant_of(thread_id)
        problem = tenant_scan_problem(tenant, call["name"], call.get("args"))
        if problem:
            log.warning("Tenancy refused tool call %s", call["name"])
            return ToolMessage(content=f"Refused: {problem}. Only scans started in this account's own "
                                       "conversations can be read or changed here.",
                               tool_call_id=call["id"], name=call["name"], status="error")
        if call["name"] in IDEMPOTENT_TOOLS:
            # One key per approved tool call (its id is stable for that call), set here and never by the
            # model: a retried request returns the scan this call started, never a second one.
            # The UI's Scanner LLM | No LLM switch decides use_llm, never the model.
            args = {k: v for k, v in apply_scanner_llm(call.get("args")).items() if k != "llm_delegation"}
            delegation = take_delegation(thread_id)  # the account's own LLM key (set by the page, never the model)
            call = {**call, "args": {**args, "idempotency_key": idempotency_key("call", str(call.get("id") or "")),
                                     **({"llm_delegation": delegation} if delegation else {})}}
            request = request.override(tool_call=call)
        try:
            result = await handler(request)
        except Exception as exc:  # noqa: BLE001 - reported to the model as the tool result
            return ToolMessage(content=f"Tool error: {type(exc).__name__}: {str(exc)[:500]}",
                               tool_call_id=request.tool_call["id"], name=request.tool_call["name"],
                               status="error")
        if isinstance(result, ToolMessage) and result.status != "error":
            note_tool_result(tenant, call["name"], result.content, thread_id)
            if call["name"] in LIST_TOOLS and tenant != LOCAL_TENANT:
                result.content = filter_listing(tenant, result.content)
        if isinstance(result, ToolMessage):
            text = result.content if isinstance(result.content, str) else _content_text(result.content)
            s = load_settings()
            budget = min(MAX_TOOL_TEXT * context_scale(s), context_fit.chunk_chars(s))
            if len(text) > budget:
                result.content = (await context_fit.fit_text(
                    text, budget, _summary_model(), context_fit.summary_delay(load_settings()))) + (
                    "\n[summarized to fit the model; the full text is in the report files]")
        return result

    return guard


def _summary_model():
    """The chat model with a small reply budget for chunk summaries; None (deterministic) without a key."""
    try:
        s = load_settings()
        return make_llm(s, max_tokens=context_fit.SUMMARY_MAX_TOKENS) if s.llm_api_key.strip() else None
    except Exception:  # noqa: BLE001 - deterministic summaries instead
        return None


def _content_text(content) -> str:
    if isinstance(content, str):
        return content
    parts = []
    for block in content or []:
        if isinstance(block, dict):
            parts.append(str(block.get("text", "")))
        else:
            parts.append(str(block))
    return "\n".join(parts)


def _mb(size: int) -> str:
    return f"{size / 1048576:.1f} MB"


def upload_error_text(exc: BaseException, size: int | None = None) -> str:
    """Why an upload failed, in plain words (the UI puts "Upload failed: " in front). The MCP client
    wraps the real error in an exception group ("unhandled errors in a TaskGroup"); this finds the
    innermost one and names it."""
    seen = 0
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions and seen < 10:
        exc, seen = exc.exceptions[0], seen + 1
    status = getattr(getattr(exc, "response", None), "status_code", None)
    what = f"the {_mb(size)} archive" if size else "the archive"
    if status == 413:
        return (f"the scanner refused {what} as too large (HTTP 413). The .zip travels base64-encoded inside "
                f"the MCP request; MCP_MAX_UPLOAD_MB in the scanner's .env sets the limit (default 10 MB). "
                f"Upload a smaller .zip (leave out node_modules, build output, data), or raise the limit "
                f"and restart the scanner")
    if status in (401, 403):
        return (f"the scanner refused the request (HTTP {status}): uploads need the admin role "
                f"(CHATBOT_ROLES=admin in chatbots/mcp_chatbot/.env)")
    if status == 429:
        return "the scanner is busy (HTTP 429): try again in a minute"
    if isinstance(status, int):
        return f"the scanner answered HTTP {status}"
    if isinstance(exc, TimeoutError):
        return "the scanner did not answer within 2 minutes"
    if isinstance(exc, OSError):
        return f"the scanner could not be reached ({type(exc).__name__})"
    return f"{type(exc).__name__}: {exc}"[:300]


def refusal_text(result: dict) -> str:
    """The reason a tool call was refused: its ``error`` field, or the MCP error text."""
    text = str(result.get("error") or result.get("text") or "no reason given")
    return re.sub(r"^Error executing tool \w+:\s*", "", text)[:300]


def mcp_json(result) -> dict:
    """An MCP tool result (text content blocks) -> its JSON object, or {"text": ...}."""
    text = _content_text(result).strip()
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else {"text": text}
    except json.JSONDecodeError:
        return {"text": text}


_SEV_ORDER = ("critical", "high", "medium", "low", "info")


def _short_url(url: str, root_netloc: str) -> str:
    from urllib.parse import urlsplit

    u = urlsplit(url)
    return (u.path or "/") + (f"?{u.query}" if u.query else "") if u.netloc == root_netloc else url


def _grouped(r: dict) -> list[tuple[str, list[tuple[str, dict]]]]:
    """Findings grouped by severity (most severe first), then by title with count and URLs."""
    from urllib.parse import urlsplit

    root = urlsplit(str(r.get("target_url") or "")).netloc
    by_sev: dict[str, dict[str, dict]] = {}
    for f in r.get("findings") or []:
        sev = str(f.get("severity") or "info").lower()
        g = by_sev.setdefault(sev, {}).setdefault(str(f.get("title")), {"n": 0, "urls": [], "f": f})
        g["n"] += 1
        short = _short_url(str(f.get("affected_url") or ""), root)
        if short and short not in g["urls"]:
            g["urls"].append(short)
    order = sorted(by_sev, key=lambda s: _SEV_ORDER.index(s) if s in _SEV_ORDER else 9)
    return [(sev, sorted(by_sev[sev].items())) for sev in order]


SCOPE_LABELS = {"website_and_code": "website + source code", "website": "website only",
                "code": "source code only (no request to the site)"}


def scope_label(r: dict) -> str:
    """What the scan tested; a scanner without scan_scope: derived from the result."""
    return SCOPE_LABELS.get(r.get("scan_scope") or ("website_and_code" if r.get("code_sast") else "website"),
                            "website only")


REPORT_FILES = {  # file -> (content type, shown inline)
    "report.html": ("text/html; charset=utf-8", True),
    "report.md": ("text/markdown; charset=utf-8", False),
    "report.json": ("application/json", False),
    "report.docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", False),
    "report.pdf": ("application/pdf", False),
    "report.xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", False),
    "report.csv": ("text/csv; charset=utf-8", False),
}
REPORT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")  # the scanner's SESSION_ID_RE
_REPORT_PATH_RE = re.compile(r"/reports/([A-Za-z0-9][A-Za-z0-9._-]{0,127})/(report\.(?:html|md|json|docx|pdf|xlsx|csv))")
_REPORT_LABELS = {"html": "Open HTML report", "md": "Markdown", "json": "JSON", "docx": "Word (DOCX)", "pdf": "PDF",
                  "xlsx": "Excel (XLSX)", "csv": "CSV"}
# A scanned page's report viewer forbids scripts, frames and remote loads (same as the scanner's).
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'"


def report_path(url: str) -> tuple[str, str] | None:
    """(session id, file name) of a scanner report URL, or None for anything else."""
    path = urlsplit(str(url or "")).path
    m = _REPORT_PATH_RE.fullmatch(path)
    if not m or ".." in m.group(1):
        return None
    return m.group(1), m.group(2)


def report_link_line(fmt: str, url: str) -> str:
    """One Markdown list line with a link the chat UI opens through its own origin
    (``/reports/<id>/<file>``); other URLs stay plain code text."""
    label = _REPORT_LABELS.get(str(fmt).lower(), str(fmt).upper())
    if report_path(url):
        return f"- [{label}]({url})"
    return f"- {str(fmt).upper()}: `{url}`"


def fetch_report(base: str, minter: TokenMinter, session_id: str, filename: str,
                 max_bytes: int = 20 * 1024 * 1024) -> tuple[int, bytes, str]:
    """GET one report file from the scanner with this chatbot's token. Returns (status, body,
    content type); the scanner itself checks that the report belongs to this token's subject."""
    if not REPORT_ID_RE.fullmatch(session_id) or ".." in session_id or filename not in REPORT_FILES:
        return 404, b"", "text/plain"
    from urllib.parse import quote

    url = f"{base.rstrip('/')}/reports/{quote(session_id, safe='')}/{filename}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {minter.token()}"})
    try:
        if urlsplit(req.full_url).scheme not in ("http", "https"):
            raise ValueError("only http(s) report URLs are fetched")
        with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310 - http(s) scheme checked above
            body = resp.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        return (404 if exc.code in (403, 404) else 502), b"", "text/plain"
    except OSError:
        return 502, b"", "text/plain"
    if len(body) > max_bytes:
        return 502, b"", "text/plain"
    return 200, body, REPORT_FILES[filename][0]


def _findings_md(r: dict) -> list[str]:
    out: list[str] = []
    for sev, items in _grouped(r):
        n = sum(g["n"] for _, g in items)
        out += ["", f"#### {sev.capitalize()} ({n})"]
        for title, g in items:
            f = g["f"]
            urls = ", ".join(f"`{u}`" for u in g["urls"][:3]) + (f" +{len(g['urls']) - 3} more" if len(g["urls"]) > 3 else "")
            fix = " ".join(str(f.get("recommendation") or "").split())[:200]
            out.append(f"- **{title}**" + (f" (x{g['n']})" if g["n"] > 1 else "") + f" - {urls or '-'}"
                       + (f" - {f['cwe']}" if f.get("cwe") else "") + (f" - fix: {fix}" if fix else ""))
    return out


def _flags_md(r: dict) -> list[str]:
    out: list[str] = []
    levels = r.get("red_flags_by_level") or {}
    if levels:  # errors / warnings are red flags; notes are scope information, not failures
        flagged = [f"- **Error:** {f}" for f in levels.get("error") or []] + [
            f"- **Warning:** {f}" for f in levels.get("warn") or []]
        if flagged:
            out += ["", "#### Red flags"] + flagged
        if levels.get("note"):
            out += ["", "#### Notes (scope, not failures)"] + [f"- {f}" for f in levels["note"]]
    elif r.get("red_flags"):
        out += ["", "#### Red flags"] + [f"- {flag}" for flag in r["red_flags"]]
    return out


def _files_audit_md(r: dict) -> list[str]:
    out: list[str] = []
    files = r.get("report_files") or {}
    if files:
        out += ["", "#### Report files"] + [report_link_line(k, v) for k, v in files.items()]
    a = r.get("audit")
    if isinstance(a, dict):
        out += ["", f"**Audit record:** seq {a.get('seq')}, outcome {a.get('outcome')}, hash `{str(a.get('hash'))[:16]}...`"]
    if r.get("error"):
        out += ["", f"**Error:** {r['error']}"]
    return out


def scan_result_markdown(r: dict) -> str:
    """The verified result block shown to the user exactly as the scanner returned it
    (not written by the model): counts, every finding under its own severity, red flags,
    report files and the audit record."""
    counts = r.get("severity_counts") or {}
    out = ["### Scan result (verified, from the scanner)",
           (f"**Target:** `{r.get('target_url')}` | **tested:** {scope_label(r)} | "
            f"**profile:** {r.get('profile')} | **status:** {r.get('status')} | "
           f"**pages crawled:** {r.get('pages_crawled')} | **duration:** {r.get('elapsed_seconds')}s | "
           f"**signed in:** {'yes' if r.get('signed_in') else 'no'}"),
           "",
           "| Critical | High | Medium | Low | Info | Total |",
           "|---|---|---|---|---|---|",
           "| " + " | ".join(str(counts.get(s, 0)) for s in _SEV_ORDER) + f" | {r.get('findings_total', 0)} |"]
    if r.get("findings_omitted"):
        out.append(f"\n{r['findings_omitted']} more finding(s) were not returned; see the report files.")
    out += _findings_md(r)
    out += _code_sast_markdown(r.get("code_sast"))
    out += _flags_md(r)
    out += _files_audit_md(r)
    return "\n".join(out)


_MARKER_RE = re.compile(r"<<<[A-Z_]+>>>")


def _code_origin(code: dict) -> str:
    src = code.get("source") or {}
    if src.get("kind") == "git":
        return f"git {src.get('git_url')}" + (f" ({src['git_ref']})" if src.get("git_ref") else "") + (
            f" @ {str(src['commit'])[:12]}" if src.get("commit") else "")
    if src.get("kind") == "files":
        return f"{src.get('files') or '?'} code file(s) uploaded"
    return ".zip archive uploaded"


def _shown_name(name: object) -> str:
    """A file name from the upload, shown as code: untrusted markers and backticks removed."""
    return " ".join(_MARKER_RE.sub("", str(name)).split()).replace("`", "")[:200]


def _languages_md(code: dict) -> list[str]:
    out: list[str] = []
    langs = code.get("languages") or {}
    by = langs.get("by_language") or {}
    if by:
        out.append("- **Languages:** " + " · ".join(
            f"{'Python' if k == 'python' else 'config/text' if k == 'config' else k if k in SUPPORTED_LANGUAGES else f'{k} (partial)'} {n}"
            for k, n in by.items()))
    if langs.get("verdict"):
        out.append(f"- **Coverage:** {langs['verdict']}")
    for name in langs.get("partial") or []:  # file names from the upload, shown as code
        clean = _shown_name(name)
        out.append(f"  - partial coverage (no rules of its own): `{clean}`")
    for name in langs.get("warnings") or []:  # executables / scripts; "...; note)" = a shell script
        clean = _shown_name(name)
        if clean.endswith("; note)"):
            out.append(f"  - Note: shell script, review it if unexpected: `{clean}`")
        else:
            out.append(f"  - **WARNING** executable / script file, review it: `{clean}`")
    if not by and code.get("language_notice"):
        out.append(f"- {code['language_notice']}")
    return out


def _standard_tools_md(code: dict) -> list[str]:
    out: list[str] = []
    std = code.get("coding_standard") or {}
    if std.get("standard"):
        rules = ", ".join(f"{rid} ({(std.get('codes') or {}).get(rid, '?')}) in {n} file(s)"
                          for rid, n in (std.get("files_by_rule") or {}).items())
        out.append(f"- **Coding standard (PEP 8):** {std.get('files_with_issues') or 0} Python file(s) with issues"
                   + (f": {rules}" if rules else ""))
    tools = code.get("tools") or {}
    if tools:
        out.append("- **Code tools:** " + "; ".join(_tool_label(n, t) for n, t in tools.items() if isinstance(t, dict)))
    for name in (code.get("dependencies") or {}).get("files") or []:  # file names from the upload, shown as code
        clean = _shown_name(name)
        out.append(f"  - requirements file read by pip-audit: `{clean}`")
    return out


def _code_sast_markdown(code: dict | None) -> list[str]:
    """The scan's code SAST step (same report): origin, counts and language coverage. The analysis
    covers Python, Java, JavaScript / TypeScript and PHP; files in other languages are shown as partial coverage."""
    if not isinstance(code, dict) or not code:
        return []
    out = ["", "#### Source code (code SAST step, same report)",
           f"- **Code:** {_code_origin(code)}",
           (f"- **Analysed:** {code.get('source_files') or 0} source file(s), {code.get('findings') or 0} finding(s), "
           f"{code.get('sandbox') or '?'} sandbox")]
    out += _languages_md(code)
    out += _standard_tools_md(code)
    return out


def _tool_label(name: str, info: dict) -> str:
    """'bandit 1.9.4: ok, 3 finding(s)' / 'semgrep: not_installed' (only status ok means the tool ran)."""
    version = f" {info['version']}" if info.get("version") else ""
    count = f", {info.get('findings') or 0} finding(s)" if info.get("status") == "ok" else ""
    return f"{name}{version}: {info.get('status')}{count}"


def _compact_findings(r: dict, root) -> list[str]:
    """Findings with the same severity and title as one line, a heading per severity."""
    groups = _group_findings(r.get("findings") or [], root)
    lines: list[str] = []
    lines.append(f"findings ({len(groups)} distinct issues), grouped by severity:")
    current = None
    for (sev, title), g in sorted(groups.items(), key=lambda kv: (
            _SEV_ORDER.index(kv[0][0]) if kv[0][0] in _SEV_ORDER else 9, str(kv[0][1]))):
        if sev != current:  # a heading per severity keeps the model from mixing levels
            current = sev
            n = sum(x["n"] for (s2, _), x in groups.items() if s2 == sev)
            lines.append(f"{str(sev).upper()} severity ({n} finding(s); report these only as {sev}):")
        lines.append(_finding_group_line(sev, title, g))
    return lines


def _group_findings(findings: list, root) -> dict[tuple, dict]:
    """{(severity, title): {"n", "urls" (short, in-scope paths), "f" (the first finding)}}."""
    from urllib.parse import urlsplit

    groups: dict[tuple, dict] = {}
    for f in findings:
        g = groups.setdefault((f.get("severity"), f.get("title")), {"n": 0, "urls": [], "f": f})
        g["n"] += 1
        u = urlsplit(str(f.get("affected_url") or ""))
        short = (u.path or "/") + (f"?{u.query}" if u.query else "") if u.netloc == root.netloc else str(
            f.get("affected_url") or "")
        if short and short not in g["urls"]:
            g["urls"].append(short)
    return groups


def _finding_group_line(sev, title, g: dict) -> str:
    f = g["f"]
    urls = ", ".join(g["urls"][:3]) + (f" (+{len(g['urls']) - 3} more)" if len(g["urls"]) > 3 else "")
    fix = " ".join(str(f.get("recommendation") or "").split())[:160]
    return (f"- [{str(sev).upper()}] {title}" + (f" x{g['n']}" if g["n"] > 1 else "")
            + f" | {f.get('cwe') or 'no CWE'} | confidence {f.get('confidence')} | at {urls or '-'}"
            + (f" | fix: {fix}" if fix else ""))


def _compact_code(code: dict) -> list[str]:
    """The code SAST step; file names keep their untrusted markers."""
    lines: list[str] = []
    langs = code.get("languages") or {}
    lines.append(f"source code (code_sast step, same report): {_code_origin(code)} | "
                 f"{code.get('source_files') or 0} file(s), {code.get('findings') or 0} finding(s) | "
                 f"languages: {langs.get('by_language')} | {langs.get('verdict') or code.get('language_notice')}")
    if langs.get("partial"):
        lines.append("partial coverage (no rules of its own; findings there are low confidence): "
                     + "; ".join(str(n) for n in langs["partial"][:20]))
    std = code.get("coding_standard") or {}
    if std.get("standard"):
        lines.append(f"coding standard (PEP 8; STYLE_* findings are info/low): "
                     f"{std.get('files_with_issues') or 0} file(s) with issues, by rule: {std.get('files_by_rule')}")
    tools = code.get("tools") or {}
    if tools:  # only status ok means the tool ran; pip-audit audits exact pins only
        lines.append("code tools (only status ok ran; never call a tool that did not run clean): "
                     + "; ".join(_tool_label(n, t) for n, t in tools.items() if isinstance(t, dict)))
        pip = tools.get("pip-audit") or {}
        if pip.get("unpinned"):
            lines.append(f"pip-audit: {pip['unpinned']} dependenc(ies) not pinned to one version, not audited")
    if langs.get("warnings"):
        lines.append("executable / script files (level warning: tell the user to review them; "
                     "level note: shell scripts, mention briefly): "
                     + "; ".join(str(n) for n in langs["warnings"][:20]))
    return lines


def _compact_flags(r: dict) -> list[str]:
    lines: list[str] = []
    levels = r.get("red_flags_by_level") or {}
    if levels:
        for lv, name in (("error", "red flag (error)"), ("warn", "red flag (warning)"), ("note", "note (scope, not a failure)")):
            for flag in levels.get(lv) or []:
                lines.append(f"{name}: {flag}")
    else:
        for flag in r.get("red_flags") or []:
            lines.append(f"red flag: {flag}")
    return lines


def compact_scan_result(r: dict) -> str:
    """A finished get_scan result in a compact text form for the model.

    Findings with the same severity and title are one line (count, CWE, up to three
    URLs, the fix); evidence stays in the report files. Executive summary and evidence
    come from the scanned site, so the untrusted-content markers are kept."""
    from urllib.parse import urlsplit

    target = str(r.get("target_url") or "")
    root = urlsplit(target)
    lines = [(f"scan_id: {r.get('scan_id')} | status: {r.get('status')} | target: {target} | "
              f"tested: {scope_label(r)} | "
              f"profile: {r.get('profile')} | pages crawled: {r.get('pages_crawled')} | "
              f"duration: {r.get('elapsed_seconds')}s | signed in: {r.get('signed_in')}"),
             f"severity counts: {r.get('severity_counts')} | findings total: {r.get('findings_total')}"
             + (f" | not returned: {r['findings_omitted']}" if r.get("findings_omitted") else "")]
    if r.get("error"):
        lines.append(f"error: {r['error']}")
    lines += _compact_findings(r, root)
    code = r.get("code_sast") or {}
    if code:
        lines += _compact_code(code)
    lines += _compact_flags(r)
    if r.get("executive_summary"):
        lines.append("executive summary: " + " ".join(str(r["executive_summary"]).split())[:1500])
    if r.get("report_files"):
        lines.append("report files: " + json.dumps(r["report_files"], ensure_ascii=False))
    if r.get("audit"):
        a = r["audit"]
        lines.append(f"audit record: seq {a.get('seq')}, outcome {a.get('outcome')}" if isinstance(a, dict)
                     else f"audit record: {a}")
    return "\n".join(lines)


def summarization_middleware(summary_model=None):
    """Long conversations: older messages are replaced by a short summary (own prompt file,
    small reply budget) once the history passes SUMMARIZE_AT tokens; the latest
    KEEP_MESSAGES stay word for word. Tool calls are never split from their results."""
    from langchain.agents.middleware import SummarizationMiddleware

    model = summary_model or make_llm(load_settings(), max_tokens=SUMMARY_MAX_TOKENS)
    scale = context_scale()
    return SummarizationMiddleware(model=model, trigger=("tokens", SUMMARIZE_AT * scale),
                                   keep=("messages", KEEP_MESSAGES), summary_prompt=load_prompt("summary_prompt"),
                                   trim_tokens_to_summarize=TRIM_TO_SUMMARIZE * scale)


def tool_availability_note(active: list[str], inactive: dict[str, str]) -> str:
    """Appended to the system prompt: which tools are active now, which are not and why, and what to
    answer when a request needs one that is not active."""
    note = f"Tools active now: {', '.join(active) or 'none'}."
    if inactive:
        note += " Not active now: " + "; ".join(f"{n} ({why})" for n, why in sorted(inactive.items())) + "."
    return note + (" Any tool not active now must never be called. When the user asks for something that "
                   "needs a tool that is not active, do not call it and do not guess its result: answer that "
                   "you cannot process this request now because that tool (name it) is not active, and that "
                   "it works again once it is active (the MCP panel at the top of the page shows every tool).")


def build_offline_agent(model=None, summary_model=None, checkpointer=None):
    """The agent for messages while MCP is down: no tools, offline_prompt.md (ordinary questions only;
    anything about a scan gets the "cannot process this request now" answer)."""
    from langchain.agents import AgentState, create_agent
    from langgraph.checkpoint.memory import InMemorySaver

    return create_agent(
        model=model or make_llm(load_settings()),
        tools=[],
        system_prompt=load_prompt("offline_prompt"),
        middleware=[summarization_middleware(summary_model or model)],
        state_schema=AgentState,
        checkpointer=checkpointer or InMemorySaver(),
    )


def build_agent(tools: list, extra_middleware: list | None = None, model=None, summary_model=None,
                checkpointer=None, inactive: dict[str, str] | None = None):
    """create_agent with AgentState, an in-memory checkpointer, human approval and
    summarization of long conversations."""
    from langchain.agents import AgentState, create_agent
    from langchain.agents.middleware import ClearToolUsesEdit, ContextEditingMiddleware
    from langgraph.checkpoint.memory import InMemorySaver

    names = [getattr(t, "name", str(t)) for t in tools]
    tool_note = "\n\n" + tool_availability_note(names, inactive or {})
    return create_agent(
        model=model or make_llm(load_settings()),
        tools=tools,
        system_prompt=load_prompt() + tool_note,
        middleware=[summarization_middleware(summary_model or model), hitl_middleware(),
                    # after_model hooks run in reverse order: this one (listed after hitl) runs before the
                    # approval card is built, so a .git link the model left out is shown and approved
                    named_code_middleware(),
                    tool_guard_middleware(),
                    # keep only the latest tool output once the history grows (token limit)
                    ContextEditingMiddleware(edits=[ClearToolUsesEdit(trigger=CLEAR_TOOLS_AT * context_scale(), keep=1)]),
                    # a 413 (request above the model's limit): tool results summarized smaller, retried
                    context_fit.fit_model_call_middleware(summary_model or _summary_model(),
                                                          delay=context_fit.summary_delay(load_settings()),
                                                          max_tokens=load_settings().reply_max_tokens),
                    *(extra_middleware or [])],
        state_schema=AgentState,
        checkpointer=checkpointer or InMemorySaver(),  # a provider switch keeps the conversation
    )


# =============================================================================
# Turn engine: stream, pause for approval, resume
# =============================================================================
Emit = Callable[[dict], None]


def decisions_from_answers(requests: list[dict], answers: list[dict]) -> list[dict]:
    """Reviewer answers -> HumanInTheLoopMiddleware decisions.

    answer = {"type": "approve"} | {"type": "reject", "message": "..."} |
             {"type": "edit", "args": {...}}
    Approving or editing start_scan sets authorization_confirmed=true: the human's
    approval is the confirmation, never the model's own argument."""
    out = []
    for req, ans in zip(requests, answers, strict=True):
        kind = ans.get("type")
        name, args = req["name"], dict(req.get("args") or {})
        if kind == "reject":
            out.append({"type": "reject", "message": ans.get("message")
                        or f"The user rejected {name}. Do not retry it unless they ask."})
            continue
        if kind == "edit":
            args = dict(ans.get("args") or args)
        elif kind != "approve":
            raise ValueError(f"unknown decision {kind!r}")
        if name == "start_scan":
            args["authorization_confirmed"] = True
            out.append({"type": "edit", "edited_action": {"name": name, "args": args}})
        elif kind == "edit":
            out.append({"type": "edit", "edited_action": {"name": name, "args": args}})
        else:
            out.append({"type": "approve"})
    return out


_LIMIT_RE = re.compile(r"(requests|tokens) per (minute|day) \((RPM|RPD|TPM|TPD)\): Limit (\d+), Used (\d+)"
                       r"(?:, Requested (\d+))?", re.IGNORECASE)
_WAIT_RE = re.compile(r"try again in (?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?", re.IGNORECASE)
_LIMIT_NAMES = {"TPD": "daily token limit", "TPM": "per-minute token limit", "RPD": "daily request limit",
                "RPM": "per-minute request limit"}


def _wait_text(seconds: float) -> str:
    seconds = max(0, round(seconds))
    if seconds >= 3600:
        return f"{seconds // 3600} h {seconds % 3600 // 60} min"
    if seconds >= 60:
        return f"{seconds // 60} min {seconds % 60} s"
    return f"{seconds} s"


def _caused_by(exc: BaseException, kind: type) -> bool:
    seen = 0
    cur: BaseException | None = exc
    while cur is not None and seen < 10:
        if isinstance(cur, kind):
            return True
        cur = cur.__cause__ or cur.__context__
        seen += 1
    return False


def _daily_cap_error(who: str) -> dict:
    setting = "OPENROUTER_DAILY_MAX_CALLS" if who == "OpenRouter" else "GROQ_DAILY_MAX_CALLS"
    now = datetime.now(UTC)
    midnight = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return {"kind": "rate_limit", "limit": "daily_cap", "provider": who,
            "retry_after_seconds": round((midnight - now).total_seconds()),
            "text": f"Today's {who} call cap ({setting} in the repo's .env) is used up, shared with the "
                    "scanner. The chat model cannot answer until 00:00 UTC."}


def _retry_after(exc: BaseException, raw: str) -> float | None:
    """Seconds to wait: the error text's "try again in ..." wins over the retry-after header."""
    retry = None
    # Groq/OpenAI SDK errors: exc.response.headers; OpenRouter SDK errors: exc.headers
    headers = getattr(getattr(exc, "response", None), "headers", None) or getattr(exc, "headers", None) or {}
    with contextlib.suppress(TypeError, ValueError):
        after = headers.get("retry-after")
        retry = float(after) if after else None
    m = _WAIT_RE.search(raw)
    if m and any(m.groups()):
        retry = int(m.group(1) or 0) * 3600 + int(m.group(2) or 0) * 60 + float(m.group(3) or 0)
    return retry


def _rate_limit_error(exc: BaseException, raw: str, who: str) -> dict:
    retry = _retry_after(exc, raw)
    lim = _LIMIT_RE.search(raw)
    code = lim.group(3).upper() if lim else ("RPD" if "per-day" in raw.lower() else None)  # OpenRouter free-models-per-day
    name = _LIMIT_NAMES.get(code or "", "rate limit")
    usage = f" ({int(lim.group(5)):,} of {int(lim.group(4)):,} used)" if lim else ""
    if code in ("TPD", "RPD"):
        text = f"{who}'s {name} for this API key is used up{usage}. The chat model cannot answer until it resets."
    else:
        text = f"{who}'s {name} was reached{usage}. Wait a moment, then send your message again."
    if retry:
        text += f" Try again in about {_wait_text(retry)}."
    return {"kind": "rate_limit", "limit": code, "provider": who,
            "retry_after_seconds": round(retry) if retry else None, "text": text}


def describe_error(exc: BaseException) -> dict:
    """A turn's error as a short, safe message for the user.

    Provider rate limits (Groq, OpenRouter) become {"kind": "rate_limit", "limit": "TPD", "retry_after_seconds": ...}
    with a plain explanation; the provider's raw text (organization id, billing links) is
    never shown. Other errors keep only their type and a clipped message."""
    status = getattr(exc, "status_code", None) or getattr(getattr(exc, "response", None), "status_code", None)
    raw = str(exc)
    try:
        who = load_settings().provider_name
    except Exception:  # noqa: BLE001 - a message is still shown
        who = "The LLM provider"
    key_name = "OPENROUTER_API_KEY" if who == "OpenRouter" else "GROQ_API_KEY"
    if "daily cap reached" in raw or _caused_by(exc, llm_quota.QuotaExhausted):
        return _daily_cap_error(who)
    if status == 429 or "rate_limit_exceeded" in raw or type(exc).__name__ == "RateLimitError":
        return _rate_limit_error(exc, raw, who)
    if status == 413 or "Request too large" in raw:
        return {"kind": "too_large", "text": "That request was still too large for the model's token limit "
                                             "after summarizing the tool results three times. Start a new chat "
                                             "(New chat) or ask for less at once."}
    if status in (401, 403) and type(exc).__module__.startswith(("groq", "openrouter")):
        return {"kind": "llm_auth", "text": f"{who} rejected the API key. Check {key_name} in the repo's .env."}
    if type(exc).__name__ in ("APIConnectionError", "APITimeoutError", "ConnectError", "ReadTimeout",
                              "ConnectTimeout"):
        return {"kind": "llm_unreachable", "text": f"Could not reach {who} (network or timeout). Try again."}
    return {"kind": "error", "text": f"{type(exc).__name__}: {raw[:300]}"}


class Engine:
    """Runs one chat thread at a time per thread_id; emits UI-neutral events:

    tool_call, tool_result, progress, approval, answer, error, done."""

    def __init__(self, agent, recursion_limit: int = 80):
        # agent None = no MCP tools yet: chatbot.attach_tools builds it once the scanner's MCP answers
        self.agent = agent
        self.recursion_limit = recursion_limit
        self.checkpointer = getattr(agent, "checkpointer", None)  # one conversation store for every rebuild
        self.tools: list = []
        # MCP state; an Engine built with an agent (tests, console) starts "up".
        self.mcp: dict[str, Any] = {"enabled": True, "status": "up" if agent is not None else "connecting",
                                    "detail": "", "since": time.time(), "endpoint": "", "required_down": []}
        # per chat tool: {name, required, enabled, status up|off|down, why} (chatbot.tool_states)
        self.tool_states: list[dict] = []
        self.inactive: dict[str, str] = {}  # tool -> why it is not active (told to the model)
        # optional (name, enabled) -> None: the page's per-tool switch (chatbot.McpWatcher.switch_tool)
        self.switch_tool: Callable[[str, bool], None] | None = None
        self.scanner_llm: Callable[..., dict] | None = None  # the scanner's GET/POST /api/llm
        self.pending: dict[str, list[dict]] = {}  # thread -> action requests awaiting review
        self.policy: Callable[..., Any] | None = None  # optional async () -> dict: scan_policy (no LLM)
        self.tools_report: dict = {}  # which MCP tools are on / off (chatbot.select_tools)
        # optional async (filename, base64) -> dict: MCP upload_code, called by the UI directly (the
        # archive never passes through the model)
        self.upload: Callable[..., Any] | None = None
        # optional (session_id, filename) -> (status, bytes, content type): a report file from the
        # scanner with this chatbot's token, for the UI's report links (never through the model)
        self.report: Callable[..., Any] | None = None
        # optional async (scan_id, action, code, credentials) -> dict: answer a scan's sign-in pause
        # (MCP submit_sign_in / skip_sign_in), called by the UI directly: codes never reach the model
        self.sign_in: Callable[..., Any] | None = None
        # What the output guardrail checks answers against (no prompt leakage).
        self.prompts = [load_prompt(), load_prompt("summary_prompt"), load_prompt("offline_prompt")]
        # While MCP is down: the tool-less agent for ordinary questions (built on first use, own
        # conversation store: its graph differs from the scan agent's, so they never share a thread)
        self.offline_agent = None
        self.offline_checkpointer = None

    def switch_provider(self, provider: str) -> None:
        """Rebuild the chat agent on another provider; the conversation (checkpointer) is kept."""
        set_provider_override(provider)
        self.offline_agent = None  # rebuilt on the new provider when next needed
        if self.agent is not None:  # no agent before MCP answers: attach_tools builds it on this provider
            self.rebuild(self.tools, self.inactive)

    def rebuild(self, tools: list, inactive: dict[str, str] | None = None) -> None:
        """The chat agent with these tools (and the list of inactive ones, for the prompt), on the same
        conversation store."""
        if self.checkpointer is None:
            from langgraph.checkpoint.memory import InMemorySaver

            self.checkpointer = InMemorySaver()
        self.tools = list(tools)
        self.inactive = dict(inactive or {})
        self.agent = build_agent(self.tools, checkpointer=self.checkpointer, inactive=self.inactive)

    # ------------------------------------------------------------------ MCP state
    @property
    def mcp_up(self) -> bool:
        return bool(self.mcp["enabled"]) and self.mcp["status"] == "up" and self.agent is not None

    def set_mcp(self, status: str, detail: str = "", required_down: list[str] | None = None) -> bool:
        """Record the MCP state; True when it changed (logged once per change)."""
        if status not in MCP_STATES:
            raise ValueError(f"unknown MCP state {status!r}")
        changed = self.mcp["status"] != status
        self.mcp.update(status=status, detail=detail[:300], required_down=list(required_down or []))
        if changed:
            self.mcp["since"] = time.time()
            log.warning("MCP %s%s", status, f": {detail}" if detail else "")
        return changed

    def set_mcp_enabled(self, enabled: bool) -> None:
        """The operator's MCP switch; the watcher connects (or not) on its next check."""
        self.mcp["enabled"] = bool(enabled)
        if not enabled:
            self.set_mcp("off", "switched off by the operator")
        elif self.mcp["status"] == "off":
            self.set_mcp("connecting", "switched on; checking the scanner")

    def unavailable_text(self) -> str | None:
        """The fixed answer while the chat's MCP tools are not usable, else None."""
        if self.mcp_up:
            return None
        if not self.mcp["enabled"]:
            return UNAVAILABLE_TEXT["off"]
        if self.mcp.get("required_down"):
            return REQUIRED_DOWN_TEXT.format(tools=", ".join(self.mcp["required_down"]))
        return UNAVAILABLE_TEXT.get(str(self.mcp["status"]), UNAVAILABLE_TEXT["down"])

    def mcp_view(self) -> dict:
        """For GET /api/info and /api/mcp: state, why, since when, and every chat tool's state."""
        view = {k: self.mcp.get(k) for k in ("enabled", "status", "detail", "since", "endpoint", "required_down")}
        view["ok"] = self.mcp_up
        view["tools"] = [dict(t) for t in self.tool_states]
        return view

    def _offline(self):
        """The tool-less agent for ordinary questions while MCP is down; None when it cannot be built
        (no model): then every message gets the fixed answer, as before."""
        if self.offline_agent is None:
            try:
                if self.offline_checkpointer is None:
                    from langgraph.checkpoint.memory import InMemorySaver

                    self.offline_checkpointer = InMemorySaver()
                self.offline_agent = build_offline_agent(checkpointer=self.offline_checkpointer)
            except Exception as exc:  # noqa: BLE001 - no LLM configured: fixed answers only
                log.warning("No offline agent (%s): fixed answers while MCP is down", exc.__class__.__name__)
                return None
        return self.offline_agent

    def _config(self, thread_id: str) -> dict:
        return {"configurable": {"thread_id": thread_id}, "recursion_limit": self.recursion_limit}

    async def send(self, thread_id: str, text: str, emit: Emit, attachment: dict | None = None) -> None:
        if self.pending.get(thread_id):
            emit({"type": "error", "text": "Answer the pending approval first."})
            return
        # Pre-guardrail: a blocked message never reaches the model or the conversation history.
        verdict = guardrails.check_input(text)
        if not verdict.allowed:
            log.warning("Guardrail blocked a message in %s: %s", thread_id[:12], verdict.category)
            emit({"type": "guardrail", "stage": "input", "category": verdict.category, "text": verdict.message})
            emit({"type": "done", "waiting_for_approval": False})
            return
        content = verdict.text
        unavailable = self.unavailable_text()
        if unavailable:
            # MCP down: anything about a scan (link, host, code, git link, scan words) gets the fixed
            # answer without a model call; other messages get a normal answer from the offline agent
            topic = "attachment" if attachment else guardrails.scan_topic(content)
            offline = None if topic else self._offline()
            if offline is None:
                if topic:
                    log.info("MCP down: %s request in %s answered without the model", topic, thread_id[:12])
                emit({"type": "answer", "text": unavailable, "replaced": False, "unavailable": "mcp",
                      "topic": topic or ""})
                emit({"type": "done", "waiting_for_approval": bool(self.pending.get(thread_id))})
                return
            await self._stream({"messages": [{"role": "user", "content": content}]}, thread_id, emit,
                               agent=offline)
            return
        if attachment:  # added after the input guardrail: these values come from the server, not the user
            content += (f"\n\n[Attached source code: {attachment['filename']} (upload_id {attachment['upload_id']}). "
                        "Call start_scan for the user's site with this upload_id: the code is analysed in the "
                        "scan's code SAST step and reported with the web findings; the reviewer picks website + "
                        "code, website only or code only in the approval card. "
                        f"{LANGUAGE_NOTICE}]")
        await self._stream({"messages": [{"role": "user", "content": content}]}, thread_id, emit)

    async def decide(self, thread_id: str, answers: list[dict], emit: Emit) -> None:
        from langgraph.types import Command

        requests = self.pending.get(thread_id)
        if not requests:
            emit({"type": "error", "text": "Nothing is waiting for approval."})
            return
        unavailable = self.unavailable_text()
        if unavailable:  # the approval stays pending: answer it again once MCP is green
            emit({"type": "error", "kind": "mcp_unavailable", "text": unavailable})
            emit({"type": "done", "waiting_for_approval": True})
            return
        decisions = decisions_from_answers(requests, answers)
        self.pending.pop(thread_id, None)
        await self._stream(Command(resume={"decisions": decisions}), thread_id, emit)

    async def _stream(self, payload, thread_id: str, emit: Emit, agent=None) -> None:
        try:
            async for mode, chunk in (agent or self.agent).astream(payload, self._config(thread_id),
                                                        stream_mode=["updates", "custom", "messages"]):
                if mode == "messages":  # the model's reply, token by token
                    msg, meta = chunk
                    if meta.get("langgraph_node") == "model" and isinstance(msg.content, str) and msg.content:
                        emit({"type": "token", "text": msg.content})
                elif mode == "custom":
                    emit(_custom_event(chunk))
                elif self._emit_updates(chunk, thread_id, emit):
                    return  # paused for the operator's approval
        except Exception as exc:  # noqa: BLE001 - shown to the user; the thread stays usable
            emit({"type": "error", **describe_error(exc)})
        finally:
            emit({"type": "done", "waiting_for_approval": bool(self.pending.get(thread_id))})


    def _emit_updates(self, chunk, thread_id: str, emit: Emit) -> bool:
        """One "updates" chunk as events; True when the run paused for approval."""
        for node, update in (chunk or {}).items():
            if node == "__interrupt__":
                value = update[0].value
                self.pending[thread_id] = value["action_requests"]
                emit({"type": "approval", "requests": value["action_requests"]})
                return True
            for msg in (update or {}).get("messages", []) if isinstance(update, dict) else []:
                self._emit_message(msg, thread_id, emit)
        return False

    def _emit_message(self, msg, thread_id: str, emit: Emit) -> None:
        """A model message (tool calls, the checked answer) or a tool result."""
        from langchain_core.messages import AIMessage, ToolMessage

        if isinstance(msg, ToolMessage):
            emit({"type": "tool_result", "name": msg.name, "status": getattr(msg, "status", "success"),
                  "preview": _content_text(msg.content)[:400]})
            return
        if not isinstance(msg, AIMessage):
            return
        for call in msg.tool_calls:
            emit({"type": "tool_call", "name": call["name"], "args": call["args"]})
        text = _content_text(msg.content).strip()
        if not text or msg.tool_calls:
            return
        # Post-guardrail: no prompt leakage, no secrets in the answer.
        safe, reason = guardrails.check_output(text, self.prompts)
        if reason:
            log.warning("Guardrail changed an answer in %s: %s", thread_id[:12], reason)
            emit({"type": "guardrail", "stage": "output", "category": reason,
                  "text": "The reply was changed by the output guardrail (" + reason.replace("_", " ") + ")."})
        emit({"type": "answer", "text": safe, "replaced": bool(reason)})


def _custom_event(chunk) -> dict:
    """A tool's custom stream event: the verified scan result, a sign-in pause, or progress text."""
    if isinstance(chunk, dict) and "scan_result" in chunk:  # verified block, not model text
        return {"type": "scan_result", "markdown": chunk["scan_result"]}
    if isinstance(chunk, dict) and "sign_in" in chunk:  # a scan waits for SSO / MFA
        return {"type": "sign_in", "request": chunk["sign_in"]}
    return {"type": "progress", "text": str(chunk.get("text") if isinstance(chunk, dict) else chunk)}


# =============================================================================
# Console loop
# =============================================================================
class _Printer:
    """Console output: scan updates as they stream, the reply token by token."""

    def __init__(self):
        self.streaming = False  # in the middle of a streamed reply

    def __call__(self, ev: dict) -> None:
        kind = ev["type"]
        if kind == "token":
            if not self.streaming:
                print("\nAssistant:\n", end="", flush=True)
                self.streaming = True
            print(ev["text"], end="", flush=True)
            return
        if self.streaming:  # reply finished (its full text was already shown)
            print("\n", flush=True)
            self.streaming = False
            if kind == "answer":
                if ev.get("replaced"):  # the streamed text was withdrawn by the output guardrail
                    print(f"[guardrail] The reply above is withdrawn. Instead:\n{ev['text']}\n", flush=True)
                return
        _print_event(ev)


def _print_event(ev: dict) -> None:
    kind = ev["type"]
    if kind == "tool_call":
        args = json.dumps(ev["args"], ensure_ascii=False)
        print(f"  -> {ev['name']}({args[:300]})", flush=True)
    elif kind == "tool_result":
        mark = "!" if ev.get("status") == "error" else "<-"
        print(f"  {mark} {ev['name']}: {ev['preview'][:160].replace(chr(10), ' ')}", flush=True)
    elif kind == "progress":
        print(f"  >> {ev['text']}", flush=True)
    elif kind == "scan_result":
        print("\n" + ev["markdown"] + "\n", flush=True)
    elif kind == "answer":
        print(f"\nAssistant:\n{ev['text']}\n", flush=True)
    elif kind == "error":
        label = "LLM limit" if ev.get("kind") == "rate_limit" else "error"
        print(f"\n[{label}] {ev['text']}\n", flush=True)
    elif kind == "guardrail":
        print(f"\n[guardrail: {ev.get('category')}] {ev['text']}\n", flush=True)


def _ask_review(requests: list[dict]) -> list[dict]:
    answers: list[dict[str, Any]] = []
    for req in requests:
        print("\n" + "=" * 70)
        print(f"APPROVAL NEEDED: {req['name']}")
        print(req.get("description", ""))
        print(f"arguments: {json.dumps(req.get('args'), indent=2, ensure_ascii=False)}")
        while True:
            choice = input("[a]pprove / [e]dit arguments / [r]eject? ").strip().lower()
            if choice in ("a", "approve", "y", "yes"):
                answers.append({"type": "approve"})
            elif choice in ("r", "reject", "n", "no"):
                answers.append({"type": "reject", "message": input("reason (optional): ").strip() or None})
            elif choice in ("e", "edit"):
                raw = input("new arguments as JSON (empty = keep): ").strip()
                try:
                    answers.append({"type": "edit", "args": json.loads(raw) if raw else req.get("args")})
                except json.JSONDecodeError as exc:
                    print(f"not valid JSON: {exc}")
                    continue
            else:
                continue
            break
    print("=" * 70)
    return answers


async def console_loop(engine: Engine, title: str) -> None:
    thread = uuid.uuid4().hex
    print(f"{title}\nType a message (e.g. 'scan https://your-site.example/ with the standard profile', "
          f"'run a demo scan'). Commands: /new (new conversation), /quit.\n")
    while True:
        try:
            text = (await asyncio.to_thread(input, "You: ")).strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not text:
            continue
        if text in ("/quit", "/exit"):
            break
        if text == "/new":
            thread = uuid.uuid4().hex
            print("(new conversation)\n")
            continue
        printer = _Printer()
        await engine.send(thread, text, printer)
        while engine.pending.get(thread):
            answers = await asyncio.to_thread(_ask_review, engine.pending[thread])
            await engine.decide(thread, answers, printer)


# =============================================================================
# JSON API for chatbots/ui (loopback only, shared secret from the UI launcher)
# =============================================================================
# A client (browser, the UI launcher, the scanner) that drops its connection is not an error.
DISCONNECTS = (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)


class QuietConnectionReset(logging.Filter):
    """Drops asyncio's traceback for a peer that closed its connection abruptly (Windows Proactor:
    ``_call_connection_lost`` fails with WinError 10054/10053; a known CPython issue). Every other
    asyncio error is still logged. Same rule as the scanner's ``logging_setup.QuietConnectionReset``."""

    def filter(self, record: logging.LogRecord) -> bool:
        exc = record.exc_info[1] if record.exc_info else None
        return not (isinstance(exc, DISCONNECTS) and "_call_connection_lost" in record.getMessage())


def quiet_connection_resets() -> None:
    """Install QuietConnectionReset on the asyncio logger (once)."""
    asyncio_logger = logging.getLogger("asyncio")
    if not any(isinstance(f, QuietConnectionReset) for f in asyncio_logger.filters):
        asyncio_logger.addFilter(QuietConnectionReset())


class ApiServer:
    """POST /api/send {thread_id, message}, POST /api/decide {thread_id, answers},
    POST /api/upload?thread_id=..&filename=x.zip (raw .zip body; attached to the thread's next
    message), POST /api/detach {thread_id}, GET /api/events?thread_id=..&after=N, GET /api/info.

    Every request needs the header X-Chatbot-Key (CHATBOT_API_KEY, set by the UI
    launcher). Turns run in the background; the UI polls /api/events."""

    def __init__(self, engine: Engine, info: dict, loop: asyncio.AbstractEventLoop):
        self.engine, self.info, self.loop = engine, info, loop
        self.key = os.environ.get("CHATBOT_API_KEY") or ""
        if len(self.key) < 32:
            raise SystemExit("--serve needs CHATBOT_API_KEY (32+ chars); chatbots/ui/serve_ui.py sets it.")
        self.events: dict[str, list[dict]] = {}
        self.busy: set[str] = set()
        self.attachments: dict[str, dict] = {}  # thread -> uploaded archive for its next message
        self.lock = threading.Lock()

    def _emitter(self, thread_id: str) -> Emit:
        def emit(ev: dict) -> None:
            with self.lock:
                if ev["type"] == "done":
                    self.busy.discard(thread_id)
                self.events.setdefault(thread_id, []).append(ev)
        return emit

    def start_turn(self, thread_id: str, coro_factory) -> str | None:
        with self.lock:
            if thread_id in self.busy:
                return "a turn is already running for this conversation"
            self.busy.add(thread_id)
        asyncio.run_coroutine_threadsafe(coro_factory(self._emitter(thread_id)), self.loop)
        return None

    def serve(self, port: int) -> None:
        api = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # quiet
                pass

            def _reply(self, code: int, body: dict) -> None:
                data = json.dumps(body, ensure_ascii=False, default=str).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _authorized(self) -> bool:
                if not secrets.compare_digest(self.headers.get("X-Chatbot-Key", ""), api.key):
                    self._reply(401, {"error": "unauthorized"})
                    return False
                return True

            def _mcp_unavailable(self) -> None:
                self._reply(503, {"error": api.engine.unavailable_text() or "MCP is not available",
                                  "mcp": api.engine.mcp_view()})

            def _switch_mcp(self, body: dict) -> None:
                """{"enabled": bool} switches MCP; {"tool": name, "enabled": bool} one chat tool (until
                restart). Switching off (MCP or a tool) waits until no reply or scan runs; a required tool
                switched off makes MCP red."""
                enabled, tool_name = body.get("enabled"), body.get("tool")
                if not isinstance(enabled, bool) or (tool_name is not None and not isinstance(tool_name, str)):
                    self._reply(400, {"error": 'send {"enabled": true|false} or {"tool": name, "enabled": true|false}'})
                    return
                with api.lock:
                    if not enabled and api.busy:
                        self._reply(409, {"error": "a reply or scan is running; switch it off after it finishes"})
                        return
                    if tool_name is not None:
                        if api.engine.switch_tool is None:
                            self._reply(404, {"error": "tool switches are not available"})
                            return
                        try:
                            api.engine.switch_tool(tool_name, enabled)
                        except ValueError as exc:
                            self._reply(400, {"error": str(exc)[:200]})
                            return
                    else:
                        api.engine.set_mcp_enabled(enabled)
                self._reply(200, api.engine.mcp_view())

            def _switch_llm(self, body: dict) -> None:
                """Groq | OpenRouter for the chat model and the scanner, never during a turn."""
                provider = str(body.get("provider") or "")
                if provider not in PROVIDERS:
                    self._reply(400, {"error": f"provider must be one of {', '.join(PROVIDERS)}"})
                    return
                with api.lock:
                    if api.busy:
                        self._reply(409, {"error": "a reply or scan is running; switch after it finishes"})
                        return
                    api.busy.add("__llm_switch__")
                try:
                    scanner = api.engine.scanner_llm(provider) if api.engine.scanner_llm else None
                    if scanner and scanner.get("error"):
                        self._reply(409 if scanner.get("status") == 409 else 502,
                                    {"error": f"scanner: {scanner['error']}"})
                        return
                    api.engine.switch_provider(provider)
                    log.warning("LLM provider switched to %s (chat model and scanner, until restart)", provider)
                    self._reply(200, {**llm_view(), "busy": False, "scanner": scanner})
                except Exception as exc:  # noqa: BLE001 - reported to the UI
                    self._reply(500, {"error": f"switch failed: {type(exc).__name__}: {str(exc)[:200]}"})
                finally:
                    with api.lock:
                        api.busy.discard("__llm_switch__")

            def do_GET(self):
                if not self._authorized():
                    return
                from urllib.parse import parse_qs, urlsplit

                u = urlsplit(self.path)
                q = parse_qs(u.query)
                if u.path == "/api/info":
                    with api.lock:
                        busy = bool(api.busy)
                    self._reply(200, {**api.info, "busy": busy, "tools": api.engine.tools_report,
                                      "mcp": api.engine.mcp_view()})
                elif u.path == "/api/mcp":
                    self._reply(200, api.engine.mcp_view())
                elif u.path == "/api/pending":  # tool names waiting for approval (the page server charges
                    tid = (q.get("thread_id") or [""])[0][:64]  # an account's scan quota on start approvals)
                    self._reply(200, {"tools": [str(r.get("name")) for r in api.engine.pending.get(tid) or []]})
                elif u.path in ("/api/policy", "/api/report") and not api.engine.mcp_up:
                    self._mcp_unavailable()
                elif u.path == "/api/llm":
                    with api.lock:
                        busy = bool(api.busy)
                    scanner = api.engine.scanner_llm() if api.engine.scanner_llm else None
                    self._reply(200, {**llm_view(), "busy": busy, "scanner": scanner})
                elif u.path == "/api/policy":
                    if api.engine.policy is None:
                        self._reply(404, {"error": "no policy source"})
                        return
                    try:
                        data = asyncio.run_coroutine_threadsafe(api.engine.policy(), api.loop).result(30)
                    except Exception as exc:  # noqa: BLE001 - reported to the UI
                        self._reply(502, {"error": f"scan_policy failed: {type(exc).__name__}"})
                        return
                    profiles = [{"profile": p.get("profile"), "allowed": bool(p.get("allowed")),
                                 "description": str(p.get("description") or "")[:300]}
                                for p in data.get("profiles") or [] if isinstance(p, dict)]
                    self._reply(200, {"allowed_targets": data.get("allowed_targets") or [],
                                      "allowed_targets_setting": data.get("allowed_targets_setting"),
                                      "profiles": profiles})
                elif u.path == "/api/report":
                    report_id = (q.get("id") or [""])[0][:128]
                    if not owns((q.get("tenant") or [LOCAL_TENANT])[0][:160], report_id):
                        self._reply(404, {"error": "report not found"})  # another account's: not revealed
                        return
                    self._report(report_id, (q.get("file") or [""])[0][:20])
                elif u.path == "/api/events":
                    tid = (q.get("thread_id") or [""])[0][:64]
                    after = int((q.get("after") or ["0"])[0] or 0)
                    with api.lock:
                        evs = api.events.get(tid, [])[after:]
                        busy = tid in api.busy
                    self._reply(200, {"events": evs, "next": after + len(evs), "busy": busy,
                                      "scans_started": scans_started(tid),
                                      "pending": api.engine.pending.get(tid) or []})
                else:
                    self._reply(404, {"error": "not found"})

            def _report(self, session_id: str, filename: str) -> None:
                """A report file, raw (the UI launcher serves it at /reports/<id>/<file>)."""
                if api.engine.report is None:
                    self._reply(404, {"error": "reports are not available"})
                    return
                status, body, ctype = api.engine.report(session_id, filename)
                if status != 200:
                    self._reply(status, {"error": "report not found" if status == 404 else "scanner unavailable"})
                    return
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def _upload(self) -> None:
                """Raw .zip -> MCP upload_code (checks again on the server: name, MIME, signature)."""
                from urllib.parse import parse_qs, urlsplit

                q = parse_qs(urlsplit(self.path).query)
                tid = (q.get("thread_id") or [""])[0][:64]
                name = (q.get("filename") or [""])[0][:120]
                length = int(self.headers.get("Content-Length") or 0)
                if not tid or not name.lower().endswith(".zip"):
                    self._reply(400, {"error": "thread_id and a .zip filename are required"})
                    return
                if not set_thread_tenant(tid, (q.get("tenant") or [""])[0]):
                    self._reply(404, {"error": "no such conversation"})
                    return
                if length <= 0:
                    self._reply(400, {"error": "the archive is empty"})
                    return
                if length > MAX_UPLOAD_BYTES:
                    self._reply(413, {"error": f"the archive is {_mb(length)}; at most "
                                               f"{MAX_UPLOAD_BYTES // 1048576} MB can be attached"})
                    return
                data = self.rfile.read(length)
                if not data.startswith(b"PK\x03\x04"):
                    self._reply(415, {"error": "not a zip archive"})
                    return
                if api.engine.upload is None:
                    self._reply(404, {"error": "the scanner does not offer upload_code (admin role needed, or "
                                               "the tool is switched off)"})
                    return
                # Same chat + same file = same key: a re-sent or double-clicked upload reuses the stored
                # one (while no scan has used it yet) instead of storing it twice.
                key = idempotency_key("upload", tid, name, hashlib.sha256(data).hexdigest())
                try:
                    meta = asyncio.run_coroutine_threadsafe(
                        api.engine.upload(name, base64.b64encode(data).decode(), key), api.loop).result(120)
                except Exception as exc:  # noqa: BLE001 - reported to the UI
                    reason = upload_error_text(exc, length)
                    log.warning("Upload of %s failed: %s", name, reason)
                    self._reply(502, {"error": reason})
                    return
                if not isinstance(meta, dict) or not UPLOAD_ID_RE.match(str(meta.get("upload_id") or "")):
                    self._reply(502, {"error": "the scanner refused it: "
                                               + refusal_text(meta if isinstance(meta, dict) else {})})
                    return
                att = {"upload_id": meta["upload_id"], "filename": str(meta.get("filename") or name)[:120],
                       "sha256": str(meta.get("sha256") or "")[:64], "size": length,
                       "language_notice": LANGUAGE_NOTICE}
                note_owned(tenant_of(tid), att["upload_id"])
                with api.lock:
                    api.attachments[tid] = att
                self._reply(201, att)

            def _sign_in(self, body: dict) -> None:
                """A scan's sign-in pause: skip, MFA code or a session credential profile -> MCP."""
                scan_id = str(body.get("scan_id") or "")
                action = str(body.get("action") or "")
                code = body.get("code") or None
                cred = body.get("credentials") or None
                if not SCAN_ID_RE.match(scan_id) or action not in ("skip", "mfa_code", "session"):
                    self._reply(400, {"error": "scan_id and action (skip, mfa_code, session) are required"})
                    return
                tid = str(body.get("thread_id") or "")[:64]
                if not (set_thread_tenant(tid, body.get("tenant")) and owns(tenant_of(tid), scan_id)):
                    self._reply(404, {"error": "no such scan in this conversation's account"})
                    return
                if action == "mfa_code" and not (isinstance(code, str) and MFA_CODE_RE.match(code.strip())):
                    self._reply(400, {"error": "the code must be 4-12 letters or digits"})
                    return
                if action == "session" and not (isinstance(cred, str) and PROFILE_RE.match(cred.strip())):
                    self._reply(400, {"error": "name the session credential profile the operator stored"})
                    return
                if api.engine.sign_in is None:
                    self._reply(404, {"error": "the scanner does not offer submit_sign_in"})
                    return
                try:
                    result = asyncio.run_coroutine_threadsafe(api.engine.sign_in(
                        scan_id, action, code.strip() if code else None, cred.strip() if cred else None),
                        api.loop).result(30)
                except Exception as exc:  # noqa: BLE001 - reported to the UI, never the code itself
                    self._reply(502, {"error": f"sign-in answer failed: {type(exc).__name__}"})
                    return
                if not isinstance(result, dict) or "scan_id" not in result:
                    self._reply(409, {"error": "the scanner refused it: " + refusal_text(
                        result if isinstance(result, dict) else {})})
                    return
                self._reply(202, {"ok": True, "status": result.get("status")})

            def do_POST(self):
                if not self._authorized():
                    return
                if (self.path.startswith("/api/upload?") or self.path == "/api/sign_in") and not api.engine.mcp_up:
                    self._mcp_unavailable()  # both go straight to MCP tools
                    return
                if self.path.startswith("/api/upload?"):
                    self._upload()
                    return
                try:
                    length = min(int(self.headers.get("Content-Length") or 0), 64_000)
                    body = json.loads(self.rfile.read(length) or b"{}")
                except (ValueError, json.JSONDecodeError):
                    self._reply(400, {"error": "invalid JSON"})
                    return
                if self.path == "/api/llm" and "scanner_use_llm" in body:
                    # Scanner LLM | No LLM: only scans started after the switch; allowed any time.
                    if not isinstance(body["scanner_use_llm"], bool):
                        self._reply(400, {"error": "scanner_use_llm must be true or false"})
                        return
                    set_scanner_use_llm(body["scanner_use_llm"])
                    log.warning("Scanner LLM steps %s for scans the chatbot starts (until restart)",
                                "on" if body["scanner_use_llm"] else "off")
                    with api.lock:
                        busy = bool(api.busy)
                    self._reply(200, {**llm_view(), "busy": busy})
                    return
                if self.path == "/api/llm":
                    self._switch_llm(body)
                    return
                if self.path == "/api/mcp":
                    self._switch_mcp(body if isinstance(body, dict) else {})
                    return
                tid = str(body.get("thread_id") or "")[:64]
                if not tid:
                    self._reply(400, {"error": "thread_id required"})
                    return
                if not set_thread_tenant(tid, body.get("tenant")):
                    self._reply(404, {"error": "no such conversation"})
                    return
                if self.path == "/api/send":
                    text = str(body.get("message") or "").strip()[:4000]
                    if not text:
                        self._reply(400, {"error": "message required"})
                        return
                    with api.lock:
                        att = api.attachments.pop(tid, None)  # one message per attachment
                    err = api.start_turn(tid, lambda emit: api.engine.send(tid, text, emit, att))
                    if err and att:
                        with api.lock:
                            api.attachments.setdefault(tid, att)
                elif self.path == "/api/detach":
                    with api.lock:
                        api.attachments.pop(tid, None)
                    err = None
                elif self.path == "/api/sign_in":
                    self._sign_in(body)
                    return
                elif self.path == "/api/decide":
                    hold_delegations(tid, body.get("llm_delegations"))  # own-key scans (page server only)
                    answers = body.get("answers")
                    if not isinstance(answers, list) or len(answers) != len(api.engine.pending.get(tid) or []):
                        self._reply(400, {"error": "one answer per pending request is required"})
                        return
                    err = api.start_turn(tid, lambda emit: api.engine.decide(tid, answers, emit))
                else:
                    self._reply(404, {"error": "not found"})
                    return
                self._reply(409 if err else 202, {"error": err} if err else {"ok": True})

        class _Server(ThreadingHTTPServer):
            allow_reuse_address = os.name != "nt"  # never share a port silently on Windows

            def server_bind(self):
                if os.name == "nt":
                    self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                super().server_bind()

            def handle_error(self, request, client_address):
                # A browser that closed its connection mid-request is not an error: no traceback.
                if isinstance(sys.exc_info()[1], (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
                    return
                super().handle_error(request, client_address)

        server = _Server(("127.0.0.1", port), Handler)
        print(f"{self.info.get('name')} API on http://127.0.0.1:{port}", file=sys.stderr, flush=True)
        server.serve_forever()


def run_api(engine_factory, info: dict, port: int) -> None:
    """Run the asyncio loop (agent, tools) in a thread and the HTTP API in the main thread."""
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    holder: dict = {}

    async def setup():
        holder["engine"] = await engine_factory()
        ready.set()

    def run_loop():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(setup())
        loop.run_forever()

    threading.Thread(target=run_loop, daemon=True).start()
    if not ready.wait(300):
        raise SystemExit("chatbot did not start")
    ApiServer(holder["engine"], info, loop).serve(port)
