"""The chat side of the scanner's daily LLM caps (pentest_agent/llm_quota.py; this project never
imports pentest_agent, so the same rules live here, on the same SQLite file and schema).

LLM_CALLS_DB (the repo's main .env, default ./data/llm/llm_calls.sqlite from the repo root) holds
one row per (UTC day, provider); every write deletes earlier days. The caps are
GROQ_DAILY_MAX_CALLS (default 100) and OPENROUTER_DAILY_MAX_CALLS (default 50); 0 = no cap. The
chat model's httpx clients count every request in a request hook, SDK retries included, before it
is sent; past the cap the hook raises QuotaExhausted and nothing is sent. Every request is also
counted under the entry point "chatbot" (table llm_calls_by_via, the scanner keeps and prunes it), so
the console, MCP scan_policy and A2A show the chatbot's calls next to their own; calls are counted
also for a provider without a cap.
"""
from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_LIMITS = {"groq": 100, "openrouter": 50}
SETTING = {"groq": "GROQ_DAILY_MAX_CALLS", "openrouter": "OPENROUTER_DAILY_MAX_CALLS"}
LABELS = {"groq": "Groq", "openrouter": "OpenRouter"}
DEFAULT_DB = "./data/llm/llm_calls.sqlite"
_SCHEMA = ("CREATE TABLE IF NOT EXISTS llm_calls (day TEXT NOT NULL, provider TEXT NOT NULL, "
           "calls INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, provider))")
_SCHEMA_BY_VIA = ("CREATE TABLE IF NOT EXISTS llm_calls_by_via (day TEXT NOT NULL, provider TEXT NOT NULL, "
                  "via TEXT NOT NULL, calls INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, provider, via))")
VIA = "chatbot"


class QuotaExhausted(RuntimeError):
    """Today's daily cap of the provider is used up."""


def _today() -> str:
    return datetime.now(UTC).date().isoformat()


def limit_from(env: dict, provider: str) -> int:
    value = env.get(SETTING[provider])
    try:
        return max(0, int(value)) if value not in (None, "") else DEFAULT_LIMITS[provider]
    except ValueError:
        return DEFAULT_LIMITS[provider]


def path_from(env: dict, repo: Path) -> Path:
    p = Path(env.get("LLM_CALLS_DB") or DEFAULT_DB).expanduser()
    return p if p.is_absolute() else (repo / p).resolve()


@contextmanager
def _db(path: Path, write: bool) -> Iterator[sqlite3.Connection]:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30.0, isolation_level=None)
    try:
        conn.execute(_SCHEMA)
        conn.execute(_SCHEMA_BY_VIA)
        if write:
            conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except BaseException:
            if write:
                conn.execute("ROLLBACK")
            raise
        if write:
            conn.execute("COMMIT")
    finally:
        conn.close()


def _calls(conn: sqlite3.Connection, provider: str) -> int:
    row = conn.execute("SELECT calls FROM llm_calls WHERE day = ? AND provider = ?",
                       (_today(), provider)).fetchone()
    return int(row[0]) if row else 0


def reserve(path: Path, provider: str, cap: int) -> int:
    """Count one request (also without a cap); returns the calls left after it, -1 without a cap."""
    today = _today()
    with _db(path, write=True) as conn:
        calls = _calls(conn, provider)
        if cap > 0 and calls >= cap:
            raise QuotaExhausted(f"{LABELS[provider]} daily cap reached: {calls}/{cap} calls today "
                                 f"({SETTING[provider]} in the repo's .env); resets at 00:00 UTC")
        conn.execute("DELETE FROM llm_calls WHERE day <> ?", (today,))
        conn.execute("INSERT INTO llm_calls (day, provider, calls) VALUES (?, ?, ?) "
                     "ON CONFLICT (day, provider) DO UPDATE SET calls = excluded.calls", (today, provider, calls + 1))
        conn.execute("INSERT INTO llm_calls_by_via (day, provider, via, calls) VALUES (?, ?, ?, 1) "
                     "ON CONFLICT (day, provider, via) DO UPDATE SET calls = calls + 1", (today, provider, VIA))
    return cap - calls - 1 if cap > 0 else -1


def used(path: Path, provider: str) -> int:
    with _db(path, write=False) as conn:
        return _calls(conn, provider)


def http_clients(path: Path, provider: str, cap: int) -> tuple:
    """A sync and an async httpx client that count every request before sending it."""
    import httpx

    def hook(request) -> None:
        reserve(path, provider, cap)

    async def ahook(request) -> None:
        reserve(path, provider, cap)

    return (httpx.Client(event_hooks={"request": [hook]}),
            httpx.AsyncClient(event_hooks={"request": [ahook]}))
