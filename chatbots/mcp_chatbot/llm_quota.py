"""The chat side of the scanner's daily LLM caps (pentest_agent/llm_quota.py; this project never
imports pentest_agent, so the same rules live here, on the same tables).

Counts are kept per UTC day, provider and API key hash (``key_id``: an scrypt fingerprint, never the
key), so a new key counts from 0 on its own. Where they live is read from the repo's main .env, like
the scanner: ``LLM_CALLS_BACKEND`` postgres = the account store's database (``ACCOUNTS_POSTGRES_URL``,
else ``CHECKPOINT_POSTGRES_URL``; tables ``sg_llm_calls_by_key`` / ``sg_llm_calls_by_via``), sqlite =
``LLM_CALLS_DB`` (default ./data/llm/llm_calls.sqlite from the repo root), auto (default) = Postgres
when that URL is set; in auto mode an unreachable Postgres is skipped for ``PG_RETRY_SECONDS`` and
the count goes to SQLite meanwhile. The caps are GROQ_DAILY_MAX_CALLS (default 100) and
OPENROUTER_DAILY_MAX_CALLS (default 50); 0 = no cap. The chat model's httpx clients count every
request in a request hook, SDK retries included, before it is sent; past the cap the hook raises
QuotaExhausted and nothing is sent. Every request is also counted under the entry point "chatbot"
(``*_calls_by_via``; the scanner keeps and prunes it), also for a provider without a cap.
"""
from __future__ import annotations

import contextlib
import functools
import logging
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

log = logging.getLogger("mcp_chatbot.llm_quota")

DEFAULT_LIMITS = {"groq": 100, "openrouter": 50}
SETTING = {"groq": "GROQ_DAILY_MAX_CALLS", "openrouter": "OPENROUTER_DAILY_MAX_CALLS"}
LABELS = {"groq": "Groq", "openrouter": "OpenRouter"}
DEFAULT_DB = "./data/llm/llm_calls.sqlite"
BACKENDS = ("auto", "postgres", "sqlite")
PG_RETRY_SECONDS = 60.0
_PG_LOCK_ID = 7_340_212_911  # the scanner's counter uses the same advisory lock
_PG_TX_TIMEOUTS = "SET LOCAL lock_timeout = '10s'; SET LOCAL statement_timeout = '15s'"
VIA = "chatbot"
# Fixed statements per store (the same as pentest_agent.llm_quota), never built from strings.
_SQL: dict[str, dict[str, Any]] = {
    "sqlite": {
        "init": ("DROP TABLE IF EXISTS llm_calls", "DROP TABLE IF EXISTS llm_keys",
                 ("CREATE TABLE IF NOT EXISTS llm_calls_by_key (day TEXT NOT NULL, provider TEXT NOT NULL, "
                  "key_id TEXT NOT NULL, calls INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, provider, key_id))"),
                 ("CREATE TABLE IF NOT EXISTS llm_calls_by_via (day TEXT NOT NULL, provider TEXT NOT NULL, "
                  "via TEXT NOT NULL, calls INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, provider, via))")),
        "calls": "SELECT calls FROM llm_calls_by_key WHERE day = ? AND provider = ? AND key_id = ?",
        "drop_old_keys": "DELETE FROM llm_calls_by_key WHERE day <> ?",
        "store": ("INSERT INTO llm_calls_by_key (day, provider, key_id, calls) VALUES (?, ?, ?, ?) "
                  "ON CONFLICT (day, provider, key_id) DO UPDATE SET calls = excluded.calls"),
        "count_via": ("INSERT INTO llm_calls_by_via (day, provider, via, calls) VALUES (?, ?, ?, 1) "
                      "ON CONFLICT (day, provider, via) DO UPDATE SET calls = llm_calls_by_via.calls + 1"),
    },
    "postgres": {
        "init": (("CREATE TABLE IF NOT EXISTS sg_llm_calls_by_key (day TEXT NOT NULL, provider TEXT NOT NULL, "
                  "key_id TEXT NOT NULL, calls INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, provider, key_id))"),
                 ("CREATE TABLE IF NOT EXISTS sg_llm_calls_by_via (day TEXT NOT NULL, provider TEXT NOT NULL, "
                  "via TEXT NOT NULL, calls INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, provider, via))")),
        # The tables are kept away from a managed database's Data API roles (as the scanner does).
        "lockdown": """DO $$
DECLARE t text; r record;
BEGIN
  FOREACH t IN ARRAY ARRAY['sg_llm_calls_by_key', 'sg_llm_calls_by_via'] LOOP
    IF to_regclass(format('public.%I', t)) IS NOT NULL THEN
      EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
      FOR r IN SELECT rolname FROM pg_roles WHERE rolname IN ('anonymous', 'authenticated', 'anon') LOOP
        EXECUTE format('REVOKE ALL ON public.%I FROM %I', t, r.rolname);
      END LOOP;
    END IF;
  END LOOP;
END $$;""",
        "calls": "SELECT calls FROM sg_llm_calls_by_key WHERE day = %s AND provider = %s AND key_id = %s",
        "drop_old_keys": "DELETE FROM sg_llm_calls_by_key WHERE day <> %s",
        "store": ("INSERT INTO sg_llm_calls_by_key (day, provider, key_id, calls) VALUES (%s, %s, %s, %s) "
                  "ON CONFLICT (day, provider, key_id) DO UPDATE SET calls = excluded.calls"),
        "count_via": ("INSERT INTO sg_llm_calls_by_via (day, provider, via, calls) VALUES (%s, %s, %s, 1) "
                      "ON CONFLICT (day, provider, via) DO UPDATE SET calls = sg_llm_calls_by_via.calls + 1"),
    },
}


class QuotaExhausted(RuntimeError):
    """Today's daily cap of the provider is used up."""


class CounterUnavailable(OSError):
    """LLM_CALLS_BACKEND=postgres and Postgres cannot be reached."""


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


def backend_from(env: dict) -> str:
    value = str(env.get("LLM_CALLS_BACKEND") or "auto").strip().lower()
    return value if value in BACKENDS else "auto"


def postgres_url_from(env: dict) -> str:
    return str(env.get("ACCOUNTS_POSTGRES_URL") or env.get("CHECKPOINT_POSTGRES_URL") or "").strip()


# --------------------------------------------------------------------------- where the counts live
_lock = threading.Lock()
_store_cfg = {"backend": "auto", "url": ""}
_pool: Any = None
_pool_url = ""
_ready: set[str] = set()
_down_until = 0.0


def configure(backend: str, url: str) -> None:
    """Set the store from the repo's main .env (load_settings calls it)."""
    with _lock:
        _store_cfg["backend"] = backend if backend in BACKENDS else "auto"
        _store_cfg["url"] = url or ""


def backend() -> str:
    choice = _store_cfg["backend"]
    if choice in ("sqlite", "postgres"):
        return choice
    return "postgres" if _store_cfg["url"] and time.monotonic() >= _down_until else "sqlite"


def close_pool() -> None:
    global _pool
    with _lock:
        if _pool is not None:
            with contextlib.suppress(Exception):
                _pool.close()
        _pool = None
        _ready.clear()


def _get_pool() -> Any:
    global _pool, _pool_url
    url = _store_cfg["url"]
    if not url:
        raise CounterUnavailable("LLM_CALLS_BACKEND=postgres needs ACCOUNTS_POSTGRES_URL or CHECKPOINT_POSTGRES_URL")
    with _lock:
        if _pool is not None and _pool_url == url:
            return _pool
        if _pool is not None:
            with contextlib.suppress(Exception):
                _pool.close()
        from psycopg_pool import ConnectionPool

        _pool = ConnectionPool(url, min_size=1, max_size=2, timeout=30, name="scopeguard-chat-llm-calls",
                               max_idle=120, open=True, check=ConnectionPool.check_connection,
                               kwargs={"autocommit": True, "prepare_threshold": None, "connect_timeout": 10,
                                       "keepalives": 1, "keepalives_idle": 30, "keepalives_interval": 10,
                                       "keepalives_count": 3})
        _pool_url = url
        return _pool


class _Conn:
    def __init__(self, raw: Any, kind: str) -> None:
        self.raw, self.kind = raw, kind

    def run(self, op: str, params: tuple = ()) -> Any:
        return self.raw.execute(_SQL[self.kind][op], params)


@contextmanager
def _pg(write: bool) -> Iterator[_Conn]:
    with _get_pool().connection() as raw:
        con = _Conn(raw, "postgres")
        if _pool_url not in _ready:
            for statement in _SQL["postgres"]["init"]:
                raw.execute(statement)
            raw.execute(_SQL["postgres"]["lockdown"])
            _ready.add(_pool_url)
        if write:
            with raw.transaction():
                raw.execute(_PG_TX_TIMEOUTS)
                raw.execute("SELECT pg_advisory_xact_lock(%s)", (_PG_LOCK_ID,))
                yield con
        else:
            yield con


@contextmanager
def _sqlite(path: Path, write: bool) -> Iterator[_Conn]:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30.0, isolation_level=None)
    try:
        for statement in _SQL["sqlite"]["init"]:
            conn.execute(statement)
        if write:
            conn.execute("BEGIN IMMEDIATE")
        try:
            yield _Conn(conn, "sqlite")
        except BaseException:
            if write:
                conn.execute("ROLLBACK")
            raise
        if write:
            conn.execute("COMMIT")
    finally:
        conn.close()


def _pg_errors() -> tuple[type[BaseException], ...]:
    try:
        import psycopg
        import psycopg_pool
    except ImportError:
        return (ImportError,)
    return (psycopg.Error, psycopg_pool.PoolTimeout, psycopg_pool.PoolClosed, ImportError)


def _with_db[T](path: Path, write: bool, fn: Callable[[_Conn], T]) -> T:
    global _down_until
    if backend() == "postgres":
        try:
            with _pg(write) as con:
                return fn(con)
        except QuotaExhausted:
            raise
        except _pg_errors() as exc:
            if _store_cfg["backend"] == "postgres":
                raise CounterUnavailable(f"LLM call counter (PostgreSQL) unavailable: {type(exc).__name__}") from exc
            _down_until = time.monotonic() + PG_RETRY_SECONDS
            log.warning("LLM call counter: PostgreSQL unavailable (%s); counting in %s for %.0fs.",
                        type(exc).__name__, path, PG_RETRY_SECONDS)
    with _sqlite(path, write) as con:
        return fn(con)


# --------------------------------------------------------------------------- counting
def key_id(api_key: str | None) -> str:
    """A short fingerprint of the API key (never the key): the daily count belongs to one key.

    scrypt (fixed salt: the id must be the same in every process, scanner and chatbot alike),
    cached because it is asked for on every LLM call."""
    key = str(api_key or "").strip()
    return _key_fingerprint(key) if key else ""


@functools.lru_cache(maxsize=32)
def _key_fingerprint(key: str) -> str:
    import hashlib

    return hashlib.scrypt(key.encode(), salt=b"sg-llm-key", n=2 ** 14, r=8, p=1, dklen=8).hex()


def _calls(con: _Conn, provider: str, kid: str) -> int:
    row = con.run("calls", (_today(), provider, kid)).fetchone()
    return int(row[0]) if row else 0


def reserve(path: Path, provider: str, cap: int, kid: str = "") -> int:
    """Count one request (also without a cap); returns the calls left after it, -1 without a cap.
    ``kid`` = key_id(api key): each key hash has its own count, so a new key starts at 0."""
    today = _today()

    def take(con: _Conn) -> int:
        n = _calls(con, provider, kid)
        if cap > 0 and n >= cap:
            raise QuotaExhausted(f"{LABELS[provider]} daily cap reached: {n}/{cap} calls today "
                                 f"({SETTING[provider]} in the repo's .env); resets at 00:00 UTC")
        con.run("drop_old_keys", (today,))
        con.run("store", (today, provider, kid, n + 1))
        con.run("count_via", (today, provider, VIA))
        return n

    calls = _with_db(path, True, take)
    return cap - calls - 1 if cap > 0 else -1


def used(path: Path, provider: str, kid: str = "") -> int:
    """Today's calls of ``provider`` with the key whose hash is ``kid``."""
    return _with_db(path, False, lambda con: _calls(con, provider, kid))


# --------------------------------------------------------------------------- key pool
# Several keys per provider (the scanner's pentest_agent/llm_keys.py; the same order and ids):
# OPENROUTER_API_KEY=key1,key2,... / GROQ_API_KEY=key1,key2,... in the repo's main .env. The cap is per key; each
# request is counted on, and sent with, the first key with calls left; a key the provider refused with
# its daily limit is spent for the rest of the day (with a cap: in the shared counter; without one: here).
_PLACEHOLDER = re.compile(r"^(test-key.*|your_.*|changeme|xxx+|<.*>)$", re.IGNORECASE)
_SPENT: set[tuple[str, str, str]] = set()


def pool_from(env: dict, provider: str) -> list[str]:
    """The keys of ``GROQ_API_KEY`` / ``OPENROUTER_API_KEY`` (``key1,key2,...``), in order, each once."""
    keys: list[str] = []
    for key in re.split(r"[,;\s]+", str(env.get(f"{provider.upper()}_API_KEY") or "")):
        if key and not _PLACEHOLDER.match(key) and key not in keys:
            keys.append(key)
    return keys


def reserve_pool(path: Path, provider: str, cap: int, kids: list[str]) -> int:
    """Count one request on the first key of ``kids`` with calls left; returns its index."""
    today = _today()

    def take(con: _Conn) -> int:
        calls = [_calls(con, provider, k) for k in kids]
        for i, (n, kid) in enumerate(zip(calls, kids, strict=True)):
            if (today, provider, kid) not in _SPENT and (cap <= 0 or n < cap):
                con.run("drop_old_keys", (today,))
                con.run("store", (today, provider, kid, n + 1))
                con.run("count_via", (today, provider, VIA))
                return i
        raise QuotaExhausted(f"{LABELS[provider]} daily cap reached: {sum(calls)}/{cap * len(kids)} calls today "
                             f"({len(kids)} key(s), {SETTING[provider]} = {cap} each, in the repo's .env); resets "
                             "at 00:00 UTC" if cap > 0 else
                             f"every {LABELS[provider]} key reported its daily limit today; resets at 00:00 UTC")

    return _with_db(path, True, take)


def mark_spent(path: Path, provider: str, cap: int, kid: str) -> None:
    today = _today()
    _SPENT.add((today, provider, kid))
    if cap > 0:
        _with_db(path, True, lambda con: con.run("store", (today, provider, kid, max(_calls(con, provider, kid), cap))))


def used_pool(path: Path, provider: str, kids: list[str]) -> int:
    return _with_db(path, False, lambda con: sum(_calls(con, provider, k) for k in kids))


def _daily_limit_text(text: str) -> bool:
    return "(TPD)" in text or "(RPD)" in text or "per-day" in text.lower()


def http_clients(path: Path, provider: str, cap: int, api_key: str | list[str] = "") -> tuple:
    """A sync and an async httpx client that count every request before sending it and send it with the
    pool's chosen key (``api_key``: one key or the pool, in order)."""
    import httpx

    keys = [api_key] if isinstance(api_key, str) else list(api_key)
    kids = [key_id(k) for k in keys] or [""]

    def pick(request) -> None:
        index = reserve_pool(path, provider, cap, kids)
        if keys:
            request.headers["Authorization"] = f"Bearer {keys[index]}"
        request.extensions["sg_key_index"] = index

    def spent(response, body: bytes) -> None:
        index = response.request.extensions.get("sg_key_index")
        if response.status_code == 429 and index is not None and _daily_limit_text(body[:4000].decode("utf-8", "replace")):
            mark_spent(path, provider, cap, kids[index])
            log.warning("%s key %d reached its daily limit; the next key of the pool takes over.", LABELS[provider],
                        index + 1)

    def hook(request) -> None:
        pick(request)

    def rhook(response) -> None:
        if response.status_code == 429:
            spent(response, response.read())

    async def ahook(request) -> None:
        import asyncio

        await asyncio.to_thread(pick, request)  # a database round trip: off the event loop

    async def arhook(response) -> None:
        import asyncio

        if response.status_code == 429:
            await asyncio.to_thread(spent, response, await response.aread())

    return (httpx.Client(event_hooks={"request": [hook], "response": [rhook]}),
            httpx.AsyncClient(event_hooks={"request": [ahook], "response": [arhook]}))
