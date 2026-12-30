"""KeyGuard: guards a pool of API keys for one provider, used in order: key 1 until its daily cap or the provider's own
daily limit, then key 2 from there, and so on (standard library only; usable on its own).

    # .env:  OPENROUTER_API_KEY=key1,key2,key3
    from scopeguard.keyguard import KeyGuard

    guard = KeyGuard.from_env("OPENROUTER", daily_cap=50, path="llm-calls.db")   # 3 keys = 150 calls a day

    # Simplest: call() picks the key, sends, and moves to the next key on a daily-limit error.
    answer = guard.call(lambda key: send_request(key), is_daily_limit=lambda exc: "per-day" in str(exc))

    # Or by hand:
    key = guard.acquire()            # counts one call on the first key with calls left
    ...send the request with key...
    guard.mark_spent(key)            # the provider said this key's daily limit is used up
    guard.status()                   # [{"index": 1, "hint": "sk-...wxyz", "used": 50, "limit": 50, "spent": True}, ...]

From a terminal: ``python -m scopeguard.keyguard OPENROUTER --cap 50 --db llm-calls.db`` prints each key's
hint and today's calls (never a key). Installed with ``pip install pentest-agent`` (Python 3.12-3.14);
this module needs nothing outside the standard library.

Keys are never stored: counts are kept per SHA-256 fingerprint and day (UTC), in a SQLite file shared by
every process that opens the same ``path`` (or in memory without one). ``keys_from_env("OPENROUTER")``
reads ``OPENROUTER_API_KEY=key1,key2,key3`` (one setting, keys separated by commas) from the environment
or a .env file (the environment wins), in that order.
"""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TypeVar

T = TypeVar("T")

__all__ = ["KeyGuard", "KeyPool", "KeysExhausted", "PoolExhausted", "choose", "fingerprint", "hint", "keys_from_env", "split_keys"]

_PLACEHOLDER = re.compile(r"^(test-key.*|your_.*|changeme|xxx+|<.*>)$", re.IGNORECASE)


class KeysExhausted(RuntimeError):
    """Every key of the pool used its daily calls (or was reported spent) today."""


def fingerprint(key: str) -> str:
    """A short id of a key (never the key): its counts are kept under this."""
    return hashlib.sha256(("sg-keypool:" + key.strip()).encode()).hexdigest()[:16]


def hint(key: str) -> str:
    """'sk-...wxyz': enough to recognise a key, never enough to use it."""
    key = key.strip()
    head = key.split("-", 1)[0] + "-" if "-" in key[:6] else key.split("_", 1)[0] + "_" if "_" in key[:6] else key[:3]
    return f"{head}...{key[-4:]}" if len(key) >= 12 else "set"


def usable(key: str | None) -> bool:
    key = str(key or "").strip()
    return bool(key) and not _PLACEHOLDER.match(key) and not any(c.isspace() for c in key)


def unique(keys: Iterable[str | None]) -> list[str]:
    """Usable keys in their order, each once."""
    out: list[str] = []
    for key in keys:
        key = str(key or "").strip()
        if usable(key) and key not in out:
            out.append(key)
    return out


def split_keys(value: str | None) -> list[str]:
    """``key1,key2,key3`` (commas, spaces or semicolons between keys) -> the usable keys, in order, each once."""
    return unique(re.split(r"[,;\s]+", str(value or "")))


def read_env_file(path: str | os.PathLike | None) -> dict[str, str]:
    """KEY=value lines of a .env file (comments, blank lines and ``export`` skipped; quotes removed)."""
    values: dict[str, str] = {}
    if not path:
        return values
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError:
        return values
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, _, value = line.removeprefix("export ").partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        values[name.strip()] = value
    return values


def keys_from_env(prefix: str, environ: Mapping[str, str] | None = None,
                  env_file: str | os.PathLike | None = ".env") -> list[str]:
    """The keys of ``PREFIX_API_KEY=key1,key2,...`` (the environment wins over the .env file)."""
    merged = dict(read_env_file(env_file))
    merged.update(os.environ if environ is None else environ)
    return split_keys(merged.get(f"{prefix.upper()}_API_KEY"))


def choose(used: Sequence[int], cap: int, spent: Sequence[bool]) -> int | None:
    """Index of the key to use: the first one that is not spent and (with a cap) has calls left."""
    for i, (calls, gone) in enumerate(zip(used, spent, strict=True)):
        if not gone and (cap <= 0 or calls < cap):
            return i
    return None


def _today() -> str:
    return datetime.now(UTC).date().isoformat()


class KeyGuard:
    """Keys of one provider, used in order, with a daily cap per key (0 = no cap of our own)."""

    _SCHEMA = ("CREATE TABLE IF NOT EXISTS keypool (day TEXT NOT NULL, pool TEXT NOT NULL, key_id TEXT NOT NULL, "
               "calls INTEGER NOT NULL DEFAULT 0, spent INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, pool, key_id))")

    def __init__(self, keys: Iterable[str], daily_cap: int = 0, path: str | os.PathLike | None = None,
                 name: str = "default") -> None:
        self.keys = unique(keys)
        if not self.keys:
            raise ValueError("the pool needs at least one API key")
        self.daily_cap = max(0, int(daily_cap))
        self.name = name
        self._ids = [fingerprint(k) for k in self.keys]
        self._lock = threading.Lock()
        self._path = str(path) if path else ":memory:"
        self._memory = sqlite3.connect(":memory:", check_same_thread=False) if not path else None
        with self._connect() as con:
            con.execute(self._SCHEMA)

    @classmethod
    def from_env(cls, prefix: str, daily_cap: int = 0, path: str | os.PathLike | None = None, *,
                 environ: Mapping[str, str] | None = None, env_file: str | os.PathLike | None = ".env",
                 name: str | None = None) -> KeyGuard:
        """A pool of ``PREFIX_API_KEY=key1,key2,...`` (environment first, then the .env file); the pool's
        name defaults to the prefix, so pools of two providers can share one ``path``."""
        return cls(keys_from_env(prefix, environ=environ, env_file=env_file), daily_cap=daily_cap, path=path,
                   name=name or prefix.lower())

    def __len__(self) -> int:
        return len(self.keys)

    def __repr__(self) -> str:  # never the keys themselves
        return f"KeyGuard(name={self.name!r}, keys={len(self.keys)}, daily_cap={self.daily_cap})"

    def _connect(self) -> sqlite3.Connection:
        if self._memory is not None:
            return self._memory
        con = sqlite3.connect(self._path, timeout=30, isolation_level=None)
        con.execute("PRAGMA busy_timeout = 30000")
        return con

    def _rows(self, con: sqlite3.Connection, day: str) -> tuple[list[int], list[bool]]:
        found = {kid: (calls, bool(spent)) for kid, calls, spent in con.execute(
            "SELECT key_id, calls, spent FROM keypool WHERE day = ? AND pool = ?", (day, self.name))}
        return [found.get(k, (0, False))[0] for k in self._ids], [found.get(k, (0, False))[1] for k in self._ids]

    def _write(self, fn):
        with self._lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                result = fn(con, _today())
                con.execute("COMMIT")
                return result
            except BaseException:
                con.execute("ROLLBACK")
                raise
            finally:
                if con is not self._memory:
                    con.close()

    def acquire(self) -> str:
        """The key to send the next request with; one call is counted on it first."""
        def take(con: sqlite3.Connection, day: str) -> str:
            used, spent = self._rows(con, day)
            index = choose(used, self.daily_cap, spent)
            if index is None:
                raise KeysExhausted(f"all {len(self.keys)} key(s) of pool {self.name!r} are used up today")
            con.execute("INSERT INTO keypool (day, pool, key_id, calls) VALUES (?, ?, ?, 1) ON CONFLICT "
                        "(day, pool, key_id) DO UPDATE SET calls = calls + 1", (day, self.name, self._ids[index]))
            return self.keys[index]

        result: str = self._write(take)
        return result

    def mark_spent(self, key: str) -> None:
        """The provider said this key's daily limit is used up: the next ``acquire`` takes the next key."""
        kid = fingerprint(key)
        if kid not in self._ids:
            return
        self._write(lambda con, day: con.execute(
            "INSERT INTO keypool (day, pool, key_id, spent) VALUES (?, ?, ?, 1) ON CONFLICT (day, pool, key_id) "
            "DO UPDATE SET spent = 1", (day, self.name, kid)))

    def status(self) -> list[dict]:
        """Per key, in order: index (1-based), hint, calls today, the cap and whether it is spent."""
        with self._lock:
            con = self._connect()
            try:
                used, spent = self._rows(con, _today())
            finally:
                if con is not self._memory:
                    con.close()
        return [{"index": i + 1, "hint": hint(k), "used": used[i], "limit": self.daily_cap or None,
                 "spent": spent[i] or bool(self.daily_cap and used[i] >= self.daily_cap)}
                for i, k in enumerate(self.keys)]

    def call(self, send: Callable[[str], T], *, is_daily_limit: Callable[[BaseException], bool] = lambda exc: False
             ) -> T:
        """``send(key)`` with the pool's current key; when it raises an error ``is_daily_limit`` accepts, that
        key is marked spent and the call is sent again with the next key. Other errors are raised as they
        are; ``KeysExhausted`` when no key is left."""
        for _ in range(len(self.keys)):
            key = self.acquire()
            try:
                return send(key)
            except Exception as exc:
                if not is_daily_limit(exc):
                    raise
                self.mark_spent(key)
        raise KeysExhausted(f"every key of pool {self.name!r} reported its daily limit today")

    def remaining(self) -> int | None:
        """Calls left today over every key (None without a cap)."""
        if not self.daily_cap:
            return None
        return sum(0 if s["spent"] else max(0, self.daily_cap - s["used"]) for s in self.status())


# The names of 0.3.36 (scopeguard.keypool): kept so existing code keeps working.
KeyPool = KeyGuard
PoolExhausted = KeysExhausted


def main(argv: Sequence[str] | None = None) -> int:
    """``python -m scopeguard.keyguard PREFIX [--cap N] [--db FILE] [--env-file .env]``: today's use per key."""
    import argparse

    parser = argparse.ArgumentParser(prog="python -m scopeguard.keyguard", description=main.__doc__)
    parser.add_argument("prefix", help="e.g. OPENROUTER or GROQ (reads PREFIX_API_KEY=key1,key2,...)")
    parser.add_argument("--cap", type=int, default=0, help="daily calls per key (0 = no cap)")
    parser.add_argument("--db", default=None, help="the counter file your program uses")
    parser.add_argument("--env-file", default=".env")
    args = parser.parse_args(argv)
    try:
        pool = KeyGuard.from_env(args.prefix, daily_cap=args.cap, path=args.db, env_file=args.env_file)
    except ValueError:
        print(f"No usable key in {args.prefix.upper()}_API_KEY (environment or {args.env_file}).")
        return 1
    print(repr(pool))
    for row in pool.status():
        limit = row["limit"] if row["limit"] is not None else "no cap"
        print(f"  key {row['index']}: {row['hint']}  {row['used']}/{limit} today{'  (spent)' if row['spent'] else ''}")
    left = pool.remaining()
    print(f"  calls left today: {'no cap' if left is None else left}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
