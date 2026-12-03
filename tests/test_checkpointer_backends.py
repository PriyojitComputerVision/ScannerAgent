"""Checkpoint stores: Postgres, SQLite or memory, with "auto" falling back in that order, never leaking
the database password. A real Postgres round trip runs when SCOPEGUARD_TEST_POSTGRES_URL is set (CI)."""
from __future__ import annotations

import asyncio
import logging
import operator
import os
import sys
import time
from typing import Annotated, TypedDict

import pytest
from pydantic import SecretStr

from pentest_agent import checkpointer, event_loop
from pentest_agent.config import settings

SECRET = "s3cr3t-pw"
UNREACHABLE = f"postgresql://dbuser-q7:{SECRET}@127.0.0.1:1/checkpoints"


@pytest.fixture
def backend(monkeypatch, tmp_path):
    """Switch backends per test, with SQLite files in a temp folder."""
    monkeypatch.setattr(settings, "checkpoint_db_path", str(tmp_path / "main.sqlite"))
    monkeypatch.setattr(settings, "subagent_checkpoint_db_path", str(tmp_path / "sub.sqlite"))
    monkeypatch.setattr(checkpointer, "POSTGRES_CONNECT_TIMEOUT_SECONDS", 1.0)

    def use(kind: str, url: str = "") -> None:
        monkeypatch.setattr(settings, "checkpoint_backend", kind)
        monkeypatch.setattr(settings, "checkpoint_postgres_url", SecretStr(url))
    return use


def _open() -> tuple[str, object]:
    async def run():
        async with checkpointer.async_main_checkpointer() as saver:
            return checkpointer.active_backend(), saver
    return asyncio.run(run())


def test_auto_tries_postgres_then_sqlite_then_memory(backend):
    backend("auto")
    assert checkpointer.backend_order() == ["sqlite", "memory"]
    backend("auto", UNREACHABLE)
    assert checkpointer.backend_order() == ["postgres", "sqlite", "memory"]
    for kind in ("postgres", "sqlite", "memory"):
        backend(kind, UNREACHABLE)
        assert checkpointer.backend_order() == [kind]  # an explicit store is used alone


def test_auto_without_postgres_uses_sqlite(backend):
    backend("auto")
    kind, saver = _open()
    assert kind == "sqlite" and type(saver).__name__ == "AsyncSqliteSaver"


def test_unreachable_postgres_falls_back_to_sqlite_without_leaking_the_password(backend, caplog):
    backend("auto", UNREACHABLE)
    with caplog.at_level(logging.WARNING, logger="pentest_agent.checkpointer"):
        kind, _ = _open()
    assert kind == "sqlite"
    assert "Checkpoint store postgres not usable" in caplog.text
    assert SECRET not in caplog.text and "dbuser-q7" not in caplog.text  # neither password nor user


def test_without_postgres_and_without_sqlite_checkpoints_are_kept_in_memory(backend, tmp_path, caplog):
    backend("auto")
    blocker = tmp_path / "not-a-folder"
    blocker.write_text("a file where the database folder should be", encoding="utf-8")
    settings.checkpoint_db_path = str(blocker / "main.sqlite")  # its folder cannot be created
    with caplog.at_level(logging.WARNING, logger="pentest_agent.checkpointer"):
        kind, saver = _open()
    assert kind == "memory" and type(saver).__name__ == "InMemorySaver"
    assert "kept in memory only" in caplog.text
    assert checkpointer.storage_label().startswith("memory")


def test_an_explicit_store_that_fails_is_an_error_not_a_silent_fallback(backend, tmp_path):
    backend("postgres")
    with pytest.raises(checkpointer.CheckpointConfigError, match="CHECKPOINT_POSTGRES_URL"):
        _open()
    backend("postgres", UNREACHABLE)
    with pytest.raises(checkpointer.CheckpointConfigError) as err:
        _open()
    assert SECRET not in str(err.value)
    backend("sqlite")
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    settings.checkpoint_db_path = str(blocker / "main.sqlite")
    with pytest.raises(checkpointer.CheckpointConfigError, match="sqlite"):
        _open()


def test_postgres_label_never_shows_credentials():
    assert checkpointer.postgres_label(UNREACHABLE) == "postgresql://127.0.0.1:1/checkpoints"
    assert checkpointer.postgres_label("postgresql://db.internal/scans?sslmode=require") == "postgresql://db.internal/scans"
    assert "not a postgresql" in checkpointer.postgres_label("mysql://u:p@h/d")


class _State(TypedDict):
    steps: Annotated[list[str], operator.add]


def _graph(saver):
    from langgraph.graph import END, START, StateGraph
    from langgraph.types import interrupt

    def first(state):
        return {"steps": ["first"]}

    def ask(state):
        answer = interrupt("approve?")  # a human-in-the-loop pause, like sign-in or code
        return {"steps": [f"answer:{answer}"]}

    g = StateGraph(_State)
    g.add_node("first", first)
    g.add_node("ask", ask)
    g.add_edge(START, "first")
    g.add_edge("first", "ask")
    g.add_edge("ask", END)
    return g.compile(checkpointer=saver)


def test_memory_store_pauses_and_resumes_within_the_process(backend):
    from langgraph.types import Command

    backend("memory")
    config = {"configurable": {"thread_id": "scan-mem"}}

    async def run():
        async with checkpointer.async_main_checkpointer() as saver:  # e.g. the WebSocket server
            await _graph(saver).ainvoke({"steps": []}, config)
        async with checkpointer.async_main_checkpointer() as saver:  # e.g. an MCP scan, same process
            return await _graph(saver).ainvoke(Command(resume="yes"), config)

    assert asyncio.run(run())["steps"] == ["first", "answer:yes"]


def test_retention_prunes_old_threads_in_memory(backend):
    backend("memory")

    async def run():
        async with checkpointer.async_main_checkpointer() as saver:
            for tid in ("old-scan", "running-scan"):
                await _graph(saver).ainvoke({"steps": []}, {"configurable": {"thread_id": tid}})
            assert await checkpointer.checkpoint_thread_ids(saver) == {"old-scan", "running-scan"}
            await asyncio.sleep(0.05)
            removed = await checkpointer.prune_old_checkpoints(saver, 1e-6, protect=frozenset({"running-scan"}))
            return removed, await checkpointer.checkpoint_thread_ids(saver), await checkpointer.storage_bytes(saver)

    assert asyncio.run(run()) == (1, {"running-scan"}, 0)


def test_windows_with_postgres_starts_on_a_selector_loop(backend, monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    backend("auto")
    assert not checkpointer.needs_selector_loop() and event_loop.uvicorn_loop_setting() == "auto"
    backend("auto", UNREACHABLE)
    assert checkpointer.needs_selector_loop()
    assert event_loop.uvicorn_loop_setting() == "pentest_agent.event_loop:selector_loop"
    loop = event_loop.selector_loop()
    try:
        assert isinstance(loop, asyncio.SelectorEventLoop)
    finally:
        loop.close()
    monkeypatch.setattr(sys, "platform", "linux")
    assert not checkpointer.needs_selector_loop()


PG_URL = os.environ.get("SCOPEGUARD_TEST_POSTGRES_URL", "")


@pytest.mark.skipif(not PG_URL, reason="set SCOPEGUARD_TEST_POSTGRES_URL for the real Postgres round trip")
def test_real_postgres_round_trip_and_retention(backend, monkeypatch):
    from langgraph.types import Command

    backend("postgres", PG_URL)
    monkeypatch.setattr(checkpointer, "POSTGRES_CONNECT_TIMEOUT_SECONDS", 30.0)  # a hosted DB may be waking up
    config = {"configurable": {"thread_id": f"pg-{time.time_ns()}"}}

    async def run():
        async with checkpointer.async_main_checkpointer() as saver:
            assert checkpointer.active_backend() == "postgres"
            await _graph(saver).ainvoke({"steps": []}, config)
        async with checkpointer.async_main_checkpointer() as saver:  # a new connection pool: resumes
            out = await _graph(saver).ainvoke(Command(resume="pg"), config)
            tid = config["configurable"]["thread_id"]
            assert tid in await checkpointer.checkpoint_thread_ids(saver)
            assert await checkpointer.storage_bytes(saver) > 0
            await asyncio.sleep(0.05)
            await checkpointer.prune_old_checkpoints(saver, 1e-6)
            assert tid not in (await checkpointer.checkpoint_thread_ids(saver) or set())
            return out

    loop_factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    with asyncio.Runner(loop_factory=loop_factory) as runner:
        assert runner.run(run())["steps"] == ["first", "answer:pg"]


def test_auto_remembers_an_unreachable_postgres_for_a_while(backend, monkeypatch):
    """Every MCP / A2A scan opens a checkpointer: after one failed connect the next ones go straight
    to SQLite instead of waiting for the connect timeout again; Postgres is retried later."""
    backend("auto", UNREACHABLE)
    tries = []
    real = checkpointer._postgres_saver

    def counting():
        tries.append(1)
        return real()

    monkeypatch.setattr(checkpointer, "_postgres_saver", counting)
    assert _open()[0] == "sqlite" and _open()[0] == "sqlite"
    assert len(tries) == 1 and checkpointer.postgres_backing_off() > 0
    monkeypatch.setattr(checkpointer, "_PG_DOWN_UNTIL", {"until": 0.0})  # the back-off is over
    assert _open()[0] == "sqlite" and len(tries) == 2


def test_an_explicit_postgres_is_tried_every_time(backend, monkeypatch):
    backend("postgres", UNREACHABLE)
    for _ in range(2):
        with pytest.raises(checkpointer.CheckpointConfigError):
            _open()
    assert checkpointer.postgres_backing_off() == 0  # no back-off outside "auto"
