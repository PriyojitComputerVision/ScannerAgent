"""A browser or the scanner dropping a connection is not an error: no traceback in the chatbot's logs."""
from __future__ import annotations

import logging
from pathlib import Path

import chatbot
import scopeguard_common as sc


def _record(message: str, exc: BaseException | None) -> logging.LogRecord:
    return logging.LogRecord("asyncio", logging.ERROR, __file__, 1, message, (),
                             (type(exc), exc, None) if exc else None)


def test_connection_reset_traceback_is_dropped_other_errors_kept():
    quiet = sc.QuietConnectionReset()
    msg = "Exception in callback _ProactorBasePipeTransport._call_connection_lost(None)"
    assert not quiet.filter(_record(msg, ConnectionResetError(10054, "forcibly closed")))
    assert not quiet.filter(_record(msg, ConnectionAbortedError(10053, "aborted")))
    assert quiet.filter(_record(msg, RuntimeError("real bug")))
    assert quiet.filter(_record("Task exception was never retrieved", ConnectionResetError()))


def test_installed_once_and_by_the_chatbot_entry_point():
    sc.quiet_connection_resets()
    sc.quiet_connection_resets()
    assert sum(isinstance(f, sc.QuietConnectionReset) for f in logging.getLogger("asyncio").filters) == 1
    assert "quiet_connection_resets()" in Path(chatbot.__file__).read_text(encoding="utf-8")
