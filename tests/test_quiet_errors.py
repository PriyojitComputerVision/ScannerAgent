"""Expected failures are reported in plain words, not as tracebacks or cut-off tool output."""
from __future__ import annotations

import logging

from pentest_agent import logging_setup
from scopeguard import k8s


def _record(message: str, exc: BaseException | None) -> logging.LogRecord:
    exc_info = (type(exc), exc, None) if exc else None
    return logging.LogRecord("asyncio", logging.ERROR, __file__, 1, message, (), exc_info)


def test_client_connection_reset_on_windows_is_not_logged_as_an_error():
    """A browser dropping a keep-alive connection: asyncio's Proactor traceback is noise, so it is dropped."""
    quiet = logging_setup.QuietConnectionReset()
    msg = "Exception in callback _ProactorBasePipeTransport._call_connection_lost(None)"
    assert not quiet.filter(_record(msg, ConnectionResetError(10054, "forcibly closed by the remote host")))
    assert not quiet.filter(_record(msg, ConnectionAbortedError(10053, "aborted")))
    # anything else from asyncio is still logged
    assert quiet.filter(_record(msg, ValueError("real bug")))
    assert quiet.filter(_record("Task exception was never retrieved", ConnectionResetError()))
    assert quiet.filter(_record("plain message", None))


def test_configure_logging_installs_the_filter_once():
    logging_setup.configure_logging()
    logging_setup.configure_logging()
    filters = [f for f in logging.getLogger("asyncio").filters if isinstance(f, logging_setup.QuietConnectionReset)]
    assert len(filters) == 1


def test_kind_error_says_docker_is_not_running_in_plain_words():
    stderr = ("ERROR: failed to create cluster: failed to connect to the docker API at "
              "npipe:////./pipe/dockerDesktopLinuxEngine; check if the path is correct and if the daemon is "
              "running: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.")
    assert k8s.kind_error(stderr) == "Docker is not running (start Docker Desktop to use the Kubernetes sandbox)"
    assert k8s.kind_error("Cannot connect to the Docker daemon at unix:///var/run/docker.sock. "
                          "Is the docker daemon running?").startswith("Docker is not running")


def test_kind_error_keeps_the_last_error_line_whole():
    out = "Creating cluster ...\n ✗ Preparing nodes\nERROR: failed to create cluster: node(s) already exist\n"
    assert k8s.kind_error(out) == "ERROR: failed to create cluster: node(s) already exist"
    long = "ERROR: " + " ".join(["word"] * 80)
    short = k8s.kind_error(long)
    assert len(short) <= 200 and short.endswith("...") and not short[:-3].endswith("wor")
    assert k8s.kind_error("") == "no output"
