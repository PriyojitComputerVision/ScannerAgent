"""Unpack an uploaded archive for the code SAST step's tools (ruff, mypy, bandit, radon, semgrep, codeql,
pip-audit). Stdlib only; runs as an isolated child interpreter on the server (``python -I``,
scrubbed env, memory cap, ``pentest_agent.code_tools``), never in the server process.

    stdin  = the zip bytes
    stdout = one JSON line {"ok", "extracted", "stats", "aborted", "dependencies", "pytest"}
    exit   = 0 ok, 2 refused

Same archive checks as the sandbox (``scopeguard.archive.inspect_and_extract``: Zip Slip, links,
bombs, binaries, nested archives, .gitignore, pytest files and documents left out), plus the
requirements-type files the SAST skips (``keep_requirements``). The extract phase runs under the
sandbox worker's audit hook: no network, DNS, processes or native code, writes only under
``<workdir>/src``. Then ``scopeguard.deps`` reads the dependency files (declarations only) and
``pytest_inventory`` counts the project's pytest tests in the archive bytes (names and ``def test_``
lines read as text; the test files are not extracted). Nothing from the archive is ever run.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import zipfile

MAX_LISTED = 5000
MAX_TEST_FILES = 2000          # test files read for their test count (the rest are only counted)
MAX_TEST_FILE_BYTES = 1_000_000
_TEST_DEF = re.compile(rb"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+test\w*[ \t]*\(")
# pytest configuration: a file of its own, or a section in a shared file (marker bytes)
PYTEST_CONFIG = {"pytest.ini": None, "pyproject.toml": b"[tool.pytest", "setup.cfg": b"[tool:pytest]",
                 "tox.ini": b"[pytest]"}


def pytest_inventory(data: bytes) -> dict:
    """The project's pytest tests, from the archive bytes (already checked by ``inspect_and_extract``):
    test modules (pytest's discovery names, ``codecheck.is_pytest_file``), ``def test_*`` functions in
    them, conftest.py files and pytest configuration. Vendored / cache folders are skipped like in the
    SAST. Text is only searched, never imported or run."""
    from scopeguard.codecheck import ANALYSIS_SKIP_DIRS, is_pytest_file

    files: list[str] = []
    functions = conftest = read = 0
    config: list[str] = []
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            parts = info.filename.replace("\\", "/").split("/")
            if info.is_dir() or any(p in ANALYSIS_SKIP_DIRS for p in parts[:-1]):
                continue
            low = parts[-1].lower()
            if is_pytest_file(low):
                if low == "conftest.py":
                    conftest += 1
                else:
                    files.append(info.filename)
                if read < MAX_TEST_FILES and info.file_size <= MAX_TEST_FILE_BYTES:
                    read += 1
                    with zf.open(info) as fh:
                        functions += len(_TEST_DEF.findall(fh.read(MAX_TEST_FILE_BYTES + 1)))
            elif low in PYTEST_CONFIG and info.file_size <= MAX_TEST_FILE_BYTES:
                mark = PYTEST_CONFIG[low]
                if mark is None:
                    config.append(info.filename)
                else:
                    with zf.open(info) as fh:
                        if mark in fh.read(MAX_TEST_FILE_BYTES + 1):
                            config.append(info.filename)
    return {"test_files": len(files), "test_functions": functions, "conftest_files": conftest,
            "config_files": config[:20], "examples": files[:20]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="scopeguard-tools-extract")
    ap.add_argument("--workdir", required=True)
    a = ap.parse_args(argv)

    # Everything this worker needs is imported before the hook.
    import bz2  # noqa: F401
    import configparser  # noqa: F401
    import lzma  # noqa: F401
    import tomllib  # noqa: F401
    import zlib  # noqa: F401

    from scopeguard import archive, codecheck, deps, gitignore  # noqa: F401
    from scopeguard.upload_worker import _install_extract_guard

    data = sys.stdin.buffer.read(archive.MAX_ARCHIVE_BYTES + 1)
    if len(data) > archive.MAX_ARCHIVE_BYTES:
        sys.stdout.write(json.dumps({"ok": False, "error": "archive too large"}) + "\n")
        return 2
    workdir = os.path.realpath(a.workdir)
    root = os.path.join(workdir, "src")
    os.makedirs(root, exist_ok=True)
    os.chdir(workdir)
    _install_extract_guard(root)
    try:
        rep = archive.inspect_and_extract(data, root, keep_requirements=True)
    except archive.ArchiveError as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": f"archive refused: {exc}"}) + "\n")
        return 2
    try:
        tests = pytest_inventory(data)
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError) as exc:
        tests = {"error": f"{type(exc).__name__}"}
    del data
    out = {"ok": True, "extracted": rep.extracted[:MAX_LISTED], "stats": rep.stats, "aborted": rep.aborted,
           "dependencies": deps.collect(root), "pytest": tests}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
