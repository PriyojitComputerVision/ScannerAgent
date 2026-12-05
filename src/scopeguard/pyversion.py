# Copyright 2026 Priyojit Chakraborty
# SPDX-License-Identifier: Apache-2.0
"""Which Python versions ScopeGuard runs on (stdlib only).

* 3.12, 3.13, 3.14: supported (``requires-python = ">=3.12,<3.15"``).
* 3.15 and later: not supported yet. Work is in progress (some dependencies have no wheels for it
  yet); contributions are welcome.
* 3.11 and earlier: not supported, and not accepted for further development.

pip itself refuses to install the package on an unsupported version (requires-python). This
module says why, in plain words, for anyone who got past that (``--ignore-requires-python``, a
source checkout, a venv on another interpreter):

    python -m scopeguard.pyversion        # exit 0 = supported, 1 = not
"""
from __future__ import annotations

import sys

SUPPORTED = ((3, 12), (3, 13), (3, 14))
FIRST_SUPPORTED = SUPPORTED[0]
LAST_SUPPORTED = SUPPORTED[-1]
SUPPORTED_TEXT = "Python 3.12, 3.13 or 3.14"
ISSUES_URL = "https://github.com/PriyojitComputerVision/ScannerAgent/issues"


def status(version: tuple[int, ...] | None = None) -> str:
    """'supported', 'future' (3.15 and later) or 'old' (3.11 and earlier)."""
    major, minor = (int(n) for n in tuple(version or sys.version_info)[:2])
    if (major, minor) in SUPPORTED:
        return "supported"
    return "future" if (major, minor) > LAST_SUPPORTED else "old"


def message(version: tuple[int, ...] | None = None) -> str:
    """One plain sentence about this version; empty when it is supported."""
    v = tuple(int(n) for n in tuple(version or sys.version_info)[:3])
    shown = ".".join(str(n) for n in v[:3])
    kind = status(v)
    if kind == "supported":
        return ""
    if kind == "future":
        return (f"Python {shown} does not meet the requirements ({SUPPORTED_TEXT}). Support for 3.15 and "
                f"later is work in progress (some dependencies have no wheels for it yet); contributions are "
                f"welcome: {ISSUES_URL}. Until then use {SUPPORTED_TEXT}.")
    return (f"Python {shown} does not meet the requirements ({SUPPORTED_TEXT}). Python 3.11 and earlier are "
            f"not supported and not accepted for further development; use {SUPPORTED_TEXT}.")


def warn_if_unsupported(stream=None) -> bool:
    """Print the message to stderr (never stdout: the stdio MCP server speaks there). True if supported."""
    text = message()
    if text:
        print(f"WARNING: {text}", file=stream or sys.stderr, flush=True)
    return not text


def main() -> int:
    text = message()
    if text:
        print(text, file=sys.stderr)
        return 1
    print(f"Python {sys.version.split()[0]}: supported ({SUPPORTED_TEXT}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
