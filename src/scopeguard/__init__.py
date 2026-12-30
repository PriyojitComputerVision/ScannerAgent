# Copyright 2026 Priyojit Chakraborty
# SPDX-License-Identifier: Apache-2.0
"""scopeguard: dependency-free (stdlib only) web security scanning engine.

No Docker, no OWASP ZAP, no Java. Everything is plain Python.
Use ONLY against systems you own or are explicitly authorized to test.
"""

__version__ = "1.0.0"


def __getattr__(name: str):
    """``from scopeguard import scan, demo, ScanResult, KeyGuard``: the library API (scopeguard.api,
    scopeguard.keyguard), loaded on first use so ``import scopeguard`` stays light."""
    if name in ("scan", "demo", "ScanResult", "ScanRefused", "TargetUnreachable"):
        from scopeguard import api

        return getattr(api, name)
    if name in ("KeyGuard", "KeysExhausted"):
        from scopeguard import keyguard

        return getattr(keyguard, name)
    raise AttributeError(f"module 'scopeguard' has no attribute {name!r}")
