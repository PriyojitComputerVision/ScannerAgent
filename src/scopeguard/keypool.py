"""The 0.3.36 name of :mod:`scopeguard.keyguard` (``KeyPool`` = ``KeyGuard``): kept so existing imports and
``python -m scopeguard.keypool`` keep working. New code imports ``scopeguard.keyguard``."""
from __future__ import annotations

from scopeguard.keyguard import (  # noqa: F401 - re-exported
    KeyGuard,
    KeyPool,
    KeysExhausted,
    PoolExhausted,
    choose,
    fingerprint,
    hint,
    keys_from_env,
    main,
    read_env_file,
    split_keys,
    unique,
    usable,
)

__all__ = ["KeyGuard", "KeyPool", "KeysExhausted", "PoolExhausted", "choose", "fingerprint", "hint",
           "keys_from_env", "split_keys"]

if __name__ == "__main__":
    raise SystemExit(main())
