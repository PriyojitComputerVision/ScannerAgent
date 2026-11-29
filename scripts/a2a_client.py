"""Kept for `uv run python scripts/a2a_client.py ...`: the client lives in
pentest_agent/clients/a2a_client.py (installed with pip as `scopeguard-a2a-client`)."""
from __future__ import annotations

import sys

from pentest_agent.clients.a2a_client import main

if __name__ == "__main__":
    sys.exit(main())
