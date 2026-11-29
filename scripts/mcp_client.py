"""Kept for `uv run python scripts/mcp_client.py ...`: the client lives in
pentest_agent/clients/mcp_client.py (installed with pip as `scopeguard-mcp-client`)."""
from __future__ import annotations

import sys

from pentest_agent.clients.mcp_client import main

if __name__ == "__main__":
    sys.exit(main())
