# ScopeGuard all in one container: the scanner agent (pentest-agent, its console + MCP + A2A) and
# the MCP chatbot (backend + chat page), started together by chatbots/ui/serve_ui.py.
#
# Build (context = repo root):
#   docker build -f chatbots/Dockerfile -t scopeguard .
#
# Run (both ports on loopback only; .env files and keys mounted read-only, never baked in):
#   docker run --rm -p 127.0.0.1:8765:8765 -p 127.0.0.1:8800:8800 #     -v "$PWD/.env:/app/.env:ro" #     -v "$PWD/chatbots/mcp_chatbot/.env:/app/chatbots/mcp_chatbot/.env:ro" #     -v "$PWD/keys:/app/keys:ro" #     -v "$PWD/data/reports:/app/data/reports" #     scopeguard [--allow your-site.example ...] [--no-scanner-llm]
#
#   http://127.0.0.1:8765/  scanner console: sign in with your account (sign-up waits for an admin)
#   http://127.0.0.1:8800/  MCP chat: the LAUNCH LINK in the log (single use, 10 minutes) or an account
#                           with the mcp_user or admin role
# Allowed targets are added on the chat page (admins); changing them restarts the scanner, so a
# console scan running at that moment is checkpointed and can be resumed.

FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.12.4 /uv /uvx /bin/

ENV PYTHONUNBUFFERED=1 \
    SCOPEGUARD_IN_DOCKER=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_NO_SYNC=1 \
    CHATBOT_UI_HOST=0.0.0.0 \n    SCANNER_HOST=0.0.0.0

WORKDIR /app
RUN useradd --create-home --uid 10001 app

# git: source code from a git link at the SAST step (pentest_agent/code_source.py: hardened shallow clone).
RUN apt-get update  && apt-get install -y --no-install-recommends git ca-certificates  && rm -rf /var/lib/apt/lists/*

# Dependencies first (cached layers): the scanner (MCP 2.x) and the chatbot (MCP 1.x client)
# each get their own venv.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY chatbots/mcp_chatbot/pyproject.toml chatbots/mcp_chatbot/uv.lock ./chatbots/mcp_chatbot/
RUN cd chatbots/mcp_chatbot && uv sync --frozen --no-dev

# Code: the scanner package and prompts, the chatbot and the UI.
COPY src ./src
COPY prompts ./prompts
RUN uv sync --frozen --no-dev
COPY chatbots/mcp_chatbot/chatbot.py chatbots/mcp_chatbot/scopeguard_common.py chatbots/mcp_chatbot/guardrails.py \
     chatbots/mcp_chatbot/system_prompt.md chatbots/mcp_chatbot/summary_prompt.md \
     chatbots/mcp_chatbot/offline_prompt.md ./chatbots/mcp_chatbot/
COPY chatbots/ui ./chatbots/ui

RUN mkdir -p keys data/reports data/checkpoints data/logs data/audit \
    && chown -R app:app /app

USER app
EXPOSE 8765 8800

HEALTHCHECK --interval=15s --timeout=5s --start-period=120s --retries=5 \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8800/app.css', timeout=4); u.urlopen('http://127.0.0.1:8765/healthz', timeout=4)"]

ENTRYPOINT ["uv", "run", "--project", "chatbots/mcp_chatbot", "python", "chatbots/ui/serve_ui.py", "--no-browser", "--scanner-port", "8765"]
