# syntax=docker/dockerfile:1.7
# pentest-agent: golden-dataset drift check -> serve.
#
#   docker build -t pentest-agent .
#   docker run --rm -p 8765:8765 --env-file .env -v "$PWD/keys:/app/keys" pentest-agent
#
# SSO sign-in window on a Linux desktop host (X11): forward your display and say it is yours
#   docker run ... -e DISPLAY -v /tmp/.X11-unix:/tmp/.X11-unix --ipc=host \
#       -e BROWSER_SIGN_IN_FORWARDED_DISPLAY=true pentest-agent
# (allow local clients on your X server first: `xhost +local:`; undo with `xhost -local:`).
#
# No pytest in the image: the test suite runs in the Tests workflow (every pull request and merge,
# before this image is built) and on your machine (uv run pytest). The image holds no tests, no
# pytest or other dev tools, and no uv download cache (BuildKit cache mounts).
#
# Start (docker/entrypoint.sh), stopping at the first failure:
#   1. golden dataset drift check   (needs GROQ_API_KEY; prints NO_DRIFT / DATA_DRIFT /
#                                    MODEL_DRIFT / DATA_AND_MODEL_DRIFT and exits non-zero on drift)
#   2. the server                   (ws://localhost:8765/ws, reports at http://localhost:8765/reports/)
#
# GOLDEN_ARGS passes extra flags to step 1, e.g. -e GOLDEN_ARGS=--allow-no-llm for an offline run.
# Mount -v "$PWD/golden/results:/app/golden/results" to keep drift reports on the host.

# ---------------------------------------------------------------- lockfiles (cache key for the dependencies)
# pyproject.toml and uv.lock with the project's own version blanked (0.0.0). Every release changes that
# version; the dependency and Chromium layers below are keyed on these copies (BuildKit compares the
# content), so a version bump reuses them and only a real dependency change rebuilds them. The real files
# are copied with the code, before the project itself is installed.
FROM python:3.12-slim AS lockfiles
COPY pyproject.toml uv.lock /in/
RUN mkdir /out && python - <<'PY'
import re
pyproject = open("/in/pyproject.toml", encoding="utf-8").read()
pyproject = re.sub(r'(?m)^version = "[^"]*"', 'version = "0.0.0"', pyproject, count=1)
lock = open("/in/uv.lock", encoding="utf-8").read()
lock = re.sub(r'(name = "pentest-agent"\r?\nversion = )"[^"]*"', r'\1"0.0.0"', lock, count=1)
open("/out/pyproject.toml", "w", encoding="utf-8").write(pyproject)
open("/out/uv.lock", "w", encoding="utf-8").write(lock)
PY


FROM python:3.12-slim AS base

COPY --from=ghcr.io/astral-sh/uv:0.12.4 /uv /uvx /bin/

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SCOPEGUARD_IN_DOCKER=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_NO_SYNC=1

WORKDIR /app

RUN useradd --create-home --uid 10001 app

# git: source code from a git link at the SAST step (pentest_agent/code_source.py: hardened shallow clone).
# libatomic1: Playwright's bundled Node needs it (sign-in window).
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates libatomic1 \
 && rm -rf /var/lib/apt/lists/*

# semgrep for the code SAST step's tools (pentest_agent/code_tools.py): its own uv tool environment,
# because it pins MCP 1.x and cannot share the project venv (MCP 2.x). Runs only with the local rules
# file, --metrics=off. Pinned version; bump it deliberately.
ENV UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin SEMGREP_BIN=/usr/local/bin/semgrep
RUN --mount=type=cache,target=/root/.cache/uv \
    uv tool install semgrep==1.173.0 && semgrep --version

# Runtime dependencies first (cached layer): no dev group (no pytest or other dev tools in the image);
# the "all" extra = postgres + browser (Playwright), which the dev group used to bring in. Keyed on the
# version-blanked copies (stage lockfiles): a release's version bump keeps these layers and Chromium's.
# README.md is copied with the code below: only the project install reads it, so a docs edit keeps
# them cached too.
COPY --from=lockfiles /out/pyproject.toml /out/uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-dev --extra all

# Sign-in window (pentest_agent/tools/browser_signin.py): Playwright's Chromium and the system
# libraries it needs, in a shared folder the app user can read. The window opens only on a display
# you forward into the container and declare as yours (BROWSER_SIGN_IN_FORWARDED_DISPLAY=true);
# without it the console's sign-in dialog (cookie hand-over) is used, as before. --no-shell: the window is
# always headed (launch(headless=False)), so Chromium's separate headless shell (~130 MB) is not installed.
# Downloads are cached across builds (BuildKit cache mounts, never part of the image): the apt packages
# Chromium needs (the slim image's docker-clean would delete them, so it is turned off here) and the
# Chromium download itself, which Playwright skips when the cache already holds that version; the browser
# is then copied into the image.
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    --mount=type=cache,target=/root/.cache/ms-playwright,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean \
 && echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache \
 && PLAYWRIGHT_BROWSERS_PATH=/root/.cache/ms-playwright uv run playwright install --with-deps --no-shell chromium \
 && mkdir -p /opt/ms-playwright \
 && cp -a /root/.cache/ms-playwright/. /opt/ms-playwright/ \
 && rm -rf /tmp/*

# Project code and the files it reads at run time (README.md: the package's long description), with the
# real pyproject.toml / uv.lock (the project's own version).
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY scripts ./scripts
COPY golden/golden_dataset.json ./golden/golden_dataset.json
# prompts/ is part of the repo (if the files are empty, the LLM steps fall back to their deterministic output).
COPY prompts ./prompts
# k8s manifests: force-included in the package (pyproject) and read by the sandbox bring-up.
COPY k8s/sandbox.yaml k8s/kind-calico.yaml ./k8s/
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --extra all \
 && sed -i 's/\r$//' /usr/local/bin/entrypoint.sh \
 && chmod 0755 /usr/local/bin/entrypoint.sh \
 && mkdir -p data/reports data/checkpoints golden/results keys \
 && chown -R app:app /app

USER app


# ---------------------------------------------------------------- final image
FROM base

EXPOSE 8765

# Quick health: probed every 5 s while the container starts (Docker 25+, --start-interval), so it is
# healthy as soon as /healthz answers; the start period covers the golden check before the server.
HEALTHCHECK --interval=30s --timeout=3s --start-period=600s --start-interval=5s --retries=3 \
    CMD ["/app/.venv/bin/python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=2)"]

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
