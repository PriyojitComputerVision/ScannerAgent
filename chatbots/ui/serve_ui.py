"""One command for the ScopeGuard MCP chatbot: scanner + chatbot backend + browser UI.

Standard library only. It starts, all on 127.0.0.1:

1. the scanner (pentest-agent from this repo) on a free port, with the allowlist you
   manage in the UI (MCP_ALLOWED_TARGETS, set per process; no .env is edited);
2. the chatbot backend (chatbots/mcp_chatbot, `chatbot.py --serve`, its own venv),
   which uses that scanner's MCP server as its tools;
3. this page server, which forwards the page's API calls to the backend with a per-run
   secret the browser never sees.

The page and the chatbot start at once; the scanner starts in the background. Until its MCP
answers, the page shows MCP red and the chat answers that it cannot process requests
now; they turn green when the scanner is up. Adding or removing an allowed host in the UI restarts
only the scanner (same port), so the chatbot and the conversation keep running (MCP is red
meanwhile). Every scan still needs your approval.

    uv run --project chatbots/mcp_chatbot python chatbots/ui/serve_ui.py
    uv run --project chatbots/mcp_chatbot python chatbots/ui/serve_ui.py --allow site-a.example --allow site-b.example
    uv run --project chatbots/mcp_chatbot python chatbots/ui/serve_ui.py --url http://127.0.0.1:8765  # own scanner

Security: loopback only, Host header checked (no DNS rebinding), strict CSP (no inline
code, no third-party loads), a single-use launch code (10 min) in the link's #fragment (never sent
to a server, so never in request logs or a Referer) that the page swaps by a same-origin POST /login
for an HttpOnly SameSite=Strict cookie (the browser never holds a token), POSTs must come from this origin, host names strictly validated.
The page never sees a token or the backend secret.

Accounts: besides the operator's launch link, a user signs in with a scanner account (user name or
e-mail + password, then the MFA code when it is on). This page server calls the scanner's /auth/login
itself and keeps the account's tokens server-side (the page gets only the HttpOnly session cookie).
Only accounts with the mcp_user or admin role get in, and only approved ones (the scanner refuses the
rest). Sign-up: GET /signup/info (public: is sign-up on, password length) and POST /signup/account
{username, password, email?} ask the scanner's /auth/signup for a pending account marked via "mcp"
(an admin approves it and grants mcp_user; the scanner's sign-up rate limit applies). Before each chat message the account's daily MCP chat allowance is taken
(/api/account/usage/mcp-message), and approving a start_scan takes its daily scan allowance
(/api/account/usage/chat-scan); past it the page shows the scanner's "allowance used" answer. The
allowlist, LLM and MCP switches are for admins (the operator link or an admin account).
Profile (the person symbol): GET /api/profile shows the account's allowances today and its LLM
source; POST /api/profile/llm-source {source: own|system} stores the choice on the scanner (the same
setting as the console's profile); My LLM key: POST /api/profile/llm-key/test and /api/profile/llm-key
{provider, model, api_key} (the scanner checks the key, then stores it sealed), /api/profile/llm-key/delete. With source "own", approving a start mints one single-use delegation per start
(POST /api/account/llm-delegation); the chatbot passes it in the start call, so the scanner runs
the scan on the account's own key and counts it without a daily limit. System: the allowance.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import secrets
import socket
import ssl
import subprocess  # nosec B404 - fixed argument lists only, never a shell
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

HERE = Path(__file__).resolve().parent
CHATBOTS = HERE.parent
REPO = CHATBOTS.parent
BACKEND_DIR = CHATBOTS / "mcp_chatbot"
STATIC = HERE / "static"
LOGS = REPO / "data" / "logs"
# The console's own icon, used directly (replace that file to change both).
FAVICON = REPO / "src" / "pentest_agent" / "webui" / "favicon" / "favicon.png"
ABOUT_PHOTO = REPO / "src" / "pentest_agent" / "webui" / "about" / "photo.jpg"  # the console's About photo
# The console's 404 / 403 pages (a browser that opens a missing page or one it may not see; 401 = 403 page).
ERROR_DIR = REPO / "src" / "pentest_agent" / "webui" / "errors"
ERROR_PAGES = {404: ERROR_DIR / "404.html", 403: ERROR_DIR / "403.html", 401: ERROR_DIR / "403.html"}
FILES = {  # whitelist: URL path -> (file, content type)
    "/": (STATIC / "index.html", "text/html; charset=utf-8"),
    "/app.js": (STATIC / "app.js", "text/javascript; charset=utf-8"),
    "/theme.js": (STATIC / "theme.js", "text/javascript; charset=utf-8"),
    "/app.css": (STATIC / "app.css", "text/css; charset=utf-8"),
    "/favicon.png": (FAVICON, "image/png"),
    "/favicon.ico": (FAVICON, "image/png"),
    "/about/photo.jpg": (ABOUT_PHOTO, "image/jpeg"),
    "/ui/favicon.png": (FAVICON, "image/png"),  # the error pages use the console's paths
    "/ui/error.css": (ERROR_DIR.parent / "error.css", "text/css; charset=utf-8"),
}
# Cache busting, as on the console (web_ui.versioned_html): every asset link in a served page gets
# ?v=<the file's SHA-256, 12 hex>, so a new favicon or app.js has a new URL and browsers load it at once
# (browsers keep favicons in their own store, keyed by URL, whatever Cache-Control says).
VERSIONED_ASSETS = tuple(p for p in FILES if p not in ("/", "/favicon.ico"))
_VERSION_CACHE: dict[Path, tuple[tuple[int, int], str]] = {}


def asset_version(path: Path) -> str:
    """The first 12 hex digits of the file's SHA-256 (recomputed when its size or mtime changes)."""
    try:
        st = path.stat()
    except OSError:
        return "0"
    stamp = (st.st_size, st.st_mtime_ns)
    cached = _VERSION_CACHE.get(path)
    if cached is None or cached[0] != stamp:
        cached = (stamp, hashlib.sha256(path.read_bytes()).hexdigest()[:12])
        _VERSION_CACHE[path] = cached
    return cached[1]


def versioned_html(body: bytes) -> bytes:
    """``"/app.js"`` -> ``"/app.js?v=<hash>"`` for every asset of FILES named in the page."""
    for url in VERSIONED_ASSETS:
        quoted = f'"{url}"'.encode()
        if quoted in body:
            body = body.replace(quoted, f'"{url}?v={asset_version(FILES[url][0])}"'.encode())
    return body


CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
COOKIE = "sg_chatbot"
API_GET = ("info", "events", "policy", "llm", "mcp")
MAX_THREADS = 500  # conversations remembered with their owner (oldest dropped first)
THREADS_LISTED = 20  # /api/threads looks at this many recent conversations
API_POST = ("send", "decide", "detach", "sign_in", "llm", "mcp")
ADMIN_POST = ("llm", "mcp")  # plus /api/allowlist: operator link or admin accounts only
CHAT_ROLES = ("mcp_user", "admin")  # account roles that may use the MCP chat
START_TOOLS = ("start_scan", "start_demo_scan")
MFA_PENDING_SECONDS = 300
RESTARTING_TEXT = "the scanner is restarting with the new allowlist; try again in a moment"
# Report links in the chat: /reports/<session id>/[report.<ext>], served through the backend.
REPORT_PATH_RE = re.compile(r"/reports/([A-Za-z0-9][A-Za-z0-9._-]{0,127})/(report\.(?:html|md|json|docx|pdf|xlsx|csv))?")
REPORT_TYPES = {  # file -> (content type, shown inline)
    "report.html": ("text/html; charset=utf-8", True),
    "report.md": ("text/markdown; charset=utf-8", False),
    "report.json": ("application/json", False),
    "report.docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", False),
    "report.pdf": ("application/pdf", False),
    "report.xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", False),
    "report.csv": ("text/csv; charset=utf-8", False),
}
# Reports hold text from the scanned site: no scripts, frames or remote loads (as on the scanner);
# images only inline (data:), for the report's logo.
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'"
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
ZIP_TYPES = ("application/zip", "application/x-zip-compressed")
MAX_ALLOWED_HOSTS = 20
_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
HOST_RE = re.compile(rf"^(?=.{{1,253}}(?::\d+)?$){_LABEL}(?:\.{_LABEL})*(?::(\d{{1,5}}))?$")


def normalize_host(value: str) -> str:
    """'https://Site.example/path' or 'site.example:3000' -> 'site.example[:port]'.
    Raises ValueError for anything that is not a plain host name (no user info, no
    wildcards, no paths outside a URL)."""
    raw = (value or "").strip().lower()
    if not raw or len(raw) > 300:
        raise ValueError("enter a host name or URL")
    netloc = urlsplit(raw if "://" in raw else f"//{raw}").netloc
    match = HOST_RE.match(netloc)
    if "@" in netloc or not match:
        raise ValueError(f"not a valid host name: {value!r}")
    port = match.group(1)
    if port and not 0 < int(port) < 65536:
        raise ValueError(f"invalid port in {value!r}")
    return netloc


def read_env_file(path: Path) -> dict[str, str]:
    """Minimal KEY=VALUE reader (this launcher is stdlib only)."""
    out: dict[str, str] = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                out[key.strip()] = value.split(" #", 1)[0].strip().strip('"').strip("'")
    return out


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def healthy(base: str) -> bool:
    try:
        if urlsplit(base).scheme not in ("http", "https"):
            return False
        with urllib.request.urlopen(f"{base}/healthz", timeout=2) as r:  # nosec B310 - http(s) scheme checked above
            return r.status == 200
    except OSError:
        return False


def child_env(extra: dict[str, str]) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("VIRTUAL_ENV", "PYTHONPATH")}
    env.update({"PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1", **extra})
    return env


# Children are `uv run ...` wrappers around Python: stop the whole tree, or the real
# scanner/backend processes would keep running (and keep their ports) after we exit.
POPEN_GROUP = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt"
               else {"start_new_session": True})


def _taskkill() -> str:
    """Full path of Windows' taskkill.exe (never looked up through PATH)."""
    return os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "taskkill.exe")


GRACEFUL_STOP_SECONDS = 45  # the scanner's own shutdown: Kubernetes Jobs, pods and the kind node


def stop(proc: subprocess.Popen | None, graceful: float = GRACEFUL_STOP_SECONDS) -> None:
    """Ask the process tree to stop (Ctrl+Break on Windows, SIGTERM elsewhere) so the scanner runs its
    shutdown (it removes its Kubernetes Jobs/pods and may stop the kind node); force it after ``graceful``
    seconds."""
    if not proc or proc.poll() is not None:
        return
    import signal

    with contextlib.suppress(OSError):
        if sys.platform == "win32":
            os.kill(proc.pid, signal.CTRL_BREAK_EVENT)  # the child has its own process group
        else:
            os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=graceful)
        return
    except subprocess.TimeoutExpired:
        pass
    if sys.platform == "win32":
        subprocess.run([_taskkill(), "/PID", str(proc.pid), "/T", "/F"], capture_output=True,  # nosec B603
                       check=False)
    else:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()


class ExclusiveServer(ThreadingHTTPServer):
    """Fail if the port is taken. (Windows SO_REUSEADDR would let a second server share
    the port silently, so requests could reach a stale instance.)"""

    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request, client_address):
        # A browser that closed its connection mid-request is not an error: no traceback.
        if isinstance(sys.exc_info()[1], (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


# The scanner stops the local kind node at exit when no other ScopeGuard server uses it
# (scopeguard.k8s.shutdown, K8S_STOP_NODE_ON_EXIT). During an allowlist restart this launcher counts as
# a user (same marker files as the scanner), so the node is not stopped and started again.
K8S_USERS = Path(os.path.expanduser("~")) / ".cache" / "scopeguard" / "k8s-users"


@contextlib.contextmanager
def keep_kind_node():
    marker = K8S_USERS / f"{socket.gethostname()}-{os.getpid()}"
    try:
        K8S_USERS.mkdir(parents=True, exist_ok=True)
        marker.write_text(str(os.getpid()), encoding="utf-8")
    except OSError:
        pass
    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            marker.unlink()


# =============================================================================
# The scanner (pentest-agent), restarted with a new allowlist when you change it
# =============================================================================
SCANNER_START_SECONDS = 300


class Scanner:
    def __init__(self, port: int, hosts: list[str], scanner_llm: bool, bind_host: str = "127.0.0.1"):
        self.port, self.hosts, self.scanner_llm = port, list(hosts), scanner_llm
        # where the scanner listens: loopback (default, private to this machine) or 0.0.0.0 in the
        # all-in-one container, so its console is reachable too; the page always talks to it on loopback
        self.bind_host = bind_host
        self.base = f"http://127.0.0.1:{port}"
        self.proc: subprocess.Popen | None = None
        self.lock = threading.Lock()
        self.state = "stopped"  # stopped | starting | up | failed (shown on the page)
        self.error = ""
        self.started_hosts: list[str] = []  # the allowlist the running scanner was started with

    def start_in_background(self) -> threading.Thread:
        """start() in a thread: the page and the chatbot do not wait for the scanner."""
        def run() -> None:
            with self.lock, keep_kind_node():
                try:
                    self.start()
                    # hosts added or removed on the page while it was starting: apply them now
                    while self.state != "failed" and self.hosts != self.started_hosts:
                        print("[ui] applying the allowlist changed during start-up", file=sys.stderr, flush=True)
                        self._restart()
                except RuntimeError as exc:
                    print(f"[ui] {exc}", file=sys.stderr, flush=True)
        thread = threading.Thread(target=run, name="scanner-start", daemon=True)
        thread.start()
        return thread

    def start(self) -> None:
        self.state, self.error = "starting", ""
        self.started_hosts = list(self.hosts)
        env = {"MCP_ALLOWED_TARGETS": ",".join(self.started_hosts), "A2A_ALLOWED_TARGETS": ",".join(self.started_hosts),
               "TLS_MODE": "off"}  # this private scanner stays on loopback http, whatever .env says (env beats .env)
        if not self.scanner_llm:
            env["GROQ_API_KEY"] = env["OPENROUTER_API_KEY"] = ""  # env beats .env: the scan's own LLM steps use their fallbacks
        LOGS.mkdir(parents=True, exist_ok=True)
        log = (LOGS / "chatbot-scanner.log").open("a", encoding="utf-8")
        cmd = ["uv", "run", "--project", str(REPO), "python", "-m", "pentest_agent.main",
               "--no-browser", "--no-target", "--host", self.bind_host, "--port", str(self.port)]
        self.proc = subprocess.Popen(cmd, cwd=REPO, env=child_env(env), stdout=log, stderr=subprocess.STDOUT,  # nosec B603 - our own interpreter and module, no shell
                                     **POPEN_GROUP)
        # Longer than the scanner's own Kubernetes sandbox bring-up (K8S_STARTUP_WAIT_SECONDS, 180 s by
        # default), which runs before it answers /healthz.
        deadline = time.monotonic() + SCANNER_START_SECONDS
        while not healthy(self.base):
            if self.proc.poll() is not None or time.monotonic() > deadline:
                self.state, self.error = "failed", f"the scanner did not start; see {LOGS / 'chatbot-scanner.log'}"
                raise RuntimeError(self.error)
            time.sleep(0.5)
        # an allowlist saved meanwhile still needs its restart: "up" only once the list is applied
        self.state = "up" if self.hosts == self.started_hosts else "starting"
        print(f"[ui] scanner up on {self.base}", file=sys.stderr, flush=True)

    def queue_hosts(self, hosts: list[str]) -> None:
        """While the scanner is starting: keep the new list; the start-up thread restarts with it once up."""
        self.hosts = list(hosts)

    def set_hosts(self, hosts: list[str]) -> None:
        with self.lock, keep_kind_node():
            self.hosts = list(hosts)
            self._restart()

    def _restart(self) -> None:
        """Stop the scanner and start it again with self.hosts (caller holds self.lock)."""
        stop(self.proc)
        for _ in range(60):  # wait until the port is free again
            with socket.socket() as sock:
                if sock.connect_ex(("127.0.0.1", self.port)) != 0:
                    break
            time.sleep(0.25)
        self.start()


# =============================================================================
# Page server
# =============================================================================
class State:
    def __init__(self, port: int, backend_port: int, scanner: Scanner | None, external_url: str | None):
        self.port, self.backend_port = port, backend_port
        self.scanner, self.external_url = scanner, external_url
        self.api_key = secrets.token_urlsafe(32)
        # session cookie -> {kind operator|account, user, roles, access, refresh, access_exp}; account
        # tokens stay here, server-side
        self.sessions: dict[str, dict] = {}
        self.mfa_pending: dict[str, tuple[str, float]] = {}  # page handle -> (scanner mfa_token, expiry)
        self.launch_codes: dict[str, float] = {}  # sha256(code) -> expiry
        self.lock = threading.Lock()
        # True while the scanner restarts with a new allowlist: chat, approvals, uploads and switches are
        # refused (503) and every open page locks its controls (GET /api/allowlist "restarting")
        self.restarting = False
        # conversation id -> {"owner": "<kind>:<user>", "user", "started"}: who may read and answer it
        self.threads: dict[str, dict] = {}

    def claim_thread(self, tid: str, owner: str, user: str) -> str:
        """The conversation's owner; the first caller that names a new id owns it."""
        with self.lock:
            entry = self.threads.get(tid)
            if entry is None:
                if len(self.threads) >= MAX_THREADS:
                    self.threads.pop(next(iter(self.threads)))
                entry = self.threads[tid] = {"owner": owner, "user": user, "started": time.time()}
            return entry["owner"]

    def recent_threads(self) -> list[tuple[str, dict]]:
        with self.lock:
            return list(self.threads.items())[-THREADS_LISTED:][::-1]

    def arm(self) -> str:
        code = secrets.token_urlsafe(24)
        with self.lock:
            self.launch_codes[hashlib.sha256(code.encode()).hexdigest()] = time.time() + 600
        return code

    def redeem(self, code: str) -> str | None:
        with self.lock:
            exp = self.launch_codes.pop(hashlib.sha256(code.encode()).hexdigest(), 0)  # single use
            if exp < time.time():
                return None
            session = secrets.token_urlsafe(32)
            self.sessions[session] = {"kind": "operator", "user": "operator", "roles": ["admin"]}
            return session

    def scanner_base(self) -> str:
        return (self.external_url or (self.scanner.base if self.scanner else "")).rstrip("/")

    def add_account_session(self, tokens: dict, user: str, roles: list[str]) -> str:
        session = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[session] = {"kind": "account", "user": user, "roles": roles,
                                      "access": tokens["access_token"], "refresh": tokens.get("refresh_token"),
                                      "access_exp": _exp_of(tokens["access_token"])}
        return session

    def hold_mfa(self, mfa_token: str) -> str:
        handle = secrets.token_urlsafe(24)
        with self.lock:
            now = time.time()
            for k in [k for k, (_t, exp) in self.mfa_pending.items() if exp < now]:
                del self.mfa_pending[k]
            self.mfa_pending[handle] = (mfa_token, now + MFA_PENDING_SECONDS)
        return handle

    def take_mfa(self, handle: str) -> str | None:
        with self.lock:
            token, exp = self.mfa_pending.pop(handle, ("", 0.0))
        return token if exp >= time.time() else None

    def allowlist(self) -> dict:
        if self.scanner is None:
            status, data = backend_call(self, "GET", "/api/policy")
            hosts = data.get("allowed_targets", []) if status == 200 else []
            setting = data.get("allowed_targets_setting") or "MCP_ALLOWED_TARGETS"
            return {"editable": False, "hosts": hosts,
                    "note": f"Set by the running pentest-agent ({setting} in its .env; restart it to change)."
                            if status == 200 else "The chatbot is still starting..."}
        return {"editable": True, "hosts": list(self.scanner.hosts), "restarting": self.restarting,
                "scanner": getattr(self.scanner, "state", "up")}


def start_backend(state: State, scanner_url: str, roles: str | None,
                  disable_tools: list[str] | None = None) -> subprocess.Popen:
    cmd = ["uv", "run", "--project", str(BACKEND_DIR), "python", "chatbot.py", "--serve",
           "--port", str(state.backend_port), "--url", scanner_url, "--allow-none"]
    if roles:
        cmd += ["--roles", roles]
    for tool in disable_tools or []:
        cmd += ["--disable-tool", tool]
    LOGS.mkdir(parents=True, exist_ok=True)
    log = (LOGS / "chatbot-mcp-api.log").open("w", encoding="utf-8")
    return subprocess.Popen(cmd, cwd=BACKEND_DIR, env=child_env({"CHATBOT_API_KEY": state.api_key}),  # nosec B603 - our own interpreter and module, no shell
                            stdout=log, stderr=subprocess.STDOUT, **POPEN_GROUP)


def backend_call(state: State, method: str, path: str, body: bytes | None = None,
                 content_type: str = "application/json", timeout: float = 30) -> tuple[int, dict]:
    req = urllib.request.Request(f"http://127.0.0.1:{state.backend_port}{path}", data=body, method=method,
                                 headers={"X-Chatbot-Key": state.api_key, "Content-Type": content_type})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310 - fixed http://127.0.0.1 URL
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as exc:
        with contextlib.suppress(ValueError):
            return exc.code, json.loads(exc.read() or b"{}")
        return exc.code, {"error": f"backend error {exc.code}"}
    except OSError:
        return 502, {"error": "the chatbot is starting (or stopped); see data/logs/chatbot-mcp-api.log"}


def _exp_of(token: str) -> float:
    """The exp claim of our own scanner's access token (read only to know when to refresh it; the
    scanner verifies every token itself)."""
    import base64

    try:
        part = token.split(".")[1]
        return float(json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))["exp"])
    except (IndexError, KeyError, ValueError, TypeError):
        return 0.0


def _tls() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def scanner_call(state: State, method: str, path: str, body: dict | None = None,
                 token: str | None = None, timeout: float = 30) -> tuple[int, dict]:
    """JSON call to the scanner (account sign-in and allowances), never from the browser."""
    base = state.scanner_base()
    if not base:
        return 503, {"detail": "the scanner is not configured"}
    headers = {"Content-Type": "application/json", "Origin": base}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_tls()) as r:  # nosec B310 - the scanner's own http(s) URL
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as exc:
        with contextlib.suppress(ValueError):
            return exc.code, json.loads(exc.read() or b"{}")
        return exc.code, {"detail": f"scanner error {exc.code}"}
    except OSError:
        return 503, {"detail": "the scanner is not reachable right now (it may still be starting)"}


def detail_of(data: dict, fallback: str) -> str:
    d = data.get("detail") if isinstance(data, dict) else None
    if isinstance(d, str):
        return d[:300]
    if isinstance(d, list) and d:
        return "; ".join(str(e.get("msg", "")) for e in d if isinstance(e, dict))[:300] or fallback
    return fallback


CHARGE_WATCH_SECONDS = 300


def charge_started_scans(state: State, sess: dict, tid: str, baseline: int, most: int) -> None:
    """After an approval: charge the account one daily scan per start the scanner accepted (seen as the
    conversation's scans_started count going up), at most ``most``; stop when the turn has ended."""
    charged, deadline = 0, time.time() + CHARGE_WATCH_SECONDS
    while charged < most and time.time() < deadline:
        time.sleep(2)
        status, ev = backend_call(state, "GET", f"/api/events?{urlencode({'thread_id': tid, 'after': 10**9})}")
        if status != 200:
            continue
        started = int(ev.get("scans_started") or 0) - baseline
        while charged < min(started, most):
            token = account_token(state, sess)
            if token is None:
                return
            scanner_call(state, "POST", "/api/account/usage/chat-scan", {}, token)
            charged += 1
        if not ev.get("busy") and started <= charged:
            return


def account_token(state: State, sess: dict) -> str | None:
    """The account's access token, refreshed shortly before it expires (None = signed out)."""
    if sess.get("kind") != "account":
        return None
    if sess["access_exp"] - time.time() > 60:
        return sess["access"]
    if not sess.get("refresh"):
        return None
    status, data = scanner_call(state, "POST", "/auth/refresh", {"refresh_token": sess["refresh"]})
    if status != 200 or "access_token" not in data:
        return None
    sess.update(access=data["access_token"], refresh=data.get("refresh_token") or sess["refresh"],
                access_exp=_exp_of(data["access_token"]))
    return sess["access"]


def backend_raw(state: State, path: str, timeout: float = 60) -> tuple[int, bytes, str]:
    """GET a non-JSON body (a report file) from the backend: (status, body, content type)."""
    req = urllib.request.Request(f"http://127.0.0.1:{state.backend_port}{path}",
                                 headers={"X-Chatbot-Key": state.api_key})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310 - fixed http://127.0.0.1 URL
            return r.status, r.read(), r.headers.get("Content-Type", "application/octet-stream")
    except urllib.error.HTTPError as exc:
        return exc.code, b"", "text/plain"
    except OSError:
        return 502, b"", "text/plain"


def make_handler(state: State):
    allowed_hosts = {f"127.0.0.1:{state.port}", f"localhost:{state.port}"}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}

    class Handler(BaseHTTPRequestHandler):
        sess: dict  # the signed-in session, set by _session_ok before any handler reads it
        def log_message(self, *a):
            pass

        def _headers(self, code: int, ctype: str, length: int, extra: dict | None = None) -> None:
            self.send_response(code)
            for k, v in {"Content-Type": ctype, "Content-Length": str(length), "Content-Security-Policy": CSP,
                         "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                         "X-Frame-Options": "DENY", "Cache-Control": "no-store", **(extra or {})}.items():
                self.send_header(k, str(v).replace("\r", "").replace("\n", ""))  # no header splitting
            self.end_headers()

        def _wants_page(self, code: int) -> bool:
            """A browser opening a page (not the page's fetch, not /api/) that ends in 401/403/404."""
            if code not in ERROR_PAGES or self.command not in ("GET", "HEAD") or self.path.startswith("/api/"):
                return False
            mode = self.headers.get("Sec-Fetch-Mode")
            return mode == "navigate" if mode is not None else "text/html" in self.headers.get("Accept", "")

        def _json(self, code: int, body: dict) -> None:
            if self._wants_page(code) and ERROR_PAGES[code].is_file():
                page = versioned_html(ERROR_PAGES[code].read_bytes().replace(b"Back to the console",
                                                                             b"Back to the chat"))
                self._headers(code, "text/html; charset=utf-8", len(page))
                if self.command == "GET":
                    self.wfile.write(page)
                return
            data = json.dumps(body, ensure_ascii=False).encode()
            self._headers(code, "application/json; charset=utf-8", len(data))
            self.wfile.write(data)

        def _host_ok(self) -> bool:
            if self.headers.get("Host", "") not in allowed_hosts:
                self._json(421, {"error": "wrong host"})
                return False
            return True

        def _session_ok(self) -> bool:
            self.session_id, sess = self._session()
            if sess is None:
                self._json(401, {"error": "sign in first", "signed_out": True})
                return False
            self.sess = sess
            return True

        def _session(self) -> tuple[str, dict | None]:
            jar = SimpleCookie(self.headers.get("Cookie", ""))
            sid = jar[COOKIE].value if COOKIE in jar else ""
            return sid, state.sessions.get(sid) if sid else None

        def _is_admin(self) -> bool:
            return "admin" in (getattr(self, "sess", None) or {}).get("roles", [])

        def _read_json(self, limit: int = 4096) -> dict:
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                raise ValueError("JSON only")
            try:
                body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), limit)) or b"{}")
            except (ValueError, json.JSONDecodeError) as exc:
                raise ValueError("invalid JSON") from exc
            return body if isinstance(body, dict) else {}

        def _drop_session(self) -> None:
            with state.lock:
                state.sessions.pop(self.session_id, None)

        def _owner(self) -> str:
            return f"{self.sess.get('kind')}:{self.sess.get('user')}"

        def _thread_ok(self, tid: str) -> bool:
            """Only the conversation's owner reads or answers it (admins too: no cross-account answers or
            reads); others get 404 as if it did not exist."""
            if not tid:
                return True
            if state.claim_thread(tid[:64], self._owner(), str(self.sess.get("user") or "")) == self._owner():
                return True
            self._json(404, {"error": "no such conversation"})
            return False

        def _threads(self) -> None:
            """GET /api/threads: this account's own running conversations, so a scan started from another
            tab or a script under the same account shows up here live. Never another account's."""
            out = []
            for tid, entry in state.recent_threads():
                if entry["owner"] != self._owner():
                    continue
                status, data = backend_call(state, "GET", f"/api/events?{urlencode({'thread_id': tid, 'after': 10**9})}")
                if status == 200 and (data.get("busy") or data.get("pending")):
                    out.append({"thread_id": tid, "user": entry["user"], "busy": bool(data.get("busy")),
                                "waiting": bool(data.get("pending")), "started": int(entry["started"])})
            self._json(200, {"threads": out})

        def _profile(self) -> None:
            """GET /api/profile: who is signed in, today's allowances and the account's LLM source
            (provider, model and key hint only; the key never leaves the scanner)."""
            base = {"kind": self.sess["kind"], "user": self.sess["user"], "roles": self.sess["roles"],
                    "admin": self._is_admin()}
            if self.sess.get("kind") != "account":
                self._json(200, {**base, "note": "Signed in with the operator's launch link (not an account): "
                                                 "no allowances, the server's LLM."})
                return
            token = account_token(state, self.sess)
            if token is None:
                self._drop_session()
                self._json(401, {"error": "your session ended; sign in again", "signed_out": True})
                return
            status, data = scanner_call(state, "GET", "/api/account", None, token)
            if status != 200:
                self._json(status, {"error": detail_of(data, "your profile could not be loaded")})
                return
            key = data.get("llm_key") or None
            quota = data.get("quota") or {}
            self._json(200, {**base, "quota": quota, "llm_source": quota.get("llm_source") or "system",
                             "llm_access": data.get("llm_access") or {},
                             "llm_key": {k: key.get(k) for k in ("provider", "model", "key_hint", "enabled", "set_via")} if key else None})

        def _profile_source(self, raw: bytes) -> None:
            """POST /api/profile/llm-source {source}: own key (no daily limit on console and MCP / A2A
            client scans) or the system LLM; stored by the scanner with the account."""
            try:
                body = json.loads(raw or b"{}")
            except (ValueError, json.JSONDecodeError):
                body = None
            source = body.get("source") if isinstance(body, dict) else None
            if source not in ("own", "system"):
                self._json(400, {"error": "source must be own or system"})
                return
            if self.sess.get("kind") != "account":
                self._json(409, {"error": "the operator's launch link is not an account: it has no LLM source"})
                return
            token = account_token(state, self.sess)
            if token is None:
                self._drop_session()
                self._json(401, {"error": "your session ended; sign in again", "signed_out": True})
                return
            status, data = scanner_call(state, "POST", "/api/account/llm/source",
                                        {"source": source, "set_via": "mcp"}, token)
            if status != 200:
                self._json(status, {"error": detail_of(data, "the choice was not saved")})
                return
            self._json(200, {"llm_source": data.get("llm_source"), "quota": data.get("quota") or {}})

        def _profile_key(self, action: str, raw: bytes) -> None:
            """The profile's My LLM key, like the console's: test (provider, model, key: every check
            step), save (the scanner checks again, then stores it sealed) or delete. The key passes
            through to the scanner only; it is never stored, logged or sent back to the page."""
            if self.sess.get("kind") != "account":
                self._json(409, {"error": "the operator's launch link is not an account: it has no LLM key"})
                return
            token = account_token(state, self.sess)
            if token is None:
                self._drop_session()
                self._json(401, {"error": "your session ended; sign in again", "signed_out": True})
                return
            if action == "delete":
                status, data = scanner_call(state, "DELETE", "/api/account/llm", None, token)
                self._json(200 if status in (200, 204) else status,
                           {"deleted": status in (200, 204)} if status in (200, 204)
                           else {"error": detail_of(data, "not deleted")})
                return
            try:
                body = json.loads(raw or b"{}")
            except (ValueError, json.JSONDecodeError):
                body = None
            if not isinstance(body, dict):
                self._json(400, {"error": "invalid JSON"})
                return
            provider, model, key = body.get("provider"), body.get("model"), body.get("api_key", "")
            if provider not in ("groq", "openrouter") or not isinstance(model, str) or not 0 < len(model) <= 200 \
                    or not isinstance(key, str) or len(key) > 400:
                self._json(400, {"error": "provider groq or openrouter, a model id and the API key (or empty to "
                                          "re-check the saved one)"})
                return
            out = {"provider": provider, "model": model.strip(), "api_key": key.strip()}
            path = "/api/account/llm/test" if action == "test" else "/api/account/llm"
            if action == "save":
                out.update(enabled=True, set_via="mcp")   # sg_llm_keys.set_via: set on the MCP chat page
            status, data = scanner_call(state, "POST", path, out, token, timeout=60)
            check = data.get("check") if action == "save" else data
            steps = [{"name": str(x.get("name", ""))[:20], "ok": bool(x.get("ok")), "detail": str(x.get("detail", ""))[:300]}
                     for x in (check or {}).get("steps", []) if isinstance(x, dict)][:8] if isinstance(check, dict) else []
            reply = {"ok": status == 200 and (action == "save" or bool(data.get("ok"))), "steps": steps,
                     "warnings": [str(w)[:300] for w in (check or {}).get("warnings", [])][:4] if isinstance(check, dict) else [],
                     "models": [str(m)[:200] for m in (data.get("models") or [])][:400] if action == "test" else []}
            if status != 200:
                reply["error"] = detail_of(data, "the check did not pass" if action == "test" else "not saved")
            self._json(200 if status in (200, 422) else status, reply)

        def _account_gate(self, path: str, raw: bytes) -> bool:
            """Accounts: still approved and active, the right role, and the daily allowances."""
            if self.sess.get("kind") != "account":
                return True
            token = account_token(state, self.sess)
            if token is None:
                self._drop_session()
                self._json(401, {"error": "your session ended; sign in again", "signed_out": True})
                return False
            if (path == "/api/allowlist" or path.removeprefix("/api/") in ADMIN_POST) and not self._is_admin():
                self._json(403, {"error": "only admins change the allowlist, the LLM or the MCP switches"})
                return False
            if path == "/api/send":
                status, data = scanner_call(state, "POST", "/api/account/usage/mcp-message", {}, token)
            elif path == "/api/decide":
                status, data = self._charge_scan(token, raw)
            else:
                status, data = scanner_call(state, "GET", "/api/account", None, token)
            if status in (401, 403):
                if status == 401:
                    self._drop_session()
                self._json(status, {"error": detail_of(data, "not allowed"), "signed_out": status == 401})
                return False
            if status != 200:
                self._json(status, {"error": detail_of(data, "the scanner refused this")})
                return False
            return True

        def _charge_scan(self, token: str, raw: bytes) -> tuple[int, dict]:
            """Approving a start_scan / start_demo_scan needs a scan left today; the scan is charged only
            once the scanner really started it (a start it refuses, e.g. busy, costs nothing)."""
            try:
                body = json.loads(raw or b"{}")
                answers = list(body.get("answers") or [])
                tid = str(body.get("thread_id") or "")[:64]
            except (ValueError, json.JSONDecodeError, TypeError, AttributeError):
                return 400, {"detail": "invalid JSON"}
            status, pending = backend_call(state, "GET", f"/api/pending?{urlencode({'thread_id': tid})}")
            tools = pending.get("tools", []) if status == 200 else []
            starts = sum(1 for name, ans in zip(tools, answers, strict=False)
                         if name in START_TOOLS and isinstance(ans, dict) and ans.get("type") in ("approve", "edit"))
            status, data = scanner_call(state, "GET", "/api/account", None, token)
            if status != 200 or not starts:
                return status, data
            if (data.get("quota") or {}).get("llm_source") == "own":
                # the account's own LLM key: one single-use delegation per approved start; the scanner
                # runs those scans on the account's key and counts them (no daily limit) when it starts them
                status, minted = scanner_call(state, "POST", "/api/account/llm-delegation", {"count": starts}, token)
                tokens = minted.get("tokens") if status == 200 else None
                if isinstance(tokens, list) and len(tokens) == starts:
                    self.delegations = [str(t) for t in tokens]
                    return 200, {}
            scan = (data.get("quota") or {}).get("mcp_scan") or {}  # MCP scans: their own allowance
            if scan.get("limit") and (scan.get("left") or 0) < starts:
                return 429, {"detail": f"your daily allowance of {scan['limit']} MCP scan"
                                       f"{'s' if scan['limit'] != 1 else ''} is used up; it resets at 00:00 UTC"}
            status, ev = backend_call(state, "GET", f"/api/events?{urlencode({'thread_id': tid, 'after': 10**9})}")
            baseline = int(ev.get("scans_started") or 0) if status == 200 else 0
            sess = self.sess  # the stored session itself: a token refresh must update it, not a copy
            threading.Thread(target=charge_started_scans, args=(state, sess, tid, baseline, starts),
                             name="chat-scan-charge", daemon=True).start()
            return 200, {}

        def _account_login(self, mfa: bool) -> None:
            """POST /login/account {username, password} or /login/mfa {pending, code}: the scanner checks
            the account; its tokens stay here and the page gets the session cookie."""
            try:
                body = self._read_json()
            except ValueError as exc:
                self._json(415 if "JSON only" in str(exc) else 400, {"error": str(exc)})
                return
            if mfa:
                token = state.take_mfa(str(body.get("pending") or "")[:64])
                if token is None:
                    self._json(401, {"error": "the sign-in step expired; enter your password again"})
                    return
                status, data = scanner_call(state, "POST", "/auth/login/mfa",
                                            {"mfa_token": token, "code": str(body.get("code") or "")[:20]})
                if status == 401 and "again" not in detail_of(data, ""):
                    self._json(401, {"error": detail_of(data, "wrong code"), "pending": state.hold_mfa(token)})
                    return
            else:
                status, data = scanner_call(state, "POST", "/auth/login",
                                            {"username": str(body.get("username") or "")[:254],
                                             "password": str(body.get("password") or "")[:256]})
            if status != 200:
                self._json(status, {"error": detail_of(data, "sign-in failed")})
                return
            if data.get("mfa_required"):
                self._json(200, {"mfa_required": True, "pending": state.hold_mfa(str(data.get("mfa_token")))})
                return
            status, me = scanner_call(state, "GET", "/api/account", None, data.get("access_token"))
            roles = [str(r) for r in me.get("roles", [])] if status == 200 else []
            if not any(r in CHAT_ROLES for r in roles):
                scanner_call(state, "POST", "/auth/logout", {"refresh_token": data.get("refresh_token")})
                self._json(403, {"error": "the MCP chat needs the mcp_user role (or admin); ask an admin to "
                                          "grant it on the scanner's console"})
                return
            user = str((me.get("account") or {}).get("username") or me.get("subject") or "")[:64]
            session = state.add_account_session(data, user, roles)
            self._headers(200, "application/json; charset=utf-8", 2, {
                "Set-Cookie": f"{COOKIE}={session}; HttpOnly; SameSite=Strict; Path=/"})
            self.wfile.write(b"{}")

        def _signup_info(self) -> None:
            """GET /signup/info (public): whether the scanner takes new accounts, and its password rule.
            Nothing about existing accounts."""
            status, meta = scanner_call(state, "GET", "/ui/meta", None, timeout=10)
            acc = (meta.get("accounts") or {}) if status == 200 else {}
            self._json(200, {"accounts": bool(acc.get("enabled")), "signup": bool(acc.get("signup")),
                             "password_min_length": int(acc.get("password_min_length") or 12),
                             "reachable": status == 200})

        def _account_signup(self) -> None:
            """POST /signup/account {username, password, email?}: asks the scanner for a new account
            (always pending until an admin approves it; marked as asked for on the MCP chat page). The
            password passes through and is never stored or logged here."""
            try:
                body = self._read_json()
            except ValueError as exc:
                self._json(415 if "JSON only" in str(exc) else 400, {"error": str(exc)})
                return
            status, data = scanner_call(state, "POST", "/auth/signup", {
                "username": str(body.get("username") or "").strip()[:64],
                "password": str(body.get("password") or "")[:256],
                "email": str(body.get("email") or "").strip()[:254],
                "via": "mcp"})
            if status != 201:
                self._json(status if 400 <= status < 600 else 502, {"error": detail_of(data, "sign-up failed")})
                return
            self._json(201, {"status": str(data.get("status") or "pending")[:20],
                             "message": "Account requested. An admin approves every new account; until then you "
                                        "cannot sign in. The MCP chat needs the mcp_user role (or admin): ask "
                                        "for it when the admin approves you."
                                        + (" You get an e-mail when it is approved." if body.get("email") else "")})

        def _logout(self) -> None:
            sid, sess = self._session()
            if sess is not None:
                with state.lock:
                    state.sessions.pop(sid, None)
                if sess.get("kind") == "account" and sess.get("refresh"):
                    scanner_call(state, "POST", "/auth/logout", {"refresh_token": sess["refresh"]})
            self._headers(204, "text/plain", 0, {"Set-Cookie": f"{COOKIE}=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/"})

        def do_GET(self):
            if not self._host_ok():
                return
            u = urlsplit(self.path)
            if u.path in FILES:  # the page itself holds no data: every /api/ call needs the session cookie
                path, ctype = FILES[u.path]
                data = path.read_bytes()
                if ctype.startswith("text/html"):  # the page: its asset links carry the files' versions
                    data = versioned_html(data)
                self._headers(200, ctype, len(data))
                self.wfile.write(data)
                return
            if u.path == "/signup/info":
                self._signup_info()
                return
            if not self._session_ok():
                return
            if u.path == "/api/me":
                self._json(200, {"kind": self.sess["kind"], "user": self.sess["user"],
                                 "roles": self.sess["roles"], "admin": self._is_admin()})
                return
            if u.path == "/api/profile":
                self._profile()
                return
            if u.path == "/api/allowlist":
                self._json(200, state.allowlist())
                return
            if u.path == "/api/threads":
                self._threads()
                return
            if u.path == "/api/events" and not self._thread_ok((parse_qs(u.query).get("thread_id") or [""])[0]):
                return
            m = REPORT_PATH_RE.fullmatch(u.path)
            if m and ".." not in m.group(1):
                self._report(m.group(1), m.group(2) or "report.html")
                return
            name = u.path.removeprefix("/api/")
            if u.path.startswith("/api/") and name in API_GET:
                self._json(*backend_call(state, "GET", f"/api/{name}" + (f"?{u.query}" if u.query else "")))
                return
            self._json(404, {"error": "not found"})

        def _report(self, session_id: str, filename: str) -> None:
            """A scan report, fetched by the backend with the chatbot's token (the scanner checks
            that the report is this chatbot's). HTML opens inline under the report CSP (no scripts),
            md/json/docx/pdf/xlsx/csv download as <session_id>.<ext>."""
            status, body, ctype = backend_raw(state, f"/api/report?{urlencode({'id': session_id, 'file': filename, 'tenant': self._owner()})}")
            if status != 200:
                self._json(404 if status in (401, 403, 404) else 502,
                           {"error": "report not found" if status in (401, 403, 404) else "scanner unavailable"})
                return
            ctype, inline = REPORT_TYPES[filename]
            extra = {"Content-Security-Policy": REPORT_CSP}
            if not inline:
                ext = filename.rsplit(".", 1)[1]
                extra["Content-Disposition"] = f'attachment; filename="{session_id}.{ext}"'
            self._headers(200, ctype, len(body), extra)
            self.wfile.write(body)

        def _login(self) -> None:
            """POST /login {"code"}: the launch code from the link's #fragment (read by the page, never
            sent in a URL) -> HttpOnly SameSite=Strict session cookie. Single use, 10 minutes."""
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                self._json(415, {"error": "JSON only"})
                return
            try:
                body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1024)) or b"{}")
            except (ValueError, json.JSONDecodeError):
                body = {}
            code = body.get("code") if isinstance(body, dict) else None
            session = state.redeem(code) if isinstance(code, str) and 0 < len(code) <= 128 else None
            if not session:
                self._json(403, {"error": "this launch link was used or expired; restart serve_ui.py"})
                return
            self._headers(204, "text/plain", 0, {
                "Set-Cookie": f"{COOKIE}={session}; HttpOnly; SameSite=Strict; Path=/"})

        def do_POST(self):
            if not self._host_ok():
                return
            if self.headers.get("Origin", "") not in allowed_origins:
                self._json(403, {"error": "cross-origin request refused"})
                return
            if self.path == "/login":
                self._login()
                return
            if self.path in ("/login/account", "/login/mfa"):
                self._account_login(self.path == "/login/mfa")
                return
            if self.path == "/logout":
                self._logout()
                return
            if self.path == "/signup/account":
                self._account_signup()
                return
            if not self._session_ok():
                return
            if state.restarting and self.path != "/api/allowlist":
                self._json(503, {"error": RESTARTING_TEXT, "restarting": True})
                return
            if self.path.startswith("/api/upload?"):
                tid = (parse_qs(urlsplit(self.path).query).get("thread_id") or [""])[0]
                if self._thread_ok(tid) and self._account_gate("/api/upload", b""):
                    self._upload()
                return
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                self._json(415, {"error": "JSON only"})
                return
            length = min(int(self.headers.get("Content-Length") or 0), 64_000)
            raw = self.rfile.read(length)
            if self.path == "/api/profile/llm-source":
                self._profile_source(raw)
                return
            if self.path in ("/api/profile/llm-key/test", "/api/profile/llm-key", "/api/profile/llm-key/delete"):
                self._profile_key({"/api/profile/llm-key/test": "test", "/api/profile/llm-key": "save"}.get(
                    self.path, "delete"), raw)
                return
            try:
                named = json.loads(raw or b"{}")
                tid = str(named.get("thread_id") or "") if isinstance(named, dict) else ""
            except (ValueError, json.JSONDecodeError):
                named, tid = None, ""
            if not self._thread_ok(tid):
                return
            if isinstance(named, dict) and tid:  # the backend scopes scans and reports to this tenant
                named["tenant"] = self._owner()
                named.pop("llm_delegations", None)  # set below by this server only, never by the browser
                raw = json.dumps(named).encode()
            self.delegations = []
            if not self._account_gate(self.path, raw):
                return
            if self.path == "/api/decide" and isinstance(named, dict):
                named["llm_delegations"] = self.delegations  # own-key scans: one token per approved start
                raw = json.dumps(named).encode()
            if self.path == "/api/allowlist":
                self._allowlist(raw)
                return
            name = self.path.removeprefix("/api/")
            if not (self.path.startswith("/api/") and name in API_POST):
                self._json(404, {"error": "not found"})
                return
            self._json(*backend_call(state, "POST", f"/api/{name}", raw))

        def _upload(self) -> None:
            """Raw .zip (MIME + size + signature checked here, again in the backend and on the
            scanner), forwarded with ?thread_id=&filename=."""
            ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            if ctype not in ZIP_TYPES:
                self._json(415, {"error": "only .zip archives (application/zip) are accepted"})
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_UPLOAD_BYTES:
                self._json(413, {"error": f"the archive must be at most {MAX_UPLOAD_BYTES // 1048576} MB"})
                return
            q = parse_qs(urlsplit(self.path).query)
            query = urlencode({"thread_id": (q.get("thread_id") or [""])[0][:64],
                               "filename": (q.get("filename") or [""])[0][:120], "tenant": self._owner()})
            self._json(*backend_call(state, "POST", f"/api/upload?{query}", self.rfile.read(length),
                                     content_type=ctype, timeout=150))

        def _allowlist(self, raw: bytes) -> None:
            """{"add": "host or URL"} or {"remove": "host"}: restarts the scanner with the new list."""
            if state.scanner is None:
                self._json(409, state.allowlist())
                return
            try:
                body = json.loads(raw or b"{}")
                hosts = list(state.scanner.hosts)
                if body.get("add"):
                    host = normalize_host(str(body["add"]))
                    if host not in hosts:
                        if len(hosts) >= MAX_ALLOWED_HOSTS:
                            raise ValueError(f"at most {MAX_ALLOWED_HOSTS} hosts")
                        hosts.append(host)
                elif body.get("remove"):
                    hosts = [h for h in hosts if h != str(body["remove"]).lower()]
                else:
                    raise ValueError("send {\"add\": host} or {\"remove\": host}")
            except (ValueError, json.JSONDecodeError) as exc:
                self._json(400, {"error": str(exc)})
                return
            status, info = backend_call(state, "GET", "/api/info")
            if status == 200 and info.get("busy"):
                self._json(409, {"error": "a scan or reply is in progress; change the allowlist when it ends"})
                return
            if hosts == state.scanner.hosts:
                self._json(200, state.allowlist())
                return
            if getattr(state.scanner, "state", "up") == "starting":
                # accepted at once; the scanner picks the new list up as soon as it is up (one restart)
                state.scanner.queue_hosts(hosts)
                self._json(200, {**state.allowlist(), "pending": True,
                                 "note": "Saved. The scanner is still starting; it restarts once with this "
                                         "list as soon as it is up."})
                return
            with state.lock:
                if state.restarting:
                    self._json(409, {"error": RESTARTING_TEXT, "restarting": True})
                    return
                state.restarting = True
            try:
                state.scanner.set_hosts(hosts)
            except RuntimeError as exc:
                self._json(500, {"error": str(exc)})
                return
            finally:
                state.restarting = False
            print(f"[ui] scanner restarted; allowed targets: {', '.join(hosts) or '(demo app only)'}",
                  file=sys.stderr, flush=True)
            self._json(200, state.allowlist())

    return Handler


class _LaunchStopped(Exception):
    """The launcher gives up before serving (the message is printed, exit code 2)."""


def _arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="ScopeGuard MCP chatbot: scanner + chatbot + UI in one command")
    ap.add_argument("--host", default=os.environ.get("CHATBOT_UI_HOST") or "127.0.0.1",
                    help="bind address (default 127.0.0.1; the Docker image uses 0.0.0.0 inside the container)")
    ap.add_argument("--port", type=int, default=8800, help="UI port (default 8800)")
    ap.add_argument("--backend-port", type=int, default=8801, help="chatbot API port (default 8801)")
    ap.add_argument("--scanner-port", type=int, default=0, help="scanner port (default: a free port)")
    ap.add_argument("--scanner-host", default=os.environ.get("SCANNER_HOST") or "127.0.0.1",
                    help="where the scanner listens (default 127.0.0.1; 0.0.0.0 publishes its console too, "
                         "as the all-in-one container does)")
    ap.add_argument("--allow", action="append", default=None, metavar="HOST_OR_URL",
                    help="hosts allowed from the start (repeatable; default CHATBOT_ALLOW in .env). "
                         "More can be added in the UI.")
    ap.add_argument("--url", default=os.environ.get("SCOPEGUARD_URL") or None,
                    help="use a scanner you run yourself instead of starting one (its .env decides the allowlist)")
    ap.add_argument("--no-scanner-llm", action="store_true",
                    help="the scanner skips its own LLM steps (faster); the chat agent still uses the LLM")
    ap.add_argument("--roles", default=None, help="token roles (default: CHATBOT_ROLES in .env, else scanner)")
    ap.add_argument("--disable-tool", action="append", default=None, metavar="TOOL",
                    help="switch a chat tool off (repeatable; default: CHATBOT_DISABLED_TOOLS in .env)")
    ap.add_argument("--no-browser", action="store_true", help="print the link instead of opening a browser")
    return ap


def _own_scanner_url(url: str) -> str:
    scanner_url = url.rstrip("/")
    if urlsplit(scanner_url).scheme not in ("http", "https"):
        raise _LaunchStopped(f"--url must be an http(s) URL: {scanner_url}")
    print(f"[ui] using the scanner at {scanner_url}"
          + ("" if healthy(scanner_url) else " (not answering yet: MCP shows red until it does)"), file=sys.stderr)
    return scanner_url


def _new_scanner(a: argparse.Namespace, env: dict) -> Scanner:
    """The scanner this launcher starts, with the allowlist from --allow or CHATBOT_ALLOW (not started yet)."""
    initial = a.allow if a.allow is not None else (env.get("CHATBOT_ALLOW") or "").split(",")
    hosts = []
    for h in initial:
        if h.strip():
            try:
                hosts.append(normalize_host(h))
            except ValueError as exc:
                raise _LaunchStopped(str(exc)) from None
    scanner_llm = not (a.no_scanner_llm or env.get("CHATBOT_NO_SCANNER_LLM", "").lower() == "true")
    scanner = Scanner(a.scanner_port or free_port(), hosts, scanner_llm, a.scanner_host)
    print(f"[ui] starting the scanner on {scanner.base} in the background (allowed: "
          f"{', '.join(hosts) or 'demo app only'}{'' if scanner_llm else '; without its own LLM steps'}) - "
          f"log: {LOGS / 'chatbot-scanner.log'}; MCP shows red until it is up", file=sys.stderr, flush=True)
    return scanner


def _ports_free(*ports: int) -> None:
    for port in ports:
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                raise _LaunchStopped(f"port {port} is already in use (another chatbot running?). Stop it, or "
                                     "pass --port / --backend-port.")


def main(argv: list[str] | None = None) -> int:
    env = {**read_env_file(REPO / ".env"), **read_env_file(BACKEND_DIR / ".env")}
    a = _arg_parser().parse_args(argv)
    scanner = None
    procs: list[subprocess.Popen] = []
    try:
        if a.url:
            scanner_url = _own_scanner_url(a.url)
        else:
            scanner = _new_scanner(a, env)
            scanner_url = scanner.base
        _ports_free(a.port, a.backend_port)
        state = State(a.port, a.backend_port, scanner, a.url)
        print(f"[ui] starting the chatbot backend on 127.0.0.1:{a.backend_port} - log: "
              f"{LOGS / 'chatbot-mcp-api.log'}", file=sys.stderr, flush=True)
        procs.append(start_backend(state, scanner_url, a.roles, a.disable_tool))
        if scanner:  # after the port checks: nothing is left running when the launcher gives up early
            scanner.start_in_background()
        try:
            server = ExclusiveServer((a.host, a.port), make_handler(state))
        except OSError:
            print(f"[ui] port {a.port} is already in use (another chatbot UI running?). Stop it or pass "
                  f"--port.", file=sys.stderr)
            return 2
        link = f"http://127.0.0.1:{a.port}/#code={state.arm()}"  # fragment: never sent to the server
        print(f"[ui] ScopeGuard MCP chatbot: {link}\n[ui] (single-use link, valid 10 minutes; Ctrl+C stops "
              f"everything)", file=sys.stderr, flush=True)
        print(f"LAUNCH LINK: {link}", flush=True)  # stdout too, so `docker compose logs` shows it
        if not a.no_browser:
            webbrowser.open(link)
        server.serve_forever()
    except _LaunchStopped as exc:
        print(f"[ui] {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            stop(p)
        if scanner:
            stop(scanner.proc)
    return 0


if __name__ == "__main__":
    sys.exit(main())
