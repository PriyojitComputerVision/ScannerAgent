"""Command line entry point.

  python -m scopeguard.cli --simulate                 # self-contained demo + self-test
  python -m scopeguard.cli --url http://localhost:3000 --i-have-authorization
  python -m scopeguard.cli --simulate --serve         # ...then view it at http://127.0.0.1:8000/
  python -m scopeguard.cli --serve                    # just browse existing reports
"""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import os
import socket
import sys
import time
import urllib.parse as up
from pathlib import Path

from scopeguard import audit, netpolicy
from scopeguard.report import (
    DOWNLOADABLE,
    REPORT_CSP,
    download_name,
    render_index,
    write_reports,
)
from scopeguard.sandbox import SandboxError, run_sandboxed_scan
from scopeguard.simulated_target import SimulatedTarget

# What the simulated target is built to expose (substring of finding title).
EXPECTED = [
    "Reflected input without output encoding", "Possible SQL injection", "Open redirect",
    "Path traversal", "Exposed environment file", "Directory listing enabled",
    "CORS reflects arbitrary Origin", "Password form served over plaintext HTTP",
    "JS_EVAL", "JS_INNERHTML", "AWS_ACCESS_KEY", "Missing Content-Security-Policy",
    "missing HttpOnly", "TRACE method enabled",
]


def _print_summary(res: dict) -> None:
    order = ["critical", "high", "medium", "low", "info"]
    counts = {s: sum(1 for f in res["findings"] if f["severity"] == s) for s in order}
    print(f"\nPages crawled: {len(res['crawled_pages'])} | requests: {res['requests_made']} | "
          f"blocked external links: {len(res['external_links_blocked'])} | {res['duration_seconds']}s")
    print("Severity:", ", ".join(f"{k}={v}" for k, v in counts.items()))
    for f in res["findings"]:
        print(f"  [{f['severity'].upper():8}] {f['title']}  ({f.get('affected_url') or ''})")
    for rf in res["red_flags"]:
        print("  RED FLAG:", rf)


def make_report_server(reports_dir: str, port: int):
    """Loopback-only HTTP server for the reports directory (not started)."""
    import functools
    import http.server

    root = Path(reports_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)

    class Handler(http.server.SimpleHTTPRequestHandler):
        def end_headers(self):
            parts = self.path.split("?", 1)[0].strip("/").split("/")
            if len(parts) == 2 and parts[1] in DOWNLOADABLE:  # /<report>/report.docx
                name = download_name(parts[0], parts[1]).replace("\r", "").replace("\n", "").replace('"', "")
                self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", REPORT_CSP)  # inline (data:) logo only
            super().end_headers()

        def do_GET(self):
            if self.path.split("?", 1)[0] in ("/", "/index.html"):
                body = render_index(root).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.endswith("/") and self.path.count("/") == 2:  # /<report>/ -> its HTML view
                self.path += "report.html"
            super().do_GET()

        def list_directory(self, path):  # no raw directory listings
            self.send_error(404)

        def log_message(self, *args):
            pass

    from scopeguard.simulated_target import QuietThreadingHTTPServer

    return QuietThreadingHTTPServer(("127.0.0.1", port), functools.partial(Handler, directory=str(root)))


def serve_reports(reports_dir: str, port: int, open_path: str = "") -> None:
    """Serve the reports directory on loopback only until Ctrl+C."""
    httpd = make_report_server(reports_dir, port)
    base = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print(f"\nServing reports at {base}")
    if open_path:
        print(f"This report:       {base}{open_path}")
    print("Press Ctrl+C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


def _reachable(host: str, port: int, timeout: float = 3.0) -> bool:
    """True if any resolved address of host:port accepts a TCP connection."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return False
    for fam, stype, proto, _, addr in infos:
        try:
            with socket.socket(fam, stype, proto) as s:
                s.settimeout(timeout)
                s.connect(addr)
            return True
        except OSError:
            continue
    return False


# CLI exit code -> audit outcome (see main()).
_CLI_OUTCOMES = {0: "completed", 1: "completed", 2: "failed", 3: "refused", 4: "failed", 5: "refused"}
_DOWNLOADS_REFUSED = "File downloads refused (body discarded unread)"


def _audit_cli(ctx: dict, rc: int | None, started: str, *, via: str = "cli", say=print) -> None:
    """Append the scan's tamper-evident audit record (scopeguard.audit). No secrets:
    the bearer token is recorded only as 'provided'. ``via``: cli, or library (scopeguard.api);
    ``say``: where the one-line note goes (the library passes a no-op)."""
    res = ctx.get("res") or {}
    report = _report_record(ctx.get("paths"))
    user = _cli_user()
    finished = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    record = {
        "event": "scan",
        "outcome": _CLI_OUTCOMES.get(rc, "rejected") if rc is not None else "rejected",
        "reason": audit.scrub(ctx.get("reason", "")),
        "session_id": (report or {}).get("folder") or "",
        "actor": {"sub": user[:200], "roles": [f"local-{via}"]},
        "client": {"via": via, "mode": ctx.get("mode", "")},
        "target": {"url": audit.sanitize_url(ctx.get("target")), "profile": ctx.get("profile", ""),
                   "extra_hosts": [audit.scrub(h, 260) for h in ctx.get("allow", [])][:20],
                   "jwt_provided": bool(ctx.get("bearer")), "login_provided": False,
                   "source_check": False, "notes_provided": False},
        "started_at": started,
        "finished_at": finished,
        "duration_s": round((dt.datetime.fromisoformat(finished) - dt.datetime.fromisoformat(started))
                            .total_seconds(), 1),
        "steps": {},
        "results": _results_record(res),
        "config": {"sandbox": "process", "block_private_targets": bool(ctx.get("block_private"))},
        "report": report,
    }
    try:
        entry = audit.append(record, audit.log_path(), audit.hmac_key() or None)
        say(f"Audit record #{entry['seq']} written to {audit.log_path()}")
    except Exception as exc:  # noqa: BLE001 - never hide the scan result behind an audit error
        print(f"WARNING: could not write the audit record: {exc}", file=sys.stderr)


def _report_record(paths: dict | None) -> dict | None:
    """The report folder and each file's SHA-256 (None when no report was written)."""
    if not paths:
        return None
    files = {Path(p).name: audit.file_sha256(p) for p in paths.values()}
    return {"folder": Path(next(iter(paths.values()))).parent.name, "files": {k: v for k, v in files.items() if v}}


def _cli_user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - no user name available
        return "unknown"


def _results_record(res: dict) -> dict:
    """Counts only: findings per severity, pages, blocked links, refused downloads, scrubbed red flags."""
    findings = [f for f in res.get("findings") or [] if isinstance(f, dict)]
    by_sev = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for f in findings:
        if f.get("severity") in by_sev:
            by_sev[f["severity"]] += 1
    coverage = res.get("attack_summary") or {}
    return {
        "findings": len(findings), "by_severity": by_sev,
        "pages_crawled": len(res.get("crawled_pages") or []),
        "external_links_blocked": len(res.get("external_links_blocked") or []),
        "downloads_refused": int((coverage.get(_DOWNLOADS_REFUSED) or {}).get("tested", 0)),
        "red_flags": [audit.scrub(r, 200) for r in res.get("red_flags") or []][:10],
    }


def main(argv=None) -> int:
    """Run the CLI; every scan attempt (also refused ones) ends with an audit record."""
    from scopeguard import update_check
    from scopeguard.pyversion import warn_if_unsupported

    warn_if_unsupported()
    update_check.start()  # background, stderr, once a day; UPDATE_CHECK=false turns it off
    ctx: dict = {}
    started = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    rc = None
    try:
        rc = _main(argv, ctx)
        return rc
    finally:
        if ctx.get("target"):
            _audit_cli(ctx, rc, started)


def _cli_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="scopeguard", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Guard-railed web scanner (stdlib only): DAST + JavaScript SAST in a sandboxed worker. "
                    "Only scan targets you own or are authorized to test.",
        epilog="examples:\n"
               "  scopeguard --simulate        self-test on the built-in vulnerable app (exit 0 = pass)\n"
               "  scopeguard --url http://localhost:3000 --profile standard --i-have-authorization\n"
               "  scopeguard --serve           browse reports at http://127.0.0.1:8000/\n"
               "exit codes: 0 ok, 4 nothing listening on the target, 5 target refused by the network policy")
    ap.add_argument("--simulate", action="store_true", help="scan the built-in vulnerable local target")
    ap.add_argument("--url")
    ap.add_argument("--profile", default="standard", choices=["quick", "standard", "aggressive", "auth_deep"])
    ap.add_argument("--allow", action="append", default=[], help="extra allowed host[:port]")
    ap.add_argument("--bearer")
    ap.add_argument("--out", default="data/reports")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--i-have-authorization", action="store_true",
                    help="confirm you own / are authorized to test --url")
    ap.add_argument("--serve", action="store_true",
                    help="after the scan (or alone) serve reports at http://127.0.0.1:PORT/")
    ap.add_argument("--port", type=int, default=8000, help="port for --serve (default 8000)")
    return ap


def _main(argv, ctx: dict) -> int:
    ap = _cli_parser()
    a = ap.parse_args(argv)

    if a.serve and not a.simulate and not a.url:
        serve_reports(a.out, a.port)
        return 0

    ctx.update(target=a.url or "simulated target", profile=a.profile, allow=list(a.allow), bearer=bool(a.bearer),
               mode="simulated" if a.simulate else "live")
    done = _scan_simulated(a, ctx) if a.simulate else _scan_live(a, ap, ctx)
    if isinstance(done, int):
        return done
    res, target, mode = done

    _print_summary(res)
    out = Path(a.out) / f"{mode}-{time.strftime('%Y%m%d%H%M%S')}"
    paths = write_reports(str(out), target, res, mode)
    ctx.update(res=res, paths=paths)
    print("\nReports:", ", ".join(paths.values()))
    print("Sandbox egress locked to:", res["sandbox"]["egress_ips"], res["sandbox"]["egress_ports"])

    rc = _self_test(res) if a.simulate and a.profile != "quick" else 0
    if rc:
        ctx["reason"] = "self-test failed: planted issues not detected"
    if a.serve:
        serve_reports(a.out, a.port, f"{out.name}/")
    return rc


def _scan_simulated(a, ctx: dict) -> tuple[dict, str, str] | int:
    """--simulate: the built-in vulnerable app on loopback, scanned from the sandbox."""
    with SimulatedTarget() as t:
        print(f"[sim] vulnerable target on {t.url} (loopback only)")
        ctx["target"] = t.url
        scan = {"target_url": t.url, "allowed_domains": [t.netloc], "profile": a.profile,
                "delay": 0.0, "bearer": None}
        try:
            res = run_sandboxed_scan(scan, wall_timeout=a.timeout)
        except SandboxError as e:
            print("SANDBOX ERROR:", e)
            ctx["reason"] = f"sandbox error: {e}"
            return 2
        return res, t.url, "simulated"


def _scan_live(a, ap: argparse.ArgumentParser, ctx: dict) -> tuple[dict, str, str] | int:
    """--url: refused without --i-have-authorization, by the network policy or when nothing listens."""
    if not a.url:
        ap.error("--url or --simulate required")
    if not a.i_have_authorization:
        print("Refusing: pass --i-have-authorization only for systems you own or may test.")
        ctx["reason"] = "--i-have-authorization was not given"
        return 3
    p = up.urlparse(a.url)
    if p.scheme not in ("http", "https") or not p.hostname:
        ap.error("--url must be http(s)://host[:port]")
    if git_reason := netpolicy.git_link_reason(a.url):
        ap.error(f"--url: {git_reason.split(': ', 1)[0]}; scan the site's own address instead")
    port = p.port or (443 if p.scheme == "https" else 80)
    block_private = os.environ.get("BLOCK_PRIVATE_TARGETS", "").strip().lower() in ("1", "true", "yes")
    ctx["block_private"] = block_private
    refused = _refused_host(p.hostname, a.allow, block_private, ctx)
    if refused:
        return refused
    if not _reachable(p.hostname, port):
        print(f"Target not reachable: nothing is accepting connections on {p.hostname}:{port}.\n"
              "Start your application first (or check the URL/port), then re-run.")
        ctx["reason"] = f"target not reachable on {p.hostname}:{port}"
        return 4
    scan = {"target_url": a.url, "allowed_domains": [p.netloc, *a.allow], "profile": a.profile,
            "bearer": a.bearer}
    try:
        res = run_sandboxed_scan(scan, wall_timeout=a.timeout, block_private=block_private)
    except SandboxError as e:
        print("SANDBOX ERROR:", e)
        ctx["reason"] = f"sandbox error: {e}"
        return 2
    return res, a.url, "live"


def _refused_host(hostname: str | None, allow: list[str], block_private: bool, ctx: dict) -> int:
    """5 when the target or an --allow host is a blocked address, else 0."""
    for host in dict.fromkeys([hostname, *(up.urlparse("//" + d).hostname for d in allow)]):
        if not host:
            continue
        try:
            netpolicy.check_host(host, block_private=block_private)
        except netpolicy.BlockedAddress as exc:
            print(f"Refusing to scan {host}: {exc}. Scans never reach cloud metadata, "
                  "link-local, multicast or reserved addresses.")
            ctx["reason"] = f"network policy: {exc}"
            return 5
    return 0


def _self_test(res: dict) -> int:
    titles = " | ".join(f["title"] for f in res["findings"])
    missing = [e for e in EXPECTED if e not in titles]
    if missing:
        print("\nSELF-TEST FAILED, not detected:", missing)
        return 1
    if not any(u.count("third-party.example.invalid") for u in res["external_links_blocked"]):
        print("\nSELF-TEST FAILED: external link was not recorded as blocked")
        return 1
    print(f"\nSELF-TEST PASSED: all {len(EXPECTED)} planted issues detected, "
          "external link blocked, no out-of-scope requests.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
