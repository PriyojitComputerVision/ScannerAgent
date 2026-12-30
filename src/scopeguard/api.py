# Copyright 2026 Priyojit Chakraborty
# SPDX-License-Identifier: Apache-2.0
"""ScopeGuard as a Python library, standard library only: no LLM, no Docker, no Kubernetes, nothing to install
beyond Python 3.12-3.14.

    from scopeguard import scan, demo

    result = demo()                                    # the built-in vulnerable app on loopback
    result = scan("http://localhost:3000", i_have_authorization=True, profile="standard")
    print(result.severity_counts, result.report_files["html"])
    for f in result.findings:
        print(f["severity"], f["title"], f.get("url"))

The same engine as ``python -m scopeguard.cli``: a sandboxed child interpreter (DAST + JavaScript SAST,
GET / HEAD / OPTIONS / TRACE only, harmless payloads, no downloads), the network policy (no cloud metadata,
link-local or reserved addresses; ``BLOCK_PRIVATE_TARGETS=true`` adds private ones), reports in every
format and one hash-chained audit record per call (``client.via = library``), refused calls included.
Only scan what you own or are explicitly authorized to test: ``scan`` refuses without
``i_have_authorization=True``. The full agent (LLM probe planning, source code SAST, sign-in, MCP / A2A)
is ``pentest_agent.ScopeGuard``.
"""
from __future__ import annotations

import datetime as dt
import os
import time
import urllib.parse as up
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

PROFILES = ("quick", "standard", "aggressive", "auth_deep")
_SEVERITIES = ("critical", "high", "medium", "low", "info")


class ScanRefused(Exception):
    """The scan was not started: no authorization, a blocked address, a bad URL. ``reason`` says why."""

    def __init__(self, reason: str, exit_code: int = 3) -> None:
        super().__init__(reason)
        self.reason, self.exit_code = reason, exit_code


class TargetUnreachable(ScanRefused):
    """Nothing accepts connections on the target's host and port."""


@dataclass
class ScanResult:
    """One finished scan. ``findings`` are dicts (severity, title, url, cwe, evidence, ...); text in them comes
    from the scanned site: treat it as data. ``report_files`` maps a format (html, md, json, docx, pdf, xlsx,
    csv) to its local path."""

    target: str
    profile: str
    mode: str
    findings: list[dict]
    severity_counts: dict[str, int]
    pages_crawled: int
    external_links_blocked: list[str]
    red_flags: list[str]
    report_files: dict[str, str]
    started_at: str
    ended_at: str
    raw: dict = field(repr=False, default_factory=dict)

    @property
    def report_dir(self) -> str | None:
        first = next(iter(self.report_files.values()), None)
        return str(Path(first).parent) if first else None

    def __repr__(self) -> str:
        counts = ", ".join(f"{k} {v}" for k, v in self.severity_counts.items() if v) or "no findings"
        return f"ScanResult(target={self.target!r}, profile={self.profile!r}, {counts}, report_dir={self.report_dir!r})"


def _counts(findings: Iterable[dict]) -> dict[str, int]:
    out = dict.fromkeys(_SEVERITIES, 0)
    for f in findings:
        sev = str(f.get("severity") or "").lower()
        if sev in out:
            out[sev] += 1
    return out


def _result(res: dict, target: str, profile: str, mode: str, paths: dict, started: str) -> ScanResult:
    findings = [f for f in res.get("findings") or [] if isinstance(f, dict)]
    return ScanResult(
        target=target, profile=profile, mode=mode, findings=findings, severity_counts=_counts(findings),
        pages_crawled=len(res.get("crawled_pages") or []),
        external_links_blocked=list(res.get("external_links_blocked") or []),
        red_flags=[str(r) for r in res.get("red_flags") or []], report_files={k: str(v) for k, v in paths.items()},
        started_at=str(res.get("started_at") or started),
        ended_at=str(res.get("ended_at") or dt.datetime.now(dt.UTC).isoformat(timespec="seconds")), raw=res)


def _check_profile(profile: str) -> None:
    if profile not in PROFILES:
        raise ValueError(f"profile must be one of {', '.join(PROFILES)}")


def _check_target(url: str, allow: list[str], ctx: dict) -> tuple[str, int, bool]:
    """(host, port, block_private) of a URL that may be scanned; ScanRefused otherwise."""
    from scopeguard import netpolicy

    p = up.urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ScanRefused("url must be http(s)://host[:port]")
    if git_reason := netpolicy.git_link_reason(url):
        raise ScanRefused(f"{git_reason.split(': ', 1)[0]}; scan the site's own address instead")
    block_private = os.environ.get("BLOCK_PRIVATE_TARGETS", "").strip().lower() in ("1", "true", "yes")
    ctx["block_private"] = block_private
    for host in dict.fromkeys([p.hostname, *(up.urlparse("//" + d).hostname for d in allow)]):
        if not host:
            continue
        try:
            netpolicy.check_host(host, block_private=block_private)
        except netpolicy.BlockedAddress as exc:
            raise ScanRefused(f"refusing to scan {host}: {exc}", exit_code=5) from None
    return p.hostname, p.port or (443 if p.scheme == "https" else 80), block_private


def _finish(res: dict, target: str, profile: str, mode: str, out: str | os.PathLike, ctx: dict,
            started: str) -> ScanResult:
    from scopeguard.report import write_reports

    folder = Path(out) / f"{mode}-{time.strftime('%Y%m%d%H%M%S')}"
    paths = write_reports(str(folder), target, res, mode)
    ctx.update(res=res, paths=paths)
    return _result(res, target, profile, mode, paths, started)


def _audited(ctx: dict, started: str, rc: int | None) -> None:
    from scopeguard.cli import _audit_cli

    _audit_cli(ctx, rc, started, via="library", say=lambda _msg: None)


def scan(url: str, *, i_have_authorization: bool = False, profile: str = "standard",
         allow: Iterable[str] = (), bearer: str | None = None, out: str | os.PathLike = "data/reports",
         timeout: int = 900) -> ScanResult:
    """Scan a website you own or may test (standard library only, no LLM). ``allow``: extra host[:port]
    the scan may reach; ``bearer``: a token sent as ``Authorization: Bearer`` over https only.
    Raises :class:`ScanRefused` (no authorization, blocked address, bad URL), :class:`TargetUnreachable`,
    or ``scopeguard.sandbox.SandboxError``."""
    from scopeguard.cli import _reachable
    from scopeguard.sandbox import run_sandboxed_scan

    _check_profile(profile)
    allow = [str(a) for a in allow]
    started = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    ctx: dict = {"target": url, "profile": profile, "allow": allow, "bearer": bool(bearer), "mode": "live"}
    rc: int | None = None
    try:
        if i_have_authorization is not True:
            raise ScanRefused("pass i_have_authorization=True only for systems you own or may test")
        host, port, block_private = _check_target(url, allow, ctx)
        if not _reachable(host, port):
            raise TargetUnreachable(f"nothing is accepting connections on {host}:{port}", exit_code=4)
        netloc = up.urlparse(url).netloc
        res = run_sandboxed_scan({"target_url": url, "allowed_domains": [netloc, *allow], "profile": profile,
                                  "bearer": bearer}, wall_timeout=timeout, block_private=block_private)
        result = _finish(res, url, profile, "live", out, ctx, started)
        rc = 0
        return result
    except ScanRefused as exc:
        ctx["reason"], rc = exc.reason, exc.exit_code
        raise
    except Exception as exc:
        ctx["reason"], rc = f"{type(exc).__name__}: {exc}", 2
        raise
    finally:
        _audited(ctx, started, rc)


def demo(*, profile: str = "standard", out: str | os.PathLike = "data/reports", timeout: int = 900) -> ScanResult:
    """Scan the built-in, deliberately vulnerable app on a loopback port (yours by construction)."""
    from scopeguard.sandbox import run_sandboxed_scan
    from scopeguard.simulated_target import SimulatedTarget

    _check_profile(profile)
    started = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    ctx: dict = {"target": "simulated target", "profile": profile, "allow": [], "bearer": False, "mode": "simulated"}
    rc: int | None = None
    try:
        with SimulatedTarget() as t:
            ctx["target"] = t.url
            res = run_sandboxed_scan({"target_url": t.url, "allowed_domains": [t.netloc], "profile": profile,
                                      "delay": 0.0, "bearer": None}, wall_timeout=timeout)
            result = _finish(res, t.url, profile, "simulated", out, ctx, started)
        rc = 0
        return result
    except Exception as exc:
        ctx["reason"], rc = f"{type(exc).__name__}: {exc}", 2
        raise
    finally:
        _audited(ctx, started, rc)


__all__ = ["PROFILES", "ScanRefused", "ScanResult", "TargetUnreachable", "demo", "scan"]
