"""Benchmark the scanner against suites with known answers, rank it against other tools, write a scorecard.

Two benchmarks, scored and ranked separately (guide: docs/BENCHMARK.md):

* **Source code (SAST)**: OWASP BenchmarkPython v0.1 (1230 Flask test cases, each labelled a real issue
  or a false positive, with a CWE). Our rules (scopeguard.codecheck), the code tools as ScopeGuard runs
  them (bandit, semgrep), ScopeGuard as a whole (all of them, as the product reports) and the published
  results of other tools that ship with the benchmark (Bandit 1.8.6, Bearer 1.51.1) get the same OWASP
  score: TPR - FPR per category, averaged.
* **Website (DAST)**: two targets, the built-in vulnerable app (scopeguard.simulated_target, 14 planted
  issues) and the BenchmarkPython web app itself (1230 test URLs). ScopeGuard's whole pipeline (WebSocket
  server + LangGraph) runs once without and once with the LLM; OWASP ZAP (baseline = passive, full =
  active) runs against the same targets in Docker. A planted issue counts when a finding on its path
  carries one of its CWEs (or, for header issues, names it).

Against the pitfalls of benchmarking this scanner:

* finding caps: the scanner has none any more (this benchmark showed a 150-per-tool cap dropping every
  low-severity weak-random hit); every finding is scored;
* findings are scored raw, per test file or URL, never after the report's de-duplication;
* every expected test file must have been read (``coverage``): a skipped file is listed, not hidden;
* CWE ids are compared exactly (``strict``) and by weakness family (``relaxed``, RELATED), because a
  rule may carry a narrower or neighbouring CWE (CWE-776 for an XXE parser, CWE-95 for eval);
* every engine and tool gets its own row; ``--half tune|holdout`` splits the cases (even / odd number);
* website runs: CACHE_TTL_SECONDS=0, UPDATE_CHECK=false, process sandbox, MAX_CRAWL_PAGES raised to
  cover the target and DAST_MAX_REQUESTS to four requests per page (dast_budget), so the crawl leaves the
  active checks requests to send, LLM calls counted per run;
* ScopeGuard's DAST sends only GET / HEAD / OPTIONS / TRACE (by design): on a target whose every test
  case is a POST form its recall is low, and the scorecard says so next to the number;
* the benchmark is cloned at a pinned commit into data/benchmarks/ (git-ignored; GPL-3.0, not vendored).

    uv run python scripts/benchmark.py fetch
    uv run python scripts/benchmark.py docker [--llm off|on|both] [--zap baseline,full] [--zap-minutes 30]
    uv run python scripts/benchmark.py sast   [--half all|tune|holdout] [--tools bandit,semgrep]
    uv run python scripts/benchmark.py website [--target URL --label NAME] [--llm off|on|both]
    uv run python scripts/benchmark.py report DIR       # rebuild scorecard.md + benchmark.xlsx
    uv run pytest tests/test_benchmark.py --benchmark   # the same SAST run as a test (ranking checked)

Results: data/benchmarks/results/<UTC time>/ (raw JSON per run, ``scorecard.md``, ``benchmark.xlsx``).
The analysed code is only read, never imported or run (codecheck reads text; the tools run in the code
tools' own locked-down child processes); the BenchmarkPython web app runs only inside its container.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import csv
import json
import os
import re
import secrets
import shutil
import socket
import subprocess  # nosec B404 - fixed argument lists only, never a shell
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = ROOT / "data" / "benchmarks"
RESULTS_DIR = BENCH_DIR / "results"

OWASP_PY_URL = "https://github.com/AppSec-Tool-Benchmarking/OWASP-BenchmarkPython.git"
OWASP_PY_COMMIT = "0651ecf20d3aa53f6b763913419e71223ce5b639"  # v0.1, 2026-06-18
OWASP_PY_DIR = BENCH_DIR / "OWASP-BenchmarkPython"
EXPECTED_CSV = "expectedresults-0.1.csv"
PUBLISHED = {"Bandit 1.8.6 (published)": "results/BenchmarkPython-Bandit.sarif",
             "Bearer 1.51.1 (published)": "results/Benchmark-Bearer-v1.51.1.json"}

IMAGE = "scopeguard-bench:local"
ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
# ZAP's active scan (a JVM) took all of Docker Desktop's VM memory twice and the engine stopped
# answering (HTTP 500 for every call): a hard cap kills only ZAP's own container instead. 2 GB: on a
# 7.5 GB machine without .wslconfig the VM itself gets only about 3.7 GB (half the RAM).
ZAP_LIMITS = ("--memory", "2g", "--memory-swap", "2g", "--cpus", "2")
NETWORK = "scopeguard-bench"
SIM_LABEL, WEB_LABEL = "simulated", "owasp-python-web"
SIM_HOST, WEB_HOST = "sg-target", "sg-benchpy"
SIM_PORT, WEB_PORT = 8081, 8443

# Weakness families for the relaxed score: a finding with any of these CWEs counts for the expected one.
RELATED: dict[int, frozenset[int]] = {
    22: frozenset({22, 23, 36, 73}),       # path traversal
    78: frozenset({77, 78}),               # OS command injection
    79: frozenset({79, 80}),               # XSS
    89: frozenset({89, 564}),              # SQL injection
    90: frozenset({90}),                   # LDAP injection
    94: frozenset({94, 95}),               # code injection (eval = CWE-95)
    327: frozenset({327, 328, 916}),
    328: frozenset({327, 328, 916}),       # weak hash
    330: frozenset({330, 338}),            # weak random
    501: frozenset({501}),                 # trust boundary
    502: frozenset({502}),                 # deserialization
    601: frozenset({601}),                 # open redirect
    611: frozenset({611, 776, 827}),       # XXE (entity expansion, DTD)
    614: frozenset({614}),                 # cookie without Secure
    643: frozenset({643}),                 # XPath injection
}


@dataclass(frozen=True)
class Planted:
    """One issue the built-in target is built to expose, described tool-neutrally."""
    name: str
    path: str | None           # URL path it is on (None = any page, e.g. a missing header)
    cwes: frozenset[int]
    keyword: str | None = None  # regex on the finding title, required when given


PLANTED = (
    Planted("Reflected XSS", "/search", frozenset({79, 80})),
    Planted("SQL injection", "/product", frozenset({89})),
    Planted("Open redirect", "/redirect", frozenset({601})),
    Planted("Path traversal", "/download", frozenset({22, 23, 36})),
    Planted("Exposed .env file", "/.env", frozenset({200, 538, 552})),
    Planted("Directory listing", "/static", frozenset({548})),
    Planted("CORS reflects any origin", "/api/data", frozenset({264, 346, 942})),
    Planted("Password form over HTTP", "/login", frozenset({319, 523})),
    Planted("JS eval", "/app.js", frozenset({94, 95, 749})),
    Planted("JS innerHTML (DOM XSS)", "/app.js", frozenset({79})),
    Planted("AWS key in JavaScript", "/app.js", frozenset({200, 312, 798})),
    Planted("Missing CSP", None, frozenset({693, 1021}), r"(?i)content.security.policy|\bcsp\b"),
    Planted("Cookie without HttpOnly", None, frozenset({1004}), r"(?i)httponly"),
    Planted("TRACE enabled", None, frozenset({16, 200, 693}), r"(?i)\btrace\b"),
)

TEST_NAME = re.compile(r"BenchmarkTest\d{5}")
CWE_NUMBER = re.compile(r"(?i)^(?:cwe-)?0*(\d{1,5})$")
SARIF_CWE = re.compile(r"(?i)cwe[-/]0*(\d{1,5})$")
DEFAULT_TOOLS = ("bandit", "semgrep")
GET_ONLY_NOTE = ("ScopeGuard's DAST sends only GET/HEAD/OPTIONS/TRACE and harmless payloads (by design); "
                 "every BenchmarkPython test case is a POST form, so its website recall there is low.")


# --------------------------------------------------------------------------- data + scoring
@dataclass(frozen=True)
class Case:
    name: str
    category: str
    real: bool
    cwe: int


@dataclass
class Tally:
    tp: int = 0
    fn: int = 0
    fp: int = 0
    tn: int = 0

    def add(self, real: bool, flagged: bool) -> None:
        if real:
            self.tp += flagged
            self.fn += not flagged
        else:
            self.fp += flagged
            self.tn += not flagged

    def view(self) -> dict:
        pos, neg = self.tp + self.fn, self.fp + self.tn
        tpr = self.tp / pos if pos else 0.0
        fpr = self.fp / neg if neg else 0.0
        return {"tp": self.tp, "fn": self.fn, "fp": self.fp, "tn": self.tn,
                "tpr": round(tpr, 4), "fpr": round(fpr, 4), "score": round(tpr - fpr, 4)}


@dataclass
class EngineRun:
    """One engine's findings (our rules, one tool, a published result) and how it ran."""
    name: str
    findings: list[dict]
    status: str = "ok"
    detail: str = ""
    extra: dict = field(default_factory=dict)


def load_expected(path: Path) -> list[Case]:
    cases = []
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.reader(fh):
            if not row or row[0].lstrip().startswith("#"):
                continue
            name, category, real, cwe = (c.strip() for c in row[:4])
            cases.append(Case(name, category, real.lower() == "true", int(cwe)))
    return cases


def select_half(cases: Iterable[Case], half: str) -> list[Case]:
    """all, or tune (even test numbers) / holdout (odd): tune rules on one, score on the other."""
    if half == "all":
        return list(cases)
    want = 0 if half == "tune" else 1
    return [c for c in cases if int(c.name[-5:]) % 2 == want]


def cwe_number(value: object) -> int | None:
    m = CWE_NUMBER.match(str(value or "").strip())
    return int(m.group(1)) if m else None


def test_of(finding: dict) -> str | None:
    """The benchmark test case a finding is in (file or URL), or None."""
    where = str(finding.get("affected_url") or "").split("#", 1)[0].split("?", 1)[0]
    m = TEST_NAME.search(where.rstrip("/").rsplit("/", 1)[-1])
    return m.group(0) if m else None


def cwes_per_test(findings: Iterable[dict]) -> dict[str, set[int]]:
    out: dict[str, set[int]] = {}
    for f in findings:
        test, cwe = test_of(f), cwe_number(f.get("cwe"))
        if test and cwe is not None:
            out.setdefault(test, set()).add(cwe)
    return out


def flagged(case: Case, cwes: set[int], *, relaxed: bool) -> bool:
    accepted = RELATED.get(case.cwe, frozenset({case.cwe})) if relaxed else frozenset({case.cwe})
    return bool(cwes & accepted)


def score(cases: list[Case], findings: list[dict], *, relaxed: bool) -> dict:
    """OWASP Benchmark scoring: per category TP/FN/FP/TN, TPR, FPR, TPR - FPR; overall = mean of the
    category scores (every category weighs the same) plus the pooled totals."""
    per_test = cwes_per_test(findings)
    cats: dict[str, Tally] = {}
    total = Tally()
    for case in cases:
        hit = flagged(case, per_test.get(case.name, set()), relaxed=relaxed)
        cats.setdefault(case.category, Tally()).add(case.real, hit)
        total.add(case.real, hit)
    views = {name: t.view() for name, t in sorted(cats.items())}
    n = len(views) or 1
    return {"categories": views,
            "average": {k: round(sum(v[k] for v in views.values()) / n, 4) for k in ("tpr", "fpr", "score")},
            "pooled": total.view()}


def other_cwe_findings(cases: list[Case], findings: list[dict]) -> int:
    """Findings in a test case whose CWE is not the case's (not scored, shown as noise)."""
    expected = {c.name: RELATED.get(c.cwe, frozenset({c.cwe})) for c in cases}
    n = 0
    for f in findings:
        test, cwe = test_of(f), cwe_number(f.get("cwe"))
        if test in expected and cwe is not None and cwe not in expected[test]:
            n += 1
    return n


def rank(rows: dict[str, dict], key) -> list[tuple[int, str, dict]]:
    """Rows sorted best first, with their position (ties share one)."""
    ordered = sorted(rows.items(), key=lambda kv: key(kv[1]), reverse=True)
    out, last, pos = [], None, 0
    for i, (name, row) in enumerate(ordered, 1):
        value = key(row)
        if value != last:
            pos, last = i, value
        out.append((pos, name, row))
    return out


# --------------------------------------------------------------------------- published results
def load_sarif(path: Path) -> list[dict]:
    """A SARIF file (e.g. Bandit's) as findings: CWE from the rule's tags."""
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = []
    for run in data.get("runs") or []:
        cwe_of = {}
        for rule in (run.get("tool") or {}).get("driver", {}).get("rules") or []:
            tags = (rule.get("properties") or {}).get("tags") or []
            cwe_of[rule.get("id")] = next((f"CWE-{m.group(1)}" for t in tags if (m := SARIF_CWE.search(str(t)))), None)
        for r in run.get("results") or []:
            loc = ((r.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = (loc.get("artifactLocation") or {}).get("uri") or ""
            region = loc.get("region") or {}
            line = region.get("startLine")
            findings.append({"title": str(r.get("ruleId")), "cwe": cwe_of.get(r.get("ruleId")),
                             "affected_url": f"{uri}#L{line}" if line else uri,
                             "snippet": (region.get("snippet") or {}).get("text")})
    return findings


def load_bearer(path: Path) -> list[dict]:
    """Bearer's JSON report as findings (one per CWE it names). Older reports hold one ``findings`` list,
    current ones group them by severity (``critical``, ``high``, ``medium``, ``low``, ``warning``)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    items = data.get("findings") if isinstance(data.get("findings"), list) else [
        f for v in data.values() if isinstance(v, list) for f in v]
    return [{"title": str(f.get("id")), "cwe": f"CWE-{c}", "snippet": f.get("code_extract"),
             "affected_url": f"{f.get('filename')}#L{f.get('line_number')}"}
            for f in items if isinstance(f, dict) for c in f.get("cwe_ids") or []]


def load_semgrep(path: Path) -> list[dict]:
    """semgrep's JSON output as findings (one per CWE in the rule's metadata)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = []
    for r in data.get("results") or []:
        meta = (r.get("extra") or {}).get("metadata") or {}
        cwes = meta.get("cwe") or []
        for cwe in [cwes] if isinstance(cwes, str) else cwes:
            m = re.search(r"(?i)cwe-0*(\d{1,5})", str(cwe))
            findings.append({"title": str(r.get("check_id")).rsplit(".", 1)[-1],
                             "cwe": f"CWE-{m.group(1)}" if m else None,
                             "affected_url": f"{r.get('path')}#L{(r.get('start') or {}).get('line')}"})
    return findings


def _relative(uri: str) -> str:
    """A result path relative to the benchmark root (tools print /src/..., /tmp/scan/..., ...)."""
    for root in ("/src/", "/tmp/scan/", "/bench/", "/benchmark/"):
        if uri.startswith(root):
            return uri[len(root):]
    return uri.lstrip("/")


def current_match_ratio(findings: list[dict], bench: Path) -> float | None:
    """How many of a stored result's code snippets still match the current test files (None = no snippets).
    A published result made on an older version of the suite does not line up with today's labels."""
    checked = matched = 0
    lines_of: dict[str, list[str]] = {}
    for f in findings:
        snippet = str(f.get("snippet") or "").strip().splitlines()
        where, _, line = str(f.get("affected_url") or "").partition("#L")
        if not snippet or not line.isdigit() or not test_of(f):
            continue
        rel = _relative(where)
        if rel not in lines_of:
            path = bench / rel
            lines_of[rel] = path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else []
        lines = lines_of[rel]
        checked += 1
        matched += 0 < int(line) <= len(lines) and lines[int(line) - 1].strip() == snippet[0].strip()
    return round(matched / checked, 4) if checked else None


STALE_BELOW = 0.9  # a published result whose snippets match less often than this is from another suite version


def published_runs(bench: Path) -> list[EngineRun]:
    runs = []
    for name, rel in PUBLISHED.items():
        path = bench / rel
        if path.exists():
            loader = load_sarif if path.suffix == ".sarif" else load_bearer
            findings = loader(path)
            ratio = current_match_ratio(findings, bench)
            runs.append(EngineRun(name, findings, extra={
                "published": True, "matches_current_files": ratio,
                "stale": ratio is not None and ratio < STALE_BELOW}))
    return runs


# --------------------------------------------------------------------------- SAST engines
def run_rules(root: Path) -> tuple[EngineRun, set[str]]:
    """Our source rules on the whole project; returns the run and the files it read."""
    from scopeguard import codecheck

    class Recorder(codecheck.Progress):
        def __init__(self) -> None:
            super().__init__()
            self.read: set[str] = set()

        def file_done(self, res: codecheck.Results, key: str) -> None:
            self.read.add(key.split(":", 1)[-1])
            super().file_done(res, key)

    res, progress = codecheck.Results(), Recorder()
    started = time.monotonic()
    codecheck.scan_source(res, str(root), progress)
    run = EngineRun("ScopeGuard rules", res.findings, extra={
        "seconds": round(time.monotonic() - started, 1), "verification": res.stats.get("verification")})
    return run, progress.read


def run_tools(root: Path, tools: Iterable[str]) -> list[EngineRun]:
    """The code tools on the project, through the product's own unpacking and runners."""
    from pentest_agent import code_tools
    from scopeguard import codescan

    tools = [t for t in tools if t in code_tools.RUNNERS]
    if not tools:
        return []
    archive = codescan.pack_dirs(str(root), None)
    work = Path(tempfile.mkdtemp(prefix="scopeguard-bench-"))
    runs = []
    try:
        ws = code_tools._extract(archive, work)
        for name in tools:
            started = time.monotonic()
            r = code_tools._safe_run(name, ws)
            runs.append(EngineRun(f"{name} (as ScopeGuard runs it)", r.findings, r.status, r.detail,
                                  {"tool": name, "version": r.version,
                                   "seconds": round(time.monotonic() - started, 1)}))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return runs


def coverage(cases: list[Case], read: set[str]) -> dict:
    read_tests = {m.group(0) for rel in read if (m := TEST_NAME.search(rel.rsplit("/", 1)[-1]))}
    missing = sorted(c.name for c in cases if c.name not in read_tests)
    return {"expected": len(cases), "read": len(cases) - len(missing), "not_read": missing[:50],
            "not_read_total": len(missing)}


def engine_row(cases: list[Case], run: EngineRun) -> dict:
    row = {"status": run.status, "detail": run.detail[:300], **run.extra, "findings": len(run.findings),
           "findings_in_tests": sum(1 for f in run.findings if test_of(f)),
           "other_cwe_findings": other_cwe_findings(cases, run.findings),
           "strict": score(cases, run.findings, relaxed=False),
           "relaxed": score(cases, run.findings, relaxed=True)}
    return row


OURS = "ScopeGuard (rules + tools, as reported)"


def engine_rows(cases: list[Case], ours: list[EngineRun], published: list[EngineRun]) -> dict:
    for run in ours:
        run.extra["ours"] = True
    rows = {run.name: engine_row(cases, run) for run in ours}
    rows[OURS] = engine_row(cases, EngineRun(
        OURS, [f for run in ours if run.status == "ok" for f in run.findings], extra={"ours": True}))
    rows.update({run.name: engine_row(cases, run) for run in published})
    return rows


def add_engines(out: Path, runs: list[EngineRun], bench: Path = OWASP_PY_DIR) -> None:
    """Score more tools (run elsewhere, e.g. in their own Docker images) into an existing sast.json."""
    path = out / "sast.json"
    res = json.loads(path.read_text(encoding="utf-8"))
    cases = select_half(load_expected(bench / EXPECTED_CSV), res["half"])
    for run in runs:
        res["engines"][run.name] = engine_row(cases, run)
    path.write_text(json.dumps(res, indent=1, default=list), encoding="utf-8")


def sast(half: str, tools: list[str], bench: Path = OWASP_PY_DIR) -> dict:
    if not (bench / EXPECTED_CSV).exists():
        raise SystemExit(f"OWASP BenchmarkPython is not here: run `uv run python scripts/benchmark.py fetch` "
                         f"({bench})")
    cases = select_half(load_expected(bench / EXPECTED_CSV), half)
    print(f"[sast] {len(cases)} test cases ({half}); ScopeGuard rules ...", flush=True)
    rules, read = run_rules(bench)
    print(f"[sast] code tools: {', '.join(tools) or 'none'} ...", flush=True)
    ours = [rules, *run_tools(bench, tools)]
    return {"suite": "OWASP BenchmarkPython v0.1", "commit": _commit(bench), "half": half,
            "cases": len(cases), "categories": dict(Counter(c.category for c in cases)),
            "coverage": coverage(cases, read), "engines": engine_rows(cases, ours, published_runs(bench))}


def _commit(repo: Path) -> str | None:
    git = shutil.which("git")
    if not git or not (repo / ".git").exists():
        return OWASP_PY_COMMIT if repo.name == OWASP_PY_DIR.name or repo == Path("/bench") else None
    out = subprocess.run([git, "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True,  # nosec B603 - fixed git command
                         check=False)
    return out.stdout.strip() or None


def fetch() -> int:
    """Clone OWASP BenchmarkPython at the pinned commit into data/benchmarks/ (outside the repo's files)."""
    git = shutil.which("git")
    if not git:
        print("git is needed to fetch the benchmark.", file=sys.stderr)
        return 2
    if (OWASP_PY_DIR / ".git").exists() and _commit(OWASP_PY_DIR) == OWASP_PY_COMMIT:
        print(f"Already at {OWASP_PY_COMMIT[:12]}: {OWASP_PY_DIR}")
        return 0
    if OWASP_PY_DIR.exists():
        print(f"{OWASP_PY_DIR} exists at another commit; delete it and run fetch again.", file=sys.stderr)
        return 2
    OWASP_PY_DIR.mkdir(parents=True)
    for args in (["init", "-q"], ["remote", "add", "origin", OWASP_PY_URL],
                 ["fetch", "-q", "--depth", "1", "origin", OWASP_PY_COMMIT], ["checkout", "-q", "FETCH_HEAD"]):
        subprocess.run([git, "-C", str(OWASP_PY_DIR), *args], check=True)  # nosec B603 - fixed git commands
    print(f"Fetched OWASP BenchmarkPython {OWASP_PY_COMMIT[:12]} (GPL-3.0) into {OWASP_PY_DIR}")
    return 0


# --------------------------------------------------------------------------- website: ScopeGuard runs
def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def dast_budget(max_pages: int) -> int:
    """The website engine's request budget for a benchmark run: four requests per page, at least the standard
    profile's 500, so a 1500-page crawl leaves the active checks requests to send (with the profile's own 500
    the crawl used them all and no XSS, SQL injection or redirect check ran). Benchmark runs only: the product
    default stays the profile's budget (DAST_MAX_REQUESTS=0)."""
    return max(500, 4 * max_pages)


def server_env(tmp: Path, port: int, use_llm: bool, client_secret: str, max_pages: int) -> dict[str, str]:
    env = {**os.environ, "TLS_MODE": "off", "WS_HOST": "127.0.0.1", "WS_PORT": str(port),
           "CHECKPOINT_BACKEND": "sqlite", "CHECKPOINT_DB_PATH": str(tmp / "main.sqlite"),
           "SUBAGENT_CHECKPOINT_DB_PATH": str(tmp / "sub.sqlite"), "REPORTS_DIR": str(tmp / "reports"),
           "AUDIT_LOG_PATH": str(tmp / "audit.jsonl"), "CODE_AUDIT_LOG_PATH": str(tmp / "code_audit.jsonl"),
           "CACHE_TTL_SECONDS": "0", "UPDATE_CHECK": "false", "SANDBOX_BACKEND": "process",
           "MAX_CRAWL_PAGES": str(max_pages), "DAST_MAX_REQUESTS": str(dast_budget(max_pages)),
           "LANGCHAIN_TRACING_V2": "false", "ACCOUNTS_ENABLED": "false",
           "AUTH_ENABLED": "true", "JWT_PRIVATE_KEY_PATH": str(tmp / "keys" / "jwt_private.pem"),
           "JWT_PUBLIC_KEY_PATH": str(tmp / "keys" / "jwt_public.pem"),
           "AUTH_CLIENTS_FILE": str(tmp / "keys" / "clients.json"),
           "AUTH_CLIENT_ID": "bench-client", "AUTH_CLIENT_SECRET": client_secret, "AUTH_CLIENT_ROLES": "scanner"}
    if not use_llm:
        env.update({"LLM_ENABLED": "false", "GROQ_API_KEY": "", "OPENROUTER_API_KEY": ""})
    return env


def _wait_healthy(port: int, server: subprocess.Popen, timeout: float = 240.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        if server.poll() is not None:
            raise SystemExit(f"agent server exited ({server.returncode}); see its log")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2) as r:  # nosec B310 - fixed http://127.0.0.1 URL
                if json.load(r).get("graph_initialized"):
                    return
        except (OSError, ValueError):
            time.sleep(0.5)
    raise SystemExit("agent server did not become healthy")


async def _scan_ws(port: int, session_id: str, target_url: str, use_llm: bool, tm) -> dict:
    import websockets

    uri = f"ws://127.0.0.1:{port}/ws?session_id={session_id}"
    async with websockets.connect(uri, max_size=None, additional_headers=tm.auth_headers(),
                                  ping_interval=None) as ws:
        await ws.send(json.dumps({"url": target_url, "profile": "standard", "authorization_confirmed": True,
                                  "use_llm": use_llm, "notes": "benchmark"}))
        async for raw in ws:
            msg = json.loads(raw)
            if tm.observe_ws_message(msg):
                continue
            if msg["type"] in ("complete", "error"):
                return msg
    raise SystemExit("socket closed before the scan completed")


def _llm_calls_today() -> int:
    from pentest_agent import llm_quota

    return int(llm_quota.usage(1).get("total") or 0)


PLAN_FALLBACK = re.compile(r"Probe plan (?:validation failed|generation failed)|llm_daily_cap|LLMRateLimited")


def scopeguard_run(target_url: str, use_llm: bool, max_pages: int) -> dict:
    """One whole-pipeline ScopeGuard scan of ``target_url``; the raw findings and how it ran."""
    from pentest_agent.auth_client import TokenManager

    mode = "llm" if use_llm else "no-llm"
    tmp = Path(tempfile.mkdtemp(prefix=f"scopeguard-bench-{mode}-"))
    port, client_secret = free_port(), secrets.token_urlsafe(32)
    env = server_env(tmp, port, use_llm, client_secret, max_pages)
    subprocess.run([sys.executable, "-m", "pentest_agent.api_auth", "keys"], env=env, cwd=ROOT,  # nosec B603 - our own module
                   check=True, stdout=subprocess.DEVNULL)
    session_id = f"bench-{mode}-{datetime.now(UTC):%Y%m%d%H%M%S}"
    calls_before, started = _llm_calls_today(), time.monotonic()
    with (tmp / "server.log").open("w", encoding="utf-8") as log:
        server = subprocess.Popen([sys.executable, "-m", "pentest_agent.main", "--no-browser", "--no-target"],  # nosec B603 - our own module
                                  env=env, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        try:
            _wait_healthy(port, server)
            tm = TokenManager(f"http://127.0.0.1:{port}", "bench-client", client_secret)
            msg = asyncio.run(_scan_ws(port, session_id, target_url, use_llm, tm))
        finally:
            server.terminate()
            server.wait(15)
    report_path = tmp / "reports" / session_id / "report.json"
    report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else {}
    log_text = (tmp / "server.log").read_text(encoding="utf-8", errors="replace")
    fallbacks = [line.strip() for line in log_text.splitlines() if PLAN_FALLBACK.search(line)]
    keep = ("title", "cwe", "affected_url", "source", "severity")
    return {"tool": f"ScopeGuard ({'with' if use_llm else 'no'} LLM)", "ours": True, "mode": mode,
            "status": msg.get("type"), "seconds": round(time.monotonic() - started, 1),
            "llm_calls": _llm_calls_today() - calls_before, "plan_fallback_lines": len(fallbacks),
            "plan_fallback": fallbacks,
            "pages_crawled": int(report.get("pages_crawled") or msg.get("pages_crawled") or 0),
            "red_flags": len(report.get("red_flags") or []),
            "findings": [{k: f.get(k) for k in keep} for f in report.get("findings") or []]}


def website(target: str | None, label: str, llm: str, max_pages: int, out: Path) -> list[Path]:
    """ScopeGuard on one target (the built-in one when no target is given), written as raw JSON."""
    from scopeguard.simulated_target import SimulatedTarget

    modes = {"off": [False], "on": [True], "both": [False, True]}[llm]
    out.mkdir(parents=True, exist_ok=True)
    written = []
    with contextlib.ExitStack() as stack:
        url = target or stack.enter_context(SimulatedTarget()).url
        for use_llm in modes:
            print(f"[website] {label}: ScopeGuard {'with' if use_llm else 'without'} the LLM ...", flush=True)
            run = scopeguard_run(url, use_llm, max_pages)
            run["target"] = label
            path = out / f"website-{label}-scopeguard-{run['mode']}.json"
            path.write_text(json.dumps(run, indent=1), encoding="utf-8")
            written.append(path)
    return written


def serve_target(host: str, port: int) -> int:
    """The built-in vulnerable app on host:port (for the Docker network; never on a public interface)."""
    from scopeguard.simulated_target import Handler, QuietThreadingHTTPServer

    httpd = QuietThreadingHTTPServer((host, port), Handler)
    print(f"[target] serving the built-in vulnerable app on {host}:{port}", flush=True)
    with contextlib.suppress(KeyboardInterrupt):
        httpd.serve_forever()
    return 0


# --------------------------------------------------------------------------- website: ZAP + scoring
def load_zap(path: Path) -> list[dict]:
    """ZAP's traditional JSON report as findings (one per alert instance)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    sites = data.get("site") or []
    findings = []
    for site in sites if isinstance(sites, list) else [sites]:
        for alert in site.get("alerts") or []:
            cwe = str(alert.get("cweid") or "")
            for inst in alert.get("instances") or [{}]:
                findings.append({"title": str(alert.get("alert") or alert.get("name")),
                                 "cwe": f"CWE-{cwe}" if cwe.isdigit() and cwe != "-1" else None,
                                 "affected_url": inst.get("uri"), "source": "zap"})
    return findings


def _path(url: object) -> str:
    p = urllib.parse.urlsplit(str(url or "").split("#", 1)[0]).path.rstrip("/")
    return p or "/"


def planted_found(item: Planted, findings: list[dict]) -> bool:
    for f in findings:
        cwe = cwe_number(f.get("cwe"))
        if item.path is not None and _path(f.get("affected_url")) != item.path:
            continue
        if item.keyword and not re.search(item.keyword, str(f.get("title") or "")):
            continue
        if cwe in item.cwes or (item.keyword and item.path is None):
            return True
    return False


def score_simulated(findings: list[dict]) -> dict:
    found = [p.name for p in PLANTED if planted_found(p, findings)]
    return {"found": len(found), "expected": len(PLANTED), "recall": round(len(found) / len(PLANTED), 4),
            "planted": {p.name: p.name in found for p in PLANTED},
            "missing": [p.name for p in PLANTED if p.name not in found], "findings": len(findings)}


def score_web(cases: list[Case], findings: list[dict]) -> dict:
    tested = {t for f in findings if (t := test_of(f))}
    return {"findings": len(findings), "tests_with_findings": len(tested),
            "strict": score(cases, findings, relaxed=False), "relaxed": score(cases, findings, relaxed=True)}


def website_rows(results: Path, cases: list[Case]) -> dict[str, dict[str, dict]]:
    """Every website run in a results folder, scored per target."""
    rows: dict[str, dict[str, dict]] = {}
    for path in sorted(results.glob("website-*.json")):
        run = json.loads(path.read_text(encoding="utf-8"))
        findings = run.get("findings") or []
        scored = score_simulated(findings) if run["target"] == SIM_LABEL else score_web(cases, findings)
        meta = {k: run.get(k) for k in ("ours", "status", "seconds", "llm_calls", "plan_fallback_lines",
                                        "pages_crawled", "note")}
        rows.setdefault(run["target"], {})[run["tool"]] = {**meta, **scored}
    return rows


# --------------------------------------------------------------------------- Docker
def _docker(*args: str, check: bool = True, env: dict | None = None, quiet: bool = False) -> int:
    docker = shutil.which("docker")
    if not docker:
        raise SystemExit("docker is not on PATH")
    out = subprocess.DEVNULL if quiet else None
    return subprocess.run([docker, *args], check=check, env=env, stdout=out, stderr=out).returncode  # nosec B603 - fixed docker commands


def _llm_env() -> dict[str, str]:
    """The LLM settings of the main .env (names LLM_*, GROQ_*, OPENROUTER_*), for the LLM run only."""
    values = {}
    env_file = ROOT / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            name, sep, value = line.partition("=")
            if sep and re.match(r"^(LLM_|GROQ_|OPENROUTER_)[A-Z0-9_]+$", name.strip()):
                values[name.strip()] = value.strip().strip('"').strip("'")
    return values


def _run_in_image(name: str, command: list[str], *, out: Path, network: str, llm: bool) -> None:
    """One harness command in the scanner image; the harness and results are mounted, keys pass by name."""
    env, names = None, []
    if llm:
        values = _llm_env()
        env, names = {**os.environ, **values}, sorted(values)
    flags = [f for n in names for f in ("-e", n)]
    _docker("run", "--rm", "--name", name, "--network", network, "--entrypoint", "/app/.venv/bin/python",
            "-v", f"{ROOT / 'scripts' / 'benchmark.py'}:/app/scripts/benchmark.py:ro",
            "-v", f"{OWASP_PY_DIR}:/bench:ro", "-v", f"{out}:/out", *flags, IMAGE,
            "/app/scripts/benchmark.py", *command, env=env)


BEARER_IMAGE = "bearer/bearer:latest-amd64"
SEMGREP_IMAGE = "semgrep/semgrep"
SEMGREP_CONFIG = "p/python"


def third_party_sast(out: Path) -> list[EngineRun]:
    """Other SAST tools, each in its own official image, on the CURRENT test files (read-only mount):
    Bearer, and semgrep with the public registry's Python rules (bandit's default run is already a row)."""
    raw = out / "third-party"
    raw.mkdir(exist_ok=True)
    jobs = [
        ("Bearer (current files, Docker)", "bearer.json", load_bearer,
         ["-v", f"{OWASP_PY_DIR}:/tmp/scan:ro", "-v", f"{raw}:/out", BEARER_IMAGE, "scan", "/tmp/scan",
          "--format", "json", "--output", "/out/bearer.json", "--quiet", "--exit-code", "0",
          "--disable-version-check"]),
        (f"semgrep {SEMGREP_CONFIG} (current files, Docker)", "semgrep.json", load_semgrep,
         ["-v", f"{OWASP_PY_DIR}:/src:ro", "-v", f"{raw}:/out", SEMGREP_IMAGE, "semgrep", "scan", "--config",
          SEMGREP_CONFIG, "--json", "--output", "/out/semgrep.json", "--quiet", "/src"]),
    ]
    runs = []
    for name, report_name, loader, args in jobs:
        print(f"[docker] {name} ...", flush=True)
        started = time.monotonic()
        _docker("run", "--rm", *args, check=False)
        report_path = raw / report_name
        if report_path.exists():
            runs.append(EngineRun(name, loader(report_path), extra={"seconds": round(time.monotonic() - started, 1)}))
        else:
            runs.append(EngineRun(name, [], "failed", "no report written"))
    return runs


def _zap(kind: str, label: str, url: str, out: Path, minutes: int) -> None:
    script = {"baseline": "zap-baseline.py", "full": "zap-full-scan.py"}[kind]
    zap_dir = out / "zap"
    zap_dir.mkdir(exist_ok=True)
    report = f"zap-{kind}-{label}.json"
    print(f"[zap] {kind} scan of {label} ...", flush=True)
    started = time.monotonic()
    _docker("run", "--rm", "--network", NETWORK, *ZAP_LIMITS, "-v", f"{zap_dir}:/zap/wrk:rw", ZAP_IMAGE, script, "-t", url,
            "-J", report, "-I", "-m", "5", "-z", f"-config scanner.maxScanDurationInMins={minutes}", check=False)
    raw = zap_dir / report
    findings = load_zap(raw) if raw.exists() else []
    run = {"tool": f"OWASP ZAP {kind}", "target": label, "status": "complete" if raw.exists() else "failed",
           "seconds": round(time.monotonic() - started, 1), "findings": findings}
    (out / f"website-{label}-zap-{kind}.json").write_text(json.dumps(run, indent=1), encoding="utf-8")


def _start_targets(with_web: bool) -> None:
    _docker("network", "create", NETWORK, check=False, quiet=True)
    _docker("run", "-d", "--rm", "--name", SIM_HOST, "--network", NETWORK, "--entrypoint", "/app/.venv/bin/python",
            "-v", f"{ROOT / 'scripts' / 'benchmark.py'}:/app/scripts/benchmark.py:ro", IMAGE,
            "/app/scripts/benchmark.py", "serve-target", "--host", "0.0.0.0", "--port", str(SIM_PORT))  # on the private Docker network only
    if with_web:
        boot = ("cp -r /src /app && cd /app && pip install -q --root-user-action=ignore -r requirements.txt "
                f"&& exec flask --app app.py run --host 0.0.0.0 --port {WEB_PORT}")
        _docker("run", "-d", "--rm", "--name", WEB_HOST, "--network", NETWORK, "-v", f"{OWASP_PY_DIR}:/src:ro",
                "python:3.12-slim", "sh", "-c", boot)


def _wait_web(timeout: float = 900.0) -> None:
    """Wait until the BenchmarkPython app answers inside the network (its pip install takes a while)."""
    end = time.time() + timeout
    probe = f"import urllib.request; urllib.request.urlopen('http://{WEB_HOST}:{WEB_PORT}/benchmark/Index.html', timeout=5)"
    while time.time() < end:
        if _docker("run", "--rm", "--network", NETWORK, "--entrypoint", "/app/.venv/bin/python", IMAGE, "-c", probe,
                   check=False, quiet=True) == 0:
            return
        time.sleep(10)
    raise SystemExit("the BenchmarkPython web app did not start (docker logs sg-benchpy)")


def _stop_targets() -> None:
    for name in (SIM_HOST, WEB_HOST):
        _docker("rm", "-f", name, check=False, quiet=True)
    _docker("network", "rm", NETWORK, check=False, quiet=True)


def docker_bench(args: argparse.Namespace) -> int:
    """Everything in Docker: SAST in the scanner image (no network), the website runs on a private network."""
    if not (OWASP_PY_DIR / EXPECTED_CSV).exists() and fetch():
        return 2
    out = RESULTS_DIR / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out.mkdir(parents=True, exist_ok=True)
    zap_kinds = [k.strip() for k in args.zap.split(",") if k.strip()]
    llm_on = args.llm in ("on", "both")
    if "sast" in args.parts:
        print("[docker] SAST in the scanner image (no network) ...", flush=True)
        _run_in_image("sg-bench-sast", ["sast", "--bench-dir", "/bench", "--out", "/out", "--half", args.half,
                                        "--tools", args.tools], out=out, network="none", llm=False)
        if args.third_party:
            add_engines(out, third_party_sast(out))
    if "website" in args.parts:
        _stop_targets()
        try:
            _start_targets(with_web=not args.skip_web)
            targets = [(SIM_LABEL, f"http://{SIM_HOST}:{SIM_PORT}", 60)]
            if not args.skip_web:
                _wait_web()
                targets.append((WEB_LABEL, f"http://{WEB_HOST}:{WEB_PORT}/benchmark/Index.html", args.max_pages))
            for label, url, pages in targets:
                _run_in_image(f"sg-bench-{label}", ["website", "--target", url, "--label", label, "--llm", args.llm,
                                                    "--max-pages", str(pages), "--out", "/out"],
                              out=out, network=NETWORK, llm=llm_on)
                for kind in zap_kinds:
                    _zap(kind, label, url, out, args.zap_minutes)
        finally:
            _stop_targets()
    return report(out)


# --------------------------------------------------------------------------- scorecard
def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def sast_ranking(res: dict) -> list[tuple[int, str, dict]]:
    """Every engine scored on the current test files, best first (stale published results left out)."""
    current = {n: r for n, r in res["engines"].items() if not r.get("stale") and r.get("status", "ok") == "ok"}
    return rank(current, lambda r: r["relaxed"]["average"]["score"])


def _sast_line(pos: object, name: str, row: dict) -> str:
    avg = row["relaxed"]["average"]
    return (f"| {pos} | {name} | {_pct(avg['score'])} | {_pct(row['strict']['average']['score'])} | "
            f"{_pct(avg['tpr'])} | {_pct(avg['fpr'])} | {row['findings']} |")


def sast_markdown(res: dict) -> list[str]:
    cov = res["coverage"]
    lines = [f"## Source code (SAST): {res['suite']}", "",
             f"{res['cases']} test cases (half: {res['half']}), commit {(res['commit'] or '?')[:12]}. Coverage: "
             f"{cov['read']} of {cov['expected']} test files read"
             + (f"; not read: {', '.join(cov['not_read'])}" if cov["not_read_total"] else "") + ".", "",
             "| Position | Engine | Score (relaxed) | Score (strict) | TPR | FPR | Findings |",
             "|---|---|---|---|---|---|---|"]
    lines += [_sast_line(pos, name, row) for pos, name, row in sast_ranking(res)]
    for name, row in res["engines"].items():
        if row.get("stale"):
            lines.append(_sast_line("not ranked", f"{name}: stale, {_pct(row['matches_current_files'])} of its "
                                    "hits match the current files", row))
        elif row.get("status", "ok") != "ok":
            lines.append(f"| not ranked | {name} ({row['status']}: {row.get('detail', '')[:80]}) | - | - | - | - | - |")
    best = OURS
    lines += ["", f"Per category ({best}, relaxed) against the best other current tool in that category:", "",
              "| Category | TP | FN | FP | TN | Score | Best other tool | Its score |", "|---|---|---|---|---|---|---|---|"]
    others = {n: r for _, n, r in sast_ranking(res) if not r.get("ours")}
    for cat, v in res["engines"][best]["relaxed"]["categories"].items():
        top = max(others.items(), key=lambda kv: kv[1]["relaxed"]["categories"].get(cat, {}).get("score", -1),
                  default=(None, None))
        top_score = top[1]["relaxed"]["categories"].get(cat, {}).get("score") if top[1] else None
        lines.append(f"| {cat} | {v['tp']} | {v['fn']} | {v['fp']} | {v['tn']} | {_pct(v['score'])} | "
                     f"{top[0] or '-'} | {_pct(top_score) if top_score is not None else '-'} |")
    return lines + [""]


def web_labels(rows: dict[str, dict[str, dict]]) -> list[str]:
    """Every website target scored against BenchmarkPython (all but the built-in app), the default label first.
    A run saved under its own ``--label`` (e.g. a local false-positive check) gets its own table and sheet."""
    return sorted((label for label in rows if label != SIM_LABEL and rows[label]), key=lambda x: (x != WEB_LABEL, x))


_SHEET_BAD = re.compile(r"[\\/?*\[\]:']")


def web_sheet_name(label: str) -> str:
    """Excel sheet name for a BenchmarkPython run: at most 31 characters, none of \\ / ? * [ ] : '."""
    if label == WEB_LABEL:
        return "Website BenchmarkPython"
    return ("Website " + _SHEET_BAD.sub("-", label))[:31]


def website_markdown(rows: dict[str, dict[str, dict]]) -> list[str]:
    lines: list[str] = []
    sim = rows.get(SIM_LABEL)
    if sim:
        lines += ["## Website (DAST): built-in vulnerable app (14 planted issues)", "",
                  "| Position | Tool | Planted found | Recall | Findings | LLM calls | Seconds | Missing |",
                  "|---|---|---|---|---|---|---|---|"]
        for pos, name, r in rank(sim, lambda r: r["recall"]):
            lines.append(f"| {pos} | {name} | {r['found']}/{r['expected']} | {_pct(r['recall'])} | {r['findings']} | "
                         f"{r.get('llm_calls') if r.get('llm_calls') is not None else '-'} | {r.get('seconds')} | "
                         f"{', '.join(r['missing']) or '-'} |")
        lines.append("")
    for label in web_labels(rows):
        web = rows[label]
        run = "" if label == WEB_LABEL else f", run `{label}`"
        lines += [f"## Website (DAST): OWASP BenchmarkPython web app (1230 test URLs){run}", "", GET_ONLY_NOTE, "",
                  "| Position | Tool | Score (relaxed) | Score (strict) | TPR | FPR | Test URLs with findings | Findings | Seconds |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for pos, name, r in rank(web, lambda r: r["relaxed"]["average"]["score"]):
            avg = r["relaxed"]["average"]
            lines.append(f"| {pos} | {name} | {_pct(avg['score'])} | {_pct(r['strict']['average']['score'])} | "
                         f"{_pct(avg['tpr'])} | {_pct(avg['fpr'])} | {r['tests_with_findings']} | {r['findings']} | "
                         f"{r.get('seconds')} |")
        lines.append("")
    return lines


def xlsx_tables(sast_res: dict | None, web: dict[str, dict[str, dict]]) -> list[tuple[str, list[str], list[list[str]]]]:
    tables = []
    if sast_res:
        rows = [[str(pos), name, _pct(r["relaxed"]["average"]["score"]), _pct(r["strict"]["average"]["score"]),
                 _pct(r["relaxed"]["average"]["tpr"]), _pct(r["relaxed"]["average"]["fpr"]), str(r["findings"])]
                for pos, name, r in sast_ranking(sast_res)]
        tables.append(("SAST ranking", ["Position", "Engine", "Score relaxed", "Score strict", "TPR", "FPR",
                                        "Findings"], rows))
        cats = [[name, cat, str(v["tp"]), str(v["fn"]), str(v["fp"]), str(v["tn"]), _pct(v["score"])]
                for name, r in sast_res["engines"].items() for cat, v in r["relaxed"]["categories"].items()]
        tables.append(("SAST categories", ["Engine", "Category", "TP", "FN", "FP", "TN", "Score"], cats))
    if web.get(SIM_LABEL):
        sim = web[SIM_LABEL]
        tables.append(("Website built-in", ["Position", "Tool", "Found", "Recall", "Findings", "LLM calls", "Seconds"],
                       [[str(p), n, f"{r['found']}/{r['expected']}", _pct(r["recall"]), str(r["findings"]),
                         str(r.get("llm_calls") if r.get("llm_calls") is not None else "-"), str(r.get("seconds"))]
                        for p, n, r in rank(sim, lambda r: r["recall"])]))
        tools = list(sim)
        tables.append(("Planted issues", ["Planted issue", *tools],
                       [[p.name, *("yes" if sim[t]["planted"][p.name] else "no" for t in tools)] for p in PLANTED]))
    for label in web_labels(web):
        tables.append((web_sheet_name(label), ["Position", "Tool", "Score relaxed", "Score strict", "TPR", "FPR",
                                               "Test URLs with findings", "Findings"],
                       [[str(p), n, _pct(r["relaxed"]["average"]["score"]), _pct(r["strict"]["average"]["score"]),
                         _pct(r["relaxed"]["average"]["tpr"]), _pct(r["relaxed"]["average"]["fpr"]),
                         str(r["tests_with_findings"]), str(r["findings"])]
                        for p, n, r in rank(web[label], lambda r: r["relaxed"]["average"]["score"])]))
    return tables


def write_xlsx(path: Path, tables: list[tuple[str, list[str], list[list[str]]]]) -> Path:
    """The scorecard as a workbook, built with the report's own xlsx writer (one sheet per table)."""
    from scopeguard import table_report as tr

    sheets = [tr._table_sheet(name[:31], header, rows,
                              [max(10, min(60, max(len(x) for x in [h, *(r[i] for r in rows)]) + 2))
                               for i, h in enumerate(header)], None)
              for name, header, rows in tables]
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in tr._package("ScopeGuard benchmark", sheets, {}).items():
            tr._write(z, name, text.encode("utf-8"))
    return path


def report(out: Path) -> int:
    """scorecard.md + benchmark.xlsx from the raw results in ``out``."""
    sast_res = json.loads((out / "sast.json").read_text(encoding="utf-8")) if (out / "sast.json").exists() else None
    bench = OWASP_PY_DIR if OWASP_PY_DIR.exists() else Path("/bench")
    cases = load_expected(bench / EXPECTED_CSV) if (bench / EXPECTED_CSV).exists() else []
    web = website_rows(out, cases)
    md = [f"# ScopeGuard benchmark, {datetime.now(UTC):%Y-%m-%d %H:%M} UTC", ""]
    if sast_res:
        md += sast_markdown(sast_res)
    md += website_markdown(web)
    (out / "scorecard.md").write_text("\n".join(md), encoding="utf-8", newline="\n")
    (out / "website.json").write_text(json.dumps(web, indent=1), encoding="utf-8")
    write_xlsx(out / "benchmark.xlsx", xlsx_tables(sast_res, web))
    sys.stdout.write("\n".join(md) + f"\nResults: {out}\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    p.add_argument("command", choices=("fetch", "sast", "website", "all", "docker", "report", "serve-target"))
    p.add_argument("folder", nargs="?", help="report: the results folder")
    p.add_argument("--half", choices=("all", "tune", "holdout"), default="all")
    p.add_argument("--tools", default=",".join(DEFAULT_TOOLS), help="code tools next to our rules (empty = none)")
    p.add_argument("--llm", choices=("off", "on", "both"), default="both")
    p.add_argument("--bench-dir", type=Path, default=OWASP_PY_DIR)
    p.add_argument("--out", type=Path, help="raw results folder (default: a new data/benchmarks/results/<time>)")
    p.add_argument("--target", help="website: the URL to scan (default: the built-in app, started here)")
    p.add_argument("--label", default=SIM_LABEL)
    p.add_argument("--max-pages", type=int, default=1500)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=SIM_PORT)
    p.add_argument("--parts", default="sast,website", help="docker: sast and/or website")
    p.add_argument("--zap", default="baseline,full", help="docker: ZAP scans to compare with (empty = none)")
    p.add_argument("--zap-minutes", type=int, default=30, help="docker: cap of each ZAP active scan")
    p.add_argument("--skip-web", action="store_true", help="docker: only the built-in app as website target")
    p.add_argument("--no-third-party", dest="third_party", action="store_false",
                   help="docker: skip Bearer and semgrep p/python in their own images")
    args = p.parse_args(argv)
    tools = [t.strip() for t in args.tools.split(",") if t.strip()]
    out = args.out or RESULTS_DIR / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    if args.command == "fetch":
        return fetch()
    if args.command == "serve-target":
        return serve_target(args.host, args.port)
    if args.command == "docker":
        return docker_bench(args)
    if args.command == "report":
        return report(Path(args.folder or out))
    out.mkdir(parents=True, exist_ok=True)
    if args.command in ("sast", "all"):
        res = sast(args.half, tools, args.bench_dir)
        (out / "sast.json").write_text(json.dumps(res, indent=1, default=list), encoding="utf-8")
    if args.command in ("website", "all"):
        website(args.target, args.label, args.llm, min(args.max_pages, 60) if not args.target else args.max_pages,
                out)
    if args.out is not None and str(args.out).startswith("/out"):
        return 0  # inside Docker: the host builds the scorecard
    return report(out)


if __name__ == "__main__":
    with contextlib.suppress(KeyboardInterrupt):
        sys.exit(main())
    sys.exit(130)
