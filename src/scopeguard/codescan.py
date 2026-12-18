"""Scan source code in the Kubernetes Job sandbox, with OOM retry + checkpoint resume. Stdlib only.

Used for uploaded archives (:func:`scan_archive`) and for the agent's code check of a
backend folder + staged website text (:func:`scan_dirs`, which packs them into a zip).

1. Size: memory = ``memory_multiplier`` (5) x the content size (archive + the text it
   holds), at least ``floor_mb``, at most ``ceiling_mb`` (scopeguard.limits).
2. Run ``scopeguard.upload_worker`` as a Kubernetes Job (scopeguard.k8s; no Docker, no
   custom image). Kubernetes unavailable -> the process sandbox with ``fallback_reason`` (the
   scanner always falls back; ``require_kubernetes=True`` is only for direct callers that want an
   error instead). ``backend="process"``
   uses the process sandbox on purpose (development, tests).
3. Out of memory (exit 86, OOMKilled, SIGKILL): the checkpoint lines the run printed
   are kept, the state is saved to ``checkpoint_path`` and the next attempt runs with
   ``retry_multiplier`` (10) x memory and skips every file already analysed. A later
   call with the same archive and checkpoint resumes as well (e.g. after a restart).
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tempfile
import time
import zipfile

from scopeguard import archive, k8s, limits
from scopeguard.checkpoint import CheckpointState

SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_BOOT = ("import sys;sys.path.insert(0,{app!r});"
         "from scopeguard.upload_worker import main;raise SystemExit(main())")
BACKENDS = ("kubernetes", "process")


class CodescanError(RuntimeError):
    pass


def _payload(state: CheckpointState, data: bytes, header: dict | None = None) -> bytes:
    return json.dumps({**(header or {}), **state.resume_payload()}).encode() + b"\n" + data


def _run_process(stdin: bytes, *, memory_mb: int, timeout: int, args: list[str]) -> limits.RunResult:
    work = tempfile.mkdtemp(prefix="scopeguard-upload-")
    env = {"PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1", "PATH": os.environ.get("PATH", "")}
    for k in ("SYSTEMROOT", "SystemRoot", "TEMP", "TMP"):
        if k in os.environ:
            env[k] = os.environ[k]
    cmd = [limits.sandbox_python(), "-I", "-B", "-c", _BOOT.format(app=SRC_DIR), "--workdir", work,
           "--sandbox-kind", "process", *args]
    try:
        # RLIMIT_FSIZE also caps the extracted files: allow the extraction budget.
        return limits.run_limited(cmd, stdin=stdin, cwd=work, env=env, timeout=timeout, memory_mb=memory_mb,
                                  fsize_bytes=archive.MAX_EXTRACT_BYTES + limits.DEFAULT_MAX_OUTPUT)
    finally:
        import shutil

        shutil.rmtree(work, ignore_errors=True)


def scan_archive(data: bytes, *, backend: str = "kubernetes", k8s_config: k8s.K8sConfig | None = None,
                 require_kubernetes: bool = False, header: dict | None = None, checkpoint_path: str | None = None, timeout: int = 300,
                 memory_multiplier: int = limits.MEMORY_MULTIPLIER,
                 retry_multiplier: int = limits.RETRY_MEMORY_MULTIPLIER,
                 floor_mb: int = limits.MEMORY_FLOOR_MB, ceiling_mb: int = limits.MEMORY_CEILING_MB,
                 session_id: str | None = None, simulate_oom_after: int = 0,
                 progress_cb=None, attempt_cb=None) -> dict:
    """Analyse the zip in ``data``; returns findings, recommendations, archive stats and
    a ``sandbox`` block (backend, attempts with memory used, resume info).
    ``simulate_oom_after`` (tests) makes the *first* attempt die after N files."""
    if backend not in BACKENDS:
        raise CodescanError(f"unknown sandbox backend {backend!r} (use {', '.join(BACKENDS)})")
    if len(data) > archive.MAX_ARCHIVE_BYTES:
        raise CodescanError(f"archive larger than {archive.MAX_ARCHIVE_BYTES} bytes")
    fingerprint = hashlib.sha256(data).hexdigest()
    state = CheckpointState.load(checkpoint_path, fingerprint)
    resumed_from = len(state.done)

    cfg = k8s_config or k8s.K8sConfig()
    backend, sandbox = _choose_backend(backend, cfg, require_kubernetes)

    def _record(attempt: dict) -> None:
        """Keep the attempt in the checkpoint state and report it (audit trail) right away."""
        if backend == "kubernetes":
            attempt.setdefault("job", k8s.job_name(session_id))
        state.attempts.append(attempt)
        if attempt_cb:
            with contextlib.suppress(Exception):  # a broken listener must not break the scan
                attempt_cb(dict(attempt), dict(sandbox))

    content = archive.archive_content_bytes(data)
    plan = [memory_multiplier, retry_multiplier]
    if state.last_attempt_oom:  # an earlier call already crashed at x5: go straight to x10
        plan = [retry_multiplier]
    final = None

    def _fall_back(why: str) -> bool:
        """A Kubernetes Job that failed for another reason than memory (pod error, kubectl failure,
        analyzer crash): run the same analysis in the Python process sandbox instead, once."""
        nonlocal backend
        if backend != "kubernetes" or require_kubernetes:
            return False
        backend = "process"
        sandbox.clear()
        sandbox.update({"kind": "process", "network": "blocked by audit hook", "fallback_expected": False,
                        "fallback_reason": f"Kubernetes job failed ({why[:200]})"})
        return True

    i = 0
    while i < len(plan):
        mult = plan[i]
        memory_mb = limits.memory_for_content(content, mult, floor_mb=floor_mb, ceiling_mb=ceiling_mb)
        args = ["--simulate-oom-after", str(simulate_oom_after)] if (simulate_oom_after and i == 0) else []
        if progress_cb:
            progress_cb({"attempt": len(state.attempts) + 1, "memory_mb": memory_mb, "multiplier": mult,
                         "resume_files": len(state.done)})
        state.begin_attempt()
        started = time.monotonic()
        stdin = _payload(state, data, header)
        try:
            run = _run_attempt(backend, stdin, cfg=cfg, memory_mb=memory_mb, timeout=timeout, args=args,
                               session_id=session_id)
        except k8s.K8sError as exc:
            _record({"memory_mb": memory_mb, "multiplier": mult, "outcome": "error",
                                   "error": str(exc)[:300]})
            _save(state, checkpoint_path)
            if _fall_back(str(exc)):
                continue  # same attempt again, in the process sandbox
            raise CodescanError(f"Kubernetes sandbox failed: {exc}") from exc
        final = state.absorb(run.stdout)
        outcome = _outcome(final, run)
        _record({"memory_mb": memory_mb, "multiplier": mult, "seconds": round(time.monotonic() - started, 1),
                 "files_done_total": len(state.done), "exit_code": run.returncode, "reason": run.reason or None,
                 "outcome": outcome})
        if outcome == "ok":
            break
        _save(state, checkpoint_path)  # every other outcome is checkpointed (survives a server restart too)
        if outcome == "oom":
            i += 1  # the next, larger memory limit
            continue
        problem = _attempt_problem(outcome, final, run, timeout, len(state.done))
        if outcome == "error" and _fall_back(problem):
            continue  # same attempt again, in the process sandbox (resumes from the checkpoint)
        raise CodescanError(problem)
    if final is None:
        last = state.attempts[-1]["memory_mb"] if state.attempts else None
        raise CodescanError(f"sandbox {limits.oom_message(last)} even at {retry_multiplier}x the content size; "
                            f"{len(state.done)} file(s) are checkpointed and a new run resumes from there")

    return _finished(state, final, sandbox, content=content, resumed_from=resumed_from, fingerprint=fingerprint,
                     checkpoint_path=checkpoint_path)


def _run_attempt(backend: str, stdin: bytes, *, cfg: k8s.K8sConfig, memory_mb: int, timeout: int, args: list[str],
                 session_id: str | None):
    if backend == "kubernetes":
        return k8s.run_job(stdin, cfg=cfg, memory_mb=memory_mb, timeout=timeout, args=args, session_id=session_id)
    return _run_process(stdin, memory_mb=memory_mb, timeout=timeout, args=args)


def _finished(state: CheckpointState, final: dict, sandbox: dict, *, content: int, resumed_from: int,
              fingerprint: str, checkpoint_path: str | None) -> dict:
    """The merged result of every attempt, with its ``sandbox`` block; the checkpoint is no longer needed."""
    out = state.merged(final)
    out["archive"] = state.archive or final.get("archive")
    sandbox.update({"attempts": state.attempts, "content_bytes": content, "resumed_files": resumed_from,
                    "memory_mb": state.attempts[-1]["memory_mb"], "guard": "audit-hook",
                    "oom_retries": sum(1 for a in state.attempts if a.get("outcome") == "oom")})
    out["sandbox"] = sandbox
    out["archive_sha256"] = fingerprint
    if checkpoint_path and os.path.exists(checkpoint_path):
        os.remove(checkpoint_path)  # complete: nothing left to resume
    return out


def _choose_backend(backend: str, cfg: k8s.K8sConfig, require_kubernetes: bool) -> tuple[str, dict]:
    """The backend this scan uses and its ``sandbox`` block: Kubernetes when the cluster is usable,
    else the Python process sandbox (refused with ``require_kubernetes``)."""
    if backend == "kubernetes":
        ok, why = k8s.cluster_status(cfg)
        if ok:
            return backend, {"kind": backend, "namespace": cfg.namespace, "image": cfg.image,
                             "network": "deny-all NetworkPolicy", "runtime_class": cfg.runtime_class or None,
                             "workload": "Job"}
        if require_kubernetes:
            raise CodescanError(f"Kubernetes sandbox unavailable: {why}")
        # not installed / not running = a normal run in the Python sandbox (a note);
        # a reachable but unsafe cluster (RBAC, NetworkPolicy, probe) stays a red flag
        return "process", {"kind": "process", "fallback_reason": f"Kubernetes sandbox unavailable: {why}",
                           "fallback_expected": k8s.not_available(why), "network": "blocked by audit hook"}
    return backend, {"kind": backend, "network": "blocked by audit hook"}


def _outcome(final: dict | None, run) -> str:
    """ok | refused (the worker refused the input: bad zip, limits) | timeout | oom | error."""
    if final is not None:
        return "ok" if final.get("ok") else "refused"
    if run.timed_out:
        return "timeout"
    return "oom" if run.oom else "error"


def _attempt_problem(outcome: str, final: dict | None, run, timeout: int, done: int) -> str:
    """The error message of an attempt that ended in refused / timeout / error."""
    if outcome == "refused":
        return str((final or {}).get("error") or "archive refused")
    if outcome == "timeout":
        return f"sandbox exceeded {timeout}s; {done} file(s) are checkpointed and a new run resumes from there"
    return f"analyzer exited {run.returncode}: {run.stderr.strip()[-400:]}"


def _save(state: CheckpointState, path: str | None) -> None:
    if path:
        state.save(path)


# --------------------------------------------------------------------------- agent code check
_FIXED_DATE = (1980, 1, 1, 0, 0, 0)  # same files -> same zip -> same checkpoint fingerprint


def pack_dirs(source_dir: str | None, site_dir: str | None) -> bytes:
    """Zip the text files the analyzer reads (``source/...``, ``site/...``) for the Job's stdin.
    Vendored/build folders, binaries, oversized files and symlinks are left out. Dependency files
    (``uv.lock``, ``Pipfile.lock``, ``requirements*.txt``, ...; ``deps.is_requirements_file``) are kept
    even when the analyzer does not read them: the code tools' pip-audit needs their pins."""
    from scopeguard import deps
    from scopeguard.codecheck import MAX_FILE_BYTES, SKIP_DIRS, _is_text

    buf = io.BytesIO()
    total = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for prefix, root in (("source", source_dir), ("site", site_dir)):
            if not root or not os.path.isdir(root):
                continue
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                for name in sorted(filenames):
                    path = os.path.join(dirpath, name)
                    if os.path.islink(path):
                        continue
                    if not (_is_text(path, name) or deps.is_requirements_file(os.path.relpath(path, root))):
                        continue
                    try:
                        if os.path.getsize(path) > MAX_FILE_BYTES:
                            continue
                        with open(path, "rb") as fh:
                            body = fh.read(MAX_FILE_BYTES + 1)
                    except OSError:
                        continue
                    total += len(body)
                    if total > archive.MAX_EXTRACT_BYTES:
                        raise CodescanError(f"code check input larger than {archive.MAX_EXTRACT_BYTES} bytes")
                    rel = os.path.relpath(path, root).replace(os.sep, "/")
                    zf.writestr(zipfile.ZipInfo(f"{prefix}/{rel}", date_time=_FIXED_DATE), body)
    data = buf.getvalue()
    if len(data) > archive.MAX_ARCHIVE_BYTES:
        raise CodescanError(f"code check input larger than {archive.MAX_ARCHIVE_BYTES} bytes once packed")
    return data


def scan_dirs(source_dir: str | None, site_dir: str | None, allowed_hosts: list[str], **kwargs) -> dict:
    """The agent's code check (backend folder + staged website text) as a Kubernetes Job.
    Same keyword arguments as :func:`scan_archive`; returns codecheck's result format."""
    data = pack_dirs(source_dir, site_dir)
    out = scan_archive(data, header={"mode": "codecheck", "allowed_hosts": list(allowed_hosts)}, **kwargs)
    out.pop("archive_sha256", None)
    return out
