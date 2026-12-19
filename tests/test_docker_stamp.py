"""The Docker image runs pytest once, at build time, for exactly the code it ships (docker/code_hash.py);
a start with the same code skips the tests, other code stops the container. The image keeps no tests,
no pytest and no uv download cache, and its health check probes quickly while it starts."""
from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent


def _code_hash():
    spec = importlib.util.spec_from_file_location("code_hash", REPO / "docker" / "code_hash.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def app(tmp_path):
    (tmp_path / "src" / "pkg").mkdir(parents=True)
    (tmp_path / "src" / "pkg" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "prompts").mkdir()
    (tmp_path / "prompts" / "p.md").write_text("prompt\n", encoding="utf-8")
    (tmp_path / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    return tmp_path


def test_same_code_skips_the_tests(app, capsys):
    ch = _code_hash()
    stamp = app / ".tested.json"
    ch.stamp(stamp, root=app, summary="1308 passed in 90s")
    assert json.loads(stamp.read_text())["summary"] == "1308 passed in 90s"
    assert ch.check(stamp, root=app) == 0
    assert "skipped" in capsys.readouterr().out
    # byte-code caches and tool caches are not code
    (app / "src" / "pkg" / "__pycache__").mkdir()
    (app / "src" / "pkg" / "__pycache__" / "a.cpython-312.pyc").write_bytes(b"\0")
    (app / "src" / "pkg" / "b.pyc").write_bytes(b"\0")
    assert ch.check(stamp, root=app) == 0


@pytest.mark.parametrize("change", ["edit", "add", "rename", "prompt", "lock"])
def test_other_code_stops_the_start(app, change, capsys):
    ch = _code_hash()
    stamp = app / ".tested.json"
    ch.stamp(stamp, root=app)
    if change == "edit":
        (app / "src" / "pkg" / "a.py").write_text("x = 2\n", encoding="utf-8")
    elif change == "add":
        (app / "src" / "pkg" / "new.py").write_text("", encoding="utf-8")
    elif change == "rename":
        (app / "src" / "pkg" / "a.py").rename(app / "src" / "pkg" / "c.py")
    elif change == "prompt":
        (app / "prompts" / "p.md").write_text("other\n", encoding="utf-8")
    else:
        (app / "uv.lock").write_text("version = 2\n", encoding="utf-8")
    assert ch.check(stamp, root=app) == 3
    assert "rebuild the image" in capsys.readouterr().out


def test_no_stamp_stops_the_start(app):
    assert _code_hash().check(app / "missing.json", root=app) == 3
    (app / "bad.json").write_text("not json", encoding="utf-8")
    assert _code_hash().check(app / "bad.json", root=app) == 3


def test_dockerfile_tests_at_build_and_keeps_the_final_image_small():
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    stages = re.split(r"^FROM ", text, flags=re.MULTILINE)
    final = stages[-1]
    assert "AS test" in text and "pytest" in stages[-2]
    # the final stage gets only the stamp from the test stage: no tests, no pytest
    assert "COPY --from=test" in final and "tests" not in final.replace(".tested.json", "")
    assert "--no-dev" in stages[1] and "COPY tests" not in stages[1]
    # the uv download cache never lands in a layer
    runs = [r for r in re.findall(r"^RUN (?:.*\\\n)*.*$", text, flags=re.MULTILINE)
            if re.search(r"\buv (?:sync|tool install)\b", r)]
    assert len(runs) == 4
    assert all("--mount=type=cache,target=/root/.cache/uv" in r for r in runs), runs
    # quick health check while starting; every stage ends as the unprivileged user
    assert "--start-interval=5s" in final and "/healthz" in final
    assert all(re.findall(r"^USER (\S+)", s, flags=re.MULTILINE)[-1:] in ([], ["app"]) for s in stages[1:])


def test_entrypoint_does_not_run_pytest_again():
    text = (REPO / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
    assert "code_hash.py check" in text
    assert "uv run pytest" not in text


def test_the_image_installs_only_the_headed_chromium():
    """The sign-in window always launches a visible browser, so the headless shell is not shipped."""
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    assert "playwright install --with-deps --no-shell chromium" in text
    signin = (REPO / "src" / "pentest_agent" / "tools" / "browser_signin.py").read_text(encoding="utf-8")
    assert "headless=False" in signin and "headless=True" not in signin


def test_the_build_log_shows_pytest_progress_and_keeps_its_exit_code():
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    run = re.search(r"^RUN \{ .*?uv run pytest.*?code_hash\.py stamp", text, flags=re.MULTILINE | re.DOTALL)
    assert run, "the test run must stream its output"
    step = run.group(0)
    assert "console_output_style=progress" in step and "| tee /tmp/pytest.log" in step
    # the pipe would hide pytest's exit code: it is saved and re-raised
    assert 'echo "$?" > /tmp/pytest.rc' in step and '[ "$rc" -eq 0 ] || exit "$rc"' in step


def test_the_build_caps_pytest_workers_for_small_docker_vms():
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG PYTEST_WORKERS=4" in text and 'pytest -n "$PYTEST_WORKERS"' in text
    assert "-n auto" not in text
    assert "--reinstall-package pentest-agent" in text


def test_a_docs_edit_keeps_the_dependency_and_chromium_layers_cached():
    """README.md (edited often) is copied after the dependency and Chromium layers, not before them."""
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY pyproject.toml uv.lock ./" in text
    assert text.index("playwright install") < text.index("COPY README.md ./") < text.index("COPY src ./src")


def test_the_chromium_and_apt_downloads_are_cached_across_builds():
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    step = re.search(r"^RUN (?:.*\\\n)*.*playwright install(?:.*\\\n)*.*$", text, flags=re.MULTILINE).group(0)
    for target in ("/var/cache/apt", "/var/lib/apt/lists", "/root/.cache/ms-playwright"):
        assert f"--mount=type=cache,target={target}" in step
    assert "rm -f /etc/apt/apt.conf.d/docker-clean" in step   # else apt deletes the cached packages
    # installed into the cache, then copied into the image's browser folder
    assert "PLAYWRIGHT_BROWSERS_PATH=/root/.cache/ms-playwright uv run playwright install" in step
    assert "cp -a /root/.cache/ms-playwright/. /opt/ms-playwright/" in step
    assert "ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright" in text


def test_coverage_in_the_image_build_is_opt_in():
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG PYTEST_COV=false" in text
    assert '$([ "$PYTEST_COV" = "true" ] && echo --cov --cov-report=term)' in text


def test_the_docker_workflow_builds_and_starts_the_image_only_for_image_changes():
    import yaml

    wf = yaml.safe_load((REPO / ".github" / "workflows" / "docker.yml").read_text(encoding="utf-8"))
    on = wf.get("on", wf.get(True))
    assert set(on) == {"pull_request", "workflow_dispatch"}   # never on releases or every push
    assert {"Dockerfile", "docker/**", "pyproject.toml", "uv.lock"} <= set(on["pull_request"]["paths"])
    steps = wf["jobs"]["image"]["steps"]
    build = next(s for s in steps if s.get("uses", "").startswith("docker/build-push-action"))
    assert build["with"]["cache-from"] == "type=gha" and build["with"]["load"] is True
    start = next(s["run"] for s in steps if "docker run" in s.get("run", ""))
    assert "GOLDEN_ARGS=--no-llm" in start and "running healthy" in start
    assert "pytest already passed for this code at build time" in start
    # the start message it looks for is the one the stamp check prints
    assert "pytest already passed for this code at build time" in (REPO / "docker" / "code_hash.py").read_text()
