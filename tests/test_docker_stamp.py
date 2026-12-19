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

# Reads Dockerfile, docker/ and .github/: not in the image, so the image build deselects this module.
pytestmark = pytest.mark.repo_files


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
    base = next(s for s in stages if s.startswith("python:3.12-slim AS base"))
    assert "--no-dev" in base and "COPY tests" not in base
    # the uv download cache never lands in a layer
    runs = [r for r in re.findall(r"^RUN (?:.*\\\n)*.*$", text, flags=re.MULTILINE)
            if re.search(r"\buv (?:sync|tool install)\b", r)]
    assert len(runs) == 4
    assert all("--mount=type=cache,target=/root/.cache/uv" in r for r in runs), runs
    # quick health check while starting; every stage ends as the unprivileged user
    assert "--start-interval=5s" in final and "/healthz" in final
    assert all(re.findall(r"^USER (\S+)", s, flags=re.MULTILINE)[-1:] in ([], ["app"]) for s in stages[1:])


def test_a_version_bump_keeps_the_dependency_and_chromium_layers_cached():
    """The dependency install is keyed on pyproject.toml / uv.lock with the project's own version blanked
    (stage lockfiles), so a release's version bump reuses the uv sync and Chromium layers."""
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    deps = text.index("COPY --from=lockfiles /out/pyproject.toml /out/uv.lock ./")
    assert deps < text.index("uv sync --frozen --no-install-project") < text.index("playwright install")
    # the real files come only with the code, after Chromium, before the project install
    real = text.index("COPY pyproject.toml uv.lock README.md ./")
    assert text.index("playwright install") < real < text.index("uv sync --frozen --no-dev --extra all \\")
    # the blanking itself: two versions give the same files
    script = re.search(r"python - <<'PY'\n(.*?)\nPY\n", text, flags=re.DOTALL).group(1)
    project = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    lock = (REPO / "uv.lock").read_text(encoding="utf-8")
    version = re.search(r'(?m)^version = "([^"]*)"', project).group(1)

    def blanked(new):
        files = {"/in/pyproject.toml": project.replace(f'version = "{version}"', f'version = "{new}"', 1),
                 "/in/uv.lock": lock.replace(f'name = "pentest-agent"\nversion = "{version}"',
                                             f'name = "pentest-agent"\nversion = "{new}"')}
        out = {}

        class _File:
            def __init__(self, path, mode="r", **_):
                self.path = path

            def read(self):
                return files[self.path]

            def write(self, data):
                out[self.path] = data

        exec(script, {"open": _File})  # noqa: S102  # nosec B102 - the Dockerfile's own script, on copies
        return out

    first, second = blanked("9.9.8"), blanked("9.9.9")
    assert first == second and 'version = "0.0.0"' in first["/out/pyproject.toml"]
    assert 'name = "pentest-agent"\nversion = "0.0.0"' in first["/out/uv.lock"].replace("\r\n", "\n")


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


def test_the_image_build_skips_only_tests_that_read_files_outside_the_image():
    """The image holds src/ tests/ scripts/ prompts/ k8s/ golden/, not docs/ chatbots/ Dockerfile
    .github/: tests reading those are marked repo_files and deselected in the build, nothing else."""
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    assert '-m "not repo_files"' in text
    assert '"repo_files: ' in (REPO / "tests" / "conftest.py").read_text(encoding="utf-8")
    marked = sorted(p.name for p in (REPO / "tests").glob("test_*.py")
                    if "mark.repo_files" in p.read_text(encoding="utf-8"))
    assert marked == ["test_docker_stamp.py", "test_new_checks.py", "test_no_llm_and_call_counts.py",
                      "test_pdf_report.py", "test_web_ui.py"]


def test_a_docs_edit_keeps_the_dependency_and_chromium_layers_cached():
    """README.md (edited often) is copied after the dependency and Chromium layers, not before them."""
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    readme = text.index("COPY pyproject.toml uv.lock README.md ./")
    assert text.index("playwright install") < readme < text.index("COPY src ./src")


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
    # pull requests that change the image, by hand, and on main called by publish.yml (never its own push)
    assert set(on) == {"pull_request", "workflow_call", "workflow_dispatch"}
    assert {"Dockerfile", "docker/**", "pyproject.toml", "uv.lock"} <= set(on["pull_request"]["paths"])
    steps = wf["jobs"]["image"]["steps"]
    build = next(s for s in steps if s.get("uses", "").startswith("docker/build-push-action"))
    assert build["with"]["cache-from"] == "type=gha" and build["with"]["load"] is True
    start = next(s["run"] for s in steps if "docker run" in s.get("run", ""))
    assert "GOLDEN_ARGS=--no-llm" in start and "running healthy" in start
    assert "pytest already passed for this code at build time" in start
    # the start message it looks for is the one the stamp check prints
    assert "pytest already passed for this code at build time" in (REPO / "docker" / "code_hash.py").read_text()


def test_the_release_waits_for_the_docker_image_on_main():
    """On main one workflow runs Tests -> Docker image -> PyPI as chained jobs, so the whole chain (PyPI too)
    shows on the merge commit's checks from the start; the release jobs need both checks."""
    import yaml

    flows = REPO / ".github" / "workflows"
    wf = yaml.safe_load((flows / "publish.yml").read_text(encoding="utf-8"))
    on = wf.get("on", wf.get(True))
    assert on["push"] == {"branches": ["main"]} and "workflow_run" not in on
    jobs = wf["jobs"]
    assert jobs["tests"]["uses"] == "./.github/workflows/tests.yml" and jobs["tests"]["needs"] == "on-main"
    assert jobs["docker"]["uses"] == "./.github/workflows/docker.yml" and jobs["docker"]["needs"] == "tests"
    assert jobs["plan"]["needs"] == ["tests", "docker"]
    assert "plan" in jobs["build"]["needs"] and "build" in jobs["smoke"]["needs"]
    assert {"build", "smoke"} <= set(jobs["publish"]["needs"])
    # one chain per commit: a merge never cancels another merge's tests or release
    assert wf["concurrency"]["group"] == "publish-${{ github.sha }}"
    # the called workflows have no push trigger of their own, so the suite runs once per merge
    for name in ("tests.yml", "docker.yml"):
        called = yaml.safe_load((flows / name).read_text(encoding="utf-8"))
        called_on = called.get("on", called.get(True))
        assert "workflow_call" in called_on and "push" not in called_on and "workflow_run" not in called_on


def test_the_release_runs_only_code_that_is_on_main():
    """CodeQL actions/cache-poisoning/poisonable-step: the first job stops the chain for a commit that is not
    on main (Run workflow on another branch, a release tag elsewhere), without checking its files out, and
    no job checks out a commit passed between jobs."""
    import yaml

    text = (REPO / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    jobs = yaml.safe_load(text)["jobs"]
    guard = jobs["on-main"]
    script = "\n".join(step.get("run", "") for step in guard["steps"])
    assert "merge-base --is-ancestor" in script and "refs/heads/main" in script
    assert not any("uses" in step for step in guard["steps"])  # no checkout of the commit's files
    assert jobs["tests"]["needs"] == "on-main"
    assert "outputs.sha" not in text
    for name, job in jobs.items():
        for step in job.get("steps", []):
            if str(step.get("uses", "")).startswith("actions/checkout"):
                ref = (step.get("with") or {}).get("ref", "${{ env.SHA }}")
                assert ref == "${{ env.SHA }}", (name, ref)  # env.SHA = github.sha
