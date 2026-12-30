"""The Docker image holds no tests and runs no pytest (the Tests workflow tests the code before the image is
built): its start is the golden check and then the server. It keeps no uv download cache, keeps the
dependency and Chromium layers across version bumps and docs edits, and probes its health quickly."""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def test_the_image_has_no_tests_and_no_pytest():
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "AS test" not in code and "--from=test" not in code
    assert "pytest" not in code and "COPY tests" not in code and "code_hash" not in code
    assert not (REPO / "docker" / "code_hash.py").exists()
    ignored = (REPO / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert "tests" in ignored
    stages = re.split(r"^FROM ", text, flags=re.MULTILINE)
    base = next(s for s in stages if s.startswith("python:3.12-slim AS base"))
    assert "--no-dev" in base
    # the uv download cache never lands in a layer
    runs = [r for r in re.findall(r"^RUN (?:.*\\\n)*.*$", text, flags=re.MULTILINE)
            if re.search(r"\buv (?:sync|tool install)\b", r)]
    assert len(runs) == 3
    assert all("--mount=type=cache,target=/root/.cache/uv" in r for r in runs), runs
    # quick health check while starting; every stage ends as the unprivileged user
    final = stages[-1]
    assert "--start-interval=5s" in final and "/healthz" in final
    assert all(re.findall(r"^USER (\S+)", s, flags=re.MULTILINE)[-1:] in ([], ["app"]) for s in stages[1:])


def test_entrypoint_runs_the_golden_check_then_the_server_and_no_pytest():
    text = (REPO / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "pytest" not in code and "code_hash" not in code
    assert code.index("== [1/2] golden dataset drift check") < code.index("== [2/2] starting pentest-agent")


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


def test_the_image_installs_only_the_headed_chromium():
    """The sign-in window always launches a visible browser, so the headless shell is not shipped."""
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    assert "playwright install --with-deps --no-shell chromium" in text
    signin = (REPO / "src" / "pentest_agent" / "tools" / "browser_signin.py").read_text(encoding="utf-8")
    assert "headless=False" in signin and "headless=True" not in signin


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
    assert "build-args" not in build["with"]
    start = next(s["run"] for s in steps if "docker run" in s.get("run", ""))
    assert "GOLDEN_ARGS=--no-llm" in start and "running healthy" in start
    # the server step started, and pytest never ran in the container
    assert "starting pentest-agent" in start and "grep -q pytest container.log" in start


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
