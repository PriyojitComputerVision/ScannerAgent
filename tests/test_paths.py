"""pentest_agent/paths.py: the repo's files in a checkout, the wheel's copies when pip-installed."""
from __future__ import annotations

import os
import re
import sys
import tomllib
from pathlib import Path

from pentest_agent import bundled, paths, prompts
from pentest_agent.config import settings

REPO = Path(__file__).resolve().parents[1]


def test_a_checkout_uses_the_repo_files():
    assert paths.is_source_checkout()
    assert paths.data_root() == REPO
    assert paths.resource("k8s/sandbox.yaml") == REPO / "k8s" / "sandbox.yaml"


def test_a_pip_install_uses_the_packaged_files_and_the_cwd(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "is_source_checkout", lambda: False)
    monkeypatch.chdir(tmp_path)
    assert paths.data_root() == tmp_path
    assert paths.resource("prompts") == paths.PACKAGE_DIR / "_data" / "prompts"


def test_the_default_prompts_dir_falls_back_to_the_shipped_prompts(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)  # no ./prompts here
    monkeypatch.setattr(settings, "prompts_dir", "./prompts")
    assert prompts.prompts_dir() == paths.resource("prompts")
    monkeypatch.setattr(settings, "prompts_dir", str(tmp_path / "mine"))  # set explicitly: used as given
    assert prompts.prompts_dir() == tmp_path / "mine"


def test_every_bundled_file_is_force_included_in_the_wheel():
    """bundled.FILES (what `scopeguard-files list` shows) = the wheel's force-include entries."""
    cfg = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    included = cfg["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    assert sorted(included) == sorted(bundled.FORCE_INCLUDE)
    for source, target in included.items():
        assert (REPO / source).exists(), source
        assert target == f"pentest_agent/_data/{source}"
    for item in bundled.FILES:
        assert (REPO / item.path).is_file(), item.path


def test_every_prompt_the_code_loads_is_listed_and_shipped():
    """A prompt name used in src/ must be in bundled.PROMPTS (listed, documented) and in prompts/."""
    used: set[str] = set()
    for py in (REPO / "src").rglob("*.py"):
        text = py.read_text(encoding="utf-8")
        used |= set(re.findall(r'prompts\.load\(\s*"([a-z_]+)"', text))
        used |= set(re.findall(r'\bprompt="([a-z_]+)"', text))
    assert used, "no prompt names found: the pattern is out of date"
    assert used <= set(bundled.PROMPTS), used - set(bundled.PROMPTS)
    on_disk = {p.stem for p in (REPO / "prompts").glob("*.md")}
    assert set(bundled.PROMPTS) == on_disk


def test_scopeguard_files_lists_and_exports(tmp_path, capsys):
    assert bundled.main(["list"]) == 0
    out = capsys.readouterr().out
    for item in bundled.FILES:
        assert item.path in out
    assert bundled.main(["export", str(tmp_path / "mine")]) == 0
    for item in bundled.FILES:
        assert (tmp_path / "mine" / item.path).is_file()
    assert "PROMPTS_DIR=" in capsys.readouterr().out


def test_scopeguard_home_is_the_data_root(monkeypatch, tmp_path):
    monkeypatch.setenv(paths.HOME_ENV, str(tmp_path / "home"))
    assert paths.data_root() == (tmp_path / "home").resolve()
    here = Path.cwd()
    try:
        assert paths.apply_home() == (tmp_path / "home").resolve()
        assert Path.cwd() == (tmp_path / "home").resolve()
    finally:
        os.chdir(here)


def test_suggested_commands_follow_the_install(monkeypatch):
    assert paths.commands()["try_a2a"] == "uv run python scripts/a2a_client.py"
    monkeypatch.setattr(paths, "is_source_checkout", lambda: False)
    cmds = paths.commands()
    assert cmds["try_a2a"] == "scopeguard-a2a-client" and cmds["mcp_config"] == "scopeguard-mcp --print-config"


def test_mcp_print_config_names_this_install_and_the_home(monkeypatch, tmp_path):
    import json

    from pentest_agent.mcp_server import server

    monkeypatch.setenv(paths.HOME_ENV, str(tmp_path))
    cfg = json.loads(server.client_config("json"))["mcpServers"]["scopeguard"]
    assert cfg["type"] == "stdio" and cfg["env"] == {paths.HOME_ENV: str(tmp_path.resolve())}
    assert Path(cfg["command"]).parent == Path(sys.executable).parent or cfg["args"][-1] == "pentest_agent.mcp_server.server"
    assert server.client_config("claude").startswith("claude mcp add scopeguard --env")
