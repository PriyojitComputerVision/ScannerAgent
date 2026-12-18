"""First-start guide of pentest-agent / scopeguard-demo (pentest_agent/setup_guide.py)."""
from __future__ import annotations

import pytest

from pentest_agent import main, setup_guide

KEY = "gsk_" + "abcdefghijklmnop1234"


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """A fresh folder, like a new pip install: no settings file, no SCOPEGUARD_HOME / _ENV_FILE."""
    monkeypatch.delenv("SCOPEGUARD_HOME", raising=False)
    monkeypatch.delenv(setup_guide.ENV_VAR, raising=False)
    for name in ("LLM_PROVIDER", "LLM_ENABLED", "GROQ_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _script(*answers):
    it = iter(answers)
    return lambda prompt="": next(it)


def _guide(*answers, secrets=(), **kw):
    out: list[str] = []
    code = setup_guide.run(interactive=True, ask=_script(*answers), secret=_script(*secrets),
                           out=out.append, **kw)
    return code, "\n".join(out)


def test_new_install_creates_env_with_the_answers_and_never_prints_the_key(folder):
    code, text = _guide("1", "groq", "localhost:3000, example.test", secrets=(KEY,))
    assert code is None
    values = setup_guide.read_values(folder / ".env")
    assert values == {"LLM_PROVIDER": "groq", "GROQ_API_KEY": KEY, "LLM_ENABLED": "true",
                      "MCP_ALLOWED_TARGETS": "localhost:3000,example.test",
                      "A2A_ALLOWED_TARGETS": "localhost:3000,example.test"}
    assert text.count(KEY) == 0 and "GROQ_API_KEY=(set)" in text
    assert all("=" in line and not line.startswith("#")
               for line in (folder / ".env").read_text(encoding="utf-8").splitlines())


def test_no_llm_choice_and_skipped_key(folder):
    _guide("1", "none", "")
    assert setup_guide.read_values(folder / ".env") == {"LLM_PROVIDER": "groq", "LLM_ENABLED": "false"}
    (folder / ".env").unlink()
    code, text = _guide("1", "openrouter", "", secrets=("",))
    assert code is None and setup_guide.read_values(folder / ".env") == {"LLM_PROVIDER": "openrouter"}
    assert "no OPENROUTER_API_KEY" in text and "--setup" in text


def test_another_file_name_is_used_and_created(folder, monkeypatch):
    code, _ = _guide("2", "scopeguard.env", "groq", "", secrets=("",))
    assert code is None and (folder / "scopeguard.env").is_file() and not (folder / ".env").exists()
    assert setup_guide.env_file() == setup_guide.Path("scopeguard.env")


def test_an_existing_renamed_file_is_used_as_it_is(folder):
    (folder / "prod.env").write_text("WS_PORT=9000\n", encoding="utf-8")
    code, text = _guide("2", "prod.env")
    assert code is None and setup_guide.env_file().name == "prod.env"
    assert (folder / "prod.env").read_text(encoding="utf-8") == "WS_PORT=9000\n"
    assert "--env-file prod.env" in text


def test_env_file_flag_offers_to_rename_or_copy_the_existing_env(folder):
    (folder / ".env").write_text("WS_PORT=9001\n", encoding="utf-8")
    code, _ = _guide("r", env_name="mine.env")
    assert code is None and not (folder / ".env").exists()
    assert setup_guide.read_values(folder / "mine.env") == {"WS_PORT": "9001"}
    code, _ = _guide("groq", "", secrets=("",), env_name="new.env")      # no .env left: new file, questions
    assert code is None and setup_guide.read_values(folder / "new.env") == {"LLM_PROVIDER": "groq"}


def test_env_file_flag_copy_keeps_the_original(folder):
    (folder / ".env").write_text("WS_PORT=9002\n", encoding="utf-8")
    _guide("c", env_name="copy.env")
    assert (folder / ".env").is_file() and setup_guide.read_values(folder / "copy.env") == {"WS_PORT": "9002"}


def test_help_and_stop_or_defaults(folder):
    code, text = _guide("4")
    assert code == 0 and "--env-file" in text and "GROQ_API_KEY" in text
    code, _ = _guide("3")
    assert code is None and not (folder / ".env").exists()


def test_without_a_terminal_it_prints_the_help_and_starts_on_defaults(folder):
    out: list[str] = []
    assert setup_guide.run(interactive=False, out=out.append) is None
    assert "starting on the defaults" in out[0] and not (folder / ".env").exists()
    assert setup_guide.run(env_name="missing.env", interactive=False, out=out.append) == 2


def test_setup_updates_an_existing_file_and_keeps_its_other_lines(folder):
    (folder / ".env").write_text("WS_PORT=9003\nLLM_PROVIDER=openrouter\n", encoding="utf-8")
    code, _ = _guide("groq", "", secrets=(KEY,), setup=True)
    assert code is None
    assert (folder / ".env").read_text(encoding="utf-8").splitlines() == [
        "WS_PORT=9003", "LLM_PROVIDER=groq", f"GROQ_API_KEY={KEY}", "LLM_ENABLED=true"]


def test_bad_answers_are_refused(folder):
    _guide("1", "groq", "bad host!; rm", secrets=("has spaces in it", ""))
    values = setup_guide.read_values(folder / ".env")
    assert "GROQ_API_KEY" not in values and "MCP_ALLOWED_TARGETS" not in values
    with pytest.raises(ValueError):
        setup_guide.write_values(folder / "x.env", {"GROQ_API_KEY": "a\nEVIL=1"})


def test_existing_env_starts_quietly(folder):
    (folder / ".env").write_text(f"GROQ_API_KEY={KEY}\n", encoding="utf-8")
    code, text = _guide()
    assert code is None and "settings file:" in text and "no GROQ_API_KEY" not in text


def test_pentest_agent_runs_the_guide_first(folder, monkeypatch):
    calls = []
    monkeypatch.setattr("pentest_agent.demo.launch", lambda **kw: calls.append(kw) or 0)
    monkeypatch.setattr(setup_guide, "run", lambda **kw: calls.append(("guide", kw)) or 0)
    assert main.run(["--setup", "--env-file", "x.env"]) == 0
    assert calls == [("guide", {"env_name": "x.env", "setup": True, "interactive": None})]
    monkeypatch.setattr(setup_guide, "run", lambda **kw: None)
    assert main.run(["--no-setup"]) == 0 and calls[-1]["port"]


def test_playwright_is_an_extra_by_its_own_name_and_in_all():
    import tomllib

    from pentest_agent import paths

    extras = tomllib.loads((paths.data_root() / "pyproject.toml").read_text(encoding="utf-8"))["project"][
        "optional-dependencies"]
    assert extras["playwright"] == extras["browser"] == ["playwright>=1.50"]
    assert extras["all"] == ["pentest-agent[postgres,browser]"]




# ------------------------------------------------------------- the sign-in window's browsers
class _Done:
    def __init__(self, code):
        self.returncode = code


def _browsers(monkeypatch, found, *answers, install=None, interactive=True, code=0):
    from pentest_agent.config import settings
    from pentest_agent.tools import browser_signin

    monkeypatch.setattr(setup_guide.importlib.util, "find_spec", lambda name: object())
    monkeypatch.setattr(settings, "browser_sign_in", True)
    monkeypatch.setattr(browser_signin, "installed_browsers", lambda: list(found))
    ran, out = [], []
    setup_guide.browsers(install=install, interactive=interactive, ask=_script(*answers), out=out.append,
                         run_cmd=lambda cmd, **kw: ran.append(cmd) or _Done(code))
    return ran, "\n".join(out)


def test_no_browser_offers_the_chromium_download(monkeypatch):
    ran, text = _browsers(monkeypatch, [], "")              # Enter = yes
    assert [c[1:] for c in ran] == [["-m", "playwright", "install", "chromium"]]
    assert "ready" in text


def test_the_download_can_be_declined_or_fail_without_stopping_the_start(monkeypatch):
    ran, text = _browsers(monkeypatch, [], "n")
    assert ran == [] and "--install-browsers" in text
    ran, text = _browsers(monkeypatch, [], "y", code=1)
    assert ran and "failed (exit 1)" in text


def test_an_installed_browser_needs_nothing_and_no_terminal_only_prints(monkeypatch):
    assert _browsers(monkeypatch, ["msedge"]) == ([], "")
    ran, text = _browsers(monkeypatch, [], interactive=False)
    assert ran == [] and "playwright install chromium" in text


def test_install_browsers_flag_downloads_at_once(monkeypatch):
    ran, _ = _browsers(monkeypatch, ["msedge"], install="all")
    assert ran[0][-3:] == ["chromium", "firefox", "webkit"]
    ran, _ = _browsers(monkeypatch, ["msedge"], install="firefox")
    assert ran[0][-1] == "firefox"


def test_missing_playwright_says_how_to_add_it(monkeypatch):
    monkeypatch.setattr(setup_guide.importlib.util, "find_spec", lambda name: None)
    out: list[str] = []
    setup_guide.browsers(interactive=True, out=out.append, run_cmd=lambda *a, **k: pytest.fail("ran"))
    assert 'pentest-agent[playwright]' in out[0]


def test_installed_browsers_reads_playwrights_download_folder(monkeypatch, tmp_path):
    from pentest_agent.tools import browser_signin

    (tmp_path / "chromium-1200").mkdir()
    (tmp_path / "ffmpeg-1011").mkdir()
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(tmp_path))
    assert browser_signin.downloaded_browsers() == ["chromium"]
    monkeypatch.setattr(browser_signin, "_find", lambda name, table: None)
    assert browser_signin.installed_browsers() == ["chromium"]
