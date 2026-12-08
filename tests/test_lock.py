from unittest.mock import patch

import typer
from typer.testing import CliRunner

import app.blocker.engine as engine_mod
import app.main as main_mod
from app.blocker.engine import PyBlockerEngine
from app.core.lock import (
    clear,
    is_locked,
    prompt_new_password,
    require_tui_unlock,
    require_unlock,
    set_password,
    verify,
)
from app.core.types import RuleType

runner = CliRunner()


def _isolated_engine(tmp_path, monkeypatch):
    monkeypatch.setenv("PYBLOCKER_DATA", str(tmp_path))
    monkeypatch.setattr(engine_mod, "DATA_DIR", tmp_path)
    monkeypatch.setattr(engine_mod, "DB_PATH", tmp_path / "blocklist.db")
    main_mod._state["engine"] = None
    main_mod._state["config"] = None
    return PyBlockerEngine()


def test_lock_set_verify_clear(tmp_path, monkeypatch):
    eng = _isolated_engine(tmp_path, monkeypatch)
    try:
        assert not is_locked(eng)
        set_password(eng, "parent-secret")
        assert is_locked(eng)
        assert verify(eng, "parent-secret")
        assert not verify(eng, "wrong-guess")
        assert clear(eng)
        assert not is_locked(eng)
    finally:
        eng.shutdown()


def test_cli_remove_refuses_when_locked(tmp_path, monkeypatch):
    eng = _isolated_engine(tmp_path, monkeypatch)
    try:
        eng.add_block("example.com", RuleType.FOREVER)
        set_password(eng, "secret123")
        main_mod._state["engine"] = eng

        res_no_pw = runner.invoke(main_mod.app, ["remove", "example.com"])
        assert res_no_pw.exit_code == 2

        res_bad_pw = runner.invoke(
            main_mod.app, ["remove", "example.com", "--password", "nope"]
        )
        assert res_bad_pw.exit_code == 2

        res_ok = runner.invoke(
            main_mod.app, ["remove", "example.com", "--password", "secret123"]
        )
        assert res_ok.exit_code == 0
        assert "removed" in res_ok.output
    finally:
        main_mod._state["engine"] = None
        eng.shutdown()


def test_lock_reset_and_interactive_prompts(tmp_path, monkeypatch):
    eng = _isolated_engine(tmp_path, monkeypatch)
    try:
        set_password(eng, "old-forgotten")
        main_mod._state["engine"] = eng

        # On PC without root, --reset is denied
        monkeypatch.delenv("TERMUX_VERSION", raising=False)
        monkeypatch.delenv("PREFIX", raising=False)
        with patch("app.network.firewall.is_admin", return_value=False):
            res_nonroot = runner.invoke(
                main_mod.app, ["lock", "--reset", "--password", "memorable2026"]
            )
            assert res_nonroot.exit_code == 1
            assert verify(eng, "old-forgotten")

        # On PC with root (or on Termux), --reset replaces the forgotten password
        with patch("app.network.firewall.is_admin", return_value=True):
            res_reset = runner.invoke(
                main_mod.app, ["lock", "--reset", "--password", "memorable2026"]
            )
            assert res_reset.exit_code == 0
            assert verify(eng, "memorable2026")
            assert not verify(eng, "old-forgotten")

        # Interactive prompt_new_password retries on empty/mismatch and succeeds on match
        answers = iter(["", "first", "mismatch", "newpass", "newpass"])
        with patch("app.core.lock.typer.prompt", side_effect=lambda *a, **kw: next(answers)):
            assert prompt_new_password() == "newpass"

        # Interactive require_unlock retries up to 3 times on typo
        attempts = iter(["wrong1", "memorable2026"])
        with patch("app.core.lock.sys.stdin.isatty", return_value=True), \
             patch("app.core.lock.typer.prompt", side_effect=lambda *a, **kw: next(attempts)):
            require_unlock(eng, "test-action")

        # TUI unlock prompts via ask_password
        class _DummyConsole:
            def print(self, *a, **kw):
                pass

        with patch("app.tui.widgets.dialogs.ask_password", return_value="memorable2026"):
            assert require_tui_unlock(eng, _DummyConsole(), "delete rule") is True
        with patch("app.tui.widgets.dialogs.ask_password", return_value="wrong"), \
             patch("builtins.input", return_value=""):
            assert require_tui_unlock(eng, _DummyConsole(), "delete rule") is False

        # DomainsScreen._pause must also enforce admin lock
        from app.tui.screens.domains import DomainsScreen

        class _DummyApp:
            engine = eng
            console = _DummyConsole()

        rid = eng.add_block("locked-pause-test.com", RuleType.FOREVER)
        rows = eng.list_rules("locked-pause-test.com")
        with patch("app.tui.widgets.dialogs.ask_password", return_value="wrong"), \
             patch("builtins.input", return_value=""):
            DomainsScreen(_DummyApp())._pause(rows)
        assert eng.list_rules("locked-pause-test.com")[0]["paused"] is False
    finally:
        main_mod._state["engine"] = None
        eng.shutdown()
