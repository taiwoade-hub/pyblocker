from typer.testing import CliRunner

import app.blocker.engine as engine_mod
import app.main as main_mod
from app.blocker.engine import PyBlockerEngine
from app.core.lock import clear, is_locked, set_password, verify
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
