import socket
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from dnslib import DNSRecord
from typer.testing import CliRunner

import app.blocker.engine as engine_mod
import app.main as main_mod
from app.blocker.engine import PyBlockerEngine
from app.core.config import PyBlockerConfig, load_config, save_config
from app.core.constants import is_termux
from app.core.exceptions import AdminRequiredError, ConfigError
from app.core.lock import set_password
from app.core.types import RuleType
from app.network import dns_config, termux

runner = CliRunner()


def _isolated_engine(tmp_path, monkeypatch):
    monkeypatch.setenv("PYBLOCKER_DATA", str(tmp_path))
    monkeypatch.setattr(engine_mod, "DATA_DIR", tmp_path)
    monkeypatch.setattr(engine_mod, "DB_PATH", tmp_path / "blocklist.db")
    main_mod._state["engine"] = None
    main_mod._state["config"] = None
    return PyBlockerEngine()


def test_pure_python_config_roundtrip_and_validation(tmp_path):
    cfg = PyBlockerConfig(
        dns={"listen": {"host": "127.0.0.1", "port": 5353}, "upstream": ["1.1.1.3:53"]},
        family={"keyword_filter": True, "safesearch": True, "allowlist": ["example.com"]},
    )
    assert cfg.dns.listen.port == 5353
    assert cfg.family.keyword_filter is True

    copy_cfg = cfg.model_copy(deep=True)
    copy_cfg.family.allowlist.append("other.org")
    assert cfg.family.allowlist == ["example.com"]

    cfg_file = tmp_path / "config.yaml"
    save_config(cfg, cfg_file)
    loaded = load_config(cfg_file)
    assert loaded.model_dump() == cfg.model_dump()

    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("blocking:\n  response: invalid_mode\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad_file)


def test_is_termux_detection(monkeypatch):
    monkeypatch.delenv("TERMUX_VERSION", raising=False)
    monkeypatch.delenv("PREFIX", raising=False)
    with patch.object(Path, "exists", return_value=False):
        assert not is_termux()

    monkeypatch.setenv("TERMUX_VERSION", "0.118.1")
    assert is_termux()


def test_termux_dns_helpers(tmp_path, monkeypatch):
    monkeypatch.setenv("TERMUX_VERSION", "0.118.1")
    prefix = tmp_path / "usr"
    (prefix / "etc").mkdir(parents=True)
    (prefix / "etc" / "resolv.conf").write_text("nameserver 1.1.1.3\n", encoding="utf-8")
    monkeypatch.setenv("PREFIX", str(prefix))

    with patch("app.network.dns_config.subprocess.run", side_effect=FileNotFoundError):
        assert dns_config.current_resolvers() == ["1.1.1.3"]

    with patch("app.network.dns_config.is_admin", return_value=False):
        with pytest.raises(AdminRequiredError):
            dns_config.set_host_dns("127.0.0.1")


def test_termux_boot_script_and_cli_commands(tmp_path, monkeypatch):
    monkeypatch.setenv("TERMUX_VERSION", "0.118.1")
    eng = _isolated_engine(tmp_path, monkeypatch)
    try:
        main_mod._state["engine"] = eng
        script = termux.write_boot_script(tmp_path / "proj", port=5353, home=tmp_path)
        assert script.is_file()
        text = script.read_text(encoding="utf-8")
        assert "termux-wake-lock" in text
        assert "start -p 5353" in text

        res_guide = runner.invoke(main_mod.app, ["termux-guide"])
        assert res_guide.exit_code == 0
        assert "127.0.0.1:5353" in res_guide.output
        assert "family.cloudflare-dns.com" in res_guide.output

        res_bp = runner.invoke(main_mod.app, ["browser-policy", "apply"])
        assert res_bp.exit_code == 0
        assert "termux-guide" in res_bp.output

        res_doc = runner.invoke(main_mod.app, ["doctor"])
        assert res_doc.exit_code == 0
        assert "Termux (Android)" in res_doc.output
    finally:
        main_mod._state["engine"] = None
        eng.shutdown()


def test_termux_daemon_lifecycle_and_password_guard(tmp_path, monkeypatch):
    monkeypatch.setenv("TERMUX_VERSION", "0.118.1")
    eng = _isolated_engine(tmp_path, monkeypatch)
    project_dir = Path(__file__).resolve().parents[1]
    cfg_file = tmp_path / "config.yaml"
    save_config(PyBlockerConfig(dns={"listen": {"host": "127.0.0.1", "port": 5361}}), cfg_file)
    monkeypatch.setenv("PYBLOCKER_CONFIG", str(cfg_file))

    try:
        eng.add_block("blocked-termux-test.com", RuleType.FOREVER)
        set_password(eng, "phonepass")
        main_mod._state["engine"] = eng

        pid = termux.start_daemon(project_dir, port=5361, config_path=cfg_file)
        assert pid > 0
        running, running_pid = termux.is_daemon_running()
        assert running and running_pid == pid

        # Wait briefly for the UDP listener and verify blocking
        q = DNSRecord.question("sub.blocked-termux-test.com", "A").pack()
        resp = None
        for _ in range(30):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(0.5)
                    s.sendto(q, ("127.0.0.1", 5361))
                    data, _ = s.recvfrom(4096)
                resp = DNSRecord.parse(data)
                break
            except Exception:
                time.sleep(0.15)
        assert resp is not None
        assert resp.header.rcode == 3  # NXDOMAIN

        # Stop must refuse without password when locked
        res_denied = runner.invoke(main_mod.app, ["stop"])
        assert res_denied.exit_code == 2
        assert termux.is_daemon_running()[0] is True

        # Stop succeeds with valid password
        res_ok = runner.invoke(main_mod.app, ["stop", "--password", "phonepass"])
        assert res_ok.exit_code == 0
        assert termux.is_daemon_running()[0] is False
    finally:
        termux.stop_daemon()
        main_mod._state["engine"] = None
        eng.shutdown()
