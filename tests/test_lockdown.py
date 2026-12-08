import json
import re
import time
import zipfile
from unittest.mock import patch

from typer.testing import CliRunner

import app.blocker.engine as engine_mod
import app.main as main_mod
from app.blocker.engine import PyBlockerEngine
from app.core.lock import (
    cancel_unlock_request,
    format_remaining,
    get_unlock_delay,
    request_unlock_countdown,
    set_password,
    set_unlock_delay,
    unlock_request_status,
)
from app.core.types import RuleType
from app.doh.endpoints import KNOWN_DOH_IPS
from app.extension.builder import (
    build_extension,
    build_safesearch_rules,
    build_search_keyword_rules,
    pack_extension,
)
from app.network import browser_policy
from app.network.firewall import Firewall

runner = CliRunner()


def _isolated_engine(tmp_path, monkeypatch):
    monkeypatch.setenv("PYBLOCKER_DATA", str(tmp_path))
    monkeypatch.setattr(engine_mod, "DATA_DIR", tmp_path)
    monkeypatch.setattr(engine_mod, "DB_PATH", tmp_path / "blocklist.db")
    main_mod._state["engine"] = None
    main_mod._state["config"] = str(tmp_path / "config.yaml")
    return PyBlockerEngine()


def test_extension_auto_safesearch_settings_block_and_search_keywords(tmp_path):
    ss_rules = build_safesearch_rules()
    assert len(ss_rules) >= 16

    # SafeSearch preference/toggle pages must be redirected to /blocked.html
    google_settings_rule = next(r for r in ss_rules if r["id"] == 13)
    pat = re.compile(google_settings_rule["condition"]["regexFilter"], re.IGNORECASE)
    assert pat.search("https://www.google.com/safesearch")
    assert pat.search("https://google.co.uk/preferences")
    assert not pat.search("https://www.google.com/search?q=python")
    assert google_settings_rule["action"]["redirect"]["extensionPath"] == "/blocked.html"

    # Google image/video pages covered by SafeSearch transform
    google_ss = next(r for r in ss_rules if r["id"] == 1)
    gpat = re.compile(google_ss["condition"]["regexFilter"], re.IGNORECASE)
    assert gpat.search("https://www.google.com/search?q=flowers")
    assert gpat.search("https://www.google.com/imghp")
    assert gpat.search("https://m.google.co.uk/imgres?imgurl=abc")

    # Search-query & social NSFW path blocker catches explicit searches without false positives
    sq_rules = build_search_keyword_rules()
    assert len(sq_rules) == 2
    qpat = re.compile(sq_rules[0]["condition"]["regexFilter"], re.IGNORECASE)
    ppat = re.compile(sq_rules[1]["condition"]["regexFilter"], re.IGNORECASE)

    assert qpat.search("https://www.google.com/search?q=free+porn+videos")
    assert qpat.search("https://www.youtube.com/results?search_query=hentai+episodes")
    assert not qpat.search("https://www.google.com/search?q=essex+university+history")
    assert not qpat.search("https://www.google.com/search?q=python+analytics+tutorial")

    assert ppat.search("https://www.reddit.com/r/nsfw/")
    assert ppat.search("https://www.reddit.com/r/gonewild/top")
    assert not ppat.search("https://www.reddit.com/r/python/")

    # Build + pack extension archives (.zip & .xpi)
    res = build_extension(out_dir=tmp_path / "ext", domains_override=["adult-test.example"])
    assert res["rulesets"] == 4  # safesearch, keywords, search_keywords, adult_1
    manifest = json.loads((tmp_path / "ext" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["background"]["service_worker"] == "background.js"
    assert (tmp_path / "ext" / "background.js").is_file()
    assert (tmp_path / "ext" / "rules" / "search_keywords.json").is_file()

    packed = pack_extension(ext_dir=tmp_path / "ext", dest_dir=tmp_path / "dist")
    for key in ("zip", "xpi"):
        with zipfile.ZipFile(packed[key], "r") as zf:
            names = set(zf.namelist())
            assert "manifest.json" in names
            assert "background.js" in names
            assert "rules/safesearch.json" in names
            assert "rules/search_keywords.json" in names
            assert "blocked.html" in names


def test_browser_policy_hardened_and_extension_lock(tmp_path):
    # Default apply: blocks bypass settings, keeps chrome://extensions open for initial setup
    browser_policy.apply(root=tmp_path, lock_extensions=False)
    chrome_default = json.loads(
        (tmp_path / "etc" / "opt" / "chrome" / "policies" / "managed" / "pyblocker.json").read_text(encoding="utf-8")
    )
    assert chrome_default["SafeSitesFilterBehavior"] == 1
    assert "chrome://settings/security" in chrome_default["URLBlocklist"]
    assert "chrome://flags" in chrome_default["URLBlocklist"]
    assert "chrome://extensions" not in chrome_default["URLBlocklist"]

    ff_default = json.loads(
        (tmp_path / "etc" / "firefox" / "policies" / "policies.json").read_text(encoding="utf-8")
    )
    assert ff_default["policies"]["DisableSafeMode"] is True
    assert ff_default["policies"]["BlockAboutConfig"] is True
    assert ff_default["policies"]["BlockAboutProfiles"] is True
    assert "BlockAboutAddons" not in ff_default["policies"]

    # Lockdown apply: also locks extensions UI + supports force_xpi_url
    browser_policy.apply(
        root=tmp_path,
        lock_extensions=True,
        force_xpi_url="file:///opt/pyblocker/family-shield.xpi",
    )
    chrome_locked = json.loads(
        (tmp_path / "etc" / "opt" / "chrome" / "policies" / "managed" / "pyblocker.json").read_text(encoding="utf-8")
    )
    assert "chrome://extensions" in chrome_locked["URLBlocklist"]
    assert "brave://extensions" in chrome_locked["URLBlocklist"]
    assert "edge://extensions" in chrome_locked["URLBlocklist"]

    ff_locked = json.loads(
        (tmp_path / "etc" / "firefox" / "policies" / "policies.json").read_text(encoding="utf-8")
    )
    assert ff_locked["policies"]["BlockAboutAddons"] is True
    ext_cfg = ff_locked["policies"]["ExtensionSettings"]["family-shield@pyblocker.local"]
    assert ext_cfg["installation_mode"] == "force_installed"
    assert ext_cfg["install_url"] == "file:///opt/pyblocker/family-shield.xpi"

    # policy_file_paths discovers written files cleanly
    paths = browser_policy.policy_file_paths(root=tmp_path)
    assert len(paths) >= 7


def test_fail_closed_host_firewall_rules():
    fw = Firewall(interface="eth0", dns_port=53)
    upstreams = ["1.1.1.3:53", "1.0.0.3:53", "185.228.168.168:53"]
    rules = fw.host_fail_closed_rules(upstreams, KNOWN_DOH_IPS)
    joined = "\n".join(rules)
    assert "-o lo -j RETURN" in joined
    assert "-d 1.1.1.3 -p udp --dport 53 -j RETURN" in joined
    assert "-d 185.228.168.168 -p tcp --dport 53 -j RETURN" in joined
    assert "-p udp --dport 53 -j REJECT" in joined
    assert "-p tcp --dport 853 -j REJECT" in joined
    assert "-d 8.8.8.8 -p tcp --dport 443 -j REJECT" in joined
    assert "-d 8.8.8.8 -p udp --dport 443 -j REJECT" in joined

    rm = fw.host_fail_closed_remove_rules(KNOWN_DOH_IPS)
    assert any("iptables -D OUTPUT -j PYBLOCKER_OUT" in c for c in rm)
    assert any("iptables -X PYBLOCKER_OUT" in c for c in rm)


def test_cooling_off_delay_permanent_lock_and_cli(tmp_path, monkeypatch):
    eng = _isolated_engine(tmp_path, monkeypatch)
    try:
        main_mod._state["engine"] = eng
        eng.add_block("blocked-forever.com", RuleType.FOREVER)
        set_password(eng, "parentpass")

        # Enable 24h cooling-off permanent lockdown via CLI (non-admin desktop or Termux safe)
        monkeypatch.setenv("TERMUX_VERSION", "0.118.1")
        res_en = runner.invoke(main_mod.app, ["lockdown", "enable", "--delay", "24h"])
        assert res_en.exit_code == 0
        assert get_unlock_delay(eng) == 86400
        assert eng.config.family.permanent_lock is True
        assert eng.config.family.safesearch is True

        # Status shows cooling-off active
        res_st = runner.invoke(main_mod.app, ["lockdown", "status"])
        assert res_st.exit_code == 0
        assert "ACTIVE" in res_st.output

        # Attempting to remove rule starts countdown and exits with code 3 (blocked!)
        res_rm1 = runner.invoke(main_mod.app, ["remove", "blocked-forever.com", "--password", "parentpass"])
        assert res_rm1.exit_code == 3
        assert len(eng.list_rules("blocked-forever.com")) == 1
        assert unlock_request_status(eng)["requested_at"] is not None

        # Attempting again before deadline still blocked with code 3
        res_rm2 = runner.invoke(main_mod.app, ["remove", "blocked-forever.com", "--password", "parentpass"])
        assert res_rm2.exit_code == 3

        # Cancelling pending unlock works immediately
        res_cancel = runner.invoke(main_mod.app, ["lockdown", "cancel"])
        assert res_cancel.exit_code == 0
        assert unlock_request_status(eng)["requested_at"] is None

        # Start countdown in the past (simulating 24h elapsed) -> disable succeeds!
        past = time.time() - 90_000
        request_unlock_countdown(eng, now=past)
        assert unlock_request_status(eng)["ready"] is True

        res_dis = runner.invoke(main_mod.app, ["lockdown", "disable", "--password", "parentpass"])
        assert res_dis.exit_code == 0
        assert get_unlock_delay(eng) == 0
        assert eng.config.family.permanent_lock is False

        # Format helper sanity check
        assert format_remaining(90061).startswith("1d ")
        assert format_remaining(3660) == "1h 01m"
        assert format_remaining(42) == "42s"
    finally:
        set_unlock_delay(eng, 0)
        cancel_unlock_request(eng)
        main_mod._state["engine"] = None
        eng.shutdown()


def test_permanent_forever_lock_blocks_all_disable_commands(tmp_path, monkeypatch):
    from app.core.lock import is_permanent_forever

    eng = _isolated_engine(tmp_path, monkeypatch)
    try:
        main_mod._state["engine"] = eng
        monkeypatch.setenv("TERMUX_VERSION", "0.118.1")
        eng.add_block("never-unblock.com", RuleType.FOREVER)
        set_password(eng, "secretpass")

        res = runner.invoke(main_mod.app, ["lockdown", "enable", "--permanent", "--yes"])
        assert res.exit_code == 0
        assert is_permanent_forever(eng) is True

        # Every disable / stop / remove / unlock / reset command must fail with code 4
        for cmd in (
            ["remove", "never-unblock.com", "--password", "secretpass"],
            ["family-disable", "--password", "secretpass"],
            ["unlock", "--password", "secretpass"],
            ["stop", "--password", "secretpass"],
            ["uninstall", "--password", "secretpass"],
            ["lockdown", "disable", "--password", "secretpass"],
            ["lock", "--reset", "--password", "newpass"],
        ):
            r = runner.invoke(main_mod.app, cmd)
            assert r.exit_code == 4, f"Expected exit code 4 for {cmd}, got {r.exit_code}: {r.output}"

        # Adding new blocks & checking status still works
        r_add = runner.invoke(main_mod.app, ["add", "another-bad-site.com"])
        assert r_add.exit_code == 0
        r_st = runner.invoke(main_mod.app, ["lockdown", "status"])
        assert r_st.exit_code == 0
        assert "PERMANENT (NO-UNLOCK" in r_st.output
    finally:
        main_mod._state["engine"] = None
        eng.shutdown()
