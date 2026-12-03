import json

from app.network import browser_policy


def test_browser_policy_apply_status_remove(tmp_path):
    # Pre-seed an existing Firefox policy to verify merge & backup restoration
    ff_policy = tmp_path / "etc" / "firefox" / "policies" / "policies.json"
    ff_policy.parent.mkdir(parents=True, exist_ok=True)
    ff_policy.write_text(json.dumps({"policies": {"CustomKey": True}}), encoding="utf-8")

    # Pre-seed Brave dir so optional browser policy gets written too
    (tmp_path / "etc" / "brave").mkdir(parents=True, exist_ok=True)

    written = browser_policy.apply(root=tmp_path)
    assert str(tmp_path / "etc" / "opt" / "chrome" / "policies" / "managed" / "pyblocker.json") in written
    assert str(tmp_path / "etc" / "brave" / "policies" / "managed" / "pyblocker.json") in written
    assert str(ff_policy) in written

    ff_data = json.loads(ff_policy.read_text(encoding="utf-8"))
    assert ff_data["policies"]["CustomKey"] is True
    assert ff_data["policies"]["DisablePrivateBrowsing"] is True
    assert ff_data["policies"]["DNSOverHTTPS"]["Locked"] is True

    st = {row["browser"]: row["active"] for row in browser_policy.status(root=tmp_path)}
    assert st["Google Chrome"] is True
    assert st["Brave"] is True
    assert st["Firefox (/etc)"] is True

    browser_policy.remove(root=tmp_path)
    assert not (tmp_path / "etc" / "opt" / "chrome" / "policies" / "managed" / "pyblocker.json").exists()
    restored = json.loads(ff_policy.read_text(encoding="utf-8"))
    assert restored == {"policies": {"CustomKey": True}}
