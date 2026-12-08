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
    assert st["Microsoft Edge"] is True
    assert st["Vivaldi"] is True
    assert st["Opera"] is True
    assert st["Firefox (/etc)"] is True
    assert st["LibreWolf (/etc)"] is True

    # Verify Chromium strict anti-bypass & Edge/Brave policies
    chrome_data = json.loads(
        (tmp_path / "etc" / "opt" / "chrome" / "policies" / "managed" / "pyblocker.json").read_text(encoding="utf-8")
    )
    assert chrome_data["DnsOverHttpsMode"] == "off"
    assert chrome_data["BuiltInDnsClientEnabled"] is False
    assert chrome_data["ForceGoogleSafeSearch"] is True
    assert chrome_data["ForceYouTubeRestrict"] == 2
    assert chrome_data["ForceBingSafeSearch"] == 2
    assert chrome_data["IncognitoModeAvailability"] == 1
    assert chrome_data["InPrivateModeAvailability"] == 1
    assert chrome_data["TorDisabled"] is True
    assert chrome_data["BraveVPNDisabled"] == 1
    assert chrome_data["EdgeSecureNetworkEnabled"] is False
    assert chrome_data["BrowserAddPersonEnabled"] is False

    # Verify Firefox TRR hard-lock & extension Private Browsing enablement
    assert ff_data["policies"]["Preferences"]["network.trr.mode"]["Value"] == 5
    assert ff_data["policies"]["ExtensionSettings"]["family-shield@pyblocker.local"]["private_browsing"] is True

    browser_policy.remove(root=tmp_path)
    assert not (tmp_path / "etc" / "opt" / "chrome" / "policies" / "managed" / "pyblocker.json").exists()
    assert not (tmp_path / "etc" / "opt" / "edge" / "policies" / "managed" / "pyblocker.json").exists()
    assert not (tmp_path / "etc" / "vivaldi" / "policies" / "managed" / "pyblocker.json").exists()
    assert not (tmp_path / "etc" / "opt" / "opera" / "policies" / "managed" / "pyblocker.json").exists()
    restored = json.loads(ff_policy.read_text(encoding="utf-8"))
    assert restored == {"policies": {"CustomKey": True}}


def test_browser_policy_allow_incognito_keeps_safesearch_and_doh_off(tmp_path):
    written = browser_policy.apply(root=tmp_path, allow_incognito=True)
    assert written
    chrome_data = json.loads(
        (tmp_path / "etc" / "opt" / "chrome" / "policies" / "managed" / "pyblocker.json").read_text(encoding="utf-8")
    )
    assert chrome_data["IncognitoModeAvailability"] == 0
    assert chrome_data["InPrivateModeAvailability"] == 0
    assert chrome_data["DnsOverHttpsMode"] == "off"
    assert chrome_data["ForceGoogleSafeSearch"] is True
    assert chrome_data["TorDisabled"] is True

    ff_data = json.loads(
        (tmp_path / "etc" / "firefox" / "policies" / "policies.json").read_text(encoding="utf-8")
    )
    assert ff_data["policies"]["DisablePrivateBrowsing"] is False
    assert ff_data["policies"]["DNSOverHTTPS"]["Locked"] is True
    assert ff_data["policies"]["ExtensionSettings"]["family-shield@pyblocker.local"]["private_browsing"] is True

    st = {row["browser"]: row["active"] for row in browser_policy.status(root=tmp_path)}
    assert st["Firefox (/etc)"] is True
