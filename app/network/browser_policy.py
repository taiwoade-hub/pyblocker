"""OS-level managed browser policies for ALL major browsers (Chromium-family + Gecko-family).

Enforces:
  - DNS-over-HTTPS (DoH) OFF + OS DNS resolver mandatory (blocks bypass in normal & Incognito)
  - Permanent SafeSearch (Google, Bing) & Strict YouTube Restricted Mode
  - Disables Guest mode, new-profile creation, Brave Tor / VPN, and Edge Secure Network
  - Locks down Incognito / InPrivate / Private Browsing by default (or allows it with
    ``allow_incognito=True`` while keeping DoH disabled, SafeSearch enforced, and
    the Family Shield extension active in Private Browsing)
"""
from __future__ import annotations
import json
import shutil
import sys
from pathlib import Path
from typing import Dict, List

EXTENSION_GECKO_ID = "family-shield@pyblocker.local"

_BASE_BLOCKED_URLS = [
    "chrome://flags",
    "chrome://settings/security",
    "brave://flags",
    "brave://settings/privacy",
    "brave://settings/security",
    "edge://flags",
    "edge://settings/privacy",
    "opera://flags",
    "vivaldi://flags",
]

_EXTENSION_LOCK_URLS = [
    "chrome://extensions",
    "brave://extensions",
    "edge://extensions",
    "opera://extensions",
    "vivaldi://extensions",
]


def build_chromium_policy(
    allow_incognito: bool = False,
    lock_extensions: bool = False,
) -> Dict[str, object]:
    """Build Chromium/Edge/Brave/Opera/Vivaldi managed policy dict."""
    incognito_val = 0 if allow_incognito else 1
    blocked_urls = list(_BASE_BLOCKED_URLS)
    if lock_extensions:
        blocked_urls.extend(_EXTENSION_LOCK_URLS)
    return {
        "DnsOverHttpsMode": "off",
        "BuiltInDnsClientEnabled": False,
        "ForceGoogleSafeSearch": True,
        "ForceYouTubeRestrict": 2,
        "ForceBingSafeSearch": 2,
        "SafeSitesFilterBehavior": 1,
        "IncognitoModeAvailability": incognito_val,
        "InPrivateModeAvailability": incognito_val,
        "BrowserGuestModeEnabled": False,
        "BrowserAddPersonEnabled": False,
        "TorDisabled": True,
        "BraveVPNDisabled": 1,
        "EdgeSecureNetworkEnabled": False,
        "URLBlocklist": blocked_urls,
    }


def build_firefox_policies(
    allow_incognito: bool = False,
    lock_extensions: bool = False,
    force_xpi_url: str | None = None,
) -> Dict[str, object]:
    """Build Firefox / LibreWolf / Waterfox / Floorp / Zen enterprise policies."""
    ext_entry: Dict[str, object] = {"private_browsing": True}
    if force_xpi_url:
        ext_entry["installation_mode"] = "force_installed"
        ext_entry["install_url"] = force_xpi_url
    pols: Dict[str, object] = {
        "DNSOverHTTPS": {"Enabled": False, "Locked": True},
        "DisablePrivateBrowsing": not allow_incognito,
        "DisableSafeMode": True,
        "BlockAboutConfig": True,
        "BlockAboutProfiles": True,
        "BlockAboutSupport": True,
        "SearchEngines": {"PreventInstalls": False},
        "Preferences": {
            "network.trr.mode": {"Value": 5, "Status": "locked"},
            "browser.safebrowsing.malware.enabled": {"Value": True, "Status": "locked"},
            "browser.safebrowsing.phishing.enabled": {"Value": True, "Status": "locked"},
        },
        "ExtensionSettings": {
            EXTENSION_GECKO_ID: ext_entry,
        },
    }
    if lock_extensions:
        pols["BlockAboutAddons"] = True
    return pols


CHROMIUM_POLICY: Dict[str, object] = build_chromium_policy(allow_incognito=False)
FIREFOX_POLICIES: Dict[str, object] = build_firefox_policies(allow_incognito=False)

_CHROMIUM_TARGETS = [
    ("Google Chrome", "etc/opt/chrome", "etc/opt/chrome/policies/managed", True),
    ("Google Chrome Beta", "etc/opt/chrome-beta", "etc/opt/chrome-beta/policies/managed", False),
    ("Google Chrome Dev", "etc/opt/chrome-unstable", "etc/opt/chrome-unstable/policies/managed", False),
    ("Chromium", "etc/chromium", "etc/chromium/policies/managed", True),
    ("Chromium (Ubuntu)", "etc/chromium-browser", "etc/chromium-browser/policies/managed", True),
    ("Chromium (Snap)", "var/snap/chromium/current", "var/snap/chromium/current/policies/managed", False),
    ("Brave", "etc/brave", "etc/brave/policies/managed", True),
    ("Microsoft Edge", "etc/opt/edge", "etc/opt/edge/policies/managed", True),
    ("Vivaldi", "etc/vivaldi", "etc/vivaldi/policies/managed", True),
    ("Opera", "etc/opt/opera", "etc/opt/opera/policies/managed", True),
    ("Thorium", "etc/thorium", "etc/thorium/policies/managed", False),
    ("Yandex Browser", "etc/opt/yandex/browser", "etc/opt/yandex/browser/policies/managed", False),
]

_FIREFOX_TARGETS = [
    ("Firefox (/etc)", "etc/firefox", "etc/firefox/policies/policies.json", True),
    ("Firefox (/usr/lib)", "usr/lib/firefox", "usr/lib/firefox/distribution/policies.json", False),
    ("Firefox ESR", "usr/lib/firefox-esr", "usr/lib/firefox-esr/distribution/policies.json", False),
    ("Firefox (/opt)", "opt/firefox", "opt/firefox/distribution/policies.json", False),
    ("LibreWolf (/etc)", "etc/librewolf", "etc/librewolf/policies/policies.json", True),
    ("LibreWolf (/usr/lib)", "usr/lib/librewolf", "usr/lib/librewolf/distribution/policies.json", False),
    ("Waterfox (/etc)", "etc/waterfox", "etc/waterfox/policies/policies.json", False),
    ("Waterfox (/usr/lib)", "usr/lib/waterfox", "usr/lib/waterfox/distribution/policies.json", False),
    ("Floorp (/etc)", "etc/floorp", "etc/floorp/policies/policies.json", False),
    ("Floorp (/usr/lib)", "usr/lib/floorp", "usr/lib/floorp/distribution/policies.json", False),
    ("Zen Browser (/etc)", "etc/zen", "etc/zen/policies/policies.json", False),
    ("Zen Browser (/opt)", "opt/zen", "opt/zen/distribution/policies.json", False),
]

_WINDOWS_CHROMIUM_REG_KEYS = [
    ("Google Chrome", r"SOFTWARE\Policies\Google\Chrome"),
    ("Chromium", r"SOFTWARE\Policies\Chromium"),
    ("Microsoft Edge", r"SOFTWARE\Policies\Microsoft\Edge"),
    ("Brave", r"SOFTWARE\Policies\BraveSoftware\Brave"),
    ("Vivaldi", r"SOFTWARE\Policies\Vivaldi"),
    ("Opera", r"SOFTWARE\Policies\Opera Software\Opera Stable"),
]


def _root_path(root: str | Path) -> Path:
    return Path(root)


def _apply_windows_registry(policy: Dict[str, object]) -> List[str]:
    """Write Chromium-family policies to HKLM on Windows."""
    import winreg  # type: ignore[import-not-found]
    written: List[str] = []
    for _, subkey in _WINDOWS_CHROMIUM_REG_KEYS:
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_SET_VALUE) as key:
            for k, v in policy.items():
                if isinstance(v, bool):
                    winreg.SetValueEx(key, k, 0, winreg.REG_DWORD, int(v))
                elif isinstance(v, int):
                    winreg.SetValueEx(key, k, 0, winreg.REG_DWORD, v)
                elif isinstance(v, str):
                    winreg.SetValueEx(key, k, 0, winreg.REG_SZ, v)
                elif isinstance(v, list):
                    with winreg.CreateKeyEx(
                        winreg.HKEY_LOCAL_MACHINE, f"{subkey}\\{k}", 0, winreg.KEY_SET_VALUE
                    ) as list_key:
                        for idx, item in enumerate(v, start=1):
                            winreg.SetValueEx(list_key, str(idx), 0, winreg.REG_SZ, str(item))
        written.append(f"HKLM\\{subkey}")
    return written


def _remove_windows_registry(policy_keys: Dict[str, object]) -> List[str]:
    """Remove PyBlocker Chromium-family policy values from HKLM on Windows."""
    import winreg  # type: ignore[import-not-found]
    removed: List[str] = []
    for _, subkey in _WINDOWS_CHROMIUM_REG_KEYS:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_SET_VALUE) as key:
                deleted_any = False
                for k in policy_keys:
                    try:
                        winreg.DeleteValue(key, k)
                        deleted_any = True
                    except FileNotFoundError:
                        pass
                if deleted_any:
                    removed.append(f"HKLM\\{subkey}")
        except FileNotFoundError:
            pass
    return removed


def _status_windows_registry() -> List[Dict[str, object]]:
    import winreg  # type: ignore[import-not-found]
    out: List[Dict[str, object]] = []
    for name, subkey in _WINDOWS_CHROMIUM_REG_KEYS:
        active = False
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, "DnsOverHttpsMode")
                active = str(val).lower() == "off"
        except OSError:
            active = False
        out.append({"browser": name, "path": f"HKLM\\{subkey}", "active": active})
    return out


def _merge_firefox_policies(existing_pols: Dict[str, object], target_pols: Dict[str, object]) -> Dict[str, object]:
    merged = dict(existing_pols)
    for key, val in target_pols.items():
        if key in ("Preferences", "ExtensionSettings") and isinstance(val, dict):
            cur = merged.get(key)
            sub = dict(cur) if isinstance(cur, dict) else {}
            sub.update(val)
            merged[key] = sub
        else:
            merged[key] = val
    return merged


def apply(
    root: str | Path = "/",
    allow_incognito: bool = False,
    lock_extensions: bool = False,
    force_xpi_url: str | None = None,
) -> List[str]:
    """Write managed policies for all supported Chromium-family and Gecko-family browsers."""
    chrom_policy = build_chromium_policy(
        allow_incognito=allow_incognito,
        lock_extensions=lock_extensions,
    )
    ff_policy = build_firefox_policies(
        allow_incognito=allow_incognito,
        lock_extensions=lock_extensions,
        force_xpi_url=force_xpi_url,
    )

    if sys.platform == "win32" and str(root) == "/":
        return _apply_windows_registry(chrom_policy)

    r = _root_path(root)
    written: List[str] = []

    for _, base_rel, managed_rel, always in _CHROMIUM_TARGETS:
        if not always and not (r / base_rel).exists():
            continue
        managed_dir = r / managed_rel
        managed_dir.mkdir(parents=True, exist_ok=True)
        policy_file = managed_dir / "pyblocker.json"
        policy_file.write_text(
            json.dumps(chrom_policy, indent=2) + "\n", encoding="utf-8"
        )
        written.append(str(policy_file))

    for _, base_rel, policy_rel, always in _FIREFOX_TARGETS:
        if not always and not (r / base_rel).exists():
            continue
        policy_file = r / policy_rel
        policy_file.parent.mkdir(parents=True, exist_ok=True)
        backup = policy_file.with_name(policy_file.name + ".pyblocker.bak")
        existing: Dict[str, object] = {}
        if policy_file.is_file():
            if not backup.exists():
                shutil.copy2(policy_file, backup)
            try:
                loaded = json.loads(policy_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except Exception:
                existing = {}
        policies_obj = existing.get("policies")
        if not isinstance(policies_obj, dict):
            policies_obj = {}
        existing["policies"] = _merge_firefox_policies(policies_obj, ff_policy)
        policy_file.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
        written.append(str(policy_file))

    return written


def policy_file_paths(root: str | Path = "/") -> List[Path]:
    """Return existing PyBlocker-managed browser policy files (for lockdown immutability)."""
    r = _root_path(root)
    paths: List[Path] = []
    for _, _, managed_rel, _ in _CHROMIUM_TARGETS:
        p = r / managed_rel / "pyblocker.json"
        if p.is_file():
            paths.append(p)
    for _, _, policy_rel, _ in _FIREFOX_TARGETS:
        p = r / policy_rel
        if p.is_file():
            paths.append(p)
    return paths


def remove(root: str | Path = "/") -> List[str]:
    """Remove PyBlocker browser policies and restore any Firefox backups."""
    if sys.platform == "win32" and str(root) == "/":
        return _remove_windows_registry(CHROMIUM_POLICY)

    r = _root_path(root)
    removed: List[str] = []

    for _, _, managed_rel, _ in _CHROMIUM_TARGETS:
        policy_file = r / managed_rel / "pyblocker.json"
        if policy_file.is_file():
            policy_file.unlink()
            removed.append(str(policy_file))

    for _, _, policy_rel, _ in _FIREFOX_TARGETS:
        policy_file = r / policy_rel
        backup = policy_file.with_name(policy_file.name + ".pyblocker.bak")
        if backup.is_file():
            backup.replace(policy_file)
            removed.append(str(policy_file))
        elif policy_file.is_file():
            try:
                data = json.loads(policy_file.read_text(encoding="utf-8"))
            except Exception:
                data = {}
            policies_obj = data.get("policies") if isinstance(data, dict) else None
            if isinstance(policies_obj, dict):
                for k in list(FIREFOX_POLICIES.keys()) + ["BlockAboutAddons"]:
                    if k == "Preferences" and isinstance(policies_obj.get(k), dict):
                        for pk in FIREFOX_POLICIES["Preferences"]:  # type: ignore[union-attr]
                            policies_obj[k].pop(pk, None)
                        if not policies_obj[k]:
                            policies_obj.pop(k, None)
                    elif k == "ExtensionSettings" and isinstance(policies_obj.get(k), dict):
                        policies_obj[k].pop(EXTENSION_GECKO_ID, None)
                        if not policies_obj[k]:
                            policies_obj.pop(k, None)
                    else:
                        policies_obj.pop(k, None)
                if not policies_obj and len(data) == 1:
                    policy_file.unlink()
                else:
                    policy_file.write_text(
                        json.dumps(data, indent=2) + "\n", encoding="utf-8"
                    )
            else:
                policy_file.unlink()
            removed.append(str(policy_file))

    return removed


def status(root: str | Path = "/") -> List[Dict[str, object]]:
    """Return status records for all supported browser policy locations."""
    if sys.platform == "win32" and str(root) == "/":
        return _status_windows_registry()

    r = _root_path(root)
    out: List[Dict[str, object]] = []

    for name, _, managed_rel, _ in _CHROMIUM_TARGETS:
        policy_file = r / managed_rel / "pyblocker.json"
        out.append({
            "browser": name,
            "path": str(policy_file),
            "active": policy_file.is_file(),
        })

    for name, _, policy_rel, _ in _FIREFOX_TARGETS:
        policy_file = r / policy_rel
        active = False
        if policy_file.is_file():
            try:
                data = json.loads(policy_file.read_text(encoding="utf-8"))
                pol = data.get("policies", {}) if isinstance(data, dict) else {}
                doh = pol.get("DNSOverHTTPS") if isinstance(pol.get("DNSOverHTTPS"), dict) else {}
                active = bool(pol.get("DisablePrivateBrowsing") or doh.get("Locked"))
            except Exception:
                active = False
        out.append({
            "browser": name,
            "path": str(policy_file),
            "active": active,
        })

    return out
