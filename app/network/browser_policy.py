"""OS-level managed browser policies (Chromium-family + Firefox)."""
from __future__ import annotations
import json
import shutil
from pathlib import Path
from typing import Dict, List

CHROMIUM_POLICY: Dict[str, object] = {
    "DnsOverHttpsMode": "off",
    "ForceGoogleSafeSearch": True,
    "ForceYouTubeRestrict": 2,
    "ForceBingSafeSearch": 2,
    "IncognitoModeAvailability": 1,
    "BrowserGuestModeEnabled": False,
}

FIREFOX_POLICIES: Dict[str, object] = {
    "DNSOverHTTPS": {"Enabled": False, "Locked": True},
    "DisablePrivateBrowsing": True,
    "SearchEngines": {"PreventInstalls": False},
}

_CHROMIUM_TARGETS = [
    ("Google Chrome", "etc/opt/chrome", "etc/opt/chrome/policies/managed", True),
    ("Chromium", "etc/chromium", "etc/chromium/policies/managed", True),
    ("Chromium (Ubuntu)", "etc/chromium-browser", "etc/chromium-browser/policies/managed", True),
    ("Brave", "etc/brave", "etc/brave/policies/managed", True),
    ("Microsoft Edge", "etc/opt/edge", "etc/opt/edge/policies/managed", False),
]

_FIREFOX_TARGETS = [
    ("Firefox (/etc)", "etc/firefox", "etc/firefox/policies/policies.json", True),
    ("Firefox (/usr/lib)", "usr/lib/firefox", "usr/lib/firefox/distribution/policies.json", False),
]


def _root_path(root: str | Path) -> Path:
    return Path(root)


def apply(root: str | Path = "/") -> List[str]:
    """Write Chromium-family and Firefox managed policies. Returns modified paths."""
    r = _root_path(root)
    written: List[str] = []

    for _, base_rel, managed_rel, always in _CHROMIUM_TARGETS:
        if not always and not (r / base_rel).exists():
            continue
        managed_dir = r / managed_rel
        managed_dir.mkdir(parents=True, exist_ok=True)
        policy_file = managed_dir / "pyblocker.json"
        policy_file.write_text(
            json.dumps(CHROMIUM_POLICY, indent=2) + "\n", encoding="utf-8"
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
        policies_obj.update(FIREFOX_POLICIES)
        existing["policies"] = policies_obj
        policy_file.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
        written.append(str(policy_file))

    return written


def remove(root: str | Path = "/") -> List[str]:
    """Remove PyBlocker browser policies and restore any Firefox backups."""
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
                for k in FIREFOX_POLICIES:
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
                active = bool(pol.get("DisablePrivateBrowsing"))
            except Exception:
                active = False
        out.append({
            "browser": name,
            "path": str(policy_file),
            "active": active,
        })

    return out
