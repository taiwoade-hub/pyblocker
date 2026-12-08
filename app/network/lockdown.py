"""Permanent Lockdown helpers: immutable file flags (chattr +i) & fail-closed host firewall."""
from __future__ import annotations
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Iterable, List, Tuple

from ..core.constants import is_termux
from ..doh.endpoints import KNOWN_DOH_IPS
from . import browser_policy
from .firewall import Firewall, is_admin


def lockdown_target_files(project_dir: Path, root: str | Path = "/") -> List[Path]:
    """Return existing policy, service, and config files to protect with immutability."""
    r = Path(root)
    targets: List[Path] = []
    targets.extend(browser_policy.policy_file_paths(root=r))

    for rel in (
        "etc/systemd/system/pyblocker.service",
        "etc/systemd/system/pyblocker-update.service",
        "etc/systemd/system/pyblocker-update.timer",
    ):
        p = r / rel
        if p.is_file():
            targets.append(p)

    cfg = Path(project_dir) / "config" / "config.yaml"
    if cfg.is_file():
        targets.append(cfg)
    return targets


def set_immutable(paths: Iterable[Path], immutable: bool) -> List[Tuple[str, bool, str]]:
    """Best-effort Linux `chattr +i` / `chattr -i` on protected files."""
    if sys.platform != "linux" or is_termux():
        return []
    exe = shutil.which("chattr")
    if not exe or not is_admin():
        return []
    flag = "+i" if immutable else "-i"
    results: List[Tuple[str, bool, str]] = []
    for p in paths:
        path = Path(p)
        if not path.is_file():
            continue
        try:
            res = subprocess.run([exe, flag, str(path)], capture_output=True, text=True, timeout=5)
            msg = (res.stderr or res.stdout or "").strip()
            results.append((str(path), res.returncode == 0, msg))
        except Exception as exc:
            results.append((str(path), False, str(exc)))
    return results


def enable_fail_closed_firewall(config) -> Tuple[bool, List[str]]:
    """Apply fail-closed host outbound DNS/DoT/DoH firewall rules (requires admin)."""
    if not is_admin() or is_termux():
        return False, ["Fail-closed host iptables firewall requires desktop root/admin privileges."]
    fw = Firewall(interface=config.network.interface, dns_port=config.dns.listen.port)
    # Remove any prior chain cleanly before re-creating so applying is idempotent
    fw.apply(fw.host_fail_closed_remove_rules(KNOWN_DOH_IPS))
    cmds = fw.host_fail_closed_rules(config.dns.upstream, KNOWN_DOH_IPS)
    ok, out = fw.apply(cmds)
    return ok, out


def disable_fail_closed_firewall(config) -> Tuple[bool, List[str]]:
    """Remove fail-closed host outbound DNS/DoT/DoH firewall rules."""
    if not is_admin() or is_termux():
        return False, []
    fw = Firewall(interface=config.network.interface, dns_port=config.dns.listen.port)
    cmds = fw.host_fail_closed_remove_rules(KNOWN_DOH_IPS)
    return fw.apply(cmds)
