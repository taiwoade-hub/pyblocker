"""Point the local host's own resolver at PyBlocker (privileged)."""
from __future__ import annotations
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Optional

from ..core.constants import DATA_DIR, is_termux
from ..logging.logger import logger
from .firewall import can_bind_privileged_port, is_admin
from .interfaces import primary_interface, primary_ip

BACKUP_FILE = DATA_DIR / "dns_backup.json"


def _backup_file() -> Path:
    env = os.environ.get("PYBLOCKER_DATA")
    if env:
        return Path(env) / "dns_backup.json"
    return BACKUP_FILE


def current_resolvers(interface: Optional[str] = None) -> list[str]:
    try:
        if sys.platform == "win32":
            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-DnsClientServerAddress -AddressFamily IPv4 "
                 "| Select-Object -First 1).ServerAddresses"],
                capture_output=True, text=True, timeout=8).stdout
            return [line.strip() for line in out.splitlines() if line.strip()]

        if is_termux():
            found = []
            for prop in ("net.dns1", "net.dns2"):
                try:
                    val = subprocess.run(
                        ["getprop", prop], capture_output=True, text=True, timeout=3
                    ).stdout.strip()
                    if val and val not in found:
                        found.append(val)
                except Exception:
                    pass
            if found:
                return found
            prefix_resolv = Path(
                os.environ.get("PREFIX", "/data/data/com.termux/files/usr")
            ) / "etc" / "resolv.conf"
            if prefix_resolv.is_file():
                with open(prefix_resolv) as f:
                    return [line.split()[1] for line in f if line.startswith("nameserver")]

        if _has("resolvectl"):
            iface = interface or primary_interface()
            if iface:
                out = subprocess.run(["resolvectl", "dns", iface],
                                     capture_output=True, text=True, timeout=5).stdout
                if ":" in out:
                    parts = out.split(":", 1)[1].split()
                    if parts:
                        return parts
        if Path("/etc/resolv.conf").is_file():
            with open("/etc/resolv.conf") as f:
                return [line.split()[1] for line in f if line.startswith("nameserver")]
        return []
    except Exception:
        return []


def is_host_protected(server: Optional[str] = None) -> bool:
    """Check if the local system is currently using PyBlocker for DNS."""
    resolvers = current_resolvers()
    targets = {"127.0.0.1", "::1"}
    if server:
        targets.add(server)
    pip = primary_ip()
    if pip:
        targets.add(pip)
    return any(r in targets for r in resolvers)


def set_host_dns(server: str = "127.0.0.1", interface: Optional[str] = None) -> list[str]:
    """Configure this machine to use PyBlocker for its own DNS (requires admin)."""
    if is_termux() and not can_bind_privileged_port():
        from ..core.exceptions import AdminRequiredError
        raise AdminRequiredError(
            "Android/Termux cannot modify system DNS without real root. "
            "Run './pyblocker-run.sh termux-guide' to route phone DNS to 127.0.0.1:5353 "
            "or set Android Private DNS to family.cloudflare-dns.com."
        )
    if not is_admin():
        from ..core.exceptions import AdminRequiredError
        raise AdminRequiredError("changing system DNS requires root/administrator privileges")

    iface = interface or primary_interface()
    orig = current_resolvers(iface)

    # Save backup state
    backup_path = _backup_file()
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        state = {
            "interface": iface,
            "original_resolvers": orig,
            "pyblocker_server": server,
            "platform": sys.platform,
        }
        backup_path.write_text(json.dumps(state, indent=2))
    except Exception as ex:
        logger.warning("could not write dns_backup.json: %s", ex)

    cmds = []
    if sys.platform == "win32":
        target_iface = iface
        if not target_iface:
            target_iface = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-NetAdapter | Where-Object Status -eq 'Up' "
                 "| Select-Object -First 1).Name"],
                capture_output=True, text=True, timeout=8).stdout.strip()
        if target_iface:
            cmds.append(f'netsh interface ip set dns name="{target_iface}" static {server}')
    elif _has("resolvectl") and iface:
        cmds.append(f"resolvectl dns {iface} {server}")
        cmds.append(f"resolvectl domain {iface} '~.'")
    else:
        # Fallback for systems without systemd-resolved
        bak = Path("/etc/resolv.conf.pyblocker-bak")
        if Path("/etc/resolv.conf").exists() and not bak.exists():
            cmds.append("cp /etc/resolv.conf /etc/resolv.conf.pyblocker-bak")
        cmds.append(f"printf 'nameserver {server}\\n' > /etc/resolv.conf")

    applied = []
    for c in cmds:
        res = subprocess.run(c, shell=True, capture_output=True, text=True, timeout=10)
        applied.append(f"{c} [{'OK' if res.returncode == 0 else 'ERR'}]")
    return applied


def restore_host_dns(interface: Optional[str] = None) -> list[str]:
    """Revert this machine's DNS back to DHCP/original configuration (requires admin)."""
    if is_termux() and not can_bind_privileged_port():
        from ..core.exceptions import AdminRequiredError
        raise AdminRequiredError(
            "Android/Termux system DNS is managed in Android Settings (Wi-Fi / Private DNS)."
        )
    if not is_admin():
        from ..core.exceptions import AdminRequiredError
        raise AdminRequiredError("restoring system DNS requires root/administrator privileges")

    iface = interface or primary_interface()
    cmds = []
    if sys.platform == "win32":
        target_iface = iface
        if not target_iface:
            target_iface = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-NetAdapter | Where-Object Status -eq 'Up' "
                 "| Select-Object -First 1).Name"],
                capture_output=True, text=True, timeout=8).stdout.strip()
        if target_iface:
            cmds.append(f'netsh interface ip set dns name="{target_iface}" dhcp')
    elif _has("resolvectl") and iface:
        cmds.append(f"resolvectl revert {iface}")
    else:
        bak = Path("/etc/resolv.conf.pyblocker-bak")
        if bak.exists():
            cmds.append("mv -f /etc/resolv.conf.pyblocker-bak /etc/resolv.conf")

    applied = []
    for c in cmds:
        res = subprocess.run(c, shell=True, capture_output=True, text=True, timeout=10)
        applied.append(f"{c} [{'OK' if res.returncode == 0 else 'ERR'}]")

    _backup_file().unlink(missing_ok=True)
    return applied


def _has(tool: str) -> bool:
    from shutil import which
    return which(tool) is not None

