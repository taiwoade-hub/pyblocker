"""Passive/active client discovery helpers (ARP best-effort)."""
from __future__ import annotations
import re
import subprocess
import sys


def arp_scan() -> list:
    """Return [{'ip':..., 'mac':...}] from the local ARP table."""
    entries = {}
    try:
        if sys.platform == "win32":
            out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                                 timeout=5).stdout
            for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{17})", out):
                entries[m.group(1)] = m.group(2).replace("-", ":").lower()
        else:
            out = subprocess.run(["ip", "neigh"], capture_output=True, text=True,
                                 timeout=5).stdout
            for line in out.splitlines():
                m = re.match(r"(\d+\.\d+\.\d+\.\d+).*?((?:[0-9a-f]{2}:){5}[0-9a-f]{2})",
                             line)
                if m:
                    entries[m.group(1)] = m.group(2)
    except Exception:
        pass
    return [{"ip": ip, "mac": mac} for ip, mac in entries.items()
            if not ip.startswith("127.")]


def import_arp_clients(engine) -> int:
    """Seed the clients table from the ARP table."""
    added = 0
    for entry in arp_scan():
        cid = engine.clients_repo.get_or_create(entry["ip"], mac=entry["mac"])
        if cid:
            added += 1
    return added
