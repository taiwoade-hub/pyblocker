"""
OS firewall enforcement layer (Linux iptables / Windows netsh).

These rules only matter when the PyBlocker host is the network gateway
(or you administer the router). They:
  * redirect LAN client DNS (port 53) to PyBlocker
  * reject unauthorized DNS-over-TLS (TCP 853)
  * block known DoH resolver IPs over 443

The PyBlocker host's own upstream traffic (OUTPUT chain) is not touched.
"""
from __future__ import annotations
import ctypes
import os
import subprocess
import sys

TAG = "pyblocker"


def is_admin() -> bool:
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def _run(cmd: str):
    try:
        if sys.platform == "win32":
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=10, shell=True)
        else:
            r = subprocess.run(cmd.split(), capture_output=True, text=True,
                               timeout=10)
        return r.returncode == 0, (r.stderr or r.stdout or "").strip()
    except Exception as e:
        return False, str(e)


class Firewall:
    def __init__(self, interface: str = "auto", dns_port: int = 53):
        self.dns_port = dns_port
        self.iface = None if interface in ("auto", "", None) else interface
        if self.iface is None:
            from .interfaces import primary_interface
            self.iface = primary_interface()

    # ------------------------------------------------------------ rule build

    def dns_redirect_rules(self) -> list:
        if sys.platform != "linux":
            return ["# DNS redirect is Linux/iptables-only (configure your "
                    "router's DHCP DNS instead, or use NAT on your gateway)"]
        i = self.iface or "eth0"
        return [
            f"iptables -t nat -A PREROUTING -i {i} -p udp --dport 53 "
            f"-j REDIRECT --to-ports {self.dns_port} -m comment --comment {TAG}",
            f"iptables -t nat -A PREROUTING -i {i} -p tcp --dport 53 "
            f"-j REDIRECT --to-ports {self.dns_port} -m comment --comment {TAG}",
        ]

    def dot_block_rules(self) -> list:
        if sys.platform != "linux":
            return [f'netsh advfirewall firewall add rule name="{TAG} DoT block" '
                    f"dir=out action=block protocol=TCP remoteport=853"]
        return [
            f"iptables -A FORWARD -p tcp --dport 853 -j REJECT "
            f"-m comment --comment {TAG}",
            f"iptables -A FORWARD -p udp --dport 853 -j REJECT "
            f"-m comment --comment {TAG}",
        ]

    def doh_block_rules(self, ips: list) -> list:
        cmds = []
        for ip in ips:
            if sys.platform == "linux":
                cmds.append(f"iptables -A FORWARD -d {ip} -p tcp --dport 443 "
                            f"-j REJECT -m comment --comment {TAG}")
            else:
                cmds.append(f'netsh advfirewall firewall add rule '
                            f'name="{TAG} DoH {ip}" dir=out action=block '
                            f"remoteip={ip} protocol=TCP remoteport=443")
        return cmds

    # --------------------------------------------------------- apply / remove

    def apply(self, commands: list):
        out, ok = [], True
        for c in commands:
            if c.startswith("#"):
                out.append(c)
                continue
            good, msg = _run(c)
            out.append(f"{'OK ' if good else 'ERR'} {c}" + (f"  [{msg}]" if msg else ""))
            ok = ok and good
        return ok, out

    def remove(self, commands: list):
        out, ok = [], True
        for c in commands:
            if c.startswith("#"):
                out.append(c)
                continue
            c = c.replace(" -A ", " -D ").replace("add rule", "delete rule")
            good, msg = _run(c)
            out.append(f"{'OK ' if good else 'ERR'} {c}" + (f"  [{msg}]" if msg else ""))
            ok = ok and good
        return ok, out
