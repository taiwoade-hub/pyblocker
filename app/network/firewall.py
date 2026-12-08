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
import errno
import os
import socket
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


def can_bind_privileged_port(port: int = 53) -> bool:
    """Return True only if the kernel actually allows binding a privileged port.

    Inside Termux proot-distro (e.g. Ubuntu on Android), ``os.geteuid()`` is
    spoofed to 0 (fake root) so ``is_admin()`` is True, yet the Android kernel
    still rejects binding ports below 1024 with EACCES/EPERM. Probing a real
    UDP bind on loopback distinguishes real root from fake-root proot.
    """
    if port >= 1024:
        return True
    if not is_admin():
        return False
    if sys.platform == "win32":
        return True
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        return True
    except PermissionError:
        return False
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return False
        # EADDRINUSE means the kernel permitted the privileged-port check
        return exc.errno == errno.EADDRINUSE
    finally:
        s.close()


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

    def host_fail_closed_rules(self, allowed_upstreams: list, doh_ips: list) -> list:
        """Fail-closed outbound DNS rules for this host (allows only loopback + Family Shield upstreams)."""
        # Extract bare IPv4 hosts from upstream strings like "1.1.1.3:53"
        allowed_ips = []
        for raw in allowed_upstreams:
            s = str(raw).strip()
            for scheme in ("udp://", "tcp://", "dot://", "https://"):
                if s.startswith(scheme):
                    s = s[len(scheme):]
            host = s.split("/")[0].split(":")[0].strip()
            if host and host.replace(".", "").isdigit() and host not in allowed_ips:
                allowed_ips.append(host)

        if sys.platform != "linux":
            cmds = [
                f'netsh advfirewall firewall add rule name="{TAG} Host DoT block" '
                f"dir=out action=block protocol=TCP remoteport=853",
            ]
            for ip in doh_ips:
                if ip not in allowed_ips:
                    cmds.append(
                        f'netsh advfirewall firewall add rule name="{TAG} Host DoH {ip}" '
                        f"dir=out action=block remoteip={ip} protocol=TCP remoteport=443"
                    )
            return cmds

        chain = "PYBLOCKER_OUT"
        cmds = [
            f"iptables -N {chain}",
            f"iptables -F {chain}",
            f"iptables -A {chain} -o lo -j RETURN -m comment --comment {TAG}",
        ]
        for ip in allowed_ips:
            cmds.append(
                f"iptables -A {chain} -d {ip} -p udp --dport 53 -j RETURN -m comment --comment {TAG}"
            )
            cmds.append(
                f"iptables -A {chain} -d {ip} -p tcp --dport 53 -j RETURN -m comment --comment {TAG}"
            )
        cmds.extend([
            f"iptables -A {chain} -p udp --dport 53 -j REJECT -m comment --comment {TAG}",
            f"iptables -A {chain} -p tcp --dport 53 -j REJECT -m comment --comment {TAG}",
            f"iptables -A {chain} -p tcp --dport 853 -j REJECT -m comment --comment {TAG}",
            f"iptables -A {chain} -p udp --dport 853 -j REJECT -m comment --comment {TAG}",
        ])
        for ip in doh_ips:
            if ip in allowed_ips:
                continue
            cmds.append(
                f"iptables -A {chain} -d {ip} -p tcp --dport 443 -j REJECT -m comment --comment {TAG}"
            )
            cmds.append(
                f"iptables -A {chain} -d {ip} -p udp --dport 443 -j REJECT -m comment --comment {TAG}"
            )
        cmds.append(f"iptables -I OUTPUT 1 -j {chain} -m comment --comment {TAG}")
        return cmds

    def host_fail_closed_remove_rules(self, doh_ips: list) -> list:
        """Remove host fail-closed outbound rules cleanly."""
        if sys.platform != "linux":
            cmds = [
                f'netsh advfirewall firewall delete rule name="{TAG} Host DoT block"',
            ]
            for ip in doh_ips:
                cmds.append(
                    f'netsh advfirewall firewall delete rule name="{TAG} Host DoH {ip}"'
                )
            return cmds
        chain = "PYBLOCKER_OUT"
        return [
            f"iptables -D OUTPUT -j {chain} -m comment --comment {TAG}",
            f"iptables -F {chain}",
            f"iptables -X {chain}",
        ]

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
