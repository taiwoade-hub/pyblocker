"""Local network interface discovery (stdlib only)."""
from __future__ import annotations
import socket
import subprocess


def primary_ip() -> str | None:
    """Best-effort primary LAN IP for network deployment and listener binding."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    try:
        out = subprocess.run(["ip", "-4", "route", "show", "default"],
                             capture_output=True, text=True, timeout=2).stdout
        parts = out.split()
        if "src" in parts:
            return parts[parts.index("src") + 1]
    except Exception:
        pass
    ips = local_ips()
    return ips[0] if ips else None


def local_ips() -> list:
    ips = set()
    pip = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        pip = s.getsockname()[0]
        s.close()
        if pip and not pip.startswith("127."):
            ips.add(pip)
    except OSError:
        pass
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show"],
                             capture_output=True, text=True, timeout=2).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                dev = parts[1]
                if dev.startswith(("lo", "docker", "br-", "veth")):
                    continue
                addr = parts[3].split("/")[0]
                if not addr.startswith("127."):
                    ips.add(addr)
    except Exception:
        pass
    try:
        out = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=2).stdout
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("inet "):
                parts = s.split()
                if len(parts) >= 2:
                    addr = parts[1].replace("addr:", "")
                    if not addr.startswith(("127.", "172.17.", "172.18.", "172.19.")):
                        ips.add(addr)
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addr = info[4][0]
            if not addr.startswith("127.") and not addr.startswith(("172.17.", "172.18.", "172.19.")):
                ips.add(addr)
    except OSError:
        pass
    result = sorted(ip for ip in ips if not ip.startswith("127."))
    if pip and pip in result:
        result.remove(pip)
        result.insert(0, pip)
    return result


def primary_interface():
    """Best-effort default-route interface name (Linux/macOS)."""
    try:
        out = subprocess.run(["ip", "route", "show", "default"],
                             capture_output=True, text=True, timeout=3).stdout
        parts = out.split()
        if "dev" in parts:
            return parts[parts.index("dev") + 1]
    except Exception:
        pass
    try:
        out = subprocess.run(["route", "-n", "get", "default"],
                             capture_output=True, text=True, timeout=3).stdout
        for line in out.splitlines():
            if "interface:" in line:
                return line.split("interface:")[-1].strip()
    except Exception:
        pass
    return None
