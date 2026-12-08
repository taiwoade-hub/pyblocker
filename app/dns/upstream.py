"""Upstream resolver with failover: plain UDP/TCP, DoT (tcp+tls) and DoH (https)."""
from __future__ import annotations
import socket
import ssl
import urllib.request

from ..core.exceptions import UpstreamError


def _split_hostport(s: str, default_port: int) -> tuple:
    if ":" in s and not s.startswith("["):
        host, _, p = s.rpartition(":")
        return host, int(p or default_port)
    return s, default_port


def _parse_server(spec: str) -> tuple:
    s = spec.strip()
    if s.lower().startswith("https://"):
        return ("doh", None, None, s)
    if s.lower().startswith("dot://"):
        h, p = _split_hostport(s[6:], 853)
        return ("dot", h, p, None)
    if s.lower().startswith("tcp://"):
        h, p = _split_hostport(s[6:], 53)
        return ("tcp", h, p, None)
    h, p = _split_hostport(s, 53)
    return ("udp", h, p, None)


class UpstreamResolver:
    def __init__(self, servers: list, timeout: float = 3.0):
        if not servers:
            raise UpstreamError("no upstream servers configured")
        self.timeout = timeout
        self._servers = [_parse_server(s) for s in servers]

    def resolve(self, query: bytes, use_tcp: bool = False) -> bytes:
        last = None
        for srv in self._servers:
            try:
                return self._query(srv, query, force_tcp=use_tcp)
            except Exception as e:   # fail over to the next upstream
                last = e
                continue
        raise UpstreamError(f"all upstreams failed: {last}")

    def _query(self, srv, data: bytes, force_tcp: bool) -> bytes:
        kind, host, port, url = srv
        if kind == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(self.timeout)
                s.sendto(data, (host, port))
                resp, _ = s.recvfrom(65535)
            if force_tcp or (len(resp) >= 3 and resp[2] & 0x02):  # TC bit set (bit 1)
                return self._tcp_query(host, port, data)
            return resp
        if kind == "tcp":
            return self._tcp_query(host, port, data)
        if kind == "dot":
            return self._dot_query(host, port, data)
        if kind == "doh":
            return self._doh_query(url, data)
        raise UpstreamError(f"unknown upstream kind {kind}")

    def _recv_exact(self, sock, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise UpstreamError("connection closed mid-message")
            buf += chunk
        return buf

    def _tcp_query(self, host: str, port: int, data: bytes) -> bytes:
        with socket.create_connection((host, port), timeout=self.timeout) as s:
            s.sendall(len(data).to_bytes(2, "big") + data)
            n = int.from_bytes(self._recv_exact(s, 2), "big")
            return self._recv_exact(s, n)

    def _dot_query(self, host: str, port: int, data: bytes) -> bytes:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=self.timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                s.sendall(len(data).to_bytes(2, "big") + data)
                n = int.from_bytes(self._recv_exact(s, 2), "big")
                return self._recv_exact(s, n)

    def _doh_query(self, url: str, data: bytes) -> bytes:
        req = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/dns-message",
                     "Accept": "application/dns-message"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return r.read()
