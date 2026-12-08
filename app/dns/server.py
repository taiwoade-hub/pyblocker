"""Threaded UDP + TCP DNS servers feeding the PyBlocker engine."""
from __future__ import annotations
import errno
import socketserver
import threading


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        resp = self.server.engine.process_packet(data, self.client_address[0],
                                                  tcp=False)
        if resp:
            try:
                sock.sendto(resp, self.client_address)
            except OSError:
                pass


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(5.0)
            while True:
                hdr = self._recv_exact(2)
                if hdr is None:
                    return
                n = int.from_bytes(hdr, "big")
                if n <= 0 or n > 65535:
                    return
                data = self._recv_exact(n)
                if data is None:
                    return
                resp = self.server.engine.process_packet(data, self.client_address[0],
                                                          tcp=True)
                if resp:
                    self.request.sendall(len(resp).to_bytes(2, "big") + resp)
        except OSError:
            return

    def _recv_exact(self, n: int):
        buf = b""
        while len(buf) < n:
            try:
                chunk = self.request.recv(n - len(buf))
            except OSError:
                return None
            if not chunk:
                return None
            buf += chunk
        return buf


class PyBlockerUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, engine):
        self.engine = engine
        super().__init__(addr, UDPHandler)


class PyBlockerTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, engine):
        self.engine = engine
        super().__init__(addr, TCPHandler)


class DnsServer:
    """Owns the UDP+TCP listener pair(s) for one engine."""

    def __init__(self, engine, host: str, port: int):
        self.udp = None
        self.tcp = None
        self.bound_host = host
        self.bound_port = port
        self.bound_hosts: list[str] = []
        self._bindings: list[tuple[PyBlockerUDPServer, PyBlockerTCPServer]] = []
        self._threads: list[threading.Thread] = []

        from ..network.interfaces import primary_ip
        from ..logging.logger import logger

        pip = primary_ip()

        def _try_bind(h: str) -> tuple[PyBlockerUDPServer, PyBlockerTCPServer] | None:
            udp_srv = None
            try:
                udp_srv = PyBlockerUDPServer((h, port), engine)
                tcp_srv = PyBlockerTCPServer((h, port), engine)
                return udp_srv, tcp_srv
            except OSError as e:
                if udp_srv is not None:
                    try:
                        udp_srv.server_close()
                    except Exception:
                        pass
                if e.errno in (errno.EACCES, errno.EPERM):
                    raise PermissionError(
                        f"binding {h}:{port} requires elevated privileges"
                    ) from e
                if e.errno in (errno.EADDRNOTAVAIL, errno.EADDRINUSE):
                    return None
                raise

        if host in ("0.0.0.0", "", "auto"):
            if host in ("0.0.0.0", ""):
                pair = _try_bind("0.0.0.0")
                if pair is not None:
                    self._bindings.append(pair)
                    self.udp, self.tcp = pair
                    self.bound_host = "0.0.0.0"
                    self.bound_hosts = ["0.0.0.0"]
                    return
            # Wildcard bind failed (e.g. systemd-resolved owns 127.0.0.53:53) or host == "auto".
            # Bind BOTH loopback (for the local PC) and LAN IP (for phones/LAN clients).
            candidates = ["127.0.0.1"]
            if pip and pip != "127.0.0.1":
                candidates.insert(0, pip)
            for h in candidates:
                pair = _try_bind(h)
                if pair is not None:
                    self._bindings.append(pair)
                    self.bound_hosts.append(h)
            if self._bindings:
                self.udp, self.tcp = self._bindings[0]
                self.bound_host = self.bound_hosts[0]
                logger.warning(
                    "Binding to %s failed (address in use); listening on %s:%d",
                    host or "0.0.0.0",
                    ", ".join(self.bound_hosts),
                    port,
                )
                return
            raise OSError(errno.EADDRINUSE, f"Address already in use on port {port}")

        target_hosts = [host]
        if host not in ("127.0.0.1", "::1", "::"):
            if pip and host != pip:
                target_hosts = [host, pip, "0.0.0.0", "127.0.0.1"]
            else:
                target_hosts = [host, "0.0.0.0", "127.0.0.1"]

        last_err = None
        for h in target_hosts:
            try:
                udp_srv = PyBlockerUDPServer((h, port), engine)
                tcp_srv = PyBlockerTCPServer((h, port), engine)
                self._bindings.append((udp_srv, tcp_srv))
                self.udp, self.tcp = udp_srv, tcp_srv
                self.bound_host = h
                self.bound_hosts = [h]
                if h != host:
                    logger.warning(
                        "Binding to %s failed (%s); successfully bound to %s:%d",
                        host, last_err or "fallback", h, port
                    )
                return
            except OSError as e:
                last_err = e
                if e.errno in (errno.EACCES, errno.EPERM):
                    raise PermissionError(
                        f"binding {h}:{port} requires elevated privileges") from e
                if e.errno in (errno.EADDRNOTAVAIL, errno.EADDRINUSE):
                    continue
                raise
        if last_err:
            raise last_err

    def start(self) -> None:
        for udp_srv, tcp_srv in self._bindings:
            for srv in (udp_srv, tcp_srv):
                t = threading.Thread(target=srv.serve_forever,
                                     kwargs={"poll_interval": 0.2}, daemon=True)
                t.start()
                self._threads.append(t)

    def stop(self) -> None:
        if self.running:
            for udp_srv, tcp_srv in self._bindings:
                for srv in (udp_srv, tcp_srv):
                    try:
                        srv.shutdown()
                    except Exception:
                        pass
        for udp_srv, tcp_srv in self._bindings:
            for srv in (udp_srv, tcp_srv):
                try:
                    srv.server_close()
                except Exception:
                    pass
        self._threads.clear()

    @property
    def running(self) -> bool:
        return bool(self._threads) and any(t.is_alive() for t in self._threads)
