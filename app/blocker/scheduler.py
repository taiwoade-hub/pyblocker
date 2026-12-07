"""Background maintenance: client liveness, cache pruning, log retention."""
from __future__ import annotations
import threading
from datetime import datetime


class Maintenance:
    def __init__(self, engine, interval: float = 10.0):
        self.engine = engine
        self.interval = interval
        self._stop = threading.Event()
        self._thread = None
        self._last_prune = None

    def start(self):
        self._thread = threading.Thread(target=self._run, name="pyblocker-maint",
                                        daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)

    def _run(self):
        while not self._stop.wait(self.interval):
            try:
                self._tick()
            except Exception as e:   # never let maintenance kill the DNS server
                from ..logging.logger import logger
                logger.warning("maintenance tick failed: %s", e)

    def _tick(self):
        eng = self.engine
        eng._reload_if_changed()
        with eng._clients_lock:
            ids = [ref.id for ref in eng._clients.values()]
        if ids:
            eng.clients_repo.touch_all(ids)
        if eng.cache:
            eng.cache.prune()
        protect_ip = getattr(eng, "_protect_host_ip", None)
        if protect_ip:
            from ..network.dns_config import is_host_protected, set_host_dns
            if not is_host_protected(protect_ip):
                set_host_dns(server=protect_ip)
        now = datetime.now()
        if (self._last_prune is None
                or (now - self._last_prune).total_seconds() > 3600) \
                and eng.config.logging.enabled:
            eng.logs_repo.prune(eng.config.logging.retention_days)
            self._last_prune = now
