"""Query event pipeline: in-memory ring buffer + async DB writer."""
from __future__ import annotations
import queue
import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from typing import List, Optional

from ..storage.models import DNSLog


@dataclass
class QueryEvent:
    ts: datetime
    client_ip: str
    client_id: Optional[int]
    domain: str
    action: str
    matched_domain: str = ""
    rule_id: Optional[int] = None
    reason: str = ""
    response: str = ""
    query_type: str = ""
    latency_ms: float = 0.0
    cache_hit: bool = False


class EventLog:
    """Non-blocking structured query logging."""

    def __init__(self, db, retention_days: int = 30, enabled: bool = True,
                 buffer: int = 500):
        self.db = db
        self.retention_days = retention_days
        self.enabled = enabled
        self._q: "queue.Queue" = queue.Queue()
        self._recent: deque = deque(maxlen=buffer)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._writer,
                                         name="pyblocker-writer", daemon=True)
        self._thread.start()

    def push(self, ev: QueryEvent) -> None:
        self._recent.append(ev)
        if self.enabled:
            self._q.put(ev)

    def recent(self, n: int = 50) -> List[dict]:
        items = list(self._recent)[-n:]
        return [{"ts": e.ts, "client": e.client_ip, "domain": e.domain,
                 "action": e.action, "matched": e.matched_domain, "reason": e.reason,
                 "type": e.query_type, "latency": e.latency_ms} for e in items]

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=3)

    def _writer(self) -> None:
        while True:
            batch: List[QueryEvent] = []
            try:
                batch.append(self._q.get(timeout=0.5))
                while len(batch) < 200:
                    batch.append(self._q.get_nowait())
            except queue.Empty:
                pass
            if batch:
                try:
                    with self.db.session() as s:
                        s.add_all(DNSLog(
                            timestamp=e.ts, client_id=e.client_id,
                            client_ip=e.client_ip, domain=e.domain,
                            action=e.action, matched_domain=e.matched_domain,
                            rule_id=e.rule_id, reason=e.reason,
                            response=e.response, query_type=e.query_type,
                            latency_ms=e.latency_ms) for e in batch)
                except Exception:
                    pass   # never let logging kill the resolver
            if self._stop.is_set() and self._q.empty():
                return
