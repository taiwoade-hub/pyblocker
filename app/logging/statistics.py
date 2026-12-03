"""In-memory counters, seeded from the DB for today."""
from __future__ import annotations
import threading
from collections import defaultdict
from datetime import datetime

from sqlalchemy import func

from ..storage.models import DNSLog


class Statistics:
    def __init__(self):
        self._lock = threading.Lock()
        self._c = defaultdict(int)

    def bump(self, key: str, n: int = 1) -> None:
        with self._lock:
            self._c[key] += n

    def seed(self, counts: dict) -> None:
        with self._lock:
            for k, v in counts.items():
                self._c[k] = max(self._c[k], int(v))

    def snapshot(self) -> dict:
        with self._lock:
            return dict(self._c)


def today_counts(db) -> dict:
    since = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    with db.session() as s:
        total = (s.query(func.count(DNSLog.id))
                 .filter(DNSLog.timestamp >= since).scalar())
        blocked = (s.query(func.count(DNSLog.id))
                   .filter(DNSLog.timestamp >= since,
                           DNSLog.action == "block").scalar())
    total = int(total or 0)
    blocked = int(blocked or 0)
    return {"requests": total, "blocked": blocked, "allowed": total - blocked}
