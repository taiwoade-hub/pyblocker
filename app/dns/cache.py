"""Thread-safe DNS response cache honoring TTLs."""
from __future__ import annotations
import threading
import time
from typing import Dict, Optional, Tuple


class DnsCache:
    def __init__(self, max_entries: int = 50_000):
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._data: Dict[Tuple[str, int], Tuple[bytes, float]] = {}
        self.hits = 0
        self.misses = 0

    def get(self, key: Tuple[str, int]) -> Optional[bytes]:
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                self.misses += 1
                return None
            data, expiry = entry
            if now >= expiry:
                del self._data[key]
                self.misses += 1
                return None
            self.hits += 1
            return data

    def put(self, key: Tuple[str, int], data: bytes, ttl: int) -> None:
        if ttl <= 0:
            return
        with self._lock:
            if len(self._data) >= self.max_entries:
                self._evict_oldest_locked()
            self._data[key] = (data, time.monotonic() + ttl)

    def _evict_oldest_locked(self) -> None:
        if not self._data:
            return
        oldest = min(self._data.items(), key=lambda kv: kv[1][1])[0]
        del self._data[oldest]

    def prune(self) -> None:
        now = time.monotonic()
        with self._lock:
            dead = [k for k, (_, exp) in self._data.items() if now >= exp]
            for k in dead:
                del self._data[k]

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def stats(self) -> dict:
        with self._lock:
            total = self.hits + self.misses
            return {"enabled": True, "entries": len(self._data), "hits": self.hits,
                    "misses": self.misses,
                    "hit_rate": round(self.hits / total * 100, 1) if total else 0.0}
