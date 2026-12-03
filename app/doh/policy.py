"""DoH policy helpers."""
from __future__ import annotations
from ..core.config import PyBlockerConfig
from .endpoints import KNOWN_DOH_DOMAINS


def summarize(config: PyBlockerConfig) -> list:
    if not config.doh.enabled:
        mode, detail = "OFF", "DoH awareness disabled"
    elif config.doh.mode == "block":
        mode = "BLOCKED"
        detail = f"{len(KNOWN_DOH_DOMAINS)} DoH endpoint domains resolve to NXDOMAIN"
    else:
        mode = "MONITORED"
        detail = "DoH endpoint usage is logged but allowed"
    return [("DNS-over-HTTPS", mode, detail)]


def next_mode(config: PyBlockerConfig) -> str:
    order = ["off", "monitor", "block"]
    cur = "off" if not config.doh.enabled else config.doh.mode
    return order[(order.index(cur) + 1) % len(order)]
