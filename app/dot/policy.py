"""DoT policy helpers."""
from __future__ import annotations
from ..core.config import PyBlockerConfig


def summarize(config: PyBlockerConfig) -> list:
    if not (config.dot.enabled and config.dot.block_port):
        return [("DNS-over-TLS (TCP 853)", "OFF", "Port 853 not enforced")]
    return [("DNS-over-TLS (TCP 853)", "POLICY ACTIVE",
             "Unauthorized DoT connections rejected at firewall (requires enforcement)")]
