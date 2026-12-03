"""DoT provider detection (domain-based; port-853 flows need firewall layer)."""
from __future__ import annotations
from ..core.exceptions import InvalidDomainError
from ..dns.protocol import normalize_domain
from ..doh.endpoints import KNOWN_DOT_HOSTS


def is_dot_provider(domain: str) -> bool:
    try:
        d = normalize_domain(domain)
    except InvalidDomainError:
        return False
    labels = d.split(".")
    for i in range(len(labels)):
        if ".".join(labels[i:]) in KNOWN_DOT_HOSTS:
            return True
    return False
