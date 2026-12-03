"""DoH endpoint detection for queried domains."""
from __future__ import annotations
from ..core.exceptions import InvalidDomainError
from ..dns.protocol import normalize_domain
from .endpoints import FAMILY_FILTER_DOH, KNOWN_DOH_DOMAINS, KNOWN_DOH_IPS


def is_doh_endpoint(domain: str) -> bool:
    """Exact or parent-suffix match against known DoH endpoints (exempting family filters)."""
    try:
        d = normalize_domain(domain)
    except InvalidDomainError:
        return False
    labels = d.split(".")
    for i in range(len(labels)):
        suffix = ".".join(labels[i:])
        if suffix in FAMILY_FILTER_DOH:
            return False
        if suffix in KNOWN_DOH_DOMAINS:
            return True
    return False


def is_doh_ip(ip: str) -> bool:
    return ip in KNOWN_DOH_IPS
