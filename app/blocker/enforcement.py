"""DNS/DoH/DoT enforcement policy — ties detectors to the firewall layer."""
from __future__ import annotations
from typing import Optional

from ..core.config import PyBlockerConfig
from ..doh.endpoints import KNOWN_DOH_DOMAINS, KNOWN_DOH_IPS
from ..network.firewall import Firewall, is_admin


def system_domains(config: PyBlockerConfig) -> set:
    """Policy-level blocked domains (currently: DoH endpoints in block mode)."""
    if config.doh.enabled and config.doh.mode == "block":
        return set(KNOWN_DOH_DOMAINS)
    return set()


def summarize_protection(config: PyBlockerConfig) -> list:
    return [
        ("Normal DNS (UDP/TCP 53)", "PROTECTED",
         f"PyBlocker serving on {config.dns.listen.host}:{config.dns.listen.port}"),
        ("DNS-over-TLS (TCP 853)",
         "POLICY ACTIVE" if config.dot.enabled and config.dot.block_port else "OFF",
         "Unauthorized DoT is rejected at the network firewall"),
        ("DNS-over-HTTPS (443)",
         ("BLOCKED" if config.doh.mode == "block" else "MONITORED")
         if config.doh.enabled else "OFF",
         f"{len(KNOWN_DOH_DOMAINS)} known DoH endpoint domains blocked at DNS level"),
        ("Client DNS redirect",
         "ENFORCED" if config.network.enforce_dns else "OFF",
         "LAN client port-53 traffic redirected to PyBlocker"),
    ]


def build_firewall_commands(config: PyBlockerConfig,
                            interface: Optional[str] = None) -> dict:
    fw = Firewall(interface=interface or config.network.interface,
                  dns_port=config.dns.listen.port)
    phases = {}
    if config.network.enforce_dns:
        phases["dns_redirect"] = fw.dns_redirect_rules()
    if config.dot.enabled and config.dot.block_port:
        phases["dot_block"] = fw.dot_block_rules()
    if config.doh.enabled:
        phases["doh_ip_block"] = fw.doh_block_rules(KNOWN_DOH_IPS)
    return phases


def apply_network_enforcement(engine, interface: Optional[str] = None) -> dict:
    if not is_admin():
        from ..core.exceptions import AdminRequiredError
        raise AdminRequiredError("firewall enforcement requires root/administrator")
    phases = build_firewall_commands(engine.config, interface)
    fw = Firewall(interface=interface or engine.config.network.interface,
                  dns_port=engine.config.dns.listen.port)
    applied = {}
    for phase, cmds in phases.items():
        ok, out = fw.apply(cmds)
        applied[phase] = out
        if not ok:
            break
    return applied


def remove_network_enforcement(engine, interface: Optional[str] = None) -> dict:
    if not is_admin():
        from ..core.exceptions import AdminRequiredError
        raise AdminRequiredError("firewall enforcement requires root/administrator")
    phases = build_firewall_commands(engine.config, interface)
    fw = Firewall(interface=interface or engine.config.network.interface,
                  dns_port=engine.config.dns.listen.port)
    removed = {}
    for phase, cmds in phases.items():
        ok, out = fw.remove(cmds)
        removed[phase] = out
    return removed
