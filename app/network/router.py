"""Deployment guidance for putting PyBlocker behind your router."""
from __future__ import annotations
from rich.panel import Panel
from rich.table import Table


def router_instructions(server_ip, port: int = 53) -> Table:
    ip = server_ip or "<this-machine-IP>"
    t = Table.grid(padding=(0, 2))
    t.add_row("[bold]Network-wide deployment (router/DHCP)[/]")
    t.add_row(f"1. Ensure this machine has a static LAN IP (e.g. {ip}).")
    t.add_row(f"2. On your router, set the DHCP-advertised DNS server to {ip}.")
    t.add_row("3. Set the router's own DNS / WAN DNS to this machine as well,")
    t.add_row("   or leave WAN DNS unset so clients only ever see PyBlocker.")
    t.add_row(f"4. IPv6: advertise {ip} (or ::) as the IPv6 DNS server in RA/DHCPv6")
    t.add_row("   so clients cannot bypass via IPv6 resolvers.")
    t.add_row("5. Optionally enable client DNS redirection + DoT/DoH enforcement")
    t.add_row("   from the [bold]DNS Protection[/] screen (this host must be the gateway).")
    return t


def render_router_panel(server_ip, port: int = 53) -> Panel:
    return Panel(router_instructions(server_ip, port),
                 title="[bold]ROUTER / DHCP SETUP[/]", border_style="cyan")
