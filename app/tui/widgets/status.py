"""Status panels for dashboard and menus."""
from __future__ import annotations
from rich.panel import Panel
from rich.table import Table


def render_firewall_banner(engine) -> Panel:
    if engine.is_running():
        return Panel("[bold green]●  FIREWALL ACTIVE[/]  [dim]DNS service is listening[/]",
                     border_style="green", padding=(0, 1))
    import sys
    from ...core.constants import has_systemd, is_termux
    if is_termux() or (sys.platform == "linux" and not has_systemd()):
        from ...network.termux import is_daemon_running
        running, pid = is_daemon_running()
        if running:
            label = "Termux" if is_termux() else "Background"
            return Panel(
                f"[bold green]●  FIREWALL ACTIVE[/]  [dim]{label} daemon running (PID {pid})[/]",
                border_style="green", padding=(0, 1),
            )
    return Panel("[bold red]○  FIREWALL STOPPED[/]  "
                 "[dim]Start the DNS service to protect this network[/]",
                 border_style="red", padding=(0, 1))


def render_status_panel(engine) -> Panel:
    st = engine.status()
    fam = engine.config.family
    t = Table.grid(padding=(0, 2))
    t.add_column(style="bold cyan", justify="right", min_width=14)
    t.add_column(style="white")
    t.add_row("DNS SERVER", st["listen"] + ("  [bold green]ONLINE[/]" if st["server_running"]
                                            else "  [dim]OFFLINE[/]"))
    t.add_row("UPSTREAM", ", ".join(st["upstreams"]))
    ss_label = (
        f"[green]PERMANENT[/] (YT: {fam.youtube_restricted})"
        if fam.safesearch else "[dim]OFF[/]"
    )
    t.add_row("SAFESEARCH", ss_label)
    t.add_row("PARENTAL", "[green]STRICT[/]" if fam.strict_parental else "[dim]standard[/]")
    t.add_row("CLIENTS", f"{st['clients']:,}")
    t.add_row("ACTIVE RULES", f"{st['rules']:,}")
    t.add_row("BLOCKED TODAY", f"{st['blocked_today']:,}")
    t.add_row("ALLOWED TODAY", f"{st['allowed_today']:,}")
    t.add_row("BLOCK RATE", f"{st['block_rate']:.1f}%")
    return Panel(t, title="[bold]SYSTEM STATUS[/]", border_style="blue",
                 padding=(0, 1))


def render_stats_panel(engine) -> Panel:
    snap = engine.stats.snapshot()
    cache_stats = engine.cache.stats() if engine.cache else {"enabled": False}
    m = engine.matcher.stats()
    t = Table.grid(padding=(0, 2))
    t.add_column(style="bold cyan", justify="right")
    t.add_column()
    t.add_row("REQUESTS", f"{snap.get('requests', 0):,}")
    t.add_row("CACHE", (f"{cache_stats.get('entries', 0):,} entries · "
                        f"{cache_stats.get('hit_rate', 0)}% hit")
              if cache_stats.get("enabled") else "disabled")
    t.add_row("MATCHER", f"{m['static']} static · {m['dynamic']} scheduled · "
                         f"{m['system']} system")
    t.add_row("UPSTREAM FAILURES", str(snap.get("upstream_failures", 0)))
    return Panel(t, title="[bold]ENGINE[/]", border_style="blue")
