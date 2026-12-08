"""Status panels for dashboard and menus."""
from __future__ import annotations
from rich.panel import Panel
from rich.table import Table


def _background_service_label() -> str | None:
    """Return a short label if PyBlocker is running as a background daemon or systemd service."""
    import shutil
    import subprocess
    import sys
    from ...core.constants import has_systemd, is_termux

    if is_termux() or (sys.platform == "linux" and not has_systemd()):
        from ...network.termux import is_daemon_running
        running, pid = is_daemon_running()
        if running:
            kind = "Termux daemon" if is_termux() else "daemon"
            return f"{kind}, PID {pid}"
        return None
    if sys.platform == "linux" and shutil.which("systemctl"):
        try:
            r = subprocess.run(
                ["systemctl", "is-active", "--quiet", "pyblocker"],
                capture_output=True, timeout=2,
            )
            if r.returncode == 0:
                return "systemd service"
        except Exception:
            pass
    return None


def render_firewall_banner(engine) -> Panel:
    if engine.is_running():
        return Panel("[bold green]●  FIREWALL ACTIVE[/]  [dim]DNS service is listening[/]",
                     border_style="green", padding=(0, 1))
    bg = _background_service_label()
    if bg:
        return Panel(
            f"[bold green]●  FIREWALL ACTIVE[/]  [dim]Running in background ({bg})[/]",
            border_style="green", padding=(0, 1),
        )
    return Panel("[bold red]○  FIREWALL STOPPED[/]  "
                 "[dim]Start the DNS service to protect this network[/]",
                 border_style="red", padding=(0, 1))


def render_status_panel(engine) -> Panel:
    st = engine.status()
    fam = engine.config.family
    bg = None if st["server_running"] else _background_service_label()
    if st["server_running"]:
        srv_state = "  [bold green]ONLINE[/]"
    elif bg:
        srv_state = f"  [bold green]ONLINE[/] [dim]({bg})[/]"
    else:
        srv_state = "  [dim]OFFLINE[/]"

    cat_domains = sum(c["domains"] for c in engine.list_categories() if c["enabled"])

    t = Table.grid(padding=(0, 2))
    t.add_column(style="bold cyan", justify="right", min_width=14)
    t.add_column(style="white")
    t.add_row("DNS SERVER", st["listen"] + srv_state)
    t.add_row("UPSTREAM", ", ".join(st["upstreams"]))
    t.add_row("BLOCKLISTS", f"{cat_domains:,} active domains")
    ss_label = (
        f"[green]PERMANENT[/] (YT: {fam.youtube_restricted})"
        if fam.safesearch else "[dim]OFF[/]"
    )
    t.add_row("SAFESEARCH", ss_label)
    t.add_row("PARENTAL", "[green]STRICT[/]" if fam.strict_parental else "[dim]standard[/]")
    t.add_row("CLIENTS", f"{st['clients']:,}")
    t.add_row("CUSTOM RULES", f"{st['rules']:,}")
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
