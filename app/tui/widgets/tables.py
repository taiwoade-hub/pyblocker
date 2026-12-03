"""Rich table builders used across screens."""
from __future__ import annotations
from rich.box import SIMPLE_HEAVY
from rich.table import Table

_STATE_STYLE = {
    "active": ("●", "bold green"),
    "scheduled": ("◷", "yellow"),
    "paused": ("❙❙", "blue"),
    "disabled": ("✖", "red"),
    "expired": ("○", "dim"),
}


def _state_cell(state: str) -> str:
    sym, style = _STATE_STYLE.get(state, ("?", "dim"))
    return f"[{style}]{sym} {state.upper()}[/]"


def rules_table(rows: list, title: str = "RULES") -> Table:
    t = Table(title=title, box=SIMPLE_HEAVY, title_style="bold cyan")
    t.add_column("DOMAIN", style="white", overflow="ellipsis")
    t.add_column("TYPE", style="cyan")
    t.add_column("STATUS")
    t.add_column("SCOPE", style="dim")
    t.add_column("SCHEDULE / EXPIRES", overflow="ellipsis")
    for r in rows:
        scope = (r["scope"].upper() if r["scope"] == "global"
                 else f"CLIENT {r.get('client') or '?'}")
        t.add_row(r["domain"], r["type"].upper(), _state_cell(r["state"]),
                  scope, r["schedule"])
    return t


def logs_table(rows: list, live: bool = False) -> Table:
    title = "DNS ACTIVITY  [red]● LIVE[/]" if live else "DNS ACTIVITY"
    t = Table(title=title, box=SIMPLE_HEAVY, title_style="bold cyan")
    t.add_column("TIME", style="dim", width=8)
    t.add_column("CLIENT", style="cyan", width=15)
    t.add_column("DOMAIN", overflow="ellipsis")
    t.add_column("ACTION")
    t.add_column("MATCHED / REASON", style="dim", overflow="ellipsis")
    for e in rows:
        ts = (e["ts"].strftime("%H:%M:%S") if hasattr(e["ts"], "strftime")
              else str(e["ts"]))
        if e["action"] == "block":
            act = "[bold red]BLOCK[/]"
        elif e["action"] == "error":
            act = "[magenta]SERVFAIL[/]"
        elif e.get("reason") == "doh-endpoint":
            act = "[green]ALLOW[/] [yellow]⚠ DoH[/]"
        else:
            act = "[green]ALLOW[/]"
        matched = e.get("matched") or e.get("reason") or ""
        t.add_row(ts, e.get("client", ""), e.get("domain", ""), act, matched)
    return t


def clients_table(rows: list, stats: dict = None) -> Table:
    stats = stats or {}
    t = Table(title="CLIENTS", box=SIMPLE_HEAVY, title_style="bold cyan")
    t.add_column("IP", style="cyan")
    t.add_column("HOSTNAME / NOTE", overflow="ellipsis")
    t.add_column("QUERIES", justify="right")
    t.add_column("BLOCKED", justify="right")
    t.add_column("LAST SEEN", style="dim")
    for c in rows:
        s = stats.get(c["ip"], {})
        name = c["hostname"] or c["description"] or "—"
        seen = c["last_seen"].strftime("%m-%d %H:%M") if c["last_seen"] else "—"
        t.add_row(c["ip"], name, f"{s.get('queries', 0):,}",
                  f"{s.get('blocked', 0):,}", seen)
    return t


def categories_table(rows: list) -> Table:
    t = Table(title="CATEGORIES", box=SIMPLE_HEAVY, title_style="bold cyan")
    t.add_column("ENABLED")
    t.add_column("CATEGORY", style="cyan")
    t.add_column("DOMAINS", justify="right")
    t.add_column("DESCRIPTION", overflow="ellipsis")
    for c in rows:
        mark = "[bold green]●[/]" if c["enabled"] else "[dim]○[/]"
        t.add_row(mark, c["name"], f"{c['domains']:,}", c["description"])
    return t


def protection_table(rows: list) -> Table:
    t = Table(title="DNS PROTECTION", box=SIMPLE_HEAVY, title_style="bold cyan")
    t.add_column("CHANNEL", style="cyan")
    t.add_column("STATE")
    t.add_column("DETAIL", overflow="ellipsis")
    for name, state, detail in rows:
        style = ("bold green" if state in ("PROTECTED", "BLOCKED", "ENFORCED",
                                           "POLICY ACTIVE") else "yellow")
        t.add_row(name, f"[{style}]{state}[/]", detail)
    return t


def top_blocked_table(pairs: list) -> Table:
    t = Table(title="TOP BLOCKED TODAY", box=SIMPLE_HEAVY, title_style="bold cyan")
    t.add_column("DOMAIN", style="white", overflow="ellipsis")
    t.add_column("HITS", justify="right", style="red")
    for dom, n in pairs:
        t.add_row(dom, f"{n:,}")
    return t
