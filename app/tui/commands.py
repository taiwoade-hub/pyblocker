"""Shared interactive flows (used by TUI screens and the CLI)."""
from __future__ import annotations
from datetime import datetime

from rich.panel import Panel
from rich.tree import Tree

from ..core.types import RuleType
from ..dns.protocol import parse_duration, parse_dt, parse_hhmm, parse_md
from .widgets.dialogs import ask, ask_domain, checkbox, confirm, select

RULE_TYPE_CHOICES = [
    ("Forever", RuleType.FOREVER),
    ("Temporary (duration)", RuleType.TEMPORARY),
    ("Scheduled (date/time range)", RuleType.SCHEDULED),
    ("Daily (time window)", RuleType.DAILY),
    ("Weekly (days + time window)", RuleType.WEEKLY),
    ("Monthly (day range)", RuleType.MONTHLY),
    ("Yearly (date window)", RuleType.YEARLY),
]

WEEKDAY_CHOICES = [("Monday", 0), ("Tuesday", 1), ("Wednesday", 2), ("Thursday", 3),
                   ("Friday", 4), ("Saturday", 5), ("Sunday", 6)]


def select_input(prompt: str, default: str):
    raw = ask(f"{prompt} [{default}]")
    if raw is None:
        return None
    raw = raw.strip()
    return raw if raw else default


def _loop_parse(prompt: str, parser, default: str = None):
    while True:
        raw = ask(prompt) if default is None else select_input(prompt, default)
        if raw is None:
            return None
        try:
            return parser(raw)
        except ValueError as e:
            print(f"  ! {e}")


def collect_schedule(rt: RuleType):
    now = datetime.now()
    kw = {}
    if rt is RuleType.FOREVER:
        return kw
    if rt is RuleType.TEMPORARY:
        d = _loop_parse("Duration (e.g. 10m, 2h, 1d)", parse_duration, default="60m")
        if d is None:
            return None
        kw.update(start_at=now, end_at=now + d)
    elif rt is RuleType.SCHEDULED:
        start = _loop_parse("Start (YYYY-MM-DD HH:MM)", parse_dt)
        if start is None:
            return None
        while True:
            end = _loop_parse("End   (YYYY-MM-DD HH:MM)", parse_dt)
            if end is None:
                return None
            if end > start:
                break
            print("  ! end must be after start")
        kw.update(start_at=start, end_at=end)
    elif rt is RuleType.DAILY:
        s = _loop_parse("Start time (HH:MM)", parse_hhmm, default="20:00")
        e = _loop_parse("End   time (HH:MM)", parse_hhmm, default="06:00")
        if s is None or e is None:
            return None
        kw.update(recurrence={"start_time": s.strftime("%H:%M"),
                              "end_time": e.strftime("%H:%M")})
    elif rt is RuleType.WEEKLY:
        days = checkbox("Active days:", WEEKDAY_CHOICES, checked=list(range(5)))
        if days is None:
            return None
        s = _loop_parse("Start time (HH:MM)", parse_hhmm, default="22:00")
        e = _loop_parse("End   time (HH:MM)", parse_hhmm, default="06:00")
        if s is None or e is None:
            return None
        kw.update(recurrence={"weekdays": sorted(days),
                              "start_time": s.strftime("%H:%M"),
                              "end_time": e.strftime("%H:%M")})
    elif rt is RuleType.MONTHLY:
        sd = _loop_parse("Start day of month", int, default="1")
        ed = _loop_parse("End   day of month", int, default="31")
        if sd is None or ed is None:
            return None
        kw.update(recurrence={"start_day": sd, "end_day": ed})
    elif rt is RuleType.YEARLY:
        every = confirm("Repeats every year?", True)
        if every:
            s = _loop_parse("Start (MM-DD)", parse_md, default="01-01")
            e = _loop_parse("End   (MM-DD)", parse_md, default="12-31")
            if s is None or e is None:
                return None
            kw.update(recurrence={"start": list(s), "end": list(e),
                                  "every_year": True})
        else:
            s = _loop_parse("Start (YYYY-MM-DD)", parse_dt)
            e = _loop_parse("End   (YYYY-MM-DD)", parse_dt)
            if s is None or e is None:
                return None
            kw.update(recurrence={"start": [s.month, s.day],
                                  "end": [e.month, e.day],
                                  "every_year": False,
                                  "start_year": s.year, "end_year": e.year})
    return kw


def add_rule_interactive(engine, console, preset_domain: str = None,
                         client_ip: str = None) -> bool:
    """Full 'Add Block Rule' workflow."""
    console.print(Panel("[bold]ADD BLOCK RULE[/]", border_style="cyan"))
    domain = preset_domain or ask_domain("Domain:")
    if not domain:
        return False
    console.print(f"[dim]Target:[/] [bold]{domain}[/]")

    if client_ip:
        scope = "client"
        console.print(f"[dim]Apply to:[/] client {client_ip} "
                      f"[dim](plus the entire domain tree below it)[/]")
    else:
        scope = select("Apply to:", [
            ("● Entire domain tree (default)", "global"),
            ("Specific client (entire domain tree, this device only)", "client"),
        ])
        if scope is None:
            return False
        if scope == "client":
            client_ip = ask("Client IP:")
            if not client_ip:
                return False

    rt = select("Rule:", RULE_TYPE_CHOICES)
    if rt is None:
        return False
    kw = collect_schedule(rt)
    if kw is None:
        return False
    note = ask("Note (optional):") or ""

    console.print(Panel(
        f"Domain : [bold]{domain}[/]\n"
        f"Scope  : {scope.upper()}" + (f" ({client_ip})" if client_ip else "") + "\n"
        f"Rule   : [bold]{rt.value.upper()}[/]\n"
        f"Blocks : {domain} and every descendant subdomain",
        title="CONFIRM", border_style="yellow"))
    if not confirm("BLOCK this domain?", True):
        return False
    try:
        rid = engine.add_block(domain, rt, scope=scope, client_ip=client_ip,
                               note=note, **kw)
    except Exception as e:
        console.print(f"[red]✗ failed:[/] {e}")
        return False
    tree = Tree(f"[bold red]⛔ {domain}[/]  [dim](rule #{rid})[/]")
    tree.add("covers the entire subdomain tree:")
    for sub in ("www.", "api.", "login.", "cdn.", "mail."):
        tree.add(f"{sub}{domain}  [red]BLOCK[/]")
    tree.add("[dim]… every descendant DNS name[/]")
    console.print(Panel(tree, title="[green]✓ BLOCK RULE ACTIVE[/]",
                        border_style="green"))
    return True


def remove_rule_interactive(engine, console, rows: list) -> bool:
    """Full 'Remove Block' workflow with subdomain-tree confirmation."""
    from ..core.lock import is_locked
    if is_locked(engine):
        console.print("[red]Locked — use CLI with password[/]")
        input("press ENTER to continue")
        return False
    if not rows:
        console.print("[yellow]no rules to remove[/]")
        return False
    choices = [(f"{r['domain']}  [{r['type']} · {r['state']}]", r) for r in rows]
    target = select("Remove block for:", choices)
    if target is None:
        return False
    domain = target["domain"]
    tree = Tree(f"[bold]{domain}[/]")
    tree.add("[red]this unblocks:[/]")
    for sub in (domain, f"www.{domain}", f"api.{domain}", f"login.{domain}"):
        tree.add(sub)
    tree.add("[dim]… all descendant subdomains[/]")
    console.print(Panel(tree, title=f"REMOVE BLOCK — {domain}",
                        border_style="yellow"))
    console.print("[dim]Category-derived blocks on the same domain (if any) "
                  "remain in force.[/]")
    if not confirm("Confirm?", False):
        return False
    try:
        n = engine.remove_block(domain, rule_id=target["id"])
    except Exception as e:
        console.print(f"[red]✗ failed:[/] {e}")
        return False
    console.print(f"[green]✓ removed {n} rule(s) — {domain} and its entire "
                  f"subdomain tree are eligible for normal resolution[/]")
    return True
