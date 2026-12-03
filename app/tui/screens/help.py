"""Help screen: concepts, keys, limitations."""
from __future__ import annotations
from rich.panel import Panel

from ..widgets.dialogs import select
from ..widgets.header import render_header
from .base import Screen

HELP = """[bold cyan]PARENT-DOMAIN BLOCKING[/]
Blocking [bold]example.com[/] automatically blocks its entire subdomain tree:
www / api / login / cdn / mail / anything.example.com — stored as ONE rule.
Removing the rule unblocks the whole tree instantly.

It never over-blocks:  notexample.com, example.com.evil.com, myexample.com
stay ALLOWED (label-boundary matching only).

[bold cyan]RULE TYPES[/]
FOREVER · TEMPORARY (10m…1d) · SCHEDULED (date/time range) ·
DAILY (20:00→06:00, overnight aware) · WEEKLY (Mon+Wed+Fri 22:00→06:00) ·
MONTHLY (1st→5th) · YEARLY (01-01→12-31, optionally every year)

[bold cyan]RULE STATES[/]
● ACTIVE · ◷ SCHEDULED · ❙❙ PAUSED · ✖ DISABLED · ○ EXPIRED
Any ACTIVE block rule blocks the domain; remove all of them to allow.

[bold cyan]SCOPE[/]
GLOBAL rules apply network-wide; CLIENT rules apply to one device only.

[bold cyan]KEYS[/]
Menus accept the highlighted shortcut letter. Enter confirms. Ctrl-C cancels
the current prompt.

[bold cyan]HONEST LIMITS[/]
DNS filtering sees domains, not URLs: https://site/private/page cannot be
filtered per-path. DoH bypass is mitigated by endpoint blocking + firewall
enforcement where you control the network — but it can never be perfect
against a fully hardened client.
"""


class HelpScreen(Screen):
    def run(self):
        self.console.clear()
        self.console.print(render_header("Help"))
        self.console.print(Panel(HELP, border_style="cyan"))
        select("Command:", [("Back", "back")])
