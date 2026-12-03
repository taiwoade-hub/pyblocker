"""Rules & Schedules: full rule list with schedule details and lifecycle ops."""
from __future__ import annotations
from rich.panel import Panel

from ..commands import add_rule_interactive, remove_rule_interactive
from ..widgets.dialogs import ask, select
from ..widgets.footer import render_footer
from ..widgets.header import render_header
from ..widgets.tables import rules_table
from .base import Screen


class RulesScreen(Screen):
    def run(self):
        search = None
        while True:
            self.console.clear()
            self.console.print(render_header("Rules & Schedules"))
            rows = self.engine.list_rules(search)
            self.console.print(rules_table(rows, title="RULES & SCHEDULES"))
            enabled = [c for c in self.engine.list_categories() if c["enabled"]]
            if enabled:
                self.console.print(Panel(
                    " + ".join(f"[cyan]{c['name']}[/] ({c['domains']:,} domains)"
                               for c in enabled) +
                    "\n[dim]category blocks are separate from user rules — "
                    "removing a user rule never disables a category block[/]",
                    title="ACTIVE CATEGORIES", border_style="magenta"))
            self.console.print(render_footer([("A", "add"), ("R", "remove"),
                                               ("P", "pause/resume"),
                                               ("D", "delete"), ("S", "search"),
                                               ("B", "back")]))
            action = select("Command:", [
                ("Add rule", "add"),
                ("Remove rule (tree)", "remove"),
                ("Pause/Resume", "pause"),
                ("Delete rule", "delete"),
                ("Search", "search"),
                ("Back", "back"),
            ])
            if action in (None, "back"):
                return
            if action == "add":
                add_rule_interactive(self.engine, self.console)
            elif action == "remove":
                remove_rule_interactive(self.engine, self.console, rows)
            elif action == "delete":
                self._pick_delete(rows)
            elif action == "pause":
                self._pause(rows)
            elif action == "search":
                search = ask("Search (empty = all):") or None

    def _pick_delete(self, rows):
        from ...core.lock import is_locked
        if is_locked(self.engine):
            self.console.print("[red]Locked — use CLI with password[/]")
            input("press ENTER to continue")
            return
        if not rows:
            return
        r = select("Delete rule:",
                   [(f"#{r['id']} {r['domain']} [{r['type']}]", r) for r in rows])
        if r:
            self.engine.delete_rule(r["id"])

    def _pause(self, rows):
        from ...core.lock import is_locked
        if is_locked(self.engine):
            self.console.print("[red]Locked — use CLI with password[/]")
            input("press ENTER to continue")
            return
        if not rows:
            return
        r = select("Toggle pause for:",
                   [(f"{r['domain']} [{r['state']}]", r) for r in rows])
        if r:
            self.engine.set_rule_paused(r["id"], not r["paused"])
