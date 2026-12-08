"""Blocked Domains screen: add / remove / pause / search."""
from __future__ import annotations
from ..commands import add_rule_interactive, remove_rule_interactive
from ..widgets.dialogs import ask, select
from ..widgets.footer import render_footer
from ..widgets.header import render_header
from ..widgets.tables import rules_table
from .base import Screen


class DomainsScreen(Screen):
    def run(self):
        search = None
        while True:
            self.console.clear()
            self.console.print(render_header("Blocked Domains"))
            rows = [r for r in self.engine.list_rules(search)
                     if r["state"] in ("active", "expired", "paused", "scheduled")]
            self.console.print(rules_table(rows, title="BLOCKED DOMAINS"))
            self.console.print(render_footer([("A", "add"), ("R", "remove"),
                                              ("P", "pause/resume"),
                                              ("S", "search"), ("B", "back")]))
            action = select("Command:", [
                ("Add block", "add"),
                ("Remove block", "remove"),
                ("Pause/Resume rule", "pause"),
                ("Search", "search"),
                ("Back", "back"),
            ])
            if action in (None, "back"):
                return
            if action == "add":
                add_rule_interactive(self.engine, self.console)
            elif action == "remove":
                remove_rule_interactive(self.engine, self.console, rows)
            elif action == "pause":
                self._pause(rows)
            elif action == "search":
                search = ask("Search (empty = all):") or None

    def _pause(self, rows):
        from ...core.lock import require_tui_unlock
        if not require_tui_unlock(self.engine, self.console, "pause/resume rule"):
            return
        if not rows:
            return
        choices = [(f"{r['domain']} [{r['state']}]", r) for r in rows]
        r = select("Toggle pause for:", choices)
        if not r:
            return
        self.engine.set_rule_paused(r["id"], not r["paused"])
