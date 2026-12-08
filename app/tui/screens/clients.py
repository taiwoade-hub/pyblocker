"""Clients screen: per-device stats and client-scoped rules."""
from __future__ import annotations
from rich.panel import Panel

from ..commands import add_rule_interactive
from ..widgets.dialogs import ask, select
from ..widgets.footer import render_footer
from ..widgets.header import render_header
from ..widgets.tables import clients_table, rules_table
from .base import Screen


class ClientsScreen(Screen):
    def run(self):
        while True:
            self.console.clear()
            self.console.print(render_header("Clients"))
            rows = self.engine.list_clients()
            stats = {s["ip"]: s for s in self.engine.per_client_stats()}
            self.console.print(clients_table(rows, stats))
            self.console.print(render_footer([("S", "select client"),
                                              ("B", "back")]))
            action = select("Command:", [("Select client", "select"),
                                          ("Back", "back")])
            if action in (None, "back"):
                return
            if action == "select" and rows:
                c = select("Client:", [
                    (f"{r['ip']}  {r['hostname'] or r['description']}", r)
                    for r in rows])
                if c:
                    self._client_menu(c)

    def _client_menu(self, c):
        while True:
            self.console.clear()
            self.console.print(render_header(f"Client {c['ip']}"))
            rules = [r for r in self.engine.list_rules()
                     if r["client"] == c["ip"]]
            self.console.print(rules_table(rules, title=f"RULES FOR {c['ip']}"))
            self.console.print(Panel(
                "[dim]global rules also apply to this client[/]",
                border_style="dim"))
            self.console.print(render_footer([("A", "add client rule"),
                                              ("N", "rename"), ("F", "forget"),
                                              ("B", "back")]))
            action = select("Command:", [
                ("Add client-scoped rule", "add"),
                ("Set description", "rename"),
                ("Forget client", "forget"),
                ("Back", "back"),
            ])
            if action in (None, "back"):
                return
            if action == "add":
                add_rule_interactive(self.engine, self.console, client_ip=c["ip"])
            elif action == "rename":
                d = ask("Description:")
                if d is not None:
                    self.engine.set_client_description(c["id"], d)
            elif action == "forget":
                from ...core.lock import require_tui_unlock
                if not require_tui_unlock(self.engine, self.console, "forget client"):
                    continue
                sure = select("Command:", [("Confirm forget", True),
                                           ("Cancel", False)])
                if sure:
                    self.engine.forget_client(c["id"])
                    return
