"""DNS / DoH / DoT Protection screen."""
from __future__ import annotations
from rich.panel import Panel

from ...blocker.enforcement import (apply_network_enforcement,
                                    remove_network_enforcement,
                                    summarize_protection)
from ...doh.policy import next_mode, summarize as doh_sum
from ...dot.policy import summarize as dot_sum
from ...network.interfaces import primary_ip
from ...network.router import render_router_panel
from ..widgets.dialogs import select
from ..widgets.footer import render_footer
from ..widgets.header import render_header
from ..widgets.tables import protection_table
from .base import Screen


class ProtectionScreen(Screen):
    def run(self):
        while True:
            self.console.clear()
            self.console.print(render_header("DNS / DoH Protection"))
            base = summarize_protection(self.engine.config)
            rows = (doh_sum(self.engine.config) + dot_sum(self.engine.config)
                    + [base[0], base[3]])
            self.console.print(protection_table(rows))
            self.console.print(Panel(
                "[dim]Unauthorized DNS  → redirected to PyBlocker (firewall)[/]\n"
                "[dim]Unauthorized DoT  → TCP 853 rejected[/]\n"
                "[dim]Known DoH         → endpoints blocked at DNS + firewall[/]\n"
                "[dim]Encrypted URL paths are invisible to any DNS filter — this\n"
                "tool blocks whole domains + their complete subdomain trees.[/]",
                border_style="dim"))
            self.console.print(render_footer([("M", "DoH mode"),
                                               ("F", "firewall enforce"),
                                               ("R", "router setup"),
                                               ("B", "back")]))
            action = select("Command:", [
                ("Cycle DoH policy (off → monitor → block)", "mode"),
                ("Apply firewall enforcement (admin)", "firewall"),
                ("Router / DHCP setup guide", "router"),
                ("Back", "back"),
            ])
            if action in (None, "back"):
                return
            if action == "mode":
                self._cycle_mode()
            elif action == "firewall":
                self._firewall()
            elif action == "router":
                self.console.print(render_router_panel(primary_ip()))
                input("press ENTER to continue")

    def _cycle_mode(self):
        from ...core.config import save_config
        from ...core.lock import require_tui_unlock
        mode = next_mode(self.engine.config)
        if mode != "block" and not require_tui_unlock(
            self.engine, self.console, f"change DoH policy to {mode}"
        ):
            return
        cfg = self.engine.config
        if mode == "off":
            cfg.doh.enabled = False
        else:
            cfg.doh.enabled = True
            cfg.doh.mode = mode
        save_config(cfg)
        self.engine.update_config(cfg)
        self.console.print(f"[green]✓ DoH policy → {mode}[/]")
        input("press ENTER to continue")

    def _firewall(self):
        what = select("Action:", [("Apply enforcement", "apply"),
                                 ("Remove enforcement", "remove"),
                                 ("Cancel", None)])
        if not what:
            return
        if what == "remove":
            from ...core.lock import require_tui_unlock
            if not require_tui_unlock(self.engine, self.console, "remove firewall enforcement"):
                return
        try:
            result = (apply_network_enforcement(self.engine) if what == "apply"
                      else remove_network_enforcement(self.engine))
            for phase, lines in result.items():
                self.console.print(f"[bold cyan]{phase}[/]")
                for line in lines:
                    self.console.print(f"  [dim]{line}[/]")
            self.console.print("[green]✓ done[/]")
        except Exception as e:
            self.console.print(Panel(f"[red]{e}[/]", title="ERROR"))
        input("press ENTER to continue")
