"""Dashboard: status, stats, top blocked, recent activity."""
from __future__ import annotations
from rich.columns import Columns
from rich.panel import Panel
from rich.prompt import Prompt

from ..commands import confirm
from ..widgets.dialogs import select
from ..widgets.footer import render_footer
from ..widgets.header import render_header
from ..widgets.status import (render_firewall_banner, render_stats_panel,
                              render_status_panel)
from ..widgets.tables import logs_table, top_blocked_table
from .base import Screen


class DashboardScreen(Screen):
    def run(self):
        while True:
            self.console.clear()
            self.console.print(render_header("Dashboard", width=self.console.width))
            self.console.print(render_firewall_banner(self.engine))
            status_p = render_status_panel(self.engine)
            stats_p = render_stats_panel(self.engine)
            top_t = top_blocked_table(self.engine.top_blocked(8))
            logs_t = logs_table(self.engine.recent_logs(8))
            if self.console.width >= 90:
                self.console.print(Columns([status_p, stats_p], expand=True))
                self.console.print()
                self.console.print(Columns([top_t, logs_t], expand=True))
            else:
                self.console.print(status_p)
                self.console.print(stats_p)
                self.console.print(top_t)
                self.console.print(logs_t)
            self.console.print(render_footer([("R", "refresh"),
                                               ("S", "start/stop server"),
                                               ("B", "back")]))
            action = select("Command:", [
                ("Refresh", "refresh"),
                ("Start/Stop server", "server"),
                ("Back", "back"),
            ])
            if action in (None, "back"):
                return
            if action == "server":
                try:
                    if self.engine.is_running():
                        from ...core.lock import require_tui_unlock
                        if not require_tui_unlock(self.engine, self.console, "stop DNS server"):
                            continue
                        if confirm("Stop the DNS server?", True):
                            self.engine.stop_server()
                    else:
                        from ...core.constants import is_termux
                        from ...network.firewall import can_bind_privileged_port
                        from ...network.termux import default_termux_port
                        port = self.engine.config.dns.listen.port
                        if is_termux() and not can_bind_privileged_port(port) and port < 1024:
                            port = default_termux_port()
                        self.engine.start_server(port=port)
                except Exception as e:
                    self.console.print(Panel(f"[red]{e}[/]", title="ERROR"))
                    Prompt.ask("press ENTER to continue")
