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
            self.console.print(render_header("Dashboard"))
            self.console.print(render_firewall_banner(self.engine))
            self.console.print(Columns([render_status_panel(self.engine),
                                         render_stats_panel(self.engine)],
                                        expand=True))
            self.console.print()
            self.console.print(Columns([
                top_blocked_table(self.engine.top_blocked(8)),
                logs_table(self.engine.recent_logs(8)),
            ], expand=True))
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
                        from ...network.firewall import is_admin
                        from ...network.termux import default_termux_port
                        port = self.engine.config.dns.listen.port
                        if is_termux() and not is_admin() and port < 1024:
                            port = default_termux_port()
                        self.engine.start_server(port=port)
                except Exception as e:
                    self.console.print(Panel(f"[red]{e}[/]", title="ERROR"))
                    Prompt.ask("press ENTER to continue")
