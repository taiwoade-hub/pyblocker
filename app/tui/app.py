"""Main TUI application loop (Rich + Questionary)."""
from __future__ import annotations
from rich.console import Console

from .screens.base import Screen
from .screens.categories import CategoriesScreen
from .screens.clients import ClientsScreen
from .screens.dashboard import DashboardScreen
from .screens.domains import DomainsScreen
from .screens.help import HelpScreen
from .screens.logs import LogsScreen
from .screens.protection import ProtectionScreen
from .screens.rules import RulesScreen
from .screens.settings import SettingsScreen
from .widgets.dialogs import select
from .widgets.header import render_header
from .widgets.status import render_firewall_banner, render_status_panel


class TuiApp:
    SCREENS = {
        "dashboard": DashboardScreen,
        "domains": DomainsScreen,
        "rules": RulesScreen,
        "clients": ClientsScreen,
        "logs": LogsScreen,
        "categories": CategoriesScreen,
        "protection": ProtectionScreen,
        "settings": SettingsScreen,
        "help": HelpScreen,
    }

    def __init__(self, engine):
        self.engine = engine
        self.console = Console()

    def run(self):
        while True:
            choice = self.main_menu()
            if choice in (None, "quit"):
                break
            try:
                self.SCREENS[choice](self).run()
            except KeyboardInterrupt:
                continue
            except Exception as e:
                self.console.print(f"[red]error:[/] {e}")
        if self.engine.is_running():
            from ..core.lock import require_tui_unlock
            from .widgets.dialogs import confirm
            if confirm("DNS server running in this session — stop it on exit?",
                       True):
                if require_tui_unlock(self.engine, self.console, "stop DNS server"):
                    self.engine.stop_server()
        self.console.print("[dim]bye.[/]")

    def main_menu(self):
        self.console.clear()
        self.console.print(render_header("Main Menu", width=self.console.width))
        self.console.print(render_firewall_banner(self.engine))
        self.console.print(render_status_panel(self.engine))
        self.console.print()
        return select("Command:", [
            ("Dashboard", "dashboard"),
            ("Blocked Domains", "domains"),
            ("Rules & Schedules", "rules"),
            ("Clients", "clients"),
            ("DNS Activity", "logs"),
            ("Categories", "categories"),
            ("DNS / DoH Protection", "protection"),
            ("Settings", "settings"),
            ("Help", "help"),
            ("Quit", "quit"),
        ], shortcut=False)


def run_tui(engine):
    TuiApp(engine).run()
