"""DNS Activity: recent table + live mode."""
from __future__ import annotations
import threading
import time

from rich.live import Live

from ..widgets.dialogs import select
from ..widgets.footer import render_footer
from ..widgets.header import render_header
from ..widgets.tables import logs_table
from .base import Screen


class LogsScreen(Screen):
    def run(self):
        action_filter = None
        while True:
            self.console.clear()
            self.console.print(render_header("DNS Activity"))
            rows = self.engine.recent_logs(50, action_filter)
            self.console.print(logs_table(rows))
            self.console.print(render_footer([("L", "live mode"),
                                              ("F", "filter"), ("B", "back")]))
            action = select("Command:", [
                ("Live mode", "live"),
                ("Filter (all/block/allow)", "filter"),
                ("Back", "back"),
            ])
            if action in (None, "back"):
                return
            if action == "live":
                self._live()
            elif action == "filter":
                action_filter = select("Show:", [("All", None),
                                                 ("Blocked", "block"),
                                                 ("Allowed", "allow")])

    def _live(self):
        self.console.clear()
        self.console.print("[dim]LIVE MODE — press ENTER to stop.[/dim]")
        stop = threading.Event()

        def _reader():
            try:
                input()
            except EOFError:
                pass
            stop.set()

        threading.Thread(target=_reader, daemon=True).start()
        with Live(console=self.console, refresh_per_second=2) as live:
            while not stop.is_set():
                rows = self.engine.events.recent(30) or self.engine.recent_logs(30)
                live.update(logs_table(rows, live=True))
                time.sleep(0.5)
