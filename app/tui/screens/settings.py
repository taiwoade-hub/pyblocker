"""Settings screen: view/edit config, persist to YAML."""
from __future__ import annotations
import yaml

from ...core.config import save_config
from ..widgets.dialogs import ask, select
from ..widgets.footer import render_footer
from ..widgets.header import render_header
from .base import Screen


class SettingsScreen(Screen):
    def run(self):
        while True:
            self.console.clear()
            self.console.print(render_header("Settings"))
            self.console.print(yaml.safe_dump(self.engine.config.model_dump(),
                                              sort_keys=False))
            self.console.print(render_footer([("E", "edit"), ("S", "save"),
                                              ("B", "back")]))
            action = select("Command:", [
                ("Edit setting", "edit"),
                ("Save to config file", "save"),
                ("Back", "back"),
            ])
            if action in (None, "back"):
                return
            if action == "edit":
                self._edit()
            elif action == "save":
                path = save_config(self.engine.config)
                self.console.print(f"[green]✓ saved {path}[/]")
                input("press ENTER to continue")

    def _edit(self):
        from ...core.lock import require_tui_unlock
        if not require_tui_unlock(self.engine, self.console, "edit settings"):
            return
        what = select("Setting:", [
            ("Blocked response (nxdomain / sinkhole)", "response"),
            ("Cache enabled toggle", "cache"),
            ("Log retention days", "retention"),
            ("Upstream resolvers", "upstream"),
            ("Fail mode (open/closed)", "fail"),
            ("Cancel", None),
        ])
        if not what:
            return
        cfg = self.engine.config
        if what == "response":
            v = select("Response:", [
                ("NXDOMAIN (domain looks nonexistent)", "nxdomain"),
                ("Sinkhole (return configured address)", "sinkhole"),
            ])
            if v:
                cfg.blocking.response = v
        elif what == "cache":
            cfg.cache.enabled = not cfg.cache.enabled
        elif what == "retention":
            v = ask("Retention days [30]:")
            if v and v.strip().isdigit():
                cfg.logging.retention_days = int(v.strip())
        elif what == "upstream":
            v = ask("Upstreams (comma-separated; IP, tcp://, dot://, https://):")
            if v:
                cfg.dns.upstream = [s.strip() for s in v.split(",") if s.strip()]
        elif what == "fail":
            v = select("Fail mode:", [("Closed (strict)", "closed"),
                                     ("Open", "open")])
            if v:
                cfg.security.fail_mode = v
        self.engine.update_config(cfg)
        self.console.print("[green]✓ applied (restart the server to change "
                           "listen host/port)[/]")
        input("press ENTER to continue")
