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
            ("Strict Parental Controls (toggle)", "strict_parental"),
            ("Permanent SafeSearch (toggle)", "safesearch"),
            ("YouTube Restricted Mode (strict / moderate / off)", "youtube_restricted"),
            ("Adult Keyword Filter (toggle)", "keyword_filter"),
            ("Web Proxy & Bypass Blocker (toggle)", "block_bypass_proxies"),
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
        if what == "strict_parental":
            cfg.family.strict_parental = not cfg.family.strict_parental
            if cfg.family.strict_parental:
                cfg.family.safesearch = True
                cfg.family.keyword_filter = True
                cfg.family.block_bypass_proxies = True
                cfg.family.youtube_restricted = "strict"
                cfg.doh.enabled = True
                cfg.doh.mode = "block"
        elif what == "safesearch":
            cfg.family.safesearch = not cfg.family.safesearch
        elif what == "youtube_restricted":
            v = select("YouTube Restricted Mode:", [
                ("Strict (strictest parental filtering)", "strict"),
                ("Moderate", "moderate"),
                ("Off", "off"),
            ])
            if v:
                cfg.family.youtube_restricted = v
        elif what == "keyword_filter":
            cfg.family.keyword_filter = not cfg.family.keyword_filter
        elif what == "block_bypass_proxies":
            cfg.family.block_bypass_proxies = not cfg.family.block_bypass_proxies
        elif what == "response":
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
        save_config(cfg)
        self.console.print("[green]✓ applied and saved (restart the server to change "
                           "listen host/port)[/]")
        input("press ENTER to continue")
