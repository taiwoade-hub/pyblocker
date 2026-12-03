"""Categories screen: enable/disable, import lists, inspect."""
from __future__ import annotations
from rich.panel import Panel

from ..widgets.dialogs import ask, select
from ..widgets.footer import render_footer
from ..widgets.header import render_header
from ..widgets.tables import categories_table
from .base import Screen


class CategoriesScreen(Screen):
    def run(self):
        while True:
            self.console.clear()
            self.console.print(render_header("Categories"))
            rows = self.engine.list_categories()
            self.console.print(categories_table(rows))
            self.console.print(render_footer([("T", "toggle"),
                                               ("I", "import list"),
                                               ("V", "view domains"),
                                               ("B", "back")]))
            action = select("Command:", [
                ("Toggle category", "toggle"),
                ("Import domain list", "import"),
                ("View sample domains", "view"),
                ("Back", "back"),
            ])
            if action in (None, "back"):
                return
            if action == "toggle" and rows:
                c = select("Category:", [
                    (f"{r['name']} [{'ON' if r['enabled'] else 'OFF'}]", r)
                    for r in rows])
                if c:
                    from ...core.lock import is_locked
                    if c["enabled"] and is_locked(self.engine):
                        self.console.print("[red]Locked — use CLI with password[/]")
                        input("press ENTER to continue")
                    else:
                        self.engine.toggle_category(c["id"], not c["enabled"])
            elif action == "import":
                name = ask("Category name:")
                path = ask("Path to list file:")
                if name and path:
                    try:
                        n = self.engine.import_category(name, path)
                        self.console.print(f"[green]✓ imported {n:,} domains[/]")
                    except Exception as e:
                        self.console.print(f"[red]✗ {e}[/]")
                    input("press ENTER to continue")
            elif action == "view" and rows:
                c = select("Category:", [(r["name"], r) for r in rows])
                if c:
                    sample = self.engine.sample_category_domains(c["id"], 15)
                    self.console.print(Panel(
                        "\n".join(sample) or "(empty)",
                        title=f"{c['name']} — sample", border_style="magenta"))
                    input("press ENTER to continue")
