"""TUI header banner."""
from __future__ import annotations
from rich.panel import Panel
from rich.text import Text

from ...core.constants import APP_NAME, APP_TAGLINE, VERSION


def render_header(title: str) -> Panel:
    title_text = Text()
    title_text.append(APP_NAME, style="bold bright_cyan")
    title_text.append("  /  ", style="dim")
    title_text.append(APP_TAGLINE, style="dim")
    title_text.append(f"  v{VERSION}", style="dim")
    body = Text()
    body.append(title.upper(), style="bold white")
    body.append("\nLOCAL CONTROL PLANE", style="dim cyan")
    return Panel(body, title=title_text, subtitle="[dim]PyBlocker[/]",
                 border_style="cyan", padding=(1, 2))
