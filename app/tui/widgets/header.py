"""TUI header banner (responsive for both desktop and narrow mobile Termux screens)."""
from __future__ import annotations
import shutil
from rich.panel import Panel
from rich.text import Text

from ...core.constants import APP_NAME, APP_TAGLINE, VERSION


def render_header(title: str, width: int | None = None) -> Panel:
    cols = width if width is not None else shutil.get_terminal_size((80, 24)).columns
    title_text = Text()
    title_text.append(APP_NAME, style="bold bright_cyan")
    if cols >= 60:
        title_text.append("  /  ", style="dim")
        title_text.append(APP_TAGLINE, style="dim")
        title_text.append(f"  v{VERSION}", style="dim")
        pad = (1, 2)
    else:
        title_text.append(f" v{VERSION}", style="dim")
        pad = (0, 1)
    body = Text()
    body.append(title.upper(), style="bold white")
    body.append("\nLOCAL CONTROL PLANE", style="dim cyan")
    return Panel(body, title=title_text, subtitle="[dim]PyBlocker[/]",
                 border_style="cyan", padding=pad)
