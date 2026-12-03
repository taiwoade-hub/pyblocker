"""Key hint footer."""
from __future__ import annotations
from rich.rule import Rule


def render_footer(hints: list) -> Rule:
    parts = [f"[bold cyan]{key}[/] [dim]{label}[/]" for key, label in hints]
    return Rule(" ─ ".join(parts), style="dim")
