"""Admin password lock for Family Shield protection."""
from __future__ import annotations
import hashlib
import hmac
import os
import secrets
import sys
from typing import Optional

import typer
from rich.console import Console

from .constants import is_termux

LOCK_KEY = "lock_hash"
_ITERATIONS = 200_000
_console = Console()


def _hash_password(password: str, salt: Optional[bytes] = None) -> str:
    if not password:
        raise ValueError("password must not be empty")
    salt = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _ITERATIONS
    )
    return f"pbkdf2_sha256${_ITERATIONS}${salt.hex()}${digest.hex()}"


def is_locked(engine) -> bool:
    """Return True if an admin lock password is configured."""
    return bool(engine.settings_repo.get(LOCK_KEY))


def set_password(engine, password: str) -> None:
    """Set or update the admin lock password."""
    encoded = _hash_password(password)
    engine.settings_repo.set(LOCK_KEY, encoded)


def verify(engine, password: str) -> bool:
    """Verify `password` against the stored PBKDF2 hash."""
    stored = engine.settings_repo.get(LOCK_KEY)
    if not stored:
        return True
    if not password:
        return False
    try:
        scheme, iters_s, salt_hex, hash_hex = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except Exception:
        return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iters
    )
    return hmac.compare_digest(candidate, expected)


def clear(engine) -> bool:
    """Remove the admin lock password."""
    return engine.settings_repo.delete(LOCK_KEY)


def prompt_new_password(show: bool = False) -> str:
    """Interactively prompt for a new password with confirmation and clean retries."""
    hide = not show
    while True:
        try:
            pw1 = typer.prompt("New Family Shield password", hide_input=hide)
        except Exception:
            _console.print("[red]✗ Password setup cancelled.[/]")
            raise typer.Exit(1)
        if not pw1 or not pw1.strip():
            _console.print("[yellow]! Password cannot be empty. Please try again.[/]")
            continue
        try:
            pw2 = typer.prompt("Confirm Family Shield password", hide_input=hide)
        except Exception:
            _console.print("[red]✗ Password setup cancelled.[/]")
            raise typer.Exit(1)
        if pw1 != pw2:
            _console.print("[yellow]! Passwords did not match. Please try again.[/]")
            continue
        return pw1


def require_unlock(
    engine,
    action: str,
    password: Optional[str] = None,
    max_attempts: int = 3,
) -> None:
    """Exit with code 2 unless Family Shield is unlocked or valid password given."""
    if not is_locked(engine):
        return
    pw = password if password is not None else os.environ.get("PYBLOCKER_PASSWORD")
    if pw is not None:
        if not verify(engine, pw):
            _console.print("[red]✗ Incorrect Family Shield password.[/]")
            raise typer.Exit(2)
        return

    if not sys.stdin.isatty():
        _console.print(
            f"[red]✗ Locked ({action}) — pass --password or set PYBLOCKER_PASSWORD.[/]"
        )
        raise typer.Exit(2)

    attempts = max(1, int(max_attempts))
    for attempt in range(1, attempts + 1):
        try:
            entered = typer.prompt(
                f"Family Shield is locked ({action}). Enter password",
                hide_input=True,
            )
        except Exception:
            _console.print("[red]✗ Password required.[/]")
            raise typer.Exit(2)
        if verify(engine, entered):
            return
        left = attempts - attempt
        if left > 0:
            _console.print(f"[yellow]✗ Incorrect password ({left} attempt(s) left).[/]")
        else:
            reset_hint = (
                "./pyblocker-run.sh lock --reset"
                if is_termux()
                else "sudo ./pyblocker-run.sh lock --reset"
            )
            _console.print(
                f"[red]✗ Incorrect Family Shield password.[/] "
                f"[dim](Forgot it? Reset with: {reset_hint})[/]"
            )
            raise typer.Exit(2)


def require_tui_unlock(engine, console, action: str) -> bool:
    """Prompt inside the interactive TUI when locked; return True if unlocked."""
    if not is_locked(engine):
        return True
    from ..tui.widgets.dialogs import ask_password

    pw = ask_password(f"Family Shield locked ({action}) — enter password:")
    if pw is None:
        return False
    if verify(engine, pw):
        return True
    console.print("[red]✗ Incorrect Family Shield password.[/]")
    input("press ENTER to continue")
    return False
