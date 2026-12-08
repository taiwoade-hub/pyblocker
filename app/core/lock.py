"""Admin password lock & permanent cooling-off delay guard for Family Shield."""
from __future__ import annotations
import hashlib
import hmac
import os
import secrets
import sys
import time
from datetime import datetime
from typing import Dict, Optional

import typer
from rich.console import Console

from .constants import is_termux

LOCK_KEY = "lock_hash"
DELAY_SECONDS_KEY = "lock_delay_seconds"
UNLOCK_REQUEST_KEY = "lock_unlock_requested_at"
PERMANENT_FOREVER_KEY = "lock_permanent_forever"
_ITERATIONS = 200_000
_console = Console()


def is_permanent_forever(engine) -> bool:
    """Return True when irreversible permanent lockdown (no-unlock mode) is active."""
    return engine.settings_repo.get(PERMANENT_FOREVER_KEY) == "1"


def enable_permanent_forever(engine) -> None:
    """Permanently lock protection ON (disables all stop/disable/remove/unlock commands)."""
    engine.settings_repo.set(PERMANENT_FOREVER_KEY, "1")
    engine.settings_repo.delete(UNLOCK_REQUEST_KEY)


def get_unlock_delay(engine) -> int:
    """Return configured cooling-off delay in seconds (0 = immediate unlock with password)."""
    raw = engine.settings_repo.get(DELAY_SECONDS_KEY)
    if not raw:
        return 0
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return 0


def set_unlock_delay(engine, seconds: int) -> None:
    """Configure cooling-off delay in seconds (0 disables the delay)."""
    secs = max(0, int(seconds))
    if secs == 0:
        engine.settings_repo.delete(DELAY_SECONDS_KEY)
        engine.settings_repo.delete(UNLOCK_REQUEST_KEY)
    else:
        engine.settings_repo.set(DELAY_SECONDS_KEY, str(secs))


def unlock_request_status(engine, now: Optional[float] = None) -> Dict[str, object]:
    """Return current cooling-off delay status and remaining wait time."""
    ts_now = float(now if now is not None else time.time())
    delay = get_unlock_delay(engine)
    raw_req = engine.settings_repo.get(UNLOCK_REQUEST_KEY)
    req_ts: Optional[float] = None
    if raw_req:
        try:
            req_ts = float(raw_req)
        except (TypeError, ValueError):
            req_ts = None
    if delay <= 0:
        return {
            "delay_seconds": 0,
            "requested_at": None,
            "eligible_at": None,
            "remaining_seconds": 0.0,
            "ready": True,
        }
    if req_ts is None:
        return {
            "delay_seconds": delay,
            "requested_at": None,
            "eligible_at": None,
            "remaining_seconds": float(delay),
            "ready": False,
        }
    eligible_at = req_ts + delay
    remaining = max(0.0, eligible_at - ts_now)
    return {
        "delay_seconds": delay,
        "requested_at": req_ts,
        "eligible_at": eligible_at,
        "remaining_seconds": remaining,
        "ready": remaining <= 0.0,
    }


def request_unlock_countdown(engine, now: Optional[float] = None) -> Dict[str, object]:
    """Start (or read existing) cooling-off unlock countdown."""
    ts_now = float(now if now is not None else time.time())
    cur = unlock_request_status(engine, now=ts_now)
    if cur["delay_seconds"] > 0 and cur["requested_at"] is None:
        engine.settings_repo.set(UNLOCK_REQUEST_KEY, str(ts_now))
        return unlock_request_status(engine, now=ts_now)
    return cur


def cancel_unlock_request(engine) -> bool:
    """Cancel any pending cooling-off unlock countdown immediately."""
    return engine.settings_repo.delete(UNLOCK_REQUEST_KEY)


def format_remaining(seconds: float) -> str:
    """Format remaining seconds cleanly (e.g. '2d 04h', '23h 45m', '45s')."""
    total = max(0, int(round(seconds)))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours:02d}h {mins:02d}m"
    if hours > 0:
        return f"{hours}h {mins:02d}m"
    if mins > 0:
        return f"{mins}m {secs:02d}s"
    return f"{secs}s"


def _check_cooling_off(engine, action: str, now: Optional[float] = None) -> bool:
    """Enforce active cooling-off delay. Returns True if allowed now, False if still locked."""
    delay = get_unlock_delay(engine)
    if delay <= 0:
        return True
    st = unlock_request_status(engine, now=now)
    if st["requested_at"] is None:
        st = request_unlock_countdown(engine, now=now)
        elig = datetime.fromtimestamp(float(st["eligible_at"])).strftime("%Y-%m-%d %H:%M")
        _console.print(
            f"[yellow]⏳ Permanent cooling-off lock active ({action}).[/]\n"
            f"   Unlock countdown started: [bold]{format_remaining(float(st['remaining_seconds']))}[/] remaining "
            f"(eligible after [bold]{elig}[/]).\n"
            f"   Protection remains [bold green]100% ACTIVE[/] during the wait.\n"
            f"   [dim]Changed your mind? Cancel anytime: ./pyblocker-run.sh lockdown cancel[/]"
        )
        return False
    if not st["ready"]:
        elig = datetime.fromtimestamp(float(st["eligible_at"])).strftime("%Y-%m-%d %H:%M")
        _console.print(
            f"[yellow]⏳ Permanent cooling-off lock active ({action}).[/]\n"
            f"   Time remaining: [bold]{format_remaining(float(st['remaining_seconds']))}[/] "
            f"(eligible after [bold]{elig}[/]).\n"
            f"   [dim]Cancel unlock request anytime: ./pyblocker-run.sh lockdown cancel[/]"
        )
        return False
    # Delay elapsed — consume the pending request and allow this unlock
    engine.settings_repo.delete(UNLOCK_REQUEST_KEY)
    return True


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
    enforce_delay: bool = True,
) -> None:
    """Exit with code 4 if permanent-forever lock is active, 2 on bad password, 3 on cooling-off."""
    if enforce_delay and is_permanent_forever(engine):
        _console.print(
            f"[bold red]🔒 PERMANENT LOCKDOWN ACTIVE[/] — cannot {action}.\n"
            f"   Protection & Permanent SafeSearch are permanently locked ON.\n"
            f"   [dim](Updates via './pyblocker-run.sh update' and adding new blocks remain enabled.)[/]"
        )
        raise typer.Exit(4)

    if is_locked(engine):
        pw = password if password is not None else os.environ.get("PYBLOCKER_PASSWORD")
        if pw is not None:
            if not verify(engine, pw):
                _console.print("[red]✗ Incorrect Family Shield password.[/]")
                raise typer.Exit(2)
        elif not sys.stdin.isatty():
            _console.print(
                f"[red]✗ Locked ({action}) — pass --password or set PYBLOCKER_PASSWORD.[/]"
            )
            raise typer.Exit(2)
        else:
            attempts = max(1, int(max_attempts))
            unlocked = False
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
                    unlocked = True
                    break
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
            if not unlocked:
                raise typer.Exit(2)

    if enforce_delay and not _check_cooling_off(engine, action):
        raise typer.Exit(3)


def require_tui_unlock(engine, console, action: str, enforce_delay: bool = True) -> bool:
    """Prompt inside the interactive TUI when locked; return True if unlocked."""
    if enforce_delay and is_permanent_forever(engine):
        console.print(
            f"[bold red]🔒 PERMANENT LOCKDOWN ACTIVE[/] — cannot {action}. "
            "Protection is permanently locked ON."
        )
        input("press ENTER to continue")
        return False

    if is_locked(engine):
        from ..tui.widgets.dialogs import ask_password

        pw = ask_password(f"Family Shield locked ({action}) — enter password:")
        if pw is None:
            return False
        if not verify(engine, pw):
            console.print("[red]✗ Incorrect Family Shield password.[/]")
            input("press ENTER to continue")
            return False

    if enforce_delay and not _check_cooling_off(engine, action):
        input("press ENTER to continue")
        return False
    return True
