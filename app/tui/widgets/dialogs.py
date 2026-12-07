"""Questionary wrappers with cancel-safety."""
from __future__ import annotations
import re
from typing import Any, Callable, Optional, Sequence

import questionary
from questionary import Choice

from ...dns.protocol import is_valid_domain, normalize_domain


def confirm(message: str, default: bool = True) -> bool:
    return bool(questionary.confirm(message, default=default).ask())


def ask(message: str,
        validator: Optional[Callable] = None) -> Optional[str]:
    def _validate(text: str):
        if validator is None:
            return True
        return validator(text) or "invalid input"
    try:
        return questionary.text(message, validate=_validate).ask()
    except KeyboardInterrupt:
        return None


def ask_password(message: str = "Password:") -> Optional[str]:
    try:
        return questionary.password(message).ask()
    except KeyboardInterrupt:
        return None


def ask_domain(message: str = "Domain:") -> Optional[str]:
    value = ask(message, validator=is_valid_domain)
    if value is None:
        return None
    try:
        return normalize_domain(value)
    except Exception:
        return value.strip().lower()


def select(message: str, choices: Sequence[tuple],
           shortcut: bool = True) -> Any:
    qchoices = []
    for label, value in choices:
        key = None
        if shortcut:
            m = re.search(r"[A-Za-z]", label)
            key = m.group(0).lower() if m else None
        qchoices.append(Choice(label, value=value, shortcut_key=key))
    try:
        return questionary.select(message, choices=qchoices).ask()
    except KeyboardInterrupt:
        return None


def checkbox(message: str, choices: Sequence[tuple],
             checked: Sequence = ()) -> Optional[list]:
    qchoices = [Choice(label, value=value, checked=value in checked)
                for label, value in choices]
    try:
        return questionary.checkbox(message, choices=qchoices).ask()
    except KeyboardInterrupt:
        return None
