"""Lightweight schema versioning."""
from __future__ import annotations
from .models import Setting

SCHEMA_VERSION = 1


def migrate(db) -> None:
    with db.session() as s:
        row = s.get(Setting, "schema_version")
        if row is None:
            s.add(Setting(key="schema_version", value=str(SCHEMA_VERSION)))
        else:
            row.value = str(SCHEMA_VERSION)
