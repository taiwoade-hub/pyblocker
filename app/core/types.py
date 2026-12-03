"""Core enums and value objects shared across the application."""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from typing import Optional


class RuleType(str, Enum):
    FOREVER = "forever"
    TEMPORARY = "temporary"
    SCHEDULED = "scheduled"     # absolute datetime range
    DAILY = "daily"             # daily time window (may cross midnight)
    WEEKLY = "weekly"           # weekday set + time window (custom recurrence)
    MONTHLY = "monthly"         # day-of-month range
    YEARLY = "yearly"           # MM-DD window, optionally repeating every year


class RuleState(str, Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    DISABLED = "disabled"
    EXPIRED = "expired"
    SCHEDULED = "scheduled"


class Scope(str, Enum):
    GLOBAL = "global"
    CLIENT = "client"


class Action(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"


class BlockResponse(str, Enum):
    NXDOMAIN = "nxdomain"
    SINKHOLE = "sinkhole"


@dataclass
class MatchResult:
    """Result of a successful block match against a (parent) domain."""
    domain: str
    rule_id: Optional[int]
    rule_type: Optional[str]
    scope: str = "global"
    client_id: Optional[int] = None


@dataclass
class Decision:
    """Full decision for a single DNS query."""
    action: Action
    matched: Optional[MatchResult] = None
    doh_flagged: bool = False
    reason: str = ""
