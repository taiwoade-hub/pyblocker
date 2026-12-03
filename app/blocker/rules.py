"""Rule views, effectiveness evaluation and state computation."""
from __future__ import annotations
import json
from dataclasses import dataclass
from datetime import datetime, time
from typing import Optional

from ..core.types import RuleState, RuleType

WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


@dataclass
class RuleView:
    """In-memory snapshot of a rule used by matcher and scheduler."""
    id: int
    domain: str
    domain_id: int
    scope: str
    client_id: Optional[int]
    rule_type: RuleType
    enabled: bool
    paused: bool
    start_at: Optional[datetime]
    end_at: Optional[datetime]
    recurrence: Optional[dict]
    note: str = ""


def build_view(rule, domain: str) -> RuleView:
    rec = json.loads(rule.recurrence) if rule.recurrence else None
    return RuleView(
        id=rule.id, domain=domain, domain_id=rule.domain_id, scope=rule.scope,
        client_id=rule.client_id, rule_type=RuleType(rule.rule_type),
        enabled=bool(rule.enabled), paused=bool(rule.paused),
        start_at=rule.start_at, end_at=rule.end_at, recurrence=rec,
        note=rule.note or "",
    )


def _t(v) -> time:
    if isinstance(v, time):
        return v
    if isinstance(v, str):
        hh, mm = v.split(":")
        return time(int(hh), int(mm))
    if isinstance(v, (list, tuple)):
        return time(int(v[0]), int(v[1]))
    raise ValueError(f"bad time spec {v!r}")


def _in_window(t: time, start: time, end: time) -> bool:
    """Time window, correctly handling overnight ranges like 20:00->06:00."""
    if start == end:
        return True                     # degenerate: all day
    if start < end:
        return start <= t < end
    return t >= start or t < end        # crosses midnight


def is_effective_now(rv: RuleView, now: Optional[datetime] = None) -> bool:
    """Is this rule currently in force? (Pure function of wall clock.)"""
    now = now or datetime.now()
    if not rv.enabled or rv.paused:
        return False
    rt = rv.rule_type

    if rt is RuleType.FOREVER:
        return True

    if rt in (RuleType.TEMPORARY, RuleType.SCHEDULED):
        if rv.start_at and now < rv.start_at:
            return False
        if rv.end_at and now > rv.end_at:
            return False
        return True

    if rt is RuleType.DAILY:
        rec = rv.recurrence or {}
        return _in_window(now.time(), _t(rec.get("start_time", "00:00")),
                          _t(rec.get("end_time", "00:00")))

    if rt is RuleType.WEEKLY:
        rec = rv.recurrence or {}
        days = set(rec.get("weekdays", []))
        s, e = _t(rec.get("start_time", "00:00")), _t(rec.get("end_time", "00:00"))
        t = now.time()
        if s <= e:                                       # same-day window
            return now.weekday() in days and s <= t < e
        if t >= s and now.weekday() in days:            # late part of overnight
            return True
        if t < e and (now.weekday() - 1) % 7 in days:    # early part, start day
            return True
        return False

    if rt is RuleType.MONTHLY:
        rec = rv.recurrence or {}
        sd, ed = int(rec.get("start_day", 1)), int(rec.get("end_day", 31))
        d = now.day
        return sd <= d <= ed if sd <= ed else (d >= sd or d <= ed)

    if rt is RuleType.YEARLY:
        rec = rv.recurrence or {}
        s_md = tuple(rec.get("start", (1, 1)))
        e_md = tuple(rec.get("end", (12, 31)))
        md = (now.month, now.day)
        inside = (s_md <= md <= e_md) if s_md <= e_md else (md >= s_md or md <= e_md)
        if not inside:
            return False
        if rec.get("every_year", True):
            return True
        sy = int(rec.get("start_year", now.year))
        ey = int(rec.get("end_year", sy))
        return sy <= now.year <= ey

    return False


def has_future_activation(rv: RuleView, now: Optional[datetime] = None) -> bool:
    now = now or datetime.now()
    rt = rv.rule_type
    if rt is RuleType.FOREVER:
        return True
    if rt in (RuleType.DAILY, RuleType.WEEKLY, RuleType.MONTHLY):
        return True                                        # recurring
    if rt in (RuleType.TEMPORARY, RuleType.SCHEDULED):
        return rv.end_at is None or now <= rv.end_at
    if rt is RuleType.YEARLY:
        rec = rv.recurrence or {}
        if rec.get("every_year", True):
            return True
        ey = int(rec.get("end_year", now.year))
        e_md = tuple(rec.get("end", (12, 31)))
        return (now.year, now.month, now.day) <= (ey, e_md[0], e_md[1])
    return False


def compute_state(rv: RuleView, now: Optional[datetime] = None) -> RuleState:
    now = now or datetime.now()
    if not rv.enabled:
        return RuleState.DISABLED
    if rv.paused:
        return RuleState.PAUSED
    if is_effective_now(rv, now):
        return RuleState.ACTIVE
    if has_future_activation(rv, now):
        return RuleState.SCHEDULED
    return RuleState.EXPIRED


def describe_schedule(rv: RuleView) -> str:
    rt, rec = rv.rule_type, (rv.recurrence or {})
    if rt is RuleType.FOREVER:
        return "Forever"
    if rt is RuleType.TEMPORARY:
        return f"Until {rv.end_at:%Y-%m-%d %H:%M}" if rv.end_at else "Until removed"
    if rt is RuleType.SCHEDULED:
        if rv.start_at and rv.end_at:
            return f"{rv.start_at:%Y-%m-%d %H:%M} → {rv.end_at:%Y-%m-%d %H:%M}"
        return "Date range"
    if rt is RuleType.DAILY:
        return f"Daily {rec.get('start_time')}→{rec.get('end_time')}"
    if rt is RuleType.WEEKLY:
        days = ", ".join(WEEKDAYS[d] for d in sorted(rec.get("weekdays", [])))
        return f"{days or 'none'} {rec.get('start_time')}→{rec.get('end_time')}"
    if rt is RuleType.MONTHLY:
        return f"Monthly {rec.get('start_day')}→{rec.get('end_day')}"
    if rt is RuleType.YEARLY:
        s, e = rec.get("start", (1, 1)), rec.get("end", (12, 31))
        base = f"{s[0]:02d}-{s[1]:02d} → {e[0]:02d}-{e[1]:02d}"
        if rec.get("every_year", True):
            return f"Every year {base}"
        return f"{rec.get('start_year', '?')} {base}"
    return str(rt.value)
