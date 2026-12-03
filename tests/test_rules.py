from datetime import datetime, timedelta

from app.blocker.matcher import DomainMatcher
from app.blocker.rules import RuleView, compute_state, is_effective_now
from app.core.types import RuleState, RuleType


def rule(rt, **kw):
    return RuleView(id=1, domain="example.com", domain_id=1, scope="global",
                    client_id=None, rule_type=rt,
                    enabled=kw.get("enabled", True), paused=kw.get("paused", False),
                    start_at=kw.get("start_at"), end_at=kw.get("end_at"),
                    recurrence=kw.get("recurrence"))


# ------------------------------------------------------------- daily windows

def test_daily_overnight_window():
    rv = rule(RuleType.DAILY, recurrence={"start_time": "20:00", "end_time": "06:00"})
    assert is_effective_now(rv, datetime(2026, 1, 1, 23, 30))
    assert is_effective_now(rv, datetime(2026, 1, 1, 5, 59))
    assert not is_effective_now(rv, datetime(2026, 1, 1, 12, 0))
    assert not is_effective_now(rv, datetime(2026, 1, 1, 19, 59))


def test_daily_same_day_window():
    rv = rule(RuleType.DAILY, recurrence={"start_time": "09:00", "end_time": "17:00"})
    assert is_effective_now(rv, datetime(2026, 1, 1, 12, 0))
    assert not is_effective_now(rv, datetime(2026, 1, 1, 18, 0))


# ------------------------------------------------------- weekly + custom rec

def test_weekly_monwedfri_overnight():
    rv = rule(RuleType.WEEKLY, recurrence={"weekdays": [0, 2, 4],
                                           "start_time": "22:00",
                                           "end_time": "06:00"})
    assert is_effective_now(rv, datetime(2026, 1, 5, 23, 0))    # Monday late
    assert is_effective_now(rv, datetime(2026, 1, 6, 1, 0))     # Tue early (Mon win)
    assert not is_effective_now(rv, datetime(2026, 1, 6, 23, 0))  # Tuesday late


# ------------------------------------------------------------- monthly/yearly

def test_monthly_range_and_wrap():
    rv = rule(RuleType.MONTHLY, recurrence={"start_day": 1, "end_day": 5})
    assert is_effective_now(rv, datetime(2026, 3, 3))
    assert not is_effective_now(rv, datetime(2026, 3, 6))
    rv2 = rule(RuleType.MONTHLY, recurrence={"start_day": 28, "end_day": 3})
    assert is_effective_now(rv2, datetime(2026, 3, 1))
    assert is_effective_now(rv2, datetime(2026, 3, 30))
    assert not is_effective_now(rv2, datetime(2026, 3, 15))


def test_yearly_recurring_and_fixed():
    rv = rule(RuleType.YEARLY, recurrence={"start": [1, 1], "end": [1, 31],
                                           "every_year": True})
    assert is_effective_now(rv, datetime(2027, 1, 15))
    assert not is_effective_now(rv, datetime(2027, 2, 1))
    rv2 = rule(RuleType.YEARLY, recurrence={"start": [1, 1], "end": [12, 31],
                                            "every_year": False,
                                            "start_year": 2026, "end_year": 2026})
    assert is_effective_now(rv2, datetime(2026, 7, 1))
    assert not is_effective_now(rv2, datetime(2027, 7, 1))
    assert compute_state(rv2, datetime(2027, 1, 1)) is RuleState.EXPIRED


# ----------------------------------------------------- temporary / scheduled

def test_temporary_lifecycle():
    now = datetime.now()
    rv = rule(RuleType.TEMPORARY, start_at=now - timedelta(minutes=1),
              end_at=now + timedelta(hours=2))
    assert compute_state(rv, now) is RuleState.ACTIVE
    assert compute_state(rv, now + timedelta(hours=3)) is RuleState.EXPIRED


def test_scheduled_future():
    now = datetime.now()
    rv = rule(RuleType.SCHEDULED, start_at=now + timedelta(days=1),
              end_at=now + timedelta(days=2))
    assert compute_state(rv, now) is RuleState.SCHEDULED


def test_paused_and_disabled():
    rv = rule(RuleType.FOREVER, paused=True)
    assert compute_state(rv) is RuleState.PAUSED
    rv2 = rule(RuleType.FOREVER, enabled=False)
    assert compute_state(rv2) is RuleState.DISABLED


# -------------------------------------------------------- removal semantics

def test_remove_semantics_at_matcher_level():
    m = DomainMatcher()
    m.rebuild([rule(RuleType.FOREVER, id=1)], set(), set())
    assert m.match("api.example.com") is not None
    m.rebuild([], set(), set())   # rule removed
    assert m.match("api.example.com") is None
    assert m.match("example.com") is None


def test_category_survives_user_rule_removal():
    m = DomainMatcher()
    m.rebuild([rule(RuleType.FOREVER, id=1)], {"example.com"}, set())
    m.rebuild([], {"example.com"}, set())   # user rule removed, category remains
    assert m.match("www.example.com") is not None
