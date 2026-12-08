"""DNS protocol helpers: domain normalization, validation, schedule parsing."""
from __future__ import annotations
import re
from datetime import datetime, time, timedelta
from urllib.parse import urlsplit

from ..core.exceptions import InvalidDomainError

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_MAX_LEN = 253

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
          16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 64: "SVCB", 65: "HTTPS", 255: "ANY"}


def qtype_name(qtype: int) -> str:
    return QTYPES.get(int(qtype), f"TYPE{int(qtype)}")


def normalize_domain(raw) -> str:
    """
    Normalize any user/DNS input into a canonical lowercase domain.

    "HTTPS://WWW.Example.COM/" -> "example.com"
    "WWW.EXAMPLE.COM."         -> "www.example.com"
    "example.com:8080"         -> "example.com"
    Raises InvalidDomainError for malformed input.
    """
    if raw is None:
        raise InvalidDomainError("empty domain")
    s = str(raw).strip().lower()
    if not s:
        raise InvalidDomainError("empty domain")
    from_url = "://" in s
    if from_url:
        parts = urlsplit(s)
        s = parts.netloc or parts.path
    s = s.split("/")[0].split("?")[0].split("#")[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    m = re.search(r":(\d+)$", s)
    if m:
        s = s[: m.start()]
    s = s.strip(".")
    if not s:
        raise InvalidDomainError("empty domain")
    if from_url and s.startswith("www."):
        s = s[4:]

    labels = []
    for label in s.split("."):
        if not label:
            raise InvalidDomainError(f"empty label in {raw!r}")
        if not label.isascii():
            try:
                label = label.encode("idna").decode("ascii")
            except Exception:
                raise InvalidDomainError(f"invalid IDN label {label!r}")
        if not _LABEL.match(label):
            raise InvalidDomainError(f"invalid label {label!r}")
        labels.append(label)

    s = ".".join(labels)
    if len(s) > _MAX_LEN:
        raise InvalidDomainError("domain exceeds 253 characters")
    return s


def is_valid_domain(raw) -> bool:
    try:
        normalize_domain(raw)
        return True
    except InvalidDomainError:
        return False


def parse_duration(text: str) -> timedelta:
    """'90m', '2h', '30s', '1d' (bare number = minutes)."""
    s = str(text).strip().lower()
    m = re.fullmatch(r"(\d+)\s*(s|sec|secs|seconds|m|min|mins|minutes|h|hr|hrs|hours|d|day|days)?", s)
    if not m:
        raise ValueError(f"invalid duration {text!r}")
    n, unit = int(m.group(1)), m.group(2) or "m"
    mult = {"s": 1, "sec": 1, "secs": 1, "seconds": 1, "m": 60, "min": 60, "mins": 60,
            "minutes": 60, "h": 3600, "hr": 3600, "hrs": 3600, "hours": 3600,
            "d": 86400, "day": 86400, "days": 86400}[unit]
    return timedelta(seconds=n * mult)


def parse_hhmm(text: str) -> time:
    s = str(text).strip()
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", s)
    if not m:
        raise ValueError(f"invalid time {text!r} (expected HH:MM)")
    hh, mm = int(m.group(1)), int(m.group(2))
    if hh > 23 or mm > 59:
        raise ValueError(f"invalid time {text!r}")
    return time(hh, mm)


def parse_dt(text: str) -> datetime:
    s = str(text).strip()
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    raise ValueError(f"invalid datetime {text!r} (expected YYYY-MM-DD HH:MM)")


def parse_md(text: str) -> tuple:
    s = str(text).strip()
    m = re.fullmatch(r"(\d{1,2})-(\d{1,2})", s)
    if not m:
        raise ValueError(f"invalid month-day {text!r} (expected MM-DD)")
    mo, d = int(m.group(1)), int(m.group(2))
    if not (1 <= mo <= 12 and 1 <= d <= 31):
        raise ValueError(f"invalid month-day {text!r}")
    return mo, d
