from datetime import time, timedelta

import pytest

from app.core.exceptions import InvalidDomainError
from app.dns.protocol import normalize_domain, parse_duration, parse_hhmm, parse_md


def test_normalization_forms():
    assert normalize_domain("HTTPS://WWW.Example.COM/") == "example.com"
    assert normalize_domain("WWW.EXAMPLE.COM.") == "www.example.com"
    assert normalize_domain("example.com:8080") == "example.com"
    assert normalize_domain("  Example.COM  ") == "example.com"
    assert normalize_domain("user@sub.example.com") == "sub.example.com"
    assert normalize_domain("https://example.com/path?x=1#frag") == "example.com"


@pytest.mark.parametrize("bad", ["", "ex ample.com", "-bad.com", "bad-.com",
                                 "a" * 64 + ".com", ".", "com..com"])
def test_invalid_domains(bad):
    with pytest.raises(InvalidDomainError):
        normalize_domain(bad)


def test_duration():
    assert parse_duration("90m") == timedelta(minutes=90)
    assert parse_duration("2h") == timedelta(hours=2)
    assert parse_duration("1d") == timedelta(days=1)
    assert parse_duration("45") == timedelta(minutes=45)


def test_hhmm_and_md():
    assert parse_hhmm("20:00") == time(20, 0)
    assert parse_md("01-31") == (1, 31)
