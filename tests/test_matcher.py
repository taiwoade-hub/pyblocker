import pytest

from app.blocker.matcher import DomainMatcher
from app.blocker.rules import RuleView
from app.core.types import RuleType


def rule(domain, rt=RuleType.FOREVER, **kw):
    return RuleView(id=kw.get("id", 1), domain=domain,
                    domain_id=kw.get("domain_id", 1),
                    scope=kw.get("scope", "global"),
                    client_id=kw.get("client_id"), rule_type=rt,
                    enabled=kw.get("enabled", True),
                    paused=kw.get("paused", False),
                    start_at=kw.get("start_at"), end_at=kw.get("end_at"),
                    recurrence=kw.get("recurrence"))


@pytest.fixture
def matcher():
    m = DomainMatcher()
    m.rebuild([rule("example.com", id=7)], set(), set())
    return m


@pytest.mark.parametrize("domain", [
    "example.com", "www.example.com", "api.example.com", "login.example.com",
    "foo.bar.example.com", "a.b.c.d.example.com",
])
def test_tree_blocked(matcher, domain):
    m = matcher.match(domain)
    assert m is not None and m.domain == "example.com"


@pytest.mark.parametrize("domain", [
    "notexample.com", "example.com.evil.com", "myexample.com", "evil-example.com",
    "example.corp",
])
def test_lookalikes_allowed(matcher, domain):
    assert matcher.match(domain) is None


def test_category_domains_block_tree():
    m = DomainMatcher()
    m.rebuild([], {"ads.example.net"}, set())
    assert m.match("tracker.ads.example.net") is not None
    assert m.match("ads.example.net.evil.com") is None


def test_client_scope_isolation():
    m = DomainMatcher()
    m.rebuild([rule("social.com", id=9, scope="client", client_id=3)], set(), set())
    assert m.match("www.social.com", client_id=3) is not None
    assert m.match("www.social.com", client_id=4) is None
    assert m.match("www.social.com") is None
