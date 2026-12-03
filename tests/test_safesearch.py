from dnslib import A, DNSRecord, QTYPE, RR

import app.blocker.engine as engine_mod
from app.blocker.engine import PyBlockerEngine
from app.core.config import FamilyConfig, PyBlockerConfig
from app.core.types import Action
from app.dns.safesearch import safesearch_target
from app.doh.detector import is_doh_endpoint


def _isolated_engine(tmp_path, monkeypatch, **family_kw):
    monkeypatch.setenv("PYBLOCKER_DATA", str(tmp_path))
    monkeypatch.setattr(engine_mod, "DATA_DIR", tmp_path)
    monkeypatch.setattr(engine_mod, "DB_PATH", tmp_path / "blocklist.db")
    cfg = PyBlockerConfig(family=FamilyConfig(**family_kw))
    return PyBlockerEngine(cfg)


def test_safesearch_target_mapping():
    assert safesearch_target("www.google.com") == "forcesafesearch.google.com"
    assert safesearch_target("google.co.uk") == "forcesafesearch.google.com"
    assert safesearch_target("www.youtube.com") == "restrict.youtube.com"
    assert safesearch_target("www.bing.com") == "strict.bing.com"
    assert safesearch_target("duckduckgo.com") == "safe.duckduckgo.com"
    assert safesearch_target("mail.google.com") is None


def test_family_doh_endpoints_exempted():
    assert not is_doh_endpoint("family.cloudflare-dns.com")
    assert not is_doh_endpoint("family.adguard-dns.com")
    assert not is_doh_endpoint("family-filter-dns.cleanbrowsing.org")
    assert not is_doh_endpoint("adult-filter-dns.cleanbrowsing.org")
    # Unfiltered DoH still blocked
    assert is_doh_endpoint("cloudflare-dns.com")


def test_safesearch_process_packet_cname(tmp_path, monkeypatch):
    eng = _isolated_engine(tmp_path, monkeypatch, safesearch=True)
    try:
        def fake_resolve(raw_query, use_tcp=False):
            up_q = DNSRecord.parse(raw_query)
            assert str(up_q.q.qname).rstrip(".").lower() == "forcesafesearch.google.com"
            reply = up_q.reply()
            reply.add_answer(RR(up_q.q.qname, QTYPE.A, ttl=120, rdata=A("216.239.38.120")))
            return reply.pack()

        monkeypatch.setattr(eng.upstream, "resolve", fake_resolve)
        query = DNSRecord.question("www.google.com", "A").pack()
        raw_resp = eng.process_packet(query, "192.168.1.50")
        assert raw_resp is not None
        resp = DNSRecord.parse(raw_resp)
        qtypes = [rr.rtype for rr in resp.rr]
        assert QTYPE.CNAME in qtypes
        assert QTYPE.A in qtypes
        cnames = [str(rr.rdata).rstrip(".") for rr in resp.rr if rr.rtype == QTYPE.CNAME]
        assert cnames == ["forcesafesearch.google.com"]
    finally:
        eng.shutdown()


def test_allowlist_overrides_keyword_filter(tmp_path, monkeypatch):
    eng = _isolated_engine(
        tmp_path,
        monkeypatch,
        keyword_filter=True,
        allowlist=["custom-porn-research.org"],
    )
    try:
        assert eng.decide("custom-porn-research.org").action is Action.ALLOW
        assert eng.decide("random-porn-site.com").action is Action.BLOCK
    finally:
        eng.shutdown()
