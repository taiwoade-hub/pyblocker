from dnslib import QTYPE, DNSRecord

from app.dns.protocol import normalize_domain
from app.dns.responses import blocked_reply


def _q(name="www.example.com"):
    return DNSRecord.question(name, "A")


def test_blocked_response_nxdomain():
    reply = blocked_reply(_q(), "nxdomain", "0.0.0.0", "::")
    assert reply.header.rcode == 3


def test_blocked_response_sinkhole():
    reply = blocked_reply(_q(), "sinkhole", "192.0.2.1", "::")
    assert reply.header.rcode == 0
    assert str(reply.rr[0].rdata) == "192.0.2.1"


def test_query_name_normalizes():
    assert normalize_domain(
        str(DNSRecord.question("WWW.Example.COM.").q.qname)) == "www.example.com"
