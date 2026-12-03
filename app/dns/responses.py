"""DNS response construction (blocked / sinkhole / servfail / cached rewrite)."""
from __future__ import annotations
from dnslib import A, AAAA, DNSRecord, QTYPE, RCODE, RR


def blocked_reply(request: DNSRecord, mode: str,
                  sink_ipv4: str, sink_ipv6: str) -> DNSRecord:
    """Build the response for a blocked query (nxdomain or sinkhole)."""
    reply = request.reply()
    qtype = request.q.qtype
    if mode == "sinkhole":
        if qtype == QTYPE.A:
            reply.add_answer(RR(request.q.qname, QTYPE.A, ttl=30, rdata=A(sink_ipv4)))
        elif qtype == QTYPE.AAAA:
            reply.add_answer(RR(request.q.qname, QTYPE.AAAA, ttl=30,
                                rdata=AAAA(sink_ipv6)))
        else:
            reply.header.rcode = RCODE.NXDOMAIN
    else:
        reply.header.rcode = RCODE.NXDOMAIN
    return reply


def servfail_reply(request: DNSRecord) -> DNSRecord:
    reply = request.reply()
    reply.header.rcode = RCODE.SERVFAIL
    return reply


def rewrite_id(response_bytes: bytes, request_id: int) -> bytes:
    """Splice the original transaction ID into a cached response (bytes 0-1)."""
    return request_id.to_bytes(2, "big") + response_bytes[2:]


def extract_ttl(data: bytes) -> int:
    try:
        rec = DNSRecord.parse(data)
        ttls = [rr.ttl for rr in list(rec.rr) + list(rec.auth) if rr.ttl]
        return min(ttls) if ttls else 300
    except Exception:
        return 300
