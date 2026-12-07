import socket
import pytest
from dnslib import DNSRecord, DNSQuestion, QTYPE

from app.blocker.engine import PyBlockerEngine
from app.core.config import PyBlockerConfig, DnsConfig, ListenConfig
from app.core.types import RuleType
from app.dns.server import DnsServer
from app.network.interfaces import primary_ip, local_ips


def test_primary_ip_detection():
    ip = primary_ip()
    assert ip is not None
    assert not ip.startswith("127.")
    assert "." in ip


def test_local_ips_excludes_loopback():
    ips = local_ips()
    assert ips
    assert all(not ip.startswith("127.") for ip in ips)


def test_dns_server_invalid_host_fallback():
    # Attempting to bind an unavailable IP should fall back to primary_ip or 0.0.0.0
    engine = PyBlockerEngine(PyBlockerConfig(dns=DnsConfig(listen=ListenConfig(host="10.224.226.226", port=5354))))
    server = DnsServer(engine, "10.224.226.226", 5354)
    try:
        assert server.bound_host != "10.224.226.226"
        assert server.bound_port == 5354
    finally:
        server.stop()
        engine.shutdown()


def test_server_serve_and_query_flow(tmp_path, monkeypatch):
    import app.blocker.engine as engine_mod
    monkeypatch.setenv("PYBLOCKER_DATA", str(tmp_path))
    monkeypatch.setattr(engine_mod, "DATA_DIR", tmp_path)
    monkeypatch.setattr(engine_mod, "DB_PATH", tmp_path / "blocklist.db")
    cfg = PyBlockerConfig(dns=DnsConfig(listen=ListenConfig(host="127.0.0.1", port=5355)))
    engine = PyBlockerEngine(cfg)
    try:
        engine.add_block("test-blocked-example.org", RuleType.FOREVER)
        engine.start_server()
        assert engine.is_running()

        # Query blocked domain via UDP
        q_blocked = DNSRecord(q=DNSQuestion("sub.test-blocked-example.org", QTYPE.A))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            s.sendto(q_blocked.pack(), ("127.0.0.1", 5355))
            data, _ = s.recvfrom(4096)
            resp = DNSRecord.parse(data)
            assert resp.header.rcode == 3  # NXDOMAIN

        # Query allowed domain via UDP
        q_allowed = DNSRecord(q=DNSQuestion("example.com", QTYPE.A))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3.0)
            s.sendto(q_allowed.pack(), ("127.0.0.1", 5355))
            data, _ = s.recvfrom(4096)
            resp = DNSRecord.parse(data)
            assert resp.header.rcode == 0  # NOERROR
            assert len(resp.rr) > 0

    finally:
        engine.shutdown()


def test_rule_deduplication(tmp_path, monkeypatch):
    import app.blocker.engine as engine_mod
    monkeypatch.setenv("PYBLOCKER_DATA", str(tmp_path))
    monkeypatch.setattr(engine_mod, "DATA_DIR", tmp_path)
    monkeypatch.setattr(engine_mod, "DB_PATH", tmp_path / "blocklist.db")
    engine = PyBlockerEngine()
    try:
        r1 = engine.add_block("dedup-test.com", RuleType.FOREVER)
        r2 = engine.add_block("dedup-test.com", RuleType.FOREVER)
        assert r1 == r2
    finally:
        engine.remove_block("dedup-test.com")
        engine.shutdown()


def test_wildcard_bind_fallback_includes_loopback(tmp_path, monkeypatch):
    import app.blocker.engine as engine_mod
    monkeypatch.setenv("PYBLOCKER_DATA", str(tmp_path))
    monkeypatch.setattr(engine_mod, "DATA_DIR", tmp_path)
    monkeypatch.setattr(engine_mod, "DB_PATH", tmp_path / "blocklist.db")
    # Occupy 127.0.0.2:5358 so binding 0.0.0.0:5358 fails with EADDRINUSE
    blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blocker.bind(("127.0.0.2", 5358))
    engine = PyBlockerEngine(PyBlockerConfig(dns=DnsConfig(listen=ListenConfig(host="0.0.0.0", port=5358))))
    srv = None
    try:
        srv = DnsServer(engine, "0.0.0.0", 5358)
        assert "127.0.0.1" in srv.bound_hosts
    finally:
        if srv is not None:
            srv.stop()
        blocker.close()
        engine.shutdown()


def test_concurrent_reload_no_pool_exhaustion_and_reuses_categories(tmp_path, monkeypatch):
    import threading
    from unittest.mock import patch
    import app.blocker.engine as engine_mod
    from app.core.types import Action

    monkeypatch.setenv("PYBLOCKER_DATA", str(tmp_path))
    monkeypatch.setattr(engine_mod, "DATA_DIR", tmp_path)
    monkeypatch.setattr(engine_mod, "DB_PATH", tmp_path / "blocklist.db")

    eng = PyBlockerEngine()
    try:
        cid = eng.categories_repo.create("adult-test", "test")
        eng.categories_repo.add_domains(cid, ["pornhub.com"])
        eng.categories_repo.set_enabled(cid, True)
        eng.reload()

        # Simulate a second CLI process adding a user rule
        eng.rules_repo.create_rule("barnesandnoble.com", RuleType.FOREVER)
        eng._rules_signature = None  # force change detection

        cat_calls = []
        orig_domains = eng.categories_repo.domains_for_enabled

        def spy_domains():
            cat_calls.append(1)
            return orig_domains()

        errors = []

        def worker():
            try:
                eng._reload_if_changed()
            except Exception as exc:
                errors.append(exc)

        with patch.object(eng.categories_repo, "domains_for_enabled", side_effect=spy_domains):
            threads = [threading.Thread(target=worker) for _ in range(25)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)

        assert not errors
        # Categories didn't change — should NOT have re-queried category table at all
        assert len(cat_calls) == 0
        assert eng.decide("www.barnesandnoble.com").action is Action.BLOCK
        assert eng.decide("pornhub.com").action is Action.BLOCK
    finally:
        eng.shutdown()
