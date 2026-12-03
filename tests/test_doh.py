from app.doh.detector import is_doh_endpoint, is_doh_ip
from app.dot.detector import is_dot_provider


def test_doh_detection():
    assert is_doh_endpoint("cloudflare-dns.com")
    assert is_doh_endpoint("www.dns.google")        # subdomain of a DoH endpoint
    assert not is_doh_endpoint("example.com")
    assert not is_doh_endpoint("notcloudflare-dns.com")
    assert not is_doh_endpoint("cloudflare-dns.com.evil.com")


def test_doh_ips():
    assert is_doh_ip("1.1.1.1")
    assert not is_doh_ip("192.168.1.5")


def test_dot_detection():
    assert is_dot_provider("dns.quad9.net")
    assert not is_dot_provider("example.com")
