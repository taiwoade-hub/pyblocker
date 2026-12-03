"""Known DNS-over-HTTPS / DNS-over-TLS endpoints (domains + well-known IPs)."""

FAMILY_FILTER_DOH = {
    "family.cloudflare-dns.com",
    "family.adguard-dns.com",
    "family-filter-dns.cleanbrowsing.org",
    "adult-filter-dns.cleanbrowsing.org",
}

KNOWN_DOH_DOMAINS = {
    # Cloudflare
    "cloudflare-dns.com", "1dot1dot1dot1.cloudflare-dns.com",
    "security.cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    # Google
    "dns.google",
    # Quad9
    "dns.quad9.net", "dns11.quad9.net", "dns10.quad9.net",
    # Cisco OpenDNS
    "doh.opendns.com",
    # AdGuard
    "dns.adguard.com", "unfiltered.adguard-dns.com",
    # Mullvad
    "doh.mullvad.net",
    # CleanBrowsing
    "doh.cleanbrowsing.org", "security-filter-dns.cleanbrowsing.org",
    # DNS.SB
    "dns.sb", "doh.dns.sb",
    # misc
    "dnsforge.de", "dns.digitale-gesellschaft.ch",
    "p2.freedns.controld.com", "dns.nextdns.io", "dns.comss.one",
}

# Well-known anycast resolver IPs (firewall-level enforcement targets).
KNOWN_DOH_IPS = [
    "1.1.1.1", "1.0.0.1",                 # Cloudflare
    "8.8.8.8", "8.8.4.4",                 # Google
    "9.9.9.9", "149.112.112.112",         # Quad9
    "208.67.222.222", "208.67.220.220",   # OpenDNS
    "94.140.14.14", "94.140.15.15",       # AdGuard
    "185.228.168.9", "185.228.169.9",      # CleanBrowsing
]

KNOWN_DOT_HOSTS = KNOWN_DOH_DOMAINS | {"one.one.one.one"}
