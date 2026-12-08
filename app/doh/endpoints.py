"""Known DNS-over-HTTPS / DNS-over-TLS endpoints and browser anti-bypass canaries."""

FAMILY_FILTER_DOH = {
    "family.cloudflare-dns.com",
    "family.adguard-dns.com",
    "family-filter-dns.cleanbrowsing.org",
    "adult-filter-dns.cleanbrowsing.org",
    "family.dns.mullvad.net",
    "adult.dns.mullvad.net",
    "doh.familyshield.opendns.com",
}

# Official browser/OS canary domains: returning NXDOMAIN instructs browsers
# (in BOTH normal and Incognito/Private mode) to disable DoH / Private Relay
# and obey the local PyBlocker DNS firewall.
BROWSER_BYPASS_CANARIES = {
    "use-application-dns.net",   # Mozilla Firefox & Gecko forks (all platforms)
    "mask.icloud.com",           # Apple Safari iCloud Private Relay
    "mask-h2.icloud.com",        # Apple Safari iCloud Private Relay HTTP/2
    "_dns.resolver.arpa",        # RFC 9462 DDR (Chrome/Edge/Brave/Safari/OS auto-DoH)
}

KNOWN_DOH_DOMAINS = BROWSER_BYPASS_CANARIES | {
    # Cloudflare
    "cloudflare-dns.com", "1dot1dot1dot1.cloudflare-dns.com",
    "security.cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    # Google
    "dns.google", "dns.google.com",
    # Quad9
    "dns.quad9.net", "dns11.quad9.net", "dns10.quad9.net", "dns9.quad9.net",
    # Cisco OpenDNS
    "doh.opendns.com",
    # AdGuard
    "dns.adguard.com", "dns.adguard-dns.com", "unfiltered.adguard-dns.com",
    # Mullvad
    "doh.mullvad.net", "dns.mullvad.net", "adblock.dns.mullvad.net",
    # CleanBrowsing
    "doh.cleanbrowsing.org", "security-filter-dns.cleanbrowsing.org",
    # Apple / Opera / Browser built-in DoH
    "doh.dns.apple.com", "opera-dns.com", "sec-dns.opera.com",
    # DNS.SB / NextDNS / ControlD / Public DoH
    "dns.sb", "doh.dns.sb",
    "dnsforge.de", "dns.digitale-gesellschaft.ch",
    "p2.freedns.controld.com", "freedns.controld.com",
    "dns.nextdns.io", "dns.comss.one",
    "doh.applied-privacy.net", "doh.libredns.gr",
    "odvr.nic.cz", "doh.pub", "dns.alidns.com",
    "wikimedia-dns.org", "doh.xfinity.com", "dns.twnic.tw",
}

# Well-known anycast resolver IPs (firewall-level enforcement targets).
KNOWN_DOH_IPS = [
    "1.1.1.1", "1.0.0.1",                 # Cloudflare
    "8.8.8.8", "8.8.4.4",                 # Google
    "9.9.9.9", "149.112.112.112",         # Quad9
    "208.67.222.222", "208.67.220.220",   # OpenDNS
    "94.140.14.14", "94.140.15.15",       # AdGuard
    "185.228.168.9", "185.228.169.9",     # CleanBrowsing
]

KNOWN_DOT_HOSTS = KNOWN_DOH_DOMAINS | {"one.one.one.one"}
