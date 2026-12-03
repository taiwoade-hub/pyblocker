"""SafeSearch enforcement via DNS CNAME rewriting."""
from __future__ import annotations
from typing import Dict, Optional

_GOOGLE_CCTLDS = (
    "com",
    "co.uk",
    "ca",
    "com.ng",
    "co.za",
    "de",
    "fr",
    "es",
    "it",
    "nl",
    "com.au",
    "co.in",
    "com.br",
    "ie",
    "com.gh",
    "co.ke",
)

SAFESEARCH_MAP: Dict[str, str] = {}

for _cc in _GOOGLE_CCTLDS:
    SAFESEARCH_MAP[f"google.{_cc}"] = "forcesafesearch.google.com"
    SAFESEARCH_MAP[f"www.google.{_cc}"] = "forcesafesearch.google.com"

SAFESEARCH_MAP.update({
    "bing.com": "strict.bing.com",
    "www.bing.com": "strict.bing.com",
    "youtube.com": "restrict.youtube.com",
    "www.youtube.com": "restrict.youtube.com",
    "m.youtube.com": "restrict.youtube.com",
    "youtubei.googleapis.com": "restrict.youtube.com",
    "youtube.googleapis.com": "restrict.youtube.com",
    "www.youtube-nocookie.com": "restrict.youtube.com",
    "duckduckgo.com": "safe.duckduckgo.com",
    "www.duckduckgo.com": "safe.duckduckgo.com",
})


def safesearch_target(domain: str) -> Optional[str]:
    """Return the SafeSearch CNAME target for exact search/video hostnames."""
    if not domain:
        return None
    return SAFESEARCH_MAP.get(domain.strip().lower().rstrip("."))
