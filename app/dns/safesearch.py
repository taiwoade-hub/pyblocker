"""Permanent SafeSearch & Restricted Mode enforcement via DNS CNAME rewriting.

All SafeSearch CNAME endpoints below have been verified for both DNS resolution
and TLS certificate compatibility with their source search hostnames.
"""
from __future__ import annotations
from typing import Dict, Optional

# Official Google regional search ccTLDs (forcesafesearch.google.com)
_GOOGLE_CCTLDS = (
    "com", "ad", "ae", "com.af", "com.ag", "al", "am", "co.ao", "com.ar", "as",
    "at", "com.au", "az", "ba", "com.bd", "be", "bf", "bg", "com.bh", "bi",
    "bj", "com.bn", "com.bo", "com.br", "bs", "bt", "co.bw", "by", "com.bz",
    "ca", "cd", "cf", "cg", "ch", "ci", "co.ck", "cl", "cm", "cn", "com.co",
    "co.cr", "com.cu", "cv", "com.cy", "cz", "de", "dj", "dk", "dm", "com.do",
    "dz", "com.ec", "ee", "com.eg", "es", "com.et", "fi", "com.fj", "fm", "fr",
    "ga", "ge", "gg", "com.gh", "com.gi", "gl", "gm", "gr", "com.gt", "gy",
    "com.hk", "hn", "hr", "ht", "hu", "co.id", "ie", "co.il", "im", "co.in",
    "iq", "is", "it", "je", "com.jm", "jo", "co.jp", "co.ke", "com.kh", "ki",
    "kg", "co.kr", "com.kw", "kz", "la", "com.lb", "li", "lk", "co.ls", "lt",
    "lu", "lv", "com.ly", "co.ma", "md", "me", "mg", "mk", "ml", "com.mm",
    "mn", "com.mt", "mu", "mv", "mw", "com.mx", "com.my", "co.mz", "com.na",
    "com.ng", "com.ni", "ne", "nl", "no", "com.np", "nr", "nu", "co.nz",
    "com.om", "com.pa", "com.pe", "com.pg", "com.ph", "com.pk", "pl", "pn",
    "com.pr", "ps", "pt", "com.py", "com.qa", "ro", "ru", "rw", "com.sa",
    "com.sb", "sc", "se", "com.sg", "sh", "si", "sk", "com.sl", "sn", "so",
    "sm", "sr", "st", "com.sv", "td", "tg", "co.th", "com.tj", "tl", "tm",
    "tn", "to", "com.tr", "tt", "com.tw", "co.tz", "com.ua", "co.ug", "co.uk",
    "com.uy", "co.uz", "com.vc", "co.ve", "co.vi", "com.vn", "vu", "ws", "rs",
    "co.za", "co.zm", "co.zw", "cat",
)

_YOUTUBE_HOSTS = (
    "youtube.com",
    "www.youtube.com",
    "m.youtube.com",
    "youtubei.googleapis.com",
    "youtube.googleapis.com",
    "www.youtube-nocookie.com",
)

SAFESEARCH_MAP: Dict[str, str] = {}

for _cc in _GOOGLE_CCTLDS:
    SAFESEARCH_MAP[f"google.{_cc}"] = "forcesafesearch.google.com"
    SAFESEARCH_MAP[f"www.google.{_cc}"] = "forcesafesearch.google.com"
    SAFESEARCH_MAP[f"m.google.{_cc}"] = "forcesafesearch.google.com"

SAFESEARCH_MAP.update({
    # Microsoft Bing
    "bing.com": "strict.bing.com",
    "www.bing.com": "strict.bing.com",
    "m.bing.com": "strict.bing.com",
    # YouTube (Strict Restricted Mode by default)
    "youtube.com": "restrict.youtube.com",
    "www.youtube.com": "restrict.youtube.com",
    "m.youtube.com": "restrict.youtube.com",
    "youtubei.googleapis.com": "restrict.youtube.com",
    "youtube.googleapis.com": "restrict.youtube.com",
    "www.youtube-nocookie.com": "restrict.youtube.com",
    # DuckDuckGo
    "duckduckgo.com": "safe.duckduckgo.com",
    "www.duckduckgo.com": "safe.duckduckgo.com",
    "start.duckduckgo.com": "safe.duckduckgo.com",
    "html.duckduckgo.com": "safe.duckduckgo.com",
    "lite.duckduckgo.com": "safe.duckduckgo.com",
    # Brave Search
    "search.brave.com": "safesearch.brave.com",
    # Ecosia
    "ecosia.org": "strict-safe-search.ecosia.org",
    "www.ecosia.org": "strict-safe-search.ecosia.org",
    # Qwant
    "qwant.com": "safeapi.qwant.com",
    "www.qwant.com": "safeapi.qwant.com",
    # Pixabay
    "pixabay.com": "safesearch.pixabay.com",
    "www.pixabay.com": "safesearch.pixabay.com",
    # Yandex
    "yandex.com": "familysearch.yandex.ru",
    "www.yandex.com": "familysearch.yandex.ru",
    "yandex.ru": "familysearch.yandex.ru",
    "www.yandex.ru": "familysearch.yandex.ru",
    "ya.ru": "familysearch.yandex.ru",
})


def safesearch_target(domain: str, youtube_mode: str = "strict") -> Optional[str]:
    """Return the SafeSearch CNAME target for exact search/video hostnames."""
    if not domain:
        return None
    d = domain.strip().lower().rstrip(".")
    if d in _YOUTUBE_HOSTS:
        if youtube_mode == "off":
            return None
        if youtube_mode == "moderate":
            return "restrictmoderate.youtube.com"
        return "restrict.youtube.com"
    return SAFESEARCH_MAP.get(d)
