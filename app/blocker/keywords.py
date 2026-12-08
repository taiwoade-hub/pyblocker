"""Keyword heuristics for blocking newly registered or unknown adult domains."""
from __future__ import annotations
import re

ADULT_KEYWORDS = (
    "porn",
    "xxx",
    "xvideo",
    "xnxx",
    "xhamster",
    "pornhub",
    "redtube",
    "youporn",
    "tube8",
    "spankbang",
    "eporner",
    "youjizz",
    "tnaflix",
    "drtuber",
    "motherless",
    "hentai",
    "nhentai",
    "hanime",
    "rule34",
    "erotica",
    "literotica",
    "nsfw",
    "camgirl",
    "camsoda",
    "chaturbate",
    "stripchat",
    "livejasmin",
    "bongacams",
    "myfreecams",
    "onlyfans",
    "fansly",
    "manyvids",
    "brazzers",
    "bangbros",
    "naughtyamerica",
    "realitykings",
    "milf",
    "sexcam",
    "livesex",
    "sexchat",
    "sexvideo",
    "adultfriend",
    "hookup",
)

# Keywords safe for browser DNR hostname matching (avoids broad "sex" false positives)
EXTENSION_KEYWORDS = tuple(ADULT_KEYWORDS) + ("sex-video", "sex-cam", "freesex")

# Explicit keywords for browser search-query & social-path blocking (zero false positives)
SEARCH_QUERY_KEYWORDS = (
    "porn",
    "pornhub",
    "xvideos",
    "xnxx",
    "xhamster",
    "redtube",
    "youporn",
    "spankbang",
    "eporner",
    "youjizz",
    "hentai",
    "nhentai",
    "rule34",
    "nsfw",
    "chaturbate",
    "stripchat",
    "camsoda",
    "camgirl",
    "onlyfans",
    "fansly",
    "brazzers",
    "bangbros",
    "milf",
    "sexcam",
    "livesex",
    "sexvideo",
    "xxx",
    "gonewild",
    "erotica",
)

SEX_TOKEN_RE = re.compile(
    r"(^|[.\-0-9])(free|hot|live|real|my|best)?sex(y)?([.\-0-9]|cam|tube|chat|video|movie)"
)

KEYWORD_EXCEPTIONS = (
    "essex",
    "sussex",
    "middlesex",
    "wessex",
    "sextant",
    "analytics",
    "scunthorpe",
    "therapist",
    "unisex",
    "sexton",
    "sextet",
    "webhookup",
)


def is_adult_by_keyword(domain: str) -> bool:
    """Return True if `domain` strongly looks like an adult domain."""
    if not domain:
        return False
    d = domain.strip().lower().rstrip(".")
    if any(exc in d for exc in KEYWORD_EXCEPTIONS):
        # Still block explicit porn/xxx even if combined with an exception word
        return any(kw in d for kw in ("porn", "xxx", "xvideo", "xnxx", "xhamster"))
    for kw in ADULT_KEYWORDS:
        if kw in d:
            return True
    if SEX_TOKEN_RE.search(d):
        return True
    return False
