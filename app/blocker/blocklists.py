"""Adult and ad-network blocklist subscriptions."""
from __future__ import annotations
import gzip
import os
import urllib.request
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

from ..core.constants import DATA_DIR
from ..logging.logger import logger

ADULT_LISTS: Dict[str, dict] = {
    "adult-stevenblack": {
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
        "description": "StevenBlack porn-only hosts blocklist",
    },
    "adult-blocklistproject": {
        "url": "https://blocklistproject.github.io/Lists/alt-version/porn-nl.txt",
        "description": "BlocklistProject adult domains",
    },
    "adult-oisd-nsfw": {
        "url": "https://nsfw.oisd.nl/domainswild",
        "description": "OISD NSFW wildcard blocklist",
    },
    "ads-stevenblack": {
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "description": "StevenBlack unified ads, trackers, and adult ad networks",
    },
}

BUILTIN_ADULT_AD_NETWORKS = {
    "exoclick.com",
    "exosrv.com",
    "trafficjunky.net",
    "trafficjunky.com",
    "juicyads.com",
    "trafficfactory.biz",
    "plugrush.com",
    "adxpansion.com",
    "ero-advertising.com",
    "popads.net",
    "popcash.net",
    "propellerads.com",
    "adsterra.com",
    "hilltopads.net",
    "clickadu.com",
    "trafficstars.com",
    "tsyndicate.com",
    "crakrevenue.com",
}

# Open web proxies, anonymizers, and unfiltered adult-only search engines
# blocked when strict parental controls / bypass blocking is active.
BUILTIN_BYPASS_DOMAINS = {
    "croxyproxy.com",
    "croxyproxy.rocks",
    "croxyproxy.net",
    "blockaway.net",
    "proxyium.com",
    "proxysite.com",
    "kproxy.com",
    "hidester.com",
    "plainproxies.com",
    "4everproxy.com",
    "filterbypass.me",
    "zend2.com",
    "proxfree.com",
    "hidemyass-freeproxy.com",
    "whoer.net",
    "vpnbook.com",
    "hide.me",
    "nudevista.com",
    "pornmd.com",
    "findtubes.com",
    "fapdu.com",
    "booble.com",
}


def is_bypass_domain(domain: str) -> bool:
    """Return True if `domain` matches a known web-proxy / adult-search bypass domain."""
    if not domain:
        return False
    d = domain.strip().lower().rstrip(".")
    labels = d.split(".")
    return any(".".join(labels[i:]) in BUILTIN_BYPASS_DOMAINS for i in range(len(labels)))

_SKIP_NAMES = {
    "localhost",
    "localhost.localdomain",
    "local",
    "0.0.0.0",
    "127.0.0.1",
    "::1",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
}


def _lists_dir() -> Path:
    env = os.environ.get("PYBLOCKER_DATA")
    base = Path(env) if env else DATA_DIR
    return base / "lists"


def parse_list(text: str) -> List[str]:
    """Parse hosts, plain-domain, wildcard (`*.`), or adblock (`||domain^`) text."""
    seen = set()
    out: List[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("!") or line.startswith("@@"):
            continue
        parts = line.split()
        cand = parts[-1] if len(parts) > 1 else parts[0]
        cand = cand.strip().lower()
        if cand.startswith("||"):
            cand = cand[2:]
        if cand.startswith("*."):
            cand = cand[2:]
        if cand.endswith("^"):
            cand = cand[:-1]
        cand = cand.strip(".")
        if not cand or cand in _SKIP_NAMES or "." not in cand:
            continue
        if any(c in cand for c in ("/", "*", " ", "\t", "$")):
            continue
        if cand not in seen:
            seen.add(cand)
            out.append(cand)
    return out


def download(url: str, timeout: int = 60) -> str:
    """Download a text or gzip-encoded blocklist from `url`."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "PyBlocker/1.0",
            "Accept-Encoding": "gzip",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
        encoding = (resp.headers.get("Content-Encoding") or "").lower()
    if encoding == "gzip" or data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return data.decode("utf-8", errors="replace")


def update_lists(
    engine,
    names: Optional[Iterable[str]] = None,
    progress: Optional[Callable[[str, str], None]] = None,
) -> Dict[str, int]:
    """Download, cache, import, and enable adult & ad blocklist categories."""
    selected = list(names) if names is not None else list(ADULT_LISTS.keys())
    cache_dir = _lists_dir()
    cache_dir.mkdir(parents=True, exist_ok=True)

    results: Dict[str, int] = {}

    if names is None or "adult-ads" in selected:
        cid = engine.categories_repo.create(
            "adult-ads", "Built-in adult ad and popunder networks"
        )
        added = engine.categories_repo.add_domains(cid, sorted(BUILTIN_ADULT_AD_NETWORKS))
        engine.categories_repo.set_enabled(cid, True)
        results["adult-ads"] = added
        if progress:
            progress("adult-ads", f"imported {added} built-in domains")

    for name in selected:
        if name == "adult-ads":
            continue
        meta = ADULT_LISTS.get(name)
        if not meta:
            continue
        cache_file = cache_dir / f"{name}.txt"
        raw_text: Optional[str] = None
        try:
            if progress:
                progress(name, f"downloading {meta['url']}")
            raw_text = download(meta["url"])
            cache_file.write_text(raw_text, encoding="utf-8")
        except Exception as exc:
            logger.warning("blocklist %s download failed (%s)", name, exc)
            if cache_file.is_file():
                if progress:
                    progress(name, "using cached list (download failed)")
                raw_text = cache_file.read_text(encoding="utf-8", errors="replace")
            else:
                if progress:
                    progress(name, f"failed: {exc}")
                results[name] = 0
                continue

        domains = parse_list(raw_text)
        cid = engine.categories_repo.create(name, meta["description"])
        added = engine.categories_repo.add_domains(cid, domains)
        engine.categories_repo.set_enabled(cid, True)
        results[name] = added
        if progress:
            progress(name, f"parsed {len(domains):,} domains (+{added:,} new)")

    engine.reload()
    return results
