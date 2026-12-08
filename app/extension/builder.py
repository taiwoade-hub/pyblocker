"""Generate Manifest V3 declarativeNetRequest rulesets for the Family Shield extension."""
from __future__ import annotations
import json
import os
import re
import shutil
import struct
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..blocker.blocklists import (
    BUILTIN_ADULT_AD_NETWORKS,
    BUILTIN_BYPASS_DOMAINS,
    parse_list,
)
from ..blocker.keywords import EXTENSION_KEYWORDS, SEARCH_QUERY_KEYWORDS
from ..core.constants import DATA_DIR
from ..storage.models import Category, Domain

DEFAULT_EXTENSION_DIR = Path(__file__).resolve().parents[2] / "extension"
MAX_REQUEST_DOMAINS = 5000
MAX_DOMAINS_PER_FILE = 50_000
DEFAULT_MAX_DOMAINS = 300_000

_ASCII_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")

_SUB_RESOURCE_TYPES = [
    "sub_frame",
    "image",
    "media",
    "script",
    "xmlhttprequest",
    "stylesheet",
    "font",
    "object",
    "ping",
    "websocket",
    "other",
]


def _lists_dir() -> Path:
    env = os.environ.get("PYBLOCKER_DATA")
    base = Path(env) if env else DATA_DIR
    return base / "lists"


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", crc)


def _shield_half_width(ny: float) -> float:
    """Normalized half-width [0..1] of a heraldic shield at vertical position ny in [0..1]."""
    if ny < 0.08 or ny > 0.94:
        return -1.0
    if ny < 0.22:
        # Gentle peaked crown at top of shield
        t = (ny - 0.08) / 0.14
        return 0.40 * (0.25 + 0.75 * (t ** 0.55))
    if ny <= 0.54:
        return 0.40
    # Smooth curved taper to bottom point
    t = (ny - 0.54) / 0.40
    return 0.40 * max(0.0, 1.0 - (t ** 1.65))


def _sample_shield_pixel(nx: float, ny: float) -> Tuple[int, int, int, int]:
    """Return flat solid RGBA for a clean white shield with crisp #111827 outline & cross."""
    dx = abs(nx - 0.5)
    hw = _shield_half_width(ny)
    if hw <= 0.0 or dx > hw:
        return (0, 0, 0, 0)

    # Crisp dark outline around the pure white shield
    border_w = 0.052
    hw_up = _shield_half_width(ny - border_w * 0.9)
    hw_dn = _shield_half_width(ny + border_w * 0.9)
    in_rim = (dx >= hw - border_w) or (hw_up <= 0.0) or (hw_dn <= 0.0) or (dx > hw_dn)
    if in_rim:
        return (17, 24, 39, 255)

    # Crisp #111827 cross inside pure white shield
    v_arm = (dx <= 0.052) and (0.25 <= ny <= 0.71)
    h_arm = (dx <= 0.175) and (0.375 <= ny <= 0.475)
    if v_arm or h_arm:
        return (17, 24, 39, 255)

    return (255, 255, 255, 255)


def generate_icon_png(size: int, rgb: Tuple[int, int, int] = (17, 24, 39)) -> bytes:
    """Render a clean flat anti-aliased shield-with-cross RGBA PNG (no gradients)."""
    del rgb  # preserved in signature for backwards compatibility
    rows = []
    sub_offsets = (0.25, 0.75)
    inv_s = 1.0 / float(size)
    for y in range(size):
        row = bytearray([0])  # filter type 0
        for x in range(size):
            ar = ag = ab = aa = 0
            for sy in sub_offsets:
                ny = (y + sy) * inv_s
                for sx in sub_offsets:
                    nx = (x + sx) * inv_s
                    r, g, b, a = _sample_shield_pixel(nx, ny)
                    ar += r * a
                    ag += g * a
                    ab += b * a
                    aa += a
            if aa == 0:
                row.extend((0, 0, 0, 0))
            else:
                row.extend((
                    int(ar // aa),
                    int(ag // aa),
                    int(ab // aa),
                    int(aa // 4),
                ))
        rows.append(bytes(row))
    raw = b"".join(rows)
    ihdr = struct.pack("!IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw, 9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def reduce_suffixes(domains: Iterable[str]) -> List[str]:
    """Deduplicate, drop non-ASCII/invalid names, and drop subdomains covered by a parent."""
    valid: Set[str] = set()
    for raw in domains:
        d = str(raw).strip().lower().rstrip(".")
        if len(d) <= 253 and _ASCII_DOMAIN_RE.match(d):
            valid.add(d)

    ordered = sorted(valid, key=lambda s: (s.count("."), s))
    kept: List[str] = []
    kept_set: Set[str] = set()
    for d in ordered:
        labels = d.split(".")
        covered = False
        for i in range(1, len(labels)):
            if ".".join(labels[i:]) in kept_set:
                covered = True
                break
        if not covered:
            kept_set.add(d)
            kept.append(d)
    return kept


def _collect_adult_domains(engine, max_domains: int) -> List[str]:
    """Collect enabled adult* domains from DB (with list cache fallback)."""
    by_cat: Dict[str, List[str]] = {}
    if engine is not None:
        with engine.db.session() as s:
            rows = (
                s.query(Category.name, Domain.domain)
                .join(Domain, Domain.category_id == Category.id)
                .filter(Category.enabled == True)  # noqa: E712
                .all()
            )
            for cname, dom in rows:
                if str(cname).lower().startswith("adult"):
                    by_cat.setdefault(str(cname), []).append(dom)

    if not by_cat:
        lists_dir = _lists_dir()
        if lists_dir.is_dir():
            for p in sorted(lists_dir.glob("adult*.txt")):
                by_cat[p.stem] = parse_list(p.read_text(encoding="utf-8", errors="replace"))
        if by_cat:
            by_cat.setdefault("adult-ads", sorted(BUILTIN_ADULT_AD_NETWORKS))

    # Prioritize core adult lists, adult ad networks, and bypass proxies before massive OISD list
    priority_order = ["adult-ads", "adult-stevenblack", "adult-blocklistproject"]
    core: List[str] = sorted(BUILTIN_BYPASS_DOMAINS)
    oisd: List[str] = []
    others: List[str] = []

    for name in priority_order:
        if name in by_cat:
            core.extend(by_cat[name])
    for name, doms in sorted(by_cat.items()):
        if name in priority_order:
            continue
        if "oisd" in name.lower():
            oisd.extend(doms)
        else:
            others.extend(doms)

    kept = reduce_suffixes(core + others)
    if oisd and len(kept) < max_domains:
        with_oisd = reduce_suffixes(kept + oisd)
        if len(with_oisd) <= max_domains:
            kept = with_oisd

    if len(kept) > max_domains:
        kept = kept[:max_domains]
    return kept


def build_safesearch_rules() -> List[dict]:
    """Return DNR permanent SafeSearch & Restricted Mode rules for all major engines."""
    return [
        {
            "id": 1,
            "priority": 2,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "addOrReplaceParams": [
                                {"key": "safe", "value": "active"},
                                {"key": "ssui", "value": "on"},
                            ]
                        }
                    }
                },
            },
            "condition": {
                "regexFilter": r"^https?://(www\.|m\.)?google\.[a-z.]+/(search|imghp|imgres|videohp)",
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 2,
            "priority": 2,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "addOrReplaceParams": [{"key": "adlt", "value": "strict"}]
                        }
                    }
                },
            },
            "condition": {
                "urlFilter": "||bing.com/search",
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 3,
            "priority": 2,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "addOrReplaceParams": [{"key": "adlt", "value": "strict"}]
                        }
                    }
                },
            },
            "condition": {
                "regexFilter": r"^https?://(www\.|m\.)?bing\.com/(images|videos)/search",
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 4,
            "priority": 2,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "addOrReplaceParams": [{"key": "kp", "value": "1"}]
                        }
                    }
                },
            },
            "condition": {
                "urlFilter": "||duckduckgo.com/",
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 5,
            "priority": 2,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "addOrReplaceParams": [{"key": "vm", "value": "r"}]
                        }
                    }
                },
            },
            "condition": {
                "urlFilter": "||search.yahoo.com/search",
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 6,
            "priority": 2,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "addOrReplaceParams": [{"key": "safesearch", "value": "strict"}]
                        }
                    }
                },
            },
            "condition": {
                "regexFilter": r"^https?://search\.brave\.com/(search|images|videos)",
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 7,
            "priority": 2,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "addOrReplaceParams": [{"key": "safesearch", "value": "2"}]
                        }
                    }
                },
            },
            "condition": {
                "regexFilter": r"^https?://(www\.)?ecosia\.org/(search|images|videos)",
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 8,
            "priority": 2,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "addOrReplaceParams": [{"key": "s", "value": "2"}]
                        }
                    }
                },
            },
            "condition": {
                "urlFilter": "||qwant.com/",
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 9,
            "priority": 2,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "addOrReplaceParams": [{"key": "ff", "value": "1"}]
                        }
                    }
                },
            },
            "condition": {
                "regexFilter": r"^https?://(www\.)?startpage\.com/(do|sp)/search",
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 10,
            "priority": 2,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "addOrReplaceParams": [{"key": "family", "value": "yes"}]
                        }
                    }
                },
            },
            "condition": {
                "regexFilter": r"^https?://(www\.)?yandex\.(com|ru)/search",
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 11,
            "priority": 2,
            "action": {
                "type": "modifyHeaders",
                "requestHeaders": [
                    {
                        "header": "YouTube-Restrict",
                        "operation": "set",
                        "value": "Strict",
                    }
                ],
            },
            "condition": {
                "requestDomains": [
                    "youtube.com",
                    "youtubei.googleapis.com",
                    "youtube-nocookie.com",
                ],
                "resourceTypes": [
                    "main_frame",
                    "sub_frame",
                    "xmlhttprequest",
                    "script",
                    "media",
                    "other",
                ],
            },
        },
        {
            "id": 12,
            "priority": 2,
            "action": {
                "type": "modifyHeaders",
                "requestHeaders": [
                    {
                        "header": "Prefer",
                        "operation": "set",
                        "value": "safe",
                    }
                ],
            },
            "condition": {
                "requestDomains": [
                    "google.com",
                    "bing.com",
                    "duckduckgo.com",
                    "search.brave.com",
                    "ecosia.org",
                    "qwant.com",
                    "startpage.com",
                    "search.yahoo.com",
                    "yandex.com",
                    "yandex.ru",
                ],
                "resourceTypes": ["main_frame", "sub_frame", "xmlhttprequest"],
            },
        },
        # Block SafeSearch toggle / preference pages so SafeSearch cannot be switched OFF
        {
            "id": 13,
            "priority": 3,
            "action": {
                "type": "redirect",
                "redirect": {"extensionPath": "/blocked.html"},
            },
            "condition": {
                "regexFilter": r"^https?://(www\.|m\.)?google\.[a-z.]+/(safesearch|preferences)",
                "isUrlFilterCaseSensitive": False,
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 14,
            "priority": 3,
            "action": {
                "type": "redirect",
                "redirect": {"extensionPath": "/blocked.html"},
            },
            "condition": {
                "urlFilter": "||bing.com/account/general",
                "isUrlFilterCaseSensitive": False,
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 15,
            "priority": 3,
            "action": {
                "type": "redirect",
                "redirect": {"extensionPath": "/blocked.html"},
            },
            "condition": {
                "urlFilter": "||duckduckgo.com/settings",
                "isUrlFilterCaseSensitive": False,
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 16,
            "priority": 3,
            "action": {
                "type": "redirect",
                "redirect": {"extensionPath": "/blocked.html"},
            },
            "condition": {
                "urlFilter": "||search.brave.com/settings",
                "isUrlFilterCaseSensitive": False,
                "resourceTypes": ["main_frame"],
            },
        },
    ]


def build_search_keyword_rules(keywords: Sequence[str] = SEARCH_QUERY_KEYWORDS) -> List[dict]:
    """Return DNR rules blocking explicit adult search queries & social NSFW paths."""
    joined = "|".join(re.escape(kw) for kw in keywords)
    query_regex = rf"^https?://[^/]+/[^?]*\?[^#]*({joined})"
    path_regex = rf"^https?://[^/]+/(r|tag|tags|hashtag|explore|search)/[^?#]*({joined})"
    return [
        {
            "id": 1,
            "priority": 3,
            "action": {
                "type": "redirect",
                "redirect": {"extensionPath": "/blocked.html"},
            },
            "condition": {
                "regexFilter": query_regex,
                "isUrlFilterCaseSensitive": False,
                "requestDomains": [
                    "google.com",
                    "bing.com",
                    "duckduckgo.com",
                    "search.yahoo.com",
                    "search.brave.com",
                    "ecosia.org",
                    "qwant.com",
                    "startpage.com",
                    "yandex.com",
                    "yandex.ru",
                    "youtube.com",
                    "reddit.com",
                    "x.com",
                    "twitter.com",
                    "pinterest.com",
                    "tumblr.com",
                    "tiktok.com",
                    "instagram.com",
                ],
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 2,
            "priority": 3,
            "action": {
                "type": "redirect",
                "redirect": {"extensionPath": "/blocked.html"},
            },
            "condition": {
                "regexFilter": path_regex,
                "isUrlFilterCaseSensitive": False,
                "requestDomains": [
                    "reddit.com",
                    "old.reddit.com",
                    "x.com",
                    "twitter.com",
                    "tumblr.com",
                    "pinterest.com",
                    "instagram.com",
                    "tiktok.com",
                ],
                "resourceTypes": ["main_frame"],
            },
        },
    ]


def build_keyword_rules(keywords: Sequence[str] = EXTENSION_KEYWORDS) -> List[dict]:
    """Return DNR rules matching adult keywords in the URL hostname only."""
    joined = "|".join(re.escape(kw) for kw in keywords)
    host_regex = rf"^https?://[^/]*({joined})"
    return [
        {
            "id": 1,
            "priority": 1,
            "action": {
                "type": "redirect",
                "redirect": {"extensionPath": "/blocked.html"},
            },
            "condition": {
                "regexFilter": host_regex,
                "isUrlFilterCaseSensitive": False,
                "resourceTypes": ["main_frame"],
            },
        },
        {
            "id": 2,
            "priority": 1,
            "action": {"type": "block"},
            "condition": {
                "regexFilter": host_regex,
                "isUrlFilterCaseSensitive": False,
                "resourceTypes": ["sub_frame", "image", "media", "script", "xmlhttprequest"],
            },
        },
    ]


def _chunk_adult_rules(domains: Sequence[str]) -> List[dict]:
    rules: List[dict] = []
    rid = 1
    for i in range(0, len(domains), MAX_REQUEST_DOMAINS):
        chunk = list(domains[i:i + MAX_REQUEST_DOMAINS])
        rules.append({
            "id": rid,
            "priority": 1,
            "action": {
                "type": "redirect",
                "redirect": {"extensionPath": "/blocked.html"},
            },
            "condition": {
                "requestDomains": chunk,
                "resourceTypes": ["main_frame"],
            },
        })
        rid += 1
        rules.append({
            "id": rid,
            "priority": 1,
            "action": {"type": "block"},
            "condition": {
                "requestDomains": chunk,
                "resourceTypes": list(_SUB_RESOURCE_TYPES),
            },
        })
        rid += 1
    return rules


def _base_manifest(rule_resources: List[dict]) -> dict:
    return {
        "manifest_version": 3,
        "name": "PyBlocker Family Shield",
        "version": "1.0.0",
        "description": "Blocks adult websites, adult ad networks, and enforces SafeSearch.",
        "permissions": ["declarativeNetRequest"],
        "host_permissions": ["<all_urls>"],
        "declarative_net_request": {"rule_resources": rule_resources},
        "web_accessible_resources": [
            {
                "resources": ["blocked.html", "blocked.css", "blocked.js"],
                "matches": ["<all_urls>"],
            }
        ],
        "action": {
            "default_popup": "popup.html",
            "default_title": "PyBlocker Family Shield",
        },
        "background": {
            "service_worker": "background.js",
        },
        "incognito": "spanning",
        "icons": {
            "16": "icons/icon16.png",
            "48": "icons/icon48.png",
            "128": "icons/icon128.png",
        },
        "browser_specific_settings": {
            "gecko": {
                "id": "family-shield@pyblocker.local",
                "strict_min_version": "115.0",
            }
        },
    }


def _copy_static_assets(out_dir: Path) -> None:
    if out_dir.resolve() == DEFAULT_EXTENSION_DIR.resolve():
        return
    for fname in (
        "background.js",
        "blocked.html",
        "blocked.css",
        "blocked.js",
        "popup.html",
        "popup.css",
        "popup.js",
        "README.md",
    ):
        src = DEFAULT_EXTENSION_DIR / fname
        dst = out_dir / fname
        if src.is_file() and not dst.exists():
            shutil.copy2(src, dst)


def build_extension(
    engine=None,
    out_dir: Optional[str | Path] = None,
    max_domains: int = DEFAULT_MAX_DOMAINS,
    domains_override: Optional[Iterable[str]] = None,
) -> Dict[str, object]:
    """Build DNR rulesets, icons, meta.json, and manifest.json into `out_dir`."""
    target = Path(out_dir) if out_dir is not None else DEFAULT_EXTENSION_DIR
    rules_dir = target / "rules"
    icons_dir = target / "icons"
    rules_dir.mkdir(parents=True, exist_ok=True)
    icons_dir.mkdir(parents=True, exist_ok=True)
    _copy_static_assets(target)

    for size in (16, 48, 128):
        icon_path = icons_dir / f"icon{size}.png"
        if not icon_path.is_file():
            icon_path.write_bytes(generate_icon_png(size))

    for old_file in rules_dir.glob("adult_*.json"):
        old_file.unlink()

    (rules_dir / "safesearch.json").write_text(
        json.dumps(build_safesearch_rules(), indent=2) + "\n", encoding="utf-8"
    )
    (rules_dir / "keywords.json").write_text(
        json.dumps(build_keyword_rules(), indent=2) + "\n", encoding="utf-8"
    )
    (rules_dir / "search_keywords.json").write_text(
        json.dumps(build_search_keyword_rules(), indent=2) + "\n", encoding="utf-8"
    )

    if domains_override is not None:
        domains = reduce_suffixes(domains_override)[:max_domains]
    else:
        domains = _collect_adult_domains(engine, max_domains=max_domains)

    rule_resources = [
        {"id": "safesearch", "enabled": True, "path": "rules/safesearch.json"},
        {"id": "keywords", "enabled": True, "path": "rules/keywords.json"},
        {"id": "search_keywords", "enabled": True, "path": "rules/search_keywords.json"},
    ]

    adult_files: List[str] = []
    for idx, start in enumerate(range(0, len(domains), MAX_DOMAINS_PER_FILE), start=1):
        chunk = domains[start:start + MAX_DOMAINS_PER_FILE]
        rel_path = f"rules/adult_{idx}.json"
        (target / rel_path).write_text(
            json.dumps(_chunk_adult_rules(chunk), separators=(",", ":")),
            encoding="utf-8",
        )
        rule_resources.append({"id": f"adult_{idx}", "enabled": True, "path": rel_path})
        adult_files.append(rel_path)

    manifest_path = target / "manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            manifest = _base_manifest(rule_resources)
        manifest.setdefault("declarative_net_request", {})["rule_resources"] = rule_resources
        manifest["web_accessible_resources"] = _base_manifest(rule_resources)["web_accessible_resources"]
        manifest["background"] = _base_manifest(rule_resources)["background"]
    else:
        manifest = _base_manifest(rule_resources)

    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    meta = {
        "domains": len(domains),
        "adult_files": len(adult_files),
        "rulesets": len(rule_resources),
        "built": datetime.now(timezone.utc).isoformat(),
    }
    (rules_dir / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    return {
        "out_dir": str(target),
        "domains": len(domains),
        "adult_files": adult_files,
        "rulesets": len(rule_resources),
    }


def pack_extension(
    ext_dir: Optional[str | Path] = None,
    dest_dir: Optional[str | Path] = None,
) -> Dict[str, str]:
    """Package extension/ into distributable .zip and Firefox .xpi archives."""
    src = Path(ext_dir) if ext_dir is not None else DEFAULT_EXTENSION_DIR
    out_base = Path(dest_dir) if dest_dir is not None else (src.parent / "dist")
    out_base.mkdir(parents=True, exist_ok=True)

    zip_path = out_base / "pyblocker-family-shield.zip"
    xpi_path = out_base / "pyblocker-family-shield.xpi"

    skip_prefixes = ("_metadata", "__pycache__")
    skip_files = {"limitaion", "README.md"}

    files: List[Tuple[Path, str]] = []
    for p in sorted(src.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(src)
        if any(part in skip_prefixes for part in rel.parts):
            continue
        if rel.name in skip_files:
            continue
        files.append((p, rel.as_posix()))

    for archive in (zip_path, xpi_path):
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for abs_p, arcname in files:
                zf.write(abs_p, arcname)

    return {"zip": str(zip_path), "xpi": str(xpi_path), "files": str(len(files))}
