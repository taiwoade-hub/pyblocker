"""Configuration: pure-Python dataclass models + YAML load/save (no Rust/C deps)."""
from __future__ import annotations
import copy
import os
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Dict, List, Optional, Type, TypeVar

import yaml

from .constants import (CACHE_MAX_ENTRIES, DEFAULT_CONFIG_PATH,
                        DEFAULT_UPSTREAMS, DNS_PORT, LOG_RETENTION_DAYS)

_T = TypeVar("_T")


def _coerce_sub(cls: Type[_T], val: Any) -> _T:
    if isinstance(val, cls):
        return val
    if isinstance(val, dict):
        known = {f.name for f in fields(cls)}  # type: ignore[arg-type]
        return cls(**{k: v for k, v in val.items() if k in known})
    if val is None:
        return cls()
    raise ValueError(f"expected mapping or {cls.__name__}, got {type(val).__name__}")


def _validate_literal(name: str, value: str, allowed: tuple[str, ...]) -> None:
    if value not in allowed:
        raise ValueError(f"{name} must be one of {allowed}, got {value!r}")


class _ConfigModel:
    """Base mixin offering pydantic-compatible model_dump() and model_copy()."""

    def model_dump(self) -> Dict[str, Any]:
        return asdict(self)  # type: ignore[arg-type]

    def model_copy(self: _T, deep: bool = False) -> _T:
        return copy.deepcopy(self) if deep else copy.copy(self)


@dataclass
class ListenConfig(_ConfigModel):
    host: str = "0.0.0.0"
    port: int = DNS_PORT

    def __post_init__(self) -> None:
        self.host = str(self.host)
        self.port = int(self.port)


@dataclass
class DnsConfig(_ConfigModel):
    listen: ListenConfig = field(default_factory=ListenConfig)
    upstream: List[str] = field(default_factory=lambda: list(DEFAULT_UPSTREAMS))
    timeout: float = 3.0
    min_ttl: int = 30
    max_ttl: int = 3600

    def __post_init__(self) -> None:
        self.listen = _coerce_sub(ListenConfig, self.listen)
        self.upstream = [str(u) for u in (self.upstream or list(DEFAULT_UPSTREAMS))]
        self.timeout = float(self.timeout)
        self.min_ttl = int(self.min_ttl)
        self.max_ttl = int(self.max_ttl)


@dataclass
class BlockingConfig(_ConfigModel):
    response: str = "nxdomain"
    sinkhole_ipv4: str = "0.0.0.0"
    sinkhole_ipv6: str = "::"
    # Parent-domain blocking is a core invariant: blocking example.com always
    # covers its entire subdomain tree (label-boundary matching only).
    subdomains: bool = True

    def __post_init__(self) -> None:
        _validate_literal("blocking.response", self.response, ("nxdomain", "sinkhole"))
        self.sinkhole_ipv4 = str(self.sinkhole_ipv4)
        self.sinkhole_ipv6 = str(self.sinkhole_ipv6)
        self.subdomains = bool(self.subdomains)


@dataclass
class CacheConfig(_ConfigModel):
    enabled: bool = True
    max_entries: int = CACHE_MAX_ENTRIES

    def __post_init__(self) -> None:
        self.enabled = bool(self.enabled)
        self.max_entries = int(self.max_entries)


@dataclass
class LoggingConfig(_ConfigModel):
    enabled: bool = True
    retention_days: int = LOG_RETENTION_DAYS

    def __post_init__(self) -> None:
        self.enabled = bool(self.enabled)
        self.retention_days = int(self.retention_days)


@dataclass
class DohConfig(_ConfigModel):
    enabled: bool = True
    mode: str = "block"

    def __post_init__(self) -> None:
        self.enabled = bool(self.enabled)
        _validate_literal("doh.mode", self.mode, ("block", "monitor"))


@dataclass
class DotConfig(_ConfigModel):
    enabled: bool = True
    block_port: bool = True

    def __post_init__(self) -> None:
        self.enabled = bool(self.enabled)
        self.block_port = bool(self.block_port)


@dataclass
class NetworkConfig(_ConfigModel):
    enforce_dns: bool = False
    interface: str = "auto"

    def __post_init__(self) -> None:
        self.enforce_dns = bool(self.enforce_dns)
        self.interface = str(self.interface)


@dataclass
class SecurityConfig(_ConfigModel):
    management_interface: str = "local"
    fail_mode: str = "closed"

    def __post_init__(self) -> None:
        _validate_literal("security.management_interface", self.management_interface, ("local",))
        _validate_literal("security.fail_mode", self.fail_mode, ("open", "closed"))


@dataclass
class FamilyConfig(_ConfigModel):
    keyword_filter: bool = False
    safesearch: bool = False
    strict_parental: bool = False
    block_bypass_proxies: bool = False
    youtube_restricted: str = "strict"
    permanent_lock: bool = False
    unlock_delay_hours: int = 0
    allowlist: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.keyword_filter = bool(self.keyword_filter)
        self.safesearch = bool(self.safesearch)
        self.strict_parental = bool(self.strict_parental)
        self.block_bypass_proxies = bool(self.block_bypass_proxies)
        _validate_literal(
            "family.youtube_restricted",
            str(self.youtube_restricted),
            ("strict", "moderate", "off"),
        )
        self.youtube_restricted = str(self.youtube_restricted)
        self.permanent_lock = bool(self.permanent_lock)
        self.unlock_delay_hours = max(0, int(self.unlock_delay_hours))
        self.allowlist = [str(d) for d in (self.allowlist or [])]


@dataclass
class PyBlockerConfig(_ConfigModel):
    dns: DnsConfig = field(default_factory=DnsConfig)
    blocking: BlockingConfig = field(default_factory=BlockingConfig)
    cache: CacheConfig = field(default_factory=CacheConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    doh: DohConfig = field(default_factory=DohConfig)
    dot: DotConfig = field(default_factory=DotConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    family: FamilyConfig = field(default_factory=FamilyConfig)

    def __post_init__(self) -> None:
        self.dns = _coerce_sub(DnsConfig, self.dns)
        self.blocking = _coerce_sub(BlockingConfig, self.blocking)
        self.cache = _coerce_sub(CacheConfig, self.cache)
        self.logging = _coerce_sub(LoggingConfig, self.logging)
        self.doh = _coerce_sub(DohConfig, self.doh)
        self.dot = _coerce_sub(DotConfig, self.dot)
        self.network = _coerce_sub(NetworkConfig, self.network)
        self.security = _coerce_sub(SecurityConfig, self.security)
        self.family = _coerce_sub(FamilyConfig, self.family)


def load_config(path: Optional[str | Path] = None) -> PyBlockerConfig:
    env_cfg = os.environ.get("PYBLOCKER_CONFIG")
    if path:
        p = Path(path)
    elif env_cfg and Path(env_cfg).exists():
        p = Path(env_cfg)
    else:
        p = DEFAULT_CONFIG_PATH
    if not p.exists():
        return PyBlockerConfig()
    try:
        raw = yaml.safe_load(p.read_text()) or {}
    except yaml.YAMLError as e:
        from .exceptions import ConfigError
        raise ConfigError(f"invalid YAML in {p}: {e}")
    if not isinstance(raw, dict):
        from .exceptions import ConfigError
        raise ConfigError(f"invalid YAML root in {p}: expected mapping")
    known = {f.name for f in fields(PyBlockerConfig)}
    try:
        return PyBlockerConfig(**{k: v for k, v in raw.items() if k in known})
    except ValueError as e:
        from .exceptions import ConfigError
        raise ConfigError(f"invalid configuration in {p}: {e}")


def save_config(cfg: PyBlockerConfig, path: Optional[str | Path] = None) -> Path:
    env_cfg = os.environ.get("PYBLOCKER_CONFIG")
    if path:
        p = Path(path)
    elif env_cfg and Path(env_cfg).exists():
        p = Path(env_cfg)
    else:
        p = DEFAULT_CONFIG_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(yaml.safe_dump(cfg.model_dump(), sort_keys=False))
    return p
