"""Configuration: pydantic models + YAML load/save."""
from __future__ import annotations
import os
from pathlib import Path
from typing import List, Literal, Optional

import yaml
from pydantic import BaseModel, Field

from .constants import (CACHE_MAX_ENTRIES, DEFAULT_CONFIG_PATH,
                        DEFAULT_UPSTREAMS, DNS_PORT, LOG_RETENTION_DAYS)


class ListenConfig(BaseModel):
    host: str = "0.0.0.0"
    port: int = DNS_PORT


class DnsConfig(BaseModel):
    listen: ListenConfig = Field(default_factory=ListenConfig)
    upstream: List[str] = Field(default_factory=lambda: list(DEFAULT_UPSTREAMS))
    timeout: float = 3.0
    min_ttl: int = 30
    max_ttl: int = 3600


class BlockingConfig(BaseModel):
    response: Literal["nxdomain", "sinkhole"] = "nxdomain"
    sinkhole_ipv4: str = "0.0.0.0"
    sinkhole_ipv6: str = "::"
    # Parent-domain blocking is a core invariant: blocking example.com always
    # covers its entire subdomain tree (label-boundary matching only).
    subdomains: bool = True


class CacheConfig(BaseModel):
    enabled: bool = True
    max_entries: int = CACHE_MAX_ENTRIES


class LoggingConfig(BaseModel):
    enabled: bool = True
    retention_days: int = LOG_RETENTION_DAYS


class DohConfig(BaseModel):
    enabled: bool = True
    mode: Literal["block", "monitor"] = "block"


class DotConfig(BaseModel):
    enabled: bool = True
    block_port: bool = True


class NetworkConfig(BaseModel):
    enforce_dns: bool = False
    interface: str = "auto"


class SecurityConfig(BaseModel):
    management_interface: Literal["local"] = "local"
    fail_mode: Literal["open", "closed"] = "closed"


class FamilyConfig(BaseModel):
    keyword_filter: bool = False
    safesearch: bool = False
    allowlist: List[str] = Field(default_factory=list)


class PyBlockerConfig(BaseModel):
    dns: DnsConfig = Field(default_factory=DnsConfig)
    blocking: BlockingConfig = Field(default_factory=BlockingConfig)
    cache: CacheConfig = Field(default_factory=CacheConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    doh: DohConfig = Field(default_factory=DohConfig)
    dot: DotConfig = Field(default_factory=DotConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    family: FamilyConfig = Field(default_factory=FamilyConfig)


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
    known = PyBlockerConfig.model_fields.keys()
    return PyBlockerConfig(**{k: v for k, v in raw.items() if k in known})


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
