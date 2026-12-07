"""PyBlocker global constants and filesystem locations."""
from __future__ import annotations
import os
import sys
from pathlib import Path

APP_NAME = "PyBlocker"
APP_TAGLINE = "NETWORK DNS FIREWALL"
VERSION = "1.0.0"

DNS_PORT = 53
TERMUX_DNS_PORT = 5353
DOT_PORT = 853
DEFAULT_UPSTREAMS = ["1.1.1.1:53", "8.8.8.8:53"]
SINKHOLE_IPV4 = "0.0.0.0"
SINKHOLE_IPV6 = "::"
CACHE_MAX_ENTRIES = 50_000
LOG_RETENTION_DAYS = 30


def is_termux() -> bool:
    """Return True when running inside Termux on Android."""
    if os.environ.get("TERMUX_VERSION"):
        return True
    prefix = os.environ.get("PREFIX", "")
    if "com.termux" in prefix:
        return True
    return Path("/data/data/com.termux/files/usr").exists()


def data_dir() -> Path:
    env = os.environ.get("PYBLOCKER_DATA")
    if env:
        return Path(env)
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "pyblocker"


def _data_dir() -> Path:
    return data_dir()


def _config_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "pyblocker"


DATA_DIR = _data_dir()
CONFIG_DIR = _config_dir()
DB_PATH = DATA_DIR / "blocklist.db"
LOG_DIR = DATA_DIR / "logs"
DEFAULT_CONFIG_PATH = CONFIG_DIR / "config.yaml"
