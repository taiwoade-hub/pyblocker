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
    """Return True when running inside Termux or a Termux proot-distro on Android."""
    if os.environ.get("TERMUX_VERSION"):
        return True
    prefix = os.environ.get("PREFIX", "")
    if "com.termux" in prefix:
        return True
    if os.environ.get("PROOT_TMP_DIR") and "com.termux" in os.environ.get("PROOT_TMP_DIR", ""):
        return True
    return Path("/data/data/com.termux/files/usr").exists() or Path("/data/data/com.termux").exists()


def is_termux_proot() -> bool:
    """Return True when running a Linux distro (e.g. Ubuntu) inside Termux proot-distro."""
    if not is_termux():
        return False
    prefix = os.environ.get("PREFIX", "")
    # Native Termux sets PREFIX=/data/data/com.termux/files/usr and has no /etc/os-release
    if Path("/etc/os-release").is_file() and "com.termux" not in prefix:
        return True
    if os.environ.get("PROOT_TMP_DIR"):
        return True
    return False


def has_systemd() -> bool:
    """Return True when systemd is active as the host init system (PID 1)."""
    if sys.platform != "linux" or is_termux():
        return False
    return Path("/run/systemd/system").is_dir()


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
