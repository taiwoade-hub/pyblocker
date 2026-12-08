#!/usr/bin/env bash
# One-shot installer for PyBlocker Family Shield on Ubuntu / Debian / Linux
# Also automatically detects Termux proot-distro (Ubuntu on Android) & containers
# without systemd, and uses an isolated .venv (PEP 668 safe — Ubuntu 24.04/26.04+).
set -euo pipefail

cd "$(dirname "$0")/.."

say()  { printf '\033[36m▸ %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*"; }

is_termux_env() {
  [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux/files/usr" ] || [ -d "/data/data/com.termux" ]
}

has_systemd_env() {
  ! is_termux_env && [ -d "/run/systemd/system" ] && command -v systemctl >/dev/null 2>&1
}

run_priv() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    "$@"
  fi
}

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 not found. On Ubuntu/Debian run:" >&2
  echo "  sudo apt update && sudo apt install -y python3 python3-venv python3-pip" >&2
  exit 1
fi

chmod +x pyblocker-run.sh scripts/*.sh 2>/dev/null || true

say "Setting up Python virtual environment (.venv)..."
if [ ! -x ".venv/bin/python" ]; then
  rm -rf .venv
  if ! python3 -m venv .venv; then
    echo "Error: failed to create .venv. On Ubuntu/Debian install python3-venv:" >&2
    echo "  sudo apt update && sudo apt install -y python3-venv python3-pip" >&2
    exit 1
  fi
fi

say "Installing dependencies into .venv..."
.venv/bin/python -m pip install --upgrade pip >/dev/null 2>&1 || true
if ! .venv/bin/python -m pip install -r requirements.txt; then
  warn "Standard pip install failed (e.g. missing C++ compiler for optional greenlet); installing pure-Python fallback..."
  .venv/bin/python -m pip install "dnslib>=0.9.23" "typer>=0.9" "rich>=13.0" "questionary>=2.0" "typing-extensions>=4.6"
  if ! .venv/bin/python -c "import yaml" 2>/dev/null; then
    .venv/bin/python -m pip install "PyYAML>=6.0" || .venv/bin/python -m pip install --no-build-isolation "PyYAML>=6.0"
  fi
  if ! .venv/bin/python -c "import sqlalchemy" 2>/dev/null; then
    .venv/bin/python -m pip install "SQLAlchemy>=2.0" || .venv/bin/python -m pip install --no-deps "SQLAlchemy>=2.0"
  fi
fi
.venv/bin/python -m pip install --no-deps -e . >/dev/null 2>&1 || true
ok "Dependencies installed"

say "Enabling Family Shield (adult/ad/proxy blocklists, Permanent SafeSearch, extension & lock)..."
./pyblocker-run.sh family-enable

if is_termux_env; then
  say "Termux / Android proot environment detected — starting background DNS daemon (port 5353)..."
  ./pyblocker-run.sh install
  say "Running diagnostics..."
  ./pyblocker-run.sh doctor || true
  ./pyblocker-run.sh termux-guide
  ok "PyBlocker is installed and running on Android/Termux!"
  echo "Update anytime with: ./pyblocker-run.sh update"
  echo "Open the interactive TUI anytime with: ./pyblocker-run.sh"
elif has_systemd_env; then
  say "Applying universal OS browser policies & installing systemd service (requires sudo)..."
  run_priv ./pyblocker-run.sh browser-policy apply
  run_priv ./pyblocker-run.sh install

  say "Verifying service & DNS routing..."
  systemctl status pyblocker --no-pager -l | head -n 18 || true
  ./pyblocker-run.sh doctor || true

  ok "PyBlocker is installed and running on Ubuntu/Linux!"
  echo "Update anytime with: ./pyblocker-run.sh update"
  echo "Open the interactive TUI anytime with: ./pyblocker-run.sh"
else
  warn "systemd is not active in this container/environment — using portable background daemon."
  if [ "$(id -u)" -eq 0 ] || command -v sudo >/dev/null 2>&1; then
    run_priv ./pyblocker-run.sh browser-policy apply || true
  fi
  ./pyblocker-run.sh install
  ./pyblocker-run.sh doctor || true
  ok "PyBlocker is installed and running!"
  echo "Update anytime with: ./pyblocker-run.sh update"
  echo "Open the interactive TUI anytime with: ./pyblocker-run.sh"
fi
