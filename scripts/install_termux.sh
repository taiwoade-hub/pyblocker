#!/usr/bin/env bash
# One-shot installer for PyBlocker Family Shield on Android (Termux & Termux proot-distro)
set -euo pipefail

cd "$(dirname "$0")/.."

say()  { printf '\033[36m▸ %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*"; }

if [ -z "${TERMUX_VERSION:-}" ] && [ ! -d "/data/data/com.termux/files/usr" ] && [ ! -d "/data/data/com.termux" ]; then
  warn "This script is designed for Termux on Android (continuing anyway)."
fi

# Install base packages depending on native Termux (pkg) vs proot-distro Ubuntu/Debian (apt-get)
if command -v pkg >/dev/null 2>&1; then
  say "Updating Termux packages and installing Python & tools..."
  pkg update -y || true
  pkg install -y python git procps termux-tools || true
  # Prebuilt Termux PyYAML avoids compiling libyaml if available
  pkg install -y python-yaml 2>/dev/null || true
elif command -v apt-get >/dev/null 2>&1 && [ -f "/etc/os-release" ]; then
  say "Detected Termux proot Linux (apt) — ensuring python3, venv, pip, git & procps..."
  if [ "$(id -u)" -eq 0 ]; then
    apt-get update -y || true
    apt-get install -y python3 python3-venv python3-pip git procps || true
  elif command -v sudo >/dev/null 2>&1; then
    sudo apt-get update -y || true
    sudo apt-get install -y python3 python3-venv python3-pip git procps || true
  fi
fi

chmod +x pyblocker-run.sh scripts/*.sh 2>/dev/null || true
if command -v termux-fix-shebang >/dev/null 2>&1 && [ -n "${PREFIX:-}" ] && [[ "${PREFIX:-}" == *"com.termux"* ]]; then
  termux-fix-shebang pyblocker-run.sh 2>/dev/null || true
fi

PY_BIN=""
if command -v python3 >/dev/null 2>&1; then
  PY_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PY_BIN="python"
else
  echo "Error: Python not found. Run: pkg install python (or apt install python3)" >&2
  exit 1
fi

say "Setting up Python virtual environment (.venv)..."
if [ ! -x ".venv/bin/python" ]; then
  rm -rf .venv
  "$PY_BIN" -m venv --system-site-packages .venv 2>/dev/null || "$PY_BIN" -m venv .venv || true
fi

install_deps() {
  local py_exec="$1"
  "$py_exec" -m pip install --upgrade pip >/dev/null 2>&1 || true
  # 1. Pure-Python core deps (never require Rust or C++ compilers)
  "$py_exec" -m pip install "dnslib>=0.9.23" "typer>=0.9" "rich>=13.0" "questionary>=2.0" "typing-extensions>=4.6"
  # 2. PyYAML (already satisfied if Termux python-yaml was installed)
  if ! "$py_exec" -c "import yaml" 2>/dev/null; then
    "$py_exec" -m pip install "PyYAML>=6.0" || "$py_exec" -m pip install --no-build-isolation "PyYAML>=6.0"
  fi
  # 3. SQLAlchemy: try normal install; if greenlet C++ build fails on Termux,
  #    fall back to --no-deps (sync SQLite mode does not require greenlet).
  if ! "$py_exec" -c "import sqlalchemy" 2>/dev/null; then
    "$py_exec" -m pip install "SQLAlchemy>=2.0" || {
      warn "Standard SQLAlchemy install failed (likely missing C++ compiler for optional greenlet); installing pure-Python SQLAlchemy..."
      "$py_exec" -m pip install --no-deps "SQLAlchemy>=2.0"
    }
  fi
  "$py_exec" -m pip install --no-deps -e . >/dev/null 2>&1 || true
}

if [ -x ".venv/bin/python" ]; then
  say "Installing dependencies into .venv..."
  install_deps ".venv/bin/python"
else
  warn "Could not create .venv; installing dependencies with system Python pip..."
  install_deps "$PY_BIN"
fi
ok "Dependencies installed"

say "Enabling Family Shield (adult/ad/proxy blocklists, Permanent SafeSearch, keyword filter & lock)..."
./pyblocker-run.sh family-enable

say "Starting PyBlocker background daemon (port 5353) & configuring Termux:Boot..."
./pyblocker-run.sh install

say "Running diagnostics..."
./pyblocker-run.sh doctor || true
./pyblocker-run.sh termux-guide

ok "PyBlocker is ready on Termux!"
echo "Update anytime with: ./pyblocker-run.sh update"
echo "Open the interactive TUI anytime with: ./pyblocker-run.sh"
