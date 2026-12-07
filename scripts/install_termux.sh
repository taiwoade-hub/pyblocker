#!/data/data/com.termux/files/usr/bin/env bash
# One-shot installer for PyBlocker Family Shield on Android (Termux)
set -euo pipefail

cd "$(dirname "$0")/.."

say()  { printf '\033[36m▸ %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*"; }

if [ -z "${TERMUX_VERSION:-}" ] && [ ! -d "/data/data/com.termux/files/usr" ]; then
  warn "This script is designed for Termux on Android (continuing anyway)."
fi

if command -v pkg >/dev/null 2>&1; then
  say "Updating Termux packages and installing Python..."
  pkg update -y || true
  pkg install -y python procps || true
  # Prebuilt Termux PyYAML avoids compiling libyaml if available
  pkg install -y python-yaml 2>/dev/null || true
fi

if command -v termux-fix-shebang >/dev/null 2>&1; then
  termux-fix-shebang pyblocker-run.sh 2>/dev/null || true
fi
chmod +x pyblocker-run.sh

PY_BIN=""
if command -v python3 >/dev/null 2>&1; then
  PY_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PY_BIN="python"
else
  echo "Error: Python not found. Run: pkg install python" >&2
  exit 1
fi

say "Setting up Python virtual environment (.venv)..."
if [ ! -d ".venv" ]; then
  "$PY_BIN" -m venv --system-site-packages .venv || "$PY_BIN" -m venv .venv || true
fi

install_deps() {
  local pip_cmd="$1"
  # 1. Pure-Python core deps (never require Rust or C++ compilers)
  $pip_cmd install "dnslib>=0.9.23" "typer>=0.9" "rich>=13.0" "questionary>=2.0" "typing-extensions>=4.6"
  # 2. PyYAML (already satisfied if Termux python-yaml was installed)
  if ! "$PY_CHECK" -c "import yaml" 2>/dev/null; then
    $pip_cmd install "PyYAML>=6.0" || $pip_cmd install --no-build-isolation "PyYAML>=6.0"
  fi
  # 3. SQLAlchemy: try normal install; if greenlet C++ build fails on Termux,
  #    fall back to --no-deps (sync SQLite mode does not require greenlet).
  if ! "$PY_CHECK" -c "import sqlalchemy" 2>/dev/null; then
    $pip_cmd install "SQLAlchemy>=2.0" || {
      warn "Standard SQLAlchemy install failed (likely missing C++ compiler for optional greenlet); installing pure-Python SQLAlchemy..."
      $pip_cmd install --no-deps "SQLAlchemy>=2.0"
    }
  fi
}

if [ -x ".venv/bin/pip" ]; then
  PY_CHECK=".venv/bin/python"
  say "Installing dependencies into .venv..."
  install_deps ".venv/bin/pip"
else
  PY_CHECK="$PY_BIN"
  warn "Could not create .venv; installing dependencies with user pip..."
  install_deps "$PY_BIN -m pip"
fi
ok "Dependencies installed"

say "Enabling Family Shield (adult blocklists, SafeSearch, keyword filter & password prompt)..."
./pyblocker-run.sh family-enable

say "Starting PyBlocker background daemon & configuring Termux:Boot..."
./pyblocker-run.sh install

say "Running diagnostics..."
./pyblocker-run.sh doctor || true
./pyblocker-run.sh termux-guide

ok "PyBlocker is ready on Termux!"
