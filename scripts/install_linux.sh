#!/usr/bin/env bash
# One-shot installer for PyBlocker Family Shield on Ubuntu / Debian / Linux
# Uses an isolated .venv (PEP 668 safe — works on Ubuntu 24.04 / 26.04+).
set -euo pipefail

cd "$(dirname "$0")/.."

say()  { printf '\033[36m▸ %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*"; }

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 not found. On Ubuntu/Debian run:" >&2
  echo "  sudo apt update && sudo apt install -y python3 python3-venv python3-pip" >&2
  exit 1
fi

chmod +x pyblocker-run.sh

say "Setting up Python virtual environment (.venv)..."
if [ ! -d ".venv" ]; then
  if ! python3 -m venv .venv; then
    echo "Error: failed to create .venv. On Ubuntu/Debian install python3-venv:" >&2
    echo "  sudo apt update && sudo apt install -y python3-venv python3-pip" >&2
    exit 1
  fi
fi

say "Installing dependencies into .venv..."
.venv/bin/pip install --upgrade pip >/dev/null 2>&1 || true
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install --no-deps -e . >/dev/null 2>&1 || true
ok "Dependencies installed"

say "Enabling Family Shield (adult blocklists, SafeSearch, keyword filter, extension & password lock)..."
./pyblocker-run.sh family-enable

say "Applying OS browser policies & installing systemd service (requires sudo)..."
sudo ./pyblocker-run.sh browser-policy apply
sudo ./pyblocker-run.sh install

say "Verifying service & DNS routing..."
systemctl status pyblocker --no-pager -l | head -n 18 || true
./pyblocker-run.sh doctor || true

ok "PyBlocker is installed and running on Ubuntu/Linux!"
echo "Open the interactive TUI anytime with: ./pyblocker-run.sh"
