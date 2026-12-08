#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux/files/usr" ] || [ ! -d "/run/systemd/system" ]; then
  ./pyblocker-run.sh uninstall || true
  exit 0
fi

run_priv() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo "$@"
  fi
}

run_priv systemctl disable --now pyblocker-update.timer 2>/dev/null || true
run_priv systemctl disable --now pyblocker 2>/dev/null || true
run_priv rm -f /etc/systemd/system/pyblocker.service \
  /etc/systemd/system/pyblocker-update.service \
  /etc/systemd/system/pyblocker-update.timer
run_priv systemctl daemon-reload 2>/dev/null || true
run_priv ./pyblocker-run.sh unprotect-host 2>/dev/null || true
if [ -x ".venv/bin/python" ]; then
  .venv/bin/python -m pip uninstall -y pyblocker 2>/dev/null || true
else
  python3 -m pip uninstall -y pyblocker 2>/dev/null || true
fi
