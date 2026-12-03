#!/usr/bin/env bash
set -euo pipefail
sudo systemctl disable --now pyblocker 2>/dev/null || true
sudo rm -f /etc/systemd/system/pyblocker.service
sudo systemctl daemon-reload
python3 -m pip uninstall -y pyblocker
