#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m pip install .
pyblocker doctor
echo "Install as a service with:  sudo pyblocker install"
echo "Or run in foreground with:  sudo pyblocker serve"
