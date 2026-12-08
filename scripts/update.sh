#!/usr/bin/env bash
# Easy one-command updater for PyBlocker Family Shield
# Works cleanly on Ubuntu/Debian/Linux, Android Termux, and Termux proot-distro.
set -euo pipefail

cd "$(dirname "$0")/.."

say()  { printf '\033[36m▸ %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m✓ %s\033[0m\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*"; }

NO_GIT=0
NO_DEPS=0
NO_RESTART=0

for arg in "$@"; do
  case "$arg" in
    --no-git)     NO_GIT=1 ;;
    --no-deps)    NO_DEPS=1 ;;
    --no-restart) NO_RESTART=1 ;;
    -h|--help)
      echo "Usage: bash scripts/update.sh [--no-git] [--no-deps] [--no-restart]"
      exit 0
      ;;
  esac
done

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

install_py_deps() {
  local py_exec="$1"
  "$py_exec" -m pip install --upgrade pip >/dev/null 2>&1 || true
  if "$py_exec" -m pip install -r requirements.txt; then
    "$py_exec" -m pip install --no-deps -e . >/dev/null 2>&1 || true
    return 0
  fi
  warn "Standard requirements install hit a build error; retrying with pure-Python Termux-safe fallback..."
  "$py_exec" -m pip install "dnslib>=0.9.23" "typer>=0.9" "rich>=13.0" "questionary>=2.0" "typing-extensions>=4.6"
  if ! "$py_exec" -c "import yaml" 2>/dev/null; then
    "$py_exec" -m pip install "PyYAML>=6.0" || "$py_exec" -m pip install --no-build-isolation "PyYAML>=6.0"
  fi
  if ! "$py_exec" -c "import sqlalchemy" 2>/dev/null; then
    "$py_exec" -m pip install "SQLAlchemy>=2.0" || "$py_exec" -m pip install --no-deps "SQLAlchemy>=2.0"
  fi
  "$py_exec" -m pip install --no-deps -e . >/dev/null 2>&1 || true
}

# 1. Pull latest code cleanly without clobbering user config.yaml
if [ "$NO_GIT" -eq 0 ] && [ -d ".git" ] && command -v git >/dev/null 2>&1; then
  say "Pulling latest PyBlocker updates from Git..."
  if [ "$(id -u)" -eq 0 ] && command -v chattr >/dev/null 2>&1 && [ -f "config/config.yaml" ]; then
    chattr -i "config/config.yaml" 2>/dev/null || true
  fi
  cfg_backup=""
  if [ -f "config/config.yaml" ]; then
    cfg_backup="$(mktemp)"
    cp -f "config/config.yaml" "$cfg_backup"
  fi

  # Reset generated extension files & config before pull so fast-forward never conflicts
  git checkout -- config/config.yaml extension/manifest.json extension/rules/ extension/_metadata/ 2>/dev/null || true

  if git pull --ff-only; then
    ok "Code updated to latest version ($(git rev-parse --short HEAD 2>/dev/null || echo 'latest'))"
  else
    warn "git pull --ff-only skipped (local commits or offline); continuing with local code."
  fi

  if [ -n "$cfg_backup" ] && [ -f "$cfg_backup" ]; then
    cp -f "$cfg_backup" "config/config.yaml"
    rm -f "$cfg_backup"
  fi
fi

chmod +x pyblocker-run.sh scripts/*.sh 2>/dev/null || true
if command -v termux-fix-shebang >/dev/null 2>&1 && [ -n "${PREFIX:-}" ] && [[ "${PREFIX:-}" == *"com.termux"* ]]; then
  termux-fix-shebang pyblocker-run.sh 2>/dev/null || true
fi

# 2. Ensure Python virtualenv & dependencies are up to date
if [ "$NO_DEPS" -eq 0 ]; then
  PY_BIN=""
  if [ -x ".venv/bin/python" ]; then
    PY_BIN=".venv/bin/python"
  elif command -v python3 >/dev/null 2>&1; then
    PY_BIN="python3"
  elif command -v python >/dev/null 2>&1; then
    PY_BIN="python"
  else
    echo "Error: Python 3.10+ not found." >&2
    exit 1
  fi

  if [ ! -x ".venv/bin/python" ]; then
    say "Creating Python virtual environment (.venv)..."
    rm -rf .venv
    "$PY_BIN" -m venv --system-site-packages .venv 2>/dev/null || "$PY_BIN" -m venv .venv || true
  fi

  if [ -x ".venv/bin/python" ]; then
    say "Updating Python dependencies in .venv..."
    install_py_deps ".venv/bin/python"
  else
    say "Updating Python dependencies..."
    install_py_deps "$PY_BIN"
  fi
  ok "Dependencies up to date"
fi

# 3. Refresh blocklists and rebuild browser extension rulesets
say "Refreshing adult/ad blocklists & rebuilding browser extension rules..."
./pyblocker-run.sh family-update

# 4. Refresh OS browser policies on desktop Linux (when systemd/desktop)
if ! is_termux_env && { [ "$(id -u)" -eq 0 ] || sudo -n true 2>/dev/null; }; then
  say "Refreshing universal OS browser policies..."
  run_priv ./pyblocker-run.sh browser-policy apply || true
fi

# 5. Restart background DNS firewall cleanly
if [ "$NO_RESTART" -eq 0 ]; then
  if has_systemd_env; then
    if systemctl is-active --quiet pyblocker 2>/dev/null || [ -f "/etc/systemd/system/pyblocker.service" ]; then
      say "Restarting pyblocker.service..."
      run_priv ./pyblocker-run.sh install || run_priv systemctl restart pyblocker || true
      ok "Systemd service restarted"
    fi
  else
    say "Restarting background DNS firewall daemon..."
    ./pyblocker-run.sh install
  fi
fi

say "Running quick health check..."
./pyblocker-run.sh doctor || true
ok "PyBlocker update complete!"
