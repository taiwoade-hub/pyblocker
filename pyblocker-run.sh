#!/usr/bin/env bash
cd "$(dirname "$0")"

# Fast-path `./pyblocker-run.sh update` so updating works even if .venv is missing/broken
if [ "${1:-}" = "update" ] && [ -f "scripts/update.sh" ]; then
  shift
  exec bash scripts/update.sh "$@"
fi

if [ -z "${PYBLOCKER_CONFIG:-}" ] && [ -f config/config.yaml ]; then
  export PYBLOCKER_CONFIG="$PWD/config/config.yaml"
fi

# Keep `sudo ./pyblocker-run.sh serve` on the same database as the TUI user.
if [ -z "${PYBLOCKER_DATA:-}" ] && [ -n "${SUDO_USER:-}" ] && command -v getent >/dev/null 2>&1; then
  user_home="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  if [ -n "$user_home" ]; then
    export PYBLOCKER_DATA="$user_home/.local/share/pyblocker"
  fi
fi

if [ -e .venv/Scripts/python.exe ]; then
  PY=.venv/Scripts/python.exe
elif [ -e .venv/bin/python ]; then
  PY=.venv/bin/python
elif command -v python3 >/dev/null 2>&1; then
  PY=python3
elif command -v python >/dev/null 2>&1; then
  PY=python
else
  echo "Error: Python not found. Please install Python 3.10+ (on Termux: pkg install python) and install requirements.txt" >&2
  exit 1
fi

# Detect if 'serve' is requested in arguments
is_serve=0
for arg in "$@"; do
  if [ "$arg" = "serve" ]; then
    is_serve=1
    break
  fi
done

if [ "$is_serve" -eq 1 ] && command -v pgrep >/dev/null 2>&1; then
  existing_pid="$(pgrep -f "[a]pp\.main.*serve" | grep -v "^$$\$" | grep -v "^$PPID\$" | head -n 1 || true)"
  if [ -n "$existing_pid" ] && kill -0 "$existing_pid" 2>/dev/null; then
    echo "PyBlocker is already running (PID $existing_pid) on the configured DNS address."
    echo "Use the existing server, or stop it with: kill $existing_pid (or sudo kill $existing_pid)"
    exit 0
  fi
fi

# If running under sudo, ensure file ownership of user data directory is preserved
if [ -n "${SUDO_USER:-}" ] && [ -n "${PYBLOCKER_DATA:-}" ]; then
  trap 'chown -R "$SUDO_USER:" "$PYBLOCKER_DATA" 2>/dev/null || true' EXIT INT TERM
  "$PY" -m app.main "$@"
  exit_code=$?
  chown -R "$SUDO_USER:" "$PYBLOCKER_DATA" 2>/dev/null || true
  exit $exit_code
else
  exec "$PY" -m app.main "$@"
fi
