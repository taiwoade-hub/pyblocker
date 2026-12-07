"""Termux (Android) environment, wake-lock, boot script, and background daemon helpers."""
from __future__ import annotations
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional, Tuple

from ..core.constants import TERMUX_DNS_PORT, data_dir, is_termux
from .firewall import is_admin


def termux_prefix() -> Path:
    return Path(os.environ.get("PREFIX", "/data/data/com.termux/files/usr"))


def default_termux_port() -> int:
    return 53 if is_admin() else TERMUX_DNS_PORT


def pid_file() -> Path:
    return data_dir() / "pyblocker.pid"


def log_file() -> Path:
    return data_dir() / "logs" / "termux-serve.log"


def boot_script_path(home: Optional[Path] = None) -> Path:
    base = Path(home) if home is not None else Path.home()
    return base / ".termux" / "boot" / "start-pyblocker.sh"


def acquire_wake_lock() -> bool:
    """Prevent Android Doze from sleeping the Termux DNS process (best-effort)."""
    exe = shutil.which("termux-wake-lock")
    if not exe:
        return False
    try:
        res = subprocess.run([exe], capture_output=True, text=True, timeout=5)
        return res.returncode == 0
    except Exception:
        return False


def release_wake_lock() -> bool:
    """Release Termux wake lock (best-effort)."""
    exe = shutil.which("termux-wake-unlock")
    if not exe:
        return False
    try:
        res = subprocess.run([exe], capture_output=True, text=True, timeout=5)
        return res.returncode == 0
    except Exception:
        return False


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def is_daemon_running() -> Tuple[bool, Optional[int]]:
    """Return (running, pid) for the Termux background daemon."""
    pf = pid_file()
    if not pf.is_file():
        return False, None
    try:
        pid = int(pf.read_text(encoding="utf-8").strip())
    except Exception:
        pf.unlink(missing_ok=True)
        return False, None
    if _pid_alive(pid):
        return True, pid
    pf.unlink(missing_ok=True)
    return False, None


def write_boot_script(
    project_dir: Path,
    port: Optional[int] = None,
    home: Optional[Path] = None,
) -> Path:
    """Write ~/.termux/boot/start-pyblocker.sh for automatic startup via Termux:Boot."""
    target_port = int(port if port is not None else default_termux_port())
    script = boot_script_path(home=home)
    script.parent.mkdir(parents=True, exist_ok=True)
    pdir = Path(project_dir).resolve()
    content = (
        "#!/data/data/com.termux/files/usr/bin/bash\n"
        "# Auto-start PyBlocker Family Shield on Android boot (Termux:Boot)\n"
        'export PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"\n'
        'export PATH="$PREFIX/bin:$PATH"\n'
        "command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock\n"
        f'cd "{pdir}" || exit 0\n'
        f'exec bash ./pyblocker-run.sh start -p {target_port}\n'
    )
    script.write_text(content, encoding="utf-8")
    try:
        script.chmod(0o755)
    except OSError:
        pass
    return script


def start_daemon(
    project_dir: Path,
    port: Optional[int] = None,
    config_path: Optional[Path] = None,
    python_exe: Optional[str] = None,
) -> int:
    """Start PyBlocker DNS server in the background for Termux; returns PID."""
    running, existing = is_daemon_running()
    if running and existing is not None:
        return existing

    target_port = int(port if port is not None else default_termux_port())
    lf = log_file()
    lf.parent.mkdir(parents=True, exist_ok=True)
    pf = pid_file()
    pf.parent.mkdir(parents=True, exist_ok=True)

    acquire_wake_lock()

    py = python_exe or sys.executable
    cmd = [py, "-m", "app.main"]
    if config_path:
        cmd.extend(["--config", str(config_path)])
    cmd.extend(["serve", "-p", str(target_port)])

    env = os.environ.copy()
    env.setdefault("PYBLOCKER_DATA", str(data_dir()))
    if config_path:
        env.setdefault("PYBLOCKER_CONFIG", str(config_path))

    with open(lf, "ab") as log_fh:
        proc = subprocess.Popen(
            cmd,
            cwd=str(Path(project_dir).resolve()),
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=log_fh,
            env=env,
            start_new_session=True,
        )

    pf.write_text(str(proc.pid), encoding="utf-8")
    time.sleep(0.25)
    if proc.poll() is not None:
        pf.unlink(missing_ok=True)
        raise RuntimeError(
            f"PyBlocker daemon exited immediately (code {proc.returncode}). Check {lf}"
        )
    return proc.pid


def stop_daemon(timeout: float = 3.0) -> bool:
    """Stop the Termux background daemon cleanly and release wake lock."""
    running, pid = is_daemon_running()
    if not running or pid is None:
        pid_file().unlink(missing_ok=True)
        release_wake_lock()
        return False

    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and _pid_alive(pid):
        time.sleep(0.1)

    if _pid_alive(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    pid_file().unlink(missing_ok=True)
    release_wake_lock()
    return True


def uninstall_daemon(home: Optional[Path] = None) -> bool:
    """Stop the Termux daemon and remove the Termux:Boot script and PID file."""
    stopped = stop_daemon()
    boot_script_path(home=home).unlink(missing_ok=True)
    pid_file().unlink(missing_ok=True)
    return stopped


__all__ = [
    "is_termux",
    "termux_prefix",
    "default_termux_port",
    "pid_file",
    "log_file",
    "boot_script_path",
    "acquire_wake_lock",
    "release_wake_lock",
    "is_daemon_running",
    "write_boot_script",
    "start_daemon",
    "stop_daemon",
    "uninstall_daemon",
]
