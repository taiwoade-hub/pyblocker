"""Termux (Android) & portable non-systemd background daemon helpers."""
from __future__ import annotations
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional, Tuple

from ..core.constants import TERMUX_DNS_PORT, data_dir, is_termux, is_termux_proot
from .firewall import can_bind_privileged_port, is_admin


def termux_prefix() -> Path:
    return Path(os.environ.get("PREFIX", "/data/data/com.termux/files/usr"))


def default_termux_port() -> int:
    """Return 53 only when the kernel truly permits binding port 53; else 5353."""
    return 53 if can_bind_privileged_port(53) else TERMUX_DNS_PORT


def pid_file() -> Path:
    return data_dir() / "pyblocker.pid"


def log_file() -> Path:
    return data_dir() / "logs" / "termux-serve.log"


def boot_script_path(home: Optional[Path] = None) -> Path:
    if home is not None:
        base = Path(home)
    elif is_termux_proot():
        # Prefer Termux's real home when accessible from proot so Termux:Boot sees it
        termux_home = Path("/data/data/com.termux/files/home")
        if termux_home.is_dir() and os.access(termux_home, os.W_OK):
            base = termux_home
        else:
            base = Path.home()
    else:
        base = Path.home()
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
    # Ignore zombie processes on Linux/Android
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        if stat_path.is_file():
            txt = stat_path.read_text(encoding="utf-8", errors="ignore")
            rparen = txt.rfind(")")
            if rparen != -1:
                state = txt[rparen + 2:rparen + 3]
                if state == "Z":
                    return False
    except OSError:
        pass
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
    """Return (running, pid) for the background daemon."""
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


def _detect_proot_distro() -> str:
    """Best-effort proot-distro name (e.g. 'ubuntu', 'debian') when inside proot."""
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        try:
            for line in os_release.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("ID="):
                    val = line.split("=", 1)[1].strip().strip('"').strip("'").lower()
                    if val:
                        return val
        except OSError:
            pass
    return "ubuntu"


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

    if is_termux_proot() and home is None:
        distro = _detect_proot_distro()
        launch_line = (
            f'if command -v proot-distro >/dev/null 2>&1; then\n'
            f'  exec proot-distro login {distro} -- bash -lc '
            f'\'cd "{pdir}" && exec bash ./pyblocker-run.sh start -p {target_port}\'\n'
            f'fi\n'
            f'cd "{pdir}" || exit 0\n'
            f'exec bash ./pyblocker-run.sh start -p {target_port}\n'
        )
    else:
        launch_line = (
            f'cd "{pdir}" || exit 0\n'
            f'exec bash ./pyblocker-run.sh start -p {target_port}\n'
        )

    content = (
        "#!/data/data/com.termux/files/usr/bin/bash\n"
        "# Auto-start PyBlocker Family Shield on Android boot (Termux:Boot)\n"
        'export PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"\n'
        'export PATH="$PREFIX/bin:$PATH"\n'
        "command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock\n"
        f"{launch_line}"
    )
    script.write_text(content, encoding="utf-8")
    try:
        script.chmod(0o755)
    except OSError:
        pass
    return script


def _probe_dns_listening(port: int, host: str = "127.0.0.1") -> bool:
    """Send a tiny DNS query to verify the daemon has actually bound and responds."""
    # Minimal query for "pyblocker.local" IN A
    probe = (
        b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x09pyblocker\x05local\x00\x00\x01\x00\x01"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.15)
            s.sendto(probe, (host, port))
            data, _ = s.recvfrom(512)
            return len(data) >= 12 and data[:2] == b"\xab\xcd"
    except OSError:
        return False


def _tail_log(lf: Path, max_lines: int = 8) -> str:
    try:
        if not lf.is_file():
            return ""
        lines = lf.read_text(encoding="utf-8", errors="replace").splitlines()
        tail = [ln.strip() for ln in lines[-max_lines:] if ln.strip()]
        return "\n".join(tail)
    except OSError:
        return ""


def start_daemon(
    project_dir: Path,
    port: Optional[int] = None,
    config_path: Optional[Path] = None,
    python_exe: Optional[str] = None,
    startup_timeout: float = 8.0,
) -> int:
    """Start PyBlocker DNS server in the background; waits for readiness and returns PID."""
    running, existing = is_daemon_running()
    if running and existing is not None:
        return existing

    target_port = int(port if port is not None else default_termux_port())
    if target_port < 1024 and not can_bind_privileged_port(target_port):
        if port is None:
            target_port = TERMUX_DNS_PORT
        else:
            raise RuntimeError(
                f"Cannot bind privileged port {target_port} in this environment "
                f"(unprivileged/proot kernel). Use port {TERMUX_DNS_PORT}: "
                f"./pyblocker-run.sh install -p {TERMUX_DNS_PORT}"
            )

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

    # Poll until the daemon either starts answering UDP DNS or exits early.
    deadline = time.monotonic() + max(0.5, float(startup_timeout))
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            pf.unlink(missing_ok=True)
            tail = _tail_log(lf)
            detail = f"\n{tail}" if tail else ""
            raise RuntimeError(
                f"PyBlocker daemon exited immediately (code {rc}). Check {lf}{detail}"
            )
        if _probe_dns_listening(target_port):
            return proc.pid
        time.sleep(0.15)

    # Still loading a large blocklist after timeout: check one last time if alive.
    rc = proc.poll()
    if rc is not None:
        pf.unlink(missing_ok=True)
        tail = _tail_log(lf)
        detail = f"\n{tail}" if tail else ""
        raise RuntimeError(
            f"PyBlocker daemon exited during startup (code {rc}). Check {lf}{detail}"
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
    "is_termux_proot",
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
