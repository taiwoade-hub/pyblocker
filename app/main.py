"""PyBlocker CLI — `pyblocker` opens the TUI; subcommands expose automation."""
from __future__ import annotations
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel

from .blocker.engine import PyBlockerEngine
from .core.config import load_config
from .core.constants import VERSION
from .core.types import RuleType
from .dns.protocol import (normalize_domain, parse_duration, parse_dt,
                          parse_hhmm, parse_md)
from .logging.logger import setup_logging
from .tui.app import run_tui

app = typer.Typer(add_completion=False,
                  help="PyBlocker — TUI-first network-wide DNS firewall.")
console = Console()

_state = {"config": None, "engine": None}


def get_engine() -> PyBlockerEngine:
    if _state["engine"] is None:
        setup_logging()
        _state["engine"] = PyBlockerEngine(load_config(_state["config"]))
    return _state["engine"]


@app.callback(invoke_without_command=True)
def cli(ctx: typer.Context,
        config: Optional[Path] = typer.Option(
            None, "--config", "-c", envvar="PYBLOCKER_CONFIG",
            help="Path to config.yaml"),
        version: bool = typer.Option(False, "--version", "-V",
                                     help="Show version and exit")):
    if version:
        console.print(f"PyBlocker {VERSION}")
        raise typer.Exit()
    if config:
        _state["config"] = str(config)
    if ctx.invoked_subcommand is None:
        run_tui(get_engine())


@app.command()
def status():
    """Show firewall / engine status."""
    e = get_engine()
    from .tui.widgets.status import render_firewall_banner, render_status_panel
    console.print(render_firewall_banner(e))
    console.print(render_status_panel(e))


@app.command("list")
def list_rules(domain: Optional[str] = typer.Option(None, "--domain", "-d")):
    """List all block rules."""
    from .tui.widgets.tables import rules_table
    rows = get_engine().list_rules(domain)
    console.print(rules_table(rows))
    console.print(f"[dim]{len(rows)} rule(s)[/]")


@app.command()
def add(domain: Optional[str] = typer.Argument(None),
        rule_type: str = typer.Option("forever", "--type", "-t"),
        duration: Optional[str] = typer.Option(None, "--duration"),
        start: Optional[str] = typer.Option(None, "--start"),
        end: Optional[str] = typer.Option(None, "--end"),
        window: Optional[str] = typer.Option(None, "--time"),
        days: Optional[str] = typer.Option(None, "--days"),
        client: Optional[str] = typer.Option(None, "--client"),
        note: str = typer.Option("", "--note")):
    """Add a block rule (interactive if no domain given)."""
    e = get_engine()
    if domain is None:
        from .tui.commands import add_rule_interactive
        add_rule_interactive(e, console)
        return
    try:
        rt = RuleType(rule_type)
    except ValueError:
        raise typer.BadParameter(
            f"type must be one of: {', '.join(t.value for t in RuleType)}")
    kw = {}
    now = datetime.now()
    try:
        if rt is RuleType.TEMPORARY:
            if not duration:
                raise typer.BadParameter("--duration required for temporary rules")
            d = parse_duration(duration)
            kw.update(start_at=now, end_at=now + d)
        elif rt is RuleType.SCHEDULED:
            if not (start and end):
                raise typer.BadParameter(
                    "--start and --end required for scheduled rules")
            kw.update(start_at=parse_dt(start), end_at=parse_dt(end))
        elif rt in (RuleType.DAILY, RuleType.WEEKLY):
            if not window or window.count("-") != 1:
                raise typer.BadParameter("--time HH:MM-HH:MM required")
            s, t = window.split("-")
            rec = {"start_time": parse_hhmm(s).strftime("%H:%M"),
                   "end_time": parse_hhmm(t).strftime("%H:%M")}
            if rt is RuleType.WEEKLY:
                if not days:
                    raise typer.BadParameter("--days required for weekly rules")
                wd = {"mon": 0, "tue": 1, "wed": 2, "thu": 3,
                      "fri": 4, "sat": 5, "sun": 6}
                try:
                    rec["weekdays"] = sorted(
                        wd[d.strip().lower()] for d in days.split(",") if d.strip())
                except KeyError as exc:
                    raise typer.BadParameter(f"unknown weekday {exc}")
            kw.update(recurrence=rec)
        elif rt is RuleType.MONTHLY:
            if not window or window.count("-") != 1:
                raise typer.BadParameter("--time 1-31 (day range) required")
            sd, ed = window.split("-")
            kw.update(recurrence={"start_day": int(sd), "end_day": int(ed)})
        elif rt is RuleType.YEARLY:
            if not window or window.count("-") != 3:
                raise typer.BadParameter("--time MM-DD-MM-DD required")
            p = window.split("-")
            rec = {"start": list(parse_md(f"{p[0]}-{p[1]}")),
                   "end": list(parse_md(f"{p[2]}-{p[3]}")),
                   "every_year": True}
            if start:   # --start YYYY-MM-DD disables yearly repeat
                d0 = parse_dt(start)
                rec.update(every_year=False, start_year=d0.year, end_year=d0.year)
            kw.update(recurrence=rec)
    except ValueError as exc:
        raise typer.BadParameter(str(exc))
    try:
        norm_domain = normalize_domain(domain)
    except Exception as exc:
        raise typer.BadParameter(f"invalid domain: {exc}")
    rid = e.add_block(norm_domain, rt, scope="client" if client else "global",
                      client_ip=client, note=note, **kw)
    console.print(f"[green]✓[/] rule #{rid}: BLOCK [bold]{norm_domain}[/] "
                  f"[dim]({rt.value}{', client ' + client if client else ''})[/] "
                  "[dim]— entire subdomain tree covered[/]")


@app.command()
def remove(domain: str,
           password: Optional[str] = typer.Option(None, "--password", help="Admin password if locked")):
    """Remove block rule(s) for a domain (unblocks its whole subdomain tree)."""
    from .core.lock import require_unlock
    e = get_engine()
    require_unlock(e, "remove rule", password=password)
    norm_domain = normalize_domain(domain)
    n = e.remove_block(norm_domain)
    if n > 0:
        console.print(f"[green]✓[/] removed {n} rule(s) for [bold]{norm_domain}[/] — "
                      "subdomain tree now eligible for normal resolution")
    else:
        console.print(f"[yellow]! no active block rules found for [bold]{norm_domain}[/][/]")


@app.command()
def test(domain: str = typer.Argument(..., help="Domain name or URL to test"),
         client: Optional[str] = typer.Option(None, "--client", help="Client IP address to test against")):
    """Test resolution and firewall decision for a domain (without needing dig)."""
    import socket
    import time
    from dnslib import DNSRecord, DNSQuestion, QTYPE
    from .core.types import Action

    e = get_engine()
    try:
        norm = normalize_domain(domain)
    except Exception as ex:
        console.print(f"[red]Invalid domain:[/] {ex}")
        raise typer.Exit(1)

    t0 = time.perf_counter()
    decision = e.decide(norm, client_ip=client)
    eval_latency = (time.perf_counter() - t0) * 1000.0

    lines = [
        f"Domain       : [bold white]{norm}[/]",
        f"Client Scope : {client if client else 'Global (all clients)'}",
        f"Decision     : [{'red bold' if decision.action is Action.BLOCK else 'green bold'}]{decision.action.value.upper()}[/]",
    ]

    if decision.action is Action.BLOCK:
        reason = decision.reason or "rule"
        matched = decision.matched.domain if decision.matched else norm
        rid = decision.matched.rule_id if decision.matched else None
        rtype = decision.matched.rule_type if decision.matched else "rule"
        resp_type = e.config.blocking.response
        lines.append(f"Reason       : {reason} (matched [cyan]{matched}[/])")
        if rid:
            lines.append(f"Rule ID      : #{rid} ({rtype})")
        lines.append(f"DNS Response : [bold red]{resp_type.upper()}[/] " +
                     (f"({e.config.blocking.sinkhole_ipv4})" if resp_type == "sinkhole" else "(Non-Existent Domain)"))
        lines.append(f"Eval Time    : {eval_latency:.2f} ms")
        console.print(Panel("\n".join(lines), title="⛔ DNS FIREWALL — BLOCKED", border_style="red"))
    else:
        lines.append("Reason       : Allowed (no block rule matched)")
        if decision.doh_flagged:
            lines.append("DoH Notice   : [yellow]Domain is a known DoH provider (monitoring mode)[/]")
        from .dns.safesearch import safesearch_target
        ss_target = safesearch_target(norm) if e.config.family.safesearch else None
        if ss_target:
            lines.append(f"SafeSearch   : [cyan]CNAME → {ss_target}[/]")

        # Test upstream resolution
        try:
            q = DNSRecord(q=DNSQuestion(norm, QTYPE.A))
            t_up = time.perf_counter()
            resp_bytes = e.upstream.resolve(q.pack())
            up_lat = (time.perf_counter() - t_up) * 1000.0
            rec = DNSRecord.parse(resp_bytes)
            answers = [str(r.rdata) for r in rec.rr if r.rtype == QTYPE.A]
            if answers:
                lines.append(f"Upstream Ans : {', '.join(answers)}")
            else:
                lines.append(f"Upstream Ans : (no A records, rcode={rec.header.rcode})")
            lines.append(f"Upstream Lat : {up_lat:.1f} ms via {', '.join(e.config.dns.upstream)}")
        except Exception as ex:
            lines.append(f"Upstream Err : [yellow]{ex}[/]")

        lines.append(f"Eval Time    : {eval_latency:.2f} ms")
        console.print(Panel("\n".join(lines), title="✓ DNS FIREWALL — ALLOWED", border_style="green"))

    # Also test live server if running
    bound_host = e.config.dns.listen.host
    bound_port = e.config.dns.listen.port
    probe_host = "127.0.0.1" if bound_host in ("0.0.0.0", "") else bound_host
    try:
        probe_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe_s.settimeout(0.5)
        probe_q = DNSRecord(q=DNSQuestion(norm, QTYPE.A))
        probe_s.sendto(probe_q.pack(), (probe_host, bound_port))
        data, _ = probe_s.recvfrom(4096)
        probe_s.close()
        live_rec = DNSRecord.parse(data)
        rcode_str = "NXDOMAIN" if live_rec.header.rcode == 3 else ("NOERROR" if live_rec.header.rcode == 0 else f"RCODE {live_rec.header.rcode}")
        console.print(f"[dim]Live DNS Listener ({probe_host}:{bound_port}): [bold green]ONLINE[/] — returned {rcode_str}[/]")
    except Exception:
        console.print(f"[dim]Live DNS Listener ({bound_host}:{bound_port}): OFFLINE (run: ./pyblocker-run.sh serve -p {bound_port})[/]")


@app.command()
def logs(limit: int = typer.Option(30, "--limit", "-n"),
         action: Optional[str] = typer.Option(None, "--action")):
    """Show recent DNS activity."""
    from .tui.widgets.tables import logs_table
    console.print(logs_table(get_engine().recent_logs(limit, action)))


@app.command()
def serve(
    host: Optional[str] = typer.Option(None, "--host", "-h", help="Bind IP address (e.g. 0.0.0.0, LAN IP)"),
    port: Optional[int] = typer.Option(None, "--port", "-p", help="Listen port (default: 53)"),
    protect_host: bool = typer.Option(False, "--protect-host", help="Automatically route this PC's local DNS through PyBlocker while running"),
):
    """Run the DNS server in the foreground (needs privileges for port 53)."""
    e = get_engine()
    target_host = host or e.config.dns.listen.host
    target_port = int(port or e.config.dns.listen.port)

    if protect_host:
        from .network.firewall import is_admin
        if not is_admin():
            console.print("[yellow]! Note: --protect-host requires root privileges to configure local system DNS[/]")

    try:
        e.serve(host=target_host, port=target_port, protect_host=protect_host)
    except Exception as exc:
        from .core.exceptions import AdminRequiredError, ServerError
        if not isinstance(exc, (AdminRequiredError, ServerError)):
            raise
        if isinstance(exc, ServerError) and "already in use" in str(exc):
            message = (
                f"[bold red]Cannot bind [white]{target_host}:{target_port}[/][/bold red]\n\n"
                "Another DNS service is already using this address.\n\n"
                "Check the owner with: [bold]sudo ss -ltnup | grep :53[/]\n"
                f"Use a free port (-p 5353), or configure PyBlocker to bind to your LAN IP."
            )
        elif isinstance(exc, AdminRequiredError):
            message = (
                f"[bold red]Cannot bind [white]{target_host}:{target_port}[/][/bold red]\n\n"
                f"Port {target_port} requires administrator privileges on Linux.\n\n"
                f"[bold]Run with privileges:[/] sudo ./pyblocker-run.sh serve\n"
                f"[bold]Or use an unprivileged port:[/] ./pyblocker-run.sh serve -p 5353\n"
                "then point your DNS client or dig at that port."
            )
        else:
            message = f"[bold red]{exc}[/]"
        console.print(Panel(
            message,
            title="DNS SERVER NOT STARTED", border_style="red", padding=(1, 2)))
        raise typer.Exit(code=1)


@app.command("protect-host")
def protect_host_cmd(interface: Optional[str] = typer.Option(None, "--interface", "-i", help="Network interface to configure")):
    """Direct this computer's local DNS resolver to PyBlocker (requires root)."""
    _require_admin("protect-host")
    from .network.dns_config import set_host_dns
    applied = set_host_dns(server="127.0.0.1", interface=interface)
    console.print("[green]✓ Host system DNS now points to PyBlocker (127.0.0.1)[/]")
    for c in applied:
        console.print(f"  [dim]{c}[/]")


@app.command("unprotect-host")
def unprotect_host_cmd(
    interface: Optional[str] = typer.Option(None, "--interface", "-i", help="Network interface to revert"),
    password: Optional[str] = typer.Option(None, "--password", help="Admin password if locked"),
):
    """Restore this computer's local DNS resolver to original DHCP/system DNS (requires root)."""
    from .core.lock import require_unlock
    require_unlock(get_engine(), "unprotect-host", password=password)
    _require_admin("unprotect-host")
    from .network.dns_config import restore_host_dns
    applied = restore_host_dns(interface=interface)
    console.print("[green]✓ Host system DNS restored to default DHCP/system resolver[/]")
    for c in applied:
        console.print(f"  [dim]{c}[/]")


@app.command("phone-guide")
def phone_guide():
    """Show step-by-step instructions to configure your phone (Android/iOS) to use PyBlocker."""
    from .network.interfaces import primary_interface, primary_ip
    pip = primary_ip() or "10.11.13.226"
    pif = primary_interface() or "wlp0s20f3"

    guide_text = (
        f"[bold cyan]HOW TO ROUTE YOUR PHONE THROUGH PYBLOCKER ON WI-FI[/bold cyan]\n\n"
        f"Your computer is acting as the DNS firewall at LAN IP: [bold green]{pip}[/] [dim](interface {pif})[/]\n\n"
        f"[bold yellow]Option 1: Android (Phone Hotspot or Shared Wi-Fi)[/bold yellow]\n"
        f"  1. On your phone, go to [bold]Settings → Wi-Fi[/] (or Connections → Wi-Fi).\n"
        f"  2. Tap the [bold]Gear icon ⚙️[/] next to your current Wi-Fi network.\n"
        f"  3. Tap [bold]Edit ✏️[/] (or [bold]Advanced options[/]).\n"
        f"  4. Change [bold]IP settings[/] from [italic]DHCP[/] to [bold]Static[/].\n"
        f"     • Keep your existing IP address and Gateway unchanged.\n"
        f"     • Set [bold]DNS 1[/] to: [bold green]{pip}[/]\n"
        f"  5. Tap [bold]Save[/].\n\n"
        f"[bold yellow]Option 2: iPhone / iPad (iOS)[/bold yellow]\n"
        f"  1. Open [bold]Settings → Wi-Fi[/].\n"
        f"  2. Tap the blue info icon [bold]ⓘ[/] next to the connected Wi-Fi.\n"
        f"  3. Scroll down and tap [bold]Configure DNS[/].\n"
        f"  4. Switch from [italic]Automatic[/] to [bold]Manual[/].\n"
        f"  5. Delete existing DNS servers, tap [bold]+ Add Server[/], and enter: [bold green]{pip}[/]\n"
        f"  6. Tap [bold]Save[/] in the top right.\n\n"
        f"[bold yellow]Important: Disable Browser 'Secure DNS' (DoH)[/bold yellow]\n"
        f"  On your phone browser (Chrome/Edge/Brave):\n"
        f"  Open [bold]Settings → Privacy and security → Use secure DNS[/] and toggle it [bold]OFF[/].\n"
        f"  This prevents the browser from bypassing your local firewall via HTTPS to Google/Cloudflare.\n\n"
        f"[dim]Once connected, all DNS queries from your phone will be filtered and logged in:[/] [bold]./pyblocker-run.sh clients[/]"
    )
    console.print(Panel(guide_text, title="📱 MOBILE WI-FI FIREWALL SETUP", border_style="cyan"))


@app.command()
def clients():
    """List known clients."""
    from .tui.widgets.tables import clients_table
    e = get_engine()
    console.print(clients_table(e.list_clients(),
                                {s["ip"]: s for s in e.per_client_stats()}))


@app.command()
def categories(name: Optional[str] = typer.Option(None, "--name"),
               import_path: Optional[str] = typer.Option(None, "--import"),
               toggle: Optional[str] = typer.Option(None, "--toggle",
                                                   help="on|off"),
               password: Optional[str] = typer.Option(None, "--password", help="Admin password if locked")):
    """Manage categories."""
    e = get_engine()
    if name and import_path:
        n = e.import_category(name, import_path)
        console.print(f"[green]✓ imported {n:,} domains into {name}[/]")
    elif name and toggle:
        if toggle == "off":
            from .core.lock import require_unlock
            require_unlock(e, f"disable category {name}", password=password)
        rows = {c["name"]: c for c in e.list_categories()}
        if name not in rows:
            console.print(f"[red]unknown category {name}[/]")
            raise typer.Exit(1)
        e.toggle_category(rows[name]["id"], toggle == "on")
        console.print(f"[green]✓ {name} → {toggle}[/]")
    else:
        from .tui.widgets.tables import categories_table
        console.print(categories_table(e.list_categories()))


def _service_data_dir() -> str:
    import os
    import pwd
    from .core.constants import DATA_DIR
    env = os.environ.get("PYBLOCKER_DATA")
    if env:
        return env
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            home = pwd.getpwnam(sudo_user).pw_dir
            return str(Path(home) / ".local" / "share" / "pyblocker")
        except KeyError:
            pass
    return str(DATA_DIR)


def _service_unit() -> str:
    import shutil
    exe = shutil.which("pyblocker") or f"{sys.executable} -m app.main"
    config_path = Path(__file__).resolve().parents[1] / "config" / "config.yaml"
    data_dir = _service_data_dir()
    return (
        "[Unit]\n"
        "Description=PyBlocker Network DNS Firewall\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        f"Environment=PYBLOCKER_DATA={data_dir}\n"
        f"Environment=PYBLOCKER_CONFIG={config_path}\n"
        f"ExecStart={exe} --config {config_path} serve --protect-host\n"
        "Restart=always\n"
        "RestartSec=3\n"
        "User=root\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _update_service_unit() -> str:
    import shutil
    exe = shutil.which("pyblocker") or f"{sys.executable} -m app.main"
    config_path = Path(__file__).resolve().parents[1] / "config" / "config.yaml"
    data_dir = _service_data_dir()
    return (
        "[Unit]\n"
        "Description=PyBlocker Weekly Blocklist Update\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"Environment=PYBLOCKER_DATA={data_dir}\n"
        f"Environment=PYBLOCKER_CONFIG={config_path}\n"
        f"ExecStart={exe} --config {config_path} family-update\n"
        "User=root\n"
    )


def _update_timer_unit() -> str:
    return (
        "[Unit]\n"
        "Description=Weekly PyBlocker Family Shield Blocklist Update\n\n"
        "[Timer]\n"
        "OnCalendar=weekly\n"
        "Persistent=true\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def _require_admin(action: str) -> None:
    from .network.firewall import is_admin
    if is_admin():
        return
    if sys.platform == "win32":
        hint = "Open PowerShell as Administrator and run the command again."
    else:
        hint = f"Run it with sudo: sudo pyblocker {action}"
    console.print(Panel(
        f"[bold red]{action.capitalize()} requires administrator privileges.[/]\n\n"
        f"{hint}", title="ADMINISTRATOR PRIVILEGES REQUIRED",
        border_style="red", padding=(1, 2)))
    raise typer.Exit(code=1)


@app.command()
def install():
    """Install as a system service (systemd on Linux)."""
    import subprocess
    if sys.platform != "linux":
        console.print("[yellow]Windows: register a scheduled task or use NSSM:\n"
                      f'  nssm install PyBlocker "{sys.executable}" '
                      f'"-m app.main serve"[/]')
        raise typer.Exit(0)
    _require_admin("install")
    Path("/etc/systemd/system/pyblocker.service").write_text(_service_unit())
    Path("/etc/systemd/system/pyblocker-update.service").write_text(_update_service_unit())
    Path("/etc/systemd/system/pyblocker-update.timer").write_text(_update_timer_unit())
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "pyblocker"], check=True)
    subprocess.run(["systemctl", "restart", "pyblocker"], check=True)
    subprocess.run(["systemctl", "enable", "pyblocker-update.timer"], check=True)
    subprocess.run(["systemctl", "restart", "pyblocker-update.timer"], check=True)
    console.print("[green]✓ installed & started pyblocker.service and pyblocker-update.timer[/]")


@app.command()
def start():
    """Start the system service."""
    import subprocess
    _require_admin("start")
    result = subprocess.run(["systemctl", "start", "pyblocker"], check=False,
                            capture_output=True, text=True)
    if result.returncode:
        console.print(f"[red]service start failed:[/] {result.stderr.strip()}")
        raise typer.Exit(code=result.returncode)
    console.print("[green]✓ service started[/]")


@app.command()
def stop(password: Optional[str] = typer.Option(None, "--password", help="Admin password if locked")):
    """Stop the system service."""
    import subprocess
    from .core.lock import require_unlock
    require_unlock(get_engine(), "stop service", password=password)
    _require_admin("stop")
    result = subprocess.run(["systemctl", "stop", "pyblocker"], check=False,
                            capture_output=True, text=True)
    if result.returncode:
        console.print(f"[red]service stop failed:[/] {result.stderr.strip()}")
        raise typer.Exit(code=result.returncode)
    console.print("[green]✓ service stopped[/]")


@app.command()
def uninstall(password: Optional[str] = typer.Option(None, "--password", help="Admin password if locked")):
    """Remove the system service."""
    import subprocess
    from .core.lock import require_unlock
    if sys.platform != "linux":
        console.print("[yellow]Service removal is managed by the Windows service tool.[/]")
        raise typer.Exit(0)
    require_unlock(get_engine(), "uninstall service", password=password)
    _require_admin("uninstall")
    subprocess.run(["systemctl", "disable", "--now", "pyblocker-update.timer"],
                   check=False)
    subprocess.run(["systemctl", "disable", "--now", "pyblocker"],
                   check=False)
    Path("/etc/systemd/system/pyblocker-update.timer").unlink(missing_ok=True)
    Path("/etc/systemd/system/pyblocker-update.service").unlink(missing_ok=True)
    Path("/etc/systemd/system/pyblocker.service").unlink(missing_ok=True)
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    console.print("[green]✓ service removed[/]")


@app.command()
def doctor():
    """Diagnose the installation, network, and DNS environment."""
    import os
    import socket
    from .core.constants import DB_PATH
    from .network.firewall import is_admin
    from .network.interfaces import primary_interface, primary_ip

    e = get_engine()
    checks = []
    checks.append(("Python", sys.version.split()[0], True))
    checks.append(("Admin/root", "yes" if is_admin() else "no (port 53 requires root; port 5353 does not)", is_admin()))

    # Network info
    pip = primary_ip() or "unknown"
    pif = primary_interface() or "unknown"
    checks.append(("Primary LAN IP", f"{pip} (interface {pif})", bool(primary_ip())))

    # Database check
    db_ok = os.access(DB_PATH.parent, os.W_OK) and (not DB_PATH.exists() or os.access(DB_PATH, os.W_OK))
    checks.append(("Database", f"{DB_PATH} ({'writable' if db_ok else 'permission error'})", db_ok))

    # Port check
    port = e.config.dns.listen.port
    host = e.config.dns.listen.host
    test_host = host if host not in ("auto", "") else "0.0.0.0"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((test_host, port))
        s.close()
        checks.append((f"Port {port} ({test_host})", "available", True))
    except OSError as ex:
        resolved_note = ""
        if port == 53 and sys.platform == "linux":
            try:
                s_res = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s_res.bind(("127.0.0.53", 53))
                s_res.close()
            except OSError:
                resolved_note = " — systemd-resolved active on 127.0.0.53"
        checks.append((f"Port {port} ({test_host})", f"unavailable ({ex}){resolved_note}", e.is_running()))

    # Upstream check
    try:
        q = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
             b"\x07example\x03com\x00\x00\x01\x00\x01")
        resp = e.upstream.resolve(q)
        checks.append(("Upstream DNS", f"OK ({len(resp)} bytes via {', '.join(e.config.dns.upstream)})", bool(resp)))
    except Exception as ex:
        checks.append(("Upstream DNS", f"FAILED: {ex}", False))

    # Host Protection check
    from .network.dns_config import is_host_protected, current_resolvers
    res = current_resolvers()
    prot = is_host_protected()
    checks.append(("Host Resolver", f"{', '.join(res) if res else 'system default'} ({'routed to PyBlocker' if prot else 'direct / not routed'})", True))

    for name, detail, ok in checks:
        console.print(f"[{'green' if ok else 'red'}]{'✓' if ok else '✗'}[/] "
                      f"[bold]{name}:[/] {detail}")


@app.command()
def lock(password: Optional[str] = typer.Option(None, "--password", help="Set password non-interactively")):
    """Lock Family Shield settings with an admin password."""
    from .core.lock import is_locked, require_unlock, set_password
    e = get_engine()
    if is_locked(e):
        require_unlock(e, "change lock password")
    pw = password
    if not pw:
        pw = typer.prompt("New Family Shield password", hide_input=True, confirmation_prompt=True)
    try:
        set_password(e, pw)
    except ValueError as exc:
        console.print(f"[red]✗ {exc}[/]")
        raise typer.Exit(1)
    console.print("[green]✓ Family Shield is now locked with an admin password.[/]")


@app.command()
def unlock(password: Optional[str] = typer.Option(None, "--password", help="Current admin password")):
    """Remove the Family Shield admin password lock."""
    from .core.lock import clear, is_locked, require_unlock
    e = get_engine()
    if not is_locked(e):
        console.print("[yellow]! Family Shield is not currently locked.[/]")
        return
    require_unlock(e, "unlock Family Shield", password=password)
    clear(e)
    console.print("[green]✓ Family Shield unlocked.[/]")


@app.command("family-enable")
def family_enable(
    skip_extension: bool = typer.Option(False, "--skip-extension", help="Skip rebuilding browser extension rules"),
):
    """Download adult/ad blocklists, enable SafeSearch & keyword filtering, and build extension rules."""
    from .blocker.blocklists import update_lists
    from .core.config import save_config
    from .extension.builder import build_extension
    from .network import browser_policy
    from .network.firewall import is_admin

    e = get_engine()
    console.print("[cyan]▸ Updating adult and ad-network blocklists...[/]")
    counts = update_lists(
        e,
        progress=lambda name, msg: console.print(f"  [dim]{name}:[/] {msg}"),
    )

    cfg = e.config.model_copy(deep=True)
    cfg.family.keyword_filter = True
    cfg.family.safesearch = True
    cfg.dns.upstream = ["1.1.1.3:53", "1.0.0.3:53"]
    e.update_config(cfg)
    cfg_path = save_config(cfg, _state["config"])

    total_cats = sum(
        c["domains"] for c in e.list_categories() if c["enabled"]
    )
    console.print(f"[green]✓ Blocklists active:[/] {total_cats:,} total enabled category domains")
    console.print(f"[green]✓ SafeSearch & keyword filter enabled[/] (config saved to {cfg_path})")
    console.print(f"[green]✓ Upstream DNS set to Cloudflare for Families[/] (1.1.1.3:53, 1.0.0.3:53)")

    if not skip_extension:
        ext_res = build_extension(e)
        console.print(
            f"[green]✓ Extension rebuilt:[/] {ext_res['domains']:,} domains "
            f"in {len(ext_res['adult_files'])} adult ruleset(s) ({ext_res['out_dir']})"
        )

    if is_admin():
        applied = browser_policy.apply()
        console.print(f"[green]✓ Browser policies applied ({len(applied)} file(s))[/]")
    else:
        console.print(
            "[yellow]! Run[/] [bold]sudo ./pyblocker-run.sh browser-policy apply[/] "
            "[yellow]to lock down browser DoH & Incognito mode.[/]"
        )
    for name, n in counts.items():
        console.print(f"  [dim]{name}: +{n:,} newly imported[/]")


@app.command("family-update")
def family_update():
    """Re-download adult/ad blocklists and rebuild browser extension rules."""
    from .blocker.blocklists import update_lists
    from .extension.builder import build_extension

    e = get_engine()
    counts = update_lists(
        e,
        progress=lambda name, msg: console.print(f"  [dim]{name}:[/] {msg}"),
    )
    ext_res = build_extension(e)
    total_cats = sum(c["domains"] for c in e.list_categories() if c["enabled"])
    console.print(
        f"[green]✓ Updated lists ({total_cats:,} active domains); "
        f"extension rebuilt ({ext_res['domains']:,} domains)[/]"
    )
    for name, n in counts.items():
        console.print(f"  [dim]{name}: +{n:,} newly imported[/]")


@app.command("family-disable")
def family_disable(password: Optional[str] = typer.Option(None, "--password", help="Admin password if locked")):
    """Disable Family Shield categories, SafeSearch, and keyword filtering."""
    from .blocker.blocklists import ADULT_LISTS
    from .core.config import save_config
    from .core.lock import require_unlock

    e = get_engine()
    require_unlock(e, "disable Family Shield", password=password)
    target_names = set(ADULT_LISTS.keys()) | {"adult-ads"}
    for c in e.list_categories():
        if (c["name"] in target_names or c["name"].lower().startswith("adult")) and c["enabled"]:
            e.categories_repo.set_enabled(c["id"], False)
    e.reload()

    cfg = e.config.model_copy(deep=True)
    cfg.family.keyword_filter = False
    cfg.family.safesearch = False
    e.update_config(cfg)
    save_config(cfg, _state["config"])
    console.print("[green]✓ Family Shield disabled.[/]")


@app.command("family-status")
def family_status():
    """Show Family Shield protection status (lists, SafeSearch, keywords, lock, browser policies)."""
    from rich.table import Table
    from .core.lock import is_locked
    from .network import browser_policy

    e = get_engine()
    cats = [
        c for c in e.list_categories()
        if c["name"].lower().startswith("adult") or c["name"] == "ads-stevenblack"
    ]
    tbl = Table(title="Family Shield Blocklist Categories")
    tbl.add_column("Category")
    tbl.add_column("Enabled")
    tbl.add_column("Domains", justify="right")
    for c in cats:
        tbl.add_row(
            c["name"],
            "[green]ON[/]" if c["enabled"] else "[dim]OFF[/]",
            f"{c['domains']:,}",
        )
    console.print(tbl)
    console.print(
        f"SafeSearch     : {'[green]ON[/]' if e.config.family.safesearch else '[dim]OFF[/]'}\n"
        f"Keyword Filter : {'[green]ON[/]' if e.config.family.keyword_filter else '[dim]OFF[/]'}\n"
        f"Upstreams      : {', '.join(e.config.dns.upstream)}\n"
        f"Admin Lock     : {'[green]LOCKED[/]' if is_locked(e) else '[yellow]UNLOCKED[/]'}"
    )
    pols = browser_policy.status()
    active_pols = [p["browser"] for p in pols if p["active"]]
    console.print(
        f"Browser Policy : {', '.join(active_pols) if active_pols else '[dim]not applied[/]'}"
    )


@app.command("browser-policy")
def browser_policy_cmd(
    action: str = typer.Argument(..., help="apply | remove | status"),
    password: Optional[str] = typer.Option(None, "--password", help="Admin password if locked (for remove)"),
):
    """Manage OS-level browser policies (disables DoH bypass and Incognito mode)."""
    from .core.lock import require_unlock
    from .network import browser_policy

    act = action.strip().lower()
    if act == "status":
        for row in browser_policy.status():
            flag = "[green]ACTIVE[/]" if row["active"] else "[dim]inactive[/]"
            console.print(f"{row['browser']:20s} {flag}  [dim]{row['path']}[/]")
        return
    if act == "apply":
        _require_admin("browser-policy apply")
        paths = browser_policy.apply()
        console.print(f"[green]✓ Applied browser policies ({len(paths)} file(s)):[/]")
        for p in paths:
            console.print(f"  [dim]{p}[/]")
        return
    if act == "remove":
        require_unlock(get_engine(), "remove browser policy", password=password)
        _require_admin("browser-policy remove")
        paths = browser_policy.remove()
        console.print(f"[green]✓ Removed browser policies ({len(paths)} file(s)).[/]")
        return
    raise typer.BadParameter("action must be one of: apply, remove, status")


@app.command("extension-build")
def extension_build(
    out: Optional[Path] = typer.Option(None, "--out", help="Output directory (default: pyblocker/extension)"),
    max_domains: int = typer.Option(300_000, "--max-domains", help="Max adult domains in extension rulesets"),
):
    """Generate browser extension declarativeNetRequest rulesets."""
    from .extension.builder import build_extension
    e = get_engine()
    res = build_extension(e, out_dir=out, max_domains=max_domains)
    console.print(
        f"[green]✓ Extension built in {res['out_dir']}:[/] "
        f"{res['domains']:,} domain(s) across {res['rulesets']} ruleset(s)"
    )


def cli_entry():
    app()


if __name__ == "__main__":
    cli_entry()
