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
    from .core.constants import has_systemd, is_termux
    e = get_engine()
    from .tui.widgets.status import render_firewall_banner, render_status_panel
    console.print(render_firewall_banner(e))
    console.print(render_status_panel(e))
    if is_termux() or (sys.platform == "linux" and not has_systemd()):
        from .network.termux import is_daemon_running, log_file
        running, pid = is_daemon_running()
        label = "Termux" if is_termux() else "Background"
        if running:
            console.print(f"[green]✓ {label} daemon:[/] RUNNING (PID {pid}, log: {log_file()})")
        else:
            console.print(f"[yellow]○ {label} daemon:[/] STOPPED (start with: ./pyblocker-run.sh start)")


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
        ss_target = (
            safesearch_target(norm, youtube_mode=e.config.family.youtube_restricted)
            if e.config.family.safesearch
            else None
        )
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
    from .core.constants import is_termux
    from .network.firewall import can_bind_privileged_port
    from .network.termux import default_termux_port
    bound_host = e.config.dns.listen.host
    bound_port = e.config.dns.listen.port
    if is_termux() and not can_bind_privileged_port(bound_port) and bound_port < 1024:
        bound_port = default_termux_port()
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
    port: Optional[int] = typer.Option(None, "--port", "-p", help="Listen port (default: 53, or 5353 on non-root Termux)"),
    protect_host: bool = typer.Option(False, "--protect-host", help="Automatically route this PC's local DNS through PyBlocker while running"),
):
    """Run the DNS server in the foreground (port 53 needs root; Termux auto-uses 5353)."""
    from .core.constants import is_termux, is_termux_proot
    from .network.firewall import can_bind_privileged_port, is_admin
    from .network.termux import acquire_wake_lock, default_termux_port, release_wake_lock

    e = get_engine()
    target_host = host or e.config.dns.listen.host
    target_port = int(port if port is not None else e.config.dns.listen.port)
    in_termux = is_termux()
    effective_protect = protect_host
    real_priv = can_bind_privileged_port(target_port)

    if in_termux and not real_priv and port is None and target_port < 1024:
        target_port = default_termux_port()
        env_label = "Termux proot (Android)" if is_termux_proot() else "Termux (non-root)"
        console.print(
            f"[cyan]ℹ {env_label} detected: listening on unprivileged port {target_port}[/]"
        )

    if protect_host:
        if in_termux and not real_priv:
            effective_protect = False
            console.print(
                "[yellow]! Android/Termux cannot edit Android system DNS without real root. "
                "Run './pyblocker-run.sh termux-guide' for phone routing steps.[/]"
            )
        elif not is_admin():
            console.print("[yellow]! Note: --protect-host requires root privileges to configure local system DNS[/]")

    wake_locked = acquire_wake_lock() if in_termux else False
    try:
        e.serve(host=target_host, port=target_port, protect_host=effective_protect)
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
            hint_cmd = (
                "./pyblocker-run.sh serve -p 5353"
                if in_termux
                else "sudo ./pyblocker-run.sh serve"
            )
            message = (
                f"[bold red]Cannot bind [white]{target_host}:{target_port}[/][/bold red]\n\n"
                f"Port {target_port} requires administrator/root privileges.\n\n"
                f"[bold]Recommended command:[/] {hint_cmd}\n"
                f"[bold]Or use an unprivileged port:[/] ./pyblocker-run.sh serve -p 5353"
            )
        else:
            message = f"[bold red]{exc}[/]"
        console.print(Panel(
            message,
            title="DNS SERVER NOT STARTED", border_style="red", padding=(1, 2)))
        raise typer.Exit(code=1)
    finally:
        if wake_locked:
            release_wake_lock()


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


@app.command("termux-guide")
def termux_guide():
    """Show step-by-step instructions to run and route Android traffic through Termux PyBlocker."""
    from .core.constants import is_termux_proot
    from .network.interfaces import primary_ip
    from .network.termux import default_termux_port

    pip = primary_ip() or "127.0.0.1"
    port = default_termux_port()
    env_note = "Termux proot-distro (Ubuntu/Linux on Android)" if is_termux_proot() else "Termux (Android)"
    guide_text = (
        f"[bold cyan]RUNNING PYBLOCKER ON ANDROID ({env_note.upper()})[/bold cyan]\n\n"
        f"Local DNS Server  : [bold green]127.0.0.1:{port}[/] [dim](LAN IP: {pip}:{port})[/]\n"
        f"Covers ALL Apps   : Chrome · Brave · Firefox · Edge · Opera · Samsung Internet · Incognito\n\n"
        f"[bold yellow]Step 1: Enable & Start PyBlocker on Your Phone[/bold yellow]\n"
        f"  [bold]./pyblocker-run.sh family-enable[/]   # adult/ad/proxy lists, Permanent SafeSearch & lock\n"
        f"  [bold]./pyblocker-run.sh install[/]         # background DNS on port {port} + Termux:Boot\n"
        f"  [bold]./pyblocker-run.sh update[/]          # easy 1-command code + blocklist update anytime\n\n"
        f"[bold yellow]Step 2: Route ALL Phone Browsers (Normal + Incognito) — Pick A or B[/bold yellow]\n"
        f"  [bold green]Option A — Full PyBlocker Filtering (No Root, Works in Every Browser & Incognito):[/]\n"
        f"    1. Install a free local-VPN DNS app supporting custom ports:\n"
        f"       • [bold]personalDNSfilter[/] (F-Droid / Play Store), [bold]Nebulo[/], or [bold]RethinkDNS[/]\n"
        f"    2. Set upstream DNS to: [bold green]127.0.0.1:{port}[/]\n"
        f"    3. Turn the local VPN ON — every browser, app, and Incognito tab now obeys\n"
        f"       PyBlocker blocklists, Permanent SafeSearch, and YouTube Restricted Mode!\n"
        f"    4. Disable browser 'Use secure DNS' (DoH) in Chrome / Brave / Edge / Firefox settings.\n\n"
        f"  [bold green]Option B — Built-in Android Private DNS (Zero Extra Apps, Always-On):[/]\n"
        f"    Settings → Network & internet → [bold]Private DNS[/] → Private DNS provider hostname:\n"
        f"    • [bold green]family.cloudflare-dns.com[/]  (blocks adult + malware)\n"
        f"    • [bold green]family-filter-dns.cleanbrowsing.org[/]  (adult + SafeSearch + YouTube Strict)\n\n"
        f"  [bold green]Option C — Rooted Android (tsu):[/]\n"
        f"    Run [bold]tsu -c './pyblocker-run.sh serve -p 53'[/] to bind standard port 53 directly.\n\n"
        f"[bold yellow]Parental Tips (Permanent 3-Layer Phone Lockdown)[/bold yellow]\n"
        f"  • Enable cooling-off lockdown: [bold]./pyblocker-run.sh lockdown enable --delay 24h[/]\n"
        f"  • Install [bold]Termux:Boot[/] (F-Droid) & disable Android Battery Optimization for Termux.\n"
        f"  • Enable Android [bold]Always-on VPN[/] + [bold]Block connections without VPN[/] for your DNS app.\n"
        f"  • Set Private DNS fallback to [bold]family-filter-dns.cleanbrowsing.org[/] & lock Settings with Family Link / PIN.\n"
        f"  • Change/reset password: [bold]./pyblocker-run.sh lock[/] or [bold]./pyblocker-run.sh lock --reset[/]"
    )
    console.print(Panel(guide_text, title="📱 TERMUX (ANDROID) SETUP GUIDE", border_style="cyan"))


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
    project_dir = Path(__file__).resolve().parents[1]
    venv_py = project_dir / ".venv" / "bin" / "python"
    if venv_py.is_file():
        exe = f"{venv_py} -m app.main"
    else:
        exe = shutil.which("pyblocker") or f"{sys.executable} -m app.main"
    config_path = project_dir / "config" / "config.yaml"
    data_dir = _service_data_dir()
    return (
        "[Unit]\n"
        "Description=PyBlocker Network DNS Firewall\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "StartLimitIntervalSec=0\n\n"
        "[Service]\n"
        f"WorkingDirectory={project_dir}\n"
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
    project_dir = Path(__file__).resolve().parents[1]
    venv_py = project_dir / ".venv" / "bin" / "python"
    if venv_py.is_file():
        exe = f"{venv_py} -m app.main"
    else:
        exe = shutil.which("pyblocker") or f"{sys.executable} -m app.main"
    config_path = project_dir / "config" / "config.yaml"
    data_dir = _service_data_dir()
    return (
        "[Unit]\n"
        "Description=PyBlocker Weekly Blocklist Update\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "StartLimitIntervalSec=0\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"WorkingDirectory={project_dir}\n"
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
def install(
    port: Optional[int] = typer.Option(None, "--port", "-p", help="Listen port (Termux / non-systemd daemon default: 5353)"),
):
    """Install as a background service (systemd on Linux, daemon + Termux:Boot on Android)."""
    import subprocess
    from .core.constants import has_systemd, is_termux

    if is_termux() or (sys.platform == "linux" and not has_systemd()):
        from .network.firewall import can_bind_privileged_port
        from .network.termux import (
            default_termux_port,
            log_file,
            start_daemon,
            stop_daemon,
            write_boot_script,
        )
        project_dir = Path(__file__).resolve().parents[1]
        cfg_path = Path(_state["config"]) if _state["config"] else project_dir / "config" / "config.yaml"
        cfg_port = get_engine().config.dns.listen.port
        default_p = cfg_port if (cfg_port >= 1024 or can_bind_privileged_port(cfg_port)) else default_termux_port()
        target_port = int(port if port is not None else default_p)
        stop_daemon()
        try:
            pid = start_daemon(project_dir, port=target_port, config_path=cfg_path if cfg_path.exists() else None)
        except RuntimeError as exc:
            console.print(Panel(f"[bold red]{exc}[/]", title="DAEMON START FAILED", border_style="red"))
            raise typer.Exit(code=1)
        label = "Termux" if is_termux() else "Background"
        console.print(f"[green]✓ {label} daemon started (PID {pid}, port {target_port})[/]")
        if is_termux():
            boot_script = write_boot_script(project_dir, port=target_port)
            console.print(f"[green]✓ Termux:Boot script created:[/] {boot_script}")
            console.print(f"[dim]Logs: {log_file()} — run './pyblocker-run.sh termux-guide' for Android DNS routing.[/]")
        else:
            console.print(f"[dim]Logs: {log_file()} (systemd not active; running portable background daemon)[/]")
        return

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
def start(
    port: Optional[int] = typer.Option(None, "--port", "-p", help="Listen port (Termux / non-systemd daemon default: 5353)"),
):
    """Start the background service (systemd on Linux, background daemon on Termux)."""
    import subprocess
    from .core.constants import has_systemd, is_termux

    if is_termux() or (sys.platform == "linux" and not has_systemd()):
        from .network.firewall import can_bind_privileged_port
        from .network.termux import default_termux_port, log_file, start_daemon
        project_dir = Path(__file__).resolve().parents[1]
        cfg_path = Path(_state["config"]) if _state["config"] else project_dir / "config" / "config.yaml"
        cfg_port = get_engine().config.dns.listen.port
        default_p = cfg_port if (cfg_port >= 1024 or can_bind_privileged_port(cfg_port)) else default_termux_port()
        target_port = int(port if port is not None else default_p)
        try:
            pid = start_daemon(project_dir, port=target_port, config_path=cfg_path if cfg_path.exists() else None)
        except RuntimeError as exc:
            console.print(Panel(f"[bold red]{exc}[/]", title="DAEMON START FAILED", border_style="red"))
            raise typer.Exit(code=1)
        label = "Termux" if is_termux() else "Background"
        console.print(f"[green]✓ {label} daemon running (PID {pid}, port {target_port}, log: {log_file()})[/]")
        return

    _require_admin("start")
    result = subprocess.run(["systemctl", "start", "pyblocker"], check=False,
                            capture_output=True, text=True)
    if result.returncode:
        console.print(f"[red]service start failed:[/] {result.stderr.strip()}")
        raise typer.Exit(code=result.returncode)
    console.print("[green]✓ service started[/]")


@app.command()
def stop(password: Optional[str] = typer.Option(None, "--password", help="Admin password if locked")):
    """Stop the background service (prompts for password if locked)."""
    import subprocess
    from .core.constants import has_systemd, is_termux
    from .core.lock import require_unlock

    require_unlock(get_engine(), "stop service", password=password)
    if is_termux() or (sys.platform == "linux" and not has_systemd()):
        from .network.termux import stop_daemon
        stopped = stop_daemon()
        label = "Termux" if is_termux() else "Background"
        if stopped:
            console.print(f"[green]✓ {label} daemon stopped[/]")
        else:
            console.print(f"[yellow]! {label} daemon was not running[/]")
        return

    _require_admin("stop")
    result = subprocess.run(["systemctl", "stop", "pyblocker"], check=False,
                            capture_output=True, text=True)
    if result.returncode:
        console.print(f"[red]service stop failed:[/] {result.stderr.strip()}")
        raise typer.Exit(code=result.returncode)
    console.print("[green]✓ service stopped[/]")


@app.command()
def uninstall(password: Optional[str] = typer.Option(None, "--password", help="Admin password if locked")):
    """Remove the background service (prompts for password if locked)."""
    import subprocess
    from .core.constants import has_systemd, is_termux
    from .core.lock import require_unlock

    if is_termux() or (sys.platform == "linux" and not has_systemd()):
        require_unlock(get_engine(), "uninstall service", password=password)
        from .network.termux import uninstall_daemon
        uninstall_daemon()
        if is_termux():
            console.print("[green]✓ Termux daemon & Termux:Boot startup script removed[/]")
        else:
            console.print("[green]✓ Background daemon removed[/]")
        return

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
    import shutil
    import socket
    from .core.constants import data_dir, has_systemd, is_termux, is_termux_proot
    from .network.firewall import can_bind_privileged_port, is_admin
    from .network.interfaces import primary_interface, primary_ip

    e = get_engine()
    in_termux = is_termux()
    in_proot = is_termux_proot()
    db_path = data_dir() / "blocklist.db"
    checks = []
    checks.append(("Python", sys.version.split()[0], True))
    if in_termux:
        env_name = "Termux (Android) — proot Linux" if in_proot else "Termux (Android)"
        checks.append(("Environment", env_name, True))
        has_wl = bool(shutil.which("termux-wake-lock"))
        checks.append((
            "Wake lock",
            "available (termux-wake-lock)" if has_wl else "not installed (optional in proot; install termux-tools in host Termux)",
            True if in_proot else has_wl,
        ))
        from .network.termux import is_daemon_running
        running, pid = is_daemon_running()
        checks.append((
            "Termux Daemon",
            f"RUNNING (PID {pid})" if running else "stopped (run: ./pyblocker-run.sh install)",
            running,
        ))
    else:
        checks.append(("Admin/root", "yes" if is_admin() else "no (port 53 requires root; port 5353 does not)", is_admin()))

    # Network info
    pip = primary_ip() or "unknown"
    pif = primary_interface() or ("wlan0" if in_termux else "unknown")
    checks.append(("Primary LAN IP", f"{pip} (interface {pif})", bool(primary_ip())))

    # Database check
    db_ok = os.access(db_path.parent, os.W_OK) and (not db_path.exists() or os.access(db_path, os.W_OK))
    checks.append(("Database", f"{db_path} ({'writable' if db_ok else 'permission error'})", db_ok))

    # Port check
    port = e.config.dns.listen.port
    if (in_termux or (sys.platform == "linux" and not has_systemd())) and not can_bind_privileged_port(port) and port < 1024:
        from .network.termux import default_termux_port
        port = default_termux_port()
    host = e.config.dns.listen.host
    test_host = host if host not in ("auto", "") else "0.0.0.0"
    daemon_running = False
    daemon_listening = False
    if in_termux or (sys.platform == "linux" and not has_systemd()):
        from .network.termux import _probe_dns_listening, is_daemon_running as _tdr
        daemon_running, _ = _tdr()
        if daemon_running:
            daemon_listening = _probe_dns_listening(port)
    if daemon_listening:
        checks.append((f"Port {port} ({test_host})", "ONLINE (PyBlocker daemon listening)", True))
    else:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((test_host, port))
            s.close()
            checks.append((f"Port {port} ({test_host})", "available", True))
        except OSError as ex:
            resolved_note = ""
            if port == 53 and sys.platform == "linux" and not in_termux:
                try:
                    s_res = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s_res.bind(("127.0.0.53", 53))
                    s_res.close()
                except OSError:
                    resolved_note = " — systemd-resolved active on 127.0.0.53"
            elif in_termux and daemon_running:
                resolved_note = " — in use by running PyBlocker Termux daemon"
            checks.append((f"Port {port} ({test_host})", f"unavailable ({ex}){resolved_note}", e.is_running() or daemon_running))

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
    if prot:
        checks.append(("Host Resolver", f"{', '.join(res) if res else '127.0.0.1'} (routed to PyBlocker)", True))
    else:
        if in_termux:
            detail = (
                f"{', '.join(res) if res else 'Android default'} — NOT routed to PyBlocker yet! "
                f"Point personalDNSfilter/Nebulo/RethinkDNS to 127.0.0.1:{port} OR set Android Private DNS to "
                f"family-filter-dns.cleanbrowsing.org"
            )
        else:
            detail = f"{', '.join(res) if res else 'system default'} (not routed — run: sudo ./pyblocker-run.sh protect-host)"
        checks.append(("Host Resolver", detail, False))

    for name, detail, ok in checks:
        sym = "✓" if ok else ("!" if name == "Host Resolver" else "✗")
        col = "green" if ok else ("yellow" if name == "Host Resolver" else "red")
        console.print(f"[{col}]{sym}[/] "
                      f"[bold]{name}:[/] {detail}")


@app.command()
def lock(
    password: Optional[str] = typer.Option(None, "--password", help="Set new password non-interactively"),
    reset: bool = typer.Option(False, "--reset", help="Reset a forgotten password (requires sudo/admin on PC)"),
    show: bool = typer.Option(False, "--show", help="Show characters while typing your new password"),
):
    """Lock Family Shield settings with an admin password (or change/reset it)."""
    from .core.constants import is_termux
    from .core.lock import (
        is_locked,
        is_permanent_forever,
        prompt_new_password,
        require_unlock,
        set_password,
    )

    e = get_engine()
    if reset:
        if is_permanent_forever(e):
            console.print("[bold red]🔒 PERMANENT LOCKDOWN ACTIVE[/] — password reset is disabled.")
            raise typer.Exit(4)
        if not is_termux():
            _require_admin("reset lock password")
        elif sys.stdin.isatty() and password is None:
            if not typer.confirm("Reset the current Family Shield password and set a new one?", default=False):
                console.print("[yellow]Cancelled.[/]")
                raise typer.Exit(0)
    elif is_locked(e):
        require_unlock(e, "change lock password", enforce_delay=False)

    pw = password if password is not None else prompt_new_password(show=show)
    try:
        set_password(e, pw)
    except ValueError as exc:
        console.print(f"[red]✗ {exc}[/]")
        raise typer.Exit(1)
    console.print("[green]✓ Family Shield password saved. Protection is now locked.[/]")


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
    no_lock: bool = typer.Option(False, "--no-lock", help="Skip interactive admin password prompt"),
    youtube_mode: str = typer.Option("strict", "--youtube-mode", help="YouTube Restricted Mode: strict | moderate | off"),
    allow_incognito: bool = typer.Option(False, "--allow-incognito", help="Allow Incognito/Private mode (still blocks DoH & enforces SafeSearch)"),
):
    """Download adult/ad blocklists, enable Strict Parental Controls & Permanent SafeSearch, and build extension."""
    from .blocker.blocklists import update_lists
    from .core.config import save_config
    from .core.constants import is_termux
    from .core.lock import is_locked, prompt_new_password, set_password
    from .extension.builder import build_extension
    from .network import browser_policy
    from .network.firewall import can_bind_privileged_port, is_admin

    yt_mode = youtube_mode.strip().lower()
    if yt_mode not in ("strict", "moderate", "off"):
        raise typer.BadParameter("youtube-mode must be one of: strict, moderate, off")

    in_termux = is_termux()
    e = get_engine()
    console.print("[cyan]▸ Updating adult and ad-network blocklists...[/]")
    counts = update_lists(
        e,
        progress=lambda name, msg: console.print(f"  [dim]{name}:[/] {msg}"),
    )

    cfg = e.config.model_copy(deep=True)
    cfg.family.keyword_filter = True
    cfg.family.safesearch = True
    cfg.family.strict_parental = True
    cfg.family.block_bypass_proxies = True
    cfg.family.youtube_restricted = yt_mode
    cfg.doh.enabled = True
    cfg.doh.mode = "block"
    cfg.dot.enabled = True
    cfg.dot.block_port = True
    cfg.dns.upstream = ["1.1.1.3:53", "1.0.0.3:53", "185.228.168.168:53"]
    if in_termux and not can_bind_privileged_port(cfg.dns.listen.port) and cfg.dns.listen.port < 1024:
        from .network.termux import default_termux_port
        cfg.dns.listen.port = default_termux_port()
    e.update_config(cfg)
    cfg_path = save_config(cfg, _state["config"])

    total_cats = sum(
        c["domains"] for c in e.list_categories() if c["enabled"]
    )
    console.print(f"[green]✓ Blocklists active:[/] {total_cats:,} total enabled category domains")
    console.print(
        f"[green]✓ Strict Parental Controls & Permanent SafeSearch enabled[/] "
        f"(Google, Bing, DDG, Brave, Ecosia, Qwant, Pixabay, Yandex, YouTube={yt_mode}, HTTPS/SVCB anti-bypass)"
    )
    console.print(f"[green]✓ Bypass-proxy, DoH & browser canary blocking active[/] (config saved to {cfg_path})")
    console.print("[green]✓ Upstream DNS set to Family Shield resolvers[/] (1.1.1.3, 1.0.0.3, 185.228.168.168)")

    if not skip_extension:
        ext_res = build_extension(e)
        console.print(
            f"[green]✓ Extension rebuilt:[/] {ext_res['domains']:,} domains "
            f"in {len(ext_res['adult_files'])} adult ruleset(s) ({ext_res['out_dir']})"
        )

    if in_termux:
        console.print(
            "[cyan]ℹ Termux detected:[/] start the background firewall with "
            "[bold]./pyblocker-run.sh install[/] and view routing steps with "
            "[bold]./pyblocker-run.sh termux-guide[/]."
        )
    elif is_admin():
        applied = browser_policy.apply(allow_incognito=allow_incognito)
        console.print(f"[green]✓ Browser policies applied across all supported browsers ({len(applied)} file(s))[/]")
    else:
        console.print(
            "[yellow]! Run[/] [bold]sudo ./pyblocker-run.sh browser-policy apply[/] "
            "[yellow]to lock down DoH, SafeSearch & Incognito across ALL desktop browsers.[/]"
        )

    if not no_lock and sys.stdin.isatty():
        if not is_locked(e):
            if typer.confirm("Set a Family Shield admin password now?", default=True):
                pw = prompt_new_password()
                set_password(e, pw)
                console.print("[green]✓ Family Shield password saved. Protection is now locked.[/]")
        else:
            console.print(
                "[green]✓ Existing admin password lock preserved[/] "
                "[dim](saved in blocklist.db — change/reset anytime with: ./pyblocker-run.sh lock --reset)[/]"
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
    cfg.family.strict_parental = False
    cfg.family.block_bypass_proxies = False
    e.update_config(cfg)
    save_config(cfg, _state["config"])
    console.print("[green]✓ Family Shield disabled.[/]")


@app.command("family-status")
def family_status():
    """Show Family Shield & Strict Parental protection status."""
    from rich.table import Table
    from .core.constants import has_systemd, is_termux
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
    fam = e.config.family
    from .core.lock import format_remaining, get_unlock_delay, is_permanent_forever, unlock_request_status
    forever_locked = is_permanent_forever(e)
    delay_s = get_unlock_delay(e)
    req_st = unlock_request_status(e)
    if forever_locked:
        lock_mode_str = "[bold green]PERMANENT (NO-UNLOCK)[/]"
    elif fam.permanent_lock or delay_s > 0:
        delay_str = (
            f"[green]{format_remaining(delay_s)} cooling-off[/]"
            + (f" ([yellow]unlock pending: {format_remaining(float(req_st['remaining_seconds']))} left[/])"
               if req_st["requested_at"] is not None else "")
            if delay_s > 0 else "[dim]password only[/]"
        )
        lock_mode_str = f"[green]ACTIVE[/]  [dim]([/]{delay_str}[dim])[/]"
    else:
        lock_mode_str = "[dim]standard[/]"
    doh_str = (
        f"[green]{e.config.doh.mode.upper()}[/]"
        if e.config.doh.enabled else "[dim]OFF[/]"
    )
    console.print(
        f"Strict Parental    : {'[green]ON (LOCKED)[/]' if fam.strict_parental else '[dim]OFF[/]'}\n"
        f"Permanent Lockdown : {lock_mode_str}\n"
        f"Permanent SafeSrch : {'[green]ON[/] (Google, Bing, DDG, Brave, Ecosia, Qwant, Pixabay, Yandex)' if fam.safesearch else '[dim]OFF[/]'}\n"
        f"YouTube Restricted : [cyan]{fam.youtube_restricted.upper()}[/]\n"
        f"Keyword Filter     : {'[green]ON[/]' if fam.keyword_filter else '[dim]OFF[/]'}\n"
        f"Bypass/Proxy Block : {'[green]ON[/]' if (fam.strict_parental or fam.block_bypass_proxies) else '[dim]OFF[/]'}\n"
        f"DoH & Canary Block : {doh_str}\n"
        f"Upstreams          : {', '.join(e.config.dns.upstream)}\n"
        f"Admin Lock         : {'[green]LOCKED[/]' if is_locked(e) else '[yellow]UNLOCKED[/]'}"
    )
    if is_termux() or (sys.platform == "linux" and not has_systemd()):
        from .network.termux import is_daemon_running
        running, pid = is_daemon_running()
        label = "Termux Daemon" if is_termux() else "Background Daemon"
        console.print(
            f"{label:19s}: {'[green]RUNNING (PID ' + str(pid) + ')[/]' if running else '[dim]stopped[/]'}"
        )
    else:
        pols = browser_policy.status()
        active_pols = [p["browser"] for p in pols if p["active"]]
        console.print(
            f"Browser Policy     : {', '.join(active_pols) if active_pols else '[dim]not applied[/]'}"
        )


@app.command("browser-policy")
def browser_policy_cmd(
    action: str = typer.Argument(..., help="apply | remove | status"),
    password: Optional[str] = typer.Option(None, "--password", help="Admin password if locked (for remove)"),
    allow_incognito: bool = typer.Option(
        False,
        "--allow-incognito/--block-incognito",
        help="Allow Incognito/Private mode while keeping DoH disabled & SafeSearch enforced (default: block)",
    ),
    lock_extensions: bool = typer.Option(
        False,
        "--lock-extensions/--no-lock-extensions",
        help="Also block chrome://extensions, brave://extensions, edge://extensions & about:addons",
    ),
    force_xpi: Optional[str] = typer.Option(
        None,
        "--force-xpi",
        help="Optional file:/// or https:// URL to a signed .xpi to force-install in Firefox/LibreWolf",
    ),
):
    """Manage OS-level browser policies for ALL desktop browsers (Chrome, Brave, Edge, Opera, Vivaldi, Firefox, LibreWolf...)."""
    from .core.constants import is_termux
    from .core.lock import require_unlock
    from .network import browser_policy
    from .network.lockdown import set_immutable

    if is_termux():
        console.print(
            "[yellow]! OS desktop browser policies (/etc/opt/chrome, /etc/brave, /etc/firefox) do not apply on Android/Termux.\n"
            "  Run [bold]./pyblocker-run.sh termux-guide[/] for mobile browser & Android DNS setup.[/]"
        )
        return

    act = action.strip().lower()
    if act == "status":
        rows = browser_policy.status()
        active_n = sum(1 for r in rows if r["active"])
        for row in rows:
            flag = "[green]ACTIVE[/]" if row["active"] else "[dim]inactive[/]"
            console.print(f"{row['browser']:22s} {flag}  [dim]{row['path']}[/]")
        console.print(f"[dim]{active_n}/{len(rows)} browser policy locations active[/]")
        return
    if act == "apply":
        _require_admin("browser-policy apply")
        set_immutable(browser_policy.policy_file_paths(), False)
        paths = browser_policy.apply(
            allow_incognito=allow_incognito,
            lock_extensions=lock_extensions,
            force_xpi_url=force_xpi,
        )
        inc_note = "Incognito allowed (DoH off + SafeSearch enforced)" if allow_incognito else "Incognito/Private & Guest mode locked"
        ext_note = " + Extensions page locked" if lock_extensions else ""
        console.print(f"[green]✓ Applied universal browser policies ({len(paths)} file(s) — {inc_note}{ext_note}):[/]")
        for p in paths:
            console.print(f"  [dim]{p}[/]")
        return
    if act == "remove":
        require_unlock(get_engine(), "remove browser policy", password=password)
        _require_admin("browser-policy remove")
        set_immutable(browser_policy.policy_file_paths(), False)
        paths = browser_policy.remove()
        console.print(f"[green]✓ Removed browser policies ({len(paths)} file(s)).[/]")
        return
    raise typer.BadParameter("action must be one of: apply, remove, status")


@app.command("lockdown")
def lockdown_cmd(
    action: str = typer.Argument(..., help="enable | disable | status | cancel"),
    permanent: bool = typer.Option(False, "--permanent", help="Irreversible permanent lock (blocks disable/stop/uninstall/remove forever)"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt when enabling --permanent"),
    delay: str = typer.Option("24h", "--delay", help="Cooling-off wait before unlocking/disabling (e.g. 24h, 72h, 7d, 0; ignored with --permanent)"),
    lock_extensions: bool = typer.Option(True, "--lock-extensions/--no-lock-extensions", help="Block browser extension pages (chrome://extensions, about:addons)"),
    firewall: bool = typer.Option(True, "--firewall/--no-firewall", help="Enable fail-closed outbound DNS/DoT/DoH host firewall (desktop root)"),
    immutable: bool = typer.Option(True, "--immutable/--no-immutable", help="Mark policy, service & config files immutable via chattr +i (Linux root)"),
    password: Optional[str] = typer.Option(None, "--password", help="Admin password if locked (for disable)"),
):
    """Enable/manage Permanent Tamper-Resistant Lockdown (permanent no-unlock or cooling-off delay, fail-closed firewall, immutable policies)."""
    from .core.config import save_config
    from .core.constants import is_termux
    from .core.lock import (
        cancel_unlock_request,
        enable_permanent_forever,
        format_remaining,
        get_unlock_delay,
        is_locked,
        is_permanent_forever,
        prompt_new_password,
        require_unlock,
        set_password,
        set_unlock_delay,
        unlock_request_status,
    )
    from .network import browser_policy
    from .network.firewall import is_admin
    from .network.lockdown import (
        disable_fail_closed_firewall,
        enable_fail_closed_firewall,
        lockdown_target_files,
        set_immutable,
    )

    e = get_engine()
    act = action.strip().lower()
    project_dir = Path(__file__).resolve().parents[1]

    if act == "status":
        forever = is_permanent_forever(e)
        delay_s = get_unlock_delay(e)
        st = unlock_request_status(e)
        mode_line = (
            "[bold green]PERMANENT (NO-UNLOCK — IRREVERSIBLE)[/]"
            if forever
            else ("[bold green]ACTIVE[/]" if (e.config.family.permanent_lock or delay_s > 0) else "[dim]OFF[/]")
        )
        console.print(Panel(
            f"Permanent Lockdown : {mode_line}\n"
            f"Admin Password     : {'[green]LOCKED[/]' if is_locked(e) else '[yellow]UNLOCKED[/]'}\n"
            f"Cooling-Off Delay  : {'N/A (permanent no-unlock)' if forever else (format_remaining(delay_s) if delay_s > 0 else 'none (password only)')}\n"
            f"Unlock Request     : "
            + (
                "[red]DISABLED (permanent lock)[/]"
                if forever
                else (
                    f"[yellow]PENDING — {format_remaining(float(st['remaining_seconds']))} left[/]"
                    if st["requested_at"] is not None and not st["ready"]
                    else ("[green]READY TO UNLOCK[/]" if st["requested_at"] is not None else "[dim]none[/]")
                )
            ) + "\n"
            f"Permanent SafeSrch : {'[green]ON[/]' if e.config.family.safesearch else '[red]OFF[/]'}\n"
            f"Strict Parental    : {'[green]ON[/]' if e.config.family.strict_parental else '[dim]OFF[/]'}",
            title="🔒 PERMANENT LOCKDOWN STATUS",
            border_style="cyan",
        ))
        return

    if act == "cancel":
        if cancel_unlock_request(e):
            console.print("[green]✓ Pending unlock countdown cancelled. Protection remains permanently locked.[/]")
        else:
            console.print("[dim]No pending unlock request was active.[/]")
        return

    if act == "enable":
        if permanent and not yes and sys.stdin.isatty():
            console.print(Panel(
                "[bold yellow]WARNING: IRREVERSIBLE PERMANENT LOCKDOWN[/]\n\n"
                "This will permanently lock Family Shield, Permanent SafeSearch, and adult blocking ON.\n"
                "Commands to stop, disable, unlock, remove rules, remove policies, or uninstall will be\n"
                "[bold red]permanently refused[/] (updates & adding new blocks will continue working).",
                border_style="yellow",
            ))
            confirm_txt = typer.prompt("Type PERMANENT to confirm")
            if confirm_txt.strip() != "PERMANENT":
                console.print("[yellow]Cancelled.[/]")
                raise typer.Exit(0)

        delay_secs = 0
        if not permanent:
            delay_clean = delay.strip().lower()
            if delay_clean in ("0", "0s", "0m", "0h", "0d", "none", "off"):
                delay_secs = 0
            else:
                try:
                    delay_secs = int(parse_duration(delay_clean).total_seconds())
                except ValueError as exc:
                    raise typer.BadParameter(str(exc))

        if not permanent and not is_locked(e) and sys.stdin.isatty():
            if typer.confirm("Set a parent/partner Family Shield admin password now?", default=True):
                pw = prompt_new_password()
                set_password(e, pw)
                console.print("[green]✓ Admin password lock saved.[/]")

        # Release immutability briefly so we can save config cleanly
        if not is_termux() and is_admin():
            set_immutable(lockdown_target_files(project_dir), False)

        cfg = e.config.model_copy(deep=True)
        cfg.family.safesearch = True
        cfg.family.keyword_filter = True
        cfg.family.strict_parental = True
        cfg.family.block_bypass_proxies = True
        cfg.family.youtube_restricted = "strict"
        cfg.family.permanent_lock = True
        cfg.family.unlock_delay_hours = 0 if permanent else int(delay_secs // 3600)
        cfg.doh.enabled = True
        cfg.doh.mode = "block"
        cfg.dot.enabled = True
        cfg.dot.block_port = True
        e.update_config(cfg)
        save_config(cfg, _state["config"])

        if permanent:
            enable_permanent_forever(e)
            console.print(
                "[bold green]🔒 PERMANENT LOCKDOWN ENABLED (NO-UNLOCK MODE)[/]\n"
                "   Permanent SafeSearch, 1.2M+ adult/proxy blocklists & strict filtering are locked ON forever."
            )
        else:
            set_unlock_delay(e, delay_secs)
            cancel_unlock_request(e)
            console.print(
                f"[green]✓ Permanent Lockdown enabled[/] "
                f"(Permanent SafeSearch + Strict Parental + cooling-off delay: "
                f"{format_remaining(delay_secs) if delay_secs > 0 else 'password-only'})."
            )

        if is_termux():
            console.print(
                "[cyan]ℹ On Android, pair this with Always-on VPN (127.0.0.1:5353) + "
                "Android Private DNS (family-filter-dns.cleanbrowsing.org) + Family Link / Settings PIN.[/]"
            )
            return

        if is_admin():
            paths = browser_policy.apply(allow_incognito=False, lock_extensions=lock_extensions)
            console.print(
                f"[green]✓ Browser policies locked across all desktop browsers ({len(paths)} file(s)"
                + (", extensions UI locked" if lock_extensions else "") + ")[/]"
            )
            if firewall:
                ok_fw, lines = enable_fail_closed_firewall(cfg)
                if ok_fw:
                    console.print("[green]✓ Fail-closed outbound DNS/DoT/DoH firewall active[/]")
                else:
                    console.print(f"[yellow]! Fail-closed firewall partial/skipped:[/] {lines[-1] if lines else 'check iptables'}")
            if immutable:
                res_imm = set_immutable(lockdown_target_files(project_dir), True)
                ok_count = sum(1 for _, ok, _ in res_imm if ok)
                if ok_count:
                    console.print(f"[green]✓ Marked {ok_count} policy/service/config file(s) immutable (chattr +i)[/]")
        else:
            console.print(
                "[yellow]! Run with sudo (sudo ./pyblocker-run.sh lockdown enable) to also apply "
                "OS browser extension lock, fail-closed firewall, and immutable file flags.[/]"
            )
        return

    if act == "disable":
        require_unlock(e, "disable permanent lockdown", password=password)
        if not is_termux() and is_admin():
            set_immutable(lockdown_target_files(project_dir), False)
            disable_fail_closed_firewall(e.config)
            browser_policy.apply(allow_incognito=False, lock_extensions=False)
        set_unlock_delay(e, 0)
        cfg = e.config.model_copy(deep=True)
        cfg.family.permanent_lock = False
        cfg.family.unlock_delay_hours = 0
        e.update_config(cfg)
        save_config(cfg, _state["config"])
        console.print("[green]✓ Permanent Lockdown disabled (standard Family Shield remains active).[/]")
        return

    raise typer.BadParameter("action must be one of: enable, disable, status, cancel")


@app.command("extension-pack")
def extension_pack(
    out: Optional[Path] = typer.Option(None, "--out", help="Destination directory for .zip and .xpi archives (default: pyblocker/dist)"),
):
    """Package the browser extension into distributable .zip and Firefox .xpi archives."""
    from .extension.builder import DEFAULT_EXTENSION_DIR, build_extension, pack_extension

    if not (DEFAULT_EXTENSION_DIR / "rules" / "safesearch.json").is_file():
        build_extension(get_engine())
    res = pack_extension(ext_dir=DEFAULT_EXTENSION_DIR, dest_dir=out)
    console.print(f"[green]✓ Extension packaged ({res['files']} files):[/]")
    console.print(f"  Chromium/Archive : [bold]{res['zip']}[/]")
    console.print(f"  Firefox (.xpi)   : [bold]{res['xpi']}[/]")
    from .core.constants import is_termux
    if is_termux():
        import shutil
        dl_dir = Path("/sdcard/Download")
        if dl_dir.is_dir():
            try:
                dst = dl_dir / "pyblocker-family-shield.zip"
                shutil.copy2(res["zip"], dst)
                console.print(f"  [green]✓ Copied to Android Downloads:[/] [bold]{dst}[/] (load in Kiwi / Mises Browser)")
            except OSError:
                pass
    console.print(
        "[dim]Tip: After loading the extension in Chrome/Brave/Edge, lock it permanently with:\n"
        "  sudo ./pyblocker-run.sh lockdown enable --delay 24h[/]"
    )


@app.command()
def update(
    no_git: bool = typer.Option(False, "--no-git", help="Skip git pull (only refresh blocklists, extension & service)"),
    no_deps: bool = typer.Option(False, "--no-deps", help="Skip reinstalling Python dependencies"),
    no_restart: bool = typer.Option(False, "--no-restart", help="Skip restarting background service/daemon"),
):
    """Easy one-command updater: pulls latest PyBlocker, updates lists, rebuilds extension & restarts daemon."""
    import shutil
    import subprocess
    from .core.constants import has_systemd, is_termux
    from .network.firewall import can_bind_privileged_port, is_admin

    project_dir = Path(__file__).resolve().parents[1]
    script = project_dir / "scripts" / "update.sh"

    if not no_git and script.is_file() and shutil.which("bash"):
        cmd = ["bash", str(script)]
        if no_deps:
            cmd.append("--no-deps")
        if no_restart:
            cmd.append("--no-restart")
        res = subprocess.run(cmd, cwd=str(project_dir), check=False)
        raise typer.Exit(code=res.returncode)

    # Pure-Python in-process fallback (used with --no-git or on Windows/systems without bash)
    console.print("[cyan]▸ Refreshing blocklists and rebuilding extension...[/]")
    family_update()

    if not is_termux() and is_admin():
        from .network import browser_policy
        applied = browser_policy.apply()
        console.print(f"[green]✓ Refreshed browser policies ({len(applied)} file(s))[/]")

    if not no_restart:
        if is_termux() or (sys.platform == "linux" and not has_systemd()):
            from .network.termux import default_termux_port, is_daemon_running, start_daemon, stop_daemon
            was_running, _ = is_daemon_running()
            if was_running:
                stop_daemon()
                cfg_path = Path(_state["config"]) if _state["config"] else project_dir / "config" / "config.yaml"
                cfg_port = get_engine().config.dns.listen.port
                target_port = cfg_port if (cfg_port >= 1024 or can_bind_privileged_port(cfg_port)) else default_termux_port()
                pid = start_daemon(project_dir, port=target_port, config_path=cfg_path if cfg_path.exists() else None)
                console.print(f"[green]✓ Restarted background daemon (PID {pid}, port {target_port})[/]")
        elif sys.platform == "linux" and is_admin():
            subprocess.run(["systemctl", "restart", "pyblocker"], check=False)
            console.print("[green]✓ Restarted pyblocker.service[/]")
    console.print("[green]✓ PyBlocker is up to date.[/]")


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
