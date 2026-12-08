# PyBlocker — Network DNS Firewall & Family Shield

PyBlocker is a TUI-first DNS firewall and content filter. Blocking a parent domain (`example.com`) blocks its entire subdomain tree (`www.example.com`, `api.example.com`, `cdn.example.com`) while keeping unrelated domains safe.

With **Family Shield**, PyBlocker layers five defenses together:
1. **DNS Blocklists (~1.2M+ domains)** — blocks adult websites, NSFW hosts, adult/popunder ad networks, and open web-proxy bypasses.
2. **Hostname Keyword & Anti-Bypass Filter** — catches newly registered adult/porn/cam/hookup domains, open web proxies, DoH endpoints, and browser bypass canaries (`use-application-dns.net`, `mask.icloud.com`, `_dns.resolver.arpa`).
3. **Permanent SafeSearch & Strict Parental Controls** — rewrites Google (all ~190 ccTLDs), Bing, DuckDuckGo, Brave Search, Ecosia, Qwant, Pixabay, Yandex, and YouTube Strict Restricted Mode at DNS + blocks `HTTPS`/`SVCB` bypass hints (`NODATA`).
4. **Universal OS Browser Policies & Admin Lock** — supports **all major desktop browsers** (Chrome, Chromium, Brave, Edge, Opera, Vivaldi, Thorium, Yandex, Firefox, LibreWolf, Waterfox, Floorp, Zen), locks down DoH, Tor, built-in VPNs, Guest mode, and Incognito/Private mode (or allows Incognito with filtering via `--allow-incognito`), and locks PyBlocker behind a PBKDF2-protected admin password.
5. **Manifest V3 Browser Extension (`PyBlocker Family Shield`)** — adds in-browser blocking, permanent SafeSearch across all major engines, Incognito status & 1-click enable helper, and a friendly blocked page (100% free via **Load unpacked** — no store fee required).

---

## Quickstart (Ubuntu / Linux One-Shot Install)

On a fresh Ubuntu / Debian PC:

```bash
sudo apt update && sudo apt install -y git python3 python3-venv python3-pip
git clone https://github.com/taiwoade-hub/pyblocker.git
cd pyblocker
bash scripts/install_linux.sh
```

Or run commands directly from the `pyblocker` directory:

```bash
cd /home/kevinlegit/Desktop/pyblock/pyblocker
./pyblocker-run.sh                     # open the interactive Terminal UI
./pyblocker-run.sh doctor              # check permissions, ports, DNS routing & upstreams
```

---

## Family Shield: Full Setup (PC + Phone + Browsers)

### 1. Enable Adult & Ad Blocklists, SafeSearch, and Keyword Filtering

```bash
./pyblocker-run.sh family-enable
```

This downloads and enables `adult-stevenblack`, `adult-blocklistproject`, `adult-oisd-nsfw`, `ads-stevenblack`, and built-in `adult-ads`, enables SafeSearch CNAME enforcement + adult keyword filtering, sets upstream DNS to Cloudflare for Families (`1.1.1.3:53`, `1.0.0.3:53`), and generates the browser extension rulesets in [extension/](extension/).

### 2. Lock Settings with an Admin Password

```bash
./pyblocker-run.sh lock          # set or change password (prompts twice; guards CLI & TUI)
./pyblocker-run.sh lock --show   # show characters while typing your new password
./pyblocker-run.sh unlock        # remove password lock

# Forgot your password? Reset it and set a new memorable one:
sudo ./pyblocker-run.sh lock --reset   # on PC (requires sudo/admin so kids cannot reset)
./pyblocker-run.sh lock --reset        # on Termux
```

*(Running `./pyblocker-run.sh family-enable` interactively also prompts you to set a password right away if you haven't set one yet.)*

### 3. Apply OS Browser Lockdown Policies

```bash
sudo ./pyblocker-run.sh browser-policy apply
```

This configures managed policies for **Google Chrome**, **Chromium**, **Brave**, **Microsoft Edge**, **Opera**, **Vivaldi**, **Firefox**, **LibreWolf**, and other installed Chromium/Gecko browsers:
- Disables **DNS-over-HTTPS (DoH)** and forces OS DNS (`BuiltInDnsClientEnabled: false`, Firefox `network.trr.mode: 5`)
- Disables **Incognito / InPrivate / Private Browsing**, **Guest** mode, **New Profile creation**, **Brave Tor**, **Brave VPN**, and **Edge Secure Network**
- Enforces **Google SafeSearch**, **Bing SafeSearch**, and **YouTube Strict Restricted Mode**
- Enables the Family Shield extension in Firefox Private Browsing automatically (`private_browsing: true`)
- Leaves **Developer mode** available so you can load the local extension

Want to allow Incognito while still enforcing DoH-off, SafeSearch, and DNS filtering inside Incognito?

```bash
sudo ./pyblocker-run.sh browser-policy apply --allow-incognito
```

### Permanent Tamper-Resistant Lockdown (Cooling-Off Delay + Fail-Closed Firewall + Immutable Policies)

Once you have loaded the browser extension, lock everything down permanently:

```bash
# Desktop Linux — Irreversible Permanent Mode (no-unlock, locks extensions, fail-closed firewall, immutable files):
sudo ./pyblocker-run.sh lockdown enable --permanent

# Or with a cooling-off waiting timer (e.g. 24h, 72h, 7d):
sudo ./pyblocker-run.sh lockdown enable --delay 24h

# Android / Termux — Irreversible Permanent Mode:
./pyblocker-run.sh lockdown enable --permanent

# Check lockdown status or cancel a pending cooling-off countdown:
./pyblocker-run.sh lockdown status
./pyblocker-run.sh lockdown cancel

# Package extension as .zip and Firefox .xpi:
./pyblocker-run.sh extension-pack
```

Check or remove policies anytime:

```bash
./pyblocker-run.sh browser-policy status
sudo ./pyblocker-run.sh browser-policy remove
```

### 4. Install & Start as a Permanent Background Service (Linux)

```bash
sudo ./pyblocker-run.sh install
```

This installs and starts:
- `pyblocker.service` (`--protect-host`, `Restart=always`, `PYBLOCKER_DATA` bound to your database)
- `pyblocker-update.timer` (weekly automatic blocklist + extension rules refresh)

Verify it is running and routing your PC's DNS:

```bash
systemctl status pyblocker --no-pager
./pyblocker-run.sh doctor
./pyblocker-run.sh family-status
```

> [!NOTE]
> **Linux `systemd-resolved` Coexistence**:
> On Ubuntu/Debian/Fedora, `systemd-resolved` owns `127.0.0.53:53`. PyBlocker automatically binds **both** `127.0.0.1:53` (for your PC) and your primary LAN IP (e.g. `10.149.117.226:53` for your phone/hotspot), and automatically re-applies `resolvectl` host routing if Wi-Fi reconnects.

### 5. Install the Browser Extension (100% Free — No \$5 Store Fee)

You do **not** need a Chrome Web Store developer account to use the extension on your own PCs.

#### Brave / Chrome / Edge
1. In the address bar, go to **`brave://extensions`** (or **`chrome://extensions`** / **`edge://extensions`**) — **not** `chromewebstore.google.com`.
2. Toggle **Developer mode** **ON** in the **top-right corner**.
3. Click **Load unpacked** in the **top-left**.
4. Select the folder `/home/kevinlegit/Desktop/pyblock/pyblocker/extension`.
5. Click **Details** on **PyBlocker Family Shield** and enable **Allow in Incognito** if shown.

*(If **Developer mode** is greyed out, run `sudo ./pyblocker-run.sh browser-policy apply` and restart your browser.)*

#### Firefox
- **Temporary testing**: Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → select `extension/manifest.json`.
- **Permanent install**: Sign via `npx web-ext sign` (free AMO account) or use Firefox ESR / Developer Edition with `xpinstall.signatures.required` set to `false` in `about:config`.

See [extension/README.md](extension/README.md) for more details.

### 6. Run Directly on Android with Termux or Termux proot-distro Ubuntu (No Root Needed)

PyBlocker uses 100% pure-Python dependencies (no Rust/`pydantic-core` build required), so it installs cleanly inside both **native Termux** and **Termux `proot-distro` Ubuntu** on Android (automatically detecting Android's non-root kernel and binding port `5353` even under proot's fake-root `uid=0`).

```bash
# Native Termux:
pkg update -y && pkg install -y git python
git clone https://github.com/taiwoade-hub/pyblocker.git
cd pyblocker
bash scripts/install_termux.sh

# Or inside Termux proot-distro Ubuntu (both install_termux.sh and install_linux.sh work!):
bash scripts/install_linux.sh
```

### Easy One-Command Update (PC, Termux & proot Ubuntu)

Pull the latest fixes, preserve `config/config.yaml`, refresh dependencies, update blocklists, rebuild extension rules, and restart the background firewall in one command:

```bash
./pyblocker-run.sh update
```

The Termux installer automatically:
1. Installs dependencies into `.venv` and fixes script shebangs.
2. Runs `./pyblocker-run.sh family-enable` (downloads ~1.19M adult/ad domains, enables SafeSearch & keyword filtering, and prompts you to enter an admin password you can remember).
3. Runs `./pyblocker-run.sh install` — starts the background DNS server on unprivileged port **`5353`** (`127.0.0.1:5353` + Wi-Fi IP), acquires `termux-wake-lock`, and creates `~/.termux/boot/start-pyblocker.sh` for auto-start with **Termux:Boot**.
4. Protects `stop`, `uninstall`, `remove`, `family-disable`, and TUI edits with your password — the same way it asks on PC.

**Route your phone's browser & app traffic through Termux PyBlocker (`./pyblocker-run.sh termux-guide`):**
- **Option A — Full PyBlocker filtering on your phone (no root, Wi-Fi + Mobile Data)**: Install a free local-VPN DNS forwarder app that supports custom ports (**personalDNSfilter**, **Nebulo**, or **RethinkDNS**), set its upstream DNS to **`127.0.0.1:5353`**, and turn **Use secure DNS** OFF in mobile Chrome/Brave.
- **Option B — Native Android Private DNS (zero extra apps)**: **Settings → Network & internet → Private DNS → Private DNS provider hostname** → `family.cloudflare-dns.com`.
- **Option C — Rooted Android (`tsu`)**: `tsu -c './pyblocker-run.sh serve -p 53'`.

### 7. Protect Other Phones (Wi-Fi, Hotspot & Mobile Data)

```bash
./pyblocker-run.sh phone-guide
```

- **Home Wi-Fi / PC Hotspot**:
  - **Android**: **Settings → Wi-Fi** → Gear ⚙️ → **Edit / Advanced** → **IP settings: Static** → set **DNS 1** to your PC's LAN IP (shown by `phone-guide` / `doctor`).
  - **iPhone / iPad**: **Settings → Wi-Fi** → **ⓘ** → **Configure DNS → Manual** → remove old servers and add your PC's LAN IP.
  - **Mobile browsers**: Disable **Use secure DNS** in Chrome/Edge/Brave settings so queries go through your PC.
- **Protection Away from Home (Mobile Data)**:
  - **Android**: **Settings → Network & internet → Private DNS → Private DNS provider hostname** → `family.cloudflare-dns.com`.
  - **iPhone / iPad**: **Settings → Screen Time → Content & Privacy Restrictions → App Store, Media, Web, & Games → Web Content → Limit Adult Websites** (protected with a parent Screen Time passcode).

---

## Managing Rules, Categories & Logs

### Add, List, Test & Remove Rules

```bash
./pyblocker-run.sh add example.com          # block example.com and all subdomains forever
./pyblocker-run.sh list                     # list all custom rules and schedules
./pyblocker-run.sh remove example.com       # unblock (prompts for password if locked)
./pyblocker-run.sh test pornhub.com         # test firewall decision without dig
./pyblocker-run.sh test github.com
```

### Scheduled & Per-Client Rules

```bash
# Temporary block (30m, 2h, 1d)
./pyblocker-run.sh add social.com -t temporary --duration 2h

# Daily recurring window (overnight-aware)
./pyblocker-run.sh add games.com -t daily --time 20:00-06:00

# Weekly block on specific weekdays for a single device IP
./pyblocker-run.sh add youtube.com -t weekly --days mon,wed,fri \
    --time 22:00-06:00 --client 192.168.1.15

# Scheduled date/time range
./pyblocker-run.sh add distraction.com -t scheduled \
    --start "2026-10-01 08:00" --end "2026-10-07 18:00"
```

### Allowlist False Positives

If a legitimate domain is ever blocked by a list or keyword rule, add it under `family.allowlist` in [config/config.yaml](config/config.yaml) and restart the service (`sudo ./pyblocker-run.sh start` / `sudo systemctl restart pyblocker`).

### Monitoring & Maintenance

```bash
./pyblocker-run.sh status                   # live engine & rule summary
./pyblocker-run.sh logs --limit 50          # recent DNS queries
./pyblocker-run.sh logs --action block      # recent blocked queries
./pyblocker-run.sh clients                  # connected devices and per-client stats
./pyblocker-run.sh categories               # list blocklist categories
./pyblocker-run.sh family-update            # refresh adult/ad lists and rebuild extension
./pyblocker-run.sh extension-build          # rebuild extension rulesets only
```

### Service & Foreground Server Controls

```bash
# Foreground unprivileged testing (port 5353):
./pyblocker-run.sh serve -p 5353

# Foreground production server with host DNS protection:
sudo ./pyblocker-run.sh serve --protect-host

# Systemd service management:
sudo ./pyblocker-run.sh start
sudo ./pyblocker-run.sh stop                 # requires lock password if locked
sudo ./pyblocker-run.sh uninstall            # requires lock password if locked
sudo journalctl -u pyblocker -f              # stream live service logs
```

---

## Testing & Data Locations

Run the automated test suite:

```bash
.venv/bin/python -m pytest -q
```

Database, cached blocklists, and logs are stored in:
- **Linux**: `~/.local/share/pyblocker/` (`blocklist.db`, `lists/`, `logs/`)
- **Windows**: `%LOCALAPPDATA%\pyblocker\`

Override the data directory with `export PYBLOCKER_DATA=/path/to/dir`. When using `sudo ./pyblocker-run.sh ...`, the launcher automatically preserves your user database and file ownership.

---

## Honest Limitations

- **Use a standard (non-admin) OS account for kids**: anyone with `sudo` / administrator access can stop system services or edit `/etc` policies.
- **VPN apps, Tor, and cellular mobile data** bypass your PC's local Wi-Fi DNS unless paired with device-level controls (Android Private DNS / iOS Screen Time).
- **DNS filtering operates on hostnames**, not encrypted HTTPS paths (`https://example.com/path` is inspected as `example.com`), which is why pairing DNS filtering with the browser extension and SafeSearch gives the strongest coverage.
