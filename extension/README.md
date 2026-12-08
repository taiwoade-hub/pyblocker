# PyBlocker Family Shield Browser Extension

Manifest V3 extension that blocks adult domains, adult ad networks, web-proxy bypasses, and adult URL keywords, and enforces **Permanent SafeSearch** across Google, Bing, DuckDuckGo, Yahoo, Brave Search, Ecosia, Qwant, Startpage, Yandex, and YouTube Strict Restricted Mode — in both **normal and Incognito / Private browsing** modes.

## Install on Any Chromium Browser (Chrome / Brave / Edge / Opera / Vivaldi / Chromium / Kiwi / Mises)

1. Run `./pyblocker-run.sh family-enable` (or `./pyblocker-run.sh extension-build`) so `extension/rules/` is populated.
2. Open your browser's extensions page:
   - `chrome://extensions` (Google Chrome / Chromium / Kiwi / Mises)
   - `brave://extensions` (Brave)
   - `edge://extensions` (Microsoft Edge)
   - `opera://extensions` (Opera / Opera GX)
   - `vivaldi://extensions` (Vivaldi)
3. Enable **Developer mode**.
4. Click **Load unpacked** and select the `pyblocker/extension` folder.
5. Click **Details** on *PyBlocker Family Shield* and toggle **Allow in Incognito** (or **Allow in InPrivate**) **ON** — or open the extension popup and click **Enable**.
6. Lock down Secure DNS, Incognito, Guest mode, Tor, and built-in VPNs across all browsers with:
   ```bash
   sudo ./pyblocker-run.sh browser-policy apply
   ```
   *(Prefer to keep Incognito available while keeping filtering & SafeSearch active? Use `sudo ./pyblocker-run.sh browser-policy apply --allow-incognito`.)*

## Install on Firefox / LibreWolf / Waterfox / Floorp / Zen

- **Temporary testing**: Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → select `pyblocker/extension/manifest.json`.
- **Permanent install**: Sign the `extension/` folder using `npx web-ext sign` with a free AMO API key, or use **Firefox ESR** / **LibreWolf** / **Firefox Developer Edition** with `xpinstall.signatures.required` set to `false` in `about:config`.
- Running `sudo ./pyblocker-run.sh browser-policy apply` automatically enables the extension in **Private Browsing** (`ExtensionSettings.private_browsing: true`) and hard-locks DoH OFF (`network.trr.mode = 5`) so PyBlocker DNS + Permanent SafeSearch apply to every tab.
