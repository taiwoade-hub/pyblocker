# PyBlocker Family Shield Browser Extension

Manifest V3 extension that blocks adult domains, adult ad networks, adult URL keywords, and enforces SafeSearch on Google, Bing, DuckDuckGo, and YouTube.

## Install on Chrome / Edge / Brave

1. Run `./pyblocker-run.sh family-enable` (or `./pyblocker-run.sh extension-build`) so `extension/rules/` is populated.
2. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`).
3. Enable **Developer mode** (top right).
4. Click **Load unpacked** and select the `pyblocker/extension` folder.
5. Click **Details** on *PyBlocker Family Shield* and enable **Allow in Incognito**.
6. Lock down incognito and Secure DNS permanently with:
   `sudo ./pyblocker-run.sh browser-policy apply`

## Install on Firefox

- **Temporary testing**: Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → select `pyblocker/extension/manifest.json`.
- **Permanent install**: Standard release Firefox requires signed extensions. Sign the `extension/` folder using `npx web-ext sign` with an AMO API key, or use **Firefox ESR** / **Firefox Developer Edition** with `xpinstall.signatures.required` set to `false` in `about:config`.
