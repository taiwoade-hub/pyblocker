(async function () {
  const api = globalThis.browser ?? chrome;
  const domEl = document.getElementById("domain-count");
  const setEl = document.getElementById("ruleset-count");
  const updEl = document.getElementById("updated-at");
  const previewBtn = document.getElementById("preview-btn");
  const incMark = document.getElementById("incognito-mark");
  const incLabel = document.getElementById("incognito-label");
  const incBtn = document.getElementById("incognito-btn");

  if (previewBtn) {
    previewBtn.addEventListener("click", function () {
      window.open(api.runtime.getURL("blocked.html"), "_blank");
    });
  }

  // Check whether Incognito / Private Browsing permission is active on this browser
  function checkIncognitoAccess() {
    if (!api.extension || typeof api.extension.isAllowedIncognitoAccess !== "function") {
      return Promise.resolve(true);
    }
    try {
      const maybePromise = api.extension.isAllowedIncognitoAccess();
      if (maybePromise && typeof maybePromise.then === "function") {
        return maybePromise;
      }
    } catch (_) {
      // Fallback to callback API (Chromium)
    }
    return new Promise((resolve) => {
      try {
        api.extension.isAllowedIncognitoAccess((allowed) => resolve(Boolean(allowed)));
      } catch (_) {
        resolve(true);
      }
    });
  }

  const incognitoAllowed = await checkIncognitoAccess();
  if (!incognitoAllowed && incMark && incLabel && incBtn) {
    incMark.textContent = "!";
    incMark.classList.add("check-warn");
    incLabel.textContent = "Allow in Incognito (Off)";
    incBtn.classList.remove("hidden");
    incBtn.addEventListener("click", function () {
      const extId = api.runtime && api.runtime.id ? api.runtime.id : "";
      const url = extId ? `chrome://extensions/?id=${extId}` : "chrome://extensions";
      if (api.tabs && typeof api.tabs.create === "function") {
        api.tabs.create({ url });
      } else {
        window.open(url, "_blank");
      }
    });
  } else if (incLabel) {
    incLabel.textContent = "Incognito / Private Mode Protected";
  }

  try {
    const res = await fetch(api.runtime.getURL("rules/meta.json"));
    const data = await res.json();
    const count = Number(data.domains || 0);
    const rulesets = Number(data.adult_files || 0) + 2; // adult_* + safesearch + keywords
    const built = data.built ? String(data.built).split("T")[0] : "—";
    if (domEl) domEl.textContent = count.toLocaleString();
    if (setEl) setEl.textContent = String(rulesets);
    if (updEl) updEl.textContent = `Updated ${built}`;
  } catch (err) {
    if (domEl) domEl.textContent = "Active";
    if (setEl) setEl.textContent = "ON";
    if (updEl) updEl.textContent = "Protection enabled";
  }
})();
