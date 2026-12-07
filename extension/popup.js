(async function () {
  const api = globalThis.browser ?? chrome;
  const domEl = document.getElementById("domain-count");
  const setEl = document.getElementById("ruleset-count");
  const updEl = document.getElementById("updated-at");
  const previewBtn = document.getElementById("preview-btn");

  if (previewBtn) {
    previewBtn.addEventListener("click", function () {
      window.open(api.runtime.getURL("blocked.html"), "_blank");
    });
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
