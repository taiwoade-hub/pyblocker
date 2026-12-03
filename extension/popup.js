(async function () {
  const api = globalThis.browser ?? chrome;
  const el = document.getElementById("meta");
  try {
    const res = await fetch(api.runtime.getURL("rules/meta.json"));
    const data = await res.json();
    const count = Number(data.domains || 0).toLocaleString();
    const built = data.built ? data.built.split("T")[0] : "unknown";
    el.textContent = `${count} adult & ad domains blocked · SafeSearch & keyword filters enabled · Updated ${built}`;
  } catch (err) {
    el.textContent = "Adult domain, keyword, and SafeSearch rules active.";
  }
})();
