/* PyBlocker Family Shield — MV3 Service Worker
 * Automatically enforces all static DNR rulesets (SafeSearch, Adult Blocklists,
 * Hostname Keywords, and Search-Query Shield) on install and browser startup.
 */
(function () {
  const api = globalThis.browser ?? chrome;

  async function ensureRulesetsActive() {
    if (!api.declarativeNetRequest) return;
    try {
      const manifest = api.runtime.getManifest();
      const resources =
        (manifest &&
          manifest.declarative_net_request &&
          manifest.declarative_net_request.rule_resources) ||
        [];
      const allIds = resources.map((r) => r.id).filter(Boolean);
      if (!allIds.length) return;

      const enabled = await api.declarativeNetRequest.getEnabledRulesets();
      const enabledSet = new Set(enabled || []);
      const missing = allIds.filter((id) => !enabledSet.has(id));
      if (missing.length > 0) {
        await api.declarativeNetRequest.updateEnabledRulesets({
          enableRulesetIds: missing,
        });
      }
    } catch (_) {
      // Best-effort auto-enforcement
    }
  }

  async function updateBadge() {
    if (!api.action || typeof api.action.setBadgeText !== "function") return;
    try {
      await api.action.setBadgeText({ text: "ON" });
      if (typeof api.action.setBadgeBackgroundColor === "function") {
        await api.action.setBadgeBackgroundColor({ color: "#111827" });
      }
      if (typeof api.action.setBadgeTextColor === "function") {
        await api.action.setBadgeTextColor({ color: "#ffffff" });
      }
    } catch (_) {
      // Ignore badge styling errors on older browsers
    }
  }

  if (api.runtime && api.runtime.onInstalled) {
    api.runtime.onInstalled.addListener(() => {
      ensureRulesetsActive();
      updateBadge();
    });
  }

  if (api.runtime && api.runtime.onStartup) {
    api.runtime.onStartup.addListener(() => {
      ensureRulesetsActive();
      updateBadge();
    });
  }

  ensureRulesetsActive();
  updateBadge();
})();
