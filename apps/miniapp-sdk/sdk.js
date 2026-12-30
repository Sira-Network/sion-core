// Zero-dependency SiON Mini-App SDK (postMessage JSON-RPC over opaque sandboxed iframe).
(function () {
  "use strict";
  const pending = new Map();
  const MAX_PENDING = 32;
  let seq = 0;

  window.addEventListener("message", (ev) => {
    if (ev.source !== window.parent) return;
    const msg = ev.data;
    if (!msg || typeof msg !== "object" || typeof msg.id !== "string") return;
    const entry = pending.get(msg.id);
    if (!entry) return;
    pending.delete(msg.id);
    clearTimeout(entry.timer);
    if (msg.ok) {
      entry.resolve(msg.result);
    } else {
      entry.reject(new Error(String(msg.error || "Mini-App request denied")));
    }
  });

  function call(method, params, timeoutMs) {
    return new Promise((resolve, reject) => {
      if (pending.size >= MAX_PENDING) {
        reject(new Error("Too many pending Mini-App requests"));
        return;
      }
      const id = "ma-" + ++seq + "-" + Date.now().toString(36);
      const ms = Math.min(30000, Math.max(1, Math.floor(Number(timeoutMs) || 5000)));
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error("Mini-App request timed out"));
      }, ms);
      pending.set(id, { resolve, reject, timer });
      window.parent.postMessage({ id, method, params: params || {} }, "*");
    });
  }

  window.SionMiniApp = Object.freeze({
    listPublicFeed: () => call("feed.list_public", {}),
    getCoarseWardGeo: () => call("ward.get_coarse_geo", {}),
    openCivicReportDraft: (draft) => call("report.open_draft", draft),
    requestSignedEventPrompt: (ev) => call("event.request_sign", ev),
    storageGet: (key) => call("storage.get", { key: String(key) }),
    storageSet: (key, value) => call("storage.set", { key: String(key), value }),
  });
})();
