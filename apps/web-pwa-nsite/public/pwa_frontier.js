/* pwa_frontier.js — Progressive browser capability ladder for SiON PWA (Dec 2026 IST).
 * Zero runtime errors on older browsers. Plain, jargon-free labels for everyday users. */
(function () {
  "use strict";

  async function safeCheck(fn) {
    try { return !!(await fn()); } catch (_) { return false; }
  }

  async function probeAllCapabilities() {
    var hasOpfs = await safeCheck(function () {
      return !!(navigator.storage && typeof navigator.storage.getDirectory === "function");
    });
    var hasPersist = await safeCheck(function () {
      return !!(navigator.storage && typeof navigator.storage.persisted === "function");
    });
    var isPersisted = false;
    var quotaGb = null;
    if (navigator.storage && typeof navigator.storage.estimate === "function") {
      try {
        var est = await navigator.storage.estimate();
        if (est && est.quota) quotaGb = (est.quota / (1024 * 1024 * 1024)).toFixed(1);
      } catch (_) {}
    }
    if (hasPersist) {
      try { isPersisted = await navigator.storage.persisted(); } catch (_) {}
    }

    var hasBgFetch = typeof self !== "undefined" && "BackgroundFetchManager" in self;
    var hasModernCrypto = await safeCheck(async function () {
      if (!(window.crypto && window.crypto.subtle)) return false;
      await window.crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
      return true;
    });
    var hasPasskey = typeof window.PublicKeyCredential !== "undefined";
    var hasFastStream = typeof window.WebTransport !== "undefined";
    var hasWebRtc = typeof window.RTCPeerConnection !== "undefined";
    var hasGpuAi = await safeCheck(async function () {
      return !!(navigator.gpu && (await navigator.gpu.requestAdapter()));
    });
    var hasNpuAi = !!(navigator.ml && typeof navigator.ml.createContext === "function");
    var hasRadioUsb = !!(navigator.serial && typeof navigator.serial.requestPort === "function");
    var hasRadioBt = !!(navigator.bluetooth && typeof navigator.bluetooth.requestDevice === "function");
    var hasDirectNet = typeof window.TCPSocket !== "undefined" || typeof window.UDPSocket !== "undefined";

    return [
      {
        id: "storage",
        title: "Safe offline space",
        status: hasOpfs ? (isPersisted ? "Protected on this device" : "Ready — tap to protect") : "Limited in this browser",
        ok: hasOpfs,
        hint: quotaGb ? ("Up to " + quotaGb + " GB available for public copies and backups.") : "Stores verified copies directly on your device."
      },
      {
        id: "bg-sync",
        title: "Background backup downloads",
        status: hasBgFetch ? "Ready on this device" : "Keep app open while syncing",
        ok: hasBgFetch,
        hint: hasBgFetch ? "Large backup downloads can finish even after you close the app." : "Older or non-Chrome browsers pause downloads when closed."
      },
      {
        id: "crypto",
        title: "Modern built-in locking",
        status: hasModernCrypto ? "Ready on this device" : "Using backup lock engine",
        ok: hasModernCrypto,
        hint: hasPasskey ? "Device fingerprint / passkey lock is also available." : "Protects your keys inside the browser."
      },
      {
        id: "streaming",
        title: "Fast direct sharing",
        status: hasFastStream ? "WebTransport + Encrypted Relay ready" : (hasWebRtc ? "WebRTC + Encrypted Relay fallback" : "Encrypted Relay fallback only"),
        ok: hasFastStream || hasWebRtc,
        hint: hasDirectNet ? "Desktop direct socket mode detected (IPv6 / UDP / Relay ladder)." : "Browsers cannot open raw UDP sockets, so SiON uses WebTransport / WebRTC with encrypted relay fallback."
      },
      {
        id: "ai",
        title: "On-device helper AI",
        status: hasNpuAi ? "Chip helper ready (NPU)" : (hasGpuAi ? "Graphics helper ready (GPU)" : "Standard processor mode"),
        ok: hasNpuAi || hasGpuAi,
        hint: "Public micro-tasks & local doc sorting only while open — raw personal data never uploaded."
      },
      {
        id: "radio",
        title: "Connect a village radio",
        status: (hasRadioUsb || hasRadioBt) ? "Plug in or pair a radio" : "Not available in this browser",
        ok: hasRadioUsb || hasRadioBt,
        hint: "Send tiny signed alerts over offline radio bridges when the internet is down."
      },
      {
        id: "offline-search",
        title: "Offline public search (local helper)",
        status: hasOpfs ? "Ready offline on this device" : "Online search only",
        ok: hasOpfs,
        hint: "Look up saved public gazette scores and laws even if servers are unreachable."
      }
    ];
  }

  function renderCards(items) {
    var box = document.getElementById("pwa-frontier-list");
    if (!box) return;
    box.textContent = "";
    items.forEach(function (item) {
      var row = document.createElement("div");
      row.className = "scorecard-strip";
      var left = document.createElement("div");
      var strong = document.createElement("strong");
      strong.textContent = item.title;
      var hint = document.createElement("div");
      hint.className = "micro-muted";
      hint.textContent = item.hint;
      left.appendChild(strong);
      left.appendChild(hint);

      var badge = document.createElement("span");
      badge.className = "micro-muted";
      badge.textContent = item.status;

      row.appendChild(left);
      row.appendChild(badge);
      box.appendChild(row);
    });
  }

  async function init() {
    var box = document.getElementById("pwa-frontier-list");
    if (!box) return;
    renderCards(await probeAllCapabilities());

    var persistBtn = document.getElementById("btn-protect-storage");
    var msg = document.getElementById("pwa-frontier-msg");
    if (persistBtn) {
      persistBtn.addEventListener("click", async function () {
        if (!(navigator.storage && typeof navigator.storage.persist === "function")) {
          if (msg) msg.textContent = "This browser manages storage automatically.";
          return;
        }
        try {
          var granted = await navigator.storage.persist();
          if (msg) msg.textContent = granted ? "Done — your device will keep your saved copies safe." : "Browser kept standard cleanup rules for now. Try installing the app to your home screen.";
          renderCards(await probeAllCapabilities());
        } catch (_) {
          if (msg) msg.textContent = "Could not change storage setting right now.";
        }
      });
    }

    initNodeRoleToggles();
    initBreakingAlertsCard();
    initVerifiedDownloadCard();
  }

  function initVerifiedDownloadCard() {
    var summaryEl = document.getElementById("download-trust-summary");
    var badgesEl = document.getElementById("download-trust-badges");
    var copyBtn = document.getElementById("btn-copy-apk-sha256");
    if (!summaryEl || !badgesEl) return;

    function renderFallback(msg) {
      summaryEl.textContent = msg;
      badgesEl.textContent = "";
      if (copyBtn) copyBtn.hidden = true;
    }

    function addBadge(label, value, href) {
      var row = document.createElement("div");
      row.className = "scorecard-strip";
      var left = document.createElement("strong");
      left.textContent = label;
      var right = href ? document.createElement("a") : document.createElement("span");
      right.className = "micro-muted";
      right.textContent = value;
      if (href) {
        right.href = href;
        right.target = "_blank";
        right.rel = "noopener noreferrer";
      }
      row.appendChild(left);
      row.appendChild(right);
      badgesEl.appendChild(row);
    }

    function canonicalJsonBrowser(value) {
      if (value === null || typeof value !== "object") return JSON.stringify(value);
      if (Array.isArray(value)) return "[" + value.map(canonicalJsonBrowser).join(",") + "]";
      var keys = Object.keys(value).sort();
      return "{" + keys.map(function (k) { return JSON.stringify(k) + ":" + canonicalJsonBrowser(value[k]); }).join(",") + "}";
    }

    function b64ToBytes(b64) {
      var bin = atob(b64);
      var out = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    }

    async function verifyManifestSig(m) {
      var pubB64 = typeof window.__SION_TRUST_PUBKEY_SPKI_B64__ === "string" ? window.__SION_TRUST_PUBKEY_SPKI_B64__.trim() : "";
      if (!pubB64) return { ok: false, reason: "Signature key unconfigured — verify SHA-256 against official Sira Releases." };
      if (typeof m.signature_ed25519 !== "string" || m.signature_ed25519.length < 40) {
        return { ok: false, reason: "Release manifest is missing Ed25519 signature." };
      }
      if (!(window.crypto && window.crypto.subtle)) {
        return { ok: false, reason: "Browser cannot verify Ed25519 signature — verify SHA-256 manually." };
      }
      try {
        var copy = {};
        Object.keys(m).forEach(function (k) { if (k !== "signature_ed25519") copy[k] = m[k]; });
        var key = await window.crypto.subtle.importKey("spki", b64ToBytes(pubB64), { name: "Ed25519" }, false, ["verify"]);
        var sig = b64ToBytes(m.signature_ed25519);
        var data = new TextEncoder().encode(canonicalJsonBrowser(copy));
        var ok = await window.crypto.subtle.verify({ name: "Ed25519" }, key, sig, data);
        return ok ? { ok: true } : { ok: false, reason: "Release manifest signature INVALID — do not install." };
      } catch (_) {
        return { ok: false, reason: "Release manifest signature verification failed." };
      }
    }

    var hex64 = /^[0-9a-f]{64}$/;
    var maxAgeSecs = 14 * 86400;
    fetch("/downloads/trust-manifest.json", { cache: "no-store" })
      .then(function (resp) {
        if (!resp.ok) throw new Error("missing");
        return resp.json();
      })
      .then(async function (m) {
        if (!m || typeof m !== "object") return renderFallback("Verification scan pending — verify on official Sira Releases.");
        var sha = String(m.sha256 || "").toLowerCase();
        var pkg = String(m.package_id || "");
        var gen = Number(m.generated_at_utc || 0);
        var nowSec = Math.floor(Date.now() / 1000);
        var vt = m.virustotal;
        if (!hex64.test(sha) || pkg.indexOf("org.sira.sion.") !== 0 || typeof m.generated_at_utc !== "number" || !Number.isInteger(gen) || gen <= 0) {
          return renderFallback("Verification scan pending — manifest schema incomplete.");
        }
        if (nowSec - gen > maxAgeSecs || gen > nowSec + 300) {
          return renderFallback("Verification scan pending — release manifest is stale (> 14 days).");
        }
        if (!vt || vt.malicious !== 0 || vt.suspicious !== 0 || typeof vt.total !== "number" || !Number.isInteger(vt.total) || vt.total < 1) {
          return renderFallback("Release withheld — clean multi-AV report unavailable.");
        }
        var expectedUrl = "https://www.virustotal.com/gui/file/" + sha;
        if (vt.report_url !== expectedUrl) {
          return renderFallback("Release withheld — multi-AV report link mismatch.");
        }
        if (m.permissions_verified_clean !== true) {
          return renderFallback("Release withheld — permission check did not pass.");
        }
        var sigRes = await verifyManifestSig(m);
        if (!sigRes.ok) {
          return renderFallback(sigRes.reason);
        }
        summaryEl.textContent = "Verified release " + String(m.version || "") + " (" + pkg + ")";
        badgesEl.textContent = "";
        addBadge("Multi-AV Scan", "0 / " + vt.total + " Clean", expectedUrl);
        addBadge("Build Origin", m.slsa_verified === true ? "SLSA / Sigstore Verified" : "Pending");
        addBadge("F-Droid Build", m.fdroid_reproducible === true ? "Reproducible Verified" : "Queued");
        addBadge("Permissions", "No SMS, Call-Log or Accessibility");
        addBadge("SHA-256", sha.slice(0, 16) + "...");
        if (copyBtn) {
          copyBtn.hidden = false;
          copyBtn.onclick = function () {
            if (navigator.clipboard && navigator.clipboard.writeText) {
              navigator.clipboard.writeText(sha).then(function () {
                copyBtn.textContent = "Copied SHA-256";
                setTimeout(function () { copyBtn.textContent = "Copy SHA-256"; }, 2000);
              }).catch(function () {});
            }
          };
        }
      })
      .catch(function () {
        renderFallback("Verification scan pending — verify on official Sira Releases.");
      });
  }

  function initBreakingAlertsCard() {
    var prefKey = "sion_web_v3_alert_prefs";
    var scopeEl = document.getElementById("alert-scope-select");
    var urgencyEl = document.getElementById("alert-urgency-select");
    var quietEl = document.getElementById("toggle-quiet-hours");
    var btnPush = document.getElementById("btn-enable-web-push");
    var statusEl = document.getElementById("breaking-alerts-status");
    if (!scopeEl || !urgencyEl || !quietEl) return;

    function syncCache(data) {
      if (typeof caches !== "undefined" && typeof Response !== "undefined") {
        caches.open("sion-alert-prefs-v1").then(function (cache) {
          return cache.put("/__sion_alert_prefs__", new Response(JSON.stringify(data), {
            headers: { "Content-Type": "application/json" }
          }));
        }).catch(function () {});
      }
    }

    function load() {
      try {
        var saved = JSON.parse(localStorage.getItem(prefKey) || "null");
        if (saved && typeof saved === "object") {
          if (saved.scope) scopeEl.value = saved.scope;
          if (saved.urgency) urgencyEl.value = saved.urgency;
          quietEl.checked = saved.quietHours !== false;
        }
      } catch (_) {}
      // Mirror current prefs on boot so Service Worker stays in sync even after cache clears.
      syncCache({
        scope: scopeEl.value,
        urgency: urgencyEl.value,
        quietHours: !!quietEl.checked
      });
    }

    function save() {
      var data = {
        scope: scopeEl.value,
        urgency: urgencyEl.value,
        quietHours: !!quietEl.checked
      };
      try { localStorage.setItem(prefKey, JSON.stringify(data)); } catch (_) {}
      syncCache(data);
      if (statusEl) {
        statusEl.textContent = "Saved alert settings (" + data.scope.replace(/_/g, " ") + ", Quiet Hours " + (data.quietHours ? "ON 22:30–06:30 IST" : "OFF") + ").";
      }
    }

    [scopeEl, urgencyEl, quietEl].forEach(function (el) {
      el.addEventListener("change", save);
    });
    if (btnPush) {
      btnPush.addEventListener("click", async function () {
        save();
        if (typeof Notification === "undefined" || typeof Notification.requestPermission !== "function") {
          if (statusEl) statusEl.textContent = "Browser notifications are unavailable here. On iPhone/iPad Safari, add SiON to your Home Screen first.";
          return;
        }
        try {
          var res = await Notification.requestPermission();
          if (res !== "granted") {
            if (statusEl) statusEl.textContent = "Notifications not allowed — you can still refresh your feed anytime.";
            return;
          }
          var vapidKey = typeof window.__SION_VAPID_PUBLIC_KEY__ === "string" ? window.__SION_VAPID_PUBLIC_KEY__.trim() : "";
          if (vapidKey && navigator.serviceWorker && navigator.serviceWorker.ready) {
            var reg = await navigator.serviceWorker.ready;
            if (reg && reg.pushManager && typeof reg.pushManager.subscribe === "function") {
              await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: vapidKey });
              if (statusEl) statusEl.textContent = "Area Web Push subscribed. Push servers only send coarse empty wake ticks.";
              return;
            }
          }
          if (statusEl) {
            statusEl.textContent = "Area alerts allowed. Background Web Push activates once gateway VAPID key is configured.";
          }
        } catch (_) {
          if (statusEl) statusEl.textContent = "Could not request notification permission right now.";
        }
      });
    }
    load();
  }

  function initNodeRoleToggles() {
    var key = "sion_sira_node_roles_v1";
    var elStorage = document.getElementById("toggle-role-storage");
    var elCompute = document.getElementById("toggle-role-compute");
    var elScraper = document.getElementById("toggle-role-scraper");
    var elConsentBox = document.getElementById("scraper-consent-box");
    var elConsent = document.getElementById("toggle-role-scraper-consent");
    var elField = document.getElementById("toggle-role-field");
    var elStatus = document.getElementById("sira-roles-status");
    if (!elStorage || !elCompute || !elScraper || !elConsent || !elField) return;

    var state = {
      storage: true,
      compute: false,
      publicScraper: false,
      scraperIpConsent: false,
      fieldCapture: true
    };
    try {
      var saved = JSON.parse(localStorage.getItem(key) || "null");
      if (saved && typeof saved === "object") {
        state.storage = saved.storage !== false;
        state.compute = saved.compute === true;
        state.publicScraper = saved.publicScraper === true;
        state.scraperIpConsent = saved.scraperIpConsent === true;
        state.fieldCapture = saved.fieldCapture !== false;
      }
    } catch (_) {}

    function pushConsentToEngine() {
      if (typeof window.__sionSetSiraConsent !== "function") return "unloaded";
      try {
        window.__sionSetSiraConsent({
          storage: state.storage,
          compute_npu: state.compute,
          public_scraper: state.publicScraper,
          scraper_ip_consent_acknowledged: state.scraperIpConsent,
          field_capture: state.fieldCapture
        });
        return "ok";
      } catch (_) {
        return "blocked";
      }
    }

    function syncUi() {
      elStorage.checked = state.storage;
      elCompute.checked = state.compute;
      elScraper.checked = state.publicScraper;
      elConsent.checked = state.scraperIpConsent;
      elField.checked = state.fieldCapture;
      if (elConsentBox) elConsentBox.hidden = !state.publicScraper;
      var wasmRes = pushConsentToEngine();
      if (!elStatus) return;
      if (wasmRes === "blocked") {
        elStatus.textContent = "Paused (device is locked or in safe decoy mode).";
        return;
      }
      if (state.publicScraper && !state.scraperIpConsent) {
        elStatus.textContent = "Website fetching is paused until you tick the privacy notice box above.";
      } else {
        var active = [];
        if (state.storage) active.push("Backups");
        if (state.compute) active.push("Doc sorting");
        if (state.publicScraper && state.scraperIpConsent) active.push("Public website fetch");
        if (state.fieldCapture) active.push("Field photos");
        var suffix = wasmRes === "ok" ? " (Enforced by device engine)" : " (Saved locally)";
        elStatus.textContent = active.length ? ("Active helpers: " + active.join(", ") + "." + suffix) : ("All optional helpers are turned off." + suffix);
      }
    }

    window.addEventListener("sion:wasm-ready", syncUi);

    function save() {
      state.storage = !!elStorage.checked;
      state.compute = !!elCompute.checked;
      state.publicScraper = !!elScraper.checked;
      state.scraperIpConsent = !!elConsent.checked;
      state.fieldCapture = !!elField.checked;
      try { localStorage.setItem(key, JSON.stringify(state)); } catch (_) {}
      syncUi();
    }

    [elStorage, elCompute, elScraper, elConsent, elField].forEach(function (el) {
      el.addEventListener("change", save);
    });
    syncUi();

    var payoutNote = document.getElementById("sira-payout-note");
    if (payoutNote) {
      payoutNote.textContent = "Payouts are currently turned off pending legal review. When enabled, Indian Bank / UPI with tax compliance is the default option, with digital vouchers as an optional alternative.";
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
