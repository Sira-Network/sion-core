// Service Worker for SION Horizon Neighborhood Network
// Enforces offline resilience while keeping /relay traffic direct.

const CACHE_NAME = "sion-web-v57";
const PRECACHE_ROUTES = [
  "/",
  "/index.html",
  "/about.html",
  "/blog.html",
  "/help.html",
  "/theme_boot.js",
  "/theme_boot.js?v=57",
  "/session_lock.js",
  "/session_lock.js?v=57",
  "/info_page.js",
  "/info_page.js?v=57",
  "/styles.css",
  "/styles.css?v=57",
  "/app.js",
  "/app.js?v=57",
  "/post_features.js",
  "/post_features.js?v=57",
  "/altcha_solver.js",
  "/altcha_solver.js?v=57",
  "/altcha_worker.js",
  "/altcha_worker.js?v=57",
  "/i18n_core.js",
  "/i18n_core.js?v=57",
  "/onboarding_v2.js",
  "/qr_codec.js",
  "/trust_config.js",
  "/pwa_frontier.js",
  "/unified_wave15.js",
  "/pwa_hardware.js",
  "/horizon_spec.js",
  "/locations.js",
  "/nostr_crypto.js",
  "/manifest.webmanifest",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
];

const ALLOWED_TICK_KINDS = new Set([
  "sync_tick",
  "ward_alert",
  "city_breaking",
  "dm_tick",
]);
const COARSE_BUCKET_RE = /^[A-Z]{2}-[A-Z]{2,4}-[A-Z]{2,6}$/;
const SAFE_RELATIVE_URL_RE = /^\/[a-zA-Z0-9\/_-]{0,128}$/;

const ALERT_PREFS_CACHE = "sion-alert-prefs-v1";
const ALERT_PREFS_KEY = "/__sion_alert_prefs__";

function parseOpaqueWakeTick(raw) {
  if (!raw || typeof raw !== "object") return null;
  const t = typeof raw.t === "string" ? raw.t : "";
  const b = typeof raw.b === "string" ? raw.b.trim() : "";
  const e = raw.e;
  if (!ALLOWED_TICK_KINDS.has(t)) return null;
  if (!COARSE_BUCKET_RE.test(b) || b.includes("WARD") || b.startsWith("NPUB1")) return null;
  if (typeof e !== "number" || !Number.isSafeInteger(e) || e < 0) return null;
  return { t, b, e };
}

async function loadAlertPrefs() {
  const defaults = { scope: "my_city", urgency: "important_civic", quietHours: true };
  try {
    const cache = await caches.open(ALERT_PREFS_CACHE);
    const resp = await cache.match(ALERT_PREFS_KEY);
    if (!resp) return defaults;
    const parsed = await resp.json();
    if (!parsed || typeof parsed !== "object") return defaults;
    return {
      scope: typeof parsed.scope === "string" ? parsed.scope : defaults.scope,
      urgency: typeof parsed.urgency === "string" ? parsed.urgency : defaults.urgency,
      quietHours: parsed.quietHours !== false,
    };
  } catch {
    return defaults;
  }
}

function isSafeRelativeUrl(path) {
  if (typeof path !== "string") return false;
  if (path.startsWith("//")) return false;
  return SAFE_RELATIVE_URL_RE.test(path);
}

function isInQuietHoursIst(nowMs) {
  const istMin = ((Math.floor(nowMs / 60000) + 330) % 1440 + 1440) % 1440;
  // Default Quiet Hours: 22:30 (1350) -> 06:30 (390) IST
  return istMin >= 1350 || istMin < 390;
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => {
      return Promise.allSettled(
        PRECACHE_ROUTES.map((route) =>
          cache.add(route).catch(() => null)
        )
      );
    })
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((key) => key !== CACHE_NAME && key !== ALERT_PREFS_CACHE)
          .map((oldKey) => caches.delete(oldKey))
      )
    )
  );
  self.clients.claim();
});

function isRelayOrSocketRequest(url) {
  return (
    url.pathname.startsWith("/relay") ||
    url.pathname.startsWith("/api/") ||
    url.pathname.startsWith("/auth/") ||
    url.pathname.startsWith("/downloads/") ||
    url.pathname.startsWith("/miniapps/") ||
    url.protocol === "ws:" ||
    url.protocol === "wss:"
  );
}

self.addEventListener("message", (event) => {
  if (event.data && event.data.type === "SION_WIPE") {
    event.waitUntil(
      caches.keys().then((keys) => Promise.all(keys.map((k) => caches.delete(k))))
    );
  }
});

self.addEventListener("sync", (event) => {
  if (event.tag === "sion-outbox-sync") {
    event.waitUntil(
      self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
        for (const client of clients) {
          client.postMessage({ type: "SION_FLUSH_OUTBOX" });
        }
      })
    );
  }
});

self.addEventListener("periodicsync", (event) => {
  if (event.tag === "sion-periodic-sync") {
    event.waitUntil(
      self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
        for (const client of clients) {
          client.postMessage({ type: "SION_PERIODIC_SYNC" });
        }
      })
    );
  }
});

// Zero-leakage Web Push handler (SION-SPEC-04, #84):
// Never renders title/body/content from push payloads; emits strictly opaque { t, b, e } wake ticks.
self.addEventListener("push", (event) => {
  let raw = null;
  try {
    raw = event.data ? event.data.json() : null;
  } catch {
    return;
  }
  const tick = parseOpaqueWakeTick(raw);
  if (!tick) return;

  event.waitUntil(
    Promise.all([
      loadAlertPrefs(),
      self.clients.matchAll({ type: "window", includeUncontrolled: true }),
    ]).then(([prefs, clients]) => {
      let hasFocused = false;
      for (const client of clients) {
        if (client.focused) hasFocused = true;
        client.postMessage({ type: "SION_PUSH_WAKE", tick });
      }
      if (hasFocused || tick.t === "sync_tick") return;
      if (prefs.urgency === "off") return;
      if (prefs.scope === "my_ward" && tick.t === "city_breaking") return;
      if (prefs.urgency === "emergencies_only" && tick.t !== "ward_alert") return;
      if (prefs.quietHours && isInQuietHoursIst(Date.now()) && tick.t !== "ward_alert") return;
      const safePath = "/";
      return self.registration.showNotification("SiON Verified Update", {
        body: "New verified update in your area — tap to open SiON.",
        tag: "sion-wake-" + tick.t,
        data: { url: safePath },
      });
    })
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const candidate = event.notification && event.notification.data && event.notification.data.url;
  const targetPath = isSafeRelativeUrl(candidate) ? candidate : "/";
  const targetUrl = new URL(targetPath, self.location.origin).href;
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if (client.url.startsWith(self.location.origin) && "focus" in client) {
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    })
  );
});

self.addEventListener("backgroundfetchsuccess", (event) => {
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        client.postMessage({ type: "SION_BGFETCH_DONE", ok: true, id: event.registration?.id || "" });
      }
    })
  );
});

self.addEventListener("backgroundfetchfail", (event) => {
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        client.postMessage({ type: "SION_BGFETCH_DONE", ok: false, id: event.registration?.id || "" });
      }
    })
  );
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") {
    return;
  }

  const url = new URL(request.url);
  if (url.origin !== self.location.origin || isRelayOrSocketRequest(url)) {
    return;
  }

  // Immutable cache-first for ?v=-versioned static assets; network-first for HTML & unversioned files.
  const isImmutableAsset =
    url.searchParams.has("v") && /\.(?:js|css|wasm|svg|woff2|avif|webp|png)$/i.test(url.pathname);
  if (isImmutableAsset) {
    event.respondWith(
      caches.match(request).then((cached) => {
        if (cached) return cached;
        return fetch(request).then((networkResp) => {
          if (networkResp && networkResp.ok && networkResp.type === "basic") {
            const clone = networkResp.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(request, clone));
          }
          return networkResp;
        });
      })
    );
    return;
  }

  // Network-first for HTML & unversioned app bundles so updates deploy rapidly on LAN/Tailscale.
  event.respondWith(
    fetch(request, { cache: "no-cache" })
      .then((networkResp) => {
        if (networkResp && networkResp.ok && networkResp.type === "basic") {
          const clone = networkResp.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(request, clone));
        }
        return networkResp;
      })
      .catch(async () => {
        const cached = await caches.match(request);
        if (cached) {
          return cached;
        }
        if (request.mode === "navigate") {
          const fallback = await caches.match("/index.html");
          if (fallback) {
            return fallback;
          }
        }
        return new Response("Offline", {
          status: 503,
          statusText: "Service Unavailable",
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      })
  );
});
