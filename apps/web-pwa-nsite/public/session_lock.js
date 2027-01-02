// Pure inactivity auto-lock & appearance helpers + tab-scoped AES-GCM session sealing.
// Never stores plaintext PINs in localStorage or sessionStorage.

export const ALLOWED_IDLE_TIMEOUT_MS = Object.freeze([300_000, 900_000, 1_800_000, 3_600_000]);
export const DEFAULT_IDLE_TIMEOUT_MS = 900_000; // 15 minutes
export const MAX_CLOCK_ROLLBACK_SKEW_MS = 60_000;
export const MAX_ABSOLUTE_SESSION_AGE_MS = 86_400_000; // 24 hours

export const ALLOWED_COLOR_SCHEMES = Object.freeze(["light dark", "light", "dark"]);
export const ALLOWED_THEME_PALETTES = Object.freeze(["horizon", "skyline", "amethyst"]);

const SESSION_KEY_STORAGE = "sion_tab_session_v1";
const SESSION_ACTIVE_STORAGE = "sion_tab_last_active_v1";
const IDB_NAME = "sion_ephemeral_session_db";
const IDB_STORE = "keys";
const IDB_KEY_ID = "tab_key";

export function normalizeIdleTimeoutMs(raw) {
  const n = Number(raw);
  return ALLOWED_IDLE_TIMEOUT_MS.includes(n) ? n : DEFAULT_IDLE_TIMEOUT_MS;
}

export function normalizeColorScheme(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "light" || s === "dark") return s;
  return "light dark";
}

export function normalizeThemePalette(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "skyline" || s === "amethyst") return s;
  return "horizon";
}

/**
 * Pure fail-closed session TTL validator.
 * Rejects missing fields, pubkey mismatch, clock rollback (>60s), or elapsed idle > timeoutMs.
 */
export function isSessionStillValid({
  lastActiveMs,
  expiresAtMs,
  timeoutMs,
  nowMs = Date.now(),
  pubkeyHex,
  expectedPubkeyHex,
} = {}) {
  const normTimeout = normalizeIdleTimeoutMs(timeoutMs);
  const last = Number(lastActiveMs);
  const now = Number(nowMs);
  if (!Number.isFinite(last) || !Number.isFinite(now) || last <= 0 || now <= 0) return false;

  const pk = String(pubkeyHex || "").trim().toLowerCase();
  const expPk = String(expectedPubkeyHex || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pk) || !/^[0-9a-f]{64}$/.test(expPk) || pk !== expPk) return false;

  // Fail closed on backward clock jump.
  if (now < last - MAX_CLOCK_ROLLBACK_SKEW_MS) return false;

  // Enforce idle window.
  if (now - last > normTimeout) return false;

  // Enforce hard expiry envelope if present.
  if (expiresAtMs !== undefined && expiresAtMs !== null) {
    const exp = Number(expiresAtMs);
    if (!Number.isFinite(exp) || now > exp) return false;
  }
  return true;
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function b64ToBytes(b64) {
  const bin = atob(String(b64 || ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function openKeyDb() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("IndexedDB unavailable"));
      return;
    }
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("IndexedDB open failed"));
  });
}

async function getOrCreateSessionKey(rotate = false) {
  if (!globalThis.crypto?.subtle) throw new Error("WebCrypto unavailable");
  const db = await openKeyDb();
  try {
    if (!rotate) {
      const existing = await new Promise((resolve, reject) => {
        const tx = db.transaction(IDB_STORE, "readonly");
        const r = tx.objectStore(IDB_STORE).get(IDB_KEY_ID);
        r.onsuccess = () => resolve(r.result || null);
        r.onerror = () => reject(r.error || new Error("IDB read failed"));
      });
      if (existing) return existing;
    }
    const key = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false, // non-extractable
      ["encrypt", "decrypt"]
    );
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, "readwrite");
      tx.objectStore(IDB_STORE).put(key, IDB_KEY_ID);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error || new Error("IDB write failed"));
    });
    return key;
  } finally {
    try { db.close(); } catch {}
  }
}

async function deleteSessionKey() {
  if (typeof indexedDB === "undefined") return;
  try {
    const db = await openKeyDb();
    try {
      await new Promise((resolve) => {
        const tx = db.transaction(IDB_STORE, "readwrite");
        tx.objectStore(IDB_STORE).delete(IDB_KEY_ID);
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      });
    } finally {
      try { db.close(); } catch {}
    }
  } catch {}
}

export async function sealTabSession(
  pin,
  pubkeyHex,
  timeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
  preserveSealedAtMs = 0
) {
  const cleanPin = String(pin || "").trim();
  const cleanPk = String(pubkeyHex || "").trim().toLowerCase();
  if (cleanPin.length < 4 || !/^[0-9a-f]{64}$/.test(cleanPk)) return false;
  if (typeof sessionStorage === "undefined" || !globalThis.crypto?.subtle) return false;
  try {
    const normTimeout = normalizeIdleTimeoutMs(timeoutMs);
    const now = Date.now();
    const keptSealedAt = Number(preserveSealedAtMs);
    const sealedAtMs =
      Number.isFinite(keptSealedAt) &&
      keptSealedAt > 0 &&
      now >= keptSealedAt - MAX_CLOCK_ROLLBACK_SKEW_MS &&
      now - keptSealedAt <= MAX_ABSOLUTE_SESSION_AGE_MS
        ? keptSealedAt
        : now;
    const key = await getOrCreateSessionKey(false);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const origin = typeof location !== "undefined" ? location.origin : "https://sionhub.com";
    const aad = new TextEncoder().encode(`${origin}|${cleanPk}`);
    const payload = JSON.stringify({
      v: 1,
      pin: cleanPin,
      pubkeyHex: cleanPk,
      sealedAtMs,
      lastActiveMs: now,
      expiresAtMs: Math.min(now + normTimeout, sealedAtMs + MAX_ABSOLUTE_SESSION_AGE_MS),
      timeoutMs: normTimeout,
    });
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        key,
        new TextEncoder().encode(payload)
      )
    );
    sessionStorage.setItem(
      SESSION_KEY_STORAGE,
      JSON.stringify({ v: 1, iv: bytesToB64(iv), ct: bytesToB64(ct), timeoutMs: normTimeout })
    );
    sessionStorage.setItem(SESSION_ACTIVE_STORAGE, String(now));
    return true;
  } catch {
    return false;
  }
}

export function touchTabSessionActivity(timeoutMs = DEFAULT_IDLE_TIMEOUT_MS) {
  if (typeof sessionStorage === "undefined") return;
  try {
    if (!sessionStorage.getItem(SESSION_KEY_STORAGE)) return;
    const now = Date.now();
    const prev = Number(sessionStorage.getItem(SESSION_ACTIVE_STORAGE) || 0);
    // Clamp against backward clock drift of any magnitude (do not move lastActive backward).
    if (prev > 0 && now < prev) return;
    if (prev > 0 && now - prev < 10_000) return;
    const normTimeout = normalizeIdleTimeoutMs(timeoutMs);
    if (prev > 0 && now - prev > normTimeout) return;
    sessionStorage.setItem(SESSION_ACTIVE_STORAGE, String(now));
  } catch {}
}

export async function unsealTabSession(expectedPubkeyHex, configuredTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS) {
  const cleanExpectedPk = String(expectedPubkeyHex || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanExpectedPk)) {
    await clearTabSession();
    return null;
  }
  if (typeof sessionStorage === "undefined" || !globalThis.crypto?.subtle) return null;
  try {
    const rawEnv = sessionStorage.getItem(SESSION_KEY_STORAGE);
    if (!rawEnv) return null;
    const env = JSON.parse(rawEnv);
    if (!env || env.v !== 1 || !env.iv || !env.ct) {
      await clearTabSession();
      return null;
    }
    const key = await getOrCreateSessionKey(false);
    const origin = typeof location !== "undefined" ? location.origin : "https://sionhub.com";
    const aad = new TextEncoder().encode(`${origin}|${cleanExpectedPk}`);
    const ptBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(env.iv), additionalData: aad },
      key,
      b64ToBytes(env.ct)
    );
    const data = JSON.parse(new TextDecoder().decode(ptBuf));
    const timeoutMs = normalizeIdleTimeoutMs(configuredTimeoutMs || env.timeoutMs || data.timeoutMs);
    const sealedLastMs = Number(data.sealedAtMs || data.lastActiveMs || 0);
    const nowMs = Date.now();
    // Enforce absolute 24h cap on the encrypted envelope so tampering with sessionStorage lastActiveMs cannot extend it forever.
    if (!Number.isFinite(sealedLastMs) || sealedLastMs <= 0 || nowMs < sealedLastMs - MAX_CLOCK_ROLLBACK_SKEW_MS || nowMs - sealedLastMs > MAX_ABSOLUTE_SESSION_AGE_MS) {
      await clearTabSession();
      return null;
    }
    const activeRaw = Number(sessionStorage.getItem(SESSION_ACTIVE_STORAGE) || sealedLastMs);
    const lastActiveMs = Number.isFinite(activeRaw) && activeRaw >= sealedLastMs ? activeRaw : sealedLastMs;
    const valid = isSessionStillValid({
      lastActiveMs,
      expiresAtMs: Math.min(lastActiveMs + timeoutMs, sealedLastMs + MAX_ABSOLUTE_SESSION_AGE_MS),
      timeoutMs,
      nowMs,
      pubkeyHex: data.pubkeyHex,
      expectedPubkeyHex: cleanExpectedPk,
    });
    if (!valid || typeof data.pin !== "string" || data.pin.length < 4) {
      await clearTabSession();
      return null;
    }
    sessionStorage.setItem(SESSION_ACTIVE_STORAGE, String(nowMs));
    return { pin: data.pin, pubkeyHex: cleanExpectedPk, timeoutMs, sealedAtMs: sealedLastMs };
  } catch {
    await clearTabSession();
    return null;
  }
}

export async function clearTabSession() {
  try {
    if (typeof sessionStorage !== "undefined") {
      sessionStorage.removeItem(SESSION_KEY_STORAGE);
      sessionStorage.removeItem(SESSION_ACTIVE_STORAGE);
    }
  } catch {}
  await deleteSessionKey();
}
