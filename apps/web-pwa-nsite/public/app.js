/**
 * SION Progressive Web App Controller (`app.js`).
 * Twitter-style social timeline + multi-language civic reporting + live BIP-340 relay sync.
 * Zero protocol jargon in visible UI; automatic invisible photo optimization & GPS scrubbing.
 */

import { LANGUAGES, ensureLanguagePack, getLangMeta, t } from "./i18n_core.js?v=57";
import { fetchAndSolveAltcha } from "./altcha_solver.js?v=57";
import {
  DEFAULT_IDLE_TIMEOUT_MS,
  MAX_ABSOLUTE_SESSION_AGE_MS,
  MAX_CLOCK_ROLLBACK_SKEW_MS,
  clearTabSession,
  isSessionStillValid,
  normalizeColorScheme,
  normalizeIdleTimeoutMs,
  normalizeThemePalette,
  sealTabSession,
  touchTabSessionActivity,
  unsealTabSession,
} from "./session_lock.js?v=57";
import {
  MAX_BOOKMARKS,
  MAX_MEMBERS_PER_LIST,
  MAX_MUTED_THREADS,
  MAX_MUTED_WORDS,
  MAX_REPLIES_PER_THREAD,
  MAX_REPLY_CHARS,
  MAX_USER_LISTS,
  computePostActorHashHex,
  defaultInteractionGate,
  evaluatePostInteractionGate,
  extractQuotedPostId,
  matchesMutedRule,
  normalizeMuteWord,
  normalizeReplyRecord,
  orderThreadReplies,
  parseNip10ThreadRefs,
  slugifyListId,
  sortRepliesAscending,
  validateAndNormalizeGate,
} from "./post_features.js?v=57";
export { parseNip10ThreadRefs, orderThreadReplies, evaluatePostInteractionGate };
import { INDIA_LOCATIONS, buildCustomWardRecord, findLocationByWardId } from "./locations.js";
import {
  SAFE_BLOSSOM_MIMES,
  buildGroundIssueContent,
  bytesToHex,
  generateSecretKeyHex,
  getPublicKeyHex,
  isSafeSameOriginBlossomUrl,
  nip44ConversationKey,
  nip44DecryptV2,
  nip44EncryptV2,
  parseImetaTags,
  sanitizeAttachmentFilename,
  sanitizeMediaDataUrl,
  sha256Bytes,
  sha256Hex,
  signBip340SchnorrHex,
  signNip01Event,
  verifyExternalSignedEvent,
  verifyNip01Event,
} from "./nostr_crypto.js";
export {
  SAFE_BLOSSOM_MIMES,
  isSafeSameOriginBlossomUrl,
  parseImetaTags,
  sanitizeAttachmentFilename,
};
import {
  MAX_CUSTOM_RELAYS,
  OpfsChunkStore,
  RadioBridgeController,
  WakeLockController,
  detectComputeCapabilityTier,
  kissDecodeFrame,
  kissEncodeFrame,
  runOnDeviceComputeTask,
  sha256HexAsync,
  validateRelayUrl,
} from "./pwa_hardware.js";
import { HORIZON_MODULES } from "./horizon_spec.js";
import {
  HELP_ARTICLES,
  decryptQrPairingPayload,
  encryptQrPairingPayload,
  suggestHandlesLocal,
  validateBunkerUri,
  validateHandleLocal,
} from "./onboarding_v2.js";
import {
  buildPairingUri,
  parseQrPayload,
  renderQrSvg,
} from "./qr_codec.js";

let cachedJsQr = null;
async function loadJsQr() {
  if (cachedJsQr) return cachedJsQr;
  const mod = await import("./vendor/jsqr.js?v=34");
  cachedJsQr = mod.default || mod;
  return cachedJsQr;
}

/**
 * Pure WebAuthn option builders compatible with 1Password, Bitwarden, Google Password Manager,
 * hardware security keys, and built-in biometrics.
 * - Explicitly OMITS `authenticatorAttachment` so password managers (1Password etc.) appear.
 * - Sets `residentKey: "required"` + `requireResidentKey: true` for discoverable passkeys.
 */
export function normalizeBufferSource(raw, maxBytes = 8192) {
  if (!raw || !Number.isInteger(maxBytes) || maxBytes <= 0) return null;
  if (ArrayBuffer.isView(raw)) {
    if (raw.byteLength === 0 || raw.byteLength > maxBytes) return null;
    return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength).slice();
  }
  if (raw instanceof ArrayBuffer || Object.prototype.toString.call(raw) === "[object ArrayBuffer]") {
    if (raw.byteLength === 0 || raw.byteLength > maxBytes) return null;
    return new Uint8Array(raw).slice();
  }
  if (Array.isArray(raw)) {
    if (raw.length === 0 || raw.length > maxBytes) return null;
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) {
      if (!Object.prototype.hasOwnProperty.call(raw, i)) return null;
      const v = raw[i];
      if (!Number.isInteger(v) || v < 0 || v > 255) return null;
      out[i] = v;
    }
    return out;
  }
  if (typeof raw === "object") {
    let count = 0;
    for (const k in raw) {
      if (!Object.prototype.hasOwnProperty.call(raw, k)) continue;
      count += 1;
      if (count > maxBytes) return null;
    }
    if (count === 0) return null;
    const out = new Uint8Array(count);
    for (let i = 0; i < count; i++) {
      if (!Object.prototype.hasOwnProperty.call(raw, String(i))) return null;
      const v = raw[String(i)];
      if (!Number.isInteger(v) || v < 0 || v > 255) return null;
      out[i] = v;
    }
    return out;
  }
  return null;
}

export function formatPasskeyUsername(handle, pubkeyHex = "") {
  const raw = String(handle || "").trim().replace(/^@+/, "");
  const localRaw = raw.split("@")[0] || "";
  let local = localRaw.toLowerCase().replace(/[^a-z0-9._-]/g, "").slice(0, 48);
  if (!local) {
    const pk = String(pubkeyHex || "").trim().toLowerCase().replace(/[^0-9a-f]/g, "").slice(0, 12);
    local = pk || "member";
  }
  return `${local}@sionhub.com`;
}

export function isValidBase64Url(value) {
  return typeof value === "string" &&
    value.length > 0 &&
    value.length % 4 !== 1 &&
    /^[A-Za-z0-9_-]+$/.test(value);
}

export function sanitizeListMemberHandle(raw) {
  const s = String(raw || "").trim().replace(/^@+/, "").split("@")[0] || "";
  const clean = s.toLowerCase().replace(/[^a-z0-9._-]/g, "").slice(0, 64);
  return clean && /^[a-z0-9._-]{1,64}$/.test(clean) ? `@${clean}` : "";
}

export function isSafeLightboxImageSrc(src, origin = "https://sionhub.com") {
  const raw = String(src || "").trim();
  if (!raw) return null;
  const safeBlossom = isSafeSameOriginBlossomUrl(raw, origin);
  if (safeBlossom && safeBlossom.url) return safeBlossom.url;
  const safeData = sanitizeMediaDataUrl(raw, "image");
  if (safeData) return safeData;
  return null;
}

export async function signalPasskeyUserDetails({ rpId, pubkeyHex, handle, displayName } = {}) {
  const pkc = globalThis.PublicKeyCredential;
  if (!pkc || typeof pkc.signalCurrentUserDetails !== "function") return false;
  const serverRp = String(rpId || "").trim();
  const cleanPk = String(pubkeyHex || "").trim().toLowerCase();
  if (!serverRp || !/^[0-9a-f]{64}$/.test(cleanPk)) return false;
  const pkBytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    pkBytes[i] = parseInt(cleanPk.slice(i * 2, i * 2 + 2), 16);
  }
  const userId = bytesToBase64Url(pkBytes);
  if (!isValidBase64Url(userId)) {
    console.warn("signalCurrentUserDetails skipped: invalid Base64URL userId.");
    return false;
  }
  const passkeyName = formatPasskeyUsername(handle, cleanPk);
  const safeDisplay = String(displayName || passkeyName).trim().slice(0, 64) || passkeyName;
  try {
    await pkc.signalCurrentUserDetails({
      rpId: serverRp,
      userId,
      name: passkeyName,
      displayName: safeDisplay,
    });
    return true;
  } catch (e) {
    console.warn("signalCurrentUserDetails warning:", e);
    return false;
  }
}

export function buildPasskeyCreateOptions({ challenge, userId, handle, displayName, hostname, prfSalt, includePrf = true }) {
  const passkeyName = formatPasskeyUsername(handle);
  const cleanLabel = passkeyName.split("@")[0] || "member";
  const opts = {
    challenge,
    rp: { id: hostname, name: "SiON" },
    user: {
      id: userId,
      name: passkeyName,
      displayName: String(displayName || cleanLabel).slice(0, 64),
    },
    pubKeyCredParams: [
      { alg: -7, type: "public-key" },
      { alg: -257, type: "public-key" },
      { alg: -8, type: "public-key" },
    ],
    authenticatorSelection: {
      residentKey: "required",
      requireResidentKey: true,
      userVerification: "preferred",
    },
    timeout: 60000,
  };
  if (includePrf && prfSalt) {
    opts.extensions = { prf: { eval: { first: prfSalt } } };
  }
  return opts;
}

export function buildPasskeyGetOptions({ challenge, hostname, mode = "webauthn_idb", storedCredIdBytes = null, prfSalt = null, immediate = false }) {
  const opts = {
    challenge,
    rpId: hostname,
    userVerification: "preferred",
    timeout: 60000,
  };
  if (immediate) {
    // Immediate UI mode forbids non-empty allowCredentials per WebAuthn privacy rules.
    return opts;
  }
  if (mode === "prf" && storedCredIdBytes && prfSalt) {
    opts.allowCredentials = [{ id: storedCredIdBytes, type: "public-key" }];
    opts.extensions = { prf: { eval: { first: prfSalt } } };
  } else {
    // Empty allowCredentials lets 1Password / Bitwarden / OS passkey picker show saved passkeys.
    opts.allowCredentials = [];
  }
  return opts;
}

export function bytesToBase64Url(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(str) {
  const raw = String(str || "");
  if (!raw || /\s/.test(raw) || !/^[A-Za-z0-9\-_]+$/.test(raw) || raw.length % 4 === 1) {
    throw new Error("Invalid base64url string");
  }
  const norm = raw.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  const bin = atob(norm + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToStdBase64(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin);
}

function stdBase64ToBytes(str) {
  const bin = atob(String(str || ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function parseCreationOptionsCompat(pkJson) {
  if (typeof PublicKeyCredential !== "undefined" && typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function") {
    return PublicKeyCredential.parseCreationOptionsFromJSON(pkJson);
  }
  const out = { ...pkJson };
  out.challenge = base64UrlToBytes(pkJson.challenge);
  if (pkJson.user) {
    out.user = { ...pkJson.user, id: base64UrlToBytes(pkJson.user.id) };
  }
  if (Array.isArray(pkJson.excludeCredentials)) {
    out.excludeCredentials = pkJson.excludeCredentials.map((c) => ({
      ...c,
      id: base64UrlToBytes(c.id),
    }));
  }
  return out;
}

export function parseRequestOptionsCompat(pkJson) {
  if (typeof PublicKeyCredential !== "undefined" && typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function") {
    return PublicKeyCredential.parseRequestOptionsFromJSON(pkJson);
  }
  const out = { ...pkJson };
  out.challenge = base64UrlToBytes(pkJson.challenge);
  if (Array.isArray(pkJson.allowCredentials)) {
    out.allowCredentials = pkJson.allowCredentials.map((c) => ({
      ...c,
      id: base64UrlToBytes(c.id),
    }));
  }
  return out;
}

export function serializeCredentialCompat(cred) {
  if (cred && typeof cred.toJSON === "function") {
    return cred.toJSON();
  }
  const rawId = normalizeBufferSource(cred?.rawId);
  if (!rawId) throw new Error("Missing credential rawId");
  const resp = cred.response || {};
  const outResp = {
    clientDataJSON: bytesToBase64Url(normalizeBufferSource(resp.clientDataJSON)),
  };
  if (resp.attestationObject) {
    outResp.attestationObject = bytesToBase64Url(normalizeBufferSource(resp.attestationObject));
  }
  if (resp.authenticatorData) {
    outResp.authenticatorData = bytesToBase64Url(normalizeBufferSource(resp.authenticatorData));
  }
  if (resp.signature) {
    outResp.signature = bytesToBase64Url(normalizeBufferSource(resp.signature));
  }
  if (resp.userHandle) {
    const uh = normalizeBufferSource(resp.userHandle);
    if (uh && uh.byteLength > 0) outResp.userHandle = bytesToBase64Url(uh);
  }
  return {
    id: cred.id || bytesToBase64Url(rawId),
    rawId: bytesToBase64Url(rawId),
    type: cred.type || "public-key",
    response: outResp,
    clientExtensionResults: cred.getClientExtensionResults?.() || {},
  };
}

export function deriveDeterministicPrfSalt(rpId) {
  const cleanRp = String(rpId || "").trim().toLowerCase();
  return sha256Bytes(new TextEncoder().encode(`SION-PASSKEY-PRF-SALT-V1|${cleanRp}`));
}

const PIN_VAULT_PBKDF2_ITERS = 210000;

async function hashFallbackPinPbkdf2(pin, existingSaltB64 = "") {
  const salt = existingSaltB64 ? stdBase64ToBytes(existingSaltB64) : new Uint8Array(16);
  if (!existingSaltB64) crypto.getRandomValues(salt);
  const pinBytes = new TextEncoder().encode(String(pin || ""));
  const baseKey = await crypto.subtle.importKey("raw", pinBytes, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: PIN_VAULT_PBKDF2_ITERS, hash: "SHA-256" },
    baseKey,
    256
  );
  return { salt_b64: bytesToStdBase64(salt), hash_b64: bytesToStdBase64(new Uint8Array(bits)) };
}

function ctEqualStrings(a, b) {
  const sa = String(a || "");
  const sb = String(b || "");
  if (sa.length !== sb.length || sa.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i++) diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  return diff === 0;
}

function persistProfileSafe() {
  if (loadJsonStorage("vault_snapshot", "")) {
    saveJsonStorage("profile", {
      pubkeyHex: profile.pubkeyHex,
      name: profile.name,
      handle: profile.handle,
    });
  } else {
    saveJsonStorage("profile", profile);
  }
}

async function derivePinVaultAesKey(pin, saltBytes) {
  const pinBytes = new TextEncoder().encode(String(pin || ""));
  const baseKey = await crypto.subtle.importKey("raw", pinBytes, "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations: PIN_VAULT_PBKDF2_ITERS, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encryptPinVaultEnvelope(payloadObj, pin, rpId, npubHex) {
  const cleanPin = String(pin || "").trim();
  const cleanRp = String(rpId || "").trim().toLowerCase();
  const cleanNpub = String(npubHex || "").trim().toLowerCase();
  if (cleanPin.length < 4 || !cleanRp || !/^[0-9a-f]{64}$/.test(cleanNpub)) {
    throw new Error("Invalid PIN vault envelope parameters");
  }
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);
  const key = await derivePinVaultAesKey(cleanPin, salt);
  const aad = new TextEncoder().encode(`SION-PASSKEY-PINVAULT-V1|${cleanRp}|${cleanNpub}`);
  const pt = new TextEncoder().encode(JSON.stringify(payloadObj));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, pt));
  const envJson = JSON.stringify({
    v: 1,
    mode: "pin_vault",
    salt_b64: bytesToStdBase64(salt),
    iv_b64: bytesToStdBase64(iv),
    ct_b64: bytesToStdBase64(ct),
  });
  return bytesToStdBase64(new TextEncoder().encode(envJson));
}

export async function decryptPinVaultEnvelope(wrappedB64, pin, rpId, npubHex) {
  const cleanPin = String(pin || "").trim();
  const cleanRp = String(rpId || "").trim().toLowerCase();
  const cleanNpub = String(npubHex || "").trim().toLowerCase();
  const env = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(stdBase64ToBytes(wrappedB64)));
  if (!env || env.v !== 1 || env.mode !== "pin_vault") {
    throw new Error("Unsupported vault envelope");
  }
  const salt = stdBase64ToBytes(env.salt_b64);
  const iv = stdBase64ToBytes(env.iv_b64);
  const ct = stdBase64ToBytes(env.ct_b64);
  const key = await derivePinVaultAesKey(cleanPin, salt);
  const aad = new TextEncoder().encode(`SION-PASSKEY-PINVAULT-V1|${cleanRp}|${cleanNpub}`);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, ct);
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(pt));
}

async function derivePrfEnvelopeAesKey(prfBuf, saltBytes) {
  const prfRaw = normalizeBufferSource(prfBuf);
  if (!prfRaw || prfRaw.byteLength < 32) {
    throw new Error("Invalid PRF output");
  }
  const prfBytes = new Uint8Array(prfRaw);
  try {
    if (prfBytes.every((b) => b === 0)) {
      throw new Error("Invalid zero PRF output");
    }
    const baseKey = await crypto.subtle.importKey("raw", prfBytes, "HKDF", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: saltBytes,
        info: new TextEncoder().encode("SION-PASSKEY-PRF-SYNC-V1"),
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  } finally {
    prfBytes.fill(0);
  }
}

export async function encryptPrfVaultEnvelope(payloadObj, prfBuf, rpId, npubHex) {
  const cleanRp = String(rpId || "").trim().toLowerCase();
  const cleanNpub = String(npubHex || "").trim().toLowerCase();
  const salt = new Uint8Array(32);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);
  const key = await derivePrfEnvelopeAesKey(prfBuf, salt);
  const aad = new TextEncoder().encode(`SION-PASSKEY-PRF-V1|${cleanRp}|${cleanNpub}`);
  const pt = new TextEncoder().encode(JSON.stringify(payloadObj));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, pt));
  const envJson = JSON.stringify({
    v: 1,
    mode: "prf",
    salt_b64: bytesToStdBase64(salt),
    iv_b64: bytesToStdBase64(iv),
    ct_b64: bytesToStdBase64(ct),
  });
  return bytesToStdBase64(new TextEncoder().encode(envJson));
}

export async function decryptPrfVaultEnvelope(wrappedB64, prfBuf, rpId, npubHex) {
  const cleanRp = String(rpId || "").trim().toLowerCase();
  const cleanNpub = String(npubHex || "").trim().toLowerCase();
  const env = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(stdBase64ToBytes(wrappedB64)));
  if (!env || env.v !== 1 || env.mode !== "prf") {
    throw new Error("Unsupported PRF vault envelope");
  }
  const salt = stdBase64ToBytes(env.salt_b64);
  const iv = stdBase64ToBytes(env.iv_b64);
  const ct = stdBase64ToBytes(env.ct_b64);
  const key = await derivePrfEnvelopeAesKey(prfBuf, salt);
  const aad = new TextEncoder().encode(`SION-PASSKEY-PRF-V1|${cleanRp}|${cleanNpub}`);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, ct);
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(pt));
}

const MAX_WEBP_BUDGET_BYTES = 22 * 1024;
const MAX_VOICE_B64_CHARS = 32 * 1024;
const STORAGE_PREFIX = "sion_web_v3_";

export class IsomorphicWebRuntime {
  constructor(wardId = "IN-KA-BLR-W148", geohash7 = "tdr1v9q") {
    this.wardId = wardId;
    this.geohash7 = geohash7;
    this.primaryPin = null;
    this.duressPin = null;
    this.wiped = false;
    this.decoyMode = false;
    this.walletSats = 0;
    this.wardBountySats = 0;
    this.issues = [];
    this.posts = [];
    this.following = new Set();
    this.seenFingerprints = new Map();
    this.profile = { displayName: "Citizen", handle: "neighbor", homeWardId: wardId };
  }

  dispatch(commandJson) {
    const cmd = JSON.parse(commandJson);
    switch (cmd.op) {
      case "get_protocol_info":
        return JSON.stringify({
          protocol_version: "2.0.0",
          ward_id: this.wardId,
          default_geohash_7: this.geohash7,
          active_npub_hex: this.decoyMode ? null : "24653eac434488002cc06bbfb7f10fe18991e35f9fe4302dbea6d2353dc0ab1c",
        });
      case "set_location": {
        this.wardId = cmd.ward_id || this.wardId;
        this.geohash7 = cmd.geohash_7 || this.geohash7;
        return JSON.stringify({ ward_id: this.wardId, geohash_7: this.geohash7 });
      }
      case "cast_poll_vote":
        this.guardNotDecoy();
        return JSON.stringify({
          signed_event: {
            kind: 1018,
            created_at: cmd.now_utc,
            tags: [["e", cmd.poll_event_id_hex], ["response", cmd.option_code], ["ward", cmd.ward_id || this.wardId]],
            content: "",
          },
        });
      case "provision_vault":
        if (cmd.primary_pin === cmd.duress_pin) {
          throw new Error("Account PIN and Emergency PIN must differ");
        }
        this.primaryPin = cmd.primary_pin;
        this.duressPin = cmd.duress_pin;
        this.wiped = false;
        this.decoyMode = false;
        return JSON.stringify({
          npub_xonly_hex: "24653eac434488002cc06bbfb7f10fe18991e35f9fe4302dbea6d2353dc0ab1c",
        });
      case "unlock_vault":
        if (this.duressPin && cmd.pin === this.duressPin) {
          this.wiped = true;
          this.decoyMode = true;
          this.issues = [];
          this.posts = [];
          this.walletSats = 0;
          return JSON.stringify({
            mode: "DECOY_READ_ONLY",
            primary_wiped: true,
            decoy_headlines_count: 2,
            active_npub_xonly_hex: null,
          });
        }
        if (this.primaryPin && cmd.pin === this.primaryPin && !this.wiped) {
          this.decoyMode = false;
          return JSON.stringify({
            mode: "PRIMARY_CITIZEN",
            primary_wiped: false,
            decoy_headlines_count: 0,
            active_npub_xonly_hex: "24653eac434488002cc06bbfb7f10fe18991e35f9fe4302dbea6d2353dc0ab1c",
          });
        }
        throw new Error("Invalid or cleared PIN");
      case "get_decoy_news_feed":
        return JSON.stringify({
          decoy_news: [
            {
              item_id: "decoy-01",
              ward_id: this.wardId,
              headline: "Local Park Morning Horticulture & Sapling Counter",
              summary: "Saturday 7:30 AM park nursery counter open for residents.",
            },
            {
              item_id: "decoy-02",
              ward_id: this.wardId,
              headline: "Public Library Reading Hall Extended Hours",
              summary: "Reading room open 8:00 AM – 8:00 PM Monday through Sunday.",
            },
          ],
        });
      case "publish_social_post": {
        this.guardNotDecoy();
        const postId = `post-${Date.now()}-${this.posts.length + 1}`;
        const post = {
          id: postId,
          kind: 1,
          ward_id: cmd.ward_id || this.wardId,
          geohash_7: cmd.geohash_7 || this.geohash7,
          location_label: cmd.location_label || cmd.ward_id || this.wardId,
          reporter_role: cmd.reporter_role === "visitor" ? "visitor" : "resident",
          author_name: cmd.author_name || this.profile.displayName,
          author_handle: cmd.author_handle || this.profile.handle,
          text: String(cmd.text || ""),
          likes: 0,
          reposts: 0,
          replies: [],
          created_at: cmd.now_utc || Math.floor(Date.now() / 1000),
        };
        this.posts.unshift(post);
        return JSON.stringify({ post });
      }
      case "submit_photo_report": {
        this.guardNotDecoy();
        const targetWard = cmd.ward_id || this.wardId;
        const targetGeo = cmd.geohash_7 || this.geohash7;
        const normRule = String(cmd.statutory_rule_id || "INFRA_POTHOLE_002").startsWith("INFRA_SEWAGE")
          ? "INFRA_SEWAGE_001"
          : "INFRA_POTHOLE_002";
        const fp = `${normRule}:${targetGeo.slice(0, 5)}:${(cmd.rgb_preview_base64 || "").slice(0, 24)}`;
        if (this.seenFingerprints.has(fp)) {
          return JSON.stringify({
            action: "PROMPT_ONE_TAP_COSIGN",
            matched_existing_issue_id: this.seenFingerprints.get(fp),
            created_issue_id: null,
            blossom_sha256_hex: "ab".repeat(32),
            dhash_hex: "528d0e8f0e8f2994",
            signed_nostr_event_json: null,
          });
        }
        const id = `issue-${targetWard}-${this.issues.length + 1}`;
        this.seenFingerprints.set(fp, id);
        const depts =
          normRule === "INFRA_SEWAGE_001"
            ? ["Water & Sewerage Board", "City Health Desk"]
            : ["Road Engineering Cell", "Municipal Civic Desk"];
        this.issues.unshift({
          issue_id: id,
          ward_id: targetWard,
          geohash_7: targetGeo,
          statutory_rule_id: normRule,
          reporter_role: cmd.reporter_role === "visitor" ? "visitor" : "resident",
          title: cmd.title,
          summary: cmd.summary,
          stage: "REPORTED",
          cosign_count: 1,
          depts,
        });
        return JSON.stringify({
          action: "CREATED_CANONICAL_ISSUE",
          matched_existing_issue_id: null,
          created_issue_id: id,
          blossom_sha256_hex: "cd".repeat(32),
          dhash_hex: "528d0e8f0e8f2994",
          signed_nostr_event_json: "{}",
        });
      }
      case "list_ward_issues":
        this.guardNotDecoy();
        return JSON.stringify({ issues: this.issues });
      case "export_rti_and_syndication": {
        this.guardNotDecoy();
        const rtiText = `%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n% Section 6(1) & 4(1)(d) RTI for ${cmd.issue_id}\n%%EOF\n`;
        const b64 = typeof btoa === "function" ? btoa(rtiText) : Buffer.from(rtiText, "utf8").toString("base64");
        return JSON.stringify({
          rti_reference_id: `rti-${cmd.issue_id}`,
          pdf_base64: b64,
          rss20_xml: `<rss version="2.0"><channel><title>${this.wardId}</title></channel></rss>`,
          activitypub_json: JSON.stringify({ type: "Create", issue: cmd.issue_id }),
        });
      }
      case "claim_local_ad":
        this.guardNotDecoy();
        this.walletSats += 40;
        this.wardBountySats += 20;
        return JSON.stringify({ wallet_balance_sats: this.walletSats, ward_bounty_sats: this.wardBountySats });
      default:
        throw new Error(`Unknown command ${cmd.op}`);
    }
  }

  guardNotDecoy() {
    if (this.decoyMode) {
      throw new Error("Account is currently in safety notice mode");
    }
  }
}

async function decodeImageSource(fileOrBlob) {
  if (typeof createImageBitmap === "function") {
    try {
      return await createImageBitmap(fileOrBlob);
    } catch {
      // Fallback to Image element
    }
  }
  const url = URL.createObjectURL(fileOrBlob);
  try {
    return await new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => resolve(img);
      img.onerror = reject;
      img.src = url;
    });
  } finally {
    URL.revokeObjectURL(url);
  }
}

/**
 * Redraws any photo (JPG/PNG/HEIC/WebP) onto Canvas to strip EXIF/GPS metadata and
 * automatically compresses it cleanly under 28 KB WebP/JPEG without user effort.
 */
export async function transcodeAndScrubTo40KbWebp(file) {
  const source = await decodeImageSource(file);
  const srcW = source.width || source.naturalWidth || 640;
  const srcH = source.height || source.naturalHeight || 480;

  // Perceptual 36x32 RGB preview for local duplicate matching
  const thumb = document.createElement("canvas");
  thumb.width = 36;
  thumb.height = 32;
  const tctx = thumb.getContext("2d");
  tctx.drawImage(source, 0, 0, 36, 32);
  const rgba = tctx.getImageData(0, 0, 36, 32).data;
  const rgb = new Uint8Array(36 * 32 * 3);
  for (let i = 0, j = 0; i < rgba.length; i += 4, j += 3) {
    rgb[j] = rgba[i];
    rgb[j + 1] = rgba[i + 1];
    rgb[j + 2] = rgba[i + 2];
  }

  let maxDim = 720;
  let finalBlob = null;
  let finalMime = "image/webp";

  for (let step = 0; step < 3; step++) {
    const scale = Math.min(1, maxDim / Math.max(srcW, srcH));
    const w = Math.max(24, Math.round(srcW * scale));
    const h = Math.max(24, Math.round(srcH * scale));
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    canvas.getContext("2d").drawImage(source, 0, 0, w, h);

    for (const mime of ["image/webp", "image/jpeg"]) {
      let quality = 0.76;
      while (quality >= 0.22) {
        const b = await new Promise((res) => canvas.toBlob(res, mime, quality));
        if (b && b.type === mime) {
          finalBlob = b;
          finalMime = mime;
          if (b.size <= MAX_WEBP_BUDGET_BYTES) {
            const arr = new Uint8Array(await b.arrayBuffer());
            const b64 = bytesToBase64(arr);
            return {
              dataUrl: `data:${mime};base64,${b64}`,
              webpBase64: b64,
              rgbPreviewBase64: bytesToBase64(rgb),
              sha256Hex: sha256Hex(arr),
              byteLength: arr.byteLength,
            };
          }
        }
        quality -= 0.16;
      }
    }
    maxDim = Math.round(maxDim * 0.65);
  }

  const fallbackArr = finalBlob ? new Uint8Array(await finalBlob.arrayBuffer()) : new Uint8Array([0x52, 0x49, 0x46, 0x46]);
  const fallbackB64 = bytesToBase64(fallbackArr);
  return {
    dataUrl: `data:${finalMime};base64,${fallbackB64}`,
    webpBase64: fallbackB64,
    rgbPreviewBase64: bytesToBase64(rgb),
    sha256Hex: sha256Hex(fallbackArr),
    byteLength: fallbackArr.byteLength,
  };
}

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function loadJsonStorage(key, fallback) {
  try {
    const raw = localStorage.getItem(STORAGE_PREFIX + key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function saveJsonStorage(key, val) {
  try {
    localStorage.setItem(STORAGE_PREFIX + key, JSON.stringify(val));
  } catch {
    // Ignore storage quota errors
  }
}

function formatRelativeTime(unixSec) {
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - unixSec);
  if (diff < 60) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function parseTagValue(tags, key) {
  const found = (tags || []).find((row) => Array.isArray(row) && row[0] === key && typeof row[1] === "string");
  return found ? found[1] : null;
}

const MAX_OUTBOX_EVENTS = 200;
const OUTBOX_STORAGE_KEY = "sion_offline_outbox_v1";
const PRIVATE_TRANSPORT_ONLY_KINDS = new Set([3880, 3881, 3882, 3885]);

function loadOfflineOutbox() {
  try {
    const raw = JSON.parse(localStorage.getItem(OUTBOX_STORAGE_KEY) || "[]");
    return Array.isArray(raw) ? raw.slice(-MAX_OUTBOX_EVENTS) : [];
  } catch {
    return [];
  }
}

function saveOfflineOutbox(items) {
  try {
    localStorage.setItem(OUTBOX_STORAGE_KEY, JSON.stringify(items.slice(-MAX_OUTBOX_EVENTS)));
  } catch {}
}

export const NOSTR_EVENT_ID_RE = /^[0-9a-f]{64}$/;

export function isValidNostrEventId(id) {
  return typeof id === "string" && NOSTR_EVENT_ID_RE.test(id);
}

export function parsePostDeepLink(search = "", hash = "") {
  const params = new URLSearchParams(String(search || ""));
  const rawSource = params.get("src");
  const source = rawSource && /^[a-z0-9_-]{1,24}$/i.test(rawSource) ? rawSource : null;
  if (params.has("post")) {
    const rawPost = params.get("post") || "";
    const valid = isValidNostrEventId(rawPost);
    return { present: true, valid, postId: valid ? rawPost : null, source };
  }
  const h = String(hash || "");
  if (h.startsWith("#post-")) {
    const rawPost = h.slice(6);
    const valid = isValidNostrEventId(rawPost);
    return { present: true, valid, postId: valid ? rawPost : null, source };
  }
  return { present: false, valid: false, postId: null, source: null };
}

export function buildPostDeepLinkFilters(postId) {
  if (!isValidNostrEventId(postId)) {
    throw new RangeError("Invalid Nostr event id");
  }
  return [
    { ids: [postId] },
    { kinds: [1, 5, 6, 7], "#e": [postId], limit: 200 },
    { kinds: [33891], "#d": [postId], limit: 5 },
  ];
}

export function extractSafeHttpsSegments(text) {
  const raw = String(text || "");
  if (!raw) return [];
  const segments = [];
  const re = /https:\/\/[^\s<>"]+/g;
  let lastIndex = 0;
  let m;
  while ((m = re.exec(raw)) !== null) {
    if (m.index > lastIndex) {
      segments.push({ type: "text", value: raw.slice(lastIndex, m.index) });
    }
    const token = m[0];
    const prevChar = m.index > 0 ? raw[m.index - 1] : "";
    const validBoundary = m.index === 0 || /[\s([{"'`<]/.test(prevChar);
    let end = token.length;
    while (end > 8) {
      const ch = token[end - 1];
      if (ch === "." || ch === "," || ch === ";" || ch === "!" || ch === "?" || ch === ":" || ch === "'" || ch === "`") {
        end -= 1;
      } else if (ch === ")") {
        const inner = token.slice(0, end - 1);
        const opens = (inner.match(/\(/g) || []).length;
        const closes = (inner.match(/\)/g) || []).length;
        if (closes >= opens) end -= 1;
        else break;
      } else if (ch === "]") {
        const inner = token.slice(0, end - 1);
        const opens = (inner.match(/\[/g) || []).length;
        const closes = (inner.match(/\]/g) || []).length;
        if (closes >= opens) end -= 1;
        else break;
      } else {
        break;
      }
    }
    const candidate = token.slice(0, end);
    const trailing = token.slice(end);
    let safeHref = "";
    try {
      const hasUnsafeChars = /[\u0000-\u001f\u007f\s\\\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(candidate);
      const authorityPart = candidate.slice(8).split(/[/?#]/, 1)[0];
      if (validBoundary && !hasUnsafeChars && !authorityPart.includes("@")) {
        const u = new URL(candidate);
        const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
        const v4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
        const isPrivateV4 = v4 && (() => {
          const a = Number(v4[1]);
          const b = Number(v4[2]);
          return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
        })();
        const isPrivateV6 = h.includes(":") && (h === "::1" || h === "::" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd"));
        const isPrivateHost = !h || h === "localhost" || h.endsWith(".localhost") || isPrivateV4 || isPrivateV6;
        if (u.protocol === "https:" && !u.username && !u.password && !isPrivateHost) {
          safeHref = u.href;
        }
      }
    } catch {}
    if (safeHref) {
      segments.push({ type: "link", value: candidate, href: safeHref });
      if (trailing) segments.push({ type: "text", value: trailing });
    } else {
      segments.push({ type: "text", value: token });
    }
    lastIndex = m.index + token.length;
  }
  if (lastIndex < raw.length) {
    segments.push({ type: "text", value: raw.slice(lastIndex) });
  }
  return segments;
}

class LiveRelayClient {
  constructor({ onEvent, onStatus, onOutboxChange, onEose }) {
    this.onEvent = onEvent;
    this.onStatus = onStatus;
    this.onOutboxChange = onOutboxChange || (() => {});
    this.onEose = onEose || (() => {});
    this.ws = null;
    this.backupSockets = new Map(); // normalizedUrl -> WebSocket
    this.customRelays = []; // normalized backup URLs
    this.seenEventIds = new Set();
    this.pendingOk = new Map();
    this.reconnectTimer = null;
    this.useDirectFallback = false;
    this.focusedPostId = null;
    this.requestedAuthors = new Set();
    this.requestedAuthorPosts = new Set();
    this.outbox = typeof localStorage !== "undefined" ? loadOfflineOutbox() : [];
    this.flushingOutbox = false;
  }

  _rememberEventId(id) {
    if (!id) return false;
    if (this.seenEventIds.has(id)) return false;
    if (this.seenEventIds.size >= 4000) {
      const oldest = this.seenEventIds.values().next().value;
      if (oldest !== undefined) this.seenEventIds.delete(oldest);
    }
    this.seenEventIds.add(id);
    return true;
  }

  _isAdultConfirmed() {
    return typeof localStorage !== "undefined" && localStorage.getItem("sion_age_tier_v1") === "adult18_plus";
  }

  _sendFocusedPostReq(ws) {
    if (!ws || ws.readyState !== WebSocket.OPEN || !this.focusedPostId) return;
    try {
      ws.send(JSON.stringify(["REQ", "sion-post", ...buildPostDeepLinkFilters(this.focusedPostId)]));
    } catch {}
  }

  requestPostById(postId) {
    if (!isValidNostrEventId(postId)) {
      throw new RangeError("Invalid Nostr event id");
    }
    this.focusedPostId = postId;
    this._sendFocusedPostReq(this.ws);
    if (this._isAdultConfirmed()) {
      for (const s of this.backupSockets.values()) {
        this._sendFocusedPostReq(s);
      }
    }
  }

  clearFocusedPost() {
    this.focusedPostId = null;
    const closeMsg = JSON.stringify(["CLOSE", "sion-post"]);
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      try { this.ws.send(closeMsg); } catch {}
    }
    for (const s of this.backupSockets.values()) {
      if (s && s.readyState === WebSocket.OPEN) {
        try { s.send(closeMsg); } catch {}
      }
    }
  }

  requestAuthorProfile(pubkey) {
    if (!isValidNostrEventId(pubkey)) return;
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    if (this.requestedAuthors.has(pubkey)) return;
    if (this.requestedAuthors.size >= 500) {
      const oldest = this.requestedAuthors.values().next().value;
      if (oldest !== undefined) this.requestedAuthors.delete(oldest);
    }
    this.requestedAuthors.add(pubkey);
    try {
      this.ws.send(JSON.stringify(["REQ", "sion-author-" + pubkey.slice(0, 12), { kinds: [0], authors: [pubkey], limit: 1 }]));
    } catch {}
  }

  requestAuthorPosts(pubkey) {
    const pk = String(pubkey || "").trim().toLowerCase();
    if (!isValidNostrEventId(pk)) return;
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    if (this.requestedAuthorPosts.has(pk)) return;
    if (this.requestedAuthorPosts.size >= 500) {
      const oldest = this.requestedAuthorPosts.values().next().value;
      if (oldest !== undefined) this.requestedAuthorPosts.delete(oldest);
    }
    this.requestedAuthorPosts.add(pk);
    try {
      this.ws.send(JSON.stringify(["REQ", "sion-author-posts-" + pk.slice(0, 12), { kinds: [1], authors: [pk], limit: 50 }]));
    } catch {}
  }

  _attachSocketHandlers(ws, isPrimary) {
    ws.addEventListener("open", () => {
      if (isPrimary) this.onStatus(true);
      ws.send(JSON.stringify(["REQ", "sion-live", { kinds: [0, 1, 5, 6, 7, 14, 443, 444, 445, 1018, 1059, 1068, 10002, 29211, 30311, 30405, 30443, 30880, 30882], limit: 250 }]));
      ws.send(JSON.stringify(["REQ", "sion-gates", { kinds: [33891, 33892], limit: 200 }]));
      ws.send(JSON.stringify(["REQ", "sion-lists", { kinds: [3, 10000, 10001, 10003, 30000], limit: 150 }]));
      if (this.focusedPostId && (isPrimary || this._isAdultConfirmed())) {
        this._sendFocusedPostReq(ws);
      }
      if (isPrimary) this.flushOutbox(true).catch(() => null);
    });
    ws.addEventListener("message", (msg) => {
      let frame;
      try {
        frame = JSON.parse(msg.data);
      } catch {
        return;
      }
      if (!Array.isArray(frame)) return;
      if (frame[0] === "EVENT" && frame[2] && verifyNip01Event(frame[2])) {
        if (this._rememberEventId(frame[2].id)) {
          this.onEvent(frame[2]);
        }
      } else if (frame[0] === "EOSE" && typeof frame[1] === "string") {
        if (frame[1].startsWith("sion-author-") && ws.readyState === WebSocket.OPEN) {
          try { ws.send(JSON.stringify(["CLOSE", frame[1]])); } catch {}
        }
        this.onEose(frame[1], isPrimary);
      } else if (isPrimary && frame[0] === "OK" && typeof frame[1] === "string") {
        const resolver = this.pendingOk.get(frame[1]);
        if (resolver) {
          this.pendingOk.delete(frame[1]);
          resolver({ ok: Boolean(frame[2]), message: String(frame[3] || "") });
        }
      }
    });
  }

  addBackupRelay(rawUrl, options = {}) {
    if (this.customRelays.length >= MAX_CUSTOM_RELAYS) {
      throw new Error(`Maximum ${MAX_CUSTOM_RELAYS} backup relays allowed`);
    }
    const normalized = validateRelayUrl(rawUrl, {
      ...options,
      isMinor: !this._isAdultConfirmed() || Boolean(options.isMinor),
      originHost: options.originHost ?? (typeof location !== "undefined" ? location.host : ""),
      expectedProtocol: options.expectedProtocol ?? (typeof location !== "undefined" && location.protocol === "https:" ? "wss:" : "ws:"),
    });
    if (this.customRelays.includes(normalized)) return normalized;
    this.customRelays.push(normalized);
    this._connectBackup(normalized);
    return normalized;
  }

  removeBackupRelay(url) {
    this.customRelays = this.customRelays.filter((u) => u !== url);
    const sock = this.backupSockets.get(url);
    if (sock) {
      try { sock.close(); } catch {}
      this.backupSockets.delete(url);
    }
  }

  disconnectBackups() {
    for (const sock of this.backupSockets.values()) {
      try { sock.close(); } catch {}
    }
    this.backupSockets.clear();
    this.customRelays = [];
  }

  _connectBackup(url) {
    if (typeof WebSocket === "undefined") return;
    if (!this._isAdultConfirmed()) return;
    try {
      const ws = new WebSocket(url);
      this.backupSockets.set(url, ws);
      this._attachSocketHandlers(ws, false);
      ws.addEventListener("close", () => {
        if (this.backupSockets.get(url) === ws) this.backupSockets.delete(url);
      });
      ws.addEventListener("error", () => {
        if (ws.readyState === WebSocket.OPEN) ws.close();
      });
    } catch {}
  }

  connectAllBackups(urls) {
    if (!this._isAdultConfirmed()) return;
    const isMinor = false;
    const originHost = typeof location !== "undefined" ? location.host : "";
    const expectedProtocol = typeof location !== "undefined" && location.protocol === "https:" ? "wss:" : "ws:";
    if (!Array.isArray(urls)) return;
    for (const u of urls.slice(0, MAX_CUSTOM_RELAYS)) {
      try {
        this.addBackupRelay(u, { isMinor, originHost, expectedProtocol });
      } catch {}
    }
  }

  enqueueOutbox(ev) {
    if (!ev || !ev.id) return;
    if (this.outbox.some((item) => item.event && item.event.id === ev.id)) return;
    if (this.outbox.length >= MAX_OUTBOX_EVENTS) this.outbox.shift();
    this.outbox.push({ event: ev, attempts: 0, nextRetryAt: 0 });
    saveOfflineOutbox(this.outbox);
    this.onOutboxChange(this.outbox.length);
    if (typeof navigator !== "undefined" && navigator.serviceWorker && navigator.serviceWorker.ready) {
      navigator.serviceWorker.ready.then((reg) => {
        if (reg && reg.sync && typeof reg.sync.register === "function") {
          reg.sync.register("sion-outbox-sync").catch(() => null);
        }
      }).catch(() => null);
    }
  }

  async flushOutbox(force = false) {
    if (this.flushingOutbox || !this.ws || this.ws.readyState !== WebSocket.OPEN) return 0;
    this.flushingOutbox = true;
    let sent = 0;
    const nowMs = Date.now();
    const keep = [];
    try {
      for (const item of this.outbox) {
        if (!force && item.nextRetryAt > nowMs) {
          keep.push(item);
          continue;
        }
        const res = await this.sendEventNow(item.event);
        if (res.ok) {
          sent += 1;
        } else if (item.attempts < 8) {
          const delaySec = Math.min(300, 2 * Math.pow(2, item.attempts));
          keep.push({
            event: item.event,
            attempts: item.attempts + 1,
            nextRetryAt: Date.now() + delaySec * 1000,
          });
        }
      }
      this.outbox = keep;
      saveOfflineOutbox(this.outbox);
      this.onOutboxChange(this.outbox.length);
    } finally {
      this.flushingOutbox = false;
    }
    return sent;
  }

  endpointUrl() {
    if (this._isAdultConfirmed() && this.useDirectFallback && location.protocol === "http:") {
      return `ws://${location.hostname}:7777`;
    }
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    return `${proto}//${location.host}/relay`;
  }

  connect() {
    if (this.wiped || typeof WebSocket === "undefined") return;
    try {
      const ws = new WebSocket(this.endpointUrl());
      this.ws = ws;
      this._attachSocketHandlers(ws, true);
      ws.addEventListener("close", () => {
        this.onStatus(false);
        this.ws = null;
        if (this.wiped) return;
        if (location.protocol === "http:" && !this.useDirectFallback) {
          this.useDirectFallback = true;
        }
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = setTimeout(() => this.connect(), 3500);
      });
      ws.addEventListener("error", () => {
        if (ws.readyState === WebSocket.OPEN) ws.close();
      });
    } catch {
      this.onStatus(false);
    }
  }

  sendEventNow(ev) {
    if (PRIVATE_TRANSPORT_ONLY_KINDS.has(Number(ev?.kind))) {
      return Promise.resolve({ ok: false, message: "private_transport_only" });
    }
    const openBackups = this._isAdultConfirmed() ? Array.from(this.backupSockets.values()).filter((s) => s.readyState === WebSocket.OPEN) : [];
    const payload = JSON.stringify(["EVENT", ev]);
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      for (const s of openBackups) {
        try { s.send(payload); } catch {}
      }
      return Promise.resolve({ ok: false, message: "offline" });
    }
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pendingOk.delete(ev.id);
        resolve({ ok: false, message: "timeout" });
      }, 4500);
      this.pendingOk.set(ev.id, (res) => {
        clearTimeout(timer);
        resolve(res);
      });
      this.ws.send(payload);
      for (const s of openBackups) {
        try { s.send(payload); } catch {}
      }
    });
  }

  async publish(ev) {
    if (PRIVATE_TRANSPORT_ONLY_KINDS.has(Number(ev?.kind))) {
      return { ok: false, message: "private_transport_only" };
    }
    const offlineSim = typeof document !== "undefined" && Boolean(document.getElementById("toggle-offline-sim")?.checked);
    if (offlineSim || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
      this.enqueueOutbox(ev);
      return { ok: false, message: "queued_offline" };
    }
    const res = await this.sendEventNow(ev);
    if (!res.ok && res.message === "timeout") {
      this.enqueueOutbox(ev);
    }
    return res;
  }
}

function createIconSvg(kind) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("width", "15");
  svg.setAttribute("height", "15");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  const paths = {
    camera: ["M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z", "M12 17a4 4 0 1 0 0-8 4 4 0 0 0 0 8z"],
    photo: ["M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z", "M8.5 10a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3z", "M21 15l-5-5L5 21"],
    mic: ["M12 1a3 3 0 0 0-3 3v8a3 3 0 0 0 6 0V4a3 3 0 0 0-3-3z", "M19 10v2a7 7 0 0 1-14 0v-2", "M12 19v4", "M8 23h8"],
    heart: ["M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z"],
    comment: ["M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"],
    repost: ["M17 1l4 4-4 4", "M3 11V9a4 4 0 0 1 4-4h14", "M7 23l-4-4 4-4", "M21 13v2a4 4 0 0 1-4 4H3"],
    back: ["M19 12H5", "M12 19l-7-7 7-7"],
    quote: ["M3 21c3 0 7-1 7-8V5c0-1.25-.756-2.017-2-2H4c-1.25 0-2 .75-2 1.972V11c0 1.25.75 2 2 2 1 0 1 0 1 1v1c0 1-1 2-2 2s-1 .008-1 1.031V20c0 1 0 1 1 1z", "M15 21c3 0 7-1 7-8V5c0-1.25-.757-2.017-2-2h-4c-1.25 0-2 .75-2 1.972V11c0 1.25.75 2 2 2h.75c0 2.25.25 4-2.75 4v3c0 1 0 1 1 1z"],
    chat: ["M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z"],
    share: ["M4 12v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8", "m16 6-4-4-4 4", "M12 2v13"],
    link: ["M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71", "M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"],
    pin: ["M12 17v5", "M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"],
    translate: ["m5 8 6 6", "m4 14 6-6 2-3", "M2 5h12", "M7 2h1", "m22 22-5-10-5 10", "M14 18h6"],
    copy: ["M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2", "M9 2h6a1 1 0 0 1 1 1v2a1 1 0 0 1-1 1H9a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1z"],
    mute: ["M11 5 6 9H2v6h4l5 4V5z", "m22 9-6 6", "m16 9 6 6"],
    filter: ["M22 3H2l8 9.46V19l4 2v-8.54L22 3z"],
    sliders: ["M4 21v-7", "M4 10V3", "M12 21v-9", "M12 8V3", "M20 21v-5", "M20 12V3", "M1 14h6", "M9 8h6", "M17 16h6"],
    trash: ["M3 6h18", "M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2", "M10 11v6", "M14 11v6"],
    user: ["M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2", "M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z"],
  };

  for (const d of paths[kind] || []) {
    const pathEl = document.createElementNS(ns, "path");
    pathEl.setAttribute("d", d);
    svg.appendChild(pathEl);
  }
  return svg;
}

function initialsOf(name) {
  const parts = String(name || "SN").trim().split(/\s+/);
  return ((parts[0]?.[0] || "S") + (parts[1]?.[0] || parts[0]?.[1] || "N")).toUpperCase();
}

function buildPrintableRtiPdf(issue) {
  const clean = (val) => String(val || "").replace(/[^\x20-\x7E]/g, " ").slice(0, 74);
  const lines = [
    "CITIZEN CIVIC GRIEVANCE & RTI APPLICATION [Sec 6(1) RTI Act 2005]",
    "------------------------------------------------------------------",
    "Issue ID: " + clean(issue.id),
    "Area / Ward: " + clean(issue.wardLabel),
    "Category: " + clean(issue.categoryLabel),
    "Reported By Role: " + clean(issue.role === "visitor" ? "Travelling / Reporter" : "Resident"),
    "Community Co-Signs: " + String(issue.meTooCount || 1),
    "Title: " + clean(issue.title),
    "Details: " + clean(issue.body),
    "------------------------------------------------------------------",
    "Requested Action: Inspection and time-bound resolution notice.",
  ];
  const escaped = lines.map((l, idx) => "BT /F1 10 Tf 48 " + (750 - idx * 18) + " Td (" + l.replace(/[()\\]/g, "\\$&") + ") Tj ET").join("\n");
  const streamLen = escaped.length;
  const objs = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj",
    "4 0 obj\n<< /Length " + streamLen + " >>\nstream\n" + escaped + "\nendstream\nendobj",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj",
  ];
  let doc = "%PDF-1.4\n";
  const offsets = [0];
  for (const obj of objs) {
    offsets.push(doc.length);
    doc += obj + "\n";
  }
  const xrefStart = doc.length;
  doc += "xref\n0 " + (objs.length + 1) + "\n0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i++) {
    doc += String(offsets[i]).padStart(10, "0") + " 00000 n \n";
  }
  doc += "trailer\n<< /Size " + (objs.length + 1) + " /Root 1 0 R >>\nstartxref\n" + xrefStart + "\n%%EOF\n";
  return new Blob([doc], { type: "application/pdf" });
}

function mountBrowserUi() {
  if (typeof document === "undefined") return;

  if ("serviceWorker" in navigator) {
    const hadController = Boolean(navigator.serviceWorker.controller);
    let swReloaded = false;
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (hadController && !swReloaded) {
        swReloaded = true;
        window.location.reload();
      }
    });
    navigator.serviceWorker.register("./sw.js", { updateViaCache: "none" }).then((reg) => {
      reg?.update?.().catch(() => null);
      if (reg && reg.periodicSync && typeof reg.periodicSync.register === "function") {
        reg.periodicSync.register("sion-periodic-sync", { minInterval: 60 * 60 * 1000 }).catch(() => null);
      }
    }).catch(() => null);
    navigator.serviceWorker.addEventListener("message", (ev) => {
      if (!ev.data) return;
      if (ev.data.type === "SION_FLUSH_OUTBOX" || ev.data.type === "SION_PERIODIC_SYNC") {
        relay.flushOutbox(true).catch(() => null);
      } else if (ev.data.type === "SION_BGFETCH_DONE") {
        showToast(ev.data.ok ? "Background backup finished." : "Background backup paused — try again when online.");
      }
    });
  }

  const prefs = loadJsonStorage("prefs", { lang: "en-IN", senior: false, dark: true });
  let contrib = loadJsonStorage("contrib", {
    computeTasks: 0,
    lastComputeBackend: "none",
    lastComputeMs: 0,
    lastComputeDigest: "",
    civicReports: 0,
    gazetteLookups: 0,
  });
  let lastReachLabel = "Not refreshed yet";

  function renderContributionsTable() {
    const tbody = $("contrib-table-body");
    if (!tbody) return;
    const stats = opfsStore.stats();
    const computeVal = contrib.computeTasks > 0
      ? `${contrib.computeTasks} job(s) · ${contrib.lastComputeBackend} (${contrib.lastComputeMs} ms)`
      : "0 jobs";
    const computeStatus = contrib.lastComputeDigest
      ? `Digest ${String(contrib.lastComputeDigest).slice(0, 12)}…`
      : "Optional (consent-gated)";
    const rows = [
      ["Verified CDN Storage", `${stats.chunks}/${stats.maxChunks} chunks · ${stats.totalBytes} B`, stats.backend.toUpperCase()],
      ["GPU / CPU Compute Share", computeVal, computeStatus],
      ["Civic Reports Filed", String(contrib.civicReports || 0), "Signed local proofs"],
      ["Offline Gazette Lookups", String(contrib.gazetteLookups || 0), "Zero-PII Edge MCP"],
      ["Privacy-Safe Reach (IN)", lastReachLabel, "k-anonymous rollup"],
      ["Creator Payouts", "₹0 (OFF)", "Currently paused (preview)"],
    ];
    tbody.textContent = "";
    for (const [label, val, status] of rows) {
      const tr = document.createElement("tr");
      const th = document.createElement("th");
      th.scope = "row";
      th.textContent = label;
      const tdVal = document.createElement("td");
      tdVal.textContent = val;
      const tdSt = document.createElement("td");
      tdSt.textContent = status;
      tr.append(th, tdVal, tdSt);
      tbody.appendChild(tr);
    }
  }
  let profile = loadJsonStorage("profile", null);
  let duressWiped = false;
  if (!profile || (!profile.secretKeyHex && !loadJsonStorage("vault_snapshot", ""))) {
    const sk = generateSecretKeyHex();
    profile = {
      secretKeyHex: sk,
      pubkeyHex: getPublicKeyHex(sk),
      name: "Neighborhood Member",
      handle: "@neighbor",
    };
    saveJsonStorage("profile", profile);
  }
  if (!profile.pubkeyHex && profile.secretKeyHex) {
    profile.pubkeyHex = getPublicKeyHex(profile.secretKeyHex);
  }

  const pinVault = loadJsonStorage("pins", { primaryHash: "", duressHash: "" });
  const following = new Set(loadJsonStorage("following", ["demo-ananya", "demo-kabir"]));
  let privateFollowsUpdatedAt = Number(loadJsonStorage("private_follows_updated_at", 0)) || 0;
  function canonicalDmRoomId(pkA, pkB) {
    const a = String(pkA || "").trim().toLowerCase();
    const b = String(pkB || "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(a) || !/^[0-9a-f]{64}$/.test(b)) return "";
    return a <= b ? `dm-${a.slice(0, 16)}-${b.slice(0, 16)}` : `dm-${b.slice(0, 16)}-${a.slice(0, 16)}`;
  }
  const CIVIC_REACTIONS = [
    { code: "support", emoji: "❤️", nip25: "+", labelKey: "reactSupport" },
    { code: "helpful", emoji: "💡", nip25: "💡", labelKey: "reactHelpful" },
    { code: "urgent", emoji: "🚨", nip25: "🚨", labelKey: "reactUrgent" },
    { code: "impact", emoji: "👀", nip25: "👀", labelKey: "reactImpact" },
    { code: "disagree", emoji: "👎", nip25: "👎", labelKey: "reactDisagree" },
    { code: "dissent", emoji: "😠", nip25: "😠", labelKey: "reactDissent" },
  ];
  const CIVIC_REACTION_CODES = new Set(CIVIC_REACTIONS.map((r) => r.code));
  const MAX_TRACKED_REACTIONS = 10000;
  function loadPlainObject(key) {
    const v = loadJsonStorage(key, {});
    return (v && typeof v === "object" && !Array.isArray(v)) ? v : {};
  }
  function setBoundedMap(map, key, val) {
    if (!map.has(key) && map.size >= MAX_TRACKED_REACTIONS) {
      const oldest = map.keys().next().value;
      if (oldest !== undefined) map.delete(oldest);
    }
    map.set(key, val);
  }
  const likedIds = new Set(loadJsonStorage("liked", []));
  const repostedIds = new Set(loadJsonStorage("reposted", []));
  const repostEventIds = loadPlainObject("repostEventIds");
  const myReactionEventIds = loadPlainObject("myReactionEventIds");
  const seenReactionByActor = new Map(); // `${postId}:${pubkey}:${code}` -> eventId
  const seenRepostByActor = new Map();   // `${postId}:${pubkey}` -> eventId
  const seenMeTooByActor = new Map();    // `${issueId}:${pubkey}` -> eventId
  const reactionEventMeta = new Map();   // eventId -> { type, postId, pubkey, code }

  function parseCivicReactionFromEvent(ev) {
    const rawContent = String(ev?.content || "");
    if (rawContent.length > 32) return null;
    const c = rawContent.trim();
    const byContent =
      (c === "+" || c === "+1" || c === "❤" || c === "❤️" || c === "♥" || c === "♥️") ? "support"
        : c === "💡" ? "helpful"
        : c === "🚨" ? "urgent"
        : c === "👀" ? "impact"
        : (c === "-" || c === "👎") ? "disagree"
        : (c === "😠" || c === "😡") ? "dissent"
        : null;
    const tagVal = parseTagValue(ev?.tags || [], "civic-reaction");
    if (tagVal !== undefined && tagVal !== null && tagVal !== "") {
      if (tagVal.length > 32 || !CIVIC_REACTION_CODES.has(tagVal)) return null;
      return (byContent === tagVal || c === "") ? tagVal : null;
    }
    return byContent;
  }

  function ensurePostReactionCounts(post) {
    if (!post.reactionCounts || typeof post.reactionCounts !== "object") {
      post.reactionCounts = {
        support: Number(post.likes) || 0,
        helpful: 0,
        urgent: 0,
        impact: 0,
        disagree: 0,
        dissent: 0,
      };
    }
    return post.reactionCounts;
  }
  const MAX_REPLY_ROOTS = 200;
  const MAX_PENDING_GATES = 200;
  const rawReplyStore = loadJsonStorage("replies", {});
  const replyStore = {};
  if (rawReplyStore && typeof rawReplyStore === "object" && !Array.isArray(rawReplyStore)) {
    const entries = Object.entries(rawReplyStore).slice(-MAX_REPLY_ROOTS);
    for (const [k, list] of entries) {
      if (!Array.isArray(list)) continue;
      const rk = k.toLowerCase();
      replyStore[rk] = sortRepliesAscending(
        list.map((r) => normalizeReplyRecord(r, rk)).filter(Boolean)
      ).slice(0, MAX_REPLIES_PER_THREAD);
    }
  }
  function ensureReplyRootBucket(rootId) {
    const rk = String(rootId || "").toLowerCase();
    if (!Object.hasOwn(replyStore, rk)) {
      const keys = Object.keys(replyStore);
      if (keys.length >= MAX_REPLY_ROOTS) {
        const dropKey = keys.find((k) => k !== String(activeDeepLinkPostId || "").toLowerCase()) || keys[0];
        if (dropKey) delete replyStore[dropKey];
      }
      replyStore[rk] = [];
    }
    return replyStore[rk];
  }
  const bookmarkedIds = new Set(
    (Array.isArray(loadJsonStorage("bookmarks", [])) ? loadJsonStorage("bookmarks", []) : [])
      .filter((x) => isValidNostrEventId(x))
      .slice(0, MAX_BOOKMARKS)
  );
  let bookmarksUpdatedAt = Number(loadJsonStorage("bookmarks_updated_at", 0)) || 0;
  const pinnedPostByPubkey = new Map(Object.entries(loadPlainObject("pinned_posts")));
  let pinUpdatedAt = Number(loadJsonStorage("pin_updated_at", 0)) || 0;
  const mutedThreads = new Set(
    (Array.isArray(loadJsonStorage("muted_threads", [])) ? loadJsonStorage("muted_threads", []) : [])
      .filter((x) => isValidNostrEventId(x))
      .slice(0, MAX_MUTED_THREADS)
  );
  let mutedWords = (Array.isArray(loadJsonStorage("muted_words", [])) ? loadJsonStorage("muted_words", []) : [])
    .map((w) => normalizeMuteWord(w))
    .filter(Boolean)
    .slice(0, MAX_MUTED_WORDS);
  let mutesUpdatedAt = Number(loadJsonStorage("mutes_updated_at", 0)) || 0;
  const userLists = new Map(Object.entries(loadPlainObject("user_lists")));
  const postGates = new Map();
  for (const [pid, g] of Object.entries(loadPlainObject("post_gates"))) {
    const norm = validateAndNormalizeGate(pid, g);
    if (norm) postGates.set(pid.toLowerCase(), { gate: norm, authorPubkey: String(g?.authorPubkey || ""), updatedAt: Number(g?.updatedAt) || 0 });
  }
  const pendingPostGates = new Map(); // `${postId}:${authorPubkey}` -> { gate, authorPubkey, updatedAt }
  const authorGateLists = new Map(); // local-only postId -> string[] (never published plaintext)
  for (const [pid, lists] of Object.entries(loadPlainObject("author_gate_lists"))) {
    if (isValidNostrEventId(pid) && Array.isArray(lists)) {
      authorGateLists.set(pid.toLowerCase(), lists.filter((s) => typeof s === "string").slice(0, 20));
    }
  }
  const myPublicFollows = new Set();
  const publicFollowersOfMe = new Set();
  const myScopedFollowAttestations = new Set(
    (Array.isArray(loadJsonStorage("scoped_follow_attestations", [])) ? loadJsonStorage("scoped_follow_attestations", []) : [])
      .filter((x) => isValidNostrEventId(x))
  );
  const translatedPosts = new Map(); // postId -> { text, source, target, showOriginal }
  const translatingPostIds = new Set();
  const revealedMutedIds = new Set();
  const activeReplyTargetByPost = new Map(); // postId -> { parentId, parentPubkey, label }
  let composerGate = defaultInteractionGate("");
  let composerQuotePost = null;
  let editingGatePostId = "";
  let chatSharePost = null;
  let pendingDeletePostId = "";
  let profileTargetPubkey = "";
  let profileTab = "posts";
  let pollVotes = loadJsonStorage("pollVotes", { opt1: 42, opt2: 37, voted: "" });
  let creditsBalance = Number(loadJsonStorage("credits", 120)) || 120;

  let activeView = "feed";
  let feedFilter = "all";
  let activeSearch = "";
  let activeRole = "resident";
  const initialDeepLink = parsePostDeepLink(location.search, location.hash);
  let activeDeepLinkPostId = initialDeepLink.valid ? initialDeepLink.postId : null;
  let deepLinkState = initialDeepLink.present ? (initialDeepLink.valid ? "loading" : "invalid") : "idle";
  let deepLinkStatusText = "";
  let deepLinkTimer = null;
  let guestBannerDismissed = false;
  const pendingPostActions = new Map(); // postId -> Array<ev> (bounded)
  const pendingDeletions = new Set();   // `${targetEvId}:${pubkey}` (bounded)
  const MAX_PENDING_POST_KEYS = 200;
  const MAX_PENDING_EVENTS_PER_POST = 100;
  const MAX_PENDING_DELETIONS = 500;
  const MAX_AUTHOR_PROFILES = 1000;
  const MAX_SEEN_UI_EVENTS = 4000;
  function rememberSeenUiEvent(id) {
    if (!id || seenEventIds.has(id)) return false;
    if (seenEventIds.size >= MAX_SEEN_UI_EVENTS) {
      const oldest = seenEventIds.values().next().value;
      if (oldest !== undefined) seenEventIds.delete(oldest);
    }
    seenEventIds.add(id);
    return true;
  }
  function setBoundedAuthorProfile(pubkey, entry) {
    if (!authorProfiles.has(pubkey) && authorProfiles.size >= MAX_AUTHOR_PROFILES) {
      const oldest = authorProfiles.keys().next().value;
      if (oldest !== undefined) authorProfiles.delete(oldest);
    }
    authorProfiles.set(pubkey, entry);
  }
  let activeCameraCtx = "social";
  let facingMode = "environment";
  let cameraStream = null;
  let activeRecorder = null;
  let activeSpeech = null;
  let recordingCtx = "";
  let recordingStopTimer = null;
  let recordingStartedMs = 0;

  const localQuarantinedPreviews = new Map(); // sha256 -> safe image dataUrl (author-only, NEVER published to relays)
  const draftMedia = {
    social: { imageDataUrl: "", imageSha: "", audioDataUrl: "", extraAttachments: [] },
    civic: { imageDataUrl: "", imageSha: "", audioDataUrl: "" },
  };

  const authorProfiles = new Map();
  const seenEventIds = new Set();

  const stories = [
    {
      id: "story-ananya",
      name: "Ananya",
      city: "Indiranagar · Ward 148",
      time: "18m ago",
      text: "Morning walk check: park gate lights repaired ahead of schedule. Clean footpaths around 12th Main!",
      imageDataUrl: "",
      audioDataUrl: "",
    },
    {
      id: "story-kabir",
      name: "Kabir",
      city: "Bandra · Ward H-West",
      time: "42m ago",
      text: "Quick 15s voice note: Sunday organic farmers stall moves to St. Andrew Road courtyard till 1 PM.",
      imageDataUrl: "",
      audioDataUrl: "",
    },
    {
      id: "story-meenakshi",
      name: "Meenakshi",
      city: "Mylapore · Ward 124",
      time: "1h ago",
      text: "Rainwater harvesting inlets near Luz Corner cleared before monsoon showers.",
      imageDataUrl: "",
      audioDataUrl: "",
    },
    {
      id: "story-rohan",
      name: "Rohan",
      city: "Kothrud · Pune",
      time: "2h ago",
      text: "EV battery swap station near Karve Statue now open 24x7 for two-wheelers.",
      imageDataUrl: "",
      audioDataUrl: "",
    },
  ];

  const socialPosts = [
    {
      id: "demo-social-1",
      pubkey: "demo-ananya",
      authorName: "Ananya Rao",
      handle: "@ananya_blr",
      wardId: "IN-KA-BLR-W148",
      wardLabel: "Bengaluru · Ward 148",
      text: "Sunday book swap & senior chai meetup starts at 9:30 AM near Ejipura Park bench row. Bring any spare paperback!",
      createdAt: Math.floor(Date.now() / 1000) - 960,
      likes: 24,
      reposts: 5,
      imageDataUrl: "",
      audioDataUrl: "",
    },
    {
      id: "demo-social-2",
      pubkey: "demo-kabir",
      authorName: "Kabir Mehta",
      handle: "@kabir_mum",
      wardId: "IN-MH-BOM-W112",
      wardLabel: "Mumbai · H-West",
      text: "FYI commuters: slow traffic near Turner Road signal for metro cable pulling. Take Pali Hill bypass for #MorningTraffic relief.",
      createdAt: Math.floor(Date.now() / 1000) - 2400,
      likes: 19,
      reposts: 11,
      imageDataUrl: "",
      audioDataUrl: "",
    },
    {
      id: "demo-social-3",
      pubkey: "demo-priya",
      authorName: "Priya Krishnan",
      handle: "@priya_chn",
      wardId: "IN-TN-MAA-W124",
      wardLabel: "Chennai · Adyar",
      text: "Big thanks to #LocalBazaar dairy cooperative — cold milk pouches delivered before 6 AM despite heavy drizzle.",
      createdAt: Math.floor(Date.now() / 1000) - 5200,
      likes: 31,
      reposts: 4,
      imageDataUrl: "",
      audioDataUrl: "",
    },
  ];

  const civicIssues = [
    {
      id: "demo-issue-1",
      pubkey: "demo-citizen-blr",
      authorName: "Raghavendra K",
      handle: "@raghav_w148",
      wardId: "IN-KA-BLR-W148",
      wardLabel: "Bengaluru · Ward 148",
      category: "road",
      role: "resident",
      title: "Deep pothole near school pedestrian crossing",
      body: "Waterlogging has widened a 2-foot pothole near the primary school gate on 80 Feet Road.",
      createdAt: Math.floor(Date.now() / 1000) - 3800,
      meTooCount: 14,
      imageDataUrl: "",
      audioDataUrl: "",
    },
    {
      id: "demo-issue-2",
      pubkey: "demo-reporter-del",
      authorName: "Neha Sharma",
      handle: "@neha_travels",
      wardId: "IN-DL-NDL-W044",
      wardLabel: "New Delhi · Connaught Ward",
      category: "light",
      role: "visitor",
      title: "Four consecutive streetlights out along Metro Gate 3 path",
      body: "Reported while visiting — dark stretch between Metro exit and bus stand after 7 PM.",
      createdAt: Math.floor(Date.now() / 1000) - 7200,
      meTooCount: 9,
      imageDataUrl: "",
      audioDataUrl: "",
    },
  ];

  const $ = (id) => document.getElementById(id);

  // Volatile in-memory session PIN (never written to storage; wiped on lock, duress, and pagehide)
  let unlockedSessionPin = "";
  let authGeneration = 0;
  let inMemorySessionSealedAtMs = 0;
  let inMemorySessionLastActiveMs = 0;
  let qrScannerStream = null;
  let qrScannerRaf = 0;
  let qrScannerCallback = null;
  let qrScannerParentId = "";
  let qrScannerFacing = "environment";
  let openQrScannerRef = null;
  let lastPairUri = "";
  let pendingSignupEmailProof = "";
  window.addEventListener("pagehide", () => {
    authGeneration += 1;
    unlockedSessionPin = "";
    inMemorySessionSealedAtMs = 0;
    inMemorySessionLastActiveMs = 0;
  });

  function isSignedIn() {
    return Boolean(
      loadJsonStorage("vault_snapshot", "") ||
      loadJsonStorage("nip46_bunker", null) ||
      loadJsonStorage("use_nip07", false) ||
      loadJsonStorage("onboarding_v2_done", false)
    );
  }

  function requireSignedIn(reason = "Sign in or create an account to continue.") {
    if (isSignedIn()) return true;
    const dlg = $("onboarding-dialog");
    const banner = $("onb-context-banner");
    if (banner) {
      banner.textContent = reason;
      banner.hidden = false;
    }
    if (dlg) {
      for (const id of ["onb-step-1", "onb-step-2", "onb-step-3", "onb-step-4", "onb-restore-words", "onb-restore-qr"]) {
        const el = $(id);
        if (el) el.hidden = id !== "onb-step-1";
      }
      if (!dlg.open) dlg.showModal?.();
    }
    return false;
  }
  window.__sionRequireSignedIn = (reason) => requireSignedIn(reason);

  function setDialogFeedback(id, msg, kind = "ok") {
    const el = $(id);
    if (!el) return;
    el.textContent = String(msg || "");
    el.className = "dialog-feedback " + (kind === "err" ? "is-err" : kind === "warn" ? "is-warn" : "is-ok");
    el.hidden = !msg;
  }

  function clearDialogFeedback(id) {
    const el = $(id);
    if (!el) return;
    el.textContent = "";
    el.hidden = true;
  }

  function refreshVaultStatusPills() {
    const hasPin = Boolean(loadJsonStorage("vault_snapshot", "")) || Boolean(pinVault.primaryHash);
    const hasBio = Boolean(loadJsonStorage("passkey_cred_id", ""));
    const hasDuress = Boolean(loadJsonStorage("has_duress_pin", false)) || Boolean(pinVault.duressHash);
    const hasGuardian = Boolean(guardianEnrolled);
    const bunkerCfg = loadJsonStorage("nip46_bunker", null);
    const hasBunker = Boolean(bunkerCfg && bunkerCfg.pubkeyHex);
    const setPill = (id, text, on) => {
      const el = $(id);
      if (!el) return;
      el.textContent = text;
      el.classList.toggle("is-on", Boolean(on));
    };
    setPill("vault-status-pin", hasPin ? "✓ Set" : "Not set", hasPin);
    setPill("vault-status-bio", hasBio ? "✓ Active" : "Off", hasBio);
    setPill("vault-status-duress", hasDuress ? "✓ Active" : "Off", hasDuress);
    setPill("vault-status-guardian", hasGuardian ? "✓ Synced" : "Local only", hasGuardian);
    setPill("vault-status-bunker", hasBunker ? `✓ Connected (${bunkerCfg.pubkeyHex.slice(0, 8)}…)` : "Built-in Guardian", hasBunker);
    if ($("btn-enable-passkey")) {
      $("btn-enable-passkey").textContent = hasBio ? "Reset Passkey / Fingerprint" : "Save Passkey (1Password / Device)";
    }
  }

  function showToast(msg) {
    // Route feedback inside any open modal <dialog> (top layer hides normal toasts)
    if ($("vault-dialog")?.open) {
      setDialogFeedback("vault-feedback", msg, /fail|error|must|enter|cannot|required|cancel/i.test(msg) ? "err" : "ok");
      return;
    }
    if ($("onboarding-dialog")?.open) {
      setDialogFeedback("onb-feedback", msg, /fail|error|must|enter|cannot|required|cancel|invalid/i.test(msg) ? "err" : "ok");
      return;
    }
    if ($("advanced-dialog")?.open) {
      setDialogFeedback("adv-feedback", msg, /fail|error|must|enter|cannot|required|cancel|invalid/i.test(msg) ? "err" : "ok");
      return;
    }
    const toast = $("horizon-toast");
    if (!toast) return;
    toast.textContent = msg;
    toast.hidden = false;
    try { if (typeof toast.showPopover === "function" && !toast.matches(":popover-open")) toast.showPopover(); } catch {}
    clearTimeout(toast._hideTimer);
    toast._hideTimer = setTimeout(() => {
      try { if (typeof toast.hidePopover === "function" && toast.matches(":popover-open")) toast.hidePopover(); } catch {}
      toast.hidden = true;
    }, 2800);
  }

  function getIdleTimeoutMs() {
    try {
      return normalizeIdleTimeoutMs(localStorage.getItem(STORAGE_PREFIX + "idle_timeout_ms") || DEFAULT_IDLE_TIMEOUT_MS);
    } catch {
      return DEFAULT_IDLE_TIMEOUT_MS;
    }
  }

  function getStoredColorScheme() {
    try {
      return normalizeColorScheme(localStorage.getItem("color-scheme") || (prefs.dark === false ? "light" : prefs.dark === true ? "dark" : "light dark"));
    } catch {
      return "light dark";
    }
  }

  function getStoredThemePalette() {
    try {
      return normalizeThemePalette(localStorage.getItem("sion_palette_v1") || "horizon");
    } catch {
      return "horizon";
    }
  }

  function applyThemeAndSenior() {
    const scheme = getStoredColorScheme();
    const palette = getStoredThemePalette();
    const sysDark = typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: dark)").matches : true;
    const isDark = scheme === "dark" || (scheme === "light dark" && sysDark);
    const isSenior = Boolean(prefs.senior);
    const isAir = Boolean(prefs.air);

    const metaScheme = document.querySelector('meta[name="color-scheme"]');
    if (metaScheme) metaScheme.setAttribute("content", scheme);
    document.documentElement.dataset.themePalette = palette;
    document.documentElement.dataset.colorScheme = scheme === "light dark" ? "system" : scheme;

    document.body.classList.toggle("theme-dark", isDark);
    document.body.classList.toggle("theme-light", !isDark);
    document.body.classList.toggle("senior-mode", isSenior);
    document.body.classList.toggle("air-mode-active", isAir);
    $("btn-easy-view")?.setAttribute("aria-pressed", String(isSenior));
    $("btn-air-mode")?.setAttribute("aria-pressed", String(isAir));

    for (const btn of document.querySelectorAll("[data-color-scheme-opt]")) {
      btn.setAttribute("aria-pressed", String(btn.dataset.colorSchemeOpt === scheme));
    }
    for (const btn of document.querySelectorAll("[data-palette-opt]")) {
      btn.setAttribute("aria-pressed", String(btn.dataset.paletteOpt === palette));
    }
    const sysBtn = $("btn-scheme-system");
    if (sysBtn) {
      sysBtn.title = `Follow device setting (currently ${sysDark ? "dark" : "light"})`;
    }

    const syncStatePill = (id, on) => {
      const el = $(id);
      if (!el) return;
      el.textContent = on ? "ON" : "OFF";
      el.classList.toggle("is-on", on);
    };
    syncStatePill("pill-easy-state", isSenior);
    syncStatePill("pill-air-state", isAir);

    const THEME_COLORS = {
      horizon: { light: "#ffffff", dark: "#0f1115" },
      skyline: { light: "#ffffff", dark: "#161e27" },
      amethyst: { light: "#ffffff", dark: "#191b22" },
    };
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) metaTheme.setAttribute("content", THEME_COLORS[palette]?.[isDark ? "dark" : "light"] || (isDark ? "#0f1115" : "#ffffff"));
  }

  function setupSiblingAndHttpsLinks() {
    const isHttps = location.protocol === "https:";
    const proto = isHttps ? "https:" : "http:";
    const host = location.hostname || "localhost";
    const captive = $("link-captive-portal");
    if (captive) captive.href = proto + "//" + host + ":" + (isHttps ? "8444" : "8081") + "/";
    const merchant = $("link-merchant-portal");
    if (merchant) merchant.href = "#bazaar-promote";

    const httpsBanner = $("https-banner");
    const httpsOpen = $("https-open-btn");
    if (httpsBanner && httpsOpen && !isHttps && host !== "localhost" && host !== "127.0.0.1") {
      httpsOpen.href = "https://" + host + ":8443/";
      httpsBanner.hidden = false;
    }
  }

  function populateLanguages() {
    const sel = $("sel-language");
    if (!sel) return;
    sel.textContent = "";
    for (const lang of LANGUAGES) {
      const opt = document.createElement("option");
      opt.value = lang.code;
      opt.textContent = lang.nativeName;
      sel.appendChild(opt);
    }
    sel.value = prefs.lang || "en-IN";
  }

  function getSelectedWardRecord() {
    const stateCode = $("loc-state")?.value || INDIA_LOCATIONS[0].code;
    const cityVal = $("loc-city")?.value || "";
    const wardVal = $("loc-ward")?.value || "";
    if (cityVal === "__custom__" || wardVal === "__custom__") {
      const st = INDIA_LOCATIONS.find((s) => s.code === stateCode) || INDIA_LOCATIONS[0];
      const cityInput = $("loc-custom-city")?.value.trim() || st.cities[0].name;
      const wardInput = $("loc-custom-ward")?.value.trim() || "Main Area";
      return buildCustomWardRecord(stateCode, cityInput, wardInput);
    }
    return findLocationByWardId(wardVal);
  }

  function populateStates() {
    const stateSel = $("loc-state");
    if (!stateSel) return;
    stateSel.textContent = "";
    for (const st of INDIA_LOCATIONS) {
      const opt = document.createElement("option");
      opt.value = st.code;
      opt.textContent = st.name;
      stateSel.appendChild(opt);
    }
    stateSel.value = INDIA_LOCATIONS[0].code;
    populateCities(stateSel.value);
  }

  function populateCities(stateCode) {
    const citySel = $("loc-city");
    if (!citySel) return;
    const st = INDIA_LOCATIONS.find((s) => s.code === stateCode) || INDIA_LOCATIONS[0];
    citySel.textContent = "";
    for (const c of st.cities) {
      const opt = document.createElement("option");
      opt.value = c.code;
      opt.textContent = c.name;
      citySel.appendChild(opt);
    }
    const customCityOpt = document.createElement("option");
    customCityOpt.value = "__custom__";
    customCityOpt.textContent = "+ Other Town / Village";
    citySel.appendChild(customCityOpt);
    citySel.value = st.cities[0].code;
    populateWards(stateCode, citySel.value);
  }

  function populateWards(stateCode, cityCode) {
    const wardSel = $("loc-ward");
    const customRow = $("custom-loc-row");
    if (!wardSel) return;
    wardSel.textContent = "";
    if (cityCode === "__custom__") {
      const opt = document.createElement("option");
      opt.value = "__custom__";
      opt.textContent = "Custom Village / Ward";
      wardSel.appendChild(opt);
      if (customRow) customRow.hidden = false;
      return;
    }
    const st = INDIA_LOCATIONS.find((s) => s.code === stateCode) || INDIA_LOCATIONS[0];
    const city = st.cities.find((c) => c.code === cityCode) || st.cities[0];
    for (const w of city.wards) {
      const opt = document.createElement("option");
      opt.value = w.id;
      opt.textContent = w.name;
      wardSel.appendChild(opt);
    }
    const customWardOpt = document.createElement("option");
    customWardOpt.value = "__custom__";
    customWardOpt.textContent = "+ Custom Street / Ward";
    wardSel.appendChild(customWardOpt);
    wardSel.value = city.wards[0].id;
    if (customRow) customRow.hidden = wardSel.value !== "__custom__";
  }

  function getCategoryLabel(cat) {
    const lang = prefs.lang || "en-IN";
    const map = {
      sewage: t(lang, "catSewage"),
      road: t(lang, "catRoad"),
      garbage: t(lang, "catGarbage"),
      light: t(lang, "catLight"),
      safety: t(lang, "catSafety"),
    };
    return map[cat] || map.safety;
  }

  function setButtonIconAndLabel(btn, iconKind, labelText) {
    if (!btn) return;
    btn.textContent = "";
    btn.appendChild(createIconSvg(iconKind));
    btn.appendChild(document.createTextNode(" " + labelText));
  }

  function updateHeaderAvatar() {
    const signedIn = isSignedIn();
    const ini = initialsOf(profile.name);
    const acctBtn = $("btn-open-account");
    if (acctBtn) {
      acctBtn.classList.toggle("is-guest", !signedIn);
      acctBtn.setAttribute("aria-label", signedIn ? "Settings" : "Sign In or Create Account");
    }
    const chip = signedIn ? ini : "?";
    for (const id of ["header-avatar-initials", "rail-avatar-initials", "popover-avatar-chip", "inline-composer-avatar", "settings-avatar-preview"]) {
      if ($(id)) $(id).textContent = chip;
    }
    if ($("settings-name-preview")) $("settings-name-preview").textContent = signedIn ? (profile.name || "Member") : "Guest";
    if ($("settings-handle-preview")) $("settings-handle-preview").textContent = signedIn ? (profile.handle || "@neighbor") : "Not signed in";
    if ($("rail-account-name")) $("rail-account-name").textContent = signedIn ? (profile.name || "Member") : "Sign In / Menu";
    if ($("rail-account-sub")) $("rail-account-sub").textContent = signedIn ? (profile.handle || "@neighbor") : "Theme · Aa+ · Air";
    if ($("popover-identity-name")) $("popover-identity-name").textContent = signedIn ? (profile.name || "Member") : "Browsing as Guest";
    if ($("popover-identity-sub")) $("popover-identity-sub").textContent = signedIn ? ((profile.handle || "@neighbor") + " · Online") : "Sign in to post & react";
    if ($("menu-account-label")) {
      $("menu-account-label").textContent = signedIn ? "Settings" : "Sign In / Join SiON";
    }
    if ($("social-avatar")) $("social-avatar").textContent = signedIn ? ini : "S";
    if ($("profile-name")) $("profile-name").value = profile.name || "";
    if ($("profile-handle")) $("profile-handle").value = profile.handle || "";
    for (const id of ["btn-menu-lock", "btn-menu-switch-account", "btn-menu-signout", "btn-vault-switch-account", "btn-vault-signout"]) {
      if ($(id)) $(id).hidden = !signedIn;
    }
    if (signedIn && $("guest-post-banner")) $("guest-post-banner").hidden = true;
  }

  const liveBazaarAds = [];

  function renderBazaarAds() {
    const host = $("bazaar-live-list");
    if (!host) return;
    host.textContent = "";
    for (const ad of liveBazaarAds.slice(0, 12)) {
      const item = document.createElement("div");
      item.className = "bazaar-item";
      const meta = document.createElement("div");
      const badge = document.createElement("span");
      badge.className = "badge-soft";
      badge.textContent = "Sponsored";
      const title = document.createElement("strong");
      title.textContent = " " + ad.headline;
      const body = document.createElement("p");
      body.className = "micro-muted";
      body.textContent = ad.advertiserName + " · " + ad.bodyCopy;
      meta.append(badge, title, body);
      item.appendChild(meta);
      host.appendChild(item);
    }
  }

  function recordCookielessView(eventName) {
    try {
      // Fail-closed: only send analytics after explicit 18+ adult confirmation.
      if (localStorage.getItem("sion_age_tier_v1") !== "adult18_plus") return;
      const wardRec = getSelectedWardRecord();
      const wardId = String(wardRec.ward?.id || wardRec.id || "IN-KA-BLR-W148");
      const parts = wardId.split("-");
      fetch("/api/billing/v1/analytics/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          events: [{
            surface_id: "horizon_pwa",
            event_name: eventName,
            state_code: parts[1] || "KA",
            city_code: parts[2] || "BLR",
            ward_id: parts[3] || "W148",
            lang: prefs.lang || "en-IN",
            coarse_asn_bucket: "in_mobile",
            coarse_ua_family: /Firefox/i.test(navigator.userAgent || "") ? "firefox" : /Edg/i.test(navigator.userAgent || "") ? "edge" : /Chrome/i.test(navigator.userAgent || "") ? "chrome" : "other",
          }],
        }),
      }).catch(() => null);
    } catch {}
  }

  let ephemeralViewerToken = "";
  function getEphemeralViewerToken() {
    if (!ephemeralViewerToken && typeof crypto !== "undefined" && crypto.getRandomValues) {
      const buf = new Uint8Array(16);
      crypto.getRandomValues(buf);
      ephemeralViewerToken = Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
    }
    return ephemeralViewerToken || "ephemeral-anon";
  }

  const activeAdCleanup = [];

  function clearAdObservers() {
    while (activeAdCleanup.length > 0) {
      try { activeAdCleanup.pop()(); } catch {}
    }
  }

  function scheduleMrcAdImpression(adId) {
    try {
      if (localStorage.getItem("sion_age_tier_v1") !== "adult18_plus" || document.hidden) return;
      const slot = $("local-ad-slot");
      if (!slot || typeof IntersectionObserver !== "function") return;
      let timer = null;
      const obs = new IntersectionObserver((entries) => {
        const entry = entries[0];
        const ratio = entry ? entry.intersectionRatio : 0;
        const rect = entry ? entry.boundingClientRect : { width: 0, height: 0 };
        const areaPx = Math.max(0, Math.floor(rect.width * rect.height));
        const minRatio = areaPx >= 242500 ? 0.3 : 0.5;
        if (ratio >= minRatio && activeView === "bazaar" && !document.hidden && (!document.hasFocus || document.hasFocus())) {
          if (!timer) {
            timer = setTimeout(() => {
              obs.disconnect();
              if (activeView !== "bazaar" || document.hidden) return;
              try {
                if (localStorage.getItem("sion_age_tier_v1") !== "adult18_plus") return;
              } catch {
                return;
              }
              fetch("/api/billing/v1/ads/impression", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  campaign_id: adId,
                  viewer_token: getEphemeralViewerToken(),
                  format: "display",
                  ad_area_px: Math.max(1, areaPx),
                  visible_ratio_bps: Math.min(10000, Math.floor(ratio * 10000)),
                  duration_ms: 1000,
                  tab_focused: !document.hidden && (!document.hasFocus || document.hasFocus()),
                }),
              }).catch(() => null);
            }, 1000);
          }
        } else if (timer) {
          clearTimeout(timer);
          timer = null;
        }
      }, { threshold: [0.3, 0.5, 0.75, 1.0] });
      obs.observe(slot);
      activeAdCleanup.push(() => {
        if (timer) { clearTimeout(timer); timer = null; }
        obs.disconnect();
      });
    } catch {}
  }

  let remoteFlags = {};
  let betaOptIn = Boolean(loadJsonStorage("beta_opt_in", false));
  const VIEW_TO_FLAG = {
    "civic-fix": "civic_fix",
    chat: "private_chat",
    polls: "polls",
    bazaar: "bazaar",
    node: "phone_node",
    "official-desk": "official_desk",
  };
  function isFeatureEnabled(flagId) {
    if (!flagId) return true;
    return Object.hasOwn(remoteFlags, flagId) ? remoteFlags[flagId] !== false : true;
  }
  async function refreshRemoteFlags() {
    try {
      const qs = new URLSearchParams();
      if (profile?.pubkeyHex) qs.set("npub", profile.pubkeyHex);
      if (profile?.handle) qs.set("handle", String(profile.handle).replace(/^@/, ""));
      if (isSignedIn() && betaOptIn) qs.set("beta", "1");
      const resp = await fetch(`/api/ops/v1/flags?${qs.toString()}`, { cache: "no-store" });
      if (!resp.ok) return;
      const data = await resp.json();
      if (data && data.ok && data.flags && typeof data.flags === "object") {
        remoteFlags = data.flags;
        applyEnabledModules();
      }
    } catch {}
  }

  function switchView(nextView) {
    const allowed = ["feed", "explore", "apps", "civic-fix", "polls", "bazaar", "node", "chat", "official-desk", "profile"];
    if (!allowed.includes(nextView)) return false;
    const flagId = VIEW_TO_FLAG[nextView];
    if (flagId && !isFeatureEnabled(flagId)) {
      showToast("This feature is currently turned off or in beta.");
      return false;
    }
    const authRequired = new Set(["chat", "apps", "civic-fix", "polls", "bazaar", "node", "official-desk", "profile"]);
    if (authRequired.has(nextView) && !isSignedIn()) {
      requireSignedIn(nextView === "profile" ? "Sign in to view your Profile, Bookmarks & Lists." : "Sign in or create an account to use Messages, Civic Fix, and Apps.");
      return false;
    }
    if (nextView !== "bazaar") clearAdObservers();
    if (nextView !== "node") {
      if (activeMiniAppFrame) closeMiniApp();
      leaveAudioRoom();
    }
    activeView = nextView;
    for (const v of allowed) {
      const el = $("view-" + v);
      if (el) el.hidden = v !== nextView;
    }
    for (const btn of document.querySelectorAll(".pill-tab, .dock-btn, .x-rail-btn")) {
      btn.classList.toggle("active", btn.dataset.view === nextView);
    }
    const VIEW_TITLES = {
      feed: "Home",
      explore: "Explore",
      apps: "Apps",
      "civic-fix": "Civic Fix",
      polls: "Polls",
      bazaar: "Local Bazaar",
      node: "Phone Node",
      chat: "Messages",
      "official-desk": "Official Desk",
      profile: "Profile",
    };
    if (nextView === "profile") {
      if (!profileTargetPubkey && profile.pubkeyHex) {
        profileTargetPubkey = String(profile.pubkeyHex).toLowerCase();
      }
      renderProfileView();
    }
    if ($("mobile-view-title")) $("mobile-view-title").textContent = VIEW_TITLES[nextView] || "SiON";
    if ($("btn-mobile-fab")) $("btn-mobile-fab").hidden = nextView !== "feed";
    if (nextView === "bazaar") {
      renderBazaarAds();
      recordCookielessView("ad_view");
      scheduleMrcAdImpression(liveBazaarAds[0]?.campaignId || "local-bazaar-slot-1");
    }
    window.scrollTo({ top: 0, behavior: "smooth" });
    return true;
  }
  window.__sionSwitchView = (viewName) => switchView(viewName);

  function updateAttachmentRow(ctx) {
    const lang = prefs.lang || "en-IN";
    const draft = draftMedia[ctx];
    const row = $(ctx + "-attach-row");
    const pill = $(ctx + "-attach-pill");
    if (!row || !pill) return;
    const parts = [];
    if (draft.imageDataUrl) parts.push(t(lang, "photoReady"));
    if (draft.audioDataUrl) parts.push(t(lang, "voiceReady"));
    if (Array.isArray(draft.extraAttachments)) {
      for (const att of draft.extraAttachments) {
        parts.push(att.filename || att.kind.toUpperCase());
      }
    }
    if (parts.length === 0) {
      row.hidden = true;
      pill.textContent = "";
    } else {
      pill.textContent = parts.join(" · ");
      row.hidden = false;
    }
  }

  function renderStories() {
    const container = $("story-rings");
    const addBtn = $("btn-add-story");
    if (!container || !addBtn) return;
    while (container.lastElementChild && container.lastElementChild !== addBtn) {
      container.removeChild(container.lastElementChild);
    }
    for (const st of stories.slice(0, 12)) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "story-ring-btn";

      const ringOuter = document.createElement("span");
      ringOuter.className = "ring-outer";
      const ringInner = document.createElement("span");
      ringInner.className = "ring-inner";
      ringInner.textContent = initialsOf(st.name);
      ringOuter.appendChild(ringInner);

      const label = document.createElement("span");
      label.className = "story-name";
      label.textContent = st.name;

      btn.append(ringOuter, label);
      btn.addEventListener("click", () => openStoryDialog(st));
      container.appendChild(btn);
    }
  }

  function openStoryDialog(story) {
    const dlg = $("story-dialog");
    if (!dlg) return;
    $("story-modal-author").textContent = story.name;
    $("story-modal-meta").textContent = [story.city, story.time].filter(Boolean).join(" · ");
    $("story-modal-text").textContent = story.text || "";

    const imgEl = $("story-modal-img");
    const cleanImg = sanitizeMediaDataUrl(story.imageDataUrl, "image");
    if (cleanImg) {
      imgEl.src = cleanImg;
      imgEl.hidden = false;
    } else {
      imgEl.removeAttribute("src");
      imgEl.hidden = true;
    }

    const audioWrap = $("story-modal-audio-wrap");
    const audioEl = $("story-modal-audio");
    const cleanAudio = sanitizeMediaDataUrl(story.audioDataUrl, "audio");
    if (cleanAudio) {
      audioEl.src = cleanAudio;
      audioWrap.hidden = false;
    } else {
      audioEl.removeAttribute("src");
      audioWrap.hidden = true;
    }
    dlg.showModal();
  }

  function clearDeepLinkTimer() {
    if (deepLinkTimer) {
      clearTimeout(deepLinkTimer);
      deepLinkTimer = null;
    }
  }

  function startDeepLinkTimer() {
    clearDeepLinkTimer();
    if (!activeDeepLinkPostId || deepLinkState !== "loading") return;
    deepLinkTimer = setTimeout(() => {
      deepLinkTimer = null;
      if (!activeDeepLinkPostId || deepLinkState !== "loading") return;
      if (socialPosts.some((p) => p.id === activeDeepLinkPostId)) {
        deepLinkState = "found";
      } else {
        deepLinkState = "not_found";
        deepLinkStatusText = "Could not load this post from the relay right now.";
      }
      renderFocusedPost();
    }, 6000);
  }

  function resumeDeepLinkAfterUnlock() {
    if (!activeDeepLinkPostId) return;
    if (socialPosts.some((p) => p.id === activeDeepLinkPostId)) {
      deepLinkState = "found";
      renderFocusedPost();
      return;
    }
    if (deepLinkState === "loading") {
      startDeepLinkTimer();
      try { relay.requestPostById(activeDeepLinkPostId); } catch {}
    }
  }

  function renderFocusedPost() {
    const section = $("post-spotlight-section");
    const statusEl = $("post-spotlight-status");
    const retryBtn = $("btn-spotlight-retry");
    const cardHost = $("post-spotlight-card");
    const banner = $("guest-post-banner");
    if (!section || !cardHost) return;

    if (deepLinkState === "idle") {
      section.hidden = true;
      cardHost.textContent = "";
      if (statusEl) {
        statusEl.textContent = "";
        statusEl.hidden = true;
      }
      if (retryBtn) retryBtn.hidden = true;
      if (banner) banner.hidden = true;
      return;
    }

    section.hidden = false;
    if (deepLinkState === "invalid") {
      clearDeepLinkTimer();
      cardHost.textContent = "";
      if (statusEl) {
        statusEl.textContent = "Invalid post link — showing the live feed below.";
        statusEl.hidden = false;
      }
      if (retryBtn) retryBtn.hidden = true;
      if (banner) banner.hidden = true;
      return;
    }

    const foundPost = activeDeepLinkPostId
      ? socialPosts.find((p) => p.id === activeDeepLinkPostId)
      : null;

    if (foundPost) {
      deepLinkState = "found";
      deepLinkStatusText = "";
      clearDeepLinkTimer();
      cardHost.textContent = "";
      cardHost.appendChild(buildSocialPostCard(foundPost, { expandReplies: true, isSpotlight: true }));
      if (statusEl) {
        statusEl.textContent = "";
        statusEl.hidden = true;
      }
      if (retryBtn) retryBtn.hidden = true;
      if (banner) banner.hidden = isSignedIn() || guestBannerDismissed;
      return;
    }

    cardHost.textContent = "";
    if (deepLinkState === "loading") {
      if (statusEl) {
        statusEl.textContent = "Loading shared post from relay...";
        statusEl.hidden = false;
      }
      if (retryBtn) retryBtn.hidden = true;
      if (banner) banner.hidden = isSignedIn() || guestBannerDismissed;
      return;
    }

    if (deepLinkState === "not_found") {
      clearDeepLinkTimer();
      if (statusEl) {
        statusEl.textContent = deepLinkStatusText || "This post was not found on this relay.";
        statusEl.hidden = false;
      }
      if (retryBtn) retryBtn.hidden = !activeDeepLinkPostId;
      if (banner) banner.hidden = true;
    }
  }

  function formatAttachmentBytes(bytes) {
    const n = Number(bytes);
    if (!Number.isFinite(n) || n <= 0) return "";
    if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    if (n >= 1024) return `${Math.round(n / 1024)} KB`;
    return `${Math.round(n)} B`;
  }

  function buildMediaAttachmentNode(att) {
    const safe = isSafeSameOriginBlossomUrl(att?.url || "", location.origin);
    if (!safe || !SAFE_BLOSSOM_MIMES.has(String(att?.mimeType || "").toLowerCase())) return null;
    const url = safe.url;
    const sha = /^[0-9a-f]{64}$/.test(att.sha256 || "") ? att.sha256 : safe.sha256;
    const sizeLabel = formatAttachmentBytes(att.sizeBytes);
    const fname = sanitizeAttachmentFilename(att.filename || "", att.kind === "pdf" ? "document.pdf" : "media");

    if (att.kind === "image") {
      const fig = document.createElement("figure");
      fig.className = "post-media-figure";
      const altText = String(att.alt || fname || "Attached image").slice(0, 280);
      const trigger = document.createElement("button");
      trigger.type = "button";
      trigger.className = "post-media-trigger";
      trigger.setAttribute("aria-label", `Enlarge image: ${altText}`);
      const img = document.createElement("img");
      img.className = "post-media-img";
      img.src = url;
      img.alt = altText;
      img.loading = "lazy";
      img.decoding = "async";
      if (att.width && att.height) {
        img.width = att.width;
        img.height = att.height;
      }
      const cleanThumb = att.thumbDataUrl ? sanitizeMediaDataUrl(att.thumbDataUrl, "image") : null;
      if (cleanThumb) {
        img.style.backgroundImage = `url("${cleanThumb}")`;
        img.style.backgroundSize = "cover";
        img.addEventListener("load", () => { img.style.backgroundImage = ""; }, { once: true });
      }
      const fallbackImg = att.fallbackDataUrl ? sanitizeMediaDataUrl(att.fallbackDataUrl, "image") : null;
      if (fallbackImg) {
        img.addEventListener("error", () => {
          if (img.dataset.fallbackApplied === "1") return;
          img.dataset.fallbackApplied = "1";
          img.src = fallbackImg;
        }, { once: true });
      }
      trigger.addEventListener("click", (e) => {
        e.stopPropagation();
        openMediaLightbox(img.currentSrc || img.src || url, att.alt || fname || "Attached image", trigger);
      });
      trigger.appendChild(img);
      fig.appendChild(trigger);
      if (att.alt) {
        const cap = document.createElement("figcaption");
        cap.className = "post-media-caption";
        cap.textContent = String(att.alt).slice(0, 180);
        fig.appendChild(cap);
      }
      return fig;
    }

    if (att.kind === "audio") {
      const wrap = document.createElement("div");
      wrap.className = "post-media-audio-card";
      const audio = document.createElement("audio");
      audio.className = "post-audio";
      audio.controls = true;
      audio.preload = "metadata";
      audio.src = url;
      const meta = document.createElement("div");
      meta.className = "post-media-meta";
      const lbl = document.createElement("span");
      lbl.textContent = [fname, att.mimeType, sizeLabel].filter(Boolean).join(" · ");
      meta.appendChild(lbl);
      if (sha) {
        const badge = document.createElement("span");
        badge.className = "post-media-sha";
        badge.textContent = `SHA-256 ${sha.slice(0, 12)}…`;
        meta.appendChild(badge);
      }
      wrap.append(audio, meta);
      return wrap;
    }

    if (att.kind === "video") {
      const wrap = document.createElement("div");
      wrap.className = "post-media-video-card";
      const video = document.createElement("video");
      video.className = "post-media-video";
      video.controls = true;
      video.playsInline = true;
      video.preload = "metadata";
      const isHls = safe.isHls || att.mimeType === "application/vnd.apple.mpegurl";
      const canPlayHls = Boolean(video.canPlayType?.("application/vnd.apple.mpegurl"));
      const hlsSafe = att.hlsUrl ? isSafeSameOriginBlossomUrl(att.hlsUrl, location.origin) : null;
      if (hlsSafe && canPlayHls) {
        video.src = hlsSafe.url;
        wrap.appendChild(video);
      } else if (!isHls || canPlayHls) {
        video.src = (isHls && hlsSafe) ? hlsSafe.url : url;
        wrap.appendChild(video);
      } else {
        const note = document.createElement("p");
        note.className = "micro-muted";
        note.textContent = "Adaptive HLS video — open directly in a compatible player if inline playback is unavailable.";
        wrap.appendChild(note);
      }
      const meta = document.createElement("div");
      meta.className = "post-media-meta";
      const lbl = document.createElement("span");
      lbl.textContent = [fname, att.width && att.height ? `${att.width}×${att.height}` : "", sizeLabel].filter(Boolean).join(" · ");
      const dl = document.createElement("a");
      dl.className = "btn-back-pill btn-compact";
      dl.href = url;
      dl.target = "_blank";
      dl.rel = "noopener noreferrer";
      dl.download = fname;
      dl.textContent = "Open Video";
      meta.append(lbl, dl);
      wrap.appendChild(meta);
      return wrap;
    }

    if (att.kind === "pdf") {
      const wrap = document.createElement("div");
      wrap.className = "post-media-pdf-card";
      if (sha) wrap.dataset.sha256 = sha;

      const head = document.createElement("div");
      head.className = "post-pdf-header";
      const titleWrap = document.createElement("div");
      titleWrap.className = "post-pdf-title-wrap";
      const nameEl = document.createElement("strong");
      nameEl.className = "post-pdf-filename";
      nameEl.textContent = `PDF · ${fname}`;
      const subEl = document.createElement("span");
      subEl.className = "micro-muted";
      subEl.textContent = [sizeLabel || "Document", att.alt || ""].filter(Boolean).join(" · ");
      titleWrap.append(nameEl, subEl);

      const actions = document.createElement("div");
      actions.className = "post-pdf-actions";
      const previewBtn = document.createElement("button");
      previewBtn.type = "button";
      previewBtn.className = "btn-secondary-sm";
      previewBtn.setAttribute("aria-expanded", "false");
      previewBtn.textContent = "Preview PDF";
      const dl = document.createElement("a");
      dl.className = "btn-back-pill btn-compact";
      dl.href = url;
      dl.target = "_blank";
      dl.rel = "noopener noreferrer";
      dl.download = fname;
      dl.textContent = "Open / Download PDF";
      actions.append(previewBtn, dl);
      head.append(titleWrap, actions);

      const frameHost = document.createElement("div");
      frameHost.hidden = true;
      previewBtn.addEventListener("click", () => {
        const isOpen = previewBtn.getAttribute("aria-expanded") === "true";
        if (isOpen) {
          frameHost.textContent = "";
          frameHost.hidden = true;
          previewBtn.setAttribute("aria-expanded", "false");
          previewBtn.textContent = "Preview PDF";
        } else {
          frameHost.textContent = "";
          const iframe = document.createElement("iframe");
          iframe.className = "post-pdf-iframe";
          iframe.setAttribute("sandbox", "");
          iframe.setAttribute("referrerpolicy", "no-referrer");
          iframe.src = `${url}#toolbar=1&navpanes=0`;
          iframe.title = `PDF preview: ${fname}`;
          iframe.loading = "lazy";
          frameHost.appendChild(iframe);
          frameHost.hidden = false;
          previewBtn.setAttribute("aria-expanded", "true");
          previewBtn.textContent = "Hide Preview";
        }
      });

      const meta = document.createElement("div");
      meta.className = "post-media-meta";
      if (sha) {
        const badge = document.createElement("span");
        badge.className = "post-media-sha";
        badge.textContent = `SHA-256: ${sha.slice(0, 12)}…`;
        meta.appendChild(badge);
      }
      wrap.append(head, frameHost, meta);
      return wrap;
    }
    return null;
  }

  function buildSocialPostCard(post, options = {}) {
    const lang = prefs.lang || "en-IN";
    const card = document.createElement("article");
    card.className = "post-card";
    if (options.isSpotlight) {
      card.id = "post-" + post.id;
    }
    card.dataset.postId = post.id;

    const gateRecord = postGates.get(String(post.id || "").toLowerCase());
    const activeGate = gateRecord?.gate || null;
    const isOwnPost = Boolean(profile.pubkeyHex && post.pubkey === profile.pubkeyHex);
    const gateEval = evaluatePostInteractionGate(post, activeGate, profile.pubkeyHex, {
      signedIn: isSignedIn(),
      viewerFollowsAuthor: following.has(post.pubkey),
      isPublicFollower: myPublicFollows.has(post.pubkey),
      hasScopedFollowAttestation: myScopedFollowAttestations.has(post.pubkey),
      actorHash: isSignedIn() && profile.pubkeyHex
        ? sha256Hex(
            activeGate?.gate_salt
              ? `${activeGate.gate_salt.toLowerCase()}:${String(post.id || "").toLowerCase()}:${profile.pubkeyHex.toLowerCase()}`
              : `${String(post.id || "").toLowerCase()}:${profile.pubkeyHex.toLowerCase()}`
          )
        : "",
    });

    if (!gateEval.visibleToViewer && !isOwnPost) {
      card.classList.add("post-card-locked");
      const lockMsg = document.createElement("p");
      lockMsg.className = "micro-muted";
      lockMsg.textContent = "This post is only visible to signed-in SiON members.";
      const signInBtn = document.createElement("button");
      signInBtn.type = "button";
      signInBtn.className = "btn-horizon-primary btn-compact";
      signInBtn.textContent = "Sign In to View";
      signInBtn.addEventListener("click", () => requireSignedIn("Sign in to view this post."));
      card.append(lockMsg, signInBtn);
      return card;
    }

    const isMutedPost = !isOwnPost && !revealedMutedIds.has(post.id) && (
      mutedThreads.has(String(post.id || "").toLowerCase()) ||
      matchesMutedRule(post.text, mutedWords)
    );
    if (isMutedPost && options.isSpotlight) {
      const mMsg = document.createElement("p");
      mMsg.className = "micro-muted";
      mMsg.textContent = "This post matches a muted word or thread.";
      const revealBtn = document.createElement("button");
      revealBtn.type = "button";
      revealBtn.className = "btn-back-pill btn-compact";
      revealBtn.textContent = "Show anyway";
      revealBtn.addEventListener("click", () => {
        revealedMutedIds.add(post.id);
        renderFocusedPost();
      });
      card.append(mMsg, revealBtn);
      return card;
    }

    if (options.isPinned) {
      const pinBadge = document.createElement("div");
      pinBadge.className = "post-pinned-badge";
      pinBadge.textContent = "Pinned";
      card.appendChild(pinBadge);
    }

    const head = document.createElement("div");
    head.className = "post-head";

    const authorRow = document.createElement("button");
    authorRow.type = "button";
    authorRow.className = "post-author-row post-author-btn";
    authorRow.addEventListener("click", () => openProfile(post.pubkey));
    const av = document.createElement("div");
    av.className = "user-avatar-sm";
    av.textContent = initialsOf(post.authorName);

    const metaWrap = document.createElement("div");
    const nameEl = document.createElement("div");
    nameEl.className = "author-name";
    nameEl.textContent = post.authorName;
    const subEl = document.createElement("div");
    subEl.className = "post-meta";
    subEl.textContent = [post.handle, post.wardLabel, formatRelativeTime(post.createdAt)].filter(Boolean).join(" · ");
    metaWrap.append(nameEl, subEl);
    authorRow.append(av, metaWrap);

    const followBtn = document.createElement("button");
    followBtn.type = "button";
    const isFollowed = following.has(post.pubkey);
    followBtn.className = "follow-pill-btn" + (isFollowed ? " following" : "");
    followBtn.textContent = isFollowed ? t(lang, "followingBtn") : t(lang, "followBtn");
    followBtn.hidden = isOwnPost;
    followBtn.addEventListener("click", async () => {
      if (!requireSignedIn("Sign in or create an account to follow neighbors.")) return;
      if (following.has(post.pubkey)) following.delete(post.pubkey);
      else following.add(post.pubkey);
      saveJsonStorage("following", Array.from(following));
      renderFocusedPost();
      renderSocialFeed();
      renderExploreFeed();
      if (activeView === "profile") renderProfileView();
      publishEncryptedPrivateFollows().catch(() => null);
    });

    head.append(authorRow, followBtn);
    card.appendChild(head);

    if (post.isAiGenerated) {
      const aiBadge = document.createElement("span");
      aiBadge.className = "badge-soft";
      aiBadge.textContent = "AI-Generated (self-declared)";
      card.appendChild(aiBadge);
    }

    if (post.text) {
      const p = document.createElement("p");
      p.className = "post-body";
      for (const seg of extractSafeHttpsSegments(post.text)) {
        if (seg.type === "link") {
          const a = document.createElement("a");
          a.className = "post-link";
          a.href = seg.href;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          a.textContent = seg.value;
          p.appendChild(a);
        } else {
          p.appendChild(document.createTextNode(seg.value));
        }
      }
      card.appendChild(p);
    }

    // Inline Translation result (plain textContent only — zero XSS risk)
    const trState = translatedPosts.get(post.id);
    if (translatingPostIds.has(post.id)) {
      const trLoading = document.createElement("p");
      trLoading.className = "post-translation-box micro-muted";
      trLoading.textContent = "Translating...";
      card.appendChild(trLoading);
    } else if (trState && !trState.showOriginal) {
      const trBox = document.createElement("div");
      trBox.className = "post-translation-box";
      const trHead = document.createElement("div");
      trHead.className = "post-translation-head";
      const trLabel = document.createElement("small");
      trLabel.className = "micro-muted";
      trLabel.textContent = `Translated from ${trState.source || "auto"} (${trState.engine || "private"})`;
      const trToggle = document.createElement("button");
      trToggle.type = "button";
      trToggle.className = "btn-link-subtle";
      trToggle.textContent = "Show original";
      trToggle.addEventListener("click", () => {
        trState.showOriginal = true;
        scheduleRender({ focused: true, social: true, explore: true });
      });
      trHead.append(trLabel, trToggle);
      const trBody = document.createElement("p");
      trBody.className = "post-body";
      trBody.textContent = trState.text;
      trBox.append(trHead, trBody);
      card.appendChild(trBox);
    }

    // Embedded Quote Card (strictly depth cap = 1)
    if (post.quotedPostId && !options.isQuoteEmbed) {
      const qTarget = socialPosts.find((sp) => sp.id === post.quotedPostId);
      const qCard = document.createElement("div");
      qCard.className = "quoted-post-card";
      if (qTarget) {
        const qHead = document.createElement("div");
        qHead.className = "quoted-post-head";
        const qAuth = document.createElement("strong");
        qAuth.textContent = qTarget.authorName;
        const qHdl = document.createElement("small");
        qHdl.className = "micro-muted";
        qHdl.textContent = qTarget.handle;
        qHead.append(qAuth, qHdl);
        const qBody = document.createElement("p");
        qBody.className = "post-quote-body";
        qBody.textContent = String(qTarget.text || "").slice(0, 280);
        qCard.append(qHead, qBody);
        qCard.addEventListener("click", () => {
          openSharedPostSpotlight(qTarget.id);
        });
      } else {
        const qMissing = document.createElement("small");
        qMissing.className = "micro-muted";
        qMissing.textContent = `Quoted post (${post.quotedPostId.slice(0, 10)}…)`;
        qCard.appendChild(qMissing);
      }
      card.appendChild(qCard);
    }

    const rawImgFallback = sanitizeMediaDataUrl(post.imageDataUrl, "image");
    const mediaList = Array.isArray(post.mediaAttachments) ? post.mediaAttachments : [];
    const hasRealBlossomImg = mediaList.some((m) => m && m.kind === "image" && !m.fromLegacyX);
    const hasBlossomAud = mediaList.some((m) => m && m.kind === "audio");
    for (const att of mediaList) {
      if (att && att.kind === "image" && att.fromLegacyX && rawImgFallback) continue;
      const enriched = att && att.kind === "image" && rawImgFallback
        ? { ...att, fallbackDataUrl: rawImgFallback }
        : att;
      const node = buildMediaAttachmentNode(enriched);
      if (node) card.appendChild(node);
    }

    const cleanImg = hasRealBlossomImg ? null : rawImgFallback;
    if (cleanImg) {
      const trigger = document.createElement("button");
      trigger.type = "button";
      trigger.className = "post-media-trigger";
      trigger.setAttribute("aria-label", "Enlarge image: Neighborhood photo");
      const img = document.createElement("img");
      img.className = "post-media-img";
      img.alt = "Neighborhood photo";
      img.src = cleanImg;
      trigger.addEventListener("click", (e) => {
        e.stopPropagation();
        openMediaLightbox(cleanImg, "Neighborhood photo", trigger);
      });
      trigger.appendChild(img);
      card.appendChild(trigger);
    }

    const qMedia = Array.isArray(post.quarantinedMedia) ? post.quarantinedMedia : [];
    for (const qm of qMedia) {
      const localPrev = post.pubkey === profile.pubkeyHex && qm?.sha256 ? localQuarantinedPreviews.get(qm.sha256) : null;
      const safePrev = localPrev ? sanitizeMediaDataUrl(localPrev, "image") : null;
      if (safePrev) {
        const fig = document.createElement("figure");
        fig.className = "post-media-figure";
        const img = document.createElement("img");
        img.className = "post-media-img";
        img.alt = "Your photo pending safety review";
        img.src = safePrev;
        const cap = document.createElement("figcaption");
        cap.className = "post-media-caption";
        cap.textContent = "Only visible to you · Queued for safety review";
        fig.append(img, cap);
        card.appendChild(fig);
        continue;
      }
      const note = document.createElement("p");
      note.className = "micro-muted";
      note.textContent = `Queued for safety review: ${sanitizeAttachmentFilename(qm?.filename || "attachment")}`;
      card.appendChild(note);
    }

    const cleanAudio = hasBlossomAud ? null : sanitizeMediaDataUrl(post.audioDataUrl, "audio");
    if (cleanAudio) {
      const audio = document.createElement("audio");
      audio.className = "post-audio";
      audio.controls = true;
      audio.src = cleanAudio;
      card.appendChild(audio);
    }

    async function togglePostReaction(post, r) {
      if (!requireSignedIn("Sign in or create an account to react to posts.")) return;
      const rKey = post.id + ":" + r.code;
      const currentCounts = ensurePostReactionCounts(post);
      const isAlreadyActive = r.code === "support"
        ? (likedIds.has(post.id) || Boolean(myReactionEventIds[rKey]))
        : Boolean(myReactionEventIds[rKey]);
      if (isAlreadyActive) {
        const prevEvId = myReactionEventIds[rKey];
        delete myReactionEventIds[rKey];
        seenReactionByActor.delete(`${post.id}:${profile.pubkeyHex}:${r.code}`);
        if (prevEvId) reactionEventMeta.delete(prevEvId);
        if (r.code === "support") {
          likedIds.delete(post.id);
          saveJsonStorage("liked", Array.from(likedIds));
        }
        currentCounts[r.code] = Math.max(0, (Number(currentCounts[r.code]) || 0) - 1);
        if (r.code === "support") post.likes = currentCounts.support;
        saveJsonStorage("myReactionEventIds", myReactionEventIds);
        renderFocusedPost();
        renderSocialFeed();
        renderExploreFeed();
        if (prevEvId && typeof prevEvId === "string" && /^[0-9a-f]{64}$/i.test(prevEvId)) {
          const delEv = await signWithGuardianOrLocal(5, [["e", prevEvId]], "undo reaction");
          await relay.publish(delEv);
        }
      } else {
        const ev = await signWithGuardianOrLocal(7, [["e", post.id], ["p", post.pubkey], ["civic-reaction", r.code]], r.nip25);
        myReactionEventIds[rKey] = ev.id;
        setBoundedMap(seenReactionByActor, `${post.id}:${profile.pubkeyHex}:${r.code}`, ev.id);
        setBoundedMap(reactionEventMeta, ev.id, { type: "reaction", postId: post.id, pubkey: profile.pubkeyHex, code: r.code });
        if (r.code === "support") {
          likedIds.add(post.id);
          saveJsonStorage("liked", Array.from(likedIds));
        }
        currentCounts[r.code] = (Number(currentCounts[r.code]) || 0) + 1;
        if (r.code === "support") post.likes = currentCounts.support;
        saveJsonStorage("myReactionEventIds", myReactionEventIds);
        renderFocusedPost();
        renderSocialFeed();
        renderExploreFeed();
        await relay.publish(ev);
      }
    }

    let activeReactionAnchor = null;
    let reactionWasOpenForAnchor = false;
    function positionReactionPopover(anchorEl) {
      const pop = $("reaction-popover");
      if (!pop || !anchorEl) return;
      const rect = anchorEl.getBoundingClientRect();
      const popW = Math.min(pop.offsetWidth || 340, window.innerWidth - 16);
      const popH = pop.offsetHeight || 56;
      const top = Math.max(8, rect.top - popH - 8);
      const left = Math.min(window.innerWidth - popW - 8, Math.max(8, rect.left));
      pop.style.top = top + "px";
      pop.style.left = left + "px";
    }
    function closeReactionPopover(restoreFocus = false) {
      const pop = $("reaction-popover");
      if (!pop) return;
      try {
        if (typeof pop.hidePopover === "function") pop.hidePopover();
        else pop.hidden = true;
      } catch {}
      const prev = activeReactionAnchor;
      activeReactionAnchor = null;
      if (restoreFocus && prev && typeof prev.focus === "function") {
        try { prev.focus(); } catch {}
      }
    }
    function openReactionPopover(post, anchorEl) {
      const pop = $("reaction-popover");
      if (!pop) return;
      activeReactionAnchor = anchorEl;
      pop.textContent = "";
      for (const r of CIVIC_REACTIONS) {
        const rKey = post.id + ":" + r.code;
        const activeNow = r.code === "support"
          ? (likedIds.has(post.id) || Object.hasOwn(myReactionEventIds, rKey))
          : Object.hasOwn(myReactionEventIds, rKey);
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "reaction-popover-item" + (activeNow ? " active" : "");
        btn.dataset.reaction = r.code;
        btn.setAttribute("role", "menuitem");
        btn.setAttribute("aria-pressed", activeNow ? "true" : "false");
        const label = t(lang, r.labelKey);
        btn.title = label;
        btn.setAttribute("aria-label", label);
        const emoSpan = document.createTextNode(r.emoji);
        const lblSpan = document.createElement("span");
        lblSpan.textContent = label.split(" ")[0];
        btn.append(emoSpan, lblSpan);
        btn.addEventListener("click", async () => {
          closeReactionPopover(true);
          await togglePostReaction(post, r);
        });
        pop.appendChild(btn);
      }
      try {
        if (typeof pop.showPopover === "function") {
          pop.showPopover();
        } else {
          pop.hidden = false;
        }
      } catch {}
      positionReactionPopover(anchorEl);
      pop.querySelector(".reaction-popover-item")?.focus?.();
    }

    const counts = ensurePostReactionCounts(post);
    let totalReactions = 0;
    let myActiveReaction = null;
    for (const r of CIVIC_REACTIONS) {
      totalReactions += Number(counts[r.code]) || 0;
      const rKey = post.id + ":" + r.code;
      const isActive = r.code === "support"
        ? (likedIds.has(post.id) || Object.hasOwn(myReactionEventIds, rKey))
        : Object.hasOwn(myReactionEventIds, rKey);
      if (isActive && !myActiveReaction) myActiveReaction = r;
    }

    const actionsRow = document.createElement("div");
    actionsRow.className = "post-actions-row civic-reaction-bar";
    actionsRow.setAttribute("role", "group");
    actionsRow.setAttribute("aria-label", "Post actions");

    const rawReplies = Array.isArray(replyStore[post.id]) ? replyStore[post.id] : [];
    const orderedReplies = orderThreadReplies(post, rawReplies);
    const replyToggle = document.createElement("button");
    replyToggle.type = "button";
    replyToggle.className = "post-act-btn";
    replyToggle.setAttribute("aria-label", t(lang, "replyBtn"));
    replyToggle.appendChild(createIconSvg("comment"));
    replyToggle.appendChild(document.createTextNode(String(orderedReplies.length)));

    const isReposted = repostedIds.has(post.id);
    const repostBtn = document.createElement("button");
    repostBtn.type = "button";
    repostBtn.className = "post-act-btn" + (isReposted ? " is-reposted" : "");
    repostBtn.setAttribute("aria-label", "Repost or quote");
    repostBtn.title = "Repost or quote";
    repostBtn.appendChild(createIconSvg("repost"));
    repostBtn.appendChild(document.createTextNode(String(post.reposts)));
    repostBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      openPostActionMenu(repostBtn, [
        {
          icon: "repost",
          label: isReposted ? t(lang, "undoRepostBtn") : t(lang, "repostBtn"),
          onSelect: async () => {
            if (!requireSignedIn("Sign in or create an account to repost.")) return;
            if (repostedIds.has(post.id)) {
              const prevEvId = repostEventIds[post.id];
              repostedIds.delete(post.id);
              delete repostEventIds[post.id];
              seenRepostByActor.delete(`${post.id}:${profile.pubkeyHex}`);
              if (prevEvId) reactionEventMeta.delete(prevEvId);
              post.reposts = Math.max(0, (Number(post.reposts) || 0) - 1);
              saveJsonStorage("reposted", Array.from(repostedIds));
              saveJsonStorage("repostEventIds", repostEventIds);
              renderFocusedPost();
              renderSocialFeed();
              renderExploreFeed();
              if (prevEvId && typeof prevEvId === "string" && /^[0-9a-f]{64}$/i.test(prevEvId)) {
                const delEv = await signWithGuardianOrLocal(5, [["e", prevEvId]], "undo repost");
                await relay.publish(delEv);
              }
            } else {
              const ev2 = await signWithGuardianOrLocal(6, [["e", post.id]], "");
              repostedIds.add(post.id);
              repostEventIds[post.id] = ev2.id;
              setBoundedMap(seenRepostByActor, `${post.id}:${profile.pubkeyHex}`, ev2.id);
              setBoundedMap(reactionEventMeta, ev2.id, { type: "repost", postId: post.id, pubkey: profile.pubkeyHex });
              post.reposts = (Number(post.reposts) || 0) + 1;
              saveJsonStorage("reposted", Array.from(repostedIds));
              saveJsonStorage("repostEventIds", repostEventIds);
              renderFocusedPost();
              renderSocialFeed();
              renderExploreFeed();
              await relay.publish(ev2);
            }
          },
        },
        {
          icon: "quote",
          label: gateEval.canQuote ? "Quote post" : "Quote posts disabled",
          disabled: !gateEval.canQuote,
          onSelect: () => {
            if (!requireSignedIn("Sign in or create an account to quote posts.")) return;
            startQuotePost(post);
          },
        },
      ]);
    });

    const reactTrigger = document.createElement("button");
    reactTrigger.type = "button";
    reactTrigger.className = "post-act-btn reaction-trigger-btn" + (myActiveReaction ? " is-reacted active" : "");
    reactTrigger.setAttribute("aria-haspopup", "menu");
    reactTrigger.setAttribute("aria-controls", "reaction-popover");
    reactTrigger.setAttribute("aria-label", myActiveReaction ? `Reacted: ${t(lang, myActiveReaction.labelKey)}` : "React");
    reactTrigger.title = "Choose reaction";
    if (myActiveReaction) {
      reactTrigger.appendChild(document.createTextNode(`${myActiveReaction.emoji} ${totalReactions}`));
    } else {
      const heartSvg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      heartSvg.setAttribute("width", "17");
      heartSvg.setAttribute("height", "17");
      heartSvg.setAttribute("viewBox", "0 0 24 24");
      heartSvg.setAttribute("fill", "none");
      heartSvg.setAttribute("stroke", "currentColor");
      heartSvg.setAttribute("stroke-width", "2");
      heartSvg.setAttribute("stroke-linecap", "round");
      heartSvg.setAttribute("stroke-linejoin", "round");
      heartSvg.setAttribute("aria-hidden", "true");
      const hp = document.createElementNS("http://www.w3.org/2000/svg", "path");
      hp.setAttribute("d", "M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4.05 3 5.5l7 7Z");
      heartSvg.appendChild(hp);
      reactTrigger.append(heartSvg, document.createTextNode(String(totalReactions)));
    }
    reactTrigger.addEventListener("pointerdown", () => {
      const pop = $("reaction-popover");
      let isOpen = false;
      try { isOpen = Boolean(pop && typeof pop.matches === "function" && pop.matches(":popover-open")); } catch {}
      reactionWasOpenForAnchor = isOpen && activeReactionAnchor === reactTrigger;
    });
    reactTrigger.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (reactionWasOpenForAnchor) {
        reactionWasOpenForAnchor = false;
        closeReactionPopover(true);
        return;
      }
      openReactionPopover(post, reactTrigger);
    });

    actionsRow.append(replyToggle, repostBtn, reactTrigger);
    // Bookmark toggle button (private NIP-51 kind:10003)
    const isBookmarked = bookmarkedIds.has(String(post.id || "").toLowerCase());
    const bookmarkBtn = document.createElement("button");
    bookmarkBtn.type = "button";
    bookmarkBtn.className = "post-act-btn" + (isBookmarked ? " is-bookmarked" : "");
    bookmarkBtn.setAttribute("aria-pressed", isBookmarked ? "true" : "false");
    bookmarkBtn.setAttribute("aria-label", isBookmarked ? "Remove bookmark" : "Bookmark post");
    bookmarkBtn.title = isBookmarked ? "Bookmarked" : "Bookmark";
    bookmarkBtn.appendChild(createSvgPaths([
      "M19 21l-7-5-7 5V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2z",
    ], isBookmarked));
    bookmarkBtn.addEventListener("click", async () => {
      if (!requireSignedIn("Sign in to bookmark posts.")) return;
      await toggleBookmarkPost(post.id);
    });
    actionsRow.appendChild(bookmarkBtn);

    if (isValidNostrEventId(post.id)) {
      // Share Menu (Screenshot 1: Send via chat, Share via..., Copy link to post, conditional note)
      const shareBtn = document.createElement("button");
      shareBtn.type = "button";
      shareBtn.className = "post-act-btn";
      shareBtn.setAttribute("aria-label", "Share post");
      shareBtn.setAttribute("aria-haspopup", "menu");
      shareBtn.title = "Share";
      shareBtn.appendChild(createSvgPaths([
        "M4 12v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8",
        "m16 6-4-4-4 4",
        "M12 2v13",
      ], false));
      shareBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const url = `${location.origin}/?post=${post.id}`;
        const items = [
          {
            icon: "chat",
            label: "Send via chat",
            onSelect: () => {
              if (!requireSignedIn("Sign in to send posts via chat.")) return;
              openSendViaChatDialog(post);
            },
          },
          {
            icon: "share",
            label: "Share via...",
            onSelect: async () => {
              if (navigator.share) {
                try {
                  await navigator.share({ title: `${post.authorName} on SiON`, text: String(post.text || "").slice(0, 160), url });
                  return;
                } catch (err) {
                  if (err?.name === "AbortError") return;
                }
              }
              await copyTextWithFallback(url, "Post link copied");
            },
          },
          { separator: true },
          {
            icon: "link",
            label: "Copy link to post",
            onSelect: () => copyTextWithFallback(url, "Post link copied"),
          },
        ];
        const footerNote = activeGate?.logged_in_only
          ? "Note: This post is only visible to logged-in users."
          : "";
        openPostActionMenu(shareBtn, items, footerNote);
      });
      actionsRow.appendChild(shareBtn);
    }

    // Overflow More Menu (•••): Translate, Copy text, Pin, Mute thread, Mute words, Interaction settings, Delete
    const moreBtn = document.createElement("button");
    moreBtn.type = "button";
    moreBtn.className = "post-act-btn";
    moreBtn.setAttribute("aria-label", "More post actions");
    moreBtn.setAttribute("aria-haspopup", "menu");
    moreBtn.title = "More";
    moreBtn.textContent = "•••";
    moreBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const postIdLow = String(post.id || "").toLowerCase();
      const isPinned = isOwnPost && pinnedPostByPubkey.get(profile.pubkeyHex) === postIdLow;
      const isThreadMuted = mutedThreads.has(postIdLow);
      const isTranslated = Boolean(trState && !trState.showOriginal);
      const items = [
        {
          icon: "translate",
          label: isTranslated ? "Show original" : "Translate",
          onSelect: () => translatePostText(post),
        },
        {
          icon: "copy",
          label: "Copy post text",
          onSelect: () => copyTextWithFallback(String(post.text || ""), "Post text copied"),
        },
      ];
      if (isOwnPost) {
        items.push({ separator: true });
        items.push({
          icon: "pin",
          label: isPinned ? "Unpin from your profile" : "Pin to your profile",
          onSelect: () => togglePinPost(post.id),
        });
        items.push({
          icon: "sliders",
          label: "Edit interaction settings",
          onSelect: () => openInteractionSettingsDialog(post.id),
        });
      }
      items.push({ separator: true });
      items.push({
        icon: "mute",
        label: isThreadMuted ? "Unmute thread" : "Mute thread",
        onSelect: () => {
          if (!requireSignedIn("Sign in to mute threads.")) return;
          toggleMuteThread(post.id);
        },
      });
      items.push({
        icon: "filter",
        label: "Mute words & tags",
        onSelect: () => {
          if (!requireSignedIn("Sign in to manage muted words.")) return;
          openMutedWordsDialog();
        },
      });
      if (isOwnPost && isValidNostrEventId(post.id)) {
        items.push({ separator: true });
        items.push({
          icon: "trash",
          label: "Delete post",
          danger: true,
          onSelect: () => openDeletePostDialog(post.id),
        });
      }
      openPostActionMenu(moreBtn, items);
    });
    actionsRow.appendChild(moreBtn);
    if (options.deferred) card.classList.add("feed-deferred");
    card.appendChild(actionsRow);

    if (activeGate && activeGate.reply_mode !== "anyone") {
      const gatePill = document.createElement("button");
      gatePill.type = "button";
      gatePill.className = "post-gate-status-pill";
      gatePill.textContent = gateEval.label;
      if (isOwnPost) {
        gatePill.addEventListener("click", () => openInteractionSettingsDialog(post.id));
      } else {
        gatePill.disabled = true;
      }
      card.appendChild(gatePill);
    }

    const replyArea = document.createElement("div");
    replyArea.hidden = !options.expandReplies;

    const replyList = document.createElement("div");
    replyList.className = "reply-list";
    for (const node of orderedReplies) {
      const r = node.reply;
      const item = document.createElement("div");
      item.className = "reply-thread-card" + (node.nested ? " reply-nested" : "");

      const railCol = document.createElement("div");
      railCol.className = "reply-rail-col";
      const rAv = document.createElement("span");
      rAv.className = "reply-mini-avatar";
      rAv.textContent = initialsOf(r.author || "N");
      railCol.appendChild(rAv);
      if (node.hasRailBelow) {
        const railLine = document.createElement("span");
        railLine.className = "reply-rail";
        railLine.setAttribute("aria-hidden", "true");
        railCol.appendChild(railLine);
      }

      const bodyCol = document.createElement("div");
      bodyCol.className = "reply-body-col";
      const meta = document.createElement("div");
      meta.className = "reply-meta";
      const strong = document.createElement("strong");
      strong.textContent = r.author || "Neighbor";
      const timeSpan = document.createElement("span");
      timeSpan.className = "micro-muted";
      timeSpan.textContent = r.createdAt ? formatRelativeTime(r.createdAt) : "";
      const childReplyBtn = document.createElement("button");
      childReplyBtn.type = "button";
      childReplyBtn.className = "btn-link-subtle reply-child-btn";
      childReplyBtn.textContent = "Reply";
      childReplyBtn.disabled = !gateEval.canReply && !gateEval.needsFollowProof;
      childReplyBtn.addEventListener("click", () => {
        if (!requireSignedIn("Sign in or create an account to reply.")) return;
        openReplyModal(post, r);
      });
      meta.append(strong, timeSpan, childReplyBtn);

      const body = document.createElement("p");
      body.className = "reply-body";
      body.textContent = String(r.text || "");
      bodyCol.append(meta, body);

      item.append(railCol, bodyCol);
      replyList.appendChild(item);
    }

    replyArea.appendChild(replyList);

    if (orderedReplies.length > 0 && !options.expandReplies) {
      const viewToggle = document.createElement("button");
      viewToggle.type = "button";
      viewToggle.className = "btn-link-subtle reply-view-toggle";
      viewToggle.textContent = `View ${orderedReplies.length} ${orderedReplies.length === 1 ? "reply" : "replies"}`;
      viewToggle.addEventListener("click", () => {
        replyArea.hidden = !replyArea.hidden;
        viewToggle.textContent = replyArea.hidden
          ? `View ${orderedReplies.length} ${orderedReplies.length === 1 ? "reply" : "replies"}`
          : "Hide replies";
      });
      card.appendChild(viewToggle);
    }

    replyToggle.addEventListener("click", () => {
      if (!requireSignedIn("Sign in or create an account to comment or reply.")) return;
      openReplyModal(post, null);
    });
    card.appendChild(replyArea);
    return card;
  }

  function renderSocialFeed() {
    const lang = prefs.lang || "en-IN";
    const listEl = $("social-feed-list");
    if (!listEl) return;
    listEl.textContent = "";

    const currentWard = getSelectedWardRecord();
    const areaPrefix = (currentWard.ward?.id || currentWard.id || "").split("-").slice(0, 3).join("-");
    const filtered = socialPosts.filter((p) => {
      const isOwn = Boolean(profile.pubkeyHex && p.pubkey === profile.pubkeyHex);
      const pidLow = String(p.id || "").toLowerCase();
      if (!isOwn && (mutedThreads.has(pidLow) || matchesMutedRule(p.text, mutedWords))) {
        return false;
      }
      const gate = postGates.get(pidLow)?.gate;
      if (!isOwn && (gate?.logged_in_only || p.loggedInOnly) && !isSignedIn()) {
        return false;
      }
      if (feedFilter === "following") return following.has(p.pubkey) || isOwn;
      if (feedFilter === "area") return !areaPrefix || (p.wardId && p.wardId.startsWith(areaPrefix)) || isOwn;
      return true;
    });

    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "horizon-card micro-muted";
      empty.textContent = t(lang, "emptyFeed");
      listEl.appendChild(empty);
      return;
    }

    filtered.slice(0, 50).forEach((post, idx) => {
      listEl.appendChild(buildSocialPostCard(post, { deferred: idx >= 4 }));
    });
  }

  const serverSearchCache = new Map(); // query -> { tookMs, results, totalIndexed }
  let serverSearchTimer = null;
  function triggerServerSearch(rawQ) {
    const q = String(rawQ || "").trim();
    if (!q || q.length < 2) return;
    if (serverSearchTimer) clearTimeout(serverSearchTimer);
    serverSearchTimer = setTimeout(async () => {
      try {
        const resp = await fetch(`/api/search?q=${encodeURIComponent(q)}&limit=30`, { cache: "no-store" });
        if (!resp.ok) return;
        const data = await resp.json();
        if (data && data.ok && Array.isArray(data.results)) {
          if (serverSearchCache.size >= 40) serverSearchCache.delete(serverSearchCache.keys().next().value);
          serverSearchCache.set(q.toLowerCase(), {
            tookMs: Number(data.took_ms) || 0,
            totalIndexed: Number(data.total_indexed) || 0,
            results: data.results,
          });
          if (activeSearch.trim().toLowerCase() === q.toLowerCase()) renderExploreFeed();
        }
      } catch {}
    }, 150);
  }

  function renderExploreFeed() {
    const lang = prefs.lang || "en-IN";
    const listEl = $("explore-feed-list");
    if (!listEl) return;
    listEl.textContent = "";
    const q = activeSearch.trim().toLowerCase();
    if (q.length >= 2 && !serverSearchCache.has(q)) triggerServerSearch(q);
    const localMatches = socialPosts.filter((p) => {
      const isOwn = Boolean(profile.pubkeyHex && p.pubkey === profile.pubkeyHex);
      const pidLow = String(p.id || "").toLowerCase();
      if (!isOwn && (mutedThreads.has(pidLow) || matchesMutedRule(p.text, mutedWords))) return false;
      const gate = postGates.get(pidLow)?.gate;
      if (!isOwn && (gate?.logged_in_only || p.loggedInOnly) && !isSignedIn()) return false;
      if (!q) return true;
      return (p.text + " " + p.authorName + " " + p.wardLabel).toLowerCase().includes(q);
    });
    const seen = new Set(localMatches.map((p) => p.id));
    const matched = [...localMatches];
    const cached = q ? serverSearchCache.get(q) : null;
    if (cached) {
      for (const r of cached.results) {
        if (!r || !/^[0-9a-f]{64}$/i.test(String(r.id || "")) || !/^[0-9a-f]{64}$/i.test(String(r.pubkey || ""))) continue;
        if (r.sig && !verifyNip01Event(r)) continue;
        const rIdLow = String(r.id).toLowerCase();
        const rOwn = Boolean(profile.pubkeyHex && String(r.pubkey).toLowerCase() === profile.pubkeyHex.toLowerCase());
        const rText = String(r.content || "").slice(0, 4000);
        if (!rOwn && (mutedThreads.has(rIdLow) || matchesMutedRule(rText, mutedWords))) continue;
        const rGate = postGates.get(rIdLow)?.gate;
        if (!rOwn && (rGate?.logged_in_only || r.logged_in_only) && !isSignedIn()) continue;
        if (seen.has(r.id)) continue;
        seen.add(r.id);
        matched.push({
          id: r.id,
          pubkey: r.pubkey || "",
          authorName: r.authorName || "Member",
          handle: "@" + String(r.pubkey || "anon").slice(0, 8),
          wardId: "",
          wardLabel: "",
          text: rText,
          createdAt: Number(r.created_at) || 0,
          likes: 0,
          reposts: 0,
        });
      }
      const meta = document.createElement("div");
      meta.className = "micro-muted";
      meta.textContent = `Global index: ${matched.length} result(s) across ${cached.totalIndexed} posts (${cached.tookMs} ms)`;
      listEl.appendChild(meta);
    }
    if (matched.length === 0) {
      const empty = document.createElement("div");
      empty.className = "horizon-card micro-muted";
      empty.textContent = t(lang, "emptyFeed");
      listEl.appendChild(empty);
      return;
    }
    matched.slice(0, 30).forEach((post, idx) => {
      listEl.appendChild(buildSocialPostCard(post, { deferred: idx >= 4 }));
    });
  }

  function renderCivicIssues() {
    const lang = prefs.lang || "en-IN";
    const listEl = $("civic-issues-list");
    if (!listEl) return;
    listEl.textContent = "";

    for (const issue of civicIssues.slice(0, 40)) {
      const card = document.createElement("article");
      card.className = "post-card";

      const head = document.createElement("div");
      head.className = "post-head";
      const authorRow = document.createElement("div");
      authorRow.className = "post-author-row";
      const av = document.createElement("div");
      av.className = "user-avatar-sm";
      av.textContent = initialsOf(issue.authorName);

      const meta = document.createElement("div");
      const nameEl = document.createElement("div");
      nameEl.className = "author-name";
      nameEl.textContent = issue.authorName;
      const subEl = document.createElement("div");
      subEl.className = "post-meta";
      subEl.textContent = [issue.wardLabel, formatRelativeTime(issue.createdAt)].filter(Boolean).join(" · ");
      meta.append(nameEl, subEl);
      authorRow.append(av, meta);

      const roleBadge = document.createElement("span");
      roleBadge.className = "badge-area";
      roleBadge.textContent = issue.role === "visitor" ? t(lang, "visitorBadge") : t(lang, "verifiedResident");
      head.append(authorRow, roleBadge);

      const badges = document.createElement("div");
      badges.className = "issue-badge-row";
      const catBadge = document.createElement("span");
      catBadge.className = "badge-soft";
      catBadge.textContent = getCategoryLabel(issue.category);
      badges.appendChild(catBadge);

      const titleEl = document.createElement("strong");
      titleEl.textContent = issue.title;
      const bodyEl = document.createElement("p");
      bodyEl.className = "post-body";
      bodyEl.textContent = issue.body;

      card.append(head, badges, titleEl, bodyEl);

      const cleanImg = sanitizeMediaDataUrl(issue.imageDataUrl, "image");
      if (cleanImg) {
        const trigger = document.createElement("button");
        trigger.type = "button";
        trigger.className = "post-media-trigger";
        trigger.setAttribute("aria-label", "Enlarge image: Issue photo");
        const img = document.createElement("img");
        img.className = "post-media-img";
        img.alt = "Issue photo";
        img.src = cleanImg;
        trigger.addEventListener("click", (e) => {
          e.stopPropagation();
          openMediaLightbox(cleanImg, issue.title || "Issue photo", trigger);
        });
        trigger.appendChild(img);
        card.appendChild(trigger);
      }

      const cleanAudio = sanitizeMediaDataUrl(issue.audioDataUrl, "audio");
      if (cleanAudio) {
        const audio = document.createElement("audio");
        audio.className = "post-audio";
        audio.controls = true;
        audio.src = cleanAudio;
        card.appendChild(audio);
      }

      const footer = document.createElement("div");
      footer.className = "post-footer-bar";

      const meTooBtn = document.createElement("button");
      meTooBtn.type = "button";
      meTooBtn.className = "btn-secondary-sm";
      meTooBtn.textContent = t(lang, "meTooBtn") + " · " + issue.meTooCount;
      meTooBtn.addEventListener("click", async () => {
        if (!requireSignedIn("Sign in or create an account to co-sign a civic issue.")) return;
        if (!likedIds.has("metoo:" + issue.id)) {
          likedIds.add("metoo:" + issue.id);
          issue.meTooCount += 1;
          saveJsonStorage("liked", Array.from(likedIds));
          renderCivicIssues();
          const ev = await signWithGuardianOrLocal(7, [["e", issue.id], ["civic-reaction", "support"]], "+");
          setBoundedMap(seenMeTooByActor, `${issue.id}:${profile.pubkeyHex}`, ev.id);
          await relay.publish(ev);
          showToast("Co-signed civic issue");
        }
      });

      const rtiBtn = document.createElement("button");
      rtiBtn.type = "button";
      rtiBtn.className = "btn-secondary-sm";
      rtiBtn.textContent = t(lang, "rtiBtn");
      rtiBtn.addEventListener("click", () => {
        const blob = buildPrintableRtiPdf({
          ...issue,
          categoryLabel: getCategoryLabel(issue.category),
        });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "civic-rti-" + String(issue.id).slice(0, 12) + ".pdf";
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      });

      const verifyBtn = document.createElement("button");
      verifyBtn.type = "button";
      verifyBtn.className = "btn-secondary-sm";
      verifyBtn.textContent = "Confirm Fixed";
      verifyBtn.addEventListener("click", async () => {
        if (!requireSignedIn("Sign in or create an account to confirm an issue is fixed.")) return;
        const ev = await signWithGuardianOrLocal(7, [["e", issue.id], ["vote", "confirm"]], "+");
        await relay.publish(ev);
        showToast("Confirmation recorded");
      });
      const vetoBtn = document.createElement("button");
      vetoBtn.type = "button";
      vetoBtn.className = "btn-secondary-sm";
      vetoBtn.textContent = "Flag Fake Fix";
      vetoBtn.addEventListener("click", async () => {
        if (!requireSignedIn("Sign in or create an account to flag an issue.")) return;
        const ev = await signWithGuardianOrLocal(7, [["e", issue.id], ["vote", "veto"]], "-");
        await relay.publish(ev);
        showToast("Fake-fix flag recorded");
      });
      const endorseBtn = document.createElement("button");
      endorseBtn.type = "button";
      endorseBtn.className = "btn-secondary-sm";
      endorseBtn.textContent = "Endorse";
      endorseBtn.addEventListener("click", async () => {
        if (!requireSignedIn("Sign in or create an account to endorse a civic fix.")) return;
        const ev = await signWithGuardianOrLocal(30882, [["d", issue.id], ["e", issue.id]], "Endorsed: " + issue.title);
        await relay.publish(ev);
        showToast("Public endorsement published");
      });
      footer.append(meTooBtn, rtiBtn, verifyBtn, vetoBtn, endorseBtn);
      card.appendChild(footer);
      listEl.appendChild(card);
    }
  }

  function checkDuplicateIssue() {
    const promptEl = $("dup-prompt");
    const summaryEl = $("dup-summary");
    const btnDup = $("btn-dup-metoo");
    if (!promptEl || !summaryEl || !btnDup) return;
    const titleWords = ($("issue-title")?.value || "").toLowerCase().split(/\s+/).filter((w) => w.length > 3);
    const cat = $("issue-category")?.value;
    const wardRec = getSelectedWardRecord();
    const wardId = wardRec.ward?.id || wardRec.id || "";
    const match = civicIssues.find(
      (i) =>
        (i.wardId === wardId || i.category === cat) &&
        titleWords.some((w) => (i.title + " " + i.body).toLowerCase().includes(w))
    );
    if (match && titleWords.length > 0) {
      summaryEl.textContent = "Similar report nearby: \"" + match.title + "\" (" + match.meTooCount + " co-signs)";
      btnDup.onclick = () => {
        if (!requireSignedIn("Sign in or create an account to co-sign a civic issue.")) return;
        if (!likedIds.has("metoo:" + match.id)) {
          likedIds.add("metoo:" + match.id);
          match.meTooCount += 1;
          saveJsonStorage("liked", Array.from(likedIds));
          renderCivicIssues();
          showToast("Added your +1 co-sign");
        }
        promptEl.hidden = true;
      };
      promptEl.hidden = false;
    } else {
      promptEl.hidden = true;
    }
  }

  function updatePollUi() {
    if ($("poll-count-1")) $("poll-count-1").textContent = String(pollVotes.opt1) + " votes";
    if ($("poll-count-2")) $("poll-count-2").textContent = String(pollVotes.opt2) + " votes";
    if ($("wallet-sats")) $("wallet-sats").textContent = String(creditsBalance) + " pts";
    if ($("polls-score-value")) {
      let liveScore = Math.max(0, Math.min(100, 100 - civicIssues.length * 2));
      if (engine) {
        try {
          const validRecords = civicIssues.map((i) => i.rawRecord).filter(Boolean);
          const wardId = validRecords[0]?.ward_id || "IN-KA-BLR-W148";
          const res = engineCall({
            op: "compute_ward_chi",
            ward_id: wardId,
            records: validRecords,
            population_factor: 1.0,
            now_utc: nowSec(),
          });
          if (res?.scorecard?.chi && typeof res.scorecard.chi.chi_score === "number") {
            liveScore = Math.round(res.scorecard.chi.chi_score);
          }
        } catch {}
      }
      $("polls-score-value").textContent = String(liveScore) + " / 100";
    }
  }

  function applyLanguage(langCode) {
    const meta = getLangMeta(langCode);
    prefs.lang = meta.code;
    saveJsonStorage("prefs", prefs);
    document.documentElement.lang = meta.code;
    document.documentElement.dir = meta.dir;
    if (meta.code !== "en-IN") {
      ensureLanguagePack(meta.code).then(() => {
        if (prefs.lang === meta.code) applyLanguageStrings(meta);
      });
    }
    applyLanguageStrings(meta);
  }

  function applyLanguageStrings(meta) {

    if ($("brand-title")) $("brand-title").textContent = t(meta.code, "appTitle");
    if ($("nav-feed")) $("nav-feed").textContent = t(meta.code, "navFeed");
    if ($("nav-explore")) $("nav-explore").textContent = t(meta.code, "navExplore");
    if ($("nav-apps")) $("nav-apps").textContent = t(meta.code, "navApps");
    // Keep toggle row ON/OFF state pills intact inside #header-menu-popover
    applyThemeAndSenior();
    if ($("https-banner-text")) $("https-banner-text").textContent = t(meta.code, "httpsTip");
    if ($("https-open-btn")) $("https-open-btn").textContent = t(meta.code, "openHttps");

    if ($("stories-heading")) $("stories-heading").textContent = t(meta.code, "storiesHeading");
    if ($("add-story-label")) $("add-story-label").textContent = t(meta.code, "addStory");
    if ($("social-text")) $("social-text").placeholder = t(meta.code, "whatsHappening");
    setButtonIconAndLabel($("btn-social-camera"), "camera", t(meta.code, "btnCamera"));
    setButtonIconAndLabel($("btn-social-photo"), "photo", t(meta.code, "btnPhoto"));
    setButtonIconAndLabel(
      $("btn-social-voice"),
      "mic",
      recordingCtx === "social" ? t(meta.code, "btnStopVoice") : t(meta.code, "btnVoice")
    );
    if ($("btn-social-submit")) $("btn-social-submit").textContent = t(meta.code, "btnPost");

    if ($("subtab-foryou")) $("subtab-foryou").textContent = t(meta.code, "forYouTab");
    if ($("subtab-following")) $("subtab-following").textContent = t(meta.code, "tabFollowing");
    if ($("subtab-nearby")) $("subtab-nearby").textContent = t(meta.code, "nearbyTab");

    if ($("feed-search")) $("feed-search").placeholder = t(meta.code, "searchPlaceholder");
    if ($("trending-heading")) $("trending-heading").textContent = t(meta.code, "trendingHeading");
    if ($("explore-area-label")) $("explore-area-label").textContent = t(meta.code, "areaHealth");

    if ($("app-civic-name")) $("app-civic-name").textContent = t(meta.code, "civicAppName");
    if ($("app-civic-sub")) $("app-civic-sub").textContent = t(meta.code, "civicAppSub");
    if ($("app-polls-name")) $("app-polls-name").textContent = t(meta.code, "pollsAppName");
    if ($("app-polls-sub")) $("app-polls-sub").textContent = t(meta.code, "pollsAppSub");
    if ($("app-bazaar-name")) $("app-bazaar-name").textContent = t(meta.code, "bazaarAppName");
    if ($("app-bazaar-sub")) $("app-bazaar-sub").textContent = t(meta.code, "bazaarAppSub");
    if ($("app-featurephone-name")) $("app-featurephone-name").textContent = t(meta.code, "featurePhoneAppName");
    if ($("app-featurephone-sub")) $("app-featurephone-sub").textContent = t(meta.code, "featurePhoneAppSub");
    if ($("wallet-label")) $("wallet-label").textContent = t(meta.code, "creditsLabel");

    setButtonIconAndLabel($("btn-civic-back"), "back", t(meta.code, "backToFeed"));
    setButtonIconAndLabel($("btn-polls-back"), "back", t(meta.code, "backToFeed"));
    setButtonIconAndLabel($("btn-bazaar-back"), "back", t(meta.code, "backToFeed"));
    if ($("civic-app-heading")) $("civic-app-heading").textContent = t(meta.code, "civicAppName");
    if ($("role-resident-btn")) $("role-resident-btn").textContent = t(meta.code, "roleResident");
    if ($("role-visitor-btn")) $("role-visitor-btn").textContent = t(meta.code, "roleVisitor");
    if ($("lbl-state")) $("lbl-state").textContent = t(meta.code, "stateLabel");
    if ($("lbl-city")) $("lbl-city").textContent = t(meta.code, "cityLabel");
    if ($("lbl-ward")) $("lbl-ward").textContent = t(meta.code, "wardLabel");
    if ($("loc-custom-ward")) $("loc-custom-ward").placeholder = t(meta.code, "customAreaPlaceholder");
    if ($("lbl-category")) $("lbl-category").textContent = t(meta.code, "catLabel");
    if ($("opt-sewage")) $("opt-sewage").textContent = t(meta.code, "catSewage");
    if ($("opt-road")) $("opt-road").textContent = t(meta.code, "catRoad");
    if ($("opt-garbage")) $("opt-garbage").textContent = t(meta.code, "catGarbage");
    if ($("opt-light")) $("opt-light").textContent = t(meta.code, "catLight");
    if ($("opt-safety")) $("opt-safety").textContent = t(meta.code, "catSafety");
    if ($("issue-title")) $("issue-title").placeholder = t(meta.code, "titlePlaceholder");
    if ($("issue-description")) $("issue-description").placeholder = t(meta.code, "issuePlaceholder");
    setButtonIconAndLabel($("btn-civic-camera"), "camera", t(meta.code, "btnCamera"));
    setButtonIconAndLabel($("btn-civic-photo"), "photo", t(meta.code, "btnPhoto"));
    setButtonIconAndLabel(
      $("btn-civic-voice"),
      "mic",
      recordingCtx === "civic" ? t(meta.code, "btnStopVoice") : t(meta.code, "btnVoice")
    );
    if ($("btn-civic-submit")) $("btn-civic-submit").textContent = t(meta.code, "btnSubmitIssue");
    if ($("civic-photo-note")) $("civic-photo-note").textContent = t(meta.code, "autoPhotoNote");

    if ($("poll-heading")) $("poll-heading").textContent = t(meta.code, "pollsAppName");
    if ($("poll-question")) $("poll-question").textContent = t(meta.code, "pollQuestion");
    if ($("poll-opt-1-label")) $("poll-opt-1-label").textContent = t(meta.code, "pollOpt1");
    if ($("poll-opt-2-label")) $("poll-opt-2-label").textContent = t(meta.code, "pollOpt2");
    if ($("area-health-label")) $("area-health-label").textContent = t(meta.code, "areaHealth");
    if ($("sponsor-heading")) $("sponsor-heading").textContent = t(meta.code, "bazaarAppName");
    if ($("btn-sponsor-cta")) $("btn-sponsor-cta").textContent = t(meta.code, "sponsorCta");

    const setDockLabel = (id, text) => {
      const el = $(id);
      if (!el) return;
      const span = el.querySelector("span");
      if (span) span.textContent = text;
      else el.textContent = text;
    };
    setDockLabel("dock-feed", t(meta.code, "navFeed"));
    setDockLabel("dock-explore", t(meta.code, "navExplore"));
    setDockLabel("dock-civic", t(meta.code, "civicAppName"));
    setDockLabel("dock-apps", t(meta.code, "navApps"));

    if ($("camera-title")) $("camera-title").textContent = t(meta.code, "captureTitle");
    if ($("btn-capture-shot")) $("btn-capture-shot").textContent = t(meta.code, "captureShot");
    if ($("btn-flip-cam")) $("btn-flip-cam").textContent = t(meta.code, "flipCam");
    if ($("btn-close-cam")) $("btn-close-cam").textContent = t(meta.code, "cancelBtn");
    if ($("profile-heading")) $("profile-heading").textContent = t(meta.code, "profileHeading");
    if ($("lbl-display-name")) $("lbl-display-name").textContent = t(meta.code, "displayNameLabel");
    if ($("lbl-handle")) $("lbl-handle").textContent = t(meta.code, "handleLabel");
    if ($("btn-save-profile")) $("btn-save-profile").textContent = t(meta.code, "saveProfileBtn");
    if ($("safety-pin-note")) $("safety-pin-note").textContent = t(meta.code, "safetyPinNote");
    if ($("lbl-primary-pin")) $("lbl-primary-pin").textContent = t(meta.code, "primaryPinLabel");
    if ($("lbl-duress-pin")) $("lbl-duress-pin").textContent = t(meta.code, "emergencyPinLabel");
    if ($("btn-save-pins")) $("btn-save-pins").textContent = t(meta.code, "savePinsBtn");
    if ($("btn-unlock-pin")) $("btn-unlock-pin").textContent = t(meta.code, "unlockBtn");

    if ($("app-node-name")) $("app-node-name").textContent = t(meta.code, "nodeAppName");
    if ($("app-node-sub")) $("app-node-sub").textContent = t(meta.code, "nodeAppSub");
    if ($("node-app-heading")) $("node-app-heading").textContent = t(meta.code, "nodeAppName");
    if ($("btn-run-diagnostics")) $("btn-run-diagnostics").textContent = t(meta.code, "runEngineCheck");
    if ($("lbl-node-battery")) $("lbl-node-battery").textContent = t(meta.code, "nodeBatteryLabel");
    if ($("lbl-node-storage")) $("lbl-node-storage").textContent = t(meta.code, "nodeStorageLabel");
    if ($("lbl-node-temp")) $("lbl-node-temp").textContent = t(meta.code, "nodeTempLabel");
    if ($("lbl-node-offline")) $("lbl-node-offline").textContent = t(meta.code, "nodeOfflineSim");
    if ($("btn-test-marmot")) $("btn-test-marmot").textContent = t(meta.code, "nodePrivateRoomBtn");
    if ($("btn-test-audit")) $("btn-test-audit").textContent = t(meta.code, "nodeFairnessBtn");
    if ($("btn-apply-governor")) $("btn-apply-governor").textContent = t(meta.code, "nodeApply");
    setButtonIconAndLabel($("btn-node-back"), "back", t(meta.code, "backToFeed"));
    setButtonIconAndLabel($("btn-chat-back"), "back", t(meta.code, "backToFeed"));
    if ($("app-chat-name")) $("app-chat-name").textContent = t(meta.code, "chatAppName");
    if ($("app-chat-sub")) $("app-chat-sub").textContent = t(meta.code, "chatAppSub");
    if ($("chat-app-heading")) $("chat-app-heading").textContent = t(meta.code, "chatAppName");
    if ($("dock-chat")) {
      const sp = $("dock-chat").querySelector("span");
      if (sp) sp.textContent = t(meta.code, "chatAppName");
      else $("dock-chat").textContent = t(meta.code, "chatAppName");
    }
    if ($("chat-encrypted-hint")) $("chat-encrypted-hint").textContent = t(meta.code, "chatEncryptedHint");
    if ($("chat-my-code-label")) $("chat-my-code-label").textContent = t(meta.code, "chatMyInviteCode");
    if ($("btn-copy-invite")) $("btn-copy-invite").textContent = t(meta.code, "chatCopyCode");
    if ($("chat-online-label")) $("chat-online-label").textContent = t(meta.code, "chatOnlinePeople");
    if ($("chat-room-name")) $("chat-room-name").placeholder = t(meta.code, "chatRoomPlaceholder");
    if ($("btn-create-chat-room")) $("btn-create-chat-room").textContent = t(meta.code, "chatCreateRoom");
    if ($("chat-invite-input")) $("chat-invite-input").placeholder = t(meta.code, "chatPasteInvite");
    if ($("btn-invite-member")) $("btn-invite-member").textContent = t(meta.code, "chatInviteBtn");
    if ($("chat-msg-input")) $("chat-msg-input").placeholder = t(meta.code, "chatMsgPlaceholder");
    if ($("btn-chat-send")) $("btn-chat-send").textContent = t(meta.code, "chatSendBtn");
    if ($("p2p-heading")) $("p2p-heading").textContent = t(meta.code, "p2pHeading");
    if ($("p2p-my-code-label")) $("p2p-my-code-label").textContent = t(meta.code, "p2pMyCode");
    if ($("p2p-peer-input")) $("p2p-peer-input").placeholder = t(meta.code, "p2pPeerPlaceholder");
    if ($("btn-p2p-connect")) $("btn-p2p-connect").textContent = t(meta.code, "p2pConnectBtn");
    if ($("btn-p2p-share-posts")) $("btn-p2p-share-posts").textContent = t(meta.code, "p2pSharePostsBtn");
    if ($("btn-p2p-loopback")) $("btn-p2p-loopback").textContent = t(meta.code, "p2pLoopbackBtn");
    if ($("btn-enable-passkey")) $("btn-enable-passkey").textContent = t(meta.code, "passkeyEnableBtn");
    if ($("btn-unlock-passkey")) $("btn-unlock-passkey").textContent = t(meta.code, "passkeyUnlockBtn");
    updateGuardianBadge();
    renderChatPeers();
    renderChatRooms();
    renderChatMessages();
    setEngineBadge();

    updateAttachmentRow("social");
    updateAttachmentRow("civic");
    renderSocialFeed();
    renderExploreFeed();
    renderCivicIssues();
    updatePollUi();
  }

  async function processPhotoSelection(ctx, file) {
    if (!file) return;
    try {
      const res = await transcodeAndScrubTo40KbWebp(file);
      draftMedia[ctx].imageDataUrl = res.dataUrl;
      draftMedia[ctx].imageSha = res.sha256Hex;
      draftMedia[ctx].webpBase64 = res.webpBase64;
      draftMedia[ctx].rgbPreviewBase64 = res.rgbPreviewBase64;
      updateAttachmentRow(ctx);
      showToast(t(prefs.lang || "en-IN", "photoReady"));
    } catch {
      showToast("Unable to process image");
    }
  }

  async function stopCameraStream() {
    if (cameraStream) {
      for (const track of cameraStream.getTracks()) track.stop();
      cameraStream = null;
    }
    const video = $("camera-video");
    if (video) video.srcObject = null;
  }

  async function openCamera(ctx) {
    activeCameraCtx = ctx;
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      $(ctx + "-photo-input")?.click();
      return;
    }
    await stopCameraStream();
    try {
      cameraStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode }, audio: false });
      const video = $("camera-video");
      if (video) video.srcObject = cameraStream;
      $("camera-dialog")?.showModal();
    } catch {
      $(ctx + "-photo-input")?.click();
    }
  }

  function stopVoiceCapture() {
    clearTimeout(recordingStopTimer);
    if (activeSpeech) {
      try { activeSpeech.stop(); } catch {}
      activeSpeech = null;
    }
    if (activeRecorder && activeRecorder.state === "recording") {
      try { activeRecorder.stop(); } catch {}
    }
    recordingCtx = "";
    applyLanguage(prefs.lang || "en-IN");
  }

  async function toggleVoiceCapture(ctx) {
    if (recordingCtx === ctx) {
      stopVoiceCapture();
      return;
    }
    if (recordingCtx) stopVoiceCapture();
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof MediaRecorder === "undefined") {
      showToast("Open a secure HTTPS page to record voice");
      return;
    }

    let stream = null;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const chunks = [];
      const preferredMime = ["audio/ogg;codecs=opus", "audio/webm;codecs=opus"]
        .find((m) => typeof MediaRecorder.isTypeSupported === "function" && MediaRecorder.isTypeSupported(m)) || "";
      try {
        activeRecorder = preferredMime
          ? new MediaRecorder(stream, { mimeType: preferredMime, audioBitsPerSecond: 16000 })
          : new MediaRecorder(stream, { audioBitsPerSecond: 16000 });
      } catch {
        // Fallback if browser rejects audioBitsPerSecond option
        activeRecorder = preferredMime ? new MediaRecorder(stream, { mimeType: preferredMime }) : new MediaRecorder(stream);
      }
      recordingCtx = ctx;
      recordingStartedMs = Date.now();
      draftMedia[ctx].transcript = "";
      applyLanguage(prefs.lang || "en-IN");

      const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
      if (SpeechRec) {
        try {
          activeSpeech = new SpeechRec();
          activeSpeech.lang = prefs.lang || "en-IN";
          activeSpeech.interimResults = false;
          activeSpeech.onresult = (ev) => {
            const transcript = Array.from(ev.results || []).map((r) => r[0]?.transcript || "").join(" ").trim();
            if (!transcript) return;
            draftMedia[ctx].transcript = transcript.slice(0, 1000);
            const targetInput = ctx === "social" ? $("social-text") : $("issue-description");
            if (targetInput) {
              targetInput.value = (targetInput.value ? targetInput.value + " " : "") + transcript;
            }
          };
          activeSpeech.start();
        } catch {}
      }

      activeRecorder.addEventListener("dataavailable", (e) => {
        if (e.data && e.data.size > 0) chunks.push(e.data);
      });

      activeRecorder.addEventListener("stop", async () => {
        for (const tr of stream.getTracks()) tr.stop();
        const blob = new Blob(chunks, { type: activeRecorder.mimeType || "audio/webm" });
        const arr = new Uint8Array(await blob.arrayBuffer());
        const b64 = bytesToBase64(arr);
        if (b64.length <= MAX_VOICE_B64_CHARS) {
          draftMedia[ctx].audioDataUrl = "data:" + blob.type + ";base64," + b64;
          draftMedia[ctx].audioB64 = b64;
          draftMedia[ctx].audioMime = String(blob.type || "audio/webm").split(";")[0];
          draftMedia[ctx].audioMs = Math.max(500, Math.min(15000, Date.now() - recordingStartedMs));
          updateAttachmentRow(ctx);
          showToast(t(prefs.lang || "en-IN", "voiceReady"));
        } else {
          showToast("Voice note recorded");
        }
        recordingCtx = "";
        applyLanguage(prefs.lang || "en-IN");
      });

      activeRecorder.start();
      recordingStopTimer = setTimeout(() => stopVoiceCapture(), 15000);
    } catch {
      if (stream) {
        for (const tr of stream.getTracks()) {
          try { tr.stop(); } catch {}
        }
      }
      activeRecorder = null;
      recordingCtx = "";
      showToast("Microphone permission unavailable");
    }
  }

  let renderRafId = null;
  let dirtySocial = false;
  let dirtyExplore = false;
  let dirtyFocused = false;
  function scheduleRender({ social = false, explore = false, focused = false } = {}) {
    if (social) dirtySocial = true;
    if (explore) dirtyExplore = true;
    if (focused) dirtyFocused = true;
    if (renderRafId !== null) return;
    const run = () => {
      renderRafId = null;
      const doSocial = dirtySocial;
      const doExplore = dirtyExplore;
      const doFocused = dirtyFocused;
      dirtySocial = false;
      dirtyExplore = false;
      dirtyFocused = false;
      if (doFocused) renderFocusedPost();
      if (doSocial) renderSocialFeed();
      if (doExplore) renderExploreFeed();
    };
    if (typeof requestAnimationFrame === "function") {
      renderRafId = requestAnimationFrame(run);
    } else {
      renderRafId = setTimeout(run, 16);
    }
  }

  function bufferPendingPostAction(targetId, ev) {
    if (!isValidNostrEventId(targetId)) return;
    let list = pendingPostActions.get(targetId);
    if (!list) {
      if (pendingPostActions.size >= MAX_PENDING_POST_KEYS) {
        const oldest = pendingPostActions.keys().next().value;
        if (oldest !== undefined) pendingPostActions.delete(oldest);
      }
      list = [];
      pendingPostActions.set(targetId, list);
    }
    if (list.length < MAX_PENDING_EVENTS_PER_POST) {
      list.push(ev);
    }
  }

  function applySocialActionEvent(ev, skipRender = false) {
    const delKey = `${ev.id}:${ev.pubkey}`;
    if (pendingDeletions.has(delKey)) {
      pendingDeletions.delete(delKey);
      return false;
    }
    if (ev.kind === 7) {
      const targetId = parseTagValue(ev.tags, "e");
      const code = parseCivicReactionFromEvent(ev);
      if (!code) return false; // Fail closed on unknown/rage/oversized reactions
      let changed = false;
      const post = socialPosts.find((p) => p.id === targetId);
      if (post) {
        const actorKey = `${targetId}:${ev.pubkey}:${code}`;
        if (!seenReactionByActor.has(actorKey)) {
          setBoundedMap(seenReactionByActor, actorKey, ev.id);
          setBoundedMap(reactionEventMeta, ev.id, { type: "reaction", postId: targetId, pubkey: ev.pubkey, code });
          const counts = ensurePostReactionCounts(post);
          counts[code] = (Number(counts[code]) || 0) + 1;
          if (code === "support") post.likes = counts.support;
          changed = true;
          if (!skipRender) {
            scheduleRender({
              focused: targetId === activeDeepLinkPostId,
              social: true,
              explore: true,
            });
          }
        }
        return changed;
      }
      const iss = civicIssues.find((i) => i.id === targetId);
      if (iss) {
        if (code === "support") {
          const meTooKey = `${targetId}:${ev.pubkey}`;
          if (!seenMeTooByActor.has(meTooKey)) {
            setBoundedMap(seenMeTooByActor, meTooKey, ev.id);
            iss.meTooCount += 1;
            if (!skipRender) renderCivicIssues();
          }
        }
        return false;
      }
      if (targetId) {
        bufferPendingPostAction(targetId, ev);
      }
      return false;
    }

    if (ev.kind === 6) {
      const targetId = parseTagValue(ev.tags, "e");
      const post = socialPosts.find((p) => p.id === targetId);
      if (post) {
        const actorKey = `${targetId}:${ev.pubkey}`;
        if (!seenRepostByActor.has(actorKey)) {
          setBoundedMap(seenRepostByActor, actorKey, ev.id);
          setBoundedMap(reactionEventMeta, ev.id, { type: "repost", postId: targetId, pubkey: ev.pubkey });
          post.reposts = (Number(post.reposts) || 0) + 1;
          if (!skipRender) {
            scheduleRender({
              focused: targetId === activeDeepLinkPostId,
              social: true,
              explore: true,
            });
          }
          return true;
        }
      } else if (targetId) {
        bufferPendingPostAction(targetId, ev);
      }
    }
    return false;
  }

  function ingestNostrEvent(ev) {
    if (!ev || !ev.id || !rememberSeenUiEvent(ev.id)) return;

    if (ev.kind === 0) {
      try {
        const incomingTs = Number(ev.created_at) || 0;
        const existing = authorProfiles.get(ev.pubkey);
        if (existing && (existing.createdAt || 0) > incomingTs) return;
        const meta = JSON.parse(ev.content || "{}");
        const entry = {
          name: String(meta.display_name || meta.name || "Member").slice(0, 40),
          handle: String(meta.handle || "@" + ev.pubkey.slice(0, 8)),
          createdAt: incomingTs,
        };
        setBoundedAuthorProfile(ev.pubkey, entry);
        let updated = false;
        for (const p of socialPosts) {
          if (p.pubkey === ev.pubkey) {
            p.authorName = entry.name;
            p.handle = entry.handle;
            updated = true;
          }
        }
        if (updated) {
          scheduleRender({ focused: true, social: true, explore: true });
        }
        if (activeView === "profile") renderProfileView();
      } catch {}
      return;
    }

    if (ev.kind === 1) {
      if (duressWiped || ($("app-shell") && $("app-shell").hidden)) return;
      const evDelKey = `${ev.id}:${ev.pubkey}`;
      if (pendingDeletions.has(evDelKey)) {
        pendingDeletions.delete(evDelKey);
        return;
      }
      const { rootId, parentId } = parseNip10ThreadRefs(ev.tags);
      if (rootId && ev.id !== activeDeepLinkPostId) {
        if (duressWiped) return;
        const evIdLow = String(ev.id || "").toLowerCase();
        if (rootId === evIdLow || parentId === evIdLow) return;
        const bucket = ensureReplyRootBucket(rootId);
        if (bucket.some((r) => r.id && r.id.toLowerCase() === evIdLow)) return;
        const rAuthor = authorProfiles.get(ev.pubkey)?.name || parseTagValue(ev.tags, "author") || "Neighbor " + ev.pubkey.slice(0, 5);
        bucket.push({
          id: evIdLow,
          pubkey: ev.pubkey,
          author: rAuthor,
          text: String(ev.content || "").slice(0, MAX_REPLY_CHARS),
          createdAt: Number(ev.created_at) || 0,
          parentId: parentId || rootId,
        });
        replyStore[rootId] = sortRepliesAscending(bucket).slice(0, MAX_REPLIES_PER_THREAD);
        saveJsonStorage("replies", replyStore);
        if (rootId === activeDeepLinkPostId) scheduleRender({ focused: true, social: true });
        else scheduleRender({ social: true });
        return;
      }
      if (socialPosts.some((p) => p.id === ev.id)) return;
      const known = authorProfiles.get(ev.pubkey);
      const rawWardTag = parseTagValue(ev.tags, "ward") || "";
      const locMeta = rawWardTag ? findLocationByWardId(rawWardTag) : null;
      const imageDataUrl = sanitizeMediaDataUrl(parseTagValue(ev.tags, "image"), "image");
      const audioDataUrl = sanitizeMediaDataUrl(parseTagValue(ev.tags, "audio"), "audio");
      const mediaAttachments = parseImetaTags(ev.tags, { origin: location.origin });
      const quarantinedMedia = (Array.isArray(ev.tags) ? ev.tags : [])
        .filter((tg) => Array.isArray(tg) && tg[0] === "quarantined-media" && typeof tg[1] === "string" && /^[0-9a-f]{64}$/.test(tg[1]))
        .slice(0, 4)
        .map((tg) => ({
          sha256: tg[1],
          mimeType: String(tg[2] || ""),
          filename: sanitizeAttachmentFilename(tg[3] || "attachment"),
        }));
      const mentionedPubkeys = (Array.isArray(ev.tags) ? ev.tags : [])
        .filter((tg) => Array.isArray(tg) && tg[0] === "p" && tg[3] !== "quote" && isValidNostrEventId(tg[1]))
        .map((tg) => String(tg[1]).toLowerCase())
        .slice(0, 64);
      const quotedPostId = extractQuotedPostId(ev.tags);
      const loggedInOnly = (Array.isArray(ev.tags) ? ev.tags : []).some(
        (tg) => Array.isArray(tg) && tg[0] === "sion-visibility" && tg[1] === "logged_in"
      );
      const post = {
        id: ev.id,
        pubkey: ev.pubkey,
        authorName: known?.name || parseTagValue(ev.tags, "author") || "Neighbor " + ev.pubkey.slice(0, 5),
        handle: known?.handle || "@" + ev.pubkey.slice(0, 8),
        wardId: rawWardTag,
        wardLabel: locMeta ? locMeta.label : "",
        text: String(ev.content || "").slice(0, 4000),
        createdAt: ev.created_at || Math.floor(Date.now() / 1000),
        likes: 0,
        reposts: 0,
        imageDataUrl,
        quarantinedMedia,
        audioDataUrl,
        mediaAttachments,
        mentionedPubkeys,
        quotedPostId,
        loggedInOnly,
        isAiGenerated: (ev.tags || []).some((tg) => tg[0] === "sgi" && tg[1] === "ai-generated"),
      };
      socialPosts.unshift(post);
      if (socialPosts.length > 500) socialPosts.length = 500;
      if (duressWiped) return;
      const postKey = `${ev.id.toLowerCase()}:${ev.pubkey.toLowerCase()}`;
      if (pendingPostGates.has(postKey)) {
        const pg = pendingPostGates.get(postKey);
        const curG = postGates.get(ev.id.toLowerCase());
        if (!curG || pg.updatedAt > curG.updatedAt) {
          postGates.set(ev.id.toLowerCase(), pg);
          persistPostGates();
        }
        for (const k of Array.from(pendingPostGates.keys())) {
          if (k.startsWith(ev.id.toLowerCase() + ":")) pendingPostGates.delete(k);
        }
      }
      if (pendingPostActions.has(ev.id)) {
        const queued = pendingPostActions.get(ev.id);
        pendingPostActions.delete(ev.id);
        for (const qEv of queued) {
          applySocialActionEvent(qEv, true);
        }
      }
      if (!known && isValidNostrEventId(ev.pubkey) && ev.id === activeDeepLinkPostId) {
        relay.requestAuthorProfile(ev.pubkey);
      }
      if (imageDataUrl || audioDataUrl) {
        stories.unshift({
          id: "story-" + ev.id,
          name: post.authorName.split(" ")[0],
          city: locMeta ? locMeta.label : "",
          time: "Just now",
          text: post.text || "Voice / Photo update",
          imageDataUrl,
        quarantinedMedia,
          audioDataUrl,
        });
        if (stories.length > 100) stories.length = 100;
        renderStories();
      }
      scheduleRender({
        focused: ev.id === activeDeepLinkPostId,
        social: true,
        explore: true,
      });
      if (activeView === "profile") renderProfileView();
      return;
    }

    if (ev.kind === 30405) {
      try {
        const ad = JSON.parse(ev.content || "{}");
        const nowSec = Math.floor(Date.now() / 1000);
        const expSec = Number(ad.expires_at_utc || parseTagValue(ev.tags, "exp") || 0);
        if (expSec > 0 && expSec < nowSec) return;
        const reg = String(ad.region || parseTagValue(ev.tags, "region") || "IN").trim().toUpperCase();
        const geoPrefixes = Array.isArray(ad.target_geohash_prefixes)
          ? ad.target_geohash_prefixes.map((g) => String(g || "").trim().toLowerCase())
          : [];
        const inGeos = ["t4","t5","t6","t7","t9","td","te","tf","tg","ts","tt","tu","tv","tw","tx","w4","w5","wh"];
        const hasInGeo = geoPrefixes.some((g) => inGeos.some((p) => g.startsWith(p)))
          || (ev.tags || []).some((tg) => tg[0] === "g" && inGeos.some((p) => String(tg[1] || "").trim().toLowerCase().startsWith(p)));
        const isIn = ["IN", "IND", "INDIA", "356"].includes(reg) || reg.startsWith("IN-") || hasInGeo;
        const hasMintTag = (ev.tags || []).some((tg) => (tg[0] === "mint" || tg[0] === "cashu_mint_url") && String(tg[1] || "").trim());
        const rail = String(ad.settlement_rail || "").trim().toUpperCase();
        const cur = String(ad.currency_unit || "").trim().toUpperCase();
        if (isIn && (ad.cashu_mint_url || hasMintTag || rail === "CASHU" || cur === "SAT")) return;
        const cid = String(ad.campaign_id || parseTagValue(ev.tags, "d") || ev.id).slice(0, 64);
        if (!liveBazaarAds.some((x) => x.campaignId === cid)) {
          liveBazaarAds.unshift({
            campaignId: cid,
            advertiserName: String(ad.advertiser_name || "Local Shop").slice(0, 60),
            headline: String(ad.headline || "Sponsored Notice").slice(0, 90),
            bodyCopy: String(ad.body_copy || "").slice(0, 180),
          });
          if (liveBazaarAds.length > 50) liveBazaarAds.length = 50;
          if (activeView === "bazaar") renderBazaarAds();
        }
      } catch {}
      return;
    }

    if (ev.kind === 30880) {
      let title = parseTagValue(ev.tags, "title") || "Neighborhood Issue";
      let body = String(ev.content || "");
      let category = parseTagValue(ev.tags, "cat") || "safety";
      const role = parseTagValue(ev.tags, "role") || "resident";
      const wardId = parseTagValue(ev.tags, "ward") || "IN-KA-BLR-W148";
      const locMeta = findLocationByWardId(wardId);
      let parsedRecord = null;
      try {
        const parsed = JSON.parse(ev.content || "{}");
        if (parsed.issue_id && parsed.ward_id && parsed.statutory_rule_id) parsedRecord = parsed;
        if (parsed.title) title = String(parsed.title);
        if (parsed.summary) body = String(parsed.summary);
        if (parsed.statutory_rule_id) category = String(parsed.statutory_rule_id);
      } catch {}
      if (duressWiped || ($("app-shell") && $("app-shell").hidden)) return;
      if (civicIssues.length >= 300) civicIssues.length = 299;
      civicIssues.unshift({
        id: ev.id,
        pubkey: ev.pubkey,
        authorName: parseTagValue(ev.tags, "author") || "Member " + ev.pubkey.slice(0, 5),
        handle: "@" + ev.pubkey.slice(0, 8),
        wardId,
        wardLabel: locMeta.label,
        category,
        role,
        title,
        body,
        rawRecord: parsedRecord,
        createdAt: ev.created_at || Math.floor(Date.now() / 1000),
        meTooCount: 1,
        imageDataUrl: sanitizeMediaDataUrl(parseTagValue(ev.tags, "image"), "image"),
        audioDataUrl: sanitizeMediaDataUrl(parseTagValue(ev.tags, "audio"), "audio"),
      });
      renderCivicIssues();
      return;
    }

    if (ev.kind === 7 || ev.kind === 6) {
      if (duressWiped || ($("app-shell") && $("app-shell").hidden)) return;
      applySocialActionEvent(ev);
      return;
    }

    if (ev.kind === 5) {
      if (duressWiped || ($("app-shell") && $("app-shell").hidden)) return;
      // Honor author-matching NIP-09 Undo for social posts, replies, reactions & reposts (never accountability issues!)
      const delIds = (ev.tags || []).filter((tg) => tg[0] === "e" && tg[1]).map((tg) => tg[1]);
      for (const tg of ev.tags || []) {
        if (tg[0] === "a" && typeof tg[1] === "string" && tg[1].startsWith("33892:")) {
          const parts = tg[1].split(":");
          const owner = String(parts[1] || "").toLowerCase();
          const target = String(parts[2] || "").toLowerCase();
          if (owner === ev.pubkey.toLowerCase() && isValidNostrEventId(target)) {
            if (owner === profile.pubkeyHex?.toLowerCase()) {
              myScopedFollowAttestations.delete(target);
              saveJsonStorage("scoped_follow_attestations", Array.from(myScopedFollowAttestations));
            } else if (target === profile.pubkeyHex?.toLowerCase()) {
              publicFollowersOfMe.delete(owner);
            }
          }
        }
      }
      let changed = false;
      let repliesChanged = false;
      for (const delId of delIds) {
        const delLow = String(delId).toLowerCase();
        const postIdx = socialPosts.findIndex((p) => p.id === delId && p.pubkey === ev.pubkey);
        if (postIdx !== -1) {
          socialPosts.splice(postIdx, 1);
          if (bookmarkedIds.delete(delLow)) saveJsonStorage("bookmarks", Array.from(bookmarkedIds));
          if (pinnedPostByPubkey.get(ev.pubkey.toLowerCase()) === delLow) {
            pinnedPostByPubkey.delete(ev.pubkey.toLowerCase());
            saveJsonStorage("pinned_posts", Object.fromEntries(pinnedPostByPubkey));
          }
          if (postGates.delete(delLow)) persistPostGates();
          if (authorGateLists.delete(delLow)) saveJsonStorage("author_gate_lists", Object.fromEntries(authorGateLists));
          if (delId === activeDeepLinkPostId) {
            deepLinkState = "not_found";
            deepLinkStatusText = "This post was deleted by its author.";
            clearDeepLinkTimer();
          }
          changed = true;
        }
        for (const rKey of Object.keys(replyStore)) {
          const list = replyStore[rKey];
          if (!Array.isArray(list)) continue;
          const next = list.filter((r) => !(r.id === delId && r.pubkey === ev.pubkey));
          if (next.length !== list.length) {
            replyStore[rKey] = next;
            repliesChanged = true;
            changed = true;
          }
        }
        const meta = reactionEventMeta.get(delId);
        if (!meta) {
          // Prune any buffered out-of-order action from same author, or record deletion keyed by `${delId}:${ev.pubkey}`.
          let pruned = false;
          for (const [postId, list] of pendingPostActions.entries()) {
            const nextList = list.filter((item) => {
              if (item.id === delId && item.pubkey === ev.pubkey) {
                pruned = true;
                return false;
              }
              return true;
            });
            if (nextList.length === 0) pendingPostActions.delete(postId);
            else if (nextList.length !== list.length) pendingPostActions.set(postId, nextList);
          }
          if (!pruned && isValidNostrEventId(delId)) {
            const delKey = `${delId}:${ev.pubkey}`;
            if (!pendingDeletions.has(delKey) && pendingDeletions.size >= MAX_PENDING_DELETIONS) {
              const oldest = pendingDeletions.values().next().value;
              if (oldest !== undefined) pendingDeletions.delete(oldest);
            }
            pendingDeletions.add(delKey);
          }
          continue;
        }
        if (meta.pubkey !== ev.pubkey) continue;
        const post = socialPosts.find((p) => p.id === meta.postId);
        if (!post) continue;
        if (meta.type === "reaction") {
          const actorKey = `${meta.postId}:${meta.pubkey}:${meta.code}`;
          if (seenReactionByActor.get(actorKey) === delId) {
            seenReactionByActor.delete(actorKey);
            const counts = ensurePostReactionCounts(post);
            counts[meta.code] = Math.max(0, (Number(counts[meta.code]) || 0) - 1);
            if (meta.code === "support") post.likes = counts.support;
            changed = true;
          }
        } else if (meta.type === "repost") {
          const actorKey = `${meta.postId}:${meta.pubkey}`;
          if (seenRepostByActor.get(actorKey) === delId) {
            seenRepostByActor.delete(actorKey);
            post.reposts = Math.max(0, (Number(post.reposts) || 0) - 1);
            changed = true;
          }
        }
        reactionEventMeta.delete(delId);
      }
      if (repliesChanged) saveJsonStorage("replies", replyStore);
      if (changed) {
        scheduleRender({ focused: true, social: true, explore: true });
      }
      return;
    }

    if (ev.kind === 1018) {
      const opt = parseTagValue(ev.tags, "opt") || String(parseTagValue(ev.tags, "response") || "").replace("opt", "");
      if (opt === "1") pollVotes.opt1 += 1;
      if (opt === "2") pollVotes.opt2 += 1;
      updatePollUi();
      return;
    }

    if (ev.kind === 3) {
      if (profile.pubkeyHex && ev.pubkey !== profile.pubkeyHex) {
        const followsMe = (ev.tags || []).some((tg) => tg[0] === "p" && String(tg[1] || "").toLowerCase() === profile.pubkeyHex.toLowerCase());
        if (followsMe) publicFollowersOfMe.add(ev.pubkey.toLowerCase());
        else publicFollowersOfMe.delete(ev.pubkey.toLowerCase());
        return;
      }
      if (ev.pubkey === profile.pubkeyHex) {
        myPublicFollows.clear();
        for (const tg of ev.tags || []) {
          if (tg[0] === "p" && /^[0-9a-f]{64}$/i.test(tg[1] || "")) {
            myPublicFollows.add(tg[1].toLowerCase());
          }
        }
        if (privateFollowsUpdatedAt > 0) return;
        for (const pk of myPublicFollows) following.add(pk);
        saveJsonStorage("following", Array.from(following));
        renderSocialFeed();
      }
      return;
    }

    if (ev.kind === 10000 && ev.pubkey === profile.pubkeyHex) {
      const evTs = Number(ev.created_at || 0);
      if (evTs > mutesUpdatedAt && ev.content) {
        try {
          const parsed = decryptSelfJson(ev.content);
          if (parsed && typeof parsed === "object") {
            mutedThreads.clear();
            for (const id of (Array.isArray(parsed.threads) ? parsed.threads : []).slice(0, MAX_MUTED_THREADS)) {
              if (isValidNostrEventId(id)) mutedThreads.add(id.toLowerCase());
            }
            mutedWords = (Array.isArray(parsed.words) ? parsed.words : [])
              .map((w) => normalizeMuteWord(w))
              .filter(Boolean)
              .slice(0, MAX_MUTED_WORDS);
            mutesUpdatedAt = evTs;
            saveJsonStorage("muted_threads", Array.from(mutedThreads));
            saveJsonStorage("muted_words", mutedWords);
            saveJsonStorage("mutes_updated_at", mutesUpdatedAt);
            scheduleRender({ focused: true, social: true, explore: true });
          }
        } catch {}
      }
      return;
    }

    if (ev.kind === 10001 && isValidNostrEventId(ev.pubkey)) {
      const evTs = Number(ev.created_at || 0);
      if (ev.pubkey === profile.pubkeyHex && evTs <= pinUpdatedAt) return;
      const pinId = (ev.tags || []).find((tg) => tg[0] === "e" && isValidNostrEventId(tg[1]))?.[1]?.toLowerCase() || "";
      if (pinId) pinnedPostByPubkey.set(ev.pubkey.toLowerCase(), pinId);
      else pinnedPostByPubkey.delete(ev.pubkey.toLowerCase());
      if (ev.pubkey === profile.pubkeyHex) {
        pinUpdatedAt = evTs;
        saveJsonStorage("pin_updated_at", pinUpdatedAt);
      }
      saveJsonStorage("pinned_posts", Object.fromEntries(pinnedPostByPubkey));
      if (activeView === "profile") renderProfileView();
      return;
    }

    if (ev.kind === 10003 && ev.pubkey === profile.pubkeyHex) {
      const evTs = Number(ev.created_at || 0);
      if (evTs > bookmarksUpdatedAt && ev.content) {
        try {
          const parsed = decryptSelfJson(ev.content);
          if (Array.isArray(parsed?.ids)) {
            bookmarkedIds.clear();
            for (const id of parsed.ids.slice(0, MAX_BOOKMARKS)) {
              if (isValidNostrEventId(id)) bookmarkedIds.add(id.toLowerCase());
            }
            bookmarksUpdatedAt = evTs;
            saveJsonStorage("bookmarks", Array.from(bookmarkedIds));
            saveJsonStorage("bookmarks_updated_at", bookmarksUpdatedAt);
            scheduleRender({ focused: true, social: true, explore: true });
            if (activeView === "profile") renderProfileView();
          }
        } catch {}
      }
      return;
    }

    if (ev.kind === 33891) {
      const dTag = String(parseTagValue(ev.tags, "d") || "").trim().toLowerCase();
      if (!isValidNostrEventId(dTag)) return;
      const evTs = Number(ev.created_at || 0);
      const authorLow = ev.pubkey.toLowerCase();
      try {
        const parsed = validateAndNormalizeGate(dTag, JSON.parse(ev.content || "{}"));
        if (!parsed) return;
        const knownPost = socialPosts.find((p) => p.id.toLowerCase() === dTag);
        if (!knownPost) {
          const pKey = `${dTag}:${authorLow}`;
          const prevPending = pendingPostGates.get(pKey);
          if (!prevPending || evTs > prevPending.updatedAt) {
            if (!pendingPostGates.has(pKey) && pendingPostGates.size >= MAX_PENDING_GATES) {
              const oldest = pendingPostGates.keys().next().value;
              if (oldest !== undefined) pendingPostGates.delete(oldest);
            }
            pendingPostGates.set(pKey, { gate: parsed, authorPubkey: authorLow, updatedAt: evTs });
          }
          return;
        }
        if (knownPost.pubkey.toLowerCase() !== authorLow) return;
        const prev = postGates.get(dTag);
        if (prev && (prev.authorPubkey !== authorLow || evTs <= prev.updatedAt)) return;
        postGates.set(dTag, { gate: parsed, authorPubkey: authorLow, updatedAt: evTs });
        persistPostGates();
        scheduleRender({ focused: true, social: true, explore: true });
      } catch {}
      return;
    }

    if (ev.kind === 33892 && profile.pubkeyHex) {
      const targetPk = String(parseTagValue(ev.tags, "d") || "").trim().toLowerCase();
      if (ev.pubkey.toLowerCase() === profile.pubkeyHex.toLowerCase() && isValidNostrEventId(targetPk)) {
        myScopedFollowAttestations.add(targetPk);
        saveJsonStorage("scoped_follow_attestations", Array.from(myScopedFollowAttestations));
      } else if (targetPk === profile.pubkeyHex.toLowerCase() && isValidNostrEventId(ev.pubkey)) {
        publicFollowersOfMe.add(ev.pubkey.toLowerCase());
      }
      return;
    }

    if (ev.kind === 30000 && ev.pubkey === profile.pubkeyHex && String(parseTagValue(ev.tags, "d") || "").startsWith("sion-list:")) {
      const dTag = String(parseTagValue(ev.tags, "d") || "");
      const evTs = Number(ev.created_at || 0);
      const prev = userLists.get(dTag);
      if (prev && evTs <= (Number(prev.updatedAt) || 0)) return;
      if (ev.content) {
        try {
          const dec = decryptSelfJson(ev.content);
          if (dec && typeof dec === "object" && typeof dec.name === "string") {
            if (dec.deleted) {
              userLists.delete(dTag);
            } else if (userLists.size < MAX_USER_LISTS || userLists.has(dTag)) {
              const incomingHandles = {};
              if (dec.member_handles && typeof dec.member_handles === "object") {
                for (const [k, v] of Object.entries(dec.member_handles)) {
                  const pkLow = String(k || "").toLowerCase();
                  const hClean = sanitizeListMemberHandle(v);
                  if (isValidNostrEventId(pkLow) && hClean) incomingHandles[pkLow] = hClean;
                }
              }
              const mergedHandles = { ...(prev?.memberHandles || {}), ...incomingHandles };
              userLists.set(dTag, {
                dTag,
                name: String(dec.name).trim().slice(0, 48),
                members: (Array.isArray(dec.members) ? dec.members : []).filter((m) => isValidNostrEventId(m)).map((m) => m.toLowerCase()).slice(0, MAX_MEMBERS_PER_LIST),
                memberHandles: mergedHandles,
                updatedAt: evTs,
              });
            }
            saveJsonStorage("user_lists", Object.fromEntries(userLists));
            if (activeView === "profile") renderProfileView();
          }
        } catch {}
      }
      return;
    }

    if (ev.kind === 30000 && ev.pubkey === profile.pubkeyHex && parseTagValue(ev.tags, "d") === "sion-private-follows") {
      const evTs = Number(ev.created_at || 0);
      if (engine && ev.content && evTs > privateFollowsUpdatedAt) {
        try {
          const dec = engineCall({ op: "decrypt_private_follows", ciphertext: ev.content });
          if (Array.isArray(dec?.pubkeys)) {
            following.clear();
            for (const pk of dec.pubkeys) {
              if (/^[0-9a-f]{64}$/.test(pk)) following.add(pk);
            }
            privateFollowsUpdatedAt = evTs;
            saveJsonStorage("private_follows_updated_at", privateFollowsUpdatedAt);
            saveJsonStorage("following", Array.from(following));
            renderSocialFeed();
          }
        } catch {}
      }
      return;
    }

    if (ev.kind === 443 && /^[0-9a-f]{64}$/i.test(ev.pubkey || "") && ev.pubkey !== profile.pubkeyHex) {
      try {
        const kp = JSON.parse(ev.content || "{}");
        const evPk = ev.pubkey.toLowerCase();
        if (kp && String(kp.identity_xonly_pubkey_hex || "").toLowerCase() === evPk) {
          if (peerKeyPackages.size >= 500) peerKeyPackages.delete(peerKeyPackages.keys().next().value);
          peerKeyPackages.set(evPk, ev.content);
        }
      } catch {}
      return;
    }

    if (ev.kind === 1059) {
      const toPk = parseTagValue(ev.tags, "p");
      if (toPk === profile.pubkeyHex && engine) {
        try {
          const dec = profile.secretKeyHex
            ? engineCall({ op: "nip17_unwrap_dm", recipient_sk_hex: profile.secretKeyHex, gift_wrap: ev })
            : engineCall({ op: "nip17_unwrap_dm_self", gift_wrap: ev });
          const senderPk = String(dec.sender_pubkey_hex || "").toLowerCase();
          const rawContent = String(dec.content || "");
          if (rawContent.startsWith("{")) {
            let parsed = null;
            try { parsed = JSON.parse(rawContent); } catch {}
            if (parsed && parsed.type === "sion_marmot_dm_welcome" && parsed.welcome_frame) {
              const evId = String(ev.id || "");
              const rumorTs = Number(dec.created_at || 0);
              const expectedRoom = canonicalDmRoomId(profile.pubkeyHex, senderPk);
              if (
                !/^[0-9a-f]{64}$/.test(senderPk) ||
                !expectedRoom ||
                parsed.room_id !== expectedRoom ||
                Math.abs(nowSec() - rumorTs) > WELCOME_MAX_AGE_SECS ||
                (evId && handledWelcomes.has(evId)) ||
                marmotDmRooms.has(senderPk)
              ) {
                return;
              }
              if (following.has(senderPk)) {
                const joined = engineCall({ op: "join_marmot_room_from_welcome", welcome_frame: parsed.welcome_frame });
                if (joined && joined.room_id === expectedRoom) {
                  if (marmotDmRooms.size >= 100) marmotDmRooms.delete(marmotDmRooms.keys().next().value);
                  if (chatRooms.size >= 100) chatRooms.delete(chatRooms.keys().next().value);
                  marmotDmRooms.set(senderPk, { roomId: joined.room_id, sentCount: 0, hTag: joined.blinded_h_tag });
                  chatRooms.set(joined.room_id, joined);
                  if (evId) markWelcomeHandled(evId);
                }
              } else if (pendingWelcomes.length < 20 && !pendingWelcomes.some((p) => p.id === evId)) {
                pendingWelcomes.push({
                  id: evId,
                  pubkey: senderPk,
                  created_at: rumorTs,
                  content: JSON.stringify(parsed.welcome_frame),
                  isDmWelcome: true,
                  expectedRoomId: expectedRoom,
                });
                renderPendingChatInvites();
              }
              return;
            }
          }
          appendDmMessage(senderPk.slice(0, 8), rawContent);
        } catch {}
      }
      return;
    }

    if (ev.kind === 1068) {
      const opts = (ev.tags || []).filter((tg) => tg[0] === "option").map((tg) => ({ code: tg[1], label: tg[2] || tg[1] }));
      if (opts.length >= 2) {
        dynamicPolls.unshift({
          id: ev.id,
          question: String(ev.content || "Community poll").slice(0, 140),
          opts,
          counts: {},
        });
        if (dynamicPolls.length > 50) dynamicPolls.length = 50;
        renderDynamicPolls();
      }
      return;
    }

    if (ev.kind === 30443 || ev.kind === 443) {
      if (ev.pubkey === profile.pubkeyHex) return;
      const author = parseTagValue(ev.tags, "author") || ("Member " + ev.pubkey.slice(0, 5));
      const shortCode = parseTagValue(ev.tags, "code") || ev.pubkey.slice(0, 6).toUpperCase();
      if (ev.content && ev.content.length < 4096) {
        onlineChatPeers.set(ev.pubkey, { pubkey: ev.pubkey, author, shortCode, kpJson: ev.content });
        try {
          const kp = JSON.parse(ev.content);
          const evPk = String(ev.pubkey || "").toLowerCase();
          if (kp && /^[0-9a-f]{64}$/.test(evPk) && String(kp.identity_xonly_pubkey_hex || "").toLowerCase() === evPk) {
            if (peerKeyPackages.size >= 500) peerKeyPackages.delete(peerKeyPackages.keys().next().value);
            peerKeyPackages.set(evPk, ev.content);
          }
        } catch {}
        renderChatPeers();
      }
      return;
    }

    if (ev.kind === 444) {
      handleIncomingWelcomeEvent(ev);
      return;
    }

    if (ev.kind === 445) {
      handleIncomingGroupFrameEvent(ev);
      return;
    }

    if (ev.kind === 29211) {
      const roomTag = parseTagValue(ev.tags, "room");
      if (roomTag) {
        handleIncomingAudioSignal(ev, roomTag);
      } else {
        handleIncomingP2pSignal(ev);
      }
    }
  }

  const relay = new LiveRelayClient({
    onEvent: (ev) => {
      if (ev && ev.id && recentSignedEvents.length < 20 && (ev.kind === 1 || ev.kind === 30880 || ev.kind === 1018)) {
        recentSignedEvents.push(ev);
      }
      ingestNostrEvent(ev);
    },
    onOutboxChange: (count) => renderOutboxBadge(count),
    onEose: (subId, isPrimary) => {
      if (isPrimary && subId === "sion-post" && activeDeepLinkPostId && !socialPosts.some((p) => p.id === activeDeepLinkPostId)) {
        deepLinkState = "not_found";
        deepLinkStatusText = "This post was not found on this relay.";
        clearDeepLinkTimer();
        renderFocusedPost();
      }
    },
    onStatus: (online) => {
      relayOnline = online;
      const statusLabel = t(prefs.lang || "en-IN", online ? "liveOnline" : "liveOffline");
      const statusCls = "status-pill " + (online ? "status-online" : "status-offline");
      for (const sid of ["relay-status", "rail-relay-status"]) {
        const el = $(sid);
        if (!el) continue;
        el.textContent = statusLabel;
        el.className = statusCls;
      }
      if (online) {
        advertiseChatKeyPackage();
        if (isSignedIn() && !myMarmotDmKpPublished) {
          myMarmotDmKpPublished = true;
          publishOwnMarmotKeyPackage().catch(() => { myMarmotDmKpPublished = false; });
        }
      }
    },
  });

  // ---- Rust WebAssembly engine: the 13 on-device engines run here (no server involved) ----
  let engine = null;
  let relayOnline = false;
  let guardianEnrolled = Boolean(loadJsonStorage("guardian_enrolled", false));
  let myKeyPackageJson = "";
  let myKeyPackagePublished = false;
  let myMarmotDmKpPublished = false;
  let activeChatRoom = "";
  const onlineChatPeers = new Map();
  const chatRooms = new Map();
  const chatMessages = new Map();
  const pendingWelcomes = [];
  const seenSentFrameSigs = new Set();
  const recentSignedEvents = [];
  const DIAG_CRATE_INDEX = {
    "civic-types": 1,
    "civic-storage-duress": 2,
    "civic-crypto-frostr": 3,
    "civic-dedup-media": 4,
    "civic-media-blossom": 5,
    "civic-accountability-engine": 6,
    "civic-legal-rti": 7,
    "civic-swarm-governor": 8,
    "civic-router-transport": 9,
    "civic-marmot-mls": 10,
    "civic-cashu-ads": 11,
    "civic-cvm-npu": 12,
    "civic-ffi-core": 13,
  };
  const nowSec = () => Math.floor(Date.now() / 1000);

  // Direct Phone-to-Phone WebRTC state
  const P2P_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  function makeShortCode() {
    const arr = new Uint8Array(6);
    crypto.getRandomValues(arr);
    let out = "";
    for (let i = 0; i < 6; i++) out += P2P_CHARS[arr[i] % P2P_CHARS.length];
    return out.slice(0, 3) + "-" + out.slice(3);
  }
  const p2pMyCode = loadJsonStorage("p2p_code", "") || makeShortCode();
  saveJsonStorage("p2p_code", p2pMyCode);
  let p2pConn = null;
  let p2pChannel = null;

  function engineCall(cmd) {
    if (!engine) throw new Error("engine unavailable");
    return JSON.parse(engine.dispatch(JSON.stringify(cmd)));
  }

  function errText(e) {
    return String(e && e.message ? e.message : e).slice(0, 160);
  }

  function setEngineBadge() {
    const badge = $("wasm-engine-badge");
    if (!badge) return;
    const lang = prefs.lang || "en-IN";
    badge.textContent = engine ? t(lang, "nodeEngineOn") : t(lang, "nodeEngineOff");
  }

  function updateGuardianBadge() {
    const b = $("guardian-status-badge");
    if (!b) return;
    b.textContent = guardianEnrolled ? t(prefs.lang || "en-IN", "guardianActiveBadge") : "Local PIN vault";
  }

  let engineBootPromise = null;
  function ensureEngineBooted() {
    if (engine) return Promise.resolve(engine);
    if (!engineBootPromise) {
      engineBootPromise = bootEngine().finally(() => {
        if (!engine) engineBootPromise = null;
      });
    }
    return engineBootPromise;
  }

  async function bootEngine() {
    try {
      if (typeof WebAssembly === "undefined") throw new Error("WebAssembly unavailable");
      const mod = await import("./wasm/civic_ffi_core.js");
      await mod.default();
      engine = new mod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      engineCall({ op: "configure_endpoints", relay_url: proto + "//" + location.host + "/relay", mint_url: null });
      const snap = loadJsonStorage("vault_snapshot", "");
      if (snap && typeof snap === "string") {
        engineCall({ op: "import_vault_snapshot", snapshot_json: snap });
      }
      const dedupSnap = loadJsonStorage("dedup_index", "");
      if (dedupSnap && typeof dedupSnap === "string") {
        try {
          engineCall({ op: "import_dedup_index", index_json: dedupSnap });
        } catch {}
      }
      ensureChatKeyPackage();
      renderPendingChatInvites();
      advertiseChatKeyPackage();
      if (relayOnline && isSignedIn() && !myMarmotDmKpPublished) {
        myMarmotDmKpPublished = true;
        publishOwnMarmotKeyPackage().catch(() => { myMarmotDmKpPublished = false; });
      }
      window.__sionSetSiraConsent = (cfg) => engineCall({ op: "set_sira_consent", config: cfg });
      window.dispatchEvent(new CustomEvent("sion:wasm-ready"));
      collectRealDeviceTelemetry().catch(() => null);
      renderOutboxBadge(relay.outbox.length);
    } catch {
      engine = null;
    }
    setEngineBadge();
    updateGuardianBadge();
    if ($("p2p-my-code")) $("p2p-my-code").textContent = p2pMyCode;
    if (window.PublicKeyCredential && location.protocol === "https:") {
      if ($("btn-enable-passkey")) $("btn-enable-passkey").hidden = false;
      if ($("btn-unlock-passkey") && loadJsonStorage("passkey_cred_id", "")) {
        $("btn-unlock-passkey").hidden = false;
      }
    }
  }

  function persistVaultSnapshot() {
    const out = engineCall({ op: "export_vault_snapshot" });
    saveJsonStorage("vault_snapshot", out.snapshot_json);
  }

  function persistDedupIndex() {
    if (!engine) return;
    try {
      const out = engineCall({ op: "export_dedup_index" });
      saveJsonStorage("dedup_index", out.index_json);
    } catch {}
  }

  async function guardianPost(endpoint, payload) {
    const resp = await fetch("/api/guardian/" + endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({ ok: false }));
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || ("Guardian HTTP " + resp.status));
    }
    return data;
  }

  function getOrCreateBunkerClientSk() {
    let sk = loadJsonStorage("nip46_client_sk", "");
    if (!/^[0-9a-f]{64}$/i.test(String(sk || ""))) {
      sk = generateSecretKeyHex();
      saveJsonStorage("nip46_client_sk", sk);
    }
    return String(sk).toLowerCase();
  }

  async function signEventWithNip46Bunker(bunkerCfg, unsignedEv) {
    const remotePk = String(bunkerCfg?.pubkeyHex || "").trim().toLowerCase();
    const relayUrl = Array.isArray(bunkerCfg?.relays) ? bunkerCfg.relays.find((r) => typeof r === "string" && r.startsWith("wss://")) : "";
    if (!/^[0-9a-f]{64}$/.test(remotePk) || !relayUrl) {
      throw new Error("External signer (bunker://) is missing a valid pubkey or wss:// relay.");
    }
    const clientSk = getOrCreateBunkerClientSk();
    const clientPk = getPublicKeyHex(clientSk);
    const convKey = await nip44ConversationKey(clientSk, remotePk);
    const rndBytes = new Uint8Array(12);
    crypto.getRandomValues(rndBytes);
    const reqId = `sion-n46-${bytesToHex(rndBytes)}`;

    return await new Promise((resolve, reject) => {
      let ws = null;
      let settled = false;
      const done = (err, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (ws) { try { ws.close(); } catch {} ws = null; }
        if (err) reject(err);
        else resolve(val);
      };
      const timer = setTimeout(() => done(new Error("External signer timed out — check your bunker app.")), 15_000);
      try {
        ws = new WebSocket(relayUrl);
      } catch (e) {
        done(new Error("Could not connect to external signer relay."));
        return;
      }
      ws.onerror = () => done(new Error("External signer relay connection failed."));
      ws.onclose = () => done(new Error("External signer relay connection closed."));
      ws.onopen = async () => {
        try {
          ws.send(JSON.stringify(["REQ", reqId, { kinds: [24133], authors: [remotePk], "#p": [clientPk], limit: 4 }]));
          const rpcPayload = JSON.stringify({
            id: reqId,
            method: "sign_event",
            params: [JSON.stringify(unsignedEv)],
          });
          const encrypted = await nip44EncryptV2(rpcPayload, convKey);
          const reqEv = signNip01Event(clientSk, {
            kind: 24133,
            created_at: nowSec(),
            tags: [["p", remotePk]],
            content: encrypted,
          });
          ws.send(JSON.stringify(["EVENT", reqEv]));
        } catch (e) {
          done(new Error("Could not encrypt external signer request."));
        }
      };
      ws.onmessage = async (msgEv) => {
        try {
          const frame = JSON.parse(String(msgEv.data || ""));
          if (!Array.isArray(frame) || frame[0] !== "EVENT" || !frame[2]) return;
          const ev = frame[2];
          if (ev.kind !== 24133 || String(ev.pubkey || "").toLowerCase() !== remotePk || !verifyNip01Event(ev)) return;
          if (!Array.isArray(ev.tags) || !ev.tags.some((t) => Array.isArray(t) && t[0] === "p" && String(t[1] || "").toLowerCase() === clientPk)) return;
          const dec = await nip44DecryptV2(ev.content, convKey);
          const resp = JSON.parse(dec);
          if (resp.id !== reqId) return;
          if (resp.error) {
            done(new Error(`External signer rejected: ${String(resp.error).slice(0, 80)}`));
            return;
          }
          const signedEv = typeof resp.result === "string" ? JSON.parse(resp.result) : resp.result;
          if (!verifyExternalSignedEvent(signedEv, remotePk)) {
            done(new Error("External signer returned an invalid signature."));
            return;
          }
          done(null, signedEv);
        } catch {}
      };
    });
  }

  async function signWithGuardianOrLocal(kind, tags, content, createdAtOverride = 0) {
    const signTs = Number(createdAtOverride) > 0 ? Math.floor(Number(createdAtOverride)) : nowSec();
    // 1. Browser Extension Signer (NIP-07 window.nostr) — fail closed if missing or invalid
    if (loadJsonStorage("use_nip07", false)) {
      if (!window.nostr || typeof window.nostr.signEvent !== "function") {
        const msg = "Browser signer extension (window.nostr) is unavailable — unlock it or reconnect.";
        showToast(msg);
        throw new Error(msg);
      }
      const signed = await window.nostr.signEvent({ kind, created_at: signTs, tags, content });
      if (!verifyExternalSignedEvent(signed, profile.pubkeyHex)) {
        const msg = "Browser signer returned an invalid signature.";
        showToast(msg);
        throw new Error(msg);
      }
      return signed;
    }
    // 2. External Signer (NIP-46 bunker:// over NIP-44 v2) — fail closed, never fall back to local key
    const bunkerCfg = loadJsonStorage("nip46_bunker", null);
    if (bunkerCfg && bunkerCfg.pubkeyHex) {
      try {
        return await signEventWithNip46Bunker(bunkerCfg, { kind, created_at: signTs, tags, content });
      } catch (e) {
        const msg = errText(e) || "External signer could not sign this action.";
        showToast(msg);
        throw new Error(msg);
      }
    }
    // 3. Guardian 2-of-2 FROSTR co-signing (fail closed for non-privacy kinds — never downgrade to plaintext JS key!)
    if (engine && guardianEnrolled) {
      try {
        const tokInfo = engineCall({ op: "get_guardian_auth_token" });
        const r1 = await guardianPost("round1", {
          npub_hex: tokInfo.npub_xonly_hex,
          auth_token: tokInfo.auth_token,
        });
        const begun = engineCall({
          op: "frostr_remote_sign_begin",
          created_at: signTs,
          kind,
          tags,
          content,
          guardian_commitment: r1.commitment,
        });
        const r2 = await guardianPost("round2", {
          npub_hex: tokInfo.npub_xonly_hex,
          auth_token: tokInfo.auth_token,
          session_id: r1.session_id,
          signing_package: begun.signing_package,
        });
        return engineCall({
          op: "frostr_remote_sign_finish",
          local_session_id: begun.local_session_id,
          guardian_partial_sig: r2.partial_signature,
        }).signed_event;
      } catch (gErr) {
        const msg = "Could not reach Guardian signer — action not downgraded.";
        showToast(msg);
        throw gErr;
      }
    }
    // 3b. Unlocked Rust vault signing for metadata/privacy events when local secretKeyHex is scrubbed
    if (engine && loadJsonStorage("vault_snapshot", "") && (kind === 0 || kind === 443 || kind === 444 || kind === 445 || kind === 30000)) {
      return engineCall({ op: "sign_privacy_event", kind, tags, content, now_utc: signTs }).signed_event;
    }
    // 4. Local secret key (fail closed if scrubbed/locked)
    if (!/^[0-9a-f]{64}$/i.test(profile.secretKeyHex || "")) {
      const msg = "Unlock your account to sign this action.";
      showToast(msg);
      throw new Error(msg);
    }
    return signNip01Event(profile.secretKeyHex, {
      kind,
      created_at: signTs,
      tags,
      content,
    });
  }

  function ensureChatKeyPackage() {
    if (!engine || myKeyPackageJson) return;
    try {
      const out = engineCall({ op: "create_marmot_key_package", now_utc: nowSec() });
      myKeyPackageJson = out.key_package_public_json;
      if ($("chat-my-code-box")) $("chat-my-code-box").value = myKeyPackageJson;
    } catch {}
  }

  async function advertiseChatKeyPackage() {
    if (!relayOnline || !myKeyPackageJson || myKeyPackagePublished) return;
    myKeyPackagePublished = true;
    try {
      const ev = await signWithGuardianOrLocal(30443, [["d", p2pMyCode], ["author", profile.name], ["code", p2pMyCode]], myKeyPackageJson);
      await relay.publish(ev);
    } catch {
      myKeyPackagePublished = false;
    }
  }

  function renderChatPeers() {
    const wrap = $("chat-online-peers");
    if (!wrap) return;
    wrap.textContent = "";
    for (const peer of onlineChatPeers.values()) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "trend-chip";
      const cleanName = String(peer.author || "Member").replace(/\s*\([A-Z0-9-]{4,12}\)\s*$/i, "").trim();
      btn.textContent = cleanName || "Member";
      btn.addEventListener("click", () => {
        if ($("chat-invite-input")) $("chat-invite-input").value = peer.kpJson;
        if ($("dm-recipient-input")) $("dm-recipient-input").value = peer.pubkey;
        showToast("Selected " + (cleanName || "Member"));
      });
      wrap.appendChild(btn);
    }
  }

  function renderChatRooms() {
    const wrap = $("chat-rooms-list");
    if (!wrap) return;
    wrap.textContent = "";
    if (chatRooms.size === 0) {
      const hint = document.createElement("span");
      hint.className = "micro-muted";
      hint.textContent = t(prefs.lang || "en-IN", "chatNoRooms");
      wrap.appendChild(hint);
      return;
    }
    for (const r of chatRooms.values()) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "subtab-btn" + (r.room_id === activeChatRoom ? " active" : "");
      btn.textContent = r.room_id + " (" + r.member_count + ")";
      btn.addEventListener("click", () => {
        activeChatRoom = r.room_id;
        renderChatRooms();
        renderChatMessages();
      });
      wrap.appendChild(btn);
    }
  }

  function renderChatMessages() {
    const list = $("chat-messages-list");
    if (!list) return;
    list.textContent = "";
    const msgs = chatMessages.get(activeChatRoom) || [];
    for (const m of msgs) {
      const div = document.createElement("div");
      div.className = "chat-bubble" + (m.self ? " self" : "");
      const meta = document.createElement("small");
      meta.textContent = m.sender;
      const body = document.createElement("span");
      body.textContent = m.text;
      div.append(meta, body);
      list.appendChild(div);
    }
  }

  function pushChatMessage(roomId, sender, text, self) {
    if (!chatMessages.has(roomId)) chatMessages.set(roomId, []);
    chatMessages.get(roomId).push({ sender, text, self });
    if (roomId === activeChatRoom) renderChatMessages();
  }

  const WELCOME_MAX_AGE_SECS = 7 * 24 * 3600;
  const handledWelcomes = new Set(
    Array.isArray(loadJsonStorage("handled_welcomes", [])) ? loadJsonStorage("handled_welcomes", []).slice(-200) : []
  );

  function markWelcomeHandled(evId) {
    if (!evId) return;
    handledWelcomes.add(String(evId));
    const arr = Array.from(handledWelcomes).slice(-200);
    handledWelcomes.clear();
    for (const id of arr) handledWelcomes.add(id);
    saveJsonStorage("handled_welcomes", arr);
  }

  function updateChatInviteBadge() {
    const dockChat = $("dock-chat");
    if (dockChat) {
      const target = dockChat.querySelector("span") || dockChat;
      const base = dockChat.getAttribute("data-base-label") || target.textContent.replace(/\s*\(\d+\)$/, "");
      dockChat.setAttribute("data-base-label", base);
      target.textContent = pendingWelcomes.length > 0 ? `${base} (${pendingWelcomes.length})` : base;
    }
    const railBadge = $("rail-chat-badge");
    if (railBadge) {
      railBadge.textContent = String(pendingWelcomes.length);
      railBadge.hidden = pendingWelcomes.length === 0;
    }
  }

  function renderPendingChatInvites() {
    updateChatInviteBadge();
    const box = $("chat-pending-invites");
    if (!box) return;
    box.textContent = "";
    if (pendingWelcomes.length === 0) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    for (const ev of pendingWelcomes) {
      const row = document.createElement("div");
      row.className = "diag-row";
      const label = document.createElement("span");
      const senderShort = String(ev.pubkey || "unknown").slice(0, 8);
      label.textContent = `Group invite from ${senderShort}…`;
      const actions = document.createElement("span");
      actions.style.display = "inline-flex";
      actions.style.gap = "6px";

      const acceptBtn = document.createElement("button");
      acceptBtn.type = "button";
      acceptBtn.className = "btn-secondary-sm";
      acceptBtn.textContent = "Accept";
      acceptBtn.addEventListener("click", () => {
        if (!engine) {
          showToast("Security engine still loading — try again shortly.");
          return;
        }
        try {
          const welcome = JSON.parse(ev.content || "{}");
          const joined = engineCall({ op: "join_marmot_room_from_welcome", welcome_frame: welcome });
          if (ev.isDmWelcome && ev.expectedRoomId && joined.room_id !== ev.expectedRoomId) {
            showToast("Private invite could not be verified.");
            return;
          }
          if (chatRooms.size >= 100) chatRooms.delete(chatRooms.keys().next().value);
          chatRooms.set(joined.room_id, joined);
          if (ev.isDmWelcome && /^[0-9a-f]{64}$/.test(String(ev.pubkey || "").toLowerCase())) {
            const pPk = String(ev.pubkey).toLowerCase();
            if (marmotDmRooms.size >= 100) marmotDmRooms.delete(marmotDmRooms.keys().next().value);
            if (!marmotDmRooms.has(pPk)) {
              marmotDmRooms.set(pPk, { roomId: joined.room_id, sentCount: 0, hTag: joined.blinded_h_tag });
            }
            showToast("Accepted private message request");
          } else {
            if (!activeChatRoom) activeChatRoom = joined.room_id;
            renderChatRooms();
            renderChatMessages();
            showToast("Joined encrypted group: " + joined.room_id);
          }
        } catch {
          showToast("Invite could not be verified or has expired.");
        }
        markWelcomeHandled(ev.id);
        const idx = pendingWelcomes.indexOf(ev);
        if (idx >= 0) pendingWelcomes.splice(idx, 1);
        renderPendingChatInvites();
      });

      const dismissBtn = document.createElement("button");
      dismissBtn.type = "button";
      dismissBtn.className = "btn-back-pill";
      dismissBtn.textContent = "Dismiss";
      dismissBtn.addEventListener("click", () => {
        markWelcomeHandled(ev.id);
        const idx = pendingWelcomes.indexOf(ev);
        if (idx >= 0) pendingWelcomes.splice(idx, 1);
        renderPendingChatInvites();
      });

      actions.appendChild(acceptBtn);
      actions.appendChild(dismissBtn);
      row.appendChild(label);
      row.appendChild(actions);
      box.appendChild(row);
    }
  }

  function handleIncomingWelcomeEvent(ev) {
    if (duressWiped || !ev || ($("app-shell") && $("app-shell").hidden)) return;
    const evId = String(ev.id || "");
    if (evId && handledWelcomes.has(evId)) return;
    if (evId && pendingWelcomes.some((p) => String(p.id || "") === evId)) return;
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof ev.created_at === "number" && ev.created_at > 0 && nowSec - ev.created_at > WELCOME_MAX_AGE_SECS) {
      if (evId) markWelcomeHandled(evId);
      return;
    }
    const roomTag = String(parseTagValue(ev.tags, "room") || "");
    if (roomTag.startsWith("dm-")) {
      // Plaintext kind:444 DM Welcomes are forbidden; 1:1 DM Welcomes must arrive gift-wrapped in kind:1059
      if (evId) markWelcomeHandled(evId);
      return;
    }
    if (pendingWelcomes.length >= 20) return;
    pendingWelcomes.push(ev);
    renderPendingChatInvites();
  }

  function handleIncomingGroupFrameEvent(ev) {
    if (duressWiped || ($("app-shell") && $("app-shell").hidden)) return;
    if (!engine) return;
    const content = String(ev.content || "");
    if (!content) return;
    const sigKey = content.slice(0, 120);
    if (seenSentFrameSigs.has(sigKey)) return;
    let frame;
    try {
      frame = JSON.parse(content);
    } catch {
      return;
    }
    for (const dmState of marmotDmRooms.values()) {
      try {
        const res = engineCall({ op: "decrypt_marmot_message", room_id: dmState.roomId, frame });
        appendDmMessage("Peer " + String(res.sender_pubkey_hex || "").slice(0, 6) + " (Forward-Secret)", res.plaintext_utf8);
        return;
      } catch {
        try {
          const upd = engineCall({ op: "apply_marmot_commit", room_id: dmState.roomId, commit_frame: frame, now_utc: nowSec() });
          dmState.hTag = upd.blinded_h_tag;
          const cr = chatRooms.get(dmState.roomId);
          if (cr) { cr.epoch = upd.epoch; cr.blinded_h_tag = upd.blinded_h_tag; }
          return;
        } catch {}
      }
    }
    for (const r of chatRooms.values()) {
      try {
        const res = engineCall({ op: "decrypt_marmot_message", room_id: r.room_id, frame });
        if (String(r.room_id || "").startsWith("dm-")) {
          appendDmMessage("Peer " + String(res.sender_pubkey_hex || "").slice(0, 6) + " (Forward-Secret)", res.plaintext_utf8);
        } else {
          pushChatMessage(r.room_id, "Peer " + String(res.sender_pubkey_hex || "").slice(0, 6), res.plaintext_utf8, false);
        }
        return;
      } catch {
        try {
          const upd = engineCall({ op: "apply_marmot_commit", room_id: r.room_id, commit_frame: frame, now_utc: nowSec() });
          r.epoch = upd.epoch;
          r.blinded_h_tag = upd.blinded_h_tag;
          return;
        } catch {}
      }
    }
  }

  function attachP2pChannel(ch) {
    p2pChannel = ch;
    ch.addEventListener("open", () => {
      if ($("p2p-status")) $("p2p-status").textContent = t(prefs.lang || "en-IN", "p2pConnected");
    });
    ch.addEventListener("close", () => {
      if ($("p2p-status")) $("p2p-status").textContent = t(prefs.lang || "en-IN", "p2pWaiting");
    });
    ch.addEventListener("message", (msg) => {
      try {
        const payload = JSON.parse(msg.data);
        if (payload && payload.type === "event" && payload.event && verifyNip01Event(payload.event)) {
          ingestNostrEvent(payload.event);
        }
      } catch {}
    });
  }

  async function sendP2pSignal(toCode, payload) {
    try {
      const ev = await signWithGuardianOrLocal(29211, [["to", toCode], ["from", p2pMyCode]], JSON.stringify(payload));
      relay.publish(ev);
    } catch {}
  }

  function renderOutboxBadge(count) {
    const el = $("offline-outbox-badge");
    if (el) el.textContent = "Queued to send when online: " + String(count);
  }

  let cachedIceServers = [];
  async function fetchIceConfig() {
    try {
      const ts = nowSec();
      const msgBytes = sha256Bytes(new TextEncoder().encode("SION-ICE-V1|" + profile.pubkeyHex + "|" + ts));
      const sigHex = signBip340SchnorrHex(msgBytes, profile.secretKeyHex);
      const resp = await fetch("/api/guardian/ice-config", {
        method: "GET",
        headers: {
          "X-Sion-Pubkey": profile.pubkeyHex,
          "X-Sion-Timestamp": String(ts),
          "X-Sion-Sig": sigHex,
        },
      });
      if (!resp.ok) return [];
      const data = await resp.json();
      if (data && Array.isArray(data.iceServers)) {
        cachedIceServers = data.iceServers;
        return cachedIceServers;
      }
    } catch {}
    return [];
  }

  function ensureP2pPeer(remoteCode) {
    if (p2pConn) return p2pConn;
    p2pConn = new RTCPeerConnection({ iceServers: cachedIceServers });
    p2pConn.addEventListener("icecandidate", (e) => {
      if (e.candidate) sendP2pSignal(remoteCode, { kind: "ice", candidate: e.candidate });
    });
    p2pConn.addEventListener("datachannel", (e) => attachP2pChannel(e.channel));
    return p2pConn;
  }

  async function handleIncomingP2pSignal(ev) {
    if (duressWiped || ($("app-shell") && $("app-shell").hidden)) return;
    const to = parseTagValue(ev.tags, "to");
    const from = parseTagValue(ev.tags, "from");
    if (to !== p2pMyCode || !from) return;
    let sig;
    try {
      sig = JSON.parse(ev.content || "{}");
    } catch {
      return;
    }
    try {
      if (sig.kind === "offer") {
        const peerShort = String(ev.pubkey || from).slice(0, 8);
        if (typeof window.confirm === "function" && !window.confirm("Allow direct peer connection from " + peerShort + " (shares network IP candidates)?")) {
          return;
        }
        await fetchIceConfig();
      }
      const pc = ensureP2pPeer(from);
      if (sig.kind === "offer") {
        await pc.setRemoteDescription(sig.sdp);
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        sendP2pSignal(from, { kind: "answer", sdp: answer });
      } else if (sig.kind === "answer") {
        await pc.setRemoteDescription(sig.sdp);
      } else if (sig.kind === "ice" && sig.candidate) {
        await pc.addIceCandidate(sig.candidate);
      }
    } catch {}
  }

  function runDiagnosticsUi() {
    const list = $("diagnostics-results");
    if (!list) return;
    list.textContent = "";
    const lang = prefs.lang || "en-IN";
    if (!engine) {
      showToast(t(lang, "nodeEngineOff"));
      return;
    }
    let report;
    try {
      report = engineCall({ op: "run_self_diagnostics", now_utc: nowSec() });
    } catch (e) {
      showToast(errText(e));
      return;
    }
    for (const item of report.engines) {
      const idx = DIAG_CRATE_INDEX[item.crate_name];
      const li = document.createElement("li");
      li.className = "diag-item";
      const left = document.createElement("span");
      const name = document.createElement("strong");
      name.textContent = idx ? t(lang, "diagName" + idx) : item.display_name;
      const detail = document.createElement("small");
      detail.textContent = item.passed && idx ? t(lang, "diagOk" + idx) : item.detail;
      left.append(name, detail);
      const badge = document.createElement("span");
      badge.className = item.passed ? "diag-pass" : "diag-fail";
      badge.textContent = item.passed ? t(lang, "nodePass") : t(lang, "nodeFail");
      li.append(left, badge);
      list.appendChild(li);
    }
    showToast(report.passed_engines + " / " + report.total_engines);
  }

  function updateSliderOutputs() {
    if ($("out-battery")) $("out-battery").textContent = $("slider-battery").value + "%";
    if ($("out-storage")) $("out-storage").textContent = $("slider-storage").value + " MB";
    if ($("out-temp")) $("out-temp").textContent = (Number($("slider-temp").value) / 10).toFixed(1) + " C";
  }

  function applyGovernorUi() {
    const status = $("governor-status");
    if (!status) return;
    if (!engine) {
      status.textContent = t(prefs.lang || "en-IN", "nodeEngineOff");
      return;
    }
    try {
      const out = engineCall({
        op: "tick_hardware_governor",
        telemetry: {
          sampled_at_utc: nowSec(),
          battery_pct: Math.max(20, Math.min(100, Number($("slider-battery").value) || 20)),
          is_charging: false,
          thermal_celsius_tenths: Math.max(200, Math.min(390, Number($("slider-temp").value) || 300)),
          swarm_ram_used_mb: 90,
          storage_used_mb: Number($("slider-storage").value),
          link_type: $("toggle-offline-sim").checked ? "OfflineRadioOnly" : "WifiUnmetered",
          estimated_task_network_bytes: 0,
        },
      });
      status.textContent =
        (out.paused_by_governor ? "Paused to protect your phone" : "Running") +
        " | connection stage " + out.active_transport_stage +
        " | queued radio messages " + out.queued_in865_lora_frames;
    } catch (e) {
      status.textContent = errText(e);
    }
  }

  function testPrivateGroupUi() {
    const status = $("marmot-status");
    if (!status) return;
    if (!engine) {
      status.textContent = t(prefs.lang || "en-IN", "nodeEngineOff");
      return;
    }
    try {
      const room = "phone-test-" + nowSec();
      engineCall({ op: "create_whistleblower_room", room_id: room, now_utc: nowSec() });
      const frame = engineCall({ op: "encrypt_marmot_message", room_id: room, plaintext_utf8: "hello neighbours" });
      let replayBlocked = false;
      try {
        engineCall({ op: "decrypt_marmot_message", room_id: room, frame });
      } catch {
        replayBlocked = true;
      }
      status.textContent = replayBlocked
        ? "Private message locked and a replay was blocked"
        : "Private message locked, but replay protection needs attention";
    } catch (e) {
      status.textContent = errText(e);
    }
  }

  function testHiddenPostsUi() {
    const status = $("audit-status");
    if (!status) return;
    if (!engine) {
      status.textContent = t(prefs.lang || "en-IN", "nodeEngineOff");
      return;
    }
    try {
      const rep = engineCall({
        op: "audit_stage1_cache_censorship",
        suspect_endpoint_id: "stage1-swarm-cache",
        suspect_known_event_ids_hex: [],
        now_utc: nowSec(),
      });
      status.textContent = rep.censorship_confirmed
        ? "Some posts are being hidden by this server - it was set aside"
        : "No hidden posts found";
    } catch (e) {
      status.textContent = errText(e);
    }
  }

  // View navigation bindings (top pills, dock, back buttons, app cards)
  for (const el of document.querySelectorAll("[data-view]")) {
    el.addEventListener("click", () => {
      const next = el.dataset.view;
      if (!next) return;
      if (next === "profile") {
        profileTargetPubkey = String(profile.pubkeyHex || "").toLowerCase();
        profileTab = "posts";
      }
      switchView(next);
    });
  }

  for (const sub of document.querySelectorAll("[data-feed-filter]")) {
    sub.addEventListener("click", () => {
      feedFilter = sub.dataset.feedFilter || "all";
      for (const b of document.querySelectorAll("[data-feed-filter]")) {
        const active = b === sub;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
        b.toggleAttribute("focusgroupstart", active);
      }
      renderSocialFeed();
    });
  }

  $("btn-easy-view")?.addEventListener("click", () => {
    prefs.senior = !prefs.senior;
    saveJsonStorage("prefs", prefs);
    applyThemeAndSenior();
  });

  // 3-state Color Scheme & Palette selector (keeps popover open per MWG menu guidance)
  for (const btn of document.querySelectorAll("[data-color-scheme-opt]")) {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const next = normalizeColorScheme(btn.dataset.colorSchemeOpt);
      try {
        if (next === "light dark") localStorage.removeItem("color-scheme");
        else localStorage.setItem("color-scheme", next);
      } catch {}
      prefs.dark = next === "dark" ? true : next === "light" ? false : (typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: dark)").matches : true);
      saveJsonStorage("prefs", prefs);
      applyThemeAndSenior();
    });
  }
  for (const btn of document.querySelectorAll("[data-palette-opt]")) {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const next = normalizeThemePalette(btn.dataset.paletteOpt);
      try {
        localStorage.setItem("sion_palette_v1", next);
      } catch {}
      applyThemeAndSenior();
    });
  }
  window.addEventListener("storage", (e) => {
    if (e.key === "color-scheme" || e.key === "sion_palette_v1") applyThemeAndSenior();
  });
  if (typeof matchMedia === "function") {
    const mqDark = matchMedia("(prefers-color-scheme: dark)");
    const onMqChange = () => {
      if (getStoredColorScheme() === "light dark") applyThemeAndSenior();
    };
    if (typeof mqDark.addEventListener === "function") mqDark.addEventListener("change", onMqChange);
  }
  if ($("sel-inactivity-timeout")) {
    $("sel-inactivity-timeout").value = String(getIdleTimeoutMs());
    $("sel-inactivity-timeout").addEventListener("change", (e) => {
      const next = normalizeIdleTimeoutMs(e.target.value);
      try { localStorage.setItem(STORAGE_PREFIX + "idle_timeout_ms", String(next)); } catch {}
      if (unlockedSessionPin && profile.pubkeyHex) {
        sealTabSession(unlockedSessionPin, profile.pubkeyHex, next, inMemorySessionSealedAtMs).catch(() => null);
      }
      showToast(`Auto-lock set to ${Math.round(next / 60000)} minutes`);
    });
  }

  $("sel-language")?.addEventListener("change", (e) => {
    applyLanguage(e.target.value);
  });

  $("btn-add-story")?.addEventListener("click", () => {
    openSocialComposer();
  });

  $("btn-close-story")?.addEventListener("click", () => $("story-dialog")?.close());

  $("feed-search")?.addEventListener("input", (e) => {
    activeSearch = e.target.value || "";
    renderExploreFeed();
  });

  for (const chip of document.querySelectorAll("[data-trend]")) {
    chip.addEventListener("click", () => {
      const q = chip.textContent || chip.dataset.trend || "";
      if ($("feed-search")) $("feed-search").value = q;
      activeSearch = q;
      renderExploreFeed();
    });
  }

  // Composer media & submit bindings
  $("btn-social-camera")?.addEventListener("click", () => {
    if (!requireSignedIn("Sign in or create an account to attach media or post.")) return;
    openCamera("social");
  });
  $("btn-social-photo")?.addEventListener("click", () => {
    if (!requireSignedIn("Sign in or create an account to attach media or post.")) return;
    $("social-photo-input")?.click();
  });
  $("social-photo-input")?.addEventListener("change", (e) => {
    if (!requireSignedIn("Sign in or create an account to attach media or post.")) { e.target.value = ""; return; }
    processPhotoSelection("social", e.target.files?.[0]);
  });
  $("btn-social-voice")?.addEventListener("click", () => {
    if (!requireSignedIn("Sign in or create an account to attach media or post.")) return;
    toggleVoiceCapture("social");
  });
  $("btn-social-file")?.addEventListener("click", () => {
    if (!requireSignedIn("Sign in or create an account to attach video or PDF files.")) return;
    $("social-file-input")?.click();
  });
  $("social-file-input")?.addEventListener("change", async (e) => {
    if (!requireSignedIn("Sign in or create an account to attach video or PDF files.")) { e.target.value = ""; return; }
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const allowedTypes = new Set(["video/mp4", "video/webm", "application/pdf", "audio/ogg", "audio/mp4"]);
    const extMimeMap = {
      ".mp4": "video/mp4",
      ".m4a": "audio/mp4",
      ".webm": "video/webm",
      ".ogg": "audio/ogg",
      ".pdf": "application/pdf",
    };
    const lowerName = String(file.name || "").toLowerCase();
    const extMatch = Object.keys(extMimeMap).find((ext) => lowerName.endsWith(ext));
    const effectiveMime = allowedTypes.has(file.type) ? file.type : (extMatch ? extMimeMap[extMatch] : "");
    if (!effectiveMime) {
      showToast("Only MP4, WebM, OGG, M4A, or PDF files are supported");
      return;
    }
    if (file.size <= 0 || file.size > 12 * 1024 * 1024) {
      showToast("File must be between 1 byte and 12 MB");
      return;
    }
    if (!Array.isArray(draftMedia.social.extraAttachments)) draftMedia.social.extraAttachments = [];
    if (draftMedia.social.extraAttachments.length >= 3) {
      showToast("Maximum 3 extra attachments per post");
      return;
    }
    const buf = new Uint8Array(await file.arrayBuffer());
    const okMagic = (
      (effectiveMime === "application/pdf" && buf.length >= 5 && buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46 && buf[4] === 0x2d) ||
      (effectiveMime === "video/webm" && buf.length >= 4 && buf[0] === 0x1a && buf[1] === 0x45 && buf[2] === 0xdf && buf[3] === 0xa3) ||
      (effectiveMime === "audio/ogg" && buf.length >= 4 && buf[0] === 0x4f && buf[1] === 0x67 && buf[2] === 0x67 && buf[3] === 0x53) ||
      ((effectiveMime === "video/mp4" || effectiveMime === "audio/mp4") && buf.length >= 12 && buf[4] === 0x66 && buf[5] === 0x74 && buf[6] === 0x79 && buf[7] === 0x70)
    );
    if (!okMagic) {
      showToast("File contents do not match the selected media format");
      return;
    }
    const sha256 = await sha256HexAsync(buf);
    const attKind = effectiveMime === "application/pdf"
      ? "pdf"
      : (effectiveMime.startsWith("audio/") ? "audio" : "video");
    const defaultName = attKind === "pdf" ? "document.pdf" : (attKind === "audio" ? "audio.ogg" : "video.mp4");
    draftMedia.social.extraAttachments.push({
      kind: attKind,
      mimeType: effectiveMime,
      filename: sanitizeAttachmentFilename(file.name, defaultName),
      sizeBytes: file.size,
      sha256,
      bytes: buf,
    });
    updateAttachmentRow("social");
    showToast("Attachment ready — will be checked on post");
  });
  $("btn-social-clear-attach")?.addEventListener("click", () => {
    draftMedia.social = { imageDataUrl: "", imageSha: "", audioDataUrl: "", extraAttachments: [] };
    updateAttachmentRow("social");
  });

  $("btn-civic-camera")?.addEventListener("click", () => {
    if (!requireSignedIn("Sign in or create an account to attach media or file a report.")) return;
    openCamera("civic");
  });
  $("btn-civic-photo")?.addEventListener("click", () => {
    if (!requireSignedIn("Sign in or create an account to attach media or file a report.")) return;
    $("civic-photo-input")?.click();
  });
  $("civic-photo-input")?.addEventListener("change", (e) => {
    if (!requireSignedIn("Sign in or create an account to attach media or file a report.")) { e.target.value = ""; return; }
    processPhotoSelection("civic", e.target.files?.[0]);
  });
  $("btn-civic-voice")?.addEventListener("click", () => {
    if (!requireSignedIn("Sign in or create an account to attach media or file a report.")) return;
    toggleVoiceCapture("civic");
  });
  $("btn-civic-clear-attach")?.addEventListener("click", () => {
    draftMedia.civic = { imageDataUrl: "", imageSha: "", audioDataUrl: "" };
    updateAttachmentRow("civic");
  });

  $("btn-flip-cam")?.addEventListener("click", async () => {
    facingMode = facingMode === "environment" ? "user" : "environment";
    await openCamera(activeCameraCtx);
  });
  $("btn-close-cam")?.addEventListener("click", async () => {
    await stopCameraStream();
    $("camera-dialog")?.close();
  });
  $("btn-capture-shot")?.addEventListener("click", async () => {
    const video = $("camera-video");
    if (video && video.videoWidth > 0) {
      const canvas = document.createElement("canvas");
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      canvas.getContext("2d").drawImage(video, 0, 0);
      const blob = await new Promise((res) => canvas.toBlob(res, "image/jpeg", 0.85));
      if (blob) await processPhotoSelection(activeCameraCtx, blob);
    }
    await stopCameraStream();
    $("camera-dialog")?.close();
  });

  $("social-composer-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!requireSignedIn("Sign in or create an account to share a post.")) return;
    const text = $("social-text")?.value.trim() || "";
    const dm = draftMedia.social;
    const extras = Array.isArray(dm.extraAttachments) ? dm.extraAttachments : [];
    if (!text && !dm.imageDataUrl && !dm.audioDataUrl && extras.length === 0) return;

    const wardRec = getSelectedWardRecord();
    const tags = [
      ["ward", wardRec.ward?.id || wardRec.id || "IN-KA-BLR-W148"],
      ["author", profile.name],
    ];
    if (dm.imageDataUrl) {
      try {
        const b64 = String(dm.imageDataUrl).includes(",") ? String(dm.imageDataUrl).split(",")[1] : "";
        const upRes = await fetch("/api/compliance/v1/media/upload", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            image_base64: b64,
            ai_declared: Boolean($("social-ai-flag")?.checked),
          }),
        });
        if (!upRes.ok) {
          showToast("Photo could not be uploaded for safety check");
          return;
        }
        const upBody = await upRes.json();
        const isQuarantined = upBody?.quarantined !== false;
        if (upBody?.sha256_hex && /^[0-9a-f]{64}$/.test(String(upBody.sha256_hex))) {
          const shaHex = String(upBody.sha256_hex);
          if (isQuarantined) {
            // SECURITY: NEVER publish unreviewed image bytes or ["x", shaHex] to the public relay while quarantined.
            if (localQuarantinedPreviews.size >= 32) {
              localQuarantinedPreviews.delete(localQuarantinedPreviews.keys().next().value);
            }
            localQuarantinedPreviews.set(shaHex, dm.imageDataUrl);
            tags.push(["quarantined-media", shaHex, "image/webp", "photo.webp"]);
          } else {
            tags.push(["x", shaHex]);
            const promotedMime = /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/.test(String(upBody?.mime_type || ""))
              ? String(upBody.mime_type)
              : "image/png";
            tags.push(["imeta", `url /api/cdn/blossom/${shaHex}`, `m ${promotedMime}`, `x ${shaHex}`, "alt Neighborhood photo"]);
          }
        }
        showToast("Photo queued for safety review before showing publicly");
      } catch {
        showToast("Photo upload needs a secure connection");
        return;
      }
    }
    for (const att of extras) {
      try {
        const chunks = [];
        for (let off = 0; off < att.bytes.length; off += 0x8000) {
          chunks.push(String.fromCharCode(...att.bytes.subarray(off, off + 0x8000)));
        }
        const b64 = btoa(chunks.join(""));
        const upRes = await fetch("/api/compliance/v1/media/upload", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            media_base64: b64,
            mime_type: att.mimeType,
            filename: att.filename,
            ai_declared: Boolean($("social-ai-flag")?.checked),
          }),
        });
        if (!upRes.ok) {
          showToast(`${att.filename} could not be uploaded for safety check`);
          return;
        }
        const upBody = await upRes.json();
        const shaHex = /^[0-9a-f]{64}$/.test(String(upBody?.sha256_hex || "")) ? String(upBody.sha256_hex) : att.sha256;
        if (upBody?.quarantined === false) {
          tags.push(["x", shaHex]);
          const promotedMime = /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/.test(String(upBody?.mime_type || ""))
            ? String(upBody.mime_type)
            : att.mimeType;
          tags.push(["imeta", `url /api/cdn/blossom/${shaHex}`, `m ${promotedMime}`, `x ${shaHex}`, `size ${att.sizeBytes}`, `filename ${att.filename}`]);
        } else {
          // Do NOT push ["x", shaHex] while quarantined — it triggers legacy image fallback (404 <img>).
          tags.push(["quarantined-media", shaHex, att.mimeType, att.filename]);
          showToast(`${att.filename} queued for safety review before public display`);
        }
      } catch {
        showToast(`${att.filename} upload needs a secure connection`);
        return;
      }
    }
    if (dm.audioDataUrl) tags.push(["audio", dm.audioDataUrl]);
    if ($("social-ai-flag")?.checked) tags.push(["sgi", "ai-generated"]);
    if (composerQuotePost && isValidNostrEventId(composerQuotePost.id)) {
      tags.push(["q", composerQuotePost.id, "", composerQuotePost.pubkey || ""]);
      if (isValidNostrEventId(composerQuotePost.pubkey)) tags.push(["p", composerQuotePost.pubkey, "", "quote"]);
    }
    if (composerGate.logged_in_only) {
      tags.push(["sion-visibility", "logged_in"]);
    }

    const pendingGate = { ...composerGate };
    const hasCustomGate = pendingGate.reply_mode !== "anyone" || pendingGate.allow_quotes === false || pendingGate.logged_in_only;

    const ev = await signWithGuardianOrLocal(1, tags, text);
    ingestNostrEvent(ev);
    $("social-text").value = "";
    if ($("social-ai-flag")) $("social-ai-flag").checked = false;
    draftMedia.social = { imageDataUrl: "", imageSha: "", audioDataUrl: "", extraAttachments: [] };
    updateAttachmentRow("social");
    composerQuotePost = null;
    if ($("social-quote-preview")) $("social-quote-preview").hidden = true;
    composerGate = defaultInteractionGate("");
    refreshComposerInteractionLabel();
    if ($("social-composer-form")) $("social-composer-form").hidden = true;
    await relay.publish(ev);
    if (hasCustomGate) {
      await publishPostInteractionGate(ev.id, pendingGate);
    }
    showToast("Published to Feed");
  });

  // Civic Fix form listeners
  $("role-resident-btn")?.addEventListener("click", () => {
    activeRole = "resident";
    $("role-resident-btn").classList.add("active");
    $("role-visitor-btn")?.classList.remove("active");
  });
  $("role-visitor-btn")?.addEventListener("click", () => {
    activeRole = "visitor";
    $("role-visitor-btn").classList.add("active");
    $("role-resident-btn")?.classList.remove("active");
  });
  $("loc-state")?.addEventListener("change", (e) => populateCities(e.target.value));
  $("loc-city")?.addEventListener("change", (e) => populateWards($("loc-state").value, e.target.value));
  $("loc-ward")?.addEventListener("change", (e) => {
    if ($("custom-loc-row")) $("custom-loc-row").hidden = e.target.value !== "__custom__";
    checkDuplicateIssue();
  });
  $("issue-title")?.addEventListener("input", checkDuplicateIssue);
  $("issue-category")?.addEventListener("change", checkDuplicateIssue);

  $("civic-report-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!requireSignedIn("Sign in or create an account to file a civic report.")) return;
    const title = $("issue-title")?.value.trim() || "";
    const summary = $("issue-description")?.value.trim() || "";
    if (!title && !summary) return;
    const category = $("issue-category")?.value || "safety";
    const wardRec = getSelectedWardRecord();
    const wardId = wardRec.ward?.id || wardRec.id || "IN-KA-BLR-W148";
    const geohash7 = wardRec.ward?.geohash7 || wardRec.geohash7 || "tdr1v9q";
    const dm = draftMedia.civic;
    const ruleId = category === "sewage" ? "INFRA_SEWAGE_001" : category === "road" ? "INFRA_POTHOLE_002" : "";
    let engineIssueId = "";
    if (engine) {
      try {
        if (ruleId && dm.webpBase64 && dm.rgbPreviewBase64) {
          const out = engineCall({
            op: "submit_photo_report",
            statutory_rule_id: ruleId,
            title: title || summary.slice(0, 64),
            summary: summary || title,
            geohash_7: geohash7,
            raw_image_base64: dm.webpBase64,
            rgb_width: 36,
            rgb_height: 32,
            rgb_preview_base64: dm.rgbPreviewBase64,
            now_utc: nowSec(),
          });
          if (out.action === "PROMPT_ONE_TAP_COSIGN") {
            $("dup-summary").textContent = "A similar report already exists nearby. Please add your +1 to it instead.";
            $("dup-prompt").hidden = false;
            showToast("Similar report found nearby");
            return;
          }
          engineIssueId = out.created_issue_id || "";
          persistDedupIndex();
        } else if (dm.audioB64 && dm.audioMime) {
          const out = engineCall({
            op: "submit_voice_report",
            bcp47_lang: prefs.lang || "en-IN",
            geohash_7: geohash7,
            duration_ms: dm.audioMs || 5000,
            audio_mime_type: dm.audioMime,
            audio_base64: dm.audioB64,
            transcript_hint: dm.transcript || null,
            now_utc: nowSec(),
          });
          engineIssueId = (out.issue && out.issue.issue_id) || "";
        }
      } catch (err) {
        showToast("Duplicate check skipped: " + errText(err));
      }
    }
    const issueId = "iss-" + Date.now();
    const mediaSha = dm.imageSha || "cd".repeat(32);

    let resolvedRuleId = category;
    let zkProofRef = null;
    if (!engine) {
      showToast("Privacy engine still loading — cannot generate residency proof");
      return;
    }
    try {
      const stateCode = wardId.split("-").slice(0, 2).join("-");
      resolvedRuleId = engineCall({
        op: "resolve_statutory_rule_id",
        state_code: stateCode,
        category,
      }).rule_id || category;
      zkProofRef = engineCall({
        op: "generate_residency_dleq_proof",
        ward_id: wardId,
        scope_id: issueId,
      });
    } catch (err) {
      showToast("Residency proof error: " + errText(err));
      return;
    }

    const deptByCategory = {
      sewage: ["BWSSB_Executive_Engineer", "BBMP_Ward_Health_Officer"],
      road: ["BBMP_Road_Infrastructure_AE"],
      pothole: ["BBMP_Road_Infrastructure_AE"],
      water: ["WATER_BOARD_EXECUTIVE_ENGINEER"],
      waste: ["MUNICIPAL_HEALTH_OFFICER"],
      power: ["DISCOM_ASSISTANT_ENGINEER"],
      streetlight: ["MUNICIPAL_ELECTRICAL_ENGINEER"],
    };
    const depts = deptByCategory[String(category).toLowerCase()] || ["MUNICIPAL_WARD_ENGINEER"];

    const payload = buildGroundIssueContent({
      issueId,
      wardId,
      geohash7,
      ruleId: resolvedRuleId,
      title: title || summary.slice(0, 64),
      summary: summary || title,
      createdAtUtc: Math.floor(Date.now() / 1000),
      mediaSha256Hex: mediaSha,
      dhashHex: mediaSha.slice(0, 16),
      pubkeyHex: profile.pubkeyHex,
      depts,
      zkProofRef,
    });

    const tags = [
      ["d", issueId],
      ["g", geohash7],
      ["ward", wardId],
      ["cat", category],
      ["role", activeRole],
      ["title", title || summary.slice(0, 64)],
      ["author", profile.name],
    ];
    if (engineIssueId) tags.push(["engine_issue", engineIssueId]);
    if (dm.imageDataUrl) tags.push(["image", dm.imageDataUrl]);
    if (dm.audioDataUrl) tags.push(["audio", dm.audioDataUrl]);

    const ev = await signWithGuardianOrLocal(30880, tags, JSON.stringify(payload));
    ingestNostrEvent(ev);
    contrib.civicReports = Number(contrib.civicReports || 0) + 1;
    saveJsonStorage("contrib", contrib);
    renderContributionsTable();
    $("issue-title").value = "";
    $("issue-description").value = "";
    draftMedia.civic = { imageDataUrl: "", imageSha: "", audioDataUrl: "" };
    updateAttachmentRow("civic");
    $("dup-prompt").hidden = true;
    await relay.publish(ev);
    showToast("Civic Fix ticket recorded");
  });

  // Polls & Bazaar
  for (const btn of document.querySelectorAll("[data-poll-opt]")) {
    btn.addEventListener("click", async () => {
      if (!requireSignedIn("Sign in or create an account to vote in polls.")) return;
      const opt = btn.dataset.pollOpt;
      if (pollVotes.voted === opt) return;
      pollVotes.voted = opt;
      if (opt === "1") pollVotes.opt1 += 1;
      if (opt === "2") pollVotes.opt2 += 1;
      saveJsonStorage("pollVotes", pollVotes);
      updatePollUi();
      showToast("Vote recorded");
      let ev = null;
      if (engine && guardianEnrolled) {
        try {
          ev = await signWithGuardianOrLocal(1018, [["opt", opt]], opt);
        } catch {
          ev = null;
        }
      }
      if (!ev && engine) {
        try {
          const pollId = sha256Hex(new TextEncoder().encode("sion-poll-weekly-1"));
          ev = engineCall({ op: "cast_poll_vote", poll_event_id_hex: pollId, option_code: "opt" + opt, now_utc: nowSec() }).signed_event;
        } catch {
          ev = null;
        }
      }
      if (!ev) {
        ev = await signWithGuardianOrLocal(1018, [["opt", opt]], opt);
      }
      await relay.publish(ev);
    });
  }

  $("btn-sponsor-cta")?.addEventListener("click", () => {
    if (!requireSignedIn("Sign in or create an account to support local sponsors.")) return;
    try {
      if (localStorage.getItem("sion_age_tier_v1") === "minor_under18") {
        showToast("Rewards and payouts are locked for under-18 accounts.");
        return;
      }
    } catch {}
    creditsBalance += 40;
    saveJsonStorage("credits", creditsBalance);
    updatePollUi();
    showToast("+40 neighborhood credits added");
  });

  $("btn-run-diagnostics")?.addEventListener("click", runDiagnosticsUi);
  $("btn-apply-governor")?.addEventListener("click", applyGovernorUi);
  $("btn-test-marmot")?.addEventListener("click", testPrivateGroupUi);
  $("btn-test-audit")?.addEventListener("click", testHiddenPostsUi);
  for (const id of ["slider-battery", "slider-storage", "slider-temp"]) {
    $(id)?.addEventListener("input", updateSliderOutputs);
  }

  // Segmented sub-tabs (Civic Fix, Bazaar, Node, Chat, New Chat)
  for (const tab of document.querySelectorAll("[data-seg-target]")) {
    tab.addEventListener("click", () => {
      const group = tab.closest("[data-seg-group]")?.dataset.segGroup;
      const targetId = tab.dataset.segTarget;
      if (!group || !targetId) return;
      for (const b of document.querySelectorAll(`[data-seg-group="${group}"] [data-seg-target]`)) {
        const active = b === tab;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      }
      for (const pane of document.querySelectorAll(`[data-seg-pane="${group}"]`)) {
        pane.hidden = pane.id !== targetId;
      }
    });
  }

  $("btn-air-mode")?.addEventListener("click", () => {
    prefs.air = !prefs.air;
    saveJsonStorage("prefs", prefs);
    applyThemeAndSenior();
    showToast(prefs.air ? "SiON Air low-data mode ON" : "SiON Air mode OFF");
  });

  let activeMenuAnchor = null;
  let activeMenuPreferAbove = false;
  let menuWasOpenOnDown = false;
  function positionAccountMenuPopover() {
    const pop = $("header-menu-popover");
    if (!pop || !activeMenuAnchor) return;
    const rect = activeMenuAnchor.getBoundingClientRect();
    const pw = pop.offsetWidth || 272;
    const ph = pop.offsetHeight || 360;
    let top = activeMenuPreferAbove ? rect.top - ph - 8 : rect.bottom + 8;
    if (top < 8) top = Math.min(window.innerHeight - ph - 8, rect.bottom + 8);
    if (top + ph > window.innerHeight - 8) top = Math.max(8, rect.top - ph - 8);
    let left = activeMenuPreferAbove ? rect.left : rect.right - pw;
    left = Math.min(window.innerWidth - pw - 8, Math.max(8, left));
    pop.style.top = Math.round(top) + "px";
    pop.style.left = Math.round(left) + "px";
    pop.style.right = "auto";
    pop.style.bottom = "auto";
  }
  function openAccountMenuPopover(anchorBtn, preferAbove) {
    const pop = $("header-menu-popover");
    if (!pop || !anchorBtn) return;
    activeMenuAnchor = anchorBtn;
    activeMenuPreferAbove = Boolean(preferAbove);
    try {
      if (typeof pop.showPopover === "function") pop.showPopover();
      else pop.hidden = false;
    } catch {}
    positionAccountMenuPopover();
    pop.querySelector("button")?.focus?.();
  }
  function bindAccountMenuTrigger(btn, preferAbove) {
    if (!btn) return;
    btn.addEventListener("pointerdown", () => {
      const pop = $("header-menu-popover");
      let isOpen = false;
      try { isOpen = Boolean(pop && typeof pop.matches === "function" && pop.matches(":popover-open")); } catch {}
      menuWasOpenOnDown = isOpen;
    });
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (menuWasOpenOnDown) {
        menuWasOpenOnDown = false;
        try { $("header-menu-popover")?.hidePopover?.(); } catch {}
        return;
      }
      openAccountMenuPopover(ev.currentTarget, preferAbove);
    });
  }
  bindAccountMenuTrigger($("btn-header-menu"), false);
  bindAccountMenuTrigger($("btn-rail-account-menu"), true);
  window.addEventListener("resize", () => {
    const pop = $("header-menu-popover");
    try { if (pop?.matches?.(":popover-open")) positionAccountMenuPopover(); } catch {}
    const rpop = $("reaction-popover");
    try { if (rpop?.matches?.(":popover-open")) rpop.hidePopover?.(); } catch {}
  });
  window.addEventListener("scroll", () => {
    const pop = $("header-menu-popover");
    try { if (pop?.matches?.(":popover-open")) positionAccountMenuPopover(); } catch {}
    const rpop = $("reaction-popover");
    try { if (rpop?.matches?.(":popover-open")) rpop.hidePopover?.(); } catch {}
  }, { passive: true });

  function openSocialComposer() {
    if (!requireSignedIn("Sign in or create an account to share a post.")) return;
    if (activeView !== "feed") switchView("feed");
    const form = $("social-composer-form");
    if (form) form.hidden = false;
    $("social-text")?.focus();
  }

  $("btn-inline-composer-trigger")?.addEventListener("click", openSocialComposer);
  $("btn-inline-composer-post")?.addEventListener("click", openSocialComposer);
  $("btn-mobile-fab")?.addEventListener("click", openSocialComposer);
  $("btn-social-cancel")?.addEventListener("click", () => {
    if ($("social-composer-form")) $("social-composer-form").hidden = true;
  });

  $("rail-search-input")?.addEventListener("input", (e) => {
    const val = e.target.value || "";
    activeSearch = val;
    if ($("feed-search")) $("feed-search").value = val;
    if (activeView !== "explore") switchView("explore");
    renderExploreFeed();
  });
  $("btn-rail-civic-fix")?.addEventListener("click", () => {
    switchView("civic-fix");
    document.querySelector('[data-seg-group="civic"] [data-seg-target="civic-report-form"]')?.click();
  });

  $("btn-rail-post")?.addEventListener("click", openSocialComposer);

  $("btn-open-new-chat")?.addEventListener("click", () => {
    if (!requireSignedIn("Sign in or create an account to start a private chat.")) return;
    $("new-chat-dialog")?.showModal?.();
  });
  $("btn-close-new-chat")?.addEventListener("click", () => $("new-chat-dialog")?.close?.());
  async function resolveRecipientPubkeyHex(rawInput) {
    const raw = String(rawInput || "").trim();
    if (!raw) return null;
    if (/^[0-9a-fA-F]{64}$/.test(raw)) return raw.toLowerCase();
    // Trust boundary: NEVER resolve untrusted kind:0 display names or bare NIP-05 local parts.
    // Only accept authoritative same-origin /.well-known/nostr.json lookup for @handle or local@<this-host>.
    const clean = raw.replace(/^@/, "").toLowerCase();
    let localName = clean;
    if (clean.includes("@")) {
      const parts = clean.split("@");
      if (parts.length !== 2) return null;
      const [namePart, domainPart] = parts;
      if (domainPart !== String(window.location.hostname || "").toLowerCase()) return null;
      localName = namePart;
    }
    if (!/^[a-z0-9._-]{1,64}$/.test(localName)) return null;
    try {
      const resp = await fetch(`/.well-known/nostr.json?name=${encodeURIComponent(localName)}`, { cache: "no-store" });
      if (resp.ok) {
        const data = await resp.json();
        const pk = String(data?.names?.[localName] || "").trim().toLowerCase();
        if (/^[0-9a-f]{64}$/.test(pk)) return pk;
      }
    } catch {}
    return null;
  }

  $("btn-nc-start-dm")?.addEventListener("click", async () => {
    const v = $("dm-recipient-input")?.value.trim();
    if (!v) { showToast("Enter a @handle or 64-character public ID"); return; }
    const resolved = await resolveRecipientPubkeyHex(v);
    if (!resolved) {
      showToast("Handle not found — enter their 64-character public ID.");
      return;
    }
    if ($("dm-recipient-input")) $("dm-recipient-input").value = resolved;
    $("new-chat-dialog")?.close?.();
    const dmTab = document.querySelector('[data-seg-group="chat"] [data-seg-target="chat-pane-direct"]');
    dmTab?.click();
    $("dm-msg-input")?.focus();
  });
  $("btn-nc-scan-qr")?.addEventListener("click", () => {
    $("new-chat-dialog")?.close?.();
    if (typeof openQrScannerRef === "function") {
      openQrScannerRef((parsed) => {
        const raw = typeof parsed === "string" ? parsed : (parsed?.uri || parsed?.raw || "");
        if (raw && $("chat-invite-input")) {
          $("chat-invite-input").value = raw;
          showToast("Invite code scanned — tap Invite to join");
        }
      });
    }
  });

  // Profile & Duress PIN Vault (Guests open dismissible Sign-In dialog)
  function setSettingsTab(tabName = "account") {
    const allowed = ["account", "security", "moderation", "preferences"];
    const active = allowed.includes(tabName) ? tabName : "account";
    for (const btn of document.querySelectorAll("[data-settings-tab]")) {
      const isSel = btn.dataset.settingsTab === active;
      btn.setAttribute("aria-selected", String(isSel));
      btn.toggleAttribute("focusgroupstart", isSel);
    }
    for (const key of allowed) {
      const panel = $(`settings-panel-${key}`);
      if (!panel) continue;
      if (key === active) {
        panel.hidden = false;
        panel.setAttribute("tabindex", "0");
      } else {
        panel.hidden = "until-found";
        panel.removeAttribute("tabindex");
      }
    }
    if (active === "moderation") renderMutedWordsDialog();
    if (active === "security") refreshVaultStatusPills();
  }

  function openSettingsDialog(tabName = "account") {
    if (!isSignedIn()) {
      requireSignedIn("Sign in or create an account to comment, post, and customize SiON.");
      return;
    }
    updateHeaderAvatar();
    if ($("toggle-beta-optin")) $("toggle-beta-optin").checked = Boolean(betaOptIn);
    clearDialogFeedback("vault-feedback");
    refreshVaultStatusPills();
    renderMutedWordsDialog();
    setSettingsTab(tabName);
    const dlg = $("vault-dialog");
    if (dlg && typeof dlg.showModal === "function" && !dlg.open) dlg.showModal();
  }

  for (const btn of document.querySelectorAll("[data-settings-tab]")) {
    btn.addEventListener("click", () => {
      setSettingsTab(btn.dataset.settingsTab || "account");
    });
  }
  for (const panel of document.querySelectorAll(".settings-panel")) {
    panel.addEventListener("beforematch", () => {
      const key = panel.id.replace("settings-panel-", "");
      setSettingsTab(key);
    });
  }

  $("btn-open-account")?.addEventListener("click", () => {
    try { $("header-menu-popover")?.hidePopover?.(); } catch {}
    openSettingsDialog("account");
  });
  $("btn-close-vault")?.addEventListener("click", () => $("vault-dialog")?.close());
  $("vault-dialog")?.addEventListener("close", () => clearDialogFeedback("vault-feedback"));
  $("advanced-dialog")?.addEventListener("close", () => clearDialogFeedback("adv-feedback"));
  async function publishProfileKind0() {
    if (!isSignedIn() || !/^[0-9a-f]{64}$/i.test(profile.pubkeyHex || "")) return;
    const cleanHandle = String(profile.handle || "").trim().replace(/^@+/, "").toLowerCase();
    const meta = {
      name: profile.name,
      display_name: profile.name,
      handle: cleanHandle ? `@${cleanHandle}` : (profile.handle || "@neighbor"),
    };
    if (/^[a-z0-9][a-z0-9_-]{1,22}[a-z0-9]$/.test(cleanHandle)) {
      meta.nip05 = `${cleanHandle}@sionhub.com`;
    }
    const createdAt = nowSec();
    setBoundedAuthorProfile(profile.pubkeyHex, {
      name: meta.name,
      handle: meta.handle,
      createdAt,
    });
    let updated = false;
    for (const p of socialPosts) {
      if (p.pubkey === profile.pubkeyHex) {
        p.authorName = meta.name;
        p.handle = meta.handle;
        updated = true;
      }
    }
    if (updated) {
      scheduleRender({ focused: true, social: true, explore: true });
    }
    const ev = await signWithGuardianOrLocal(0, [], JSON.stringify(meta));
    await relay.publish(ev);
  }

  async function syncAssignedHandleFromGuardian({ publishIfChanged = true } = {}) {
    if (!isSignedIn() || !/^[0-9a-f]{64}$/i.test(profile.pubkeyHex || "")) return;
    try {
      const pk = profile.pubkeyHex.toLowerCase();
      const resp = await fetch(`/api/guardian/handles/by-pubkey?pubkey=${encodeURIComponent(pk)}`, { cache: "no-store" });
      if (!resp.ok) return;
      const data = await resp.json();
      if (!data?.found || typeof data.handle !== "string" || !data.handle.trim()) return;
      const rawHandle = data.handle.trim().toLowerCase();
      const authHandle = "@" + rawHandle;
      const oldHandleNoAt = String(profile.handle || "").trim().replace(/^@+/, "").toLowerCase();
      const handleChanged = String(profile.handle || "").trim().toLowerCase() !== authHandle;
      if (handleChanged) {
        profile.handle = authHandle;
        if (
          !profile.name ||
          profile.name === "Neighborhood Member" ||
          profile.name === "Citizen" ||
          profile.name.toLowerCase() === oldHandleNoAt
        ) {
          profile.name = rawHandle;
        }
        persistProfileSafe();
        updateHeaderAvatar();
      }
      setBoundedAuthorProfile(profile.pubkeyHex, {
        name: profile.name,
        handle: authHandle,
        createdAt: nowSec(),
      });
      let updated = false;
      for (const p of socialPosts) {
        if (p.pubkey === profile.pubkeyHex) {
          if (p.authorName !== profile.name || p.handle !== authHandle) {
            p.authorName = profile.name;
            p.handle = authHandle;
            updated = true;
          }
        }
      }
      if (updated) {
        scheduleRender({ focused: true, social: true, explore: true });
      }
      if (handleChanged && publishIfChanged) {
        publishProfileKind0().catch(() => null);
      }
      const savedRpId = loadJsonStorage("passkey_rp_id", "");
      if (savedRpId) {
        signalPasskeyUserDetails({
          rpId: savedRpId,
          pubkeyHex: profile.pubkeyHex,
          handle: profile.handle,
          displayName: profile.name,
        }).catch(() => null);
      }
    } catch {}
  }

  $("btn-save-profile")?.addEventListener("click", async () => {
    profile.name = ($("profile-name")?.value.trim() || "Neighborhood Member").slice(0, 40);
    profile.handle = ($("profile-handle")?.value.trim() || "@neighbor").slice(0, 32);
    persistProfileSafe();
    updateHeaderAvatar();
    setDialogFeedback("vault-feedback", "✓ Profile saved!", "ok");
    const savedRpId = loadJsonStorage("passkey_rp_id", "");
    if (savedRpId && profile.pubkeyHex) {
      signalPasskeyUserDetails({
        rpId: savedRpId,
        pubkeyHex: profile.pubkeyHex,
        handle: profile.handle,
        displayName: profile.name,
      }).catch(() => null);
    }
    try {
      await publishProfileKind0();
    } catch (e) {
      setDialogFeedback("vault-feedback", "Saved locally — could not publish to feed right now.", "warn");
    }
  });

  $("pin-primary")?.addEventListener("input", () => {
    const v = $("pin-primary").value || "";
    const lbl = $("pin-strength-label");
    if (!lbl) return;
    const lang = prefs.lang || "en-IN";
    if (!v) { lbl.textContent = ""; return; }
    const mixed = /[a-z]/.test(v) && /[A-Z0-9\W]/.test(v);
    if (v.length >= 12 || (v.length >= 9 && mixed)) lbl.textContent = t(lang, "passphraseStrengthStrong");
    else if (v.length >= 8) lbl.textContent = t(lang, "passphraseStrengthFair");
    else lbl.textContent = t(lang, "passphraseStrengthWeak");
  });

  $("btn-copy-invite")?.addEventListener("click", async () => {
    if (!myKeyPackageJson) ensureChatKeyPackage();
    try {
      await navigator.clipboard.writeText(myKeyPackageJson);
      showToast("Invite code copied");
    } catch {
      $("chat-my-code-box")?.select();
      showToast("Press copy on the selected code");
    }
  });

  $("btn-create-chat-room")?.addEventListener("click", () => {
    if (!requireSignedIn("Sign in or create an account to create a Private Chat group.")) return;
    if (!engine) { showToast(t(prefs.lang || "en-IN", "nodeEngineOff")); return; }
    const roomId = ($("chat-room-name")?.value.trim() || ("ward-group-" + nowSec())).slice(0, 40);
    try {
      const res = engineCall({ op: "create_whistleblower_room", room_id: roomId, now_utc: nowSec() });
      chatRooms.set(roomId, { room_id: roomId, epoch: 0, blinded_h_tag: res.blinded_h_tag, member_count: 1 });
      activeChatRoom = roomId;
      $("chat-room-name").value = "";
      renderChatRooms();
      renderChatMessages();
      showToast("Created group: " + roomId);
    } catch (e) {
      showToast(errText(e));
    }
  });

  $("btn-invite-member")?.addEventListener("click", async () => {
    if (!requireSignedIn("Sign in or create an account to invite members.")) return;
    if (!engine || !activeChatRoom) { showToast("Create or select a group first"); return; }
    const kpJson = $("chat-invite-input")?.value.trim() || "";
    if (!kpJson) return;
    try {
      const inv = engineCall({
        op: "invite_marmot_member",
        room_id: activeChatRoom,
        key_package_public_json: kpJson,
        now_utc: nowSec(),
      });
      const r = chatRooms.get(activeChatRoom);
      if (r) { r.epoch = inv.epoch; r.blinded_h_tag = inv.blinded_h_tag; r.member_count += 1; }
      const welcomeEv = await signWithGuardianOrLocal(444, [["room", activeChatRoom]], JSON.stringify(inv.welcome_frame));
      await relay.publish(welcomeEv);
      const commitJson = JSON.stringify(inv.commit_frame);
      seenSentFrameSigs.add(commitJson.slice(0, 120));
      const commitEv = await signWithGuardianOrLocal(445, [["h", inv.blinded_h_tag]], commitJson);
      await relay.publish(commitEv);
      if (p2pChannel && p2pChannel.readyState === "open") {
        p2pChannel.send(JSON.stringify({ type: "event", event: welcomeEv }));
      }
      $("chat-invite-input").value = "";
      renderChatRooms();
      showToast("Encrypted invite sent");
    } catch (e) {
      showToast(errText(e));
    }
  });

  $("chat-msg-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!requireSignedIn("Sign in or create an account to send private messages.")) return;
    if (!engine || !activeChatRoom) { showToast("Create or join a group first"); return; }
    const text = $("chat-msg-input")?.value.trim() || "";
    if (!text) return;
    try {
      const frame = engineCall({ op: "encrypt_marmot_message", room_id: activeChatRoom, plaintext_utf8: text });
      const content = JSON.stringify(frame);
      seenSentFrameSigs.add(content.slice(0, 120));
      const r = chatRooms.get(activeChatRoom);
      const ev = await signWithGuardianOrLocal(445, [["h", r ? r.blinded_h_tag : "group"]], content);
      pushChatMessage(activeChatRoom, "You", text, true);
      $("chat-msg-input").value = "";
      await relay.publish(ev);
      if (p2pChannel && p2pChannel.readyState === "open") {
        p2pChannel.send(JSON.stringify({ type: "event", event: ev }));
      }
    } catch (err) {
      showToast(errText(err));
    }
  });

  $("btn-p2p-connect")?.addEventListener("click", async () => {
    if (!requireSignedIn("Sign in or create an account to connect directly.")) return;
    const peerCode = ($("p2p-peer-input")?.value.trim() || "").toUpperCase();
    if (!peerCode) return;
    try {
      await fetchIceConfig();
      const pc = ensureP2pPeer(peerCode);
      const ch = pc.createDataChannel("sion-p2p");
      attachP2pChannel(ch);
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      sendP2pSignal(peerCode, { kind: "offer", sdp: offer });
      if ($("p2p-status")) $("p2p-status").textContent = "Connecting to " + peerCode + "...";
    } catch (err) {
      showToast(errText(err));
    }
  });

  $("btn-p2p-share-posts")?.addEventListener("click", () => {
    if (!requireSignedIn("Sign in or create an account to share posts directly.")) return;
    if (!p2pChannel || p2pChannel.readyState !== "open") {
      showToast("Connect directly to another phone first");
      return;
    }
    let sent = 0;
    for (const ev of recentSignedEvents.slice(-15)) {
      p2pChannel.send(JSON.stringify({ type: "event", event: ev }));
      sent += 1;
    }
    showToast("Sent " + sent + " posts directly");
  });

  $("btn-p2p-loopback")?.addEventListener("click", async () => {
    const status = $("p2p-status");
    try {
      const a = new RTCPeerConnection({ iceServers: [] });
      const b = new RTCPeerConnection({ iceServers: [] });
      const chA = a.createDataChannel("loop");
      a.addEventListener("icecandidate", (e) => { if (e.candidate) b.addIceCandidate(e.candidate); });
      b.addEventListener("icecandidate", (e) => { if (e.candidate) a.addIceCandidate(e.candidate); });
      b.addEventListener("datachannel", (e) => {
        e.channel.addEventListener("message", (m) => {
          if (status) status.textContent = "Direct phone link ready (" + m.data + ")";
          a.close();
          b.close();
        });
      });
      chA.addEventListener("open", () => chA.send("OK"));
      const offer = await a.createOffer();
      await a.setLocalDescription(offer);
      await b.setRemoteDescription(offer);
      const answer = await b.createAnswer();
      await b.setLocalDescription(answer);
      await a.setRemoteDescription(answer);
    } catch (e) {
      if (status) status.textContent = errText(e);
    }
  });

  const dynamicPolls = [];
  const dmMessages = [];
  const peerKeyPackages = new Map();
  const marmotDmRooms = new Map(); // peerPk -> { roomId, sentCount }

  async function publishEncryptedPrivateFollows() {
    if (!engine || !profile?.secretKeyHex || !isSignedIn()) return;
    const validHex = Array.from(following).filter((pk) => /^[0-9a-f]{64}$/i.test(pk)).map((pk) => pk.toLowerCase());
    const enc = engineCall({ op: "encrypt_private_follows", pubkeys: validHex });
    if (!enc?.ciphertext) return;
    const ts = Math.max(nowSec(), privateFollowsUpdatedAt + 1);
    privateFollowsUpdatedAt = ts;
    saveJsonStorage("private_follows_updated_at", ts);
    const ev = await signWithGuardianOrLocal(30000, [["d", "sion-private-follows"]], enc.ciphertext);
    seenEventIds.add(ev.id);
    await relay.publish(ev);
  }

  async function publishOwnMarmotKeyPackage() {
    if (!engine || !isSignedIn()) return;
    try {
      const kp = engineCall({ op: "create_marmot_key_package", now_utc: nowSec() });
      if (!kp?.key_package_public_json) return;
      const ev = await signWithGuardianOrLocal(443, [["d", String(kp.key_package_id || "default")]], kp.key_package_public_json);
      seenEventIds.add(ev.id);
      await relay.publish(ev);
    } catch {}
  }

  function appendDmMessage(fromLabel, text) {
    dmMessages.push({ from: fromLabel, text: String(text || "").slice(0, 500) });
    const box = $("dm-msg-list");
    if (!box) return;
    box.textContent = "";
    for (const m of dmMessages.slice(-40)) {
      const row = document.createElement("div");
      row.className = "micro-muted";
      row.textContent = m.from + ": " + m.text;
      box.appendChild(row);
    }
  }

  function renderDynamicPolls() {
    const box = $("poll-dynamic-list");
    if (!box) return;
    box.textContent = "";
    for (const poll of dynamicPolls.slice(0, 10)) {
      const card = document.createElement("div");
      card.className = "horizon-card poll-card";
      const h = document.createElement("h3");
      h.className = "poll-question";
      h.textContent = poll.question;
      card.appendChild(h);
      const wrap = document.createElement("div");
      wrap.className = "poll-options";
      for (const opt of poll.opts) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "poll-option-btn";
        b.textContent = opt.label + " (" + (poll.counts[opt.code] || 0) + ")";
        b.addEventListener("click", async () => {
          poll.counts[opt.code] = (poll.counts[opt.code] || 0) + 1;
          renderDynamicPolls();
          const voteNul = sha256Hex("poll-vote:" + poll.id + ":" + profile.pubkeyHex);
          const ev = await signWithGuardianOrLocal(
            1018,
            [["e", poll.id], ["response", opt.code], ["nullifier", voteNul]],
            opt.code
          );
          await relay.publish(ev);
          showToast("Vote recorded");
        });
        wrap.appendChild(b);
      }
      card.appendChild(wrap);
      box.appendChild(card);
    }
  }

  $("poll-create-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!requireSignedIn("Sign in or create an account to create a neighborhood poll.")) return;
    const q = ($("poll-new-question")?.value || "").trim();
    const o1 = ($("poll-new-opt1")?.value || "").trim();
    const o2 = ($("poll-new-opt2")?.value || "").trim();
    if (!q || !o1 || !o2) return;
    const ev = await signWithGuardianOrLocal(1068, [["option", "opt1", o1], ["option", "opt2", o2]], q);
    ingestNostrEvent(ev);
    await relay.publish(ev);
    $("poll-new-question").value = "";
    $("poll-new-opt1").value = "";
    $("poll-new-opt2").value = "";
    showToast("Poll published");
  });

  $("dm-send-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!requireSignedIn("Sign in or create an account to send direct messages.")) return;
    const rawRecipient = ($("dm-recipient-input")?.value || "").trim();
    const txt = ($("dm-msg-input")?.value || "").trim();
    const toPk = await resolveRecipientPubkeyHex(rawRecipient);
    if (!toPk || !txt) {
      showToast("Enter a valid @handle or 64-character recipient ID and message");
      return;
    }
    if ($("dm-recipient-input")) $("dm-recipient-input").value = toPk;
    if (!engine) {
      showToast("Privacy engine still loading");
      return;
    }
    try {
      // Prefer forward-secret 2-member Marmot MLS room with auto epoch rotation every 10 msgs
      let dmState = marmotDmRooms.get(toPk);
      if (!dmState && peerKeyPackages.has(toPk)) {
        const created = engineCall({
          op: "create_marmot_dm_room",
          peer_pubkey_hex: toPk,
          peer_key_package_public_json: peerKeyPackages.get(toPk),
          now_utc: nowSec(),
        });
        const welcomePayload = JSON.stringify({
          type: "sion_marmot_dm_welcome",
          room_id: created.room_id,
          welcome_frame: created.welcome_frame,
        });
        const wrappedWelcome = engineCall({
          op: "nip17_wrap_dm",
          sender_sk_hex: profile.secretKeyHex,
          recipient_xonly_pk_hex: toPk,
          plaintext: welcomePayload,
          now_utc: nowSec(),
        });
        const commitEv = await signWithGuardianOrLocal(445, [["h", created.blinded_h_tag]], JSON.stringify(created.commit_frame));
        if (wrappedWelcome?.gift_wrap) {
          seenEventIds.add(wrappedWelcome.gift_wrap.id);
          await relay.publish(wrappedWelcome.gift_wrap);
        }
        seenEventIds.add(commitEv.id);
        await relay.publish(commitEv);
        if (marmotDmRooms.size >= 100) marmotDmRooms.delete(marmotDmRooms.keys().next().value);
        dmState = { roomId: created.room_id, sentCount: 0, hTag: created.blinded_h_tag };
        marmotDmRooms.set(toPk, dmState);
      }
      if (dmState) {
        const frame = engineCall({
          op: "encrypt_marmot_message",
          room_id: dmState.roomId,
          plaintext_utf8: txt,
        });
        const msgEv = await signWithGuardianOrLocal(445, [["h", dmState.hTag]], JSON.stringify(frame));
        seenEventIds.add(msgEv.id);
        await relay.publish(msgEv);
        dmState.sentCount += 1;
        if (dmState.sentCount % 10 === 0) {
          const rot = engineCall({ op: "rotate_marmot_epoch", room_id: dmState.roomId, now_utc: nowSec() });
          dmState.hTag = rot.blinded_h_tag;
          const rotEv = await signWithGuardianOrLocal(445, [["h", rot.blinded_h_tag]], JSON.stringify(rot.commit_frame));
          seenEventIds.add(rotEv.id);
          await relay.publish(rotEv);
        }
        appendDmMessage("You (Forward-Secret E2EE)", txt);
        $("dm-msg-input").value = "";
        return;
      }
      const wrapped = engineCall({
        op: "nip17_wrap_dm",
        sender_sk_hex: profile.secretKeyHex,
        recipient_xonly_pk_hex: toPk,
        plaintext: txt,
        now_utc: nowSec(),
      });
      const ev = wrapped.gift_wrap;
      seenEventIds.add(ev.id);
      await relay.publish(ev);
      appendDmMessage("You", txt);
      $("dm-msg-input").value = "";
    } catch (err) {
      showToast(errText(err));
    }
  });

  async function derivePrfKey(prfOutput) {
    const bytes = normalizeBufferSource(prfOutput, 64);
    if (!bytes) return null;
    try {
      if (bytes.byteLength < 32 || bytes.every((b) => b === 0)) return null;
      const raw = await crypto.subtle.importKey("raw", bytes, "HKDF", false, ["deriveKey"]);
      return await crypto.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: new TextEncoder().encode("SION-PASSKEY-PRF-V1"), info: new TextEncoder().encode("vault-wrap") },
        raw,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );
    } catch {
      return null;
    } finally {
      bytes.fill(0);
    }
  }

  const BIO_IDB_NAME = "sion_bio_keystore_v1";
  const BIO_IDB_STORE = "keys";
  const BIO_IDB_KEY = "wrap_aes_key";

  function openBioKeyDb() {
    return new Promise((resolve, reject) => {
      if (typeof indexedDB === "undefined") {
        reject(new Error("IndexedDB unavailable"));
        return;
      }
      const req = indexedDB.open(BIO_IDB_NAME, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(BIO_IDB_STORE)) {
          req.result.createObjectStore(BIO_IDB_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error("IndexedDB open failed"));
    });
  }

  async function saveNonExtractableBioKey(key) {
    const db = await openBioKeyDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(BIO_IDB_STORE, "readwrite");
      tx.objectStore(BIO_IDB_STORE).put(key, BIO_IDB_KEY);
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => { db.close(); reject(tx.error || new Error("Key save failed")); };
    });
  }

  async function loadNonExtractableBioKey() {
    const db = await openBioKeyDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(BIO_IDB_STORE, "readonly");
      const req = tx.objectStore(BIO_IDB_STORE).get(BIO_IDB_KEY);
      req.onsuccess = () => { db.close(); resolve(req.result || null); };
      req.onerror = () => { db.close(); reject(req.error || new Error("Key load failed")); };
    });
  }

  function wipeBioKeyDb() {
    try {
      if (typeof indexedDB !== "undefined") indexedDB.deleteDatabase(BIO_IDB_NAME);
    } catch {}
  }

  function b64UrlToBytes(str) {
    const norm = String(str || "").replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
    return Uint8Array.from(atob(norm + pad), (c) => c.charCodeAt(0));
  }

  async function enrollWebBiometric(pinForWrap) {
    if (!engine) {
      showToast("Privacy engine still loading — try again in a second.");
      return { ok: false, reason: "engine_loading" };
    }
    if (!window.isSecureContext || !navigator.credentials?.create) {
      showToast("Fingerprint unlock requires HTTPS and a supported browser.");
      return { ok: false, reason: "unsupported" };
    }
    const cleanPin = String(pinForWrap || unlockedSessionPin || "").trim();
    if (cleanPin.length < 4) {
      showToast("Enter your Account PIN first, then tap Turn On Fingerprint / Face.");
      return { ok: false, reason: "pin_required" };
    }
    const snapJson = engineCall({ op: "export_vault_snapshot" }).snapshot_json || "";
    if (!snapJson) {
      showToast("Save your Account PIN first before turning on Fingerprint Unlock.");
      return { ok: false, reason: "no_vault" };
    }
    const activeSk = pendingRestoreSecretHex || profile.secretKeyHex || "";
    const activeNpub = activeSk ? getPublicKeyHex(activeSk) : String(profile.pubkeyHex || "").toLowerCase();
    let serverChallengeId = "";
    let serverRpId = location.hostname;
    let createOpts = null;

    if (activeSk && /^[0-9a-f]{64}$/.test(activeNpub)) {
      try {
        const tsStart = Math.floor(Date.now() / 1000);
        const startMsg = sha256Bytes(new TextEncoder().encode(`SION-PASSKEY-REG-START-V1|${activeNpub}|${tsStart}`));
        const startSig = signBip340SchnorrHex(startMsg, activeSk);
        const sResp = await fetch("/api/guardian/auth/passkey/register/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            npub_hex: activeNpub,
            handle: profile.handle || "",
            display_name: profile.name || "",
            timestamp_utc: tsStart,
            pop_sig_hex: startSig,
          }),
        });
        if (sResp.ok) {
          const sj = await sResp.json();
          if (sj?.ok && sj.challenge_id && sj.publicKey?.rp?.id) {
            serverChallengeId = sj.challenge_id;
            serverRpId = String(sj.publicKey.rp.id);
            saveJsonStorage("passkey_rp_id", serverRpId);
            createOpts = parseCreationOptionsCompat(sj.publicKey);
          }
        }
      } catch {}
    }

    const prfSalt = deriveDeterministicPrfSalt(serverRpId);
    let optsWithPrf;
    let optsNoPrf;
    if (createOpts) {
      optsNoPrf = createOpts;
      optsWithPrf = { ...createOpts, extensions: { ...(createOpts.extensions || {}), prf: { eval: { first: prfSalt } } } };
    } else {
      const challenge = new Uint8Array(32);
      crypto.getRandomValues(challenge);
      const userId = new Uint8Array(16);
      crypto.getRandomValues(userId);
      optsWithPrf = buildPasskeyCreateOptions({
        challenge, userId, handle: profile.handle, displayName: profile.name,
        hostname: serverRpId, prfSalt, includePrf: true,
      });
      optsNoPrf = buildPasskeyCreateOptions({
        challenge, userId, handle: profile.handle, displayName: profile.name,
        hostname: serverRpId, prfSalt, includePrf: false,
      });
    }

    try {
      let cred = null;
      let triedWithoutPrf = false;
      try {
        cred = await navigator.credentials.create({ publicKey: optsWithPrf });
      } catch (firstErr) {
        if (firstErr?.name === "NotSupportedError" || firstErr?.name === "UnknownError") {
          triedWithoutPrf = true;
          cred = await navigator.credentials.create({ publicKey: optsNoPrf });
        } else {
          throw firstErr;
        }
      }
      const credIdBytes = cred ? normalizeBufferSource(cred.rawId) : null;
      if (!credIdBytes || credIdBytes.byteLength === 0) {
        showToast("Fingerprint prompt cancelled — you can retry anytime.");
        return { ok: false, reason: "cancelled" };
      }
      const prfRes = triedWithoutPrf ? null : cred.getClientExtensionResults?.()?.prf?.results?.first;
      const iv = new Uint8Array(12);
      crypto.getRandomValues(iv);
      const localSecretPayload = new TextEncoder().encode(JSON.stringify({ snapshot_json: snapJson, pin: cleanPin }));
      let mode = "prf";
      let aesKey = null;
      if (prfRes) {
        aesKey = await derivePrfKey(prfRes);
      }
      if (!aesKey) {
        mode = "webauthn_idb";
        aesKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
        await saveNonExtractableBioKey(aesKey);
      }
      const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, localSecretPayload);
      saveJsonStorage("passkey_cred_id", bytesToBase64(credIdBytes));
      saveJsonStorage("passkey_prf_salt", bytesToBase64(prfSalt));
      saveJsonStorage("passkey_mode", mode);
      try {
        const pubBuf = typeof cred.response?.getPublicKey === "function" ? cred.response.getPublicKey() : null;
        const pubBytes = normalizeBufferSource(pubBuf);
        if (pubBytes && pubBytes.byteLength > 0) {
          saveJsonStorage("passkey_pub_spki_b64", bytesToBase64(pubBytes));
          saveJsonStorage("passkey_pub_alg", Number(cred.response?.getPublicKeyAlgorithm?.() ?? -7));
        }
      } catch {}
      saveJsonStorage("passkey_wrapped_vault", { iv: bytesToBase64(iv), ct: bytesToBase64(new Uint8Array(ct)) });
      saveJsonStorage("backup_words_confirmed", true);

      let synced = false;
      const validPrf = Boolean(mode === "prf" && aesKey && prfRes);
      if (serverChallengeId && activeSk && /^[0-9a-f]{64}$/.test(activeNpub)) {
        const encoded = serializeCredentialCompat(cred);
        const vaultMode = validPrf ? "prf" : "pin_vault";
        const syncPayload = {
          snapshot_json: snapJson,
          secret_key_hex: activeSk,
          handle: profile.handle || "",
          name: profile.name || "",
          guardian_npub: loadJsonStorage("guardian_npub", ""),
          ...(vaultMode === "prf" ? { pin: cleanPin } : {}),
        };
        try {
          const wrappedB64 = vaultMode === "prf"
            ? await encryptPrfVaultEnvelope(syncPayload, prfRes, serverRpId, activeNpub)
            : await encryptPinVaultEnvelope(syncPayload, cleanPin, serverRpId, activeNpub);
          const vaultShaHex = await sha256Hex(wrappedB64);
          const tsFin = Math.floor(Date.now() / 1000);
          const finMsg = sha256Bytes(
            new TextEncoder().encode(`SION-PASSKEY-REG-FINISH-V1|${activeNpub}|${serverChallengeId}|${vaultShaHex}|${tsFin}`)
          );
          const finSig = signBip340SchnorrHex(finMsg, activeSk);
          const fResp = await fetch("/api/guardian/auth/passkey/register/finish", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              challenge_id: serverChallengeId,
              credential: encoded,
              wrapped_vault_b64: wrappedB64,
              vault_mode: vaultMode,
              handle: profile.handle || "",
              display_name: profile.name || "",
              timestamp_utc: tsFin,
              pop_sig_hex: finSig,
            }),
          });
          if (fResp.ok) {
            synced = true;
          } else {
            try { console.warn("[sion-passkey-sync]", fResp.status); } catch {}
          }
        } catch (syncErr) {
          try { console.warn("[sion-passkey-sync]", syncErr); } catch {}
        }
      }

      if ($("btn-unlock-passkey")) $("btn-unlock-passkey").hidden = false;
      if ($("btn-normal-unlock-bio")) $("btn-normal-unlock-bio").hidden = false;
      refreshVaultStatusPills();
      if (synced) {
        showToast(validPrf
          ? "✓ Passkey synced across devices (1-tap unlock)!"
          : "✓ Passkey synced across devices (1Password / PIN decrypt)!");
      } else if (serverChallengeId) {
        showToast("✓ Passkey saved on this device. Cross-device sync did not finish — try saving again later.");
      } else {
        showToast("✓ Passkey saved on this device (restore with 12 words to sync across devices).");
      }
      return { ok: true, mode, synced };
    } catch (e) {
      try { console.warn("[sion-passkey]", e); } catch {}
      const msg = e?.name === "NotAllowedError"
        ? "Fingerprint prompt cancelled or timed out — tap again to retry or use your PIN."
        : e?.name === "NotSupportedError"
        ? "No Fingerprint/Face sensor available in this browser — use your PIN."
        : e?.name === "SecurityError"
        ? "Browser blocked Fingerprint on this domain (" + location.hostname + ")."
        : "Passkey setup could not finish on this browser — try again or use your PIN.";
      showToast(msg);
      return { ok: false, reason: e?.name || "error" };
    }
  }

  function derEcdsaToP1363(der, coordLen = 32) {
    if (!(der instanceof Uint8Array) || der.length < 8 || der[0] !== 0x30) return null;
    let off = 2;
    if (der[1] & 0x80) {
      const lenBytes = der[1] & 0x7f;
      if (lenBytes < 1 || lenBytes > 2 || der.length < 2 + lenBytes) return null;
      off = 2 + lenBytes;
    }
    if (off + 2 > der.length || der[off] !== 0x02) return null;
    const rLen = der[off + 1];
    if (rLen < 1 || off + 2 + rLen > der.length) return null;
    let r = der.slice(off + 2, off + 2 + rLen);
    off = off + 2 + rLen;
    if (off + 2 > der.length || der[off] !== 0x02) return null;
    const sLen = der[off + 1];
    if (sLen < 1 || off + 2 + sLen > der.length) return null;
    let s = der.slice(off + 2, off + 2 + sLen);
    while (r.length > coordLen && r[0] === 0) r = r.slice(1);
    while (s.length > coordLen && s[0] === 0) s = s.slice(1);
    if (r.length > coordLen || s.length > coordLen) return null;
    const out = new Uint8Array(coordLen * 2);
    out.set(r, coordLen - r.length);
    out.set(s, coordLen * 2 - s.length);
    return out;
  }

  async function verifyWebAuthnAssertionSignature(pubSpkiB64, alg, authDataBytes, clientDataBytes, sigBytes) {
    if (!pubSpkiB64 || !window.crypto?.subtle) return false;
    const spkiBytes = Uint8Array.from(atob(pubSpkiB64), (c) => c.charCodeAt(0));
    const cdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
    const signedData = new Uint8Array(authDataBytes.length + cdHash.length);
    signedData.set(authDataBytes, 0);
    signedData.set(cdHash, authDataBytes.length);
    const numAlg = Number(alg);
    if (numAlg === -7) {
      const key = await crypto.subtle.importKey("spki", spkiBytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      const p1363 = derEcdsaToP1363(sigBytes, 32);
      if (!p1363) return false;
      return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, p1363, signedData);
    }
    if (numAlg === -257) {
      const key = await crypto.subtle.importKey("spki", spkiBytes, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
      return crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, sigBytes, signedData);
    }
    if (numAlg === -8) {
      const key = await crypto.subtle.importKey("spki", spkiBytes, { name: "Ed25519" }, false, ["verify"]);
      return crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, signedData);
    }
    return false;
  }

  async function unlockWebBiometric({ immediate = false } = {}) {
    const showErr = (msg) => {
      if ($("decoy-error")) $("decoy-error").hidden = false;
      if ($("normal-lock-error")) {
        $("normal-lock-error").textContent = msg || "Fingerprint unlock didn't work — enter your PIN instead.";
        $("normal-lock-error").hidden = false;
      }
    };
    try {
      const idB64 = loadJsonStorage("passkey_cred_id", "");
      const wrapped = loadJsonStorage("passkey_wrapped_vault", null);
      const mode = loadJsonStorage("passkey_mode", "prf");
      if (!idB64 || !wrapped || !engine) {
        if (immediate) return { ok: false, reason: "missing_local_passkey" };
        const msg = "Passkey sign-in on this device is not linked yet — use Scan QR or 12-Word Backup to bring your account here.";
        showErr(msg);
        showToast(msg);
        return { ok: false, reason: "missing_local_passkey" };
      }
      const raw = Uint8Array.from(atob(idB64), (c) => c.charCodeAt(0));
      const saltB64 = loadJsonStorage("passkey_prf_salt", "");
      const saltBytes = saltB64 ? Uint8Array.from(atob(saltB64), (c) => c.charCodeAt(0)) : new Uint8Array(32);
      const challenge = new Uint8Array(32);
      crypto.getRandomValues(challenge);
      const reqOpts = buildPasskeyGetOptions({
        challenge,
        hostname: location.hostname,
        mode,
        storedCredIdBytes: raw,
        prfSalt: saltBytes,
        immediate,
      });
      // Immediate UI mode forbids signal; standard flow passes publicKey only.
      const credParams = immediate ? { publicKey: reqOpts, uiMode: "immediate" } : { publicKey: reqOpts };
      const assertion = await navigator.credentials.get(credParams);
      if (!assertion || !assertion.response?.clientDataJSON || !assertion.response?.authenticatorData || !assertion.response?.signature) {
        showErr("Fingerprint verification failed — enter your PIN.");
        return;
      }
      const clientDataBytes = normalizeBufferSource(assertion.response.clientDataJSON);
      const authDataBytes = normalizeBufferSource(assertion.response.authenticatorData);
      if (!clientDataBytes || !authDataBytes || authDataBytes.byteLength < 37) {
        showErr("Fingerprint verification failed — enter your PIN.");
        return;
      }
      const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes));
      const gotChal = b64UrlToBytes(clientData.challenge);
      const chalMatch = gotChal.length === challenge.length && gotChal.every((b, i) => b === challenge[i]);
      if (!chalMatch || clientData.origin !== window.location.origin || clientData.type !== "webauthn.get") {
        showErr("Security check failed — enter your PIN.");
        return;
      }
      const authFlags = authDataBytes[32] || 0;
      // Require User Present (0x01) — allows password managers like 1Password that handle UV internally
      if ((authFlags & 0x01) !== 0x01) {
        showErr("Passkey did not confirm user presence — enter your PIN.");
        return;
      }
      // Bind credential ID strictly to stored passkey_cred_id
      const gotRawId = normalizeBufferSource(assertion.rawId);
      if (!gotRawId || gotRawId.byteLength !== raw.byteLength || !gotRawId.every((b, i) => b === raw[i])) {
        showErr("Passkey does not match this device's saved credential — enter your PIN.");
        return;
      }
      // Verify rpIdHash matches SHA-256(location.hostname)
      const expectedRpHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(location.hostname)));
      const gotRpHash = authDataBytes.slice(0, 32);
      if (!gotRpHash.every((b, i) => b === expectedRpHash[i])) {
        showErr("Passkey domain verification failed — enter your PIN.");
        return;
      }
      // Verify assertion signature strictly against stored SPKI public key (fail closed if missing!)
      const storedPubSpki = loadJsonStorage("passkey_pub_spki_b64", "");
      if (!storedPubSpki) {
        showErr("Passkey needs to be re-enabled — enter your PIN and turn Fingerprint Unlock back on.");
        return;
      }
      const sigBytes = normalizeBufferSource(assertion.response.signature);
      const storedAlg = loadJsonStorage("passkey_pub_alg", -7);
      const sigOk = sigBytes && await verifyWebAuthnAssertionSignature(storedPubSpki, storedAlg, authDataBytes, clientDataBytes, sigBytes);
      if (!sigOk) {
        showErr("Passkey signature verification failed — enter your PIN.");
        return;
      }
      let aesKey = null;
      if (mode === "prf") {
        const prfRes = assertion.getClientExtensionResults?.()?.prf?.results?.first;
        aesKey = await derivePrfKey(prfRes);
      } else {
        aesKey = await loadNonExtractableBioKey();
      }
      if (!aesKey) {
        showErr("Saved fingerprint key missing — unlock with your PIN and turn it on again.");
        return;
      }
      const iv = Uint8Array.from(atob(wrapped.iv), (c) => c.charCodeAt(0));
      const ct = Uint8Array.from(atob(wrapped.ct), (c) => c.charCodeAt(0));
      const bioGen = authGeneration;
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ct);
      if (bioGen !== authGeneration || duressWiped) return { ok: false, reason: "cancelled" };
      const payload = JSON.parse(new TextDecoder().decode(pt));
      if (!payload?.snapshot_json || !payload?.pin) {
        showErr("Saved fingerprint unlock data invalid — enter your PIN.");
        return;
      }
      engineCall({ op: "import_vault_snapshot", snapshot_json: payload.snapshot_json });
      const st = engineCall({ op: "unlock_vault", pin: payload.pin });
      if (st.mode !== "PRIMARY_CITIZEN") {
        showErr("PIN verification failed — enter your PIN.");
        return;
      }
      authGeneration += 1;
      const bioNow = Date.now();
      unlockedSessionPin = payload.pin;
      inMemorySessionSealedAtMs = bioNow;
      inMemorySessionLastActiveMs = bioNow;
      sealTabSession(payload.pin, profile.pubkeyHex || loadJsonStorage("guardian_npub", ""), getIdleTimeoutMs(), bioNow).catch(() => null);
      $("decoy-shell").hidden = true;
      if ($("sion-lock-shell")) $("sion-lock-shell").hidden = true;
      $("app-shell").hidden = false;
      $("decoy-error").hidden = true;
      if ($("normal-lock-error")) $("normal-lock-error").hidden = true;
      if (!relay.ws && !relay.wiped) relay.connect();
      resumeDeepLinkAfterUnlock();
      return { ok: true };
    } catch {
      if (!immediate) showErr("Fingerprint cancelled or unavailable — enter your PIN.");
      return { ok: false, reason: "cancelled" };
    }
  }

  $("btn-enable-passkey")?.addEventListener("click", async () => {
    // Pass typed PIN or volatile session PIN synchronously so WebAuthn runs inside the click gesture
    const pinForWrap = $("pin-primary")?.value.trim() || unlockedSessionPin || "";
    await enrollWebBiometric(pinForWrap);
  });

  $("btn-unlock-passkey")?.addEventListener("click", async () => {
    await unlockWebBiometric();
  });

  let pendingRestoreSecretHex = "";

  async function saveVaultPinsFromValues(p1, p2) {
    if (p1.length < 4) {
      showToast("Main PIN or passphrase must be at least 4 characters");
      return false;
    }
    if (p2 && p2 === p1) {
      showToast("Extra Privacy PIN must differ from Account PIN");
      return false;
    }
    if (engine) {
      try {
        // Use restored secret if present; otherwise let Rust mint a matching 12-word phrase + split vault.
        const existingSk = pendingRestoreSecretHex || profile.secretKeyHex || null;
        const remote = await Promise.resolve(
          engineCall({
            op: "provision_vault_from_secret",
            existing_secret_hex: existingSk,
            primary_pin: p1,
            duress_pin: p2 || null,
          })
        );
        await guardianPost("enroll", {
          npub_hex: remote.npub_xonly_hex,
          cloud_share: remote.cloud_share,
          auth_token_sha256: remote.auth_token_sha256,
          enroll_sig_hex: remote.enroll_sig_hex,
        });
        guardianEnrolled = true;
        authGeneration += 1;
        const enrollNow = Date.now();
        unlockedSessionPin = p1;
        inMemorySessionSealedAtMs = enrollNow;
        inMemorySessionLastActiveMs = enrollNow;
        sealTabSession(p1, remote.npub_xonly_hex, getIdleTimeoutMs(), enrollNow).catch(() => null);
        saveJsonStorage("guardian_enrolled", true);
        saveJsonStorage("has_duress_pin", Boolean(p2));
        saveJsonStorage("guardian_npub", remote.npub_xonly_hex);
        if (remote.recovery_words_12) {
          sessionStorage.setItem("sion_last_recovery_words", remote.recovery_words_12);
        }
        // Scrub plaintext secrets from BOTH persisted profile AND live memory once split vault is active
        pendingRestoreSecretHex = "";
        profile.secretKeyHex = "";
        profile.pubkeyHex = remote.npub_xonly_hex;
        const safeProfile = { pubkeyHex: remote.npub_xonly_hex, name: profile.name, handle: profile.handle };
        saveJsonStorage("profile", safeProfile);
        persistVaultSnapshot();
        updateGuardianBadge();
        refreshVaultStatusPills();
        return true;
      } catch (e) {
        guardianEnrolled = false;
        saveJsonStorage("guardian_enrolled", false);
        refreshVaultStatusPills();
        showToast("Backup setup failed — lock NOT downgraded silently: " + errText(e));
        return false;
      }
    } else {
      const primary = await hashFallbackPinPbkdf2(p1);
      const duress = p2 ? await hashFallbackPinPbkdf2(p2) : null;
      pinVault.primarySalt = primary.salt_b64;
      pinVault.primaryHash = primary.hash_b64;
      pinVault.duressSalt = duress ? duress.salt_b64 : "";
      pinVault.duressHash = duress ? duress.hash_b64 : "";
      pinVault.kdf = "pbkdf2-sha256-210k";
      authGeneration += 1;
      const fallbackNow = Date.now();
      unlockedSessionPin = p1;
      inMemorySessionSealedAtMs = fallbackNow;
      inMemorySessionLastActiveMs = fallbackNow;
      sealTabSession(p1, profile.pubkeyHex, getIdleTimeoutMs(), fallbackNow).catch(() => null);
      // Encrypt secretKeyHex at rest so lock/unlock restores signing key without storing plaintext.
      const activeFallbackSk = pendingRestoreSecretHex || profile.secretKeyHex || "";
      if (activeFallbackSk && profile.pubkeyHex) {
        try {
          const skEnv = await encryptPinVaultEnvelope(
            { secret_key_hex: activeFallbackSk },
            p1,
            location.hostname,
            profile.pubkeyHex
          );
          saveJsonStorage("local_sk_vault", skEnv);
          profile.secretKeyHex = "";
          saveJsonStorage("profile", { pubkeyHex: profile.pubkeyHex, name: profile.name, handle: profile.handle });
        } catch {}
      }
      saveJsonStorage("has_duress_pin", Boolean(p2));
      saveJsonStorage("pins", pinVault);
      refreshVaultStatusPills();
      return true;
    }
  }

  $("btn-save-pins")?.addEventListener("click", async () => {
    const p1 = $("pin-primary")?.value.trim() || "";
    const p2 = $("pin-duress")?.value.trim() || "";
    const ok = await saveVaultPinsFromValues(p1, p2);
    if (!ok) return;
    $("pin-primary").value = "";
    $("pin-duress").value = "";
    if ($("pin-strength-label")) $("pin-strength-label").textContent = "";
    refreshVaultStatusPills();
    showToast("✓ Safety Lock saved! Tap 'Turn On Fingerprint / Face' anytime for 1-tap unlock.");
  });

  $("btn-lock-app")?.addEventListener("click", () => {
    authGeneration += 1;
    unlockedSessionPin = "";
    inMemorySessionSealedAtMs = 0;
    inMemorySessionLastActiveMs = 0;
    pendingRestoreSecretHex = "";
    activeReplyModalCtx = null;
    try { $("reply-composer-dialog")?.close?.(); } catch {}
    for (const openDlg of document.querySelectorAll("dialog[open]")) {
      try { openDlg.close(); } catch {}
    }
    if (typeof closePostActionMenu === "function") closePostActionMenu(false);
    clearTabSession().catch(() => null);
    // Only wipe in-memory secretKeyHex when recoverable from local_sk_vault or vault_snapshot.
    if (loadJsonStorage("local_sk_vault", "") || loadJsonStorage("vault_snapshot", "")) {
      profile.secretKeyHex = "";
    }
    marmotDmRooms.clear();
    recentSignedEvents.length = 0;
    sessionStorage.removeItem("sion_last_recovery_words");
    if ($("dm-msg-list")) $("dm-msg-list").textContent = "";
    if ($("chat-messages-list")) $("chat-messages-list").textContent = "";
    leaveAudioRoom();
    wakeLock.disable().catch(() => null);
    radioBridge.disconnect().catch(() => null);
    updateRadioButtons();
    if (cameraStream) {
      try { for (const t of cameraStream.getTracks()) t.stop(); } catch {}
      cameraStream = null;
    }
    if ($("toggle-wake-lock")) $("toggle-wake-lock").checked = false;
    $("vault-dialog")?.close();
    if ($("decoy-shell")) $("decoy-shell").hidden = true;
    if ($("normal-lock-error")) $("normal-lock-error").hidden = true;
    if ($("normal-unlock-pin")) $("normal-unlock-pin").value = "";
    $("app-shell").hidden = true;
    if ($("sion-lock-shell")) {
      $("sion-lock-shell").hidden = false;
      if ($("btn-normal-unlock-bio")) {
        $("btn-normal-unlock-bio").hidden = !loadJsonStorage("passkey_cred_id", "");
      }
    } else {
      $("decoy-shell").hidden = false;
    }
  });

  async function performPinUnlock(entered, expectedGen = null, preserveSealedAtMs = 0) {
    const isAuto = expectedGen !== null;
    const gen = isAuto ? expectedGen : ++authGeneration;
    if (gen !== authGeneration || duressWiped) return "CANCELLED";
    if (loadJsonStorage("vault_snapshot", "") && !engine) {
      await ensureEngineBooted();
      if (gen !== authGeneration || duressWiped) return "CANCELLED";
    }
    if (engine && loadJsonStorage("vault_snapshot", "")) {
      try {
        const st = engineCall({ op: "unlock_vault", pin: entered });
        if (gen !== authGeneration || duressWiped) return "CANCELLED";
        if (st.mode === "DECOY_READ_ONLY") {
          persistVaultSnapshot();
          if (st.guardian_auth_token_for_revoke) {
            guardianPost("revoke", {
              npub_hex: loadJsonStorage("guardian_npub", ""),
              auth_token: st.guardian_auth_token_for_revoke,
            }).catch(() => null);
          }
          guardianEnrolled = false;
          saveJsonStorage("guardian_enrolled", false);
          triggerDuressCleanup();
          updateGuardianBadge();
          if ($("sion-lock-shell")) $("sion-lock-shell").hidden = true;
          if ($("app-shell")) $("app-shell").hidden = true;
          if ($("decoy-shell")) $("decoy-shell").hidden = false;
          if ($("unlock-pin-input")) $("unlock-pin-input").value = "";
          if ($("normal-unlock-pin")) $("normal-unlock-pin").value = "";
          if ($("decoy-error")) $("decoy-error").hidden = true;
          if ($("normal-lock-error")) $("normal-lock-error").hidden = true;
          return "DECOY";
        }
        if (st.active_npub_xonly_hex) saveJsonStorage("guardian_npub", st.active_npub_xonly_hex);
        const localSkVault = loadJsonStorage("local_sk_vault", "");
        let recoveredSk = "";
        if (localSkVault && !profile.secretKeyHex && profile.pubkeyHex) {
          try {
            const skPayload = await decryptPinVaultEnvelope(localSkVault, entered, location.hostname, profile.pubkeyHex);
            if (skPayload?.secret_key_hex && getPublicKeyHex(skPayload.secret_key_hex).toLowerCase() === profile.pubkeyHex.toLowerCase()) {
              recoveredSk = skPayload.secret_key_hex;
            }
          } catch {}
        }
        if (gen !== authGeneration || duressWiped) return "CANCELLED";
        if (recoveredSk) profile.secretKeyHex = recoveredSk;
        const nowUnlock = Date.now();
        const sealedAt = preserveSealedAtMs > 0 ? preserveSealedAtMs : nowUnlock;
        unlockedSessionPin = entered;
        inMemorySessionSealedAtMs = sealedAt;
        inMemorySessionLastActiveMs = nowUnlock;
        sealTabSession(entered, st.active_npub_xonly_hex || profile.pubkeyHex, getIdleTimeoutMs(), sealedAt).catch(() => null);
        if ($("sion-lock-shell")) $("sion-lock-shell").hidden = true;
        if ($("decoy-shell")) $("decoy-shell").hidden = true;
        $("app-shell").hidden = false;
        if ($("decoy-error")) $("decoy-error").hidden = true;
        if ($("normal-lock-error")) $("normal-lock-error").hidden = true;
        if ($("unlock-pin-input")) $("unlock-pin-input").value = "";
        if ($("normal-unlock-pin")) $("normal-unlock-pin").value = "";
        if (!relay.ws && !relay.wiped) relay.connect();
        syncAssignedHandleFromGuardian().catch(() => null);
        resumeDeepLinkAfterUnlock();
        return "PRIMARY";
      } catch {
        return "ERROR";
      }
    }
    if (loadJsonStorage("vault_snapshot", "") && !engine) {
      showToast("Security engine still loading — please retry unlock shortly.");
      return "ERROR";
    }
    if (pinVault.duressHash && pinVault.duressSalt) {
      const dh = await hashFallbackPinPbkdf2(entered, pinVault.duressSalt);
      if (gen !== authGeneration || duressWiped) return "CANCELLED";
      if (ctEqualStrings(dh.hash_b64, pinVault.duressHash)) {
        triggerDuressCleanup();
        if ($("sion-lock-shell")) $("sion-lock-shell").hidden = true;
        if ($("app-shell")) $("app-shell").hidden = true;
        if ($("decoy-shell")) $("decoy-shell").hidden = false;
        if ($("unlock-pin-input")) $("unlock-pin-input").value = "";
        if ($("normal-unlock-pin")) $("normal-unlock-pin").value = "";
        if ($("decoy-error")) $("decoy-error").hidden = true;
        if ($("normal-lock-error")) $("normal-lock-error").hidden = true;
        return "DECOY";
      }
    }
    if (pinVault.duressHash && !pinVault.duressSalt) {
      const legacyDh = sha256Hex(new TextEncoder().encode(entered));
      if (ctEqualStrings(legacyDh, pinVault.duressHash)) {
        triggerDuressCleanup();
        if ($("sion-lock-shell")) $("sion-lock-shell").hidden = true;
        if ($("app-shell")) $("app-shell").hidden = true;
        if ($("decoy-shell")) $("decoy-shell").hidden = false;
        if ($("unlock-pin-input")) $("unlock-pin-input").value = "";
        if ($("normal-unlock-pin")) $("normal-unlock-pin").value = "";
        if ($("decoy-error")) $("decoy-error").hidden = true;
        if ($("normal-lock-error")) $("normal-lock-error").hidden = true;
        return "DECOY";
      }
    }
    if (pinVault.primaryHash && !pinVault.primarySalt) {
      const legacyPh = sha256Hex(new TextEncoder().encode(entered));
      if (ctEqualStrings(legacyPh, pinVault.primaryHash)) {
        // Opportunistically upgrade legacy unsalted hash to PBKDF2-SHA256 (210k) on verified unlock.
        const upgraded = await hashFallbackPinPbkdf2(entered);
        if (gen !== authGeneration || duressWiped) return "CANCELLED";
        pinVault.primarySalt = upgraded.salt_b64;
        pinVault.primaryHash = upgraded.hash_b64;
        pinVault.kdf = "pbkdf2-sha256-210k";
        saveJsonStorage("pins", pinVault);
        const nowUnlock = Date.now();
        const sealedAt = preserveSealedAtMs > 0 ? preserveSealedAtMs : nowUnlock;
        unlockedSessionPin = entered;
        inMemorySessionSealedAtMs = sealedAt;
        inMemorySessionLastActiveMs = nowUnlock;
        sealTabSession(entered, profile.pubkeyHex, getIdleTimeoutMs(), sealedAt).catch(() => null);
        if ($("sion-lock-shell")) $("sion-lock-shell").hidden = true;
        if ($("decoy-shell")) $("decoy-shell").hidden = true;
        $("app-shell").hidden = false;
        if ($("decoy-error")) $("decoy-error").hidden = true;
        if ($("normal-lock-error")) $("normal-lock-error").hidden = true;
        if (!relay.ws && !relay.wiped) relay.connect();
        syncAssignedHandleFromGuardian().catch(() => null);
        resumeDeepLinkAfterUnlock();
        return "PRIMARY";
      }
    }
    if (pinVault.primaryHash && pinVault.primarySalt) {
      const ph = await hashFallbackPinPbkdf2(entered, pinVault.primarySalt);
      if (gen !== authGeneration || duressWiped) return "CANCELLED";
      if (ctEqualStrings(ph.hash_b64, pinVault.primaryHash)) {
        const localSkVault = loadJsonStorage("local_sk_vault", "");
        let recoveredSk = "";
        if (localSkVault && !profile.secretKeyHex && profile.pubkeyHex) {
          try {
            const skPayload = await decryptPinVaultEnvelope(localSkVault, entered, location.hostname, profile.pubkeyHex);
            if (skPayload?.secret_key_hex && getPublicKeyHex(skPayload.secret_key_hex).toLowerCase() === profile.pubkeyHex.toLowerCase()) {
              recoveredSk = skPayload.secret_key_hex;
            }
          } catch {}
        }
        if (gen !== authGeneration || duressWiped) return "CANCELLED";
        if (recoveredSk) profile.secretKeyHex = recoveredSk;
        const nowUnlock = Date.now();
        const sealedAt = preserveSealedAtMs > 0 ? preserveSealedAtMs : nowUnlock;
        unlockedSessionPin = entered;
        inMemorySessionSealedAtMs = sealedAt;
        inMemorySessionLastActiveMs = nowUnlock;
        sealTabSession(entered, profile.pubkeyHex, getIdleTimeoutMs(), sealedAt).catch(() => null);
        if ($("sion-lock-shell")) $("sion-lock-shell").hidden = true;
        if ($("decoy-shell")) $("decoy-shell").hidden = true;
        $("app-shell").hidden = false;
        if ($("decoy-error")) $("decoy-error").hidden = true;
        if ($("normal-lock-error")) $("normal-lock-error").hidden = true;
        if (!relay.ws && !relay.wiped) relay.connect();
        syncAssignedHandleFromGuardian().catch(() => null);
        resumeDeepLinkAfterUnlock();
        return "PRIMARY";
      }
    }
    return "ERROR";
  }

  $("btn-unlock-pin")?.addEventListener("click", async () => {
    const entered = $("unlock-pin-input")?.value.trim() || "";
    const outcome = await performPinUnlock(entered);
    if (outcome === "ERROR" && $("decoy-error")) $("decoy-error").hidden = false;
  });
  $("form-decoy-unlock")?.addEventListener("submit", (e) => {
    e.preventDefault();
    $("btn-unlock-pin")?.click();
  });
  $("form-normal-unlock")?.addEventListener("submit", (e) => {
    e.preventDefault();
    $("btn-normal-unlock-pin")?.click();
  });
  document.querySelectorAll(".btn-pin-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-target");
      const inp = targetId ? $(targetId) : null;
      if (!inp) return;
      const show = inp.type === "password";
      inp.type = show ? "text" : "password";
      btn.setAttribute("aria-pressed", String(show));
      btn.textContent = show ? "Hide" : "Show";
    });
  });

  async function collectRealDeviceTelemetry() {
    const summaryEl = $("node-hw-summary");
    let batteryPct = 80;
    let isCharging = false;
    if (typeof navigator.getBattery === "function") {
      try {
        const bat = await navigator.getBattery();
        batteryPct = Math.round((bat.level || 0.8) * 100);
        isCharging = Boolean(bat.charging);
      } catch {}
    }
    let storageMb = 50;
    if (navigator.storage && typeof navigator.storage.estimate === "function") {
      try {
        const est = await navigator.storage.estimate();
        storageMb = Math.round((est.usage || 0) / (1024 * 1024));
      } catch {}
    }
    const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
    const offlineSim = Boolean($("toggle-offline-sim")?.checked);
    let linkType = "WifiUnmetered";
    if (offlineSim || navigator.onLine === false) {
      linkType = "OfflineRadioOnly";
    } else if (conn && (conn.saveData || conn.type === "cellular" || conn.effectiveType === "2g" || conn.effectiveType === "3g")) {
      linkType = "CellularMetered";
    }
    const memGb = navigator.deviceMemory ? String(navigator.deviceMemory) + " GB RAM" : "standard RAM";
    if (summaryEl) {
      summaryEl.textContent = "Battery: " + batteryPct + "%" + (isCharging ? " (charging)" : "") + " · Network: " + (linkType === "OfflineRadioOnly" ? "Offline" : linkType === "CellularMetered" ? "Mobile data" : "Wi-Fi / unmetered") + " · Used: " + storageMb + " MB · " + memGb;
    }
    if (engine) {
      try {
        const tick = engineCall({
          op: "tick_hardware_governor",
          telemetry: {
            sampled_at_utc: nowSec(),
            battery_pct: Math.min(100, Math.max(1, batteryPct)),
            is_charging: isCharging,
            thermal_celsius_tenths: 300,
            swarm_ram_used_mb: 64,
            storage_used_mb: Math.min(500, Math.max(0, storageMb)),
            link_type: linkType,
            estimated_task_network_bytes: 0,
          },
        });
        if ($("governor-status")) {
          $("governor-status").textContent =
            (tick.paused_by_governor ? "Paused to protect your phone" : "Running") +
            " | connection stage " + tick.active_transport_stage +
            " | queued radio messages " + tick.queued_in865_lora_frames;
        }
      } catch {}
    }
  }

  function renderGazetteResults(mode, payload) {
    const list = $("gazette-results-list");
    const status = $("gazette-status");
    if (!list) return;
    list.textContent = "";
    const rows =
      mode === "search_gazette_lite" ? (payload.matches || []) :
      mode === "get_statute_lite" ? (payload.statutes || []) :
      (payload.rows || []);
    if (status) status.textContent = rows.length + " offline record(s) found (unsigned local snapshot unless publisher-signed).";
    for (const row of rows) {
      const card = document.createElement("div");
      card.className = "scorecard-strip";
      const left = document.createElement("div");
      const title = document.createElement("strong");
      title.textContent = row.title || ((row.act || "Document") + (row.section ? " §" + row.section : ""));
      const desc = document.createElement("div");
      desc.className = "micro-muted";
      const rawScore = Number(row.readiness_score || 0);
      const pct = rawScore <= 1 ? Math.round(rawScore * 100) : Math.round(rawScore);
      desc.textContent = row.summary || row.text || ((row.ministry || "") + " · Readiness " + pct + "%");
      left.append(title, desc);
      const badge = document.createElement("span");
      badge.className = "micro-muted";
      badge.textContent = row.source_sha256 ? ("SHA " + String(row.source_sha256).slice(0, 8)) : (row.band || "saved");
      card.append(left, badge);
      list.appendChild(card);
    }
  }

  $("btn-flush-outbox")?.addEventListener("click", async () => {
    const sent = await relay.flushOutbox(true);
    showToast("Sent " + sent + " queued item(s)");
  });

  $("btn-gazette-search")?.addEventListener("click", () => {
    if (!engine) {
      if ($("gazette-status")) $("gazette-status").textContent = "Device engine still loading.";
      return;
    }
    const mode = $("gazette-search-mode")?.value || "search_gazette_lite";
    const q = ($("gazette-search-input")?.value || "").trim();
    const params =
      mode === "search_gazette_lite" ? { query: q || "DPDP" } :
      mode === "get_statute_lite" ? (q ? { act: q } : {}) :
      (q ? { ministry: q } : {});
    try {
      const out = engineCall({ op: "sira_call_edge_mcp", tool_name: mode, params });
      renderGazetteResults(mode, out.result || {});
      contrib.gazetteLookups = Number(contrib.gazetteLookups || 0) + 1;
      saveJsonStorage("contrib", contrib);
      renderContributionsTable();
    } catch (err) {
      if ($("gazette-status")) $("gazette-status").textContent = errText(err);
    }
  });

  $("gazette-snapshot-file")?.addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if (!f || !engine) return;
    if (f.size > 2 * 1024 * 1024) {
      if ($("gazette-status")) $("gazette-status").textContent = "Snapshot file too large (max 2 MB).";
      return;
    }
    try {
      const parsed = JSON.parse(await f.text());
      const out = engineCall({
        op: "sira_load_vault2_snapshot",
        index_sha256: String(parsed.index_sha256 || ""),
        effectiveness: Array.isArray(parsed.effectiveness) ? parsed.effectiveness : [],
        gazettes: Array.isArray(parsed.gazettes) ? parsed.gazettes : [],
        statutes: Array.isArray(parsed.statutes) ? parsed.statutes : [],
      });
      if ($("gazette-status")) $("gazette-status").textContent = "Imported " + out.loaded_records + " local record(s) (SHA-256 matched; unsigned local file).";
    } catch (err) {
      if ($("gazette-status")) $("gazette-status").textContent = "Could not import snapshot: " + errText(err);
    }
  });

  // ---- Wave 7 Hardware, OPFS CDN, Compute, Wake Lock, Audio Join, Multi-Relay, Transparency, Ledger ----
  const radioBridge = new RadioBridgeController();
  const opfsStore = new OpfsChunkStore();
  const wakeLock = new WakeLockController();
  const AUDIO_ROOM_ID_RE = /^[a-zA-Z0-9_-]{3,64}$/;

  let activeAudioRoomId = "";
  let activeAudioStream = null;
  let activeAudioPc = null;
  let activeAudioMuted = false;

  function updateRadioButtons() {
    const btnDisc = $("btn-disconnect-radio");
    if (btnDisc) btnDisc.hidden = !radioBridge.isConnected();
  }

  radioBridge.onFrame((payload) => {
    const st = $("radio-bridge-status");
    const txt = new TextDecoder().decode(payload).slice(0, 120);
    if (st) st.textContent = "Radio packet verified (" + payload.byteLength + " B): " + txt;
  });

  $("btn-connect-radio-serial")?.addEventListener("click", async () => {
    const st = $("radio-bridge-status");
    try {
      const info = await radioBridge.connectSerial();
      if (st) st.textContent = "Connected: " + info.label + " (KISS/CRC-16 active).";
      updateRadioButtons();
    } catch (err) {
      if (st) st.textContent = errText(err);
    }
  });

  $("btn-connect-radio-ble")?.addEventListener("click", async () => {
    const st = $("radio-bridge-status");
    try {
      const info = await radioBridge.connectBle();
      if (st) st.textContent = "Paired Bluetooth LoRa radio: " + info.label + " (KISS/CRC-16 active).";
      updateRadioButtons();
    } catch (err) {
      if (st) st.textContent = errText(err);
    }
  });

  $("btn-send-radio-frame")?.addEventListener("click", async () => {
    const st = $("radio-bridge-status");
    const wardRec = getSelectedWardRecord();
    const wardId = String(wardRec.ward?.id || wardRec.id || "IN-KA-BLR-W148").slice(0, 24);
    const gh7 = String(wardRec.ward?.geohash7 || wardRec.geohash7 || "tdr1v9q").slice(0, 7);
    const beaconStr = "CIVIC2|" + wardId + "|INFRA_GEN_001|" + gh7 + "|beacon-" + nowSec();
    const raw = new TextEncoder().encode(beaconStr).slice(0, 250);
    try {
      const res = await radioBridge.sendPayload(raw);
      if (res.mode === "loopback") {
        if (st) st.textContent = "No radio attached — KISS/CRC-16 loopback verified (" + res.bytesSent + " B framed, " + res.verifiedLen + " B decoded).";
      } else {
        if (st) st.textContent = "Sent " + res.bytesSent + " B KISS LoRa beacon via " + res.mode + ".";
      }
    } catch (err) {
      if (st) st.textContent = "Radio send failed: " + errText(err);
    }
  });

  $("btn-disconnect-radio")?.addEventListener("click", async () => {
    await radioBridge.disconnect();
    updateRadioButtons();
    if ($("radio-bridge-status")) $("radio-bridge-status").textContent = "Radio disconnected.";
  });

  // Wake Lock toggle
  $("toggle-wake-lock")?.addEventListener("change", async (e) => {
    const st = $("wake-lock-status");
    if (e.target.checked) {
      const ok = await wakeLock.enable();
      if (st) st.textContent = ok ? "Screen will stay awake while this tab is open." : "Your browser does not support keeping the screen awake automatically.";
    } else {
      await wakeLock.disable();
      if (st) st.textContent = "Normal screen sleep restored.";
    }
  });

  // OPFS Verified CDN Chunk Cache
  $("btn-cache-cdn-chunk")?.addEventListener("click", async () => {
    const st = $("opfs-cache-status");
    try {
      const wardRec = getSelectedWardRecord();
      const wardId = String(wardRec.ward?.id || wardRec.id || "IN-KA-BLR-W148");
      const sample = new TextEncoder().encode(JSON.stringify({ ward: wardId, kind: "public_gazette_chunk", v: 1, ts: Math.floor(nowSec() / 60) * 60 }));
      const sha = await sha256HexAsync(sample);
      await opfsStore.put(sha, sample);
      const reread = await opfsStore.get(sha);
      if (!reread) throw new Error("Chunk readback returned empty");
      const stats = opfsStore.stats();
      if (st) st.textContent = "Verified SHA-256 " + sha.slice(0, 12) + "… stored in " + stats.backend.toUpperCase() + " (" + stats.chunks + "/" + stats.maxChunks + " chunks, " + stats.totalBytes + " B).";
      renderContributionsTable();
    } catch (err) {
      if (st) st.textContent = "Chunk verification failed: " + errText(err);
    }
  });

  // Fail-closed On-Device Compute Runner (WebGPU / WebNN / CPU fallback)
  $("btn-run-compute-task")?.addEventListener("click", async () => {
    const st = $("compute-task-status");
    const consentEnabled = Boolean($("toggle-role-compute")?.checked);
    const decoyMode = Boolean($("decoy-shell") && !$("decoy-shell").hidden);
    try {
      const res = await runOnDeviceComputeTask({
        classification: "PublicPublishedVerified",
        items: [
          "DPDP Act 2023 public summary",
          "RTI Act 2005 Section 6(1) citizen guide",
          "Municipal road SLA accountability rule",
        ],
        consentEnabled,
        decoyMode,
      });
      if (st) st.textContent = "Completed " + res.processedCount + " public doc(s) via " + res.backend + " in " + res.elapsedMs + " ms (digest " + res.digestHex.slice(0, 12) + "…).";
      contrib.computeTasks = Number(contrib.computeTasks || 0) + 1;
      contrib.lastComputeBackend = String(res.backend || "cpu");
      contrib.lastComputeMs = Number(res.elapsedMs || 0);
      contrib.lastComputeDigest = String(res.digestHex || "");
      saveJsonStorage("contrib", contrib);
      renderContributionsTable();
    } catch (err) {
      if (st) st.textContent = "Compute skipped: " + errText(err);
    }
  });

  // Live Audio WebRTC Voice Join / Mute / Leave
  let audioJoinSeq = 0;

  function leaveAudioRoom() {
    audioJoinSeq += 1;
    if (activeAudioStream) {
      for (const track of activeAudioStream.getTracks()) {
        try { track.stop(); } catch {}
      }
      activeAudioStream = null;
    }
    if (activeAudioPc) {
      try { activeAudioPc.close(); } catch {}
      activeAudioPc = null;
    }
    const sink = $("audio-remote-sink");
    if (sink) sink.srcObject = null;
    activeAudioRoomId = "";
    activeAudioMuted = false;
    if ($("audio-active-bar")) $("audio-active-bar").hidden = true;
    if ($("btn-audio-mute")) $("btn-audio-mute").textContent = "Mute Mic";
  }

  async function sendAudioSignal(roomId, payload) {
    if (!isSignedIn() || !AUDIO_ROOM_ID_RE.test(roomId)) return;
    try {
      const ev = await signWithGuardianOrLocal(29211, [["room", roomId], ["from", p2pMyCode]], JSON.stringify(payload));
      // Ephemeral signaling only — never persist stale SDP/ICE offers in offline outbox.
      relay.sendEventNow(ev).catch(() => null);
    } catch {}
  }

  async function handleIncomingAudioSignal(ev, roomId) {
    if (!activeAudioRoomId || roomId !== activeAudioRoomId || !activeAudioPc) return;
    if (Math.abs(nowSec() - Number(ev.created_at || 0)) > 120) return;
    if (typeof ev.content !== "string" || ev.content.length > 16384) return;
    const from = parseTagValue(ev.tags, "from");
    if (!from || from === p2pMyCode || ev.pubkey === profile.pubkeyHex) return;
    let sig;
    try { sig = JSON.parse(ev.content); } catch { return; }
    if (!sig || typeof sig !== "object") return;
    const seq = audioJoinSeq;
    try {
      if (sig.kind === "offer" && sig.sdp && typeof sig.sdp.sdp === "string" && sig.sdp.type === "offer") {
        if (activeAudioPc.signalingState !== "stable") return;
        await activeAudioPc.setRemoteDescription(sig.sdp);
        if (seq !== audioJoinSeq || !activeAudioPc) return;
        const answer = await activeAudioPc.createAnswer();
        await activeAudioPc.setLocalDescription(answer);
        if (seq !== audioJoinSeq || !activeAudioPc) return;
        sendAudioSignal(roomId, { kind: "answer", sdp: answer });
      } else if (sig.kind === "answer" && sig.sdp && typeof sig.sdp.sdp === "string" && sig.sdp.type === "answer") {
        if (activeAudioPc.signalingState !== "have-local-offer") return;
        await activeAudioPc.setRemoteDescription(sig.sdp);
      } else if (sig.kind === "ice" && sig.candidate && typeof sig.candidate.candidate === "string") {
        await activeAudioPc.addIceCandidate(sig.candidate);
      }
    } catch {}
  }

  async function joinAudioRoom(roomId, title) {
    const st = $("audio-room-status");
    if (!AUDIO_ROOM_ID_RE.test(roomId)) {
      if (st) st.textContent = "Invalid room ID.";
      return;
    }
    leaveAudioRoom();
    const mySeq = audioJoinSeq;
    if (!(navigator.mediaDevices && typeof navigator.mediaDevices.getUserMedia === "function")) {
      if (st) st.textContent = "Live voice rooms require a secure HTTPS connection and microphone access.";
      return;
    }
    let stream = null;
    let pc = null;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      if (mySeq !== audioJoinSeq) {
        for (const t of stream.getTracks()) t.stop();
        return;
      }
      await fetchIceConfig();
      if (mySeq !== audioJoinSeq) {
        for (const t of stream.getTracks()) t.stop();
        return;
      }
      pc = new RTCPeerConnection({ iceServers: cachedIceServers });
      for (const track of stream.getAudioTracks()) pc.addTrack(track, stream);
      pc.addEventListener("track", (e) => {
        const sink = $("audio-remote-sink");
        if (sink && e.streams && e.streams[0]) sink.srcObject = e.streams[0];
      });
      pc.addEventListener("icecandidate", (e) => {
        if (mySeq === audioJoinSeq && e.candidate) sendAudioSignal(roomId, { kind: "ice", candidate: e.candidate });
      });
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      if (mySeq !== audioJoinSeq) {
        for (const t of stream.getTracks()) t.stop();
        pc.close();
        return;
      }
      activeAudioRoomId = roomId;
      activeAudioStream = stream;
      activeAudioPc = pc;
      activeAudioMuted = false;
      sendAudioSignal(roomId, { kind: "offer", sdp: offer });
      if ($("audio-active-title")) $("audio-active-title").textContent = "Live: " + title;
      if ($("audio-active-bar")) $("audio-active-bar").hidden = false;
      if (st) st.textContent = "Joined voice room: " + title;
    } catch (err) {
      if (stream) {
        for (const t of stream.getTracks()) {
          try { t.stop(); } catch {}
        }
      }
      if (pc) {
        try { pc.close(); } catch {}
      }
      if (st) st.textContent = "Microphone unavailable: " + errText(err);
    }
  }

  $("btn-audio-mute")?.addEventListener("click", () => {
    if (!activeAudioStream) return;
    activeAudioMuted = !activeAudioMuted;
    for (const track of activeAudioStream.getAudioTracks()) track.enabled = !activeAudioMuted;
    if ($("btn-audio-mute")) $("btn-audio-mute").textContent = activeAudioMuted ? "Unmute Mic" : "Mute Mic";
  });

  $("btn-audio-leave")?.addEventListener("click", () => {
    leaveAudioRoom();
    if ($("audio-room-status")) $("audio-room-status").textContent = "Left audio room.";
  });

  function renderAudioRoomsList(rooms) {
    const ul = $("audio-rooms-list");
    if (!ul) return;
    ul.textContent = "";
    for (const rm of (rooms || []).slice(0, 10)) {
      const li = document.createElement("li");
      li.className = "diag-item";
      const label = document.createElement("span");
      const safeTitle = String(rm.title || rm.room_id || "Room");
      label.textContent = safeTitle + " (" + (rm.speakers?.length ?? 0) + " speaking)";
      const joinBtn = document.createElement("button");
      joinBtn.type = "button";
      joinBtn.className = "btn-secondary-sm";
      joinBtn.textContent = "Join Voice";
      const roomId = String(rm.room_id || "");
      joinBtn.addEventListener("click", () => { joinAudioRoom(roomId, safeTitle).catch(() => null); });
      li.append(label, joinBtn);
      ul.appendChild(li);
    }
  }

  async function refreshAudioRoomsList() {
    const st = $("audio-room-status");
    try {
      const listRes = await fetch("/api/cdn/v1/audio/rooms");
      if (!listRes.ok) throw new Error("status " + listRes.status);
      const data = await listRes.json();
      renderAudioRoomsList(data.rooms || []);
      if (st) st.textContent = "Loaded " + (data.rooms?.length || 0) + " live room(s).";
    } catch {
      if (st) st.textContent = "Audio rooms need a secure live connection.";
    }
  }

  $("btn-audio-refresh")?.addEventListener("click", () => {
    refreshAudioRoomsList().catch(() => null);
  });

  $("btn-audio-create")?.addEventListener("click", async () => {
    const title = ($("audio-room-title")?.value || "").trim();
    const st = $("audio-room-status");
    if (!title) {
      if (st) st.textContent = "Please enter a room topic first.";
      return;
    }
    if (!profile.pubkeyHex) {
      if (st) st.textContent = "Please unlock your account before starting an audio room.";
      return;
    }
    const roomId = "room-" + Date.now().toString(36);
    try {
      const signed = engineCall({
        op: "sign_live_audio_room",
        room_id: roomId,
        title,
        now_utc: nowSec(),
      });
      if (!signed?.signed_event) throw new Error("signing unavailable");
      const res = await fetch("/api/cdn/v1/audio/rooms", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(signed.signed_event),
      });
      if (!res.ok) throw new Error("status " + res.status);
      if ($("audio-room-title")) $("audio-room-title").value = "";
      if (st) st.textContent = "Audio room created: " + title;
      const listRes = await fetch("/api/cdn/v1/audio/rooms");
      if (listRes.ok) {
        const data = await listRes.json();
        renderAudioRoomsList(data.rooms || []);
      }
    } catch {
      if (st) st.textContent = "Audio rooms need a secure live connection.";
    }
  });

  // Backup Relays & NIP-65 Relay List Manager
  function renderRelayList() {
    const ul = $("relay-list");
    if (!ul) return;
    ul.textContent = "";
    for (const url of relay.customRelays) {
      const li = document.createElement("li");
      li.className = "diag-item";
      const span = document.createElement("span");
      span.textContent = url;
      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "btn-secondary-sm";
      rmBtn.textContent = "Remove";
      rmBtn.addEventListener("click", () => {
        relay.removeBackupRelay(url);
        saveJsonStorage("custom_relays", relay.customRelays);
        renderRelayList();
        if ($("relay-manager-status")) $("relay-manager-status").textContent = "Removed backup relay.";
      });
      li.append(span, rmBtn);
      ul.appendChild(li);
    }
  }

  relay.connectAllBackups(loadJsonStorage("custom_relays", []));
  renderRelayList();

  $("btn-relay-add")?.addEventListener("click", () => {
    const input = $("relay-url-input");
    const st = $("relay-manager-status");
    const isMinor = localStorage.getItem("sion_age_tier_v1") !== "adult18_plus";
    const expectedProtocol = location.protocol === "https:" ? "wss:" : "ws:";
    try {
      const added = relay.addBackupRelay(input?.value || "", { isMinor, originHost: location.host, expectedProtocol });
      saveJsonStorage("custom_relays", relay.customRelays);
      if (input) input.value = "";
      renderRelayList();
      if (st) st.textContent = "Added backup relay: " + added;
    } catch (err) {
      if (st) st.textContent = errText(err);
    }
  });

  $("btn-relay-publish-nip65")?.addEventListener("click", async () => {
    const st = $("relay-manager-status");
    if (!profile.secretKeyHex) {
      if (st) st.textContent = "Unlock your account first.";
      return;
    }
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const tags = [["r", proto + "//" + location.host + "/relay"]];
    if (localStorage.getItem("sion_age_tier_v1") === "adult18_plus") {
      for (const u of relay.customRelays) tags.push(["r", u]);
    }
    const ev = await signWithGuardianOrLocal(10002, tags, "");
    const out = await relay.publish(ev);
    if (st) st.textContent = out.ok ? "Relay list saved to network." : "Relay list queued for sync when online.";
  });

  // Public Transparency & Takedown Log
  $("btn-refresh-transparency")?.addEventListener("click", async () => {
    const summary = $("transparency-summary");
    const ul = $("transparency-list");
    if (ul) ul.textContent = "";
    try {
      const res = await fetch("/api/compliance/v1/legal/transparency");
      if (!res.ok) throw new Error("status " + res.status);
      const data = await res.json();
      if (summary) {
        const delayHrs = Math.round(Number(data.band_delay_secs || 0) / 3600);
        summary.textContent =
          "Legal notices published: " + Number(data.publishable_legal || 0) +
          " · Rejected (deficient): " + Number(data.deficient_rejected || 0) +
          " · Restored: " + Number(data.restored || 0) +
          " · Delay band: " + delayHrs + "h";
      }
      if (ul) {
        const bands = [
          ["Restricted media band", String(data.csam_silent_band ?? "0")],
          ["Confidential order band", String(data.rule16_confidential_band ?? "0")],
        ];
        for (const [label, val] of bands) {
          const li = document.createElement("li");
          li.className = "diag-item";
          const left = document.createElement("span");
          left.textContent = label;
          const right = document.createElement("strong");
          right.textContent = val;
          li.append(left, right);
          ul.appendChild(li);
        }
      }
    } catch {
      if (summary) summary.textContent = "Transparency log requires an active secure connection.";
    }
  });

  // Creator & Node Ledger Summary
  renderContributionsTable();
  detectComputeCapabilityTier().then((info) => {
    const el = $("compute-tier-summary");
    if (!el) return;
    const gpuLabel = info.tier === "heavy_gpu" ? "Heavy GPU" : (info.tier === "mid_gpu" ? "Mid GPU" : "CPU Micro");
    const diskLabel = info.storageTier === "storage_node" ? "Storage Node" : "Relay/Micro-Task";
    const bufPart = info.maxBufferMb > 0 ? ` · WebGPU ${info.maxBufferMb} MB` : "";
    el.textContent = `Hardware Tier: ${gpuLabel}${bufPart} · Disk Tier: ${diskLabel} (${info.freeGb} GB / ${info.freePct}%)`;
  }).catch(() => null);
  $("btn-refresh-ledger")?.addEventListener("click", async () => {
    const st = $("creator-ledger-summary");
    const stats = opfsStore.stats();
    try {
      const res = await fetch("/api/billing/v1/analytics/rollup");
      if (!res.ok) throw new Error("status " + res.status);
      const data = await res.json();
      lastReachLabel = data.suppressed || data.noisy_rounded_count == null
        ? "Hidden below privacy threshold"
        : "~" + Number(data.noisy_rounded_count);
      const rollupTxt = data.suppressed || data.noisy_rounded_count == null
        ? "Views (" + String(data.key || "IN") + "): hidden for privacy (below threshold)"
        : "Views (" + String(data.key || "IN") + "): ~" + Number(data.noisy_rounded_count);
      if (st) {
        st.textContent = rollupTxt +
          " · Local verified chunks: " + stats.chunks + " (" + stats.totalBytes + " B)" +
          " · Payouts are currently paused.";
      }
    } catch {
      lastReachLabel = "Needs a secure connection";
      if (st) {
        st.textContent = "Local verified chunks: " + stats.chunks + " (" + stats.totalBytes + " B)" +
          " · Live summary requires an active secure connection. Payouts are currently paused.";
      }
    }
    renderContributionsTable();
  });

  $("btn-lan-refresh")?.addEventListener("click", async () => {
    const st = $("lan-cluster-status");
    try {
      const res = await fetch("/api/cdn/v1/lan/plan");
      if (res.status === 503) {
        if (st) st.textContent = "No extra home Wi-Fi helper devices connected yet.";
        return;
      }
      if (!res.ok) throw new Error("status " + res.status);
      const data = await res.json();
      if (st) st.textContent = "Active home Wi-Fi helpers: " + (data.plan?.length || 0);
    } catch {
      if (st) st.textContent = "Home Wi-Fi check needs a secure live connection.";
    }
  });

  const ageInput = $("age-birth-year");
  if (ageInput) ageInput.max = String(new Date().getUTCFullYear());
  try {
    if (localStorage.getItem("sion_age_tier_v1") === "minor_under18") {
      if ($("age-gate-status")) $("age-gate-status").textContent = "Safety defaults ON (under 18): outside servers, payouts, and tracking stay locked.";
      if ($("select-payout-mode")) $("select-payout-mode").disabled = true;
    }
  } catch {}
  $("btn-age-check")?.addEventListener("click", async () => {
    const st = $("age-gate-status");
    const rawYear = Number($("age-birth-year")?.value || 0);
    const nowYear = new Date().getUTCFullYear();
    if (!Number.isInteger(rawYear) || rawYear < 1900 || rawYear > nowYear) {
      if (st) st.textContent = "Please enter a valid 4-digit birth year.";
      return;
    }
    const applyDecision = (d, sourceLabel) => {
      const tier = d.tier === "adult18_plus" ? "adult18_plus" : "minor_under18";
      try { localStorage.setItem("sion_age_tier_v1", tier); } catch {}
      if (tier === "minor_under18") {
        relay.disconnectBackups();
        localStorage.removeItem(STORAGE_PREFIX + "custom_relays");
        renderRelayList();
      }
      if ($("select-payout-mode")) $("select-payout-mode").disabled = tier === "minor_under18";
      if (st) {
        st.textContent = tier === "minor_under18"
          ? "Safety defaults ON (under 18): outside servers, payouts, and tracking stay locked (" + sourceLabel + ")."
          : "Adult account (18+): no tracking or profiling is ever used (" + sourceLabel + ").";
      }
    };
    try {
      const res = await fetch("/api/compliance/v1/age/evaluate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ birth_year: rawYear }),
      });
      if (!res.ok) throw new Error("status " + res.status);
      applyDecision(await res.json(), "checked");
    } catch {
      const approxAge = nowYear - rawYear - 1;
      applyDecision({ tier: approxAge >= 18 ? "adult18_plus" : "minor_under18" }, "offline check");
    }
  });

  // Sandboxed Community Mini-App Loader (opaque Origin pinning, zero inline scripts, zero key/duress access)
  let activeMiniAppFrame = null;
  let activeMiniAppPerms = new Set();
  let pinnedMiniAppOrigin = null;
  let miniAppRateWindow = 0;
  let miniAppRateCount = 0;
  const MINIAPP_FORBIDDEN_METHODS = new Set([
    "export_nsec",
    "get_private_key",
    "read_duress_pin",
    "wipe_vault",
    "raw_sign_without_prompt",
    "get_vault_snapshot",
  ]);
  function closeMiniApp() {
    const host = $("miniapp-sandbox-host");
    const st = $("miniapp-status");
    const closeBtn = $("btn-miniapp-close");
    activeMiniAppFrame = null;
    activeMiniAppPerms = new Set();
    pinnedMiniAppOrigin = null;
    if (host) { host.textContent = ""; host.hidden = true; }
    if (closeBtn) closeBtn.hidden = true;
    if (st) st.textContent = "Mini-App closed.";
  }
  function triggerDuressCleanup() {
    duressWiped = true;
    for (const k of Object.keys(replyStore)) delete replyStore[k];
    for (const k of Object.keys(repostEventIds)) delete repostEventIds[k];
    for (const k of Object.keys(myReactionEventIds)) delete myReactionEventIds[k];
    likedIds.clear();
    repostedIds.clear();
    bookmarkedIds.clear();
    mutedThreads.clear();
    mutedWords = [];
    userLists.clear();
    postGates.clear();
    pendingPostGates.clear();
    authorGateLists.clear();
    pinnedPostByPubkey.clear();
    myPublicFollows.clear();
    publicFollowersOfMe.clear();
    myScopedFollowAttestations.clear();
    translatedPosts.clear();
    translatingPostIds.clear();
    revealedMutedIds.clear();
    activeReplyTargetByPost.clear();
    composerQuotePost = null;
    composerGate = defaultInteractionGate("");
    editingGatePostId = "";
    chatSharePost = null;
    pendingDeletePostId = "";
    profileTargetPubkey = "";
    profileTab = "posts";
    activeView = "feed";
    activeDeepLinkPostId = null;
    seenReactionByActor.clear();
    seenRepostByActor.clear();
    seenMeTooByActor.clear();
    reactionEventMeta.clear();
    if (typeof nodeLimits === "object" && nodeLimits !== null) {
      for (const k of Object.keys(nodeLimits)) delete nodeLimits[k];
    }
    if (typeof socialPosts !== "undefined" && Array.isArray(socialPosts)) socialPosts.length = 0;
    if (typeof stories !== "undefined" && Array.isArray(stories)) stories.length = 0;
    if (typeof civicIssues !== "undefined" && Array.isArray(civicIssues)) civicIssues.length = 0;
    if (typeof chatRooms !== "undefined" && chatRooms.clear) chatRooms.clear();
    if (typeof chatMessages !== "undefined" && chatMessages.clear) chatMessages.clear();
    if (typeof dmMessages !== "undefined") {
      if (Array.isArray(dmMessages)) dmMessages.length = 0;
      else if (dmMessages.clear) dmMessages.clear();
    }
    if (typeof pendingWelcomes !== "undefined" && Array.isArray(pendingWelcomes)) pendingWelcomes.length = 0;
    if (typeof handledWelcomes !== "undefined" && handledWelcomes.clear) handledWelcomes.clear();
    if (typeof renderPendingChatInvites === "function") renderPendingChatInvites();
    if (typeof recentSignedEvents !== "undefined" && Array.isArray(recentSignedEvents)) recentSignedEvents.length = 0;
    if (typeof serverSearchCache !== "undefined" && serverSearchCache.clear) serverSearchCache.clear();
    if (typeof authorProfiles !== "undefined" && authorProfiles.clear) authorProfiles.clear();
    if (relay?.requestedAuthorPosts?.clear) relay.requestedAuthorPosts.clear();
    if (relay?.requestedAuthors?.clear) relay.requestedAuthors.clear();
    if (typeof seenEventIds !== "undefined" && seenEventIds.clear) seenEventIds.clear();
    if (typeof marmotDmRooms !== "undefined" && marmotDmRooms.clear) marmotDmRooms.clear();
    if (typeof pendingPostActions !== "undefined" && pendingPostActions.clear) pendingPostActions.clear();
    if (typeof pendingDeletions !== "undefined" && pendingDeletions.clear) pendingDeletions.clear();
    if (typeof localQuarantinedPreviews !== "undefined" && localQuarantinedPreviews.clear) localQuarantinedPreviews.clear();
    if (typeof onlineChatPeers !== "undefined" && onlineChatPeers.clear) onlineChatPeers.clear();
    if (typeof seenSentFrameSigs !== "undefined" && seenSentFrameSigs.clear) seenSentFrameSigs.clear();
    cachedIceServers = [];
    if (relay) {
      relay.wiped = true;
      clearTimeout(relay.reconnectTimer);
      if (relay.ws) { try { relay.ws.close(); } catch {} relay.ws = null; }
    }
    if (navigator.serviceWorker && navigator.serviceWorker.controller) {
      try { navigator.serviceWorker.controller.postMessage({ type: "SION_WIPE" }); } catch {}
    }
    for (const k of [
      "profile", "following", "replies", "pins", "dedup_index", "custom_relays",
      "passkey_cred_id", "passkey_prf_salt", "passkey_wrapped_vault", "passkey_mode",
      "passkey_pub_spki_b64", "passkey_pub_alg", "passkey_rp_id",
      "guardian_npub", "guardian_enrolled", "vault_snapshot",
      "onboarding_v2_done", "nip46_bunker", "nip46_client_sk", "use_nip07", "handled_welcomes",
      "private_follows_updated_at", "beta_opt_in", "local_sk_vault",
      "bookmarks", "bookmarks_updated_at", "pinned_posts", "pin_updated_at",
      "muted_threads", "muted_words", "mutes_updated_at", "user_lists",
      "post_gates", "author_gate_lists", "scoped_follow_attestations",
      "liked", "reposted", "repostEventIds", "myReactionEventIds", "node_limits", "alert_prefs", "pollVotes", "credits", "contrib", "p2p_code", "prefs",
    ]) {
      localStorage.removeItem(STORAGE_PREFIX + k);
    }
    sessionStorage.removeItem("sion_last_recovery_words");
    authGeneration += 1;
    unlockedSessionPin = "";
    inMemorySessionSealedAtMs = 0;
    inMemorySessionLastActiveMs = 0;
    activeReplyModalCtx = null;
    lastLightboxTrigger = null;
    try { $("reply-composer-dialog")?.close?.(); } catch {}
    for (const openDlg of document.querySelectorAll("dialog[open]")) {
      try { openDlg.close(); } catch {}
    }
    try {
      $("media-lightbox-img")?.removeAttribute?.("src");
      $("media-lightbox-img")?.classList?.remove?.("is-zoomed");
      if ($("media-lightbox-caption")) $("media-lightbox-caption").textContent = "";
    } catch {}
    if (typeof closePostActionMenu === "function") closePostActionMenu(false);
    clearTabSession().catch(() => null);
    localStorage.removeItem(STORAGE_PREFIX + "has_duress_pin");
    wipeBioKeyDb();
    pendingRestoreSecretHex = "";
    localStorage.removeItem(OUTBOX_STORAGE_KEY);
    localStorage.removeItem("sion_sira_node_roles_v1");
    localStorage.removeItem("sion_age_tier_v1");
    localStorage.removeItem(STORAGE_PREFIX + "enabled_modules");
    if ($("alert-scope-select")) $("alert-scope-select").value = "my_city";
    if ($("alert-urgency-select")) $("alert-urgency-select").value = "important_civic";
    if ($("toggle-quiet-hours")) $("toggle-quiet-hours").checked = true;
    if (typeof enabledModules !== "undefined") {
      enabledModules = new Set(
        HORIZON_MODULES.filter((m) => m.required || m.defaultEnabled).map((m) => m.id)
      );
      if (typeof renderFeatureToggles === "function") renderFeatureToggles();
    }
    if ($("btn-unlock-passkey")) $("btn-unlock-passkey").hidden = true;
    profile.secretKeyHex = "";
    profile.pubkeyHex = "";
    pinVault.primaryHash = "";
    pinVault.duressHash = "";
    guardianEnrolled = false;
    contrib = {
      computeTasks: 0,
      lastComputeBackend: "none",
      lastComputeMs: 0,
      lastComputeDigest: "",
      civicReports: 0,
      gazetteLookups: 0,
    };
    lastReachLabel = "Not refreshed yet";
    if ($("creator-ledger-summary")) $("creator-ledger-summary").textContent = "";
    renderContributionsTable();
    if (p2pChannel) { try { p2pChannel.close(); } catch {} p2pChannel = null; }
    if (p2pConn) { try { p2pConn.close(); } catch {} p2pConn = null; }
    if (cameraStream) { try { for (const t of cameraStream.getTracks()) t.stop(); } catch {} cameraStream = null; }
    closeMiniApp();
    leaveAudioRoom();
    radioBridge.disconnect().catch(() => null);
    updateRadioButtons();
    wakeLock.disable().catch(() => null);
    opfsStore.wipeAll().catch(() => null).finally(() => renderContributionsTable());
    relay.disconnectBackups();
    relay.outbox = [];
    renderOutboxBadge(0);
    renderRelayList();
    if ($("age-birth-year")) $("age-birth-year").value = "";
    if ($("age-gate-status")) $("age-gate-status").textContent = "";
    if ($("opfs-cache-status")) $("opfs-cache-status").textContent = "";
    if ($("compute-task-status")) $("compute-task-status").textContent = "";
    if ($("wake-lock-status")) $("wake-lock-status").textContent = "";
    if ($("toggle-wake-lock")) $("toggle-wake-lock").checked = false;
    for (const domId of ["feed-list", "social-feed", "civic-list", "issues-list", "dm-msg-list", "chat-messages-list", "dm-list", "pending-chat-invites"]) {
      const el = $(domId);
      if (el) el.textContent = "";
    }
    engine = null;
    engineBootPromise = null;
    if (typeof caches !== "undefined" && caches?.keys) {
      caches.keys().then((keys) => Promise.all(keys.map((k) => (k.startsWith("sion-alert-prefs") ? caches.delete(k) : Promise.resolve())))).catch(() => null);
    }
    if (typeof scheduleRender === "function") scheduleRender();
  }
  window.addEventListener("message", (ev) => {
    if (!activeMiniAppFrame || ev.source !== activeMiniAppFrame.contentWindow) return;
    if ("Origin" in globalThis && typeof globalThis.Origin?.from === "function") {
      try {
        const senderOrigin = globalThis.Origin.from(ev);
        if (!senderOrigin.opaque) return;
        if (!pinnedMiniAppOrigin) {
          pinnedMiniAppOrigin = senderOrigin;
        } else if (!senderOrigin.isSameOrigin(pinnedMiniAppOrigin)) {
          return;
        }
      } catch {
        return;
      }
    } else if (ev.origin !== "null") {
      return;
    }
    const msg = ev.data;
    if (!msg || typeof msg !== "object" || typeof msg.id !== "string" || typeof msg.method !== "string") return;
    try {
      if (JSON.stringify(msg).length > 65536) return;
    } catch { return; }
    const win = Math.floor(Date.now() / 60000);
    if (win !== miniAppRateWindow) { miniAppRateWindow = win; miniAppRateCount = 0; }
    if (miniAppRateCount >= 60) return;
    miniAppRateCount += 1;
    const safeMethod = msg.method.slice(0, 64);
    const reply = (ok, payload) => {
      try {
        activeMiniAppFrame.contentWindow.postMessage(
          ok ? { id: msg.id, ok: true, result: payload } : { id: msg.id, ok: false, error: payload },
          "*"
        );
      } catch {}
    };
    if (MINIAPP_FORBIDDEN_METHODS.has(safeMethod)) {
      reply(false, "Blocked: Mini-Apps can never access keys or emergency controls.");
      return;
    }
    if (safeMethod === "ward.get_coarse_geo" && activeMiniAppPerms.has("read_ward_geo")) {
      const wardRec = getSelectedWardRecord();
      reply(true, { ward: String(wardRec.ward?.id || wardRec.id || "IN-KA-BLR-W148") });
      return;
    }
    reply(false, "Permission not granted for " + safeMethod);
  });

  $("btn-miniapp-water")?.addEventListener("click", () => {
    closeMiniApp();
    const host = $("miniapp-sandbox-host");
    const st = $("miniapp-status");
    const closeBtn = $("btn-miniapp-close");
    if (!host) return;
    host.textContent = "";
    const iframe = document.createElement("iframe");
    iframe.setAttribute("sandbox", "allow-scripts");
    iframe.setAttribute("referrerpolicy", "no-referrer");
    iframe.setAttribute("title", "Ward Water Tracker Mini-App");
    iframe.style.width = "100%";
    iframe.style.height = "150px";
    iframe.style.border = "1px solid #cbd5e1";
    iframe.style.borderRadius = "8px";
    iframe.setAttribute("src", "/miniapps/ward-water-tracker/index.html");
    activeMiniAppPerms = new Set(["read_ward_geo"]);
    activeMiniAppFrame = iframe;
    host.appendChild(iframe);
    host.hidden = false;
    if (closeBtn) closeBtn.hidden = false;
    if (st) st.textContent = "Mini-App running in locked sandbox (area code only).";
  });

  $("btn-miniapp-close")?.addEventListener("click", closeMiniApp);

  window.addEventListener("online", () => {
    relay.flushOutbox(true).catch(() => null);
    collectRealDeviceTelemetry().catch(() => null);
  });
  window.addEventListener("offline", () => {
    collectRealDeviceTelemetry().catch(() => null);
  });

  const MODULE_DOM_MAP = {
    civic_fix: { dock: "dock-civic", card: "card-app-civic" },
    private_chat: { dock: "dock-chat", card: "card-app-chat" },
    polls: { dock: "dock-polls", card: "card-app-polls" },
    bazaar: { dock: "dock-bazaar", card: "card-app-bazaar" },
    phone_node: { dock: "dock-node", card: "card-app-node" },
  };
  let enabledModules = new Set(
    HORIZON_MODULES.filter((m) => m.required || m.defaultEnabled).map((m) => m.id)
  );
  try {
    const savedMods = JSON.parse(localStorage.getItem(STORAGE_PREFIX + "enabled_modules") || "null");
    if (Array.isArray(savedMods)) {
      const next = new Set();
      for (const m of HORIZON_MODULES) {
        if (m.required || savedMods.includes(m.id)) next.add(m.id);
      }
      enabledModules = next;
    }
  } catch {}
  function applyEnabledModules() {
    for (const mod of HORIZON_MODULES) {
      const dom = MODULE_DOM_MAP[mod.id];
      const on = mod.required || (enabledModules.has(mod.id) && isFeatureEnabled(mod.id));
      if (dom?.dock && $(dom.dock)) $(dom.dock).hidden = !on;
      if (dom?.card && $(dom.card)) $(dom.card).hidden = !on;
    }
    const civicOn = enabledModules.has("civic_fix") && isFeatureEnabled("civic_fix");
    const chatOn = enabledModules.has("private_chat") && isFeatureEnabled("private_chat");
    if ($("rail-civic")) $("rail-civic").hidden = !civicOn;
    if ($("btn-rail-civic-fix")) $("btn-rail-civic-fix").hidden = !civicOn;
    if ($("rail-chat")) $("rail-chat").hidden = !chatOn;
    if ($("card-app-official")) $("card-app-official").hidden = !isFeatureEnabled("official_desk");
    if ($("live-audio-card")) $("live-audio-card").hidden = !isFeatureEnabled("live_audio");
  }
  function renderFeatureToggles() {
    const list = $("feature-toggles-list");
    if (!list) return;
    list.textContent = "";
    for (const mod of HORIZON_MODULES) {
      const label = document.createElement("label");
      label.className = "role-pill node-toggle";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = mod.required || enabledModules.has(mod.id);
      cb.disabled = Boolean(mod.required);
      cb.addEventListener("change", () => {
        if (mod.required) return;
        if (cb.checked) enabledModules.add(mod.id);
        else enabledModules.delete(mod.id);
        try {
          localStorage.setItem(
            STORAGE_PREFIX + "enabled_modules",
            JSON.stringify(Array.from(enabledModules))
          );
        } catch {}
        applyEnabledModules();
      });
      const text = document.createElement("span");
      const titleFallback = mod.id.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
      const translated = t(prefs.lang || "en-IN", mod.titleKey);
      const niceTitle = translated && translated !== mod.titleKey ? translated : titleFallback;
      text.textContent = mod.required ? `${niceTitle} (Core)` : niceTitle;
      label.appendChild(cb);
      label.appendChild(text);
      list.appendChild(label);
    }
    applyEnabledModules();
  }

  // Boot UI (fail-closed: keep locked unless a valid, unexpired tab-scoped encrypted session exists)
  const hasLockVault = Boolean(loadJsonStorage("vault_snapshot", "") || pinVault.primaryHash);
  if (hasLockVault && $("app-shell")) {
    $("app-shell").hidden = true;
    if ($("sion-lock-shell")) {
      $("sion-lock-shell").hidden = false;
      if ($("btn-normal-unlock-bio")) {
        $("btn-normal-unlock-bio").hidden = !loadJsonStorage("passkey_cred_id", "");
      }
    } else if ($("decoy-shell")) {
      $("decoy-shell").hidden = false;
    }
    const expectedBootPk = String(profile.pubkeyHex || loadJsonStorage("guardian_npub", "") || "").toLowerCase();
    if (expectedBootPk) {
      const bootGen = authGeneration;
      unsealTabSession(expectedBootPk, getIdleTimeoutMs()).then(async (sess) => {
        if (!sess || duressWiped || bootGen !== authGeneration) return;
        const out = await performPinUnlock(sess.pin, bootGen, sess.sealedAtMs || 0);
        if (bootGen !== authGeneration) return;
        if (out !== "PRIMARY" && out !== "CANCELLED") {
          await clearTabSession();
        }
      }).catch(() => null);
    }
  }
  const onSessionActivity = () => {
    if (!unlockedSessionPin || !$("app-shell") || $("app-shell").hidden) return;
    const nowMs = Date.now();
    const timeoutMs = getIdleTimeoutMs();
    if (
      inMemorySessionSealedAtMs <= 0 ||
      inMemorySessionLastActiveMs <= 0 ||
      nowMs < inMemorySessionLastActiveMs - MAX_CLOCK_ROLLBACK_SKEW_MS ||
      nowMs - inMemorySessionLastActiveMs > timeoutMs ||
      nowMs < inMemorySessionSealedAtMs - MAX_CLOCK_ROLLBACK_SKEW_MS ||
      nowMs - inMemorySessionSealedAtMs > MAX_ABSOLUTE_SESSION_AGE_MS
    ) {
      $("btn-lock-app")?.click();
      return;
    }
    if (nowMs >= inMemorySessionLastActiveMs) {
      inMemorySessionLastActiveMs = nowMs;
      touchTabSessionActivity(timeoutMs);
    }
  };
  for (const evtName of ["pointerdown", "keydown", "scroll"]) {
    window.addEventListener(evtName, onSessionActivity, { passive: true });
  }
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") onSessionActivity();
  });
  setInterval(() => {
    if (!hasLockVault && !loadJsonStorage("vault_snapshot", "") && !pinVault.primaryHash) return;
    if (!$("app-shell") || $("app-shell").hidden || !unlockedSessionPin) return;
    const nowMs = Date.now();
    const timeoutMs = getIdleTimeoutMs();
    const expectedPk = profile.pubkeyHex || loadJsonStorage("guardian_npub", "");
    const rawLast = Number(sessionStorage.getItem("sion_tab_last_active_v1") || 0);
    const effectiveLast = inMemorySessionLastActiveMs > 0 ? inMemorySessionLastActiveMs : rawLast;
    const sealedAt = inMemorySessionSealedAtMs;
    if (
      sealedAt <= 0 ||
      effectiveLast <= 0 ||
      nowMs < sealedAt - MAX_CLOCK_ROLLBACK_SKEW_MS ||
      nowMs - sealedAt > MAX_ABSOLUTE_SESSION_AGE_MS
    ) {
      $("btn-lock-app")?.click();
      return;
    }
    const valid = isSessionStillValid({
      lastActiveMs: effectiveLast,
      expiresAtMs: Math.min(effectiveLast + timeoutMs, sealedAt + MAX_ABSOLUTE_SESSION_AGE_MS),
      timeoutMs,
      nowMs,
      pubkeyHex: expectedPk,
      expectedPubkeyHex: expectedPk,
    });
    if (!valid) {
      $("btn-lock-app")?.click();
    }
  }, 15_000);
  const PRESETS = {
    optimal: { gb: 5, hrs: 6, temp: 370, bat: 30 },
    high_earning: { gb: 15, hrs: 10, temp: 385, bat: 20 },
  };
  let nodeLimits = loadPlainObject("node_limits");
  function updateEarningsAdvisorUi() {
    const planEl = $("select-data-plan");
    const gbEl = $("slider-daily-gb");
    const hrsEl = $("slider-active-hrs");
    const readEl = $("earnings-advisor-readout");
    const noteEl = $("earnings-advisor-note");
    if (!planEl || !gbEl || !hrsEl || !readEl || !noteEl) return;
    const plan = (planEl.value === "unlimited_5g" || planEl.value === "fiber_wifi") ? planEl.value : "capped_4g";
    const gb = Math.max(1, Math.min(30, Number(gbEl.value) || 5));
    const hrs = Math.max(1, Math.min(16, Number(hrsEl.value) || 6));
    if ($("out-daily-gb")) $("out-daily-gb").textContent = gb + " GB";
    if ($("out-active-hrs")) $("out-active-hrs").textContent = hrs + " hrs";
    if (plan === "capped_4g") {
      planEl.value = "capped_4g";
      readEl.textContent = "Cellular sharing PAUSED — ₹0/day on Capped 4G";
      noteEl.textContent = "Capped 4G or unknown plan detected: bulk cellular CDN blocked to protect your data pack. Switch to Wi-Fi or Unlimited 5G to earn.";
    } else {
      const hourFactor = Math.min(8, hrs) / 8;
      const monthlyLow = Math.round(gb * hourFactor * 0.65 * 2 * 30);
      const monthlyHigh = Math.round(gb * hourFactor * 0.95 * 2 * 30);
      const cov = Math.round((monthlyHigh * 100) / 349);
      readEl.textContent = `Est. ₹${monthlyLow}–₹${monthlyHigh}/mo (~${cov}% of ₹349 recharge)`;
      noteEl.textContent = "Hard safety limits always on: max 39.0 C heat, min 20% battery.";
    }
    nodeLimits = { plan, gb, hrs };
    saveJsonStorage("node_limits", nodeLimits);
  }
  function wireEarningsAdvisor() {
    const planEl = $("select-data-plan");
    const gbEl = $("slider-daily-gb");
    const hrsEl = $("slider-active-hrs");
    if (!planEl || !gbEl || !hrsEl) return;
    if (nodeLimits.plan) planEl.value = nodeLimits.plan;
    if (nodeLimits.gb) gbEl.value = String(Math.max(1, Math.min(30, Number(nodeLimits.gb))));
    if (nodeLimits.hrs) hrsEl.value = String(Math.max(1, Math.min(16, Number(nodeLimits.hrs))));
    document.querySelectorAll(".preset-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const p = PRESETS[btn.dataset.preset];
        if (p) {
          gbEl.value = String(p.gb);
          hrsEl.value = String(p.hrs);
          if ($("slider-temp")) $("slider-temp").value = String(Math.min(390, p.temp));
          if ($("slider-battery")) $("slider-battery").value = String(Math.max(20, p.bat));
          updateSliderOutputs();
        }
        updateEarningsAdvisorUi();
      });
    });
    [planEl, gbEl, hrsEl].forEach((el) => el.addEventListener("input", updateEarningsAdvisorUi));
    updateEarningsAdvisorUi();
  }

  // Wave 2: Onboarding v2, Help Center, Branded Lock & Advanced Signers
  function renderHelpCenter() {
    const box = $("help-articles-container");
    if (!box) return;
    box.textContent = "";
    HELP_ARTICLES.forEach((a, idx) => {
      const details = document.createElement("details");
      details.className = "help-article";
      if (idx === 0) details.open = true;
      const summary = document.createElement("summary");
      summary.textContent = a.title;
      const p = document.createElement("p");
      p.textContent = a.body;
      details.appendChild(summary);
      details.appendChild(p);
      box.appendChild(details);
    });
  }

  function openHelpCenter() {
    renderHelpCenter();
    $("help-dialog")?.showModal?.();
  }

  function showOnboardingStep(stepId) {
    clearDialogFeedback("onb-feedback");
    if ($("onb-context-banner") && (stepId !== "onb-step-1" || isSignedIn())) {
      $("onb-context-banner").hidden = true;
    }
    const isSignupStep = stepId === "onb-step-2" || stepId === "onb-step-3" || stepId === "onb-step-4";
    const tabIn = $("onb-tab-signin");
    const tabUp = $("onb-tab-signup");
    if (tabIn && tabUp) {
      tabIn.setAttribute("aria-selected", String(!isSignupStep));
      tabIn.classList.toggle("is-active", !isSignupStep);
      tabUp.setAttribute("aria-selected", String(isSignupStep));
      tabUp.classList.toggle("is-active", isSignupStep);
    }
    for (const id of ["onb-step-1", "onb-step-2", "onb-step-3", "onb-step-4", "onb-restore-words", "onb-restore-qr"]) {
      const el = $(id);
      if (el) el.hidden = id !== stepId;
    }
    // MWG focus management: move focus to first interactive control or step heading
    setTimeout(() => {
      const activePanel = $(stepId);
      if (!activePanel) return;
      const focusTarget = activePanel.querySelector("input:not([hidden]), textarea:not([hidden]), [tabindex='-1']");
      try { focusTarget?.focus?.(); } catch {}
    }, 0);
  }

  function hasConfirmedBackup() {
    const bunkerCfg = loadJsonStorage("nip46_bunker", null);
    return Boolean(
      loadJsonStorage("passkey_cred_id", "") ||
      loadJsonStorage("backup_words_confirmed", false) ||
      (bunkerCfg && bunkerCfg.pubkeyHex) ||
      loadJsonStorage("use_nip07", false)
    );
  }

  let pendingSignOutOpenSignIn = false;
  function openSignOutDialog({ switchMode = false } = {}) {
    try { $("header-menu-popover")?.hidePopover?.(); } catch {}
    $("vault-dialog")?.close?.();
    pendingSignOutOpenSignIn = Boolean(switchMode);
    const titleEl = $("signout-title");
    if (titleEl) titleEl.textContent = switchMode ? "Switch Account" : "Sign Out of SiON";
    const warnBox = $("signout-backup-warning");
    if (warnBox) warnBox.hidden = hasConfirmedBackup();
    const confirmBtn = $("btn-signout-confirm");
    if (confirmBtn) confirmBtn.textContent = switchMode ? "Sign Out & Switch Account" : "Sign Out Locally (Keep Cloud Backup)";
    $("signout-dialog")?.showModal?.();
  }

  function activateNip07Signer(pubkeyHex) {
    localStorage.removeItem(STORAGE_PREFIX + "nip46_bunker");
    localStorage.removeItem(STORAGE_PREFIX + "nip46_client_sk");
    profile.pubkeyHex = String(pubkeyHex).toLowerCase();
    profile.secretKeyHex = "";
    saveJsonStorage("profile", { pubkeyHex: profile.pubkeyHex, name: profile.name, handle: profile.handle });
    saveJsonStorage("use_nip07", true);
    saveJsonStorage("onboarding_v2_done", true);
    updateHeaderAvatar();
    refreshVaultStatusPills();
  }

  function activateNip46BunkerSigner(pubkeyHex, relays) {
    localStorage.removeItem(STORAGE_PREFIX + "use_nip07");
    profile.pubkeyHex = String(pubkeyHex).toLowerCase();
    profile.secretKeyHex = "";
    saveJsonStorage("profile", { pubkeyHex: profile.pubkeyHex, name: profile.name, handle: profile.handle });
    saveJsonStorage("nip46_bunker", { pubkeyHex: profile.pubkeyHex, relays });
    saveJsonStorage("onboarding_v2_done", true);
    updateHeaderAvatar();
    refreshVaultStatusPills();
  }

  function performLocalSignOut({ openSignIn = false } = {}) {
    // Safe local sign-out: clears ALL browser session & account state ONLY; NEVER revokes Guardian Share #2!
    for (const k of [
      "profile", "following", "replies", "pins", "dedup_index", "custom_relays",
      "passkey_cred_id", "passkey_prf_salt", "passkey_wrapped_vault", "passkey_mode",
      "passkey_pub_spki_b64", "passkey_pub_alg", "passkey_rp_id",
      "guardian_npub", "guardian_enrolled", "vault_snapshot", "local_sk_vault",
      "onboarding_v2_done", "nip46_bunker", "nip46_client_sk", "use_nip07",
      "backup_words_confirmed", "has_duress_pin",
      "handled_welcomes", "private_follows_updated_at", "beta_opt_in",
      "bookmarks", "bookmarks_updated_at", "pinned_posts", "pin_updated_at",
      "muted_threads", "muted_words", "mutes_updated_at", "user_lists",
      "post_gates", "author_gate_lists", "scoped_follow_attestations",
      "liked", "reposted", "repostEventIds", "myReactionEventIds",
      "pollVotes", "credits", "contrib", "p2p_code",
    ]) {
      localStorage.removeItem(STORAGE_PREFIX + k);
    }
    localStorage.removeItem(OUTBOX_STORAGE_KEY);
    localStorage.removeItem("sion_age_tier_v1");
    localStorage.removeItem("sion_sira_node_roles_v1");
    sessionStorage.removeItem("sion_last_recovery_words");
    authGeneration += 1;
    unlockedSessionPin = "";
    inMemorySessionSealedAtMs = 0;
    inMemorySessionLastActiveMs = 0;
    activeReplyModalCtx = null;
    lastLightboxTrigger = null;
    try { $("reply-composer-dialog")?.close?.(); } catch {}
    for (const openDlg of document.querySelectorAll("dialog[open]")) {
      try { openDlg.close(); } catch {}
    }
    try {
      $("media-lightbox-img")?.removeAttribute?.("src");
      $("media-lightbox-img")?.classList?.remove?.("is-zoomed");
      if ($("media-lightbox-caption")) $("media-lightbox-caption").textContent = "";
    } catch {}
    if (typeof closePostActionMenu === "function") closePostActionMenu(false);
    clearTabSession().catch(() => null);
    pendingRestoreSecretHex = "";
    pendingSignupEmailProof = "";
    guardianEnrolled = false;
    privateFollowsUpdatedAt = 0;
    betaOptIn = false;
    bookmarkedIds.clear();
    bookmarksUpdatedAt = 0;
    pinnedPostByPubkey.clear();
    pinUpdatedAt = 0;
    mutedThreads.clear();
    mutedWords = [];
    mutesUpdatedAt = 0;
    userLists.clear();
    postGates.clear();
    pendingPostGates.clear();
    authorGateLists.clear();
    myPublicFollows.clear();
    publicFollowersOfMe.clear();
    myScopedFollowAttestations.clear();
    translatedPosts.clear();
    translatingPostIds.clear();
    revealedMutedIds.clear();
    activeReplyTargetByPost.clear();
    composerQuotePost = null;
    composerGate = defaultInteractionGate("");
    editingGatePostId = "";
    chatSharePost = null;
    pendingDeletePostId = "";
    profileTargetPubkey = "";
    profileTab = "posts";
    activeView = "feed";
    activeDeepLinkPostId = null;
    if (Array.isArray(socialPosts)) socialPosts.length = 0;
    if (Array.isArray(stories)) stories.length = 0;
    if (Array.isArray(civicIssues)) civicIssues.length = 0;
    if (chatRooms?.clear) chatRooms.clear();
    if (chatMessages?.clear) chatMessages.clear();
    if (Array.isArray(dmMessages)) dmMessages.length = 0;
    else if (dmMessages?.clear) dmMessages.clear();
    if (Array.isArray(pendingWelcomes)) pendingWelcomes.length = 0;
    if (handledWelcomes?.clear) handledWelcomes.clear();
    if (typeof authorProfiles !== "undefined" && authorProfiles.clear) authorProfiles.clear();
    if (relay?.requestedAuthorPosts?.clear) relay.requestedAuthorPosts.clear();
    if (relay?.requestedAuthors?.clear) relay.requestedAuthors.clear();
    if (typeof serverSearchCache !== "undefined" && serverSearchCache.clear) serverSearchCache.clear();
    if (typeof seenEventIds !== "undefined" && seenEventIds.clear) seenEventIds.clear();
    if (typeof pendingPostActions !== "undefined" && pendingPostActions.clear) pendingPostActions.clear();
    if (typeof pendingDeletions !== "undefined" && pendingDeletions.clear) pendingDeletions.clear();
    if (typeof localQuarantinedPreviews !== "undefined" && localQuarantinedPreviews.clear) localQuarantinedPreviews.clear();
    if (typeof onlineChatPeers !== "undefined" && onlineChatPeers.clear) onlineChatPeers.clear();
    if (typeof seenSentFrameSigs !== "undefined" && seenSentFrameSigs.clear) seenSentFrameSigs.clear();
    marmotDmRooms.clear();
    recentSignedEvents.length = 0;
    if (typeof opfsStore?.wipeAll === "function") opfsStore.wipeAll().catch(() => null);
    if (cameraStream) { try { for (const t of cameraStream.getTracks()) t.stop(); } catch {} cameraStream = null; }
    if (typeof leaveAudioRoom === "function") leaveAudioRoom();
    if (typeof closeMiniApp === "function") closeMiniApp();
    if (typeof caches !== "undefined" && caches?.keys) {
      caches.keys().then((keys) => Promise.all(keys.map((k) => (k.startsWith("sion-alert-prefs") ? caches.delete(k) : Promise.resolve())))).catch(() => null);
    }
    engine = null;
    engineBootPromise = null;
    if (relay) {
      clearTimeout(relay.reconnectTimer);
      if (relay.ws) { try { relay.ws.close(); } catch {} relay.ws = null; }
      relay.outbox = [];
      renderOutboxBadge(0);
    }
    if ($("toggle-beta-optin")) $("toggle-beta-optin").checked = false;
    if ($("dm-msg-list")) $("dm-msg-list").textContent = "";
    if ($("chat-messages-list")) $("chat-messages-list").textContent = "";
    wipeBioKeyDb();
    const guestSk = generateSecretKeyHex();
    profile = {
      secretKeyHex: guestSk,
      pubkeyHex: getPublicKeyHex(guestSk),
      name: "Neighborhood Member",
      handle: "@neighbor",
    };
    saveJsonStorage("profile", profile);
    pinVault.primaryHash = "";
    pinVault.primarySalt = "";
    pinVault.duressHash = "";
    pinVault.duressSalt = "";
    if ($("sion-lock-shell")) $("sion-lock-shell").hidden = true;
    if ($("decoy-shell")) $("decoy-shell").hidden = true;
    $("app-shell").hidden = false;
    updateHeaderAvatar();
    refreshVaultStatusPills();
    updateGuardianBadge();
    if (typeof scheduleRender === "function") scheduleRender();
    ensureEngineBooted().catch(() => null);
    if (relay && typeof relay.connect === "function" && !relay.wiped) {
      try { relay.connect(); } catch {}
    }
    $("signout-dialog")?.close?.();
    if (openSignIn) {
      requireSignedIn("Signed out safely. Sign in or create another account.");
    } else {
      showToast("✓ Signed out locally. Your Cloud Backup (Share #2) stays safe.");
    }
  }

  function wireOnboardingV2() {
    const dlg = $("onboarding-dialog");
    if (!dlg) return;
    const onbLang = $("onb-lang-select");
    if (onbLang) {
      onbLang.textContent = "";
      for (const l of LANGUAGES) {
        const opt = document.createElement("option");
        opt.value = l.code;
        opt.textContent = l.nativeName === l.englishName ? l.nativeName : `${l.nativeName} (${l.englishName})`;
        onbLang.appendChild(opt);
      }
      onbLang.value = prefs.lang || "en-IN";
      onbLang.addEventListener("change", () => applyLanguage(onbLang.value));
    }

    $("onb-btn-bigtext")?.addEventListener("click", () => $("btn-easy-view")?.click());
    $("onb-open-help")?.addEventListener("click", openHelpCenter);
    $("btn-normal-lock-help")?.addEventListener("click", openHelpCenter);
    $("btn-open-help-from-acct")?.addEventListener("click", () => { $("vault-dialog")?.close(); openHelpCenter(); });
    $("btn-close-help")?.addEventListener("click", () => $("help-dialog")?.close());
    $("btn-close-advanced")?.addEventListener("click", () => $("advanced-dialog")?.close());
    $("btn-open-advanced")?.addEventListener("click", () => {
      $("vault-dialog")?.close();
      clearDialogFeedback("adv-feedback");
      const share = $("adv-share-handle");
      if (share) {
        const h = (profile.handle || "member").replace(/^@+/, "");
        share.textContent = `${h}@sionhub.com`;
      }
      $("advanced-dialog")?.showModal?.();
    });

    // Always-available dismiss buttons (Welcome screen NEVER traps users!)
    dlg.addEventListener("close", () => {
      clearDialogFeedback("onb-feedback");
      if ($("onb-context-banner")) $("onb-context-banner").hidden = true;
    });
    $("btn-close-onboarding")?.addEventListener("click", () => {
      clearDialogFeedback("onb-feedback");
      if ($("onb-context-banner")) $("onb-context-banner").hidden = true;
      dlg.close?.();
    });
    // 2-Tab switcher + safe Logout / Switch Account wiring
    $("onb-tab-signin")?.addEventListener("click", () => showOnboardingStep("onb-step-1"));
    $("onb-tab-signup")?.addEventListener("click", () => showOnboardingStep("onb-step-2"));
    $("btn-menu-lock")?.addEventListener("click", () => {
      try { $("header-menu-popover")?.hidePopover?.(); } catch {}
      $("btn-lock-app")?.click();
    });
    $("btn-menu-switch-account")?.addEventListener("click", () => openSignOutDialog({ switchMode: true }));
    $("btn-menu-signout")?.addEventListener("click", () => openSignOutDialog({ switchMode: false }));
    $("btn-vault-switch-account")?.addEventListener("click", () => openSignOutDialog({ switchMode: true }));
    $("btn-vault-signout")?.addEventListener("click", () => openSignOutDialog({ switchMode: false }));
    $("btn-signout-cancel")?.addEventListener("click", () => $("signout-dialog")?.close?.());
    $("btn-signout-backup-first")?.addEventListener("click", () => {
      $("signout-dialog")?.close?.();
      openSettingsDialog("security");
    });
    $("btn-signout-confirm")?.addEventListener("click", () => performLocalSignOut({ openSignIn: pendingSignOutOpenSignIn }));
    $("btn-close-store-picker")?.addEventListener("click", () => {
      saveJsonStorage("store_picker_dismissed", true);
      $("store-picker-dialog")?.close?.();
    });
    // Fallback click-outside light dismiss for browsers without closedby="any"
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      const outside = (e, d) => {
        const r = d.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      for (const d of document.querySelectorAll('dialog[closedby="any"]')) {
        let downOut = false;
        d.addEventListener("pointerdown", (e) => { downOut = outside(e, d); });
        d.addEventListener("pointerup", (e) => { if (downOut && outside(e, d)) d.close?.(); });
      }
    }

    // Helper: stop camera tracks cleanly for QR scanner
    const stopQrScanner = () => {
      if (qrScannerRaf) { cancelAnimationFrame(qrScannerRaf); qrScannerRaf = 0; }
      if (qrScannerStream) {
        try { for (const tr of qrScannerStream.getTracks()) tr.stop(); } catch {}
        qrScannerStream = null;
      }
      const vid = $("qr-scan-video");
      if (vid) vid.srcObject = null;
    };

    const restoreParentAfterQr = () => {
      if (qrScannerParentId) {
        const pid = qrScannerParentId;
        qrScannerParentId = "";
        $(pid)?.showModal?.();
      }
    };

    const handleScannedQrText = (rawText) => {
      const parsed = parseQrPayload(rawText);
      if (parsed.kind === "invalid") {
        if ($("qr-scan-status")) $("qr-scan-status").textContent = parsed.error;
        return false;
      }
      stopQrScanner();
      const cb = qrScannerCallback;
      qrScannerCallback = null;
      qrScannerParentId = "";
      $("qr-scanner-dialog")?.close?.();
      if (typeof cb === "function") cb(parsed);
      return true;
    };

    const decodeCanvasWithJsQr = async (canvas) => {
      try {
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        if (!ctx || canvas.width < 16 || canvas.height < 16) return "";
        const jsQR = await loadJsQr();
        const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const found = jsQR(img.data, img.width, img.height, { inversionAttempts: "attemptBoth" });
        return found && found.data ? found.data : "";
      } catch {
        return "";
      }
    };

    const startQrCameraStream = async () => {
      stopQrScanner();
      const statusEl = $("qr-scan-status");
      if (!window.isSecureContext || !navigator.mediaDevices?.getUserMedia) {
        if (statusEl) statusEl.textContent = "Camera needs HTTPS. Upload a QR photo or paste the link below.";
        $("qr-manual-uri")?.focus?.();
        return;
      }
      try {
        qrScannerStream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: qrScannerFacing }, width: { ideal: 640 }, height: { ideal: 480 } },
          audio: false,
        });
        const vid = $("qr-scan-video");
        if (!vid) return;
        vid.srcObject = qrScannerStream;
        await vid.play();
        if (statusEl) statusEl.textContent = "Point your camera at the SiON QR code.";
        const detector = typeof window.BarcodeDetector !== "undefined"
          ? new window.BarcodeDetector({ formats: ["qr_code"] })
          : null;
        const canvas = $("qr-scan-canvas") || document.createElement("canvas");
        let lastScanMs = 0;
        const tick = async (nowMs) => {
          if (!qrScannerStream || !$("qr-scanner-dialog")?.open) return;
          if (vid.readyState >= 2 && nowMs - lastScanMs > 120) {
            lastScanMs = nowMs;
            try {
              if (detector) {
                const codes = await detector.detect(vid);
                if (codes && codes.length > 0 && codes[0].rawValue) {
                  if (handleScannedQrText(codes[0].rawValue)) return;
                }
              }
            } catch {}
            // Universal offline jsQR fallback (works on Chrome Android, Firefox, Safari, Desktop!)
            const vw = Math.min(vid.videoWidth || 0, 640);
            const vh = Math.min(vid.videoHeight || 0, 640);
            if (vw > 0 && vh > 0) {
              canvas.width = vw;
              canvas.height = vh;
              const ctx = canvas.getContext("2d", { willReadFrequently: true });
              if (ctx) {
                ctx.drawImage(vid, 0, 0, vw, vh);
                const val = await decodeCanvasWithJsQr(canvas);
                if (val && handleScannedQrText(val)) return;
              }
            }
          }
          qrScannerRaf = requestAnimationFrame(tick);
        };
        qrScannerRaf = requestAnimationFrame(tick);
      } catch (e) {
        if (statusEl) statusEl.textContent = "Camera blocked or unavailable (" + errText(e) + "). Upload a QR photo or paste the link below.";
        $("qr-manual-uri")?.focus?.();
      }
    };

    const openQrScanner = async (onParsed, parentDialogId = "") => {
      // Close parent modal FIRST so mobile browsers never freeze stacked modal dialogs!
      if (parentDialogId) {
        $(parentDialogId)?.close?.();
        qrScannerParentId = parentDialogId;
      } else {
        qrScannerParentId = "";
      }
      qrScannerCallback = onParsed;
      if ($("qr-manual-uri")) $("qr-manual-uri").value = "";
      if ($("qr-scan-status")) $("qr-scan-status").textContent = "Starting camera…";
      $("qr-scanner-dialog")?.showModal?.();
      await startQrCameraStream();
    };
    openQrScannerRef = openQrScanner;

    $("btn-qr-flip-cam")?.addEventListener("click", async () => {
      qrScannerFacing = qrScannerFacing === "environment" ? "user" : "environment";
      await startQrCameraStream();
    });
    $("qr-file-input")?.addEventListener("change", async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      try {
        const bmp = await createImageBitmap(file);
        const canvas = $("qr-scan-canvas") || document.createElement("canvas");
        const maxSide = 960;
        const scale = Math.min(1, maxSide / Math.max(bmp.width, bmp.height));
        canvas.width = Math.max(1, Math.round(bmp.width * scale));
        canvas.height = Math.max(1, Math.round(bmp.height * scale));
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        ctx.drawImage(bmp, 0, 0, canvas.width, canvas.height);
        bmp.close?.();
        const val = await decodeCanvasWithJsQr(canvas);
        if (!val) {
          if ($("qr-scan-status")) $("qr-scan-status").textContent = "No QR code found in that image — try a sharper screenshot.";
          return;
        }
        handleScannedQrText(val);
      } catch (err) {
        if ($("qr-scan-status")) $("qr-scan-status").textContent = "Could not read image: " + errText(err);
      } finally {
        e.target.value = "";
      }
    });

    $("btn-close-qr-scan")?.addEventListener("click", () => {
      stopQrScanner();
      qrScannerCallback = null;
      $("qr-scanner-dialog")?.close?.();
      restoreParentAfterQr();
    });
    $("qr-scanner-dialog")?.addEventListener("close", () => {
      stopQrScanner();
      if (qrScannerCallback) {
        qrScannerCallback = null;
        restoreParentAfterQr();
      }
    });
    $("btn-qr-manual-use")?.addEventListener("click", () => {
      handleScannedQrText($("qr-manual-uri")?.value || "");
    });

    // Reusable pairing claim function (works from camera scan OR pasted sion-pair:// URI OR manual fields)
    const executePairClaim = async (pairId, claimToken, keyHex) => {
      if (!pairId || !claimToken || !keyHex || keyHex.length !== 64) {
        showToast("Enter the valid pairing code and secret key");
        return;
      }
      try {
        const resp = await fetch("/api/guardian/pair/claim", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pair_id: pairId, claim_token: claimToken }),
        });
        const j = await resp.json();
        if (!resp.ok) throw new Error(j.error || "Code expired or invalid");
        const keyBytes = Uint8Array.from(keyHex.match(/.{2}/g).map((h) => parseInt(h, 16)));
        const claimShaHex = sha256Hex(new TextEncoder().encode(claimToken));
        const decoded = await decryptQrPairingPayload(j.ciphertext_b64, keyBytes, `SION-QR-PAIR-V2|${claimShaHex}`, false);
        if (!decoded || typeof decoded !== "object") {
          throw new Error("Invalid pairing payload");
        }
        const hasSnap = typeof decoded.snapshot === "string" && decoded.snapshot.trim().length > 0;
        if (hasSnap) {
          const snapStr = decoded.snapshot.trim();
          JSON.parse(snapStr); // fail closed on corrupt snapshot JSON
          await ensureEngineBooted();
          if (!engine) {
            throw new Error("Security engine still loading — please retry in a moment.");
          }
          engineCall({ op: "import_vault_snapshot", snapshot_json: snapStr });
          saveJsonStorage("vault_snapshot", snapStr);
          try {
            const parsedSnap = JSON.parse(snapStr);
            if (parsedSnap?.frostr_public_pkg) {
              guardianEnrolled = true;
              saveJsonStorage("guardian_enrolled", true);
              if (typeof decoded.pubkeyHex === "string" && /^[0-9a-f]{64}$/i.test(decoded.pubkeyHex)) {
                saveJsonStorage("guardian_npub", decoded.pubkeyHex.toLowerCase());
              }
              updateGuardianBadge();
            }
          } catch {}
          for (const staleKey of [
            "passkey_cred_id",
            "passkey_pub_spki_b64",
            "passkey_pub_alg",
            "local_sk_vault",
            "pins",
            "has_duress_pin",
            "biometric_vault",
          ]) {
            localStorage.removeItem(STORAGE_PREFIX + staleKey);
          }
          authGeneration += 1;
          unlockedSessionPin = "";
          inMemorySessionSealedAtMs = 0;
          inMemorySessionLastActiveMs = 0;
        }
        if (typeof decoded.name === "string" && decoded.name.trim()) profile.name = decoded.name.trim().slice(0, 40);
        if (typeof decoded.handle === "string" && decoded.handle.trim()) profile.handle = decoded.handle.trim().slice(0, 32);
        if (typeof decoded.pubkeyHex === "string" && /^[0-9a-f]{64}$/i.test(decoded.pubkeyHex)) {
          profile.pubkeyHex = decoded.pubkeyHex.toLowerCase();
        }
        profile.secretKeyHex = "";
        pendingRestoreSecretHex = "";
        saveJsonStorage("profile", { pubkeyHex: profile.pubkeyHex, name: profile.name, handle: profile.handle });
        saveJsonStorage("onboarding_v2_done", true);
        updateHeaderAvatar();
        dlg.close();
        if (hasSnap) {
          $("btn-lock-app")?.click();
          showToast("✓ Device linked! Enter your Account PIN to unlock.");
        } else {
          showToast("✓ Device linked!");
        }
      } catch (e) {
        showToast(errText(e));
      }
    };

    // Branded normal unlock awaits real Argon2id vault unlock (only Extra Privacy PIN shows decoy!)
    $("btn-normal-unlock-bio")?.addEventListener("click", () => $("btn-unlock-passkey")?.click());
    $("btn-normal-unlock-pin")?.addEventListener("click", async () => {
      const val = $("normal-unlock-pin")?.value.trim() || "";
      const outcome = await performPinUnlock(val);
      if (outcome === "ERROR" && $("normal-lock-error")) {
        $("normal-lock-error").hidden = false;
      }
    });

    // Existing account options
    $("onb-start-fresh")?.addEventListener("click", () => showOnboardingStep("onb-step-2"));
    $("onb-back-1")?.addEventListener("click", () => showOnboardingStep("onb-step-1"));
    $("onb-opt-words")?.addEventListener("click", () => showOnboardingStep("onb-restore-words"));
    $("onb-restore-back")?.addEventListener("click", () => showOnboardingStep("onb-step-1"));
    let pendingSyncedPasskeyUnlock = null;

    const applyRestoredPasskeyPayload = async (payload, expectedNpub, pinForUnlock, credIdB64, fallbackMeta = {}) => {
      if (!payload?.snapshot_json || !payload?.secret_key_hex) {
        throw new Error("Encrypted vault payload is incomplete.");
      }
      const derivedNpub = getPublicKeyHex(payload.secret_key_hex).toLowerCase();
      if (derivedNpub !== String(expectedNpub || "").toLowerCase()) {
        throw new Error("Account identity mismatch — sign-in aborted.");
      }
      engineCall({ op: "import_vault_snapshot", snapshot_json: payload.snapshot_json });
      const st = engineCall({ op: "unlock_vault", pin: pinForUnlock });
      if (st?.mode !== "PRIMARY_CITIZEN") {
        throw new Error("Incorrect Account PIN — please try again.");
      }
      for (const staleKey of [
        "use_nip07",
        "nip46_bunker",
        "nip46_client_sk",
        "handled_welcomes",
        "private_follows_updated_at",
      ]) {
        localStorage.removeItem(STORAGE_PREFIX + staleKey);
      }
      marmotDmRooms.clear();
      recentSignedEvents.length = 0;
      privateFollowsUpdatedAt = 0;
      authGeneration += 1;
      const restoreNow = Date.now();
      unlockedSessionPin = pinForUnlock;
      inMemorySessionSealedAtMs = restoreNow;
      inMemorySessionLastActiveMs = restoreNow;
      sealTabSession(pinForUnlock, derivedNpub, getIdleTimeoutMs(), restoreNow).catch(() => null);
      profile = {
        secretKeyHex: payload.secret_key_hex,
        pubkeyHex: derivedNpub,
        name: payload.name || fallbackMeta.display_name || "Member",
        handle: payload.handle || fallbackMeta.handle || "@member",
      };
      // Encrypt secret_key_hex at rest with Account PIN; never persist plaintext secretKeyHex once vaulted.
      try {
        const localSkEnv = await encryptPinVaultEnvelope(
          { secret_key_hex: payload.secret_key_hex },
          pinForUnlock,
          location.hostname,
          derivedNpub
        );
        saveJsonStorage("local_sk_vault", localSkEnv);
      } catch {}
      saveJsonStorage("vault_snapshot", payload.snapshot_json);
      persistProfileSafe();
      if (payload.guardian_npub) {
        saveJsonStorage("guardian_npub", payload.guardian_npub);
      }
      saveJsonStorage("onboarding_v2_done", true);
      saveJsonStorage("backup_words_confirmed", true);
      // Cache local fast-unlock on this browser so Lock Screen opens in 1 tap.
      if (credIdB64 && window.crypto?.subtle) {
        try {
          const iv = new Uint8Array(12);
          crypto.getRandomValues(iv);
          const localKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
          await saveNonExtractableBioKey(localKey);
          const localPt = new TextEncoder().encode(JSON.stringify({ snapshot_json: payload.snapshot_json, pin: pinForUnlock }));
          const localCt = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, localKey, localPt));
          const rawCred = base64UrlToBytes(credIdB64);
          saveJsonStorage("passkey_cred_id", bytesToStdBase64(rawCred));
          saveJsonStorage("passkey_mode", "webauthn_idb");
          saveJsonStorage("passkey_wrapped_vault", { iv: bytesToStdBase64(iv), ct: bytesToStdBase64(localCt) });
        } catch {}
      }
      updateHeaderAvatar();
      refreshVaultStatusPills();
      if (!relay.ws && !relay.wiped) relay.connect();
      syncAssignedHandleFromGuardian().catch(() => null);
      resumeDeepLinkAfterUnlock();
    };

    const signInWithSyncedPasskey = async () => {
      if (!window.isSecureContext || !navigator.credentials?.get) {
        setDialogFeedback("onb-feedback", "Passkey sign-in requires HTTPS and a supported browser.", "warn");
        return;
      }
      clearDialogFeedback("onb-feedback");
      let startData = null;
      try {
        const resp = await fetch("/api/guardian/auth/passkey/login/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        if (resp.ok) startData = await resp.json();
      } catch {}

      if (!startData?.ok || !startData.challenge_id || !startData.publicKey?.rpId) {
        // Offline fallback ONLY if this browser has a local vault wrapped by passkey.
        if (loadJsonStorage("passkey_wrapped_vault", null)) {
          dlg.close?.();
          await unlockWebBiometric({ immediate: false });
          updateHeaderAvatar();
          return;
        }
        setDialogFeedback("onb-feedback", "Passkey server is temporarily unreachable — use 12-Word Backup or try again.", "warn");
        return;
      }

      const serverRpId = String(startData.publicKey.rpId);
      saveJsonStorage("passkey_rp_id", serverRpId);
      const baseOpts = parseRequestOptionsCompat(startData.publicKey);
      const prfSalt = deriveDeterministicPrfSalt(serverRpId);
      const optsWithPrf = { ...baseOpts, extensions: { ...(baseOpts.extensions || {}), prf: { eval: { first: prfSalt } } } };
      let assertion = null;
      try {
        try {
          assertion = await navigator.credentials.get({ publicKey: optsWithPrf });
        } catch (firstErr) {
          if (firstErr?.name === "NotSupportedError" || firstErr?.name === "UnknownError") {
            assertion = await navigator.credentials.get({ publicKey: baseOpts });
          } else {
            throw firstErr;
          }
        }
      } catch (e) {
        if (e?.name === "NotAllowedError" || e?.name === "AbortError") {
          setDialogFeedback("onb-feedback", "Passkey prompt cancelled — tap again anytime or choose Scan QR / 12 Words.", "warn");
          return;
        }
        setDialogFeedback("onb-feedback", "Could not open your passkey manager in this browser — try Scan QR or 12 Words.", "err");
        return;
      }
      if (!assertion) {
        setDialogFeedback("onb-feedback", "No passkey selected — try again or use Scan QR / 12 Words.", "warn");
        return;
      }
      const encoded = serializeCredentialCompat(assertion);
      const prfOut = assertion.getClientExtensionResults?.()?.prf?.results?.first || null;
      let finishResp = null;
      let finishJson = null;
      try {
        finishResp = await fetch("/api/guardian/auth/passkey/login/finish", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ challenge_id: startData.challenge_id, credential: encoded }),
        });
        finishJson = await finishResp.json().catch(() => null);
      } catch {
        setDialogFeedback("onb-feedback", "Network error verifying passkey — please try again.", "err");
        return;
      }

      if (finishResp.status === 404 && finishJson?.code === "credential_not_found") {
        if (typeof PublicKeyCredential?.signalUnknownCredential === "function") {
          await PublicKeyCredential.signalUnknownCredential({
            rpId: serverRpId,
            credentialId: encoded.id,
          }).catch(() => {});
        }
        setDialogFeedback(
          "onb-feedback",
          "This passkey isn't linked for cross-device sign-in yet. Sign in once with Scan QR or 12-Word Backup, then tap Save Passkey in Account Settings.",
          "warn"
        );
        return;
      }
      if (!finishResp.ok || !finishJson?.ok) {
        setDialogFeedback("onb-feedback", finishJson?.error || "Passkey verification failed — please try again.", "err");
        return;
      }

      // PRF-encrypted vault: never fall through to PIN prompt (PIN cannot decrypt PRF envelope).
      if (finishJson.vault_mode === "prf") {
        if (!prfOut) {
          setDialogFeedback(
            "onb-feedback",
            "This passkey was saved with hardware unlock (PRF), which this browser did not return. Try your original device or sign in with Scan QR / 12-Word Backup.",
            "warn"
          );
          return;
        }
        try {
          const payload = await decryptPrfVaultEnvelope(finishJson.wrapped_vault_b64, prfOut, serverRpId, finishJson.npub_hex);
          await applyRestoredPasskeyPayload(payload, finishJson.npub_hex, payload.pin, encoded.id, finishJson);
          signalPasskeyUserDetails({
            rpId: serverRpId,
            pubkeyHex: finishJson.npub_hex,
            handle: payload.handle || finishJson.handle || profile.handle,
            displayName: payload.name || finishJson.display_name || profile.name,
          }).catch(() => null);
          dlg.close?.();
          showToast("✓ Signed in with Passkey!");
          return;
        } catch {
          setDialogFeedback(
            "onb-feedback",
            "Could not decrypt this passkey vault in this browser. Sign in with Scan QR or 12-Word Backup, then re-save your passkey in Account Settings.",
            "err"
          );
          return;
        }
      }

      // Zero-knowledge PIN-vault path (1Password, Edge, non-PRF managers)
      pendingSyncedPasskeyUnlock = {
        wrapped_vault_b64: finishJson.wrapped_vault_b64,
        npub_hex: finishJson.npub_hex,
        handle: finishJson.handle || "@member",
        display_name: finishJson.display_name || "Member",
        rpId: serverRpId,
        credIdB64: encoded.id,
      };
      if ($("onb-passkey-pin-handle")) {
        $("onb-passkey-pin-handle").textContent = `Passkey verified for ${pendingSyncedPasskeyUnlock.handle}. Enter your Account PIN to decrypt your vault.`;
      }
      if ($("onb-passkey-pin-input")) $("onb-passkey-pin-input").value = "";
      clearDialogFeedback("onb-feedback");
      showOnboardingStep("onb-passkey-pin");
    };

    $("onb-opt-passkey")?.addEventListener("click", signInWithSyncedPasskey);
    $("onb-passkey-pin-back")?.addEventListener("click", () => {
      pendingSyncedPasskeyUnlock = null;
      showOnboardingStep("onb-step-1");
    });
    $("form-onb-passkey-pin")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!pendingSyncedPasskeyUnlock) {
        showOnboardingStep("onb-step-1");
        return;
      }
      const pin = $("onb-passkey-pin-input")?.value.trim() || "";
      if (pin.length < 4) {
        setDialogFeedback("onb-feedback", "Enter your Account PIN (at least 4 characters).", "warn");
        return;
      }
      try {
        const payload = await decryptPinVaultEnvelope(
          pendingSyncedPasskeyUnlock.wrapped_vault_b64,
          pin,
          pendingSyncedPasskeyUnlock.rpId,
          pendingSyncedPasskeyUnlock.npub_hex
        );
        await applyRestoredPasskeyPayload(
          payload,
          pendingSyncedPasskeyUnlock.npub_hex,
          pin,
          pendingSyncedPasskeyUnlock.credIdB64,
          pendingSyncedPasskeyUnlock
        );
        if ($("onb-passkey-pin-input")) $("onb-passkey-pin-input").value = "";
        pendingSyncedPasskeyUnlock = null;
        clearDialogFeedback("onb-feedback");
        dlg.close?.();
        showToast("✓ Signed in with Passkey!");
      } catch {
        setDialogFeedback("onb-feedback", "Wrong Account PIN — please try again.", "err");
      }
    });
    $("onb-opt-nip07")?.addEventListener("click", async () => {
      if (!window.nostr?.getPublicKey) {
        setDialogFeedback("onb-feedback", "No browser signer extension detected (e.g. Alby or nos2x).", "warn");
        return;
      }
      try {
        const pk = await window.nostr.getPublicKey();
        if (!/^[0-9a-f]{64}$/i.test(pk || "")) {
          setDialogFeedback("onb-feedback", "Browser signer returned an invalid public key.", "err");
          return;
        }
        activateNip07Signer(pk);
        dlg.close?.();
        showToast("✓ Browser signer connected");
      } catch (e) {
        setDialogFeedback("onb-feedback", errText(e) || "Browser signer cancelled.", "warn");
      }
    });
    $("onb-opt-qr")?.addEventListener("click", () => showOnboardingStep("onb-restore-qr"));
    $("onb-opt-bunker-qr")?.addEventListener("click", () => {
      openQrScanner((parsed) => {
        if (parsed.kind !== "bunker") {
          setDialogFeedback("onb-feedback", "That QR is not a bunker:// external signer link.", "err");
          dlg.showModal?.();
          return;
        }
        activateNip46BunkerSigner(parsed.pubkeyHex, parsed.relays);
        showToast(`✓ External signer connected (${parsed.relays[0]})`);
      }, "onboarding-dialog");
    });

    // Built-in Gmail / Email OTP verification inside Step 2 (zero Cloudflare Turnstile!)
    $("onb-email-send-btn")?.addEventListener("click", async () => {
      const email = $("onb-email-input")?.value.trim() || "";
      const st = $("onb-email-status");
      if (!email || !email.includes("@")) {
        if (st) st.textContent = "Enter a valid Gmail / email address.";
        return;
      }
      if (st) st.textContent = "Checking device (anti-bot)…";
      try {
        const altcha = await fetchAndSolveAltcha();
        if (st) st.textContent = "Sending 6-digit code…";
        const resp = await fetch("/api/guardian/auth/email-otp/request", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, purpose: "signup", altcha }),
        });
        const j = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          if (st) st.textContent = j.error || `Could not send code (HTTP ${resp.status}).`;
          return;
        }
        if ((j.fallback_mode === "altcha_pow_only" || j.fallback_mode === "altcha_passkey") && j.signup_proof_token) {
          pendingSignupEmailProof = j.signup_proof_token || "";
          if ($("onb-email-code-row")) $("onb-email-code-row").hidden = true;
          if (st) st.textContent = j.message || "✓ Device verified (email unavailable). Continue setting up your Passkey or PIN.";
          return;
        }
        if ($("onb-email-code-row")) $("onb-email-code-row").hidden = false;
        if (st) st.textContent = "✓ 6-digit code sent! Check your inbox (expires in 10 min).";
        $("onb-email-code-input")?.focus?.();
      } catch (e) {
        if (st) st.textContent = "Email service unreachable: " + errText(e);
      }
    });
    $("onb-email-verify-btn")?.addEventListener("click", async () => {
      const email = $("onb-email-input")?.value.trim() || "";
      const code = $("onb-email-code-input")?.value.trim() || "";
      const st = $("onb-email-status");
      try {
        const resp = await fetch("/api/guardian/auth/email-otp/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, code, purpose: "signup" }),
        });
        const j = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          if (st) st.textContent = j.error || "Incorrect or expired code.";
          return;
        }
        pendingSignupEmailProof = j.signup_proof_token || "";
        if ($("onb-email-code-row")) $("onb-email-code-row").hidden = true;
        if (st) st.textContent = "✓ Email verified! Your email address is NOT stored.";
      } catch (e) {
        if (st) st.textContent = "Verification failed: " + errText(e);
      }
    });
    $("onb-pair-back")?.addEventListener("click", () => showOnboardingStep("onb-step-1"));
    let googleOidcBusy = false;
    async function startPrivateGoogleSignIn(statusEl) {
      if (googleOidcBusy) return;
      googleOidcBusy = true;
      const setMsg = (m) => {
        if (statusEl) statusEl.textContent = m;
        showToast(m);
      };
      try {
        const cfgRes = await fetch("/api/guardian/auth/google/config", { cache: "no-store" });
        const cfg = await cfgRes.json().catch(() => ({}));
        if (!cfgRes.ok || !cfg.enabled || !cfg.client_id || !cfg.nonce || !cfg.state) {
          setMsg("Google Sign-In is temporarily unavailable — create an account in 10 seconds or use Passkey / QR.");
          return;
        }
        const redirectUri = `${location.origin}/auth/google/callback`;
        const authUrl =
          "https://accounts.google.com/o/oauth2/v2/auth?" +
          new URLSearchParams({
            client_id: cfg.client_id,
            redirect_uri: redirectUri,
            response_type: "id_token",
            scope: "openid",
            nonce: cfg.nonce,
            state: cfg.state,
            prompt: "select_account",
          }).toString();
        const popup = window.open(authUrl, "sion_google_oidc", "width=480,height=640");
        if (!popup) {
          setMsg("Please allow popups for Google Sign-In, or use Email Code / Passkey.");
          return;
        }
        const callbackData = await new Promise((resolve, reject) => {
          let settled = false;
          let bc = null;
          let closePoll = null;
          const cleanup = () => {
            clearTimeout(timer);
            if (closePoll) {
              clearInterval(closePoll);
              closePoll = null;
            }
            window.removeEventListener("message", onMsg);
            if (bc) {
              try { bc.close(); } catch {}
              bc = null;
            }
          };
          const handlePayload = (data) => {
            if (settled) return;
            if (!data || data.type !== "sion:google-oidc-callback") return;
            if (data.state !== cfg.state) return;
            settled = true;
            cleanup();
            resolve(data);
          };
          const timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            cleanup();
            reject(new Error("Google sign-in timed out."));
          }, 120_000);
          closePoll = setInterval(() => {
            if (settled) return;
            try {
              if (popup.closed) {
                settled = true;
                cleanup();
                resolve({ error: "popup_closed" });
              }
            } catch {}
          }, 500);
          const onMsg = (ev) => {
            if (ev.origin !== location.origin) return;
            handlePayload(ev.data);
          };
          window.addEventListener("message", onMsg);
          if (typeof BroadcastChannel !== "undefined") {
            try {
              bc = new BroadcastChannel("sion_google_oidc_v1");
              bc.onmessage = (ev) => handlePayload(ev.data);
            } catch {}
          }
        });
        if (callbackData.error || !callbackData.id_token) {
          setMsg("Google sign-in was cancelled.");
          return;
        }
        const verifyRes = await fetch("/api/guardian/zklogin/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ id_token: callbackData.id_token, nonce: cfg.nonce }),
        });
        const vj = await verifyRes.json().catch(() => ({}));
        if (!verifyRes.ok || !vj.ok || !vj.signup_proof_token) {
          setMsg(vj.error || "Could not verify Google sign-in. Try again or use Email Code.");
          return;
        }
        pendingSignupEmailProof = vj.signup_proof_token;
        const onSignInTab = Boolean($("onb-step-1") && !$("onb-step-1").hidden);
        if (vj.returning_user) {
          if (onSignInTab) {
            setDialogFeedback(
              "onb-feedback",
              "✓ Welcome back! Tap Passkey, Scan QR, or 12-Word Backup below to restore your existing account (or switch to Create Account for a new handle).",
              "ok"
            );
          } else {
            setMsg("✓ Welcome back! To restore your existing chats & username on this device, use Sign In → Scan QR or 12-Word Backup — or continue below to start a new handle.");
          }
        } else {
          const okMsg = vj.message || "✓ Verified with Google! Your Gmail address is NOT stored.";
          setMsg(okMsg);
          if (onSignInTab && typeof showOnboardingStep === "function") {
            showOnboardingStep("onb-step-2");
            if ($("onb-email-status")) $("onb-email-status").textContent = okMsg;
          }
        }
      } catch (e) {
        setMsg(errText(e) || "Google sign-in failed.");
      } finally {
        googleOidcBusy = false;
      }
    }
    $("onb-signin-google")?.addEventListener("click", () => {
      startPrivateGoogleSignIn($("onb-feedback"));
    });
    $("onb-opt-google")?.addEventListener("click", () => {
      startPrivateGoogleSignIn($("onb-email-status"));
    });
    $("btn-adv-google-zk")?.addEventListener("click", () => {
      startPrivateGoogleSignIn($("adv-feedback") || $("onb-email-status"));
    });

    // Live handle check + 1-tap suggestions (zero @siranetwork.org clutter!)
    let checkTimer = null;
    const renderSuggestions = (list) => {
      const box = $("onb-handle-suggestions");
      if (!box) return;
      box.textContent = "";
      if (!list || list.length === 0) {
        box.hidden = true;
        return;
      }
      box.hidden = false;
      for (const s of list) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn-back-pill";
        b.textContent = `@${s}`;
        b.addEventListener("click", () => {
          if ($("onb-handle-input")) $("onb-handle-input").value = s;
          triggerHandleCheck(s);
        });
        box.appendChild(b);
      }
    };
    const triggerHandleCheck = async (raw) => {
      const st = $("onb-handle-status");
      const local = validateHandleLocal(raw);
      if (!local.ok) {
        if (st) st.textContent = local.reason;
        renderSuggestions(suggestHandlesLocal(raw));
        return;
      }
      if (st) st.textContent = "Checking availability…";
      try {
        const resp = await fetch(`/api/guardian/handles/check?name=${encodeURIComponent(local.handle)}`);
        if (!resp.ok) throw new Error("check unavailable");
        const j = await resp.json();
        if (j.available) {
          if (st) st.textContent = `✓ @${local.handle} is available`;
          renderSuggestions([]);
        } else {
          if (st) st.textContent = j.reason || `@${local.handle} is taken — tap one that's open:`;
          renderSuggestions(j.suggestions || suggestHandlesLocal(local.handle));
        }
      } catch {
        if (st) st.textContent = "Could not check availability right now — we'll verify when you save.";
        renderSuggestions([]);
      }
    };
    $("onb-handle-input")?.addEventListener("input", (e) => {
      clearTimeout(checkTimer);
      checkTimer = setTimeout(() => triggerHandleCheck(e.target.value), 250);
    });

    $("onb-next-3")?.addEventListener("click", (e) => {
      e.preventDefault();
      const nm = $("onb-name-input")?.value.trim() || "";
      const hd = validateHandleLocal($("onb-handle-input")?.value || "");
      if (!nm) {
        showToast("Please enter your name");
        $("onb-name-input")?.focus?.();
        return;
      }
      if (!hd.ok) {
        showToast(hd.reason);
        $("onb-handle-input")?.focus?.();
        return;
      }
      if (!pendingSignupEmailProof) {
        setDialogFeedback("onb-feedback", "Verify with Google (1 tap) or a 6-digit Email Code first so bots cannot create fake accounts.", "warn");
        $("onb-opt-google")?.focus?.();
        return;
      }
      profile.name = nm;
      profile.handle = `@${hd.handle}`;
      saveJsonStorage("profile", profile);
      updateHeaderAvatar();
      showOnboardingStep("onb-step-3");
    });
    $("form-onb-step2")?.addEventListener("submit", (e) => {
      e.preventDefault();
      $("onb-next-3")?.click();
    });
    $("form-onb-step3")?.addEventListener("submit", (e) => {
      e.preventDefault();
      $("onb-save-pin")?.click();
    });
    $("form-onb-restore")?.addEventListener("submit", (e) => {
      e.preventDefault();
      $("onb-restore-submit")?.click();
    });
    $("onb-restore-words-input")?.addEventListener("input", (e) => {
      const words = String(e.target.value || "").trim().split(/\s+/).filter(Boolean);
      const pill = $("onb-restore-word-count");
      if (pill) {
        pill.textContent = `${words.length} / 12 words`;
        pill.classList.toggle("is-ok", words.length === 12);
      }
    });

    // Screen 3 (two-stage so Fingerprint ALWAYS receives a fresh user click gesture!)
    const finishToStep4 = () => {
      clearDialogFeedback("onb-feedback");
      if ($("onb-context-banner")) $("onb-context-banner").hidden = true;
      if ($("onb-done-handle")) $("onb-done-handle").textContent = `${profile.name} (${profile.handle})`;
      saveJsonStorage("onboarding_v2_done", true);
      updateHeaderAvatar();
      showOnboardingStep("onb-step-4");
    };
    const claimHandleIfPossible = async (claimSk) => {
      if (!engine || !claimSk || !profile.handle) return;
      try {
        const ts = Math.floor(Date.now() / 1000);
        const signed = engineCall({
          op: "sign_handle_claim",
          secret_hex: claimSk,
          handle: profile.handle,
          ts_utc: ts,
        });
        const altcha = await fetchAndSolveAltcha();
        const payload = { ...signed, altcha };
        if (pendingSignupEmailProof) payload.signup_proof_token = pendingSignupEmailProof;
        const resp = await fetch("/api/guardian/handles/claim", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        if (resp.ok) pendingSignupEmailProof = "";
      } catch {}
    };
    $("onb-save-pin")?.addEventListener("click", async () => {
      const pin = $("onb-pin-input")?.value.trim() || "";
      if (loadJsonStorage("vault_snapshot", "") && pin.length === 0) {
        if ($("onb-step3-stage-pin")) $("onb-step3-stage-pin").hidden = true;
        if ($("onb-step3-stage-bio")) $("onb-step3-stage-bio").hidden = false;
        return;
      }
      if (pin.length < 4) {
        showToast("PIN must be at least 4 characters");
        $("onb-pin-input")?.focus?.();
        return;
      }
      const claimSk = pendingRestoreSecretHex || profile.secretKeyHex || "";
      const savedOk = await saveVaultPinsFromValues(pin, "");
      if (!savedOk) return;
      if ($("onb-pin-input")) $("onb-pin-input").value = "";
      clearDialogFeedback("onb-feedback");
      await claimHandleIfPossible(claimSk);
      if (window.isSecureContext && navigator.credentials?.create) {
        if ($("onb-step3-stage-pin")) $("onb-step3-stage-pin").hidden = true;
        if ($("onb-step3-stage-bio")) $("onb-step3-stage-bio").hidden = false;
      } else {
        finishToStep4();
      }
    });
    // Fresh click gesture -> navigator.credentials.create() runs with ZERO preceding awaits!
    $("onb-bio-now")?.addEventListener("click", async () => {
      const res = await enrollWebBiometric(unlockedSessionPin);
      if (res.ok) finishToStep4();
    });
    $("onb-skip-bio")?.addEventListener("click", () => {
      saveJsonStorage("onboarding_v2_done", true);
      clearDialogFeedback("onb-feedback");
      if ($("onb-context-banner")) $("onb-context-banner").hidden = true;
      updateHeaderAvatar();
      dlg.close?.();
      showToast("✓ Welcome to SiON! Save your 12-word backup anytime in Account Settings.");
    });

    // Screen 4: Optional Backup Word Card, QR Link & Extra Privacy Lock (never mint mismatched random words!)
    $("onb-show-words")?.addEventListener("click", () => {
      const words = sessionStorage.getItem("sion_last_recovery_words") || "";
      if (words && $("onb-words-text") && $("onb-words-box")) {
        $("onb-words-text").textContent = words;
        $("onb-words-box").hidden = false;
        saveJsonStorage("backup_words_confirmed", true);
        return;
      }
      if (loadJsonStorage("vault_snapshot", "")) {
        showToast("Backup words were shown once at vault creation. Use Link Another Device or Safety Settings backup.");
        return;
      }
      if (engine && !pendingRestoreSecretHex) {
        try {
          const res = engineCall({ op: "generate_recovery_words" });
          if (res.words && res.secret_hex) {
            pendingRestoreSecretHex = res.secret_hex;
            sessionStorage.setItem("sion_last_recovery_words", res.words);
            if ($("onb-words-text") && $("onb-words-box")) {
              $("onb-words-text").textContent = res.words;
              $("onb-words-box").hidden = false;
            }
            return;
          }
        } catch {}
      }
      showToast("Security engine still loading — try again in a second.");
    });
    $("onb-open-pair")?.addEventListener("click", () => {
      dlg.close();
      $("btn-open-advanced")?.click();
    });
    $("onb-open-extra-lock")?.addEventListener("click", () => {
      dlg.close();
      clearDialogFeedback("vault-feedback");
      refreshVaultStatusPills();
      $("vault-dialog")?.showModal?.();
    });
    $("onb-finish")?.addEventListener("click", () => {
      sessionStorage.removeItem("sion_last_recovery_words");
      if ($("onb-words-text")) $("onb-words-text").textContent = "";
      if ($("onb-words-box")) $("onb-words-box").hidden = true;
      dlg.close();
    });

    // Restore with 12-word Backup Card (keep secret ONLY in volatile memory until vault provisioning!)
    $("onb-restore-submit")?.addEventListener("click", () => {
      const words = $("onb-restore-words-input")?.value.trim() || "";
      if (!engine) {
        showToast("Security engine still loading");
        return;
      }
      try {
        const res = engineCall({ op: "restore_from_recovery_words", words });
        pendingRestoreSecretHex = res.secret_hex;
        profile.secretKeyHex = "";
        profile.pubkeyHex = res.npub_xonly_hex;
        saveJsonStorage("profile", { pubkeyHex: res.npub_xonly_hex, name: profile.name, handle: profile.handle });
        if ($("onb-pin-input")) $("onb-pin-input").hidden = false;
        if ($("onb-save-pin")) $("onb-save-pin").hidden = false;
        if ($("onb-restore-words-input")) $("onb-restore-words-input").value = "";
        showToast("Account restored — now set a 6-digit PIN to lock it safely");
        showOnboardingStep("onb-step-3");
      } catch (e) {
        showToast(errText(e));
      }
    });

    // Advanced: Create / Claim E2E Scannable QR Device Pairing
    $("btn-adv-create-pair")?.addEventListener("click", async () => {
      const out = $("adv-pair-output");
      const qrBox = $("adv-pair-qr");
      const copyBtn = $("btn-adv-copy-pair");
      try {
        const keyBytes = crypto.getRandomValues(new Uint8Array(32));
        const claimToken = Array.from(crypto.getRandomValues(new Uint8Array(16))).map((b) => b.toString(16).padStart(2, "0")).join("");
        const keyHex = Array.from(keyBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
        const claimSha = sha256Hex(new TextEncoder().encode(claimToken));
        const ct = await encryptQrPairingPayload({
          handle: profile.handle,
          name: profile.name,
          pubkeyHex: profile.pubkeyHex,
          snapshot: loadJsonStorage("vault_snapshot", ""),
          guardianEnrolled: Boolean(guardianEnrolled),
        }, keyBytes, `SION-QR-PAIR-V2|${claimSha}`);
        const resp = await fetch("/api/guardian/pair/create", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ciphertext_b64: ct, claim_token_sha256: claimSha }),
        });
        const j = await resp.json();
        if (!resp.ok) throw new Error(j.error || "Pairing failed");
        lastPairUri = buildPairingUri(j.pair_id, claimToken, keyHex);
        if (qrBox) {
          qrBox.textContent = "";
          qrBox.appendChild(renderQrSvg(lastPairUri, 220));
          qrBox.hidden = false;
        }
        if (copyBtn) copyBtn.hidden = false;
        if (out) {
          out.hidden = false;
          out.textContent = `Scan with your other SiON phone or browser · Code ${j.pair_id} · expires in 5 min.`;
        }
        setDialogFeedback("adv-feedback", "✓ QR code ready — scan from your other device within 5 minutes.", "ok");
        saveJsonStorage("backup_words_confirmed", true);
      } catch (e) {
        showToast(errText(e));
      }
    });

    $("btn-adv-copy-pair")?.addEventListener("click", async () => {
      if (!lastPairUri) return;
      try {
        await navigator.clipboard.writeText(lastPairUri);
        setDialogFeedback("adv-feedback", "✓ Pairing link copied!", "ok");
      } catch {
        setDialogFeedback("adv-feedback", "Could not copy automatically — scan the QR code instead.", "warn");
      }
    });

    $("onb-pair-scan-btn")?.addEventListener("click", () => {
      openQrScanner((parsed) => {
        if (parsed.kind !== "pair") {
          setDialogFeedback("onb-feedback", "That QR is not a SiON device-link code.", "err");
          dlg.showModal?.();
          return;
        }
        executePairClaim(parsed.pairId, parsed.claimToken, parsed.keyHex);
      }, "onboarding-dialog");
    });

    $("onb-pair-claim-btn")?.addEventListener("click", async () => {
      const uriRaw = $("onb-pair-uri-input")?.value.trim() || "";
      if (uriRaw) {
        const parsed = parseQrPayload(uriRaw);
        if (parsed.kind !== "pair") {
          showToast(parsed.error || "Invalid device-link URI");
          return;
        }
        await executePairClaim(parsed.pairId, parsed.claimToken, parsed.keyHex);
        return;
      }
      const pairId = $("onb-pair-code-input")?.value.trim() || "";
      const combo = $("onb-pair-token-input")?.value.trim() || "";
      const [claimToken, keyHex] = combo.split(":");
      await executePairClaim(pairId, claimToken, keyHex);
    });

    // Advanced: Scan bunker:// QR directly into external signer input (no nested dialog!)
    $("btn-adv-scan-bunker")?.addEventListener("click", () => {
      openQrScanner((parsed) => {
        $("advanced-dialog")?.showModal?.();
        if (parsed.kind !== "bunker") {
          setDialogFeedback("adv-feedback", "That QR is not a bunker:// external signer link.", "err");
          return;
        }
        if ($("adv-bunker-uri")) $("adv-bunker-uri").value = parsed.uri;
        activateNip46BunkerSigner(parsed.pubkeyHex, parsed.relays);
        if ($("adv-signer-status")) $("adv-signer-status").textContent = `✓ External signer configured (${parsed.relays[0]})`;
        setDialogFeedback("adv-feedback", "✓ External signer scanned & saved!", "ok");
      }, "advanced-dialog");
    });

    // Advanced: NIP-46 bunker:// & NIP-07 window.nostr
    $("btn-adv-connect-bunker")?.addEventListener("click", () => {
      const res = validateBunkerUri($("adv-bunker-uri")?.value || "");
      const st = $("adv-signer-status");
      if (!res.ok) {
        if (st) st.textContent = res.error;
        showToast(res.error);
        return;
      }
      activateNip46BunkerSigner(res.pubkeyHex, res.relays);
      if (st) st.textContent = `✓ External signer configured (${res.relays[0]})`;
      showToast("External signer saved");
    });
    $("btn-adv-use-nip07")?.addEventListener("click", async () => {
      const st = $("adv-signer-status");
      if (!window.nostr?.getPublicKey) {
        if (st) st.textContent = "No browser signer extension detected (e.g. Alby or nos2x).";
        return;
      }
      try {
        const pk = await window.nostr.getPublicKey();
        if (/^[0-9a-f]{64}$/i.test(pk || "")) {
          activateNip07Signer(pk);
          if (st) st.textContent = "✓ Connected to browser signer";
          showToast("Browser signer connected");
        }
      } catch (e) {
        showToast(errText(e));
      }
    });

    // Guest-first Store Picker (Welcome screen NEVER traps users — browse feed freely!)
    const storeDlg = $("store-picker-dialog");
    const openStorePicker = () => {
      try { $("header-menu-popover")?.hidePopover?.(); } catch {}
      storeDlg?.showModal?.();
    };
    $("btn-open-store-picker")?.addEventListener("click", openStorePicker);
    $("btn-menu-store-picker")?.addEventListener("click", openStorePicker);
    $("onb-open-store-picker")?.addEventListener("click", () => {
      dlg?.close?.();
      openStorePicker();
    });
    $("btn-continue-browser")?.addEventListener("click", () => {
      saveJsonStorage("store_picker_dismissed", true);
      storeDlg?.close?.();
    });

    // Non-blocking guest banner & shared post spotlight controls
    $("btn-guest-banner-signin")?.addEventListener("click", () => {
      requireSignedIn("Sign in or create an account to like, comment, and post on SiON.");
    });
    $("btn-guest-banner-app")?.addEventListener("click", openStorePicker);
    $("btn-guest-banner-dismiss")?.addEventListener("click", () => {
      guestBannerDismissed = true;
      if ($("guest-post-banner")) $("guest-post-banner").hidden = true;
    });
    $("btn-spotlight-back")?.addEventListener("click", () => {
      clearDeepLinkTimer();
      activeDeepLinkPostId = null;
      deepLinkState = "idle";
      deepLinkStatusText = "";
      relay.clearFocusedPost();
      try {
        history.replaceState(null, "", location.pathname);
      } catch {}
      renderFocusedPost();
    });
    $("btn-spotlight-retry")?.addEventListener("click", () => {
      if (!activeDeepLinkPostId) return;
      deepLinkState = "loading";
      deepLinkStatusText = "";
      renderFocusedPost();
      startDeepLinkTimer();
      try { relay.requestPostById(activeDeepLinkPostId); } catch {}
    });

    window.addEventListener("hashchange", () => {
      const next = parsePostDeepLink(location.search, location.hash);
      if (!next.present) {
        clearDeepLinkTimer();
        activeDeepLinkPostId = null;
        deepLinkState = "idle";
        deepLinkStatusText = "";
        relay.clearFocusedPost();
        renderFocusedPost();
        return;
      }
      clearDeepLinkTimer();
      activeDeepLinkPostId = next.valid ? next.postId : null;
      deepLinkState = next.valid ? (socialPosts.some((p) => p.id === next.postId) ? "found" : "loading") : "invalid";
      deepLinkStatusText = "";
      switchView("feed");
      renderFocusedPost();
      if (next.valid && deepLinkState === "found") {
        relay.clearFocusedPost();
      } else if (next.valid && deepLinkState === "loading" && !hasLockVault) {
        startDeepLinkTimer();
        try { relay.requestPostById(next.postId); } catch {}
      }
    });

    // If user arrived directly on a shared post (?post=... or #post-...), skip Store Picker completely!
    const hasPostDeepLink = initialDeepLink.present;
    if (!hasLockVault && !isSignedIn() && !hasPostDeepLink && storeDlg && !loadJsonStorage("store_picker_dismissed", false)) {
      storeDlg.showModal?.();
    }
  }

  setupSiblingAndHttpsLinks();
  applyThemeAndSenior();
  populateLanguages();
  populateStates();
  updateHeaderAvatar();
  renderStories();
  applyLanguage(prefs.lang || "en-IN");
  renderFeatureToggles();
  updateSliderOutputs();
  wireEarningsAdvisor();
  wireOnboardingV2();
  renderOutboxBadge(relay.outbox.length);
  if (initialDeepLink.present) {
    switchView("feed");
    renderFocusedPost();
    if (initialDeepLink.valid && !hasLockVault) {
      startDeepLinkTimer();
      try { relay.requestPostById(initialDeepLink.postId); } catch {}
    }
  }
  const betaToggleEl = $("toggle-beta-optin");
  if (betaToggleEl) {
    betaToggleEl.checked = isSignedIn() && betaOptIn;
    betaToggleEl.addEventListener("change", () => {
      if (!requireSignedIn("Sign in to manage beta feature settings.")) {
        betaToggleEl.checked = false;
        betaOptIn = false;
        return;
      }
      betaOptIn = Boolean(betaToggleEl.checked);
      saveJsonStorage("beta_opt_in", betaOptIn);
  refreshRemoteFlags().catch(() => null);
      showToast(betaOptIn ? "Joined Beta features" : "Left Beta features");
    });
  }
  // --- Bluesky Post-Level Features & Profile View Helpers ---
  function createSvgPaths(paths, filled = false) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("width", "17");
    svg.setAttribute("height", "17");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", filled ? "currentColor" : "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    for (const d of paths) {
      const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    }
    return svg;
  }

  async function copyTextWithFallback(text, okMsg = "Copied") {
    const str = String(text || "");
    if (!str) return false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(str);
        showToast(okMsg);
        return true;
      }
    } catch {}
    const prev = document.activeElement;
    const ta = document.createElement("textarea");
    ta.value = str;
    ta.setAttribute("readonly", "");
    ta.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } finally {
      ta.remove();
      try { prev?.focus?.({ preventScroll: true }); } catch {}
    }
    showToast(ok ? okMsg : "Copy failed");
    return ok;
  }

  let activePostMenuEl = null;
  let activePostMenuAnchor = null;
  function closePostActionMenu(restoreFocus = false) {
    if (!activePostMenuEl) return;
    try {
      if (typeof activePostMenuEl.hidePopover === "function") activePostMenuEl.hidePopover();
    } catch {}
    activePostMenuEl.remove();
    const prev = activePostMenuAnchor;
    activePostMenuEl = null;
    activePostMenuAnchor = null;
    if (restoreFocus) {
      try { prev?.focus?.(); } catch {}
    }
  }

  function openPostActionMenu(anchorEl, items, footerNote = "") {
    if (activePostMenuAnchor === anchorEl) {
      closePostActionMenu(true);
      return;
    }
    closePostActionMenu(false);
    const pop = document.createElement("div");
    pop.className = "post-action-menu-popover";
    pop.setAttribute("popover", "auto");

    const group = document.createElement("div");
    group.className = "post-action-menu-list";
    group.setAttribute("focusgroup", "menu nomemory");
    if (!("focusGroup" in HTMLElement.prototype)) {
      group.setAttribute("role", "menu");
    }
    for (const item of items) {
      if (item.separator) {
        const hr = document.createElement("hr");
        hr.className = "post-menu-sep";
        hr.setAttribute("aria-hidden", "true");
        group.appendChild(hr);
        continue;
      }
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "post-menu-item" + (item.danger ? " is-danger" : "");
      if (!("focusGroup" in HTMLElement.prototype)) {
        btn.setAttribute("role", "menuitem");
      }
      btn.disabled = Boolean(item.disabled);
      if (item.icon) {
        const iconSpan = document.createElement("span");
        iconSpan.className = "post-menu-icon";
        iconSpan.setAttribute("aria-hidden", "true");
        iconSpan.appendChild(createIconSvg(item.icon));
        btn.appendChild(iconSpan);
      }
      const lblSpan = document.createElement("span");
      lblSpan.className = "post-menu-label";
      lblSpan.textContent = item.label;
      btn.appendChild(lblSpan);
      btn.addEventListener("click", async () => {
        closePostActionMenu(true);
        if (!item.disabled && typeof item.onSelect === "function") {
          await item.onSelect();
        }
      });
      group.appendChild(btn);
    }
    pop.appendChild(group);

    if (footerNote) {
      const note = document.createElement("p");
      note.className = "post-menu-footer-note";
      note.textContent = footerNote;
      pop.appendChild(note);
    }

    pop.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closePostActionMenu(true);
        return;
      }
      if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
      const btns = Array.from(group.querySelectorAll("button")).filter((b) => !b.disabled);
      if (btns.length === 0) return;
      const cur = btns.indexOf(document.activeElement);
      const next = e.key === "Home" ? 0 : e.key === "End" ? btns.length - 1 : (cur + (e.key === "ArrowUp" ? -1 : 1) + btns.length) % btns.length;
      e.preventDefault();
      btns[next].focus({ preventScroll: true });
    });
    pop.addEventListener("toggle", (ev) => {
      if (ev.newState === "closed" && activePostMenuEl === pop) {
        pop.remove();
        activePostMenuEl = null;
        activePostMenuAnchor = null;
      }
    });

    document.body.appendChild(pop);
    activePostMenuEl = pop;
    activePostMenuAnchor = anchorEl;
    try {
      if (typeof pop.showPopover === "function") pop.showPopover();
    } catch {}
    const rect = anchorEl.getBoundingClientRect();
    const popW = Math.min(pop.offsetWidth || 240, window.innerWidth - 16);
    const popH = pop.offsetHeight || 180;
    const top = (rect.bottom + popH + 8 > window.innerHeight) ? Math.max(8, rect.top - popH - 6) : Math.max(8, rect.bottom + 6);
    const left = Math.min(window.innerWidth - popW - 8, Math.max(8, rect.right - popW));
    pop.style.position = "fixed";
    pop.style.inset = "auto";
    pop.style.margin = "0";
    pop.style.top = `${top}px`;
    pop.style.left = `${left}px`;
  }

  function encryptSelfJson(obj) {
    const plaintext = JSON.stringify(obj);
    if (profile.secretKeyHex && profile.pubkeyHex) {
      const convKey = nip44ConversationKey(profile.secretKeyHex, profile.pubkeyHex);
      return nip44EncryptV2(convKey, plaintext);
    }
    if (engine && profile.pubkeyHex) {
      const out = engineCall({ op: "nip44_encrypt_dm", recipient_xonly_pk_hex: profile.pubkeyHex, plaintext });
      return out?.ciphertext_b64 || "";
    }
    throw new Error("Encryption unavailable");
  }

  function decryptSelfJson(ciphertext) {
    if (profile.secretKeyHex && profile.pubkeyHex) {
      const convKey = nip44ConversationKey(profile.secretKeyHex, profile.pubkeyHex);
      return JSON.parse(nip44DecryptV2(convKey, ciphertext));
    }
    if (engine && profile.pubkeyHex) {
      const out = engineCall({ op: "nip44_decrypt_dm", sender_xonly_pk_hex: profile.pubkeyHex, payload_b64: ciphertext });
      return JSON.parse(out?.plaintext || "{}");
    }
    throw new Error("Decryption unavailable");
  }

  function persistPostGates() {
    const obj = {};
    for (const [k, v] of postGates.entries()) {
      obj[k] = { ...v.gate, authorPubkey: v.authorPubkey, updatedAt: v.updatedAt };
    }
    saveJsonStorage("post_gates", obj);
  }

  async function publishEncryptedBookmarks() {
    if (!isSignedIn()) return;
    try {
      const ct = encryptSelfJson({ ids: Array.from(bookmarkedIds).slice(0, MAX_BOOKMARKS) });
      const ts = Math.max(nowSec(), bookmarksUpdatedAt + 1);
      bookmarksUpdatedAt = ts;
      saveJsonStorage("bookmarks_updated_at", ts);
      const ev = await signWithGuardianOrLocal(10003, [], ct, ts);
      seenEventIds.add(ev.id);
      await relay.publish(ev);
    } catch {}
  }

  async function toggleBookmarkPost(postId) {
    const pid = String(postId || "").toLowerCase();
    if (!isValidNostrEventId(pid)) return;
    if (bookmarkedIds.has(pid)) {
      bookmarkedIds.delete(pid);
      showToast("Bookmark removed");
    } else {
      if (bookmarkedIds.size >= MAX_BOOKMARKS) {
        showToast("Bookmark limit reached (500)");
        return;
      }
      bookmarkedIds.add(pid);
      showToast("Saved to Bookmarks");
    }
    saveJsonStorage("bookmarks", Array.from(bookmarkedIds));
    scheduleRender({ focused: true, social: true, explore: true });
    if (activeView === "profile") renderProfileView();
    await publishEncryptedBookmarks();
  }

  async function togglePinPost(postId) {
    if (!isSignedIn() || !profile.pubkeyHex) return;
    const pid = String(postId || "").toLowerCase();
    const curPin = pinnedPostByPubkey.get(profile.pubkeyHex) || "";
    const nextPin = curPin === pid ? "" : pid;
    if (nextPin) pinnedPostByPubkey.set(profile.pubkeyHex, nextPin);
    else pinnedPostByPubkey.delete(profile.pubkeyHex);
    const ts = Math.max(nowSec(), pinUpdatedAt + 1);
    pinUpdatedAt = ts;
    saveJsonStorage("pin_updated_at", ts);
    saveJsonStorage("pinned_posts", Object.fromEntries(pinnedPostByPubkey));
    showToast(nextPin ? "Pinned to your profile" : "Unpinned from your profile");
    if (activeView === "profile") renderProfileView();
    const tags = nextPin ? [["e", nextPin]] : [];
    try {
      const ev = await signWithGuardianOrLocal(10001, tags, "", ts);
      seenEventIds.add(ev.id);
      await relay.publish(ev);
    } catch {}
  }

  async function publishEncryptedMutes() {
    if (!isSignedIn()) return;
    try {
      const ct = encryptSelfJson({
        threads: Array.from(mutedThreads).slice(0, MAX_MUTED_THREADS),
        words: mutedWords.slice(0, MAX_MUTED_WORDS),
      });
      const ts = Math.max(nowSec(), mutesUpdatedAt + 1);
      mutesUpdatedAt = ts;
      saveJsonStorage("mutes_updated_at", ts);
      const ev = await signWithGuardianOrLocal(10000, [], ct, ts);
      seenEventIds.add(ev.id);
      await relay.publish(ev);
    } catch {}
  }

  async function toggleMuteThread(postId) {
    const pid = String(postId || "").toLowerCase();
    if (!isValidNostrEventId(pid)) return;
    if (mutedThreads.has(pid)) {
      mutedThreads.delete(pid);
      showToast("Thread unmuted");
    } else {
      if (mutedThreads.size >= MAX_MUTED_THREADS) {
        const oldest = mutedThreads.values().next().value;
        if (oldest) mutedThreads.delete(oldest);
      }
      mutedThreads.add(pid);
      showToast("Thread muted");
    }
    saveJsonStorage("muted_threads", Array.from(mutedThreads));
    scheduleRender({ focused: true, social: true, explore: true });
    await publishEncryptedMutes();
  }

  async function publishEncryptedUserList(listObj, deleted = false) {
    if (!isSignedIn()) return;
    try {
      const safeHandles = {};
      if (listObj.memberHandles && typeof listObj.memberHandles === "object") {
        for (const [k, v] of Object.entries(listObj.memberHandles)) {
          const pkLow = String(k || "").toLowerCase();
          const hClean = sanitizeListMemberHandle(v);
          if (isValidNostrEventId(pkLow) && hClean) safeHandles[pkLow] = hClean;
        }
      }
      const ct = encryptSelfJson({
        name: listObj.name,
        members: listObj.members.slice(0, MAX_MEMBERS_PER_LIST),
        member_handles: safeHandles,
        deleted: Boolean(deleted),
      });
      const ev = await signWithGuardianOrLocal(30000, [["d", listObj.dTag]], ct);
      seenEventIds.add(ev.id);
      await relay.publish(ev);
    } catch {}
  }

  async function publishScopedFollowAttestation(authorPubkey) {
    const target = String(authorPubkey || "").toLowerCase();
    if (!isValidNostrEventId(target) || target === profile.pubkeyHex?.toLowerCase()) return;
    try {
      const ev = await signWithGuardianOrLocal(33892, [["d", target]], "");
      myScopedFollowAttestations.add(target);
      saveJsonStorage("scoped_follow_attestations", Array.from(myScopedFollowAttestations));
      seenEventIds.add(ev.id);
      await relay.publish(ev);
      showToast("Follow confirmed — you can reply now");
    } catch (err) {
      showToast(errText(err));
    }
  }

  async function publishPostInteractionGate(postId, gateDraft) {
    const pid = String(postId || "").toLowerCase();
    if (!isValidNostrEventId(pid)) return;
    const prevRec = postGates.get(pid);
    const selectedLists = Array.isArray(gateDraft.allowed_list_d_tags)
      ? gateDraft.allowed_list_d_tags.filter((s) => typeof s === "string").slice(0, 20)
      : [];
    let gateSalt = "";
    if (gateDraft.reply_mode === "restricted") {
      const saltBytes = new Uint8Array(16);
      crypto.getRandomValues(saltBytes);
      gateSalt = Array.from(saltBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    const hashes = new Set();
    if (gateDraft.reply_mode === "restricted") {
      if (gateDraft.allow_following) {
        for (const pk of following) {
          if (isValidNostrEventId(pk)) hashes.add(await computePostActorHashHex(pid, pk, gateSalt));
        }
      }
      for (const dt of selectedLists) {
        const list = userLists.get(dt);
        if (!list) continue;
        for (const pk of list.members || []) {
          if (isValidNostrEventId(pk)) hashes.add(await computePostActorHashHex(pid, pk, gateSalt));
        }
      }
    }
    if (hashes.size > 500) {
      showToast("Only the first 500 allowed people were included in this post gate.");
    }
    const payload = validateAndNormalizeGate(pid, {
      v: 1,
      post_id: pid,
      reply_mode: gateDraft.reply_mode || "anyone",
      allow_followers: Boolean(gateDraft.allow_followers),
      allow_following: Boolean(gateDraft.allow_following),
      allow_mentioned: Boolean(gateDraft.allow_mentioned),
      allow_lists: selectedLists.length > 0,
      gate_salt: gateSalt,
      allowed_pubkey_hashes: Array.from(hashes).sort().slice(0, 500),
      allow_quotes: gateDraft.allow_quotes !== false,
      logged_in_only: Boolean(gateDraft.logged_in_only),
    });
    if (!payload) return;
    if (selectedLists.length > 0) authorGateLists.set(pid, selectedLists);
    else authorGateLists.delete(pid);
    saveJsonStorage("author_gate_lists", Object.fromEntries(authorGateLists));
    const ts = Math.max(nowSec(), (Number(prevRec?.updatedAt) || 0) + 1);
    const ev = await signWithGuardianOrLocal(33891, [["d", pid]], JSON.stringify(payload), ts);
    postGates.set(pid, { gate: payload, authorPubkey: profile.pubkeyHex.toLowerCase(), updatedAt: Number(ev.created_at) || ts });
    persistPostGates();
    seenEventIds.add(ev.id);
    await relay.publish(ev);
    scheduleRender({ focused: true, social: true, explore: true });
    showToast("Interaction settings saved");
  }

  async function translatePostText(post) {
    const pid = post.id;
    const existing = translatedPosts.get(pid);
    if (existing && !existing.showOriginal) {
      existing.showOriginal = true;
      scheduleRender({ focused: true, social: true, explore: true });
      return;
    }
    if (existing && existing.showOriginal) {
      existing.showOriginal = false;
      scheduleRender({ focused: true, social: true, explore: true });
      return;
    }
    const text = String(post.text || "").trim().slice(0, 1000);
    if (!text) return;
    const target = String(prefs.lang || "en-IN").split("-")[0].toLowerCase() || "en";
    translatingPostIds.add(pid);
    scheduleRender({ focused: true, social: true, explore: true });
    try {
      // Progressive enhancement: try on-device Translator API when available in browser
      if (typeof globalThis.Translator === "function" || typeof globalThis.Translator?.create === "function") {
        try {
          const detector = typeof globalThis.LanguageDetector?.create === "function"
            ? await globalThis.LanguageDetector.create()
            : null;
          let srcLang = "auto";
          if (detector) {
            const det = await detector.detect(text);
            if (Array.isArray(det) && det[0]?.detectedLanguage) srcLang = det[0].detectedLanguage;
          }
          if (srcLang !== "auto" && srcLang !== target) {
            const tr = await globalThis.Translator.create({ sourceLanguage: srcLang, targetLanguage: target });
            const out = await tr.translate(text);
            if (typeof out === "string" && out.trim()) {
              translatedPosts.set(pid, { text: out, source: srcLang, target, engine: "on-device", showOriginal: false });
              translatingPostIds.delete(pid);
              scheduleRender({ focused: true, social: true, explore: true });
              return;
            }
          }
        } catch {}
      }
      // Cross-browser private fallback via self-hosted LibreTranslate (/api/translate)
      const resp = await fetch("/api/translate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, source: "auto", target }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok || !data?.ok || !data?.translatedText) {
        showToast(data?.error || "Translation unavailable right now");
      } else {
        translatedPosts.set(pid, {
          text: String(data.translatedText),
          source: String(data.detectedSource || "auto"),
          target,
          engine: "private",
          showOriginal: false,
        });
      }
    } catch {
      showToast("Translation unavailable right now");
    } finally {
      translatingPostIds.delete(pid);
      scheduleRender({ focused: true, social: true, explore: true });
    }
  }

  function startQuotePost(post) {
    composerQuotePost = post;
    if ($("social-quote-author")) $("social-quote-author").textContent = `${post.authorName} (${post.handle})`;
    if ($("social-quote-text")) $("social-quote-text").textContent = String(post.text || "").slice(0, 180);
    if ($("social-quote-preview")) $("social-quote-preview").hidden = false;
    if ($("social-composer-form")) $("social-composer-form").hidden = false;
    switchView("feed");
    $("social-text")?.focus?.();
  }

  function openSharedPostSpotlight(postId) {
    if (!isValidNostrEventId(postId)) return;
    activeDeepLinkPostId = postId;
    deepLinkState = "loading";
    switchView("feed");
    renderFocusedPost();
    try { relay.requestPostById(postId); } catch {}
  }

  function refreshComposerInteractionLabel() {
    const btn = $("btn-composer-interaction");
    if (!btn) return;
    const lbl = composerGate.reply_mode === "anyone"
      ? "Anyone can reply"
      : composerGate.reply_mode === "nobody"
        ? "Nobody can reply"
        : "Replies restricted";
    btn.textContent = `${lbl}${composerGate.allow_quotes === false ? " · No quotes" : ""} ▾`;
  }

  function openInteractionSettingsDialog(postId = "") {
    if (!requireSignedIn("Sign in to configure post interaction settings.")) return;
    editingGatePostId = postId ? String(postId).toLowerCase() : "";
    const cur = editingGatePostId
      ? (postGates.get(editingGatePostId)?.gate || defaultInteractionGate(editingGatePostId))
      : composerGate;

    if ($("int-reply-anyone")) $("int-reply-anyone").checked = cur.reply_mode !== "nobody";
    if ($("int-reply-nobody")) $("int-reply-nobody").checked = cur.reply_mode === "nobody";
    if ($("int-allow-followers")) $("int-allow-followers").checked = Boolean(cur.allow_followers);
    if ($("int-allow-following")) $("int-allow-following").checked = Boolean(cur.allow_following);
    if ($("int-allow-mentioned")) $("int-allow-mentioned").checked = Boolean(cur.allow_mentioned);
    if ($("int-allow-quotes")) $("int-allow-quotes").checked = cur.allow_quotes !== false;
    if ($("int-logged-in-only")) $("int-logged-in-only").checked = Boolean(cur.logged_in_only);

    const listBox = $("int-lists-container");
    if (listBox) {
      listBox.textContent = "";
      if (userLists.size === 0) {
        const empty = document.createElement("small");
        empty.className = "micro-muted";
        empty.textContent = "No lists yet. Create one below.";
        listBox.appendChild(empty);
      } else {
        const savedLists = editingGatePostId
          ? (authorGateLists.get(editingGatePostId) || [])
          : (cur.allowed_list_d_tags || []);
        for (const list of userLists.values()) {
          const lbl = document.createElement("label");
          lbl.className = "interaction-check-card";
          const cb = document.createElement("input");
          cb.type = "checkbox";
          cb.value = list.dTag;
          cb.checked = savedLists.includes(list.dTag);
          const span = document.createElement("span");
          span.textContent = `${list.name} (${(list.members || []).length})`;
          lbl.append(cb, span);
          listBox.appendChild(lbl);
        }
      }
    }
    const dlg = $("interaction-settings-dialog");
    if (dlg && typeof dlg.showModal === "function" && !dlg.open) dlg.showModal();
  }

  function openSendViaChatDialog(post) {
    chatSharePost = post;
    const shareText = `${String(post.text || "").slice(0, 120)}\n${location.origin}/?post=${post.id}`;
    if ($("send-chat-preview")) $("send-chat-preview").textContent = shareText;
    const wrap = $("send-chat-targets");
    if (wrap) {
      wrap.textContent = "";
      for (const r of chatRooms.values()) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn-back-pill";
        btn.textContent = `Group: ${r.room_id}`;
        btn.addEventListener("click", async () => {
          try {
            const frame = engineCall({ op: "encrypt_marmot_message", room_id: r.room_id, plaintext_utf8: shareText });
            const msgEv = await signWithGuardianOrLocal(445, [["h", r.blinded_h_tag]], JSON.stringify(frame));
            seenEventIds.add(msgEv.id);
            await relay.publish(msgEv);
            pushChatMessage(r.room_id, "You", shareText, true);
            showToast(`Sent to ${r.room_id}`);
            $("send-via-chat-dialog")?.close?.();
          } catch (err) {
            showToast(errText(err));
          }
        });
        wrap.appendChild(btn);
      }
      for (const peer of onlineChatPeers.values()) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn-back-pill";
        btn.textContent = `DM: ${String(peer.author || "Member").slice(0, 32)}`;
        btn.addEventListener("click", async () => {
          if ($("send-chat-recipient")) $("send-chat-recipient").value = peer.pubkey;
          $("form-send-chat-direct")?.requestSubmit?.();
        });
        wrap.appendChild(btn);
      }
      if (wrap.children.length === 0) {
        const hint = document.createElement("small");
        hint.className = "micro-muted";
        hint.textContent = "Enter a neighbor's @handle or ID below.";
        wrap.appendChild(hint);
      }
    }
    const dlg = $("send-via-chat-dialog");
    if (dlg && typeof dlg.showModal === "function" && !dlg.open) dlg.showModal();
  }

  function renderMutedWordsDialog() {
    const wordsEl = $("muted-words-list");
    if (wordsEl) {
      wordsEl.textContent = "";
      if (mutedWords.length === 0) {
        const empty = document.createElement("small");
        empty.className = "micro-muted";
        empty.textContent = "No muted words or tags yet.";
        wordsEl.appendChild(empty);
      }
      for (const w of mutedWords) {
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "trend-chip";
        chip.textContent = `${w} ×`;
        chip.addEventListener("click", async () => {
          mutedWords = mutedWords.filter((x) => x !== w);
          saveJsonStorage("muted_words", mutedWords);
          renderMutedWordsDialog();
          scheduleRender({ focused: true, social: true, explore: true });
          await publishEncryptedMutes();
        });
        wordsEl.appendChild(chip);
      }
    }
    const thEl = $("muted-threads-list");
    if (thEl) {
      thEl.textContent = "";
      if (mutedThreads.size === 0) {
        const empty = document.createElement("small");
        empty.className = "micro-muted";
        empty.textContent = "No muted threads.";
        thEl.appendChild(empty);
      }
      for (const tid of mutedThreads) {
        const row = document.createElement("div");
        row.className = "muted-thread-row";
        const post = socialPosts.find((p) => p.id.toLowerCase() === tid);
        const lbl = document.createElement("span");
        lbl.className = "micro-muted";
        lbl.textContent = post ? `${post.authorName}: ${post.text.slice(0, 48)}` : `Thread ${tid.slice(0, 12)}…`;
        const unBtn = document.createElement("button");
        unBtn.type = "button";
        unBtn.className = "btn-back-pill btn-compact";
        unBtn.textContent = "Unmute";
        unBtn.addEventListener("click", async () => {
          await toggleMuteThread(tid);
          renderMutedWordsDialog();
        });
        row.append(lbl, unBtn);
        thEl.appendChild(row);
      }
    }
  }

  function openMutedWordsDialog() {
    openSettingsDialog("moderation");
  }

  let lastLightboxTrigger = null;
  function openMediaLightbox(src, alt = "", triggerEl = null) {
    const origin = typeof location !== "undefined" ? location.origin : "https://sionhub.com";
    const safeSrc = isSafeLightboxImageSrc(src, origin);
    if (!safeSrc) return false;
    const dlg = $("media-lightbox");
    const imgEl = $("media-lightbox-img");
    const capEl = $("media-lightbox-caption");
    if (!dlg || !imgEl) return false;
    const safeAlt = String(alt || "").trim().slice(0, 280);
    imgEl.classList.remove("is-zoomed");
    imgEl.src = safeSrc;
    imgEl.alt = safeAlt || "Attached image";
    if (capEl) capEl.textContent = safeAlt;
    lastLightboxTrigger = triggerEl || null;
    if (!dlg.open && typeof dlg.showModal === "function") dlg.showModal();
    return true;
  }

  {
    const lbDlg = $("media-lightbox");
    const lbImg = $("media-lightbox-img");
    const lbStage = $("media-lightbox-stage");
    const lbClose = $("media-lightbox-close");
    lbClose?.addEventListener("click", () => lbDlg?.close?.());
    lbImg?.addEventListener("click", (e) => {
      e.stopPropagation();
      lbImg.classList.toggle("is-zoomed");
    });
    lbStage?.addEventListener("click", (e) => {
      if (e.target === lbStage) lbDlg?.close?.();
    });
    lbDlg?.addEventListener("click", (e) => {
      if (e.target === lbDlg) lbDlg.close?.();
    });
    lbDlg?.addEventListener("close", () => {
      if (lbImg) {
        lbImg.removeAttribute("src");
        lbImg.classList.remove("is-zoomed");
      }
      if ($("media-lightbox-caption")) $("media-lightbox-caption").textContent = "";
      const ret = lastLightboxTrigger;
      lastLightboxTrigger = null;
      if (ret && $("app-shell") && !$("app-shell").hidden) {
        try { ret.focus?.(); } catch {}
      }
    });
  }

  function openDeletePostDialog(postId) {
    pendingDeletePostId = String(postId || "").toLowerCase();
    const dlg = $("delete-post-dialog");
    if (dlg && typeof dlg.showModal === "function" && !dlg.open) dlg.showModal();
  }

  function openProfile(pubkeyHex) {
    const pk = String(pubkeyHex || profile.pubkeyHex || "").toLowerCase();
    if (!pk) return;
    profileTargetPubkey = pk;
    profileTab = "posts";
    switchView("profile");
  }

  function renderProfileView() {
    const pk = profileTargetPubkey || String(profile.pubkeyHex || "").toLowerCase();
    const isMe = Boolean(profile.pubkeyHex && pk === profile.pubkeyHex.toLowerCase());
    if (isValidNostrEventId(pk)) {
      relay.requestAuthorPosts(pk);
      relay.requestAuthorProfile(pk);
    }
    const meta = isMe
      ? { name: profile.name || "Member", handle: profile.handle || "@neighbor" }
      : (authorProfiles.get(pk) || { name: `Member ${pk.slice(0, 6)}`, handle: `@${pk.slice(0, 8)}` });
    if ($("profile-hero-avatar")) $("profile-hero-avatar").textContent = initialsOf(meta.name);
    if ($("profile-hero-name")) $("profile-hero-name").textContent = meta.name;
    if ($("profile-hero-handle")) $("profile-hero-handle").textContent = meta.handle;
    if ($("profile-view-heading")) $("profile-view-heading").textContent = isMe ? "Profile" : meta.name;
    if ($("btn-profile-edit")) $("btn-profile-edit").hidden = !isMe;
    const followBtn = $("btn-profile-follow");
    if (followBtn) {
      followBtn.hidden = isMe;
      const isF = following.has(pk);
      followBtn.classList.toggle("following", isF);
      followBtn.textContent = isF ? t(prefs.lang || "en-IN", "followingBtn") : t(prefs.lang || "en-IN", "followBtn");
      followBtn.onclick = async () => {
        if (!requireSignedIn("Sign in to follow neighbors.")) return;
        if (following.has(pk)) following.delete(pk);
        else following.add(pk);
        saveJsonStorage("following", Array.from(following));
        renderProfileView();
        publishEncryptedPrivateFollows().catch(() => null);
      };
    }
    if ($("profile-tab-bookmarks")) $("profile-tab-bookmarks").hidden = !isMe;
    if ($("profile-tab-lists")) $("profile-tab-lists").hidden = !isMe;
    if (!isMe && profileTab !== "posts") profileTab = "posts";

    for (const btn of document.querySelectorAll("[data-profile-tab]")) {
      btn.classList.toggle("active", btn.dataset.profileTab === profileTab);
    }
    const postsPanel = $("profile-posts-panel");
    const bmPanel = $("profile-bookmarks-panel");
    const listsPanel = $("profile-lists-panel");
    if (postsPanel) postsPanel.hidden = profileTab !== "posts";
    if (bmPanel) bmPanel.hidden = profileTab !== "bookmarks";
    if (listsPanel) listsPanel.hidden = profileTab !== "lists";

    if (profileTab === "posts" && postsPanel) {
      postsPanel.textContent = "";
      const pinnedId = pinnedPostByPubkey.get(pk) || "";
      const authored = socialPosts.filter((p) => String(p.pubkey || "").toLowerCase() === pk);
      const pinned = pinnedId ? authored.find((p) => p.id.toLowerCase() === pinnedId) : null;
      const rest = pinned ? authored.filter((p) => p.id.toLowerCase() !== pinnedId) : authored;
      if (pinned) postsPanel.appendChild(buildSocialPostCard(pinned, { isPinned: true }));
      for (const p of rest.slice(0, 40)) postsPanel.appendChild(buildSocialPostCard(p));
      if (!pinned && rest.length === 0) {
        const empty = document.createElement("div");
        empty.className = "horizon-card micro-muted";
        empty.textContent = "No posts yet.";
        postsPanel.appendChild(empty);
      }
    } else if (profileTab === "bookmarks" && bmPanel) {
      bmPanel.textContent = "";
      const saved = socialPosts.filter((p) => bookmarkedIds.has(String(p.id || "").toLowerCase()));
      for (const p of saved) bmPanel.appendChild(buildSocialPostCard(p));
      if (saved.length === 0) {
        const empty = document.createElement("div");
        empty.className = "horizon-card micro-muted";
        empty.textContent = "No bookmarked posts yet.";
        bmPanel.appendChild(empty);
      }
    } else if (profileTab === "lists") {
      const host = $("profile-lists-items");
      if (host) {
        host.textContent = "";
        for (const list of userLists.values()) {
          const card = document.createElement("div");
          card.className = "horizon-card vault-stack";
          const head = document.createElement("div");
          head.className = "dialog-head";
          const st = document.createElement("strong");
          st.textContent = `${list.name} (${(list.members || []).length})`;
          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "btn-back-pill btn-compact popover-danger-item";
          delBtn.textContent = "Delete";
          delBtn.addEventListener("click", async () => {
            userLists.delete(list.dTag);
            saveJsonStorage("user_lists", Object.fromEntries(userLists));
            renderProfileView();
            await publishEncryptedUserList(list, true);
          });
          head.append(st, delBtn);
          const addForm = document.createElement("form");
          addForm.className = "reply-box";
          const inp = document.createElement("input");
          inp.type = "text";
          inp.className = "horizon-input";
          inp.placeholder = "Add @handle or 64-hex pubkey";
          const addBtn = document.createElement("button");
          addBtn.type = "submit";
          addBtn.className = "btn-secondary-sm";
          addBtn.textContent = "Add";
          addForm.append(inp, addBtn);
          addForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const rawInput = inp.value.trim();
            const pk2 = await resolveRecipientPubkeyHex(rawInput);
            if (!pk2) { showToast("Enter a valid @handle or 64-hex ID"); return; }
            const enteredHandle = /^[0-9a-fA-F]{64}$/.test(rawInput) ? "" : sanitizeListMemberHandle(rawInput);
            list.memberHandles = (list.memberHandles && typeof list.memberHandles === "object") ? list.memberHandles : {};
            if (enteredHandle) {
              list.memberHandles[pk2] = enteredHandle;
              if (!authorProfiles.has(pk2)) {
                setBoundedAuthorProfile(pk2, { name: enteredHandle.slice(1), handle: enteredHandle, createdAt: 0 });
              }
            }
            relay.requestAuthorProfile(pk2);
            if (!list.members.includes(pk2) && list.members.length < MAX_MEMBERS_PER_LIST) {
              list.members.push(pk2);
              list.updatedAt = nowSec();
              saveJsonStorage("user_lists", Object.fromEntries(userLists));
              inp.value = "";
              renderProfileView();
              await publishEncryptedUserList(list, false);
            }
          });
          const chipWrap = document.createElement("div");
          chipWrap.className = "chip-wrap";
          for (const mPk of list.members || []) {
            const ap = authorProfiles.get(mPk);
            const cachedHandle = sanitizeListMemberHandle(list.memberHandles?.[mPk] || "");
            const selfHandle = (profile.pubkeyHex && mPk === profile.pubkeyHex.toLowerCase()) ? sanitizeListMemberHandle(profile.handle || "") : "";
            const mLabel = ap?.handle || cachedHandle || selfHandle || ap?.name || `${mPk.slice(0, 10)}…`;
            if (!ap && !cachedHandle && !selfHandle && isValidNostrEventId(mPk)) {
              relay.requestAuthorProfile(mPk);
            }
            const chip = document.createElement("button");
            chip.type = "button";
            chip.className = "trend-chip";
            chip.textContent = `${mLabel} ×`;
            chip.addEventListener("click", async () => {
              list.members = list.members.filter((x) => x !== mPk);
              if (list.memberHandles && list.memberHandles[mPk]) delete list.memberHandles[mPk];
              list.updatedAt = nowSec();
              saveJsonStorage("user_lists", Object.fromEntries(userLists));
              renderProfileView();
              await publishEncryptedUserList(list, false);
            });
            chipWrap.appendChild(chip);
          }
          card.append(head, addForm, chipWrap);
          host.appendChild(card);
        }
      }
    }
  }

  // X.com-style Reply Composer Modal
  let activeReplyModalCtx = null; // { post, parentReply }
  function openReplyModal(post, parentReply = null) {
    const dlg = $("reply-composer-dialog");
    if (!dlg) return;
    activeReplyModalCtx = { post, parentReply };
    const targetName = parentReply ? (parentReply.author || "Neighbor") : (post.authorName || "Member");
    const targetHandle = parentReply
      ? (parentReply.pubkey ? `@${String(parentReply.pubkey).slice(0, 8)}` : "@neighbor")
      : (post.handle || `@${String(post.pubkey || "anon").slice(0, 8)}`);
    const targetText = parentReply ? String(parentReply.text || "") : String(post.text || "");
    const targetTime = parentReply
      ? (parentReply.createdAt ? formatRelativeTime(parentReply.createdAt) : "")
      : (post.createdAt ? formatRelativeTime(post.createdAt) : "");

    if ($("reply-modal-parent-avatar")) $("reply-modal-parent-avatar").textContent = initialsOf(targetName);
    if ($("reply-modal-parent-name")) $("reply-modal-parent-name").textContent = targetName;
    if ($("reply-modal-parent-handle")) $("reply-modal-parent-handle").textContent = targetHandle;
    if ($("reply-modal-parent-time")) $("reply-modal-parent-time").textContent = targetTime ? `· ${targetTime}` : "";
    if ($("reply-modal-parent-text")) $("reply-modal-parent-text").textContent = targetText;
    if ($("reply-modal-target-handle")) $("reply-modal-target-handle").textContent = targetHandle;
    if ($("reply-modal-my-avatar")) $("reply-modal-my-avatar").textContent = initialsOf(profile.name || "S");

    const gateRecord = postGates.get(String(post.id || "").toLowerCase());
    const activeGate = gateRecord?.gate || null;
    const gateEval = evaluatePostInteractionGate(post, activeGate, profile.pubkeyHex, {
      signedIn: isSignedIn(),
      viewerFollowsAuthor: following.has(post.pubkey),
      isPublicFollower: myPublicFollows.has(post.pubkey),
      hasScopedFollowAttestation: myScopedFollowAttestations.has(post.pubkey),
      actorHash: isSignedIn() && profile.pubkeyHex
        ? sha256Hex(
            activeGate?.gate_salt
              ? `${activeGate.gate_salt.toLowerCase()}:${String(post.id || "").toLowerCase()}:${profile.pubkeyHex.toLowerCase()}`
              : `${String(post.id || "").toLowerCase()}:${profile.pubkeyHex.toLowerCase()}`
          )
        : "",
    });
    const gateBox = $("reply-modal-gate-box");
    const proofBtn = $("btn-reply-modal-follow-proof");
    const submitBtn = $("btn-reply-modal-submit");
    const inputEl = $("reply-modal-input");
    if (gateBox) gateBox.hidden = gateEval.canReply;
    if ($("reply-modal-gate-reason")) $("reply-modal-gate-reason").textContent = gateEval.replyReason || "";
    if (proofBtn) proofBtn.hidden = !gateEval.needsFollowProof;
    if (submitBtn) submitBtn.disabled = !gateEval.canReply;
    if (inputEl) {
      inputEl.value = "";
      inputEl.disabled = !gateEval.canReply;
      inputEl.placeholder = gateEval.canReply ? "Post your reply" : "Replies are restricted on this post";
    }
    if ($("reply-modal-char-count")) $("reply-modal-char-count").textContent = `0 / ${MAX_REPLY_CHARS}`;
    if (typeof dlg.showModal === "function" && !dlg.open) dlg.showModal();
    if (gateEval.canReply && inputEl) setTimeout(() => inputEl.focus(), 10);
  }

  $("btn-close-reply-modal")?.addEventListener("click", () => $("reply-composer-dialog")?.close?.());
  $("reply-modal-input")?.addEventListener("input", (e) => {
    const len = String(e.target.value || "").length;
    if ($("reply-modal-char-count")) $("reply-modal-char-count").textContent = `${len} / ${MAX_REPLY_CHARS}`;
  });
  $("btn-reply-modal-follow-proof")?.addEventListener("click", async () => {
    if (!activeReplyModalCtx) return;
    if (!requireSignedIn("Sign in to confirm follow.")) return;
    await publishScopedFollowAttestation(activeReplyModalCtx.post.pubkey);
    openReplyModal(activeReplyModalCtx.post, activeReplyModalCtx.parentReply);
  });
  $("form-reply-modal")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!activeReplyModalCtx) return;
    if (!requireSignedIn("Sign in or create an account to comment or reply.")) return;
    const { post, parentReply } = activeReplyModalCtx;
    const txt = String($("reply-modal-input")?.value || "").trim().slice(0, MAX_REPLY_CHARS);
    if (!txt) return;
    const targetParent = (parentReply?.id && isValidNostrEventId(parentReply.id)) ? parentReply.id : post.id;
    const targetPubkey = (parentReply?.pubkey && isValidNostrEventId(parentReply.pubkey)) ? parentReply.pubkey : post.pubkey;
    const rTags = [["e", post.id, "", "root"]];
    if (targetParent !== post.id) rTags.push(["e", targetParent, "", "reply"]);
    if (/^[0-9a-f]{64}$/i.test(targetPubkey || "")) rTags.push(["p", targetPubkey]);
    rTags.push(["author", profile.name]);
    const submitBtn = $("btn-reply-modal-submit");
    if (submitBtn) submitBtn.disabled = true;
    try {
      const replyEv = await signWithGuardianOrLocal(1, rTags, txt);
      const rk = post.id.toLowerCase();
      const bucket = ensureReplyRootBucket(rk);
      if (!bucket.some((r) => r.id && r.id === replyEv.id)) {
        bucket.push({
          id: replyEv.id,
          pubkey: replyEv.pubkey,
          author: profile.name,
          text: txt,
          createdAt: Number(replyEv.created_at) || Math.floor(Date.now() / 1000),
          parentId: targetParent.toLowerCase(),
        });
        replyStore[rk] = sortRepliesAscending(bucket).slice(0, MAX_REPLIES_PER_THREAD);
        saveJsonStorage("replies", replyStore);
      }
      $("reply-composer-dialog")?.close?.();
      activeReplyModalCtx = null;
      renderFocusedPost();
      renderSocialFeed();
      seenEventIds.add(replyEv.id);
      await relay.publish(replyEv);
      showToast("Reply posted");
    } catch (err) {
      showToast(errText(err) || "Reply could not be posted");
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  // Wire Bluesky post-feature buttons & dialogs
  $("btn-profile-edit")?.addEventListener("click", () => openSettingsDialog("account"));
  $("btn-profile-back")?.addEventListener("click", () => switchView("feed"));
  for (const btn of document.querySelectorAll("[data-profile-tab]")) {
    btn.addEventListener("click", () => {
      profileTab = btn.dataset.profileTab || "posts";
      renderProfileView();
    });
  }
  $("form-create-list")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!requireSignedIn("Sign in to create lists.")) return;
    const name = ($("input-new-list-name")?.value || "").trim().slice(0, 48);
    if (!name) return;
    if (userLists.size >= MAX_USER_LISTS) { showToast("List limit reached (50)"); return; }
    const dTag = slugifyListId(name);
    const listObj = { dTag, name, members: [], updatedAt: nowSec() };
    userLists.set(dTag, listObj);
    saveJsonStorage("user_lists", Object.fromEntries(userLists));
    $("input-new-list-name").value = "";
    renderProfileView();
    await publishEncryptedUserList(listObj, false);
    showToast(`List "${name}" created`);
  });

  $("btn-composer-interaction")?.addEventListener("click", () => openInteractionSettingsDialog(""));
  $("btn-social-clear-quote")?.addEventListener("click", () => {
    composerQuotePost = null;
    if ($("social-quote-preview")) $("social-quote-preview").hidden = true;
  });
  $("btn-close-interaction")?.addEventListener("click", () => $("interaction-settings-dialog")?.close?.());
  $("btn-int-quick-create-list")?.addEventListener("click", () => {
    $("interaction-settings-dialog")?.close?.();
    profileTargetPubkey = String(profile.pubkeyHex || "").toLowerCase();
    profileTab = "lists";
    switchView("profile");
  });
  $("form-interaction-settings")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const isNobody = Boolean($("int-reply-nobody")?.checked);
    const allowFollowers = Boolean($("int-allow-followers")?.checked);
    const allowFollowing = Boolean($("int-allow-following")?.checked);
    const allowMentioned = Boolean($("int-allow-mentioned")?.checked);
    const selectedLists = Array.from(document.querySelectorAll("#int-lists-container input[type=checkbox]:checked")).map((cb) => cb.value);
    const hasRestricted = allowFollowers || allowFollowing || allowMentioned || selectedLists.length > 0;
    const reply_mode = isNobody ? "nobody" : hasRestricted ? "restricted" : "anyone";
    const draft = {
      v: 1,
      post_id: editingGatePostId,
      reply_mode,
      allow_followers: allowFollowers,
      allow_following: allowFollowing,
      allow_mentioned: allowMentioned,
      allowed_list_d_tags: selectedLists,
      allowed_pubkey_hashes: [],
      allow_quotes: Boolean($("int-allow-quotes")?.checked),
      logged_in_only: Boolean($("int-logged-in-only")?.checked),
    };
    $("interaction-settings-dialog")?.close?.();
    if (editingGatePostId) {
      await publishPostInteractionGate(editingGatePostId, draft);
      editingGatePostId = "";
    } else {
      composerGate = draft;
      refreshComposerInteractionLabel();
    }
  });
  for (const id of ["int-allow-followers", "int-allow-following", "int-allow-mentioned"]) {
    $(id)?.addEventListener("change", () => {
      if ($(id).checked && $("int-reply-anyone")) $("int-reply-anyone").checked = true;
    });
  }
  $("int-reply-nobody")?.addEventListener("change", () => {
    if ($("int-reply-nobody").checked) {
      for (const id of ["int-allow-followers", "int-allow-following", "int-allow-mentioned"]) {
        if ($(id)) $(id).checked = false;
      }
      for (const cb of document.querySelectorAll("#int-lists-container input[type=checkbox]")) {
        cb.checked = false;
      }
    }
  });

  $("btn-close-send-chat")?.addEventListener("click", () => $("send-via-chat-dialog")?.close?.());
  $("form-send-chat-direct")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!chatSharePost) return;
    const raw = ($("send-chat-recipient")?.value || "").trim();
    const toPk = await resolveRecipientPubkeyHex(raw);
    if (!toPk || !engine) { showToast("Enter a valid @handle or 64-hex ID"); return; }
    const shareText = `${String(chatSharePost.text || "").slice(0, 120)}\n${location.origin}/?post=${chatSharePost.id}`;
    try {
      const wrapped = engineCall({
        op: "nip17_wrap_dm",
        sender_sk_hex: profile.secretKeyHex,
        recipient_xonly_pk_hex: toPk,
        plaintext: shareText,
        now_utc: nowSec(),
      });
      seenEventIds.add(wrapped.gift_wrap.id);
      await relay.publish(wrapped.gift_wrap);
      appendDmMessage("You", shareText);
      $("send-via-chat-dialog")?.close?.();
      showToast("Post sent via private chat");
    } catch (err) {
      showToast(errText(err));
    }
  });

  $("form-add-muted-word")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const word = normalizeMuteWord($("input-muted-word")?.value || "");
    if (!word) return;
    if (!mutedWords.includes(word) && mutedWords.length < MAX_MUTED_WORDS) {
      mutedWords.push(word);
      saveJsonStorage("muted_words", mutedWords);
      $("input-muted-word").value = "";
      renderMutedWordsDialog();
      scheduleRender({ focused: true, social: true, explore: true });
      await publishEncryptedMutes();
      showToast(`Muted "${word}"`);
    }
  });

  $("delete-post-dialog")?.addEventListener("close", async () => {
    const dlg = $("delete-post-dialog");
    const rv = dlg?.returnValue || "";
    if (dlg) dlg.returnValue = "";
    const targetId = pendingDeletePostId;
    pendingDeletePostId = "";
    if (rv !== "delete" || !isValidNostrEventId(targetId)) return;
    try {
      const delEv = await signWithGuardianOrLocal(5, [["e", targetId]], "deleted by author");
      seenEventIds.add(delEv.id);
      const idx = socialPosts.findIndex((p) => p.id.toLowerCase() === targetId);
      if (idx !== -1) socialPosts.splice(idx, 1);
      bookmarkedIds.delete(targetId);
      saveJsonStorage("bookmarks", Array.from(bookmarkedIds));
      if (activeDeepLinkPostId === targetId) {
        deepLinkState = "not_found";
        deepLinkStatusText = "This post was deleted by its author.";
      }
      scheduleRender({ focused: true, social: true, explore: true });
      if (activeView === "profile") renderProfileView();
      await relay.publish(delEv);
      showToast("Post deleted");
    } catch (err) {
      showToast(errText(err));
    }
  });

  // MWG light-dismiss fallback for <dialog closedby="any"> on browsers without closedBy
  if (typeof HTMLDialogElement !== "undefined" && !("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      let pressedOutside = false;
      dialog.addEventListener("pointerdown", (e) => { pressedOutside = outside(e, dialog); });
      dialog.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e, dialog)) dialog.close(); });
    }
  }

  refreshRemoteFlags().catch(() => null);
  setInterval(() => { if (!document.hidden) refreshRemoteFlags().catch(() => null); }, 60000);

  if (!hasLockVault) relay.connect();
  if (isSignedIn()) {
    syncAssignedHandleFromGuardian().catch(() => null);
  }
  if (hasLockVault || isSignedIn()) {
    ensureEngineBooted();
  } else if (typeof requestIdleCallback === "function") {
    requestIdleCallback(() => ensureEngineBooted(), { timeout: 3000 });
  } else {
    setTimeout(() => ensureEngineBooted(), 3000);
  }
}

mountBrowserUi();
