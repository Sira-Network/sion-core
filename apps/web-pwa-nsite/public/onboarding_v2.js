/**
 * SiON Onboarding v2, Help Center & Advanced Signer Helpers (`onboarding_v2.js`).
 * Zero protocol jargon on everyday screens; deep explanations live inside the Help Center.
 * Strictly fails closed on hostile bunker:// URIs, invalid handles, and unconfigured OIDC.
 */

export const RESERVED_HANDLES = new Set([
  "admin", "administrator", "root", "system", "support", "security", "billing",
  "official", "mod", "moderator", "owner", "operator", "sira", "sion", "siranetwork",
  "sionhub", "staff", "help", "mayor", "police", "collector", "commissioner", "govt",
  "government", "nic", "india", "guardian", "relay", "noreply", "postmaster", "webmaster",
  "contact", "info", "api", "www",
]);

export function validateHandleLocal(raw) {
  const h = String(raw || "").trim().replace(/^@+/, "").toLowerCase();
  if (h.length < 3 || h.length > 24) {
    return { ok: false, handle: h, reason: "Use 3 to 24 letters, numbers, or underscores." };
  }
  if (!/^[a-z0-9_]+$/.test(h)) {
    return { ok: false, handle: h, reason: "Use only lowercase letters, numbers, and underscores." };
  }
  if (h.startsWith("_") || h.endsWith("_") || h.includes("__")) {
    return { ok: false, handle: h, reason: "Cannot start, end, or repeat underscores." };
  }
  if (RESERVED_HANDLES.has(h)) {
    return { ok: false, handle: h, reason: "This username is reserved — try another." };
  }
  return { ok: true, handle: h, reason: "" };
}

export function suggestHandlesLocal(raw) {
  const clean = String(raw || "").trim().replace(/^@+/, "").toLowerCase().replace(/[^a-z0-9_]/g, "").slice(0, 18);
  const stem = clean.length >= 3 ? clean.replace(/^_+|_+$/g, "") : "member";
  return ["_in", "26", "_1"].map((sfx) => `${stem}${sfx}`).filter((c) => validateHandleLocal(c).ok);
}

/**
 * Validates a NIP-46 `bunker://` remote signer URI fail-closed:
 * - Must use `bunker://` scheme with a 64-hex remote signer pubkey.
 * - Every `relay=` param must be `wss://` (no cleartext `ws://`, no `javascript:`, no private SSRF IPs).
 */
function expandIpv6Groups(raw) {
  let s = String(raw || "").trim().toLowerCase();
  if (s.includes("%")) return null; // refuse zone IDs (e.g. fe80::1%eth0)
  // Convert trailing dotted-quad IPv4 (e.g. ::ffff:0:127.0.0.1) to two hex 16-bit groups
  const lastColon = s.lastIndexOf(":");
  if (lastColon >= 0 && s.slice(lastColon + 1).includes(".")) {
    const v4 = s.slice(lastColon + 1).split(".").map((x) => Number(x));
    if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    s = `${s.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parsePart = (p) => (p === "" ? [] : p.split(":"));
  const left = parsePart(halves[0]);
  const right = halves.length === 2 ? parsePart(halves[1]) : [];
  let groups;
  if (halves.length === 2) {
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill("0"), ...right];
  } else {
    if (left.length !== 8) return null;
    groups = left;
  }
  if (groups.length !== 8) return null;
  const nums = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    nums.push(parseInt(g, 16));
  }
  return nums;
}

function isBlockedHost(rawHost) {
  let host = String(rawHost || "").trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  host = host.replace(/\.+$/, "");
  if (!host) return true;
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) return true;

  if (host.includes(":")) {
    const g = expandIpv6Groups(host);
    if (!g) return true; // fail closed on unparseable IPv6
    const allZero5 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
    const allZero6 = allZero5 && g[5] === 0;
    const allZero7 = allZero6 && g[6] === 0;
    // :: and ::1
    if (allZero7 && (g[7] === 0 || g[7] === 1)) return true;
    // ::/96 (deprecated IPv4-compatible, e.g. ::127.0.0.1 / ::7f00:1)
    if (allZero6) return true;
    // ::ffff:0:0/96 (IPv4-mapped)
    if (allZero5 && g[5] === 0xffff) {
      return isBlockedIpv4(`${(g[6] >> 8) & 255}.${g[6] & 255}.${(g[7] >> 8) & 255}.${g[7] & 255}`);
    }
    // ::ffff:0:0:0/96 (IPv4-translated)
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
      return isBlockedIpv4(`${(g[6] >> 8) & 255}.${g[6] & 255}.${(g[7] >> 8) & 255}.${g[7] & 255}`);
    }
    // 64:ff9b::/96 (NAT64)
    if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
      return isBlockedIpv4(`${(g[6] >> 8) & 255}.${g[6] & 255}.${(g[7] >> 8) & 255}.${g[7] & 255}`);
    }
    // fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast)
    if ((g[0] & 0xfe00) === 0xfc00) return true;
    if ((g[0] & 0xffc0) === 0xfe80) return true;
    if ((g[0] & 0xff00) === 0xff00) return true;
    return false;
  }

  // WHATWG URL already normalizes decimal/hex/octal/short IPv4 into dotted quad
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    return isBlockedIpv4(host);
  }
  return false;
}

function isBlockedIpv4(dotted) {
  const parts = dotted.split(".").map((x) => Number(x));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

export function validateBunkerUri(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed.startsWith("bunker://")) {
    return { ok: false, error: "Link must start with bunker://" };
  }
  let parsed;
  try {
    parsed = new URL(trimmed.replace(/^bunker:\/\//, "https://"));
  } catch {
    return { ok: false, error: "Invalid bunker:// link format" };
  }
  const pubkey = parsed.hostname.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pubkey)) {
    return { ok: false, error: "Invalid signer key (expected 64 hex characters)" };
  }
  const relays = parsed.searchParams.getAll("relay");
  if (relays.length === 0) {
    return { ok: false, error: "bunker:// link must include at least one wss:// relay" };
  }
  for (const r of relays) {
    if (!r.startsWith("wss://")) {
      return { ok: false, error: "Only encrypted wss:// relays are allowed" };
    }
    let ru;
    try {
      ru = new URL(r);
    } catch {
      return { ok: false, error: "Malformed relay URL inside bunker:// link" };
    }
    if (isBlockedHost(ru.hostname)) {
      return { ok: false, error: "Local or private relay addresses are blocked for safety" };
    }
  }
  return {
    ok: true,
    pubkeyHex: pubkey,
    relays,
    secret: parsed.searchParams.get("secret") || "",
  };
}

/**
 * E2E encrypts / decrypts a QR device-pairing secret payload with AES-256-GCM.
 * The server relay only ever sees `ciphertextB64` and `SHA-256(claimToken)`.
 */
export async function encryptQrPairingPayload(secretPayloadObj, keyBytes32, aad = null) {
  const subtle = globalThis.crypto.subtle;
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await subtle.importKey("raw", keyBytes32, { name: "AES-GCM" }, false, ["encrypt"]);
  const pt = new TextEncoder().encode(JSON.stringify(secretPayloadObj));
  const alg = aad
    ? { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(String(aad)) }
    : { name: "AES-GCM", iv };
  const ct = new Uint8Array(await subtle.encrypt(alg, key, pt));
  const combined = new Uint8Array(12 + ct.length);
  combined.set(iv, 0);
  combined.set(ct, 12);
  let bin = "";
  for (const b of combined) bin += String.fromCharCode(b);
  return btoa(bin);
}

export async function decryptQrPairingPayload(ciphertextB64, keyBytes32, aad = null, allowLegacyNoAad = true) {
  const subtle = globalThis.crypto.subtle;
  const bin = atob(ciphertextB64);
  const combined = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) combined[i] = bin.charCodeAt(i);
  if (combined.length < 28) throw new Error("Pairing data is too short or corrupt");
  const iv = combined.slice(0, 12);
  const ct = combined.slice(12);
  const key = await subtle.importKey("raw", keyBytes32, { name: "AES-GCM" }, false, ["decrypt"]);
  const openWith = (optAad) => subtle.decrypt(
    optAad
      ? { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(String(optAad)) }
      : { name: "AES-GCM", iv },
    key,
    ct
  );
  let pt;
  if (aad) {
    try {
      pt = await openWith(aad);
    } catch (err) {
      if (!allowLegacyNoAad) throw err;
      pt = await openWith(null);
    }
  } else {
    pt = await openWith(null);
  }
  return JSON.parse(new TextDecoder().decode(pt));
}

export const HELP_ARTICLES = [
  {
    id: "fingerprint",
    title: "How does Fingerprint Unlock work without a password?",
    body: "When you turn on Fingerprint or Face Unlock, your device quietly creates a private digital lock tied to its built-in security chip. Nobody — not even SiON — can see your fingerprint, and you never have to remember a password.",
  },
  {
    id: "stolen-phone",
    title: "What happens if my phone is lost or stolen?",
    body: "Your private account key is automatically split into two locked halves: one stays on your phone, and a harmless half stays with a backup server. Neither half can read your messages alone. You can restore your account with your Backup Word Card or a second linked device.",
  },
  {
    id: "extra-privacy-lock",
    title: "What is the Extra Privacy Lock (Optional)?",
    body: "If someone ever forces you to unlock your phone, typing your second secret PIN hides your chats and opens a harmless screen instead. Most people never need this — you can turn it on or off anytime inside Safety Settings.",
  },
  {
    id: "backup-words",
    title: "What is a Backup Word Card (12 Words)?",
    body: "It is a simple list of 12 everyday words created just for your account. Write them on paper and store them safely at home. If you ever break or lose your phone, entering those 12 words brings your account back.",
  },
  {
    id: "private-google",
    title: "Can I sign in with Google without Google tracking me?",
    body: "Yes — SiON uses privacy-first Google Sign-In. You confirm who you are in a normal browser popup, and a math proof lets you into SiON without Google seeing what you read or post, and without SiON saving your email address.",
  },
  {
    id: "advanced",
    title: "For Power Users: Own Key, External Signer & Custom Website Handle",
    body: "If you already use other Nostr apps, Settings → Advanced lets you verify with your own website (for example you@mynewsroom.in), connect an external signer app (NIP-46 bunker://), or use a browser extension signer (NIP-07). Everyday users can ignore this completely.",
  },
];

export const FINGERPRINT_ICON_SVG = `<svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/></svg>`;
