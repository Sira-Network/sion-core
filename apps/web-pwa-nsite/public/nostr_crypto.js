/**
 * SION Pure-JS BIP-340 Schnorr + SHA-256 + NIP-01 Event Helpers.
 * Zero external dependencies and works identically over HTTPS, plain HTTP, and Node.js.
 */

const SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const utf8Encoder = new TextEncoder();

function toUint8(input) {
  if (input instanceof Uint8Array) return input;
  if (typeof input === "string") return utf8Encoder.encode(input);
  throw new TypeError("Expected Uint8Array or string");
}

export function sha256Bytes(input) {
  const msg = toUint8(input);
  const bitLen = msg.length * 8;
  const paddedLen = Math.ceil((msg.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(msg);
  padded[msg.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const x0 = w[i - 15];
      const s0 = ((x0 >>> 7) | (x0 << 25)) ^ ((x0 >>> 18) | (x0 << 14)) ^ (x0 >>> 3);
      const x1 = w[i - 2];
      const s1 = ((x1 >>> 17) | (x1 << 15)) ^ ((x1 >>> 19) | (x1 << 13)) ^ (x1 >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, false);
  ov.setUint32(4, h1, false);
  ov.setUint32(8, h2, false);
  ov.setUint32(12, h3, false);
  ov.setUint32(16, h4, false);
  ov.setUint32(20, h5, false);
  ov.setUint32(24, h6, false);
  ov.setUint32(28, h7, false);
  return out;
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

function concatBytes(...arrays) {
  const total = arrays.reduce((acc, a) => acc + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function bytesToBigInt(bytes) {
  let n = 0n;
  for (let i = 0; i < bytes.length; i++) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

function bigIntToBytes32(num) {
  const out = new Uint8Array(32);
  let n = num;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function mod(a, m = SECP_P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m) {
  let res = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % m;
    e >>= 1n;
    b = (b * b) % m;
  }
  return res;
}

function modInv(a, m = SECP_P) {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) throw new Error("Scalar not invertible");
  return t < 0n ? t + m : t;
}

// Jacobian coordinates: [X, Y, Z], infinity has Z === 0n
const POINT_ZERO = [0n, 1n, 0n];
const POINT_G = [SECP_GX, SECP_GY, 1n];

function jDouble(p) {
  const [X1, Y1, Z1] = p;
  if (Z1 === 0n || Y1 === 0n) return POINT_ZERO;
  const A = mod(X1 * X1);
  const B = mod(Y1 * Y1);
  const C = mod(B * B);
  const D = mod(2n * (mod((X1 + B) * (X1 + B)) - A - C));
  const E = mod(3n * A);
  const F = mod(E * E);
  const X3 = mod(F - 2n * D);
  const Y3 = mod(E * (D - X3) - 8n * C);
  const Z3 = mod(2n * Y1 * Z1);
  return [X3, Y3, Z3];
}

function jAdd(p1, p2) {
  const [X1, Y1, Z1] = p1;
  const [X2, Y2, Z2] = p2;
  if (Z1 === 0n) return p2;
  if (Z2 === 0n) return p1;
  const Z1Z1 = mod(Z1 * Z1);
  const Z2Z2 = mod(Z2 * Z2);
  const U1 = mod(X1 * Z2Z2);
  const U2 = mod(X2 * Z1Z1);
  const S1 = mod(Y1 * Z2 * Z2Z2);
  const S2 = mod(Y2 * Z1 * Z1Z1);
  if (U1 === U2) {
    if (S1 !== S2) return POINT_ZERO;
    return jDouble(p1);
  }
  const H = mod(U2 - U1);
  const I = mod((2n * H) * (2n * H));
  const J = mod(H * I);
  const r = mod(2n * (S2 - S1));
  const V = mod(U1 * I);
  const X3 = mod(r * r - J - 2n * V);
  const Y3 = mod(r * (V - X3) - 2n * S1 * J);
  const Z3 = mod((mod((Z1 + Z2) * (Z1 + Z2)) - Z1Z1 - Z2Z2) * H);
  return [X3, Y3, Z3];
}

function jMul(p, k) {
  if (k === 0n) return POINT_ZERO;
  let acc = POINT_ZERO;
  let cur = p;
  let scalar = k;
  while (scalar > 0n) {
    if (scalar & 1n) acc = jAdd(acc, cur);
    scalar >>= 1n;
    if (scalar > 0n) cur = jDouble(cur);
  }
  return acc;
}

function toAffine(p) {
  const [X, Y, Z] = p;
  if (Z === 0n) return null;
  const zInv = modInv(Z, SECP_P);
  const zInv2 = mod(zInv * zInv);
  const zInv3 = mod(zInv2 * zInv);
  return [mod(X * zInv2), mod(Y * zInv3)];
}

function liftX(x) {
  if (x >= SECP_P) return null;
  const ySq = mod(mod(x * x * x) + 7n);
  const y = modPow(ySq, (SECP_P + 1n) / 4n, SECP_P);
  if (mod(y * y) !== ySq) return null;
  return [x, (y & 1n) === 0n ? y : SECP_P - y, 1n];
}

const tagCache = new Map();
function taggedHash(tag, msgBytes) {
  let th = tagCache.get(tag);
  if (!th) {
    th = sha256Bytes(tag);
    tagCache.set(tag, th);
  }
  return sha256Bytes(concatBytes(th, th, msgBytes));
}

function randomBytes(len) {
  if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== "function") {
    throw new Error("Secure random generator (crypto.getRandomValues) is unavailable");
  }
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function generateSecretKeyHex() {
  for (let i = 0; i < 64; i++) {
    const candidate = randomBytes(32);
    const d = bytesToBigInt(candidate);
    if (d >= 1n && d < SECP_N) {
      return bytesToHex(candidate);
    }
  }
  throw new Error("Failed to generate valid secp256k1 secret key");
}

export function getPublicKeyHex(secretKeyHex) {
  const skBytes = hexToBytes(secretKeyHex);
  if (skBytes.length !== 32) throw new Error("Secret key must be 32 bytes");
  const d = bytesToBigInt(skBytes);
  if (d < 1n || d >= SECP_N) throw new Error("Secret key out of curve range");
  const pt = toAffine(jMul(POINT_G, d));
  return bytesToHex(bigIntToBytes32(pt[0]));
}

export function signBip340SchnorrHex(msg32Bytes, secretKeyHex, auxRand32 = null) {
  const skBytes = hexToBytes(secretKeyHex);
  if (skBytes.length !== 32) throw new Error("Secret key must be 32 bytes");
  if (msg32Bytes.length !== 32) throw new Error("Message must be 32 bytes");

  const d0 = bytesToBigInt(skBytes);
  if (d0 < 1n || d0 >= SECP_N) throw new Error("Secret key out of range");

  const pubPt = toAffine(jMul(POINT_G, d0));
  const d = (pubPt[1] & 1n) === 0n ? d0 : SECP_N - d0;
  const pxBytes = bigIntToBytes32(pubPt[0]);
  const dBytes = bigIntToBytes32(d);

  const aux = auxRand32 || randomBytes(32);
  const auxHash = taggedHash("BIP0340/aux", aux);
  const t = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    t[i] = dBytes[i] ^ auxHash[i];
  }

  const rand = taggedHash("BIP0340/nonce", concatBytes(t, pxBytes, msg32Bytes));
  const k0 = bytesToBigInt(rand) % SECP_N;
  if (k0 === 0n) throw new Error("Degenerate Schnorr nonce k=0");

  const rPt = toAffine(jMul(POINT_G, k0));
  const k = (rPt[1] & 1n) === 0n ? k0 : SECP_N - k0;
  const rxBytes = bigIntToBytes32(rPt[0]);

  const e = bytesToBigInt(taggedHash("BIP0340/challenge", concatBytes(rxBytes, pxBytes, msg32Bytes))) % SECP_N;
  const s = (k + ((e * d) % SECP_N)) % SECP_N;
  return bytesToHex(concatBytes(rxBytes, bigIntToBytes32(s)));
}

export function verifyBip340SchnorrHex(msg32Bytes, pubkeyHex, sigHex) {
  if (msg32Bytes.length !== 32) return false;
  let pxBytes;
  let sigBytes;
  try {
    pxBytes = hexToBytes(pubkeyHex.toLowerCase());
    sigBytes = hexToBytes(sigHex.toLowerCase());
  } catch {
    return false;
  }
  if (pxBytes.length !== 32 || sigBytes.length !== 64) return false;

  const P = liftX(bytesToBigInt(pxBytes));
  if (!P) return false;

  const rxBytes = sigBytes.subarray(0, 32);
  const r = bytesToBigInt(rxBytes);
  const s = bytesToBigInt(sigBytes.subarray(32, 64));
  if (r >= SECP_P || s >= SECP_N) return false;

  const e = bytesToBigInt(taggedHash("BIP0340/challenge", concatBytes(rxBytes, pxBytes, msg32Bytes))) % SECP_N;
  const sG = jMul(POINT_G, s);
  const [ePx, ePy, ePz] = jMul(P, e);
  const negEP = ePz === 0n ? POINT_ZERO : [ePx, mod(-ePy), ePz];
  const R = toAffine(jAdd(sG, negEP));
  if (!R) return false;
  if ((R[1] & 1n) !== 0n) return false;
  return R[0] === r;
}

export function computeNip01EventIdBytes(pubkeyHex, createdAt, kind, tags, content) {
  const payload = JSON.stringify([0, pubkeyHex.toLowerCase(), createdAt, kind, tags, content]);
  return sha256Bytes(payload);
}

export function signNip01Event(secretKeyHex, { kind, created_at, tags = [], content = "" }, auxRand32 = null) {
  const pubkey = getPublicKeyHex(secretKeyHex);
  const createdAt = Number.isInteger(created_at) ? created_at : Math.floor(Date.now() / 1000);
  const idBytes = computeNip01EventIdBytes(pubkey, createdAt, kind, tags, String(content));
  const id = bytesToHex(idBytes);
  const sig = signBip340SchnorrHex(idBytes, secretKeyHex, auxRand32);
  return { id, pubkey, created_at: createdAt, kind, tags, content: String(content), sig };
}

export function verifyNip01Event(ev) {
  if (!ev || typeof ev !== "object") return false;
  if (typeof ev.pubkey !== "string" || typeof ev.id !== "string" || typeof ev.sig !== "string") return false;
  if (!Number.isInteger(ev.created_at) || !Number.isInteger(ev.kind) || !Array.isArray(ev.tags)) return false;
  const expectedIdBytes = computeNip01EventIdBytes(ev.pubkey, ev.created_at, ev.kind, ev.tags, String(ev.content ?? ""));
  if (bytesToHex(expectedIdBytes) !== ev.id.toLowerCase()) return false;
  return verifyBip340SchnorrHex(expectedIdBytes, ev.pubkey, ev.sig);
}

/**
 * Strict XSS allowlist for inline media URLs decoded from Nostr event payloads or feeds.
 * Only small base64 WebP/JPEG/PNG images and base64 WebM/OGG/MP4/WAV audio clips are allowed.
 */
export function sanitizeMediaDataUrl(url, kind = "any") {
  if (typeof url !== "string" || url.length > 56000) return null;
  const imgRe = /^data:image\/(webp|jpeg|png);base64,[A-Za-z0-9+/=]+$/;
  const audRe = /^data:audio\/(webm|ogg|mp4|mpeg|wav)(;codecs=[a-zA-Z0-9._-]+)?;base64,[A-Za-z0-9+/=]+$/;
  if (kind === "image") return imgRe.test(url) ? url : null;
  if (kind === "audio") return audRe.test(url) ? url : null;
  return imgRe.test(url) || audRe.test(url) ? url : null;
}

export const SAFE_BLOSSOM_MIMES = new Set([
  "image/webp",
  "image/avif",
  "image/jxl",
  "image/png",
  "image/jpeg",
  "audio/ogg",
  "audio/webm",
  "audio/mp4",
  "video/mp4",
  "video/webm",
  "application/vnd.apple.mpegurl",
  "application/pdf",
]);

const BLOSSOM_HEX64_RE = /^[0-9a-f]{64}$/;
const BLOSSOM_PATH_RE = /^\/api\/cdn\/blossom\/([0-9a-f]{64})$/;
const HLS_PATH_RE = /^\/api\/cdn\/hls\/([A-Za-z0-9_-]{1,80})\/master\.m3u8$/;
const DIM_RE = /^(\d{1,5})x(\d{1,5})$/;
const MAX_IMETA_ATTACHMENTS = 4;
const MAX_IMETA_BYTES = 64 * 1024 * 1024;
const MAX_IMETA_THUMB_CHARS = 4096;

export function sanitizeAttachmentFilename(raw, fallback = "attachment") {
  const s = String(raw || "")
    .replace(/[\u0000-\u001f\u007f/\\]+/g, "")
    .replace(/[^A-Za-z0-9._ -]+/g, "_")
    .trim()
    .slice(0, 80);
  if (!s || s === "." || s === "..") return fallback;
  return s;
}

export function isSafeSameOriginBlossomUrl(rawUrl, expectedOrigin = "") {
  if (typeof rawUrl !== "string" || !rawUrl || /[\u0000-\u001f\u007f\s?#\\]/.test(rawUrl)) {
    return null;
  }
  let path = rawUrl;
  if (rawUrl.startsWith("https://")) {
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return null;
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) return null;
    if (!expectedOrigin) return null;
    let expOrigin;
    try {
      expOrigin = new URL(expectedOrigin).origin;
    } catch {
      return null;
    }
    if (parsed.origin !== expOrigin) return null;
    path = parsed.pathname;
  } else if (!rawUrl.startsWith("/")) {
    return null;
  }
  if (path.includes("..")) return null;
  const bMatch = path.match(BLOSSOM_PATH_RE);
  if (bMatch) {
    return { url: path, sha256: bMatch[1], isHls: false };
  }
  const hMatch = path.match(HLS_PATH_RE);
  if (hMatch) {
    return { url: path, sha256: "", isHls: true };
  }
  return null;
}

function classifyMediaKind(mimeType, isHls) {
  if (isHls) {
    return (mimeType === "application/vnd.apple.mpegurl" || mimeType.startsWith("video/")) ? "video" : null;
  }
  if (mimeType === "application/vnd.apple.mpegurl" || mimeType.startsWith("video/")) return "video";
  if (mimeType.startsWith("image/")) return "image";
  if (mimeType.startsWith("audio/")) return "audio";
  if (mimeType === "application/pdf") return "pdf";
  return null;
}

/**
 * Strict parser for NIP-92 `imeta` tags and fallback `x` SHA-256 Blossom tags.
 * Only same-origin `/api/cdn/blossom/<64-hex>` or `/api/cdn/hls/<id>/master.m3u8`
 * URLs and explicitly allowlisted safe MIME types (never SVG/HTML/JS) are accepted.
 */
export function parseImetaTags(tags, { origin = "" } = {}) {
  if (!Array.isArray(tags)) return [];
  const results = [];
  const seenUrls = new Set();

  for (const tg of tags) {
    if (results.length >= MAX_IMETA_ATTACHMENTS) break;
    if (!Array.isArray(tg) || tg[0] !== "imeta") continue;

    const fields = Object.create(null);
    for (let i = 1; i < tg.length; i += 1) {
      const part = String(tg[i] || "");
      const sp = part.indexOf(" ");
      if (sp <= 0) continue;
      const k = part.slice(0, sp).trim().toLowerCase();
      const v = part.slice(sp + 1).trim();
      if (k && v && !Object.hasOwn(fields, k)) fields[k] = v;
    }

    const safeUrl = isSafeSameOriginBlossomUrl(fields.url || "", origin);
    if (!safeUrl) continue;
    const mime = String(fields.m || "").toLowerCase().split(";", 1)[0].trim();
    if (!SAFE_BLOSSOM_MIMES.has(mime)) continue;
    const kind = classifyMediaKind(mime, safeUrl.isHls);
    if (!kind) continue;

    let sha256 = safeUrl.sha256;
    if (fields.x) {
      if (!BLOSSOM_HEX64_RE.test(fields.x)) continue;
      if (safeUrl.sha256 && safeUrl.sha256 !== fields.x) continue;
      sha256 = fields.x;
    }
    if (!safeUrl.isHls && !BLOSSOM_HEX64_RE.test(sha256)) continue;

    let width = null;
    let height = null;
    if (fields.dim) {
      const dm = fields.dim.match(DIM_RE);
      if (dm) {
        const w = Number(dm[1]);
        const h = Number(dm[2]);
        if (w >= 1 && w <= 16384 && h >= 1 && h <= 16384) {
          width = w;
          height = h;
        }
      }
    }

    let sizeBytes = null;
    if (fields.size && /^\d+$/.test(fields.size)) {
      const sz = Number(fields.size);
      if (Number.isSafeInteger(sz) && sz > 0 && sz <= MAX_IMETA_BYTES) {
        sizeBytes = sz;
      }
    }

    let thumbDataUrl = null;
    if (fields.thumb && fields.thumb.length <= MAX_IMETA_THUMB_CHARS) {
      thumbDataUrl = sanitizeMediaDataUrl(fields.thumb, "image");
    }

    let hlsUrl = null;
    if (fields.hls) {
      const safeHls = isSafeSameOriginBlossomUrl(fields.hls, origin);
      if (safeHls && safeHls.isHls) hlsUrl = safeHls.url;
    }

    const defaultExt = kind === "pdf" ? "document.pdf" : kind === "video" ? "video.mp4" : kind === "audio" ? "audio.ogg" : "image.webp";
    const filename = sanitizeAttachmentFilename(fields.filename || "", defaultExt);
    const alt = String(fields.alt || "").replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, 280);

    if (seenUrls.has(safeUrl.url)) continue;
    seenUrls.add(safeUrl.url);
    results.push({
      kind,
      url: safeUrl.url,
      mimeType: mime,
      sha256,
      width,
      height,
      sizeBytes,
      filename,
      alt,
      thumbDataUrl,
      hlsUrl,
    });
  }
  if (results.length === 0) {
    for (const tg of tags) {
      if (results.length >= MAX_IMETA_ATTACHMENTS) break;
      if (!Array.isArray(tg) || tg[0] !== "x") continue;
      const sha = String(tg[1] || "").trim();
      if (!BLOSSOM_HEX64_RE.test(sha)) continue;
      const url = `/api/cdn/blossom/${sha}`;
      if (seenUrls.has(url)) continue;
      seenUrls.add(url);
      results.push({
        kind: "image",
        url,
        mimeType: "image/webp",
        sha256: sha,
        width: null,
        height: null,
        sizeBytes: null,
        filename: "image.webp",
        alt: "Attached media",
        thumbDataUrl: null,
        hlsUrl: null,
        fromLegacyX: true,
      });
    }
  }
  return results;
}

/**
 * Builds an exact Rust `GroundIssueRecord` (`kind: 30880`) payload accepted by `strfry-civic-policy`.
 */
export function buildGroundIssueContent({
  issueId,
  wardId,
  geohash7,
  ruleId,
  title,
  summary,
  createdAtUtc,
  mediaSha256Hex,
  dhashHex = "528d0e8f0e8f2994",
  pubkeyHex,
  depts,
  zkProofRef = null,
}) {
  const safeSha = /^[0-9a-f]{64}$/.test(mediaSha256Hex || "") ? mediaSha256Hex : "00".repeat(32);
  const safeDhash = /^[0-9a-f]{16}$/.test(dhashHex || "") ? dhashHex : "0000000000000000";
  const nullifier = zkProofRef?.issue_nullifier_hex || sha256Hex(`${pubkeyHex}:${issueId}`);
  const rootHex = zkProofRef?.ward_merkle_root_hex || sha256Hex(`ward-root:${wardId}`);
  const proofHex = zkProofRef?.ultraplonk_proof_hex || "";
  const entities =
    Array.isArray(depts) && depts.length > 0
      ? depts
      : ruleId === "INFRA_SEWAGE_001"
        ? ["BWSSB_Executive_Engineer", "BBMP_Ward_Health_Officer"]
        : ["BBMP_Road_Infrastructure_AE", "BWSSB_Pipeline_Restoration_Cell"];

  return {
    issue_id: issueId,
    ward_id: wardId,
    geohash_7: geohash7,
    statutory_rule_id: ruleId,
    title: String(title || "").slice(0, 120),
    summary: String(summary || "").slice(0, 500),
    stage: "REPORTED",
    created_at_utc: createdAtUtc,
    sla_locked_at_utc: null,
    sla_deadline_utc: null,
    official_silent_on_breach: false,
    primary_media_sha256_hex: safeSha,
    primary_media_dhash_hex: safeDhash,
    ots_event_id_hex: null,
    reporter_zk_proof: {
      circuit_id: zkProofRef?.circuit_id || "zk_residency_nullifier_v2",
      ward_merkle_root_hex: rootHex,
      issue_nullifier_hex: nullifier,
      ultraplonk_proof_hex: proofHex,
    },
    proximity_witnesses: [],
    jurisdictions: entities.map((entityCode) => ({
      entity_code: entityCode,
      active_liability: true,
      untag_proof: null,
    })),
    current_bottleneck: null,
    attached_precedent_ids: [],
    official_resolution_media_sha256_hex: null,
    verification_votes: [],
    cosign_count: 1,
    cosign_merkle_root_hex: "00".repeat(32),
    zap_goal_event_id_hex: null,
  };
}

// --- NIP-44 v2 + NIP-46/NIP-07 External Signer Verification ---

export function secp256k1EcdhX(secretKeyHex, peerXonlyPubkeyHex) {
  const sk = String(secretKeyHex || "").trim().toLowerCase();
  const pk = String(peerXonlyPubkeyHex || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sk) || !/^[0-9a-f]{64}$/.test(pk)) {
    throw new Error("Invalid secp256k1 key hex");
  }
  const d = bytesToBigInt(hexToBytes(sk));
  if (d < 1n || d >= SECP_N) throw new Error("Secret key scalar out of range");
  const P = liftX(bytesToBigInt(hexToBytes(pk)));
  if (!P) throw new Error("Invalid secp256k1 public key");
  const aff = toAffine(jMul(P, d));
  if (!aff) throw new Error("ECDH point at infinity");
  return bigIntToBytes32(aff[0]);
}

function rotl32(v, c) {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function chacha20Block(keyBytes, nonceBytes, counter) {
  const state = new Uint32Array(16);
  state[0] = 0x61707865;
  state[1] = 0x3320646e;
  state[2] = 0x79622d32;
  state[3] = 0x6b206574;
  const kView = new DataView(keyBytes.buffer, keyBytes.byteOffset, 32);
  for (let i = 0; i < 8; i++) state[4 + i] = kView.getUint32(i * 4, true);
  state[12] = counter >>> 0;
  const nView = new DataView(nonceBytes.buffer, nonceBytes.byteOffset, 12);
  state[13] = nView.getUint32(0, true);
  state[14] = nView.getUint32(4, true);
  state[15] = nView.getUint32(8, true);

  const w = new Uint32Array(state);
  const qr = (a, b, c, d) => {
    w[a] = (w[a] + w[b]) >>> 0; w[d] = rotl32(w[d] ^ w[a], 16);
    w[c] = (w[c] + w[d]) >>> 0; w[b] = rotl32(w[b] ^ w[c], 12);
    w[a] = (w[a] + w[b]) >>> 0; w[d] = rotl32(w[d] ^ w[a], 8);
    w[c] = (w[c] + w[d]) >>> 0; w[b] = rotl32(w[b] ^ w[c], 7);
  };
  for (let r = 0; r < 10; r++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  const oView = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) oView.setUint32(i * 4, (w[i] + state[i]) >>> 0, true);
  return out;
}

function chacha20Xor(keyBytes, nonceBytes, inputBytes) {
  const out = new Uint8Array(inputBytes.length);
  let counter = 0;
  for (let off = 0; off < inputBytes.length; off += 64) {
    const ks = chacha20Block(keyBytes, nonceBytes, counter++);
    const lim = Math.min(64, inputBytes.length - off);
    for (let i = 0; i < lim; i++) out[off + i] = inputBytes[off + i] ^ ks[i];
  }
  return out;
}

async function hmacSha256(keyBytes, ...chunks) {
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const total = concatBytes(...chunks);
  return new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", cryptoKey, total));
}

function nip44CalcPaddedLen(unpaddedLen) {
  if (unpaddedLen < 1 || unpaddedLen > 65535) throw new Error("NIP-44 plaintext length out of bounds");
  if (unpaddedLen <= 32) return 32;
  const nextPow = 1 << (32 - Math.clz32(unpaddedLen - 1));
  const chunk = nextPow <= 256 ? 32 : nextPow / 8;
  return chunk * (Math.floor((unpaddedLen - 1) / chunk) + 1);
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function b64ToBytesStrict(b64) {
  if (typeof b64 !== "string" || !b64 || b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    throw new Error("Invalid NIP-44 base64 payload");
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function constantTimeEq(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export async function nip44ConversationKey(secretKeyHex, peerXonlyPubkeyHex) {
  const sharedX = secp256k1EcdhX(secretKeyHex, peerXonlyPubkeyHex);
  const salt = new TextEncoder().encode("nip44-v2");
  try {
    return await hmacSha256(salt, sharedX);
  } finally {
    sharedX.fill(0);
  }
}

async function nip44MessageKeys(convKey, nonce32) {
  const t1 = await hmacSha256(convKey, nonce32, new Uint8Array([1]));
  const t2 = await hmacSha256(convKey, t1, nonce32, new Uint8Array([2]));
  const t3 = await hmacSha256(convKey, t2, nonce32, new Uint8Array([3]));
  const okm = concatBytes(t1, t2, t3);
  return {
    chachaKey: okm.slice(0, 32),
    chachaNonce: okm.slice(32, 44),
    hmacKey: okm.slice(44, 76),
  };
}

export async function nip44EncryptV2(plaintext, convKey, nonceOverride = null) {
  const ptBytes = new TextEncoder().encode(String(plaintext || ""));
  const paddedLen = nip44CalcPaddedLen(ptBytes.length);
  const padded = new Uint8Array(2 + paddedLen);
  padded[0] = (ptBytes.length >>> 8) & 0xff;
  padded[1] = ptBytes.length & 0xff;
  padded.set(ptBytes, 2);
  const nonce = nonceOverride ? new Uint8Array(nonceOverride) : randomBytes(32);
  if (nonce.length !== 32) throw new Error("NIP-44 nonce must be 32 bytes");
  const { chachaKey, chachaNonce, hmacKey } = await nip44MessageKeys(convKey, nonce);
  try {
    const ct = chacha20Xor(chachaKey, chachaNonce, padded);
    const mac = await hmacSha256(hmacKey, nonce, ct);
    return bytesToB64(concatBytes(new Uint8Array([2]), nonce, ct, mac));
  } finally {
    chachaKey.fill(0);
    hmacKey.fill(0);
  }
}

export async function nip44DecryptV2(payloadB64, convKey) {
  const raw = b64ToBytesStrict(payloadB64);
  if (raw.length < 99 || raw.length > 65603) throw new Error("NIP-44 payload length out of bounds");
  if (raw[0] !== 2) throw new Error("Unsupported NIP-44 version");
  const nonce = raw.slice(1, 33);
  const ct = raw.slice(33, raw.length - 32);
  const mac = raw.slice(raw.length - 32);
  const { chachaKey, chachaNonce, hmacKey } = await nip44MessageKeys(convKey, nonce);
  try {
    const expectedMac = await hmacSha256(hmacKey, nonce, ct);
    if (!constantTimeEq(mac, expectedMac)) throw new Error("NIP-44 MAC verification failed");
    const padded = chacha20Xor(chachaKey, chachaNonce, ct);
    if (padded.length < 34) throw new Error("NIP-44 decrypted buffer too short");
    const ptLen = (padded[0] << 8) | padded[1];
    if (ptLen < 1 || ptLen > 65535 || 2 + nip44CalcPaddedLen(ptLen) !== padded.length) {
      throw new Error("NIP-44 invalid padding length");
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(padded.slice(2, 2 + ptLen));
  } finally {
    chachaKey.fill(0);
    hmacKey.fill(0);
  }
}

export function verifyExternalSignedEvent(ev, expectedPubkeyHex) {
  const exp = String(expectedPubkeyHex || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(exp)) return false;
  if (!ev || typeof ev !== "object") return false;
  if (String(ev.pubkey || "").toLowerCase() !== exp) return false;
  return verifyNip01Event(ev);
}
