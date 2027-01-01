// Standard ALTCHA v1 (MIT) silent SHA-256 Proof-of-Work solver.
// Uses pure-JS sync SHA-256 inside a Web Worker (~14x faster than awaited WebCrypto IPC,
// zero main-thread jank, zero cookies, zero visual puzzles, zero external dependencies).

const MAX_ALLOWED_NUMBER = 500_000;
const YIELD_INTERVAL = 4000;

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

const textEncoder = new TextEncoder();
const shaW = new Uint32Array(64);

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function toHex32(v) {
  return (v >>> 0).toString(16).padStart(8, "0");
}

/**
 * Pure-JS FIPS 180-4 SHA-256 returning lowercase 64-char hex.
 * Avoids ~50k async WebCrypto IPC round-trips during PoW loops.
 */
export function sha256HexSync(input) {
  const bytes = typeof input === "string" ? textEncoder.encode(input) : input;
  const len = bytes.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[len] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(paddedLen - 8, bitLenHi, false);
  dv.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i += 1) {
      shaW[i] = dv.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const w15 = shaW[i - 15];
      const w2 = shaW[i - 2];
      const s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3);
      const s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10);
      shaW[i] = (shaW[i - 16] + s0 + shaW[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ ((~e) & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + shaW[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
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

  return (
    toHex32(h0) + toHex32(h1) + toHex32(h2) + toHex32(h3) +
    toHex32(h4) + toHex32(h5) + toHex32(h6) + toHex32(h7)
  );
}

function validateChallenge(ch) {
  if (!ch || typeof ch !== "object") {
    throw new Error("Invalid anti-bot challenge.");
  }
  if (ch.algorithm !== "SHA-256") {
    throw new Error("Unsupported anti-bot algorithm.");
  }
  const maxNumber = Number(ch.maxnumber);
  if (!Number.isInteger(maxNumber) || maxNumber < 0 || maxNumber > MAX_ALLOWED_NUMBER) {
    throw new Error("Anti-bot difficulty out of bounds.");
  }
  if (typeof ch.challenge !== "string" || !/^[0-9a-fA-F]{64}$/.test(ch.challenge)) {
    throw new Error("Invalid anti-bot challenge hash.");
  }
  if (typeof ch.salt !== "string" || ch.salt.length === 0 || ch.salt.length > 128) {
    throw new Error("Invalid anti-bot salt.");
  }
  if (typeof ch.signature !== "string" || !/^[0-9a-fA-F]{64}$/.test(ch.signature)) {
    throw new Error("Invalid anti-bot signature.");
  }
  return maxNumber;
}

export function solveAltchaSync(ch) {
  const maxNumber = validateChallenge(ch);
  const target = ch.challenge.toLowerCase();
  const salt = ch.salt;
  for (let n = 0; n <= maxNumber; n += 1) {
    if (sha256HexSync(`${salt}${n}`) === target) {
      return btoa(JSON.stringify({
        algorithm: ch.algorithm,
        challenge: ch.challenge,
        number: n,
        salt: ch.salt,
        signature: ch.signature,
      }));
    }
  }
  throw new Error("Anti-bot check could not be solved. Please try again.");
}

async function solveViaWorker(ch) {
  const worker = new Worker(new URL("./altcha_worker.js?v=41", import.meta.url), { type: "module" });
  try {
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Anti-bot check timed out.")), 15_000);
      worker.onmessage = (ev) => {
        clearTimeout(timer);
        if (ev.data && ev.data.ok && typeof ev.data.solution === "string") {
          resolve(ev.data.solution);
        } else {
          reject(new Error((ev.data && ev.data.error) || "Anti-bot worker failed."));
        }
      };
      worker.onerror = () => {
        clearTimeout(timer);
        reject(new Error("Anti-bot worker error."));
      };
      worker.postMessage({ ch });
    });
  } finally {
    worker.terminate();
  }
}

export async function solveAltchaChallenge(ch) {
  const maxNumber = validateChallenge(ch);
  if (typeof Worker !== "undefined" && typeof window !== "undefined") {
    try {
      return await solveViaWorker(ch);
    } catch {}
  }
  const target = ch.challenge.toLowerCase();
  const salt = ch.salt;
  for (let n = 0; n <= maxNumber; n += 1) {
    if (sha256HexSync(`${salt}${n}`) === target) {
      return btoa(JSON.stringify({
        algorithm: ch.algorithm,
        challenge: ch.challenge,
        number: n,
        salt: ch.salt,
        signature: ch.signature,
      }));
    }
    if (n > 0 && n % YIELD_INTERVAL === 0) {
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  }
  throw new Error("Anti-bot check could not be solved. Please try again.");
}

export async function fetchAndSolveAltcha(endpoint = "/api/guardian/auth/altcha/challenge") {
  const resp = await fetch(endpoint, { cache: "no-store" });
  if (!resp.ok) {
    throw new Error(`Could not start anti-bot check (HTTP ${resp.status}).`);
  }
  const ch = await resp.json();
  return solveAltchaChallenge(ch);
}
