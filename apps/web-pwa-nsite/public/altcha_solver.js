// Standard ALTCHA v1 (MIT) silent SHA-256 Proof-of-Work solver.
// Zero cookies, zero visual puzzles, zero external dependencies.

const MAX_ALLOWED_NUMBER = 500_000;
const YIELD_INTERVAL = 2000;
const encoder = new TextEncoder();

function bytesToHex(buf) {
  const bytes = new Uint8Array(buf);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function solveAltchaChallenge(ch) {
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

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Browser Web Crypto is required for anti-bot check.");
  }

  const target = ch.challenge.toLowerCase();
  for (let n = 0; n <= maxNumber; n += 1) {
    const digest = await subtle.digest("SHA-256", encoder.encode(`${ch.salt}${n}`));
    if (bytesToHex(digest) === target) {
      const payload = {
        algorithm: ch.algorithm,
        challenge: ch.challenge,
        number: n,
        salt: ch.salt,
        signature: ch.signature,
      };
      return btoa(JSON.stringify(payload));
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
