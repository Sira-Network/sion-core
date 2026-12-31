/**
 * Pure-JS Offline QR Code Encoder & Strict Pairing/Bunker URI Parser (`qr_codec.js`).
 * - ISO/IEC 18004 Byte-mode, ECC Level M, Versions 1..12 (fits up to 287 bytes).
 * - Zero external CDN dependencies, zero `innerHTML` (SVG built via createElementNS).
 * - Single strict parser `parseQrPayload()` guarding all scanned/pasted QR strings.
 */

import { validateBunkerUri } from "./onboarding_v2.js";

// Version capacities (Byte mode, ECC level M): [totalDataCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data, alignCenters]
const QR_VERSIONS_M = {
  1:  [16,  10, 1, 16, 0,  0, []],
  2:  [28,  16, 1, 28, 0,  0, [6, 18]],
  3:  [44,  26, 1, 44, 0,  0, [6, 22]],
  4:  [64,  18, 2, 32, 0,  0, [6, 26]],
  5:  [86,  24, 2, 43, 0,  0, [6, 30]],
  6:  [108, 16, 4, 27, 0,  0, [6, 34]],
  7:  [124, 18, 4, 31, 0,  0, [6, 22, 38]],
  8:  [154, 22, 2, 38, 2, 39, [6, 24, 42]],
  9:  [182, 22, 3, 36, 2, 37, [6, 26, 46]],
  10: [216, 26, 4, 43, 1, 44, [6, 28, 50]],
  11: [254, 30, 1, 50, 4, 51, [6, 30, 54]],
  12: [290, 22, 6, 36, 2, 37, [6, 32, 58]],
};

// GF(256) with primitive polynomial 0x11d
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEcc(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const res = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ res[0];
    res.copyWithin(0, 1);
    res[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) {
        res[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return res;
}

function chooseVersion(byteLen) {
  for (let v = 1; v <= 12; v++) {
    const countBits = v <= 9 ? 8 : 16;
    const totalData = QR_VERSIONS_M[v][0];
    const bitCapacity = totalData * 8;
    const neededBits = 4 + countBits + byteLen * 8;
    if (neededBits <= bitCapacity) return v;
  }
  throw new Error("QR payload exceeds supported length (max 287 bytes)");
}

function buildCodewords(bytes, version) {
  const [totalData, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] = QR_VERSIONS_M[version];
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  // Mode 0100 = Byte
  pushBits(0b0100, 4);
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);
  // Terminator (up to 4 zeros)
  const capBits = totalData * 8;
  for (let i = 0; i < 4 && bits.length < capBits; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    data.push(byte);
  }
  let padIdx = 0;
  while (data.length < totalData) {
    data.push(padIdx % 2 === 0 ? 0xec : 0x11);
    padIdx += 1;
  }

  // Split into RS blocks
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (let i = 0; i < g1Blocks; i++) {
    const blk = data.slice(offset, offset + g1Data);
    offset += g1Data;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeEcc(blk, ecPerBlock));
  }
  for (let i = 0; i < g2Blocks; i++) {
    const blk = data.slice(offset, offset + g2Data);
    offset += g2Data;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeEcc(blk, ecPerBlock));
  }

  // Interleave data codewords then ECC codewords
  const out = [];
  const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) if (i < blk.length) out.push(blk[i]);
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (const ec of ecBlocks) out.push(ec[i]);
  }
  return out;
}

function makeMatrix(size) {
  return Array.from({ length: size }, () => new Uint8Array(size));
}

function placeFinder(modules, isFunc, row, col) {
  const size = modules.length;
  for (let dr = -1; dr <= 7; dr++) {
    for (let dc = -1; dc <= 7; dc++) {
      const r = row + dr;
      const c = col + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
      const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
      modules[r][c] = inOuter && (onBorder || inCenter) ? 1 : 0;
      isFunc[r][c] = 1;
    }
  }
}

function placeAlignment(modules, isFunc, rCenter, cCenter) {
  for (let dr = -2; dr <= 2; dr++) {
    for (let dc = -2; dc <= 2; dc++) {
      const dist = Math.max(Math.abs(dr), Math.abs(dc));
      modules[rCenter + dr][cCenter + dc] = dist === 2 || dist === 0 ? 1 : 0;
      isFunc[rCenter + dr][cCenter + dc] = 1;
    }
  }
}

function computeFormatBits(mask) {
  // ECC level M = 00 (2 bits), mask = 3 bits -> 5 bits BCH(15,5) + XOR 0x5412
  const data = (0b00 << 3) | mask;
  let rem = data << 10;
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function computeVersionBits(version) {
  // BCH(18,6) generator 0x1f25
  let rem = version << 12;
  for (let i = 17; i >= 12; i--) {
    if ((rem >>> i) & 1) rem ^= 0x1f25 << (i - 12);
  }
  return (version << 12) | rem;
}

function drawFormatBits(modules, isFunc, mask) {
  const size = modules.length;
  const bits = computeFormatBits(mask);
  // First copy (around top-left finder)
  for (let i = 0; i <= 5; i++) { modules[8][i] = (bits >>> (14 - i)) & 1; isFunc[8][i] = 1; }
  modules[8][7] = (bits >>> 8) & 1; isFunc[8][7] = 1;
  modules[8][8] = (bits >>> 7) & 1; isFunc[8][8] = 1;
  modules[7][8] = (bits >>> 6) & 1; isFunc[7][8] = 1;
  for (let i = 9; i <= 14; i++) { modules[14 - i][8] = (bits >>> (14 - i)) & 1; isFunc[14 - i][8] = 1; }
  // Second copy (bottom-left and top-right)
  for (let i = 0; i <= 6; i++) { modules[size - 1 - i][8] = (bits >>> (14 - i)) & 1; isFunc[size - 1 - i][8] = 1; }
  for (let i = 7; i <= 14; i++) { modules[8][size - 15 + i] = (bits >>> (14 - i)) & 1; isFunc[8][size - 15 + i] = 1; }
  // Dark module
  modules[size - 8][8] = 1;
  isFunc[size - 8][8] = 1;
}

function drawVersionBits(modules, isFunc, version) {
  if (version < 7) return;
  const size = modules.length;
  const bits = computeVersionBits(version);
  for (let i = 0; i < 18; i++) {
    const bit = (bits >>> i) & 1;
    const a = size - 11 + (i % 3);
    const b = Math.floor(i / 3);
    modules[b][a] = bit;
    isFunc[b][a] = 1;
    modules[a][b] = bit;
    isFunc[a][b] = 1;
  }
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function penaltyScore(modules) {
  const n = modules.length;
  let score = 0;
  // Rule 1: horizontal and vertical runs >= 5
  for (let r = 0; r < n; r++) {
    let run = 1;
    for (let c = 1; c < n; c++) {
      if (modules[r][c] === modules[r][c - 1]) run += 1;
      else { if (run >= 5) score += 3 + (run - 5); run = 1; }
    }
    if (run >= 5) score += 3 + (run - 5);
  }
  for (let c = 0; c < n; c++) {
    let run = 1;
    for (let r = 1; r < n; r++) {
      if (modules[r][c] === modules[r - 1][c]) run += 1;
      else { if (run >= 5) score += 3 + (run - 5); run = 1; }
    }
    if (run >= 5) score += 3 + (run - 5);
  }
  // Rule 2: 2x2 blocks
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = modules[r][c];
      if (v === modules[r][c + 1] && v === modules[r + 1][c] && v === modules[r + 1][c + 1]) score += 3;
    }
  }
  // Rule 4: dark/light balance
  let dark = 0;
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) dark += modules[r][c];
  const pct = (dark * 100) / (n * n);
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

export function encodeQrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text || ""));
  const version = chooseVersion(bytes.length);
  const size = version * 4 + 17;
  const codewords = buildCodewords(bytes, version);

  const base = makeMatrix(size);
  const isFunc = makeMatrix(size);
  placeFinder(base, isFunc, 0, 0);
  placeFinder(base, isFunc, 0, size - 7);
  placeFinder(base, isFunc, size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    const val = i % 2 === 0 ? 1 : 0;
    if (!isFunc[6][i]) { base[6][i] = val; isFunc[6][i] = 1; }
    if (!isFunc[i][6]) { base[i][6] = val; isFunc[i][6] = 1; }
  }

  // Alignment patterns (skip only the 3 corners overlapping finder patterns;
  // alignment centers on row 6 / col 6 intentionally sit over the timing pattern!)
  const centers = QR_VERSIONS_M[version][6];
  for (const r of centers) {
    for (const c of centers) {
      if ((r < 9 && c < 9) || (r < 9 && c > size - 10) || (r > size - 10 && c < 9)) continue;
      placeAlignment(base, isFunc, r, c);
    }
  }

  // Reserve format/version positions before placing data
  drawFormatBits(base, isFunc, 0);
  drawVersionBits(base, isFunc, version);

  // Zigzag data placement
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = right - dc;
        if (isFunc[r][c]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx += 1;
        }
        base[r][c] = bit;
      }
    }
    upward = !upward;
  }

  // Choose lowest-penalty mask
  let bestMask = 0;
  let bestScore = Infinity;
  let bestMatrix = null;
  for (let m = 0; m < 8; m++) {
    const candidate = base.map((row) => new Uint8Array(row));
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!isFunc[r][c] && maskBit(m, r, c)) candidate[r][c] ^= 1;
      }
    }
    drawFormatBits(candidate, makeMatrix(size), m);
    const sc = penaltyScore(candidate);
    if (sc < bestScore) {
      bestScore = sc;
      bestMask = m;
      bestMatrix = candidate;
    }
  }
  return { size, version, mask: bestMask, modules: bestMatrix.map((row) => Array.from(row, (v) => v === 1)) };
}

/**
 * Renders a crisp high-contrast SVG QR code (4-module white quiet zone so it scans
 * reliably in both dark and light themes). Uses createElementNS — zero innerHTML.
 */
export function renderQrSvg(text, sizePx = 220) {
  const { size, modules } = encodeQrMatrix(text);
  const quiet = 4;
  const viewSize = size + quiet * 2;
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${viewSize} ${viewSize}`);
  svg.setAttribute("width", String(sizePx));
  svg.setAttribute("height", String(sizePx));
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "QR code");
  svg.classList.add("sion-qr-svg");

  const bg = document.createElementNS(NS, "rect");
  bg.setAttribute("x", "0");
  bg.setAttribute("y", "0");
  bg.setAttribute("width", String(viewSize));
  bg.setAttribute("height", String(viewSize));
  bg.setAttribute("fill", "#ffffff");
  svg.appendChild(bg);

  let d = "";
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r][c]) {
        d += `M${c + quiet},${r + quiet}h1v1h-1z`;
      }
    }
  }
  const path = document.createElementNS(NS, "path");
  path.setAttribute("d", d);
  path.setAttribute("fill", "#0b0f17");
  svg.appendChild(path);
  return svg;
}

export function buildPairingUri(pairId, claimToken, keyHex) {
  const pid = String(pairId || "").trim().toLowerCase();
  const tok = String(claimToken || "").trim().toLowerCase();
  const key = String(keyHex || "").trim().toLowerCase();
  if (!/^[0-9a-f]{16}$/.test(pid)) throw new Error("Invalid pairing code");
  if (!/^[0-9a-f]{32}$/.test(tok)) throw new Error("Invalid pairing claim token");
  if (!/^[0-9a-f]{64}$/.test(key)) throw new Error("Invalid pairing encryption key");
  return `sion-pair://${pid}?t=${tok}&k=${key}`;
}

/**
 * Single strict allowlist parser for scanned or pasted QR payloads.
 * Accepts ONLY:
 * - `sion-pair://<16-hex-pair-id>?t=<32-hex-token>&k=<64-hex-key>`
 * - `bunker://<64-hex-pubkey>?relay=wss://...` (validated by canonical SSRF-safe validateBunkerUri)
 */
export function parseQrPayload(raw) {
  const s = String(raw || "").trim();
  if (!s) return { kind: "invalid", error: "Empty QR code or link." };
  if (s.length > 1024) return { kind: "invalid", error: "QR code content is too long." };

  if (s.startsWith("sion-pair://")) {
    let u;
    try {
      u = new URL(s.replace(/^sion-pair:\/\//, "https://"));
    } catch {
      return { kind: "invalid", error: "Malformed device-link QR code." };
    }
    if (u.pathname && u.pathname !== "/") {
      return { kind: "invalid", error: "Unexpected path in device-link QR code." };
    }
    const pairId = u.hostname.toLowerCase();
    const claimToken = (u.searchParams.get("t") || "").trim().toLowerCase();
    const keyHex = (u.searchParams.get("k") || "").trim().toLowerCase();
    if (!/^[0-9a-f]{16}$/.test(pairId) || !/^[0-9a-f]{32}$/.test(claimToken) || !/^[0-9a-f]{64}$/.test(keyHex)) {
      return { kind: "invalid", error: "Invalid or incomplete device-link QR code." };
    }
    return { kind: "pair", pairId, claimToken, keyHex };
  }

  if (s.startsWith("bunker://")) {
    const res = validateBunkerUri(s);
    if (!res.ok) return { kind: "invalid", error: res.error };
    return { kind: "bunker", uri: s, pubkeyHex: res.pubkeyHex, relays: res.relays };
  }

  return { kind: "invalid", error: "Unrecognized QR code. Scan a SiON device-link or bunker:// QR." };
}
