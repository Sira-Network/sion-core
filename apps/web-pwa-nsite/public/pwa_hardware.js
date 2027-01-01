/**
 * pwa_hardware.js — Pure browser-ceiling hardware, storage, relay, and compute helpers
 * for SION Horizon PWA. Zero external dependencies; runs identically in Browser & Node v26.
 *
 * KISS framing matches `firmware/esp32s3-in865-vmn/src/kiss_uart_mesh.rs` byte-for-byte.
 */

export const LORA_MAX_PAYLOAD_BYTES = 250;
export const KISS_MAX_ENCODED_BYTES = 520;
const KISS_FEND = 0xc0;
const KISS_FESC = 0xdb;
const KISS_TFEND = 0xdc;
const KISS_TFESC = 0xdd;
const KISS_CMD_DATA = 0x00;

const SHA256_RE = /^[0-9a-f]{64}$/;
export const MAX_OPFS_CHUNK_BYTES = 4 * 1024 * 1024;
export const MAX_OPFS_CHUNKS = 64;
export const MAX_CUSTOM_RELAYS = 5;
export const MAX_COMPUTE_INPUT_BYTES = 64 * 1024;
export const COMPUTE_DEADLINE_MS = 2000;

const BLE_NUS_SERVICE_UUID = "6e400001-b5a3-f393-e0a9-e50e24dcca9e";
const BLE_NUS_RX_CHAR_UUID = "6e400002-b5a3-f393-e0a9-e50e24dcca9e"; // phone -> radio write
const BLE_NUS_TX_CHAR_UUID = "6e400003-b5a3-f393-e0a9-e50e24dcca9e"; // radio -> phone notify
const BLE_MTU_CHUNK_BYTES = 244;

function toUint8(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  throw new TypeError("Expected Uint8Array or ArrayBuffer");
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function sha256HexAsync(bytes) {
  const arr = toUint8(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", arr);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Exact CRC-16-CCITT (poly = 0x1021, init = 0xFFFF) matching `kiss_uart_mesh.rs`.
 */
export function crc16Ccitt(data) {
  const bytes = toUint8(data);
  let crc = 0xffff;
  for (let i = 0; i < bytes.length; i += 1) {
    crc ^= bytes[i] << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc;
}

/**
 * Encodes payload (1..=250 B) + big-endian CRC-16-CCITT into KISS UART frame (<= 520 B).
 */
export function kissEncodeFrame(payload) {
  const bytes = toUint8(payload);
  if (bytes.length === 0 || bytes.length > LORA_MAX_PAYLOAD_BYTES) {
    throw new RangeError(`LoRa payload length ${bytes.length} out of bounds (1..=${LORA_MAX_PAYLOAD_BYTES})`);
  }
  const crc = crc16Ccitt(bytes);
  const out = [KISS_FEND, KISS_CMD_DATA];
  for (let i = 0; i < bytes.length + 2; i += 1) {
    const b = i < bytes.length ? bytes[i] : i === bytes.length ? (crc >> 8) & 0xff : crc & 0xff;
    if (b === KISS_FEND) {
      out.push(KISS_FESC, KISS_TFEND);
    } else if (b === KISS_FESC) {
      out.push(KISS_FESC, KISS_TFESC);
    } else {
      out.push(b);
    }
  }
  out.push(KISS_FEND);
  if (out.length > KISS_MAX_ENCODED_BYTES) {
    throw new RangeError(`Encoded KISS frame ${out.length} B exceeds ${KISS_MAX_ENCODED_BYTES} B`);
  }
  return new Uint8Array(out);
}

/**
 * Decodes a KISS UART frame (<= 520 B) and verifies its big-endian CRC-16-CCITT.
 */
export function kissDecodeFrame(kissFrame) {
  const raw = toUint8(kissFrame);
  if (raw.length > KISS_MAX_ENCODED_BYTES) {
    throw new RangeError(`KISS frame ${raw.length} B exceeds ${KISS_MAX_ENCODED_BYTES} B`);
  }
  let start = 0;
  let end = raw.length;
  if (end > start && raw[start] === KISS_FEND) start += 1;
  if (end > start && raw[end - 1] === KISS_FEND) end -= 1;
  const trimmedLen = end - start;
  if (trimmedLen < 4 || raw[start] !== KISS_CMD_DATA) {
    throw new Error("Invalid KISS frame header");
  }

  const temp = [];
  for (let idx = start + 1; idx < end; idx += 1) {
    let b = raw[idx];
    if (b === KISS_FESC) {
      idx += 1;
      if (idx >= end) throw new Error("Truncated KISS escape sequence");
      const esc = raw[idx];
      if (esc === KISS_TFEND) b = KISS_FEND;
      else if (esc === KISS_TFESC) b = KISS_FESC;
      else throw new Error("Invalid KISS escape byte");
    }
    if (temp.length >= LORA_MAX_PAYLOAD_BYTES + 2) {
      throw new RangeError("Decoded KISS payload exceeds 250 B limit");
    }
    temp.push(b);
  }

  if (temp.length < 3) {
    throw new Error("KISS payload too short");
  }
  const dataLen = temp.length - 2;
  const payload = new Uint8Array(temp.slice(0, dataLen));
  const expectedCrc = (temp[dataLen] << 8) | temp[dataLen + 1];
  const actualCrc = crc16Ccitt(payload);
  if (expectedCrc !== actualCrc) {
    throw new Error(`KISS CRC-16 mismatch (expected ${expectedCrc.toString(16)}, got ${actualCrc.toString(16)})`);
  }
  return payload;
}

const BLOCKED_DNS_SUFFIXES = [".localhost", ".local", ".internal", ".lan", ".home.arpa"];
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * Allow-by-construction public DNS hostname check for external `wss://` backup relays.
 * Rejects ALL IPv6 literals (incl. `::ffff:*`, `fe80::/10`, `fc00::/7`, `::1`), ALL IPv4/numeric/hex
 * literals, trailing dots, localhost/mDNS/internal suffixes, and single-label names.
 */
function isPublicDnsHostname(hostname) {
  const h = hostname.toLowerCase();
  if (!h || h.endsWith(".") || h.includes(":") || h.startsWith("[") || h.endsWith("]")) return false;
  if (h === "localhost") return false;
  for (const sfx of BLOCKED_DNS_SUFFIXES) {
    if (h.endsWith(sfx)) return false;
  }
  if (/^\d+(?:\.\d+)*$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return false;
  if (!h.includes(".")) return false;
  const labels = h.split(".");
  for (const lbl of labels) {
    if (!DNS_LABEL_RE.test(lbl)) return false;
  }
  return true;
}

/**
 * Validates and normalizes a Nostr backup relay URL (fail-closed: defaults `isMinor = true`).
 * Allowed targets:
 *   1. Exact `isSameOriginHost` matching `expectedProtocol` (plus exact `/relay` & no query if `isMinor`).
 *   2. Dev loopback `ws://` strictly when `!isMinor && expectedProtocol === "ws:"` and localhost/127.0.0.1.
 *   3. External `wss://` backup relays strictly when `!isMinor && isPublicDnsHostname(host)`.
 */
export function validateRelayUrl(rawUrl, options = {}) {
  const { isMinor = true, originHost = "", expectedProtocol = "wss:" } = options;
  if (typeof rawUrl !== "string") throw new Error("Relay URL must be a string");
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 256) throw new Error("Relay URL length invalid");
  // Reject any userinfo separator (including empty `wss://:@host` or `wss://@host`) in authority.
  const schemeEnd = trimmed.indexOf("://");
  if (schemeEnd === -1) throw new Error("Invalid relay URL format");
  const afterScheme = trimmed.slice(schemeEnd + 3);
  const authEnd = afterScheme.search(/[/?#]/);
  const authority = authEnd === -1 ? afterScheme : afterScheme.slice(0, authEnd);
  if (authority.includes("@")) {
    throw new Error("Relay URL must not contain embedded credentials");
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Invalid relay URL format");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Relay URL must not contain embedded credentials");
  }
  const proto = parsed.protocol;
  const host = parsed.hostname.toLowerCase();
  if (host.endsWith(".")) {
    throw new Error("Relay URL hostname must not end with a trailing dot");
  }
  const isSameOriginHost = Boolean(originHost && parsed.host.toLowerCase() === String(originHost).toLowerCase());
  const isDevLoopback = host === "localhost" || host === "127.0.0.1";

  if (isSameOriginHost) {
    if (proto !== expectedProtocol) {
      throw new Error("Relay scheme must match page security level");
    }
    if (isMinor) {
      const cleanPath = parsed.pathname.replace(/\/$/, "") || "/";
      if (cleanPath !== "/relay" || parsed.search !== "") {
        throw new Error("Only the origin /relay endpoint is allowed for minor/unverified accounts");
      }
    }
  } else if (isMinor) {
    if (proto === "ws:") {
      throw new Error("Scheme downgrade to ws:// is blocked");
    }
    throw new Error("External backup relays are locked until 18+ age verification");
  } else if (proto === "ws:" && isDevLoopback && expectedProtocol === "ws:" && !originHost) {
    // Allow explicit local dev ws:// only when expectedProtocol is ws: and no differing originHost is set.
  } else if (proto === "wss:") {
    if (!isPublicDnsHostname(host)) {
      throw new Error("External backup relay must use a valid public DNS hostname");
    }
  } else {
    throw new Error("Relay URL must use wss:// (ws:// is allowed only for localhost)");
  }

  parsed.hash = "";
  return parsed.toString().replace(/\/$/, "");
}

function normalizeSha256Key(hex) {
  if (typeof hex !== "string" || !SHA256_RE.test(hex)) {
    throw new Error("Chunk key must be a 64-character lowercase SHA-256 hex digest");
  }
  return hex;
}

/**
 * Content-addressed verified chunk store backed by OPFS (`sion_chunks` flat directory)
 * in browsers, with an identical bounded in-memory LRU fallback for Node tests & older browsers.
 * Hydrates persisted entries on first access so `wipeAll()`, `stats()`, and LRU survive reloads.
 */
export class OpfsChunkStore {
  constructor(options = {}) {
    this.maxChunks = Number.isInteger(options.maxChunks) && options.maxChunks > 0 ? Math.min(options.maxChunks, 256) : MAX_OPFS_CHUNKS;
    this.maxChunkBytes = Number.isInteger(options.maxChunkBytes) && options.maxChunkBytes > 0 ? Math.min(options.maxChunkBytes, MAX_OPFS_CHUNK_BYTES) : MAX_OPFS_CHUNK_BYTES;
    this.customRootDir = options.rootDir || null;
    this.memory = new Map();
    this.backend = "memory";
    this.order = [];
    this.sizes = new Map();
    this.hydrated = false;
  }

  async _getDir() {
    let dir = this.customRootDir;
    if (dir) {
      this.backend = "opfs";
    } else if (typeof navigator !== "undefined" && navigator.storage && typeof navigator.storage.getDirectory === "function") {
      try {
        const root = await navigator.storage.getDirectory();
        dir = await root.getDirectoryHandle("sion_chunks", { create: true });
        this.backend = "opfs";
      } catch {
        return null; // do not cache transient failures permanently
      }
    }
    if (dir && !this.hydrated) {
      await this._hydrateFromDir(dir);
      this.hydrated = true;
    }
    return dir;
  }

  async _hydrateFromDir(dir) {
    if (typeof dir.entries !== "function" && typeof dir.keys !== "function") return;
    try {
      const iter = typeof dir.entries === "function" ? dir.entries() : dir.keys();
      for await (const entry of iter) {
        const name = Array.isArray(entry) ? entry[0] : entry;
        if (!SHA256_RE.test(String(name))) continue;
        let size = 0;
        if (Array.isArray(entry) && entry[1] && typeof entry[1].getFile === "function") {
          try {
            const f = await entry[1].getFile();
            size = f.size;
          } catch {}
        }
        if (!this.order.includes(name)) {
          this.order.push(name);
          this.sizes.set(name, size);
        }
      }
    } catch {}
  }

  _touchLru(key, byteLength) {
    const idx = this.order.indexOf(key);
    if (idx !== -1) this.order.splice(idx, 1);
    this.order.push(key);
    this.sizes.set(key, byteLength);
  }

  async _evictIfNeeded(dir) {
    while (this.order.length > this.maxChunks) {
      const oldest = this.order.shift();
      this.sizes.delete(oldest);
      this.memory.delete(oldest);
      if (dir && typeof dir.removeEntry === "function") {
        await dir.removeEntry(oldest).catch(() => null);
      }
    }
  }

  async put(expectedSha256Hex, data) {
    const key = normalizeSha256Key(expectedSha256Hex);
    const bytes = toUint8(data);
    if (bytes.byteLength === 0 || bytes.byteLength > this.maxChunkBytes) {
      throw new RangeError(`Chunk size ${bytes.byteLength} B exceeds cap (1..=${this.maxChunkBytes})`);
    }
    const actual = await sha256HexAsync(bytes);
    if (actual !== key) {
      throw new Error(`Chunk SHA-256 mismatch on put (expected ${key.slice(0, 12)}, got ${actual.slice(0, 12)})`);
    }
    const copy = new Uint8Array(bytes);
    const dir = await this._getDir();
    if (dir) {
      const fh = await dir.getFileHandle(key, { create: true });
      const wr = await fh.createWritable();
      try {
        await wr.write(copy);
        await wr.close();
      } catch (err) {
        await wr.abort?.().catch(() => null);
        throw err;
      }
    } else {
      this.memory.set(key, copy);
    }
    this._touchLru(key, copy.byteLength);
    await this._evictIfNeeded(dir);
    return { key, bytes: copy.byteLength, backend: this.backend };
  }

  async _dropEntry(dir, key) {
    this.memory.delete(key);
    this.sizes.delete(key);
    const idx = this.order.indexOf(key);
    if (idx !== -1) this.order.splice(idx, 1);
    if (dir && typeof dir.removeEntry === "function") {
      await dir.removeEntry(key).catch(() => null);
    }
  }

  async get(expectedSha256Hex) {
    const key = normalizeSha256Key(expectedSha256Hex);
    const dir = await this._getDir();
    let bytes = null;
    if (dir) {
      let fh;
      try {
        fh = await dir.getFileHandle(key, { create: false });
      } catch {
        return null;
      }
      const file = await fh.getFile();
      if (file.size > this.maxChunkBytes) {
        await this._dropEntry(dir, key);
        throw new RangeError(`Stored chunk ${key.slice(0, 12)} exceeds max size (evicted)`);
      }
      bytes = new Uint8Array(await file.arrayBuffer());
    } else {
      const entry = this.memory.get(key);
      bytes = entry ? new Uint8Array(entry) : null;
    }
    if (!bytes) return null;
    const actual = await sha256HexAsync(bytes);
    if (actual !== key) {
      await this._dropEntry(dir, key);
      throw new Error(`Chunk integrity failure on get for ${key.slice(0, 12)} (evicted)`);
    }
    this._touchLru(key, bytes.byteLength);
    return bytes;
  }

  stats() {
    let totalBytes = 0;
    for (const sz of this.sizes.values()) totalBytes += sz;
    return { chunks: this.order.length, totalBytes, backend: this.backend, maxChunks: this.maxChunks };
  }

  async wipeAll() {
    const dir = await this._getDir();
    if (dir && typeof dir.removeEntry === "function") {
      const keys = new Set(this.order);
      if (typeof dir.keys === "function") {
        try {
          for await (const k of dir.keys()) keys.add(String(k));
        } catch {}
      }
      for (const key of keys) {
        await dir.removeEntry(key).catch(() => null);
      }
    }
    // Also remove the whole directory if running on real OPFS root.
    if (!this.customRootDir && typeof navigator !== "undefined" && navigator.storage && typeof navigator.storage.getDirectory === "function") {
      try {
        const root = await navigator.storage.getDirectory();
        await root.removeEntry("sion_chunks", { recursive: true });
      } catch {}
    }
    this.memory.clear();
    this.sizes.clear();
    this.order = [];
    this.hydrated = false;
  }
}

function fnv1a32Bytes(bytes, seed = 0x811c9dc5) {
  let h = seed >>> 0;
  for (let i = 0; i < bytes.length; i += 1) {
    h ^= bytes[i];
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

function withDeadline(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} exceeded ${ms} ms deadline`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/**
 * Fail-closed on-device compute runner for public verified documents only.
 * Enforces strict booleans (`consentEnabled === true`, `decoyMode === false`),
 * single-pass serialization (prevents `toJSON` TOCTOU), WebGPU error scopes + cleanup,
 * and honest backend reporting (`"webgpu"` only when WGSL actually runs, else `"cpu-fallback"`).
 */
export async function runOnDeviceComputeTask(params = {}) {
  const {
    classification,
    items,
    consentEnabled,
    decoyMode,
    maxBytes = MAX_COMPUTE_INPUT_BYTES,
    deadlineMs = COMPUTE_DEADLINE_MS,
  } = params;

  if (decoyMode !== false) {
    throw new Error("On-device compute is blocked unless explicitly unlocked outside decoy mode");
  }
  if (consentEnabled !== true) {
    throw new Error("On-device compute requires explicit helper consent");
  }
  if (classification !== "PublicPublishedVerified") {
    throw new Error("Only PublicPublishedVerified jobs may run on device compute");
  }
  if (!Array.isArray(items) || items.length === 0 || items.length > 512) {
    throw new RangeError("Compute items must be a non-empty array of <= 512 entries");
  }

  const encoder = new TextEncoder();
  const startedAt = Date.now();
  // Serialize each item ONCE so stateful `toJSON()` getters cannot bypass size checks (TOCTOU).
  const encodedItems = [];
  let totalBytes = 0;
  for (let i = 0; i < items.length; i += 1) {
    if (Date.now() - startedAt > deadlineMs) {
      throw new Error("On-device compute deadline exceeded");
    }
    const text = typeof items[i] === "string" ? items[i] : JSON.stringify(items[i]);
    if (typeof text !== "string") throw new TypeError("Compute item failed to serialize");
    const raw = encoder.encode(text);
    totalBytes += raw.byteLength;
    if (totalBytes > maxBytes) {
      throw new RangeError(`Compute payload ${totalBytes} B exceeds ${maxBytes} B limit`);
    }
    encodedItems.push(raw);
  }

  const inputHashes = new Uint32Array(encodedItems.length);
  for (let i = 0; i < encodedItems.length; i += 1) {
    inputHashes[i] = fnv1a32Bytes(encodedItems[i]);
  }

  const cpuReduce = (arr) => {
    const out = new Uint32Array(arr.length);
    for (let i = 0; i < arr.length; i += 1) {
      out[i] = Math.imul(arr[i] ^ 0x9e3779b9, 0x85ebca6b) >>> 0;
    }
    return out;
  };

  let backend = "cpu-fallback";
  let scores = null;

  if (typeof navigator !== "undefined" && navigator.gpu && typeof navigator.gpu.requestAdapter === "function") {
    const remaining = Math.max(50, deadlineMs - (Date.now() - startedAt));
    let device = null;
    let srcBuf = null;
    let dstBuf = null;
    let readBuf = null;
    try {
      const adapter = await withDeadline(navigator.gpu.requestAdapter(), remaining, "WebGPU adapter");
      if (adapter) {
        device = await withDeadline(adapter.requestDevice(), Math.max(50, deadlineMs - (Date.now() - startedAt)), "WebGPU device");
        device.pushErrorScope?.("validation");
        const byteSize = inputHashes.byteLength;
        const shaderModule = device.createShaderModule({
          code: `
            @group(0) @binding(0) var<storage, read> src: array<u32>;
            @group(0) @binding(1) var<storage, read_write> dst: array<u32>;
            @compute @workgroup_size(64)
            fn main(@builtin(global_invocation_id) id: vec3<u32>) {
              let i = id.x;
              if (i >= arrayLength(&src)) { return; }
              dst[i] = (src[i] ^ 0x9e3779b9u) * 0x85ebca6bu;
            }
          `,
        });
        srcBuf = device.createBuffer({ size: byteSize, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST });
        dstBuf = device.createBuffer({ size: byteSize, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC });
        readBuf = device.createBuffer({ size: byteSize, usage: GPUBufferUsage.COPY_DST | GPUBufferUsage.MAP_READ });
        device.queue.writeBuffer(srcBuf, 0, inputHashes);
        const pipeline = device.createComputePipeline({
          layout: "auto",
          compute: { module: shaderModule, entryPoint: "main" },
        });
        const bindGroup = device.createBindGroup({
          layout: pipeline.getBindGroupLayout(0),
          entries: [
            { binding: 0, resource: { buffer: srcBuf } },
            { binding: 1, resource: { buffer: dstBuf } },
          ],
        });
        const enc = device.createCommandEncoder();
        const pass = enc.beginComputePass();
        pass.setPipeline(pipeline);
        pass.setBindGroup(0, bindGroup);
        pass.dispatchWorkgroups(Math.ceil(inputHashes.length / 64));
        pass.end();
        enc.copyBufferToBuffer(dstBuf, 0, readBuf, 0, byteSize);
        device.queue.submit([enc.finish()]);
        const valErr = await (device.popErrorScope?.() ?? Promise.resolve(null));
        if (valErr) throw new Error("WebGPU validation error");
        await withDeadline(readBuf.mapAsync(GPUMapMode.READ), Math.max(50, deadlineMs - (Date.now() - startedAt)), "WebGPU readback");
        scores = new Uint32Array(readBuf.getMappedRange().slice(0));
        readBuf.unmap();
        backend = "webgpu";
      }
    } catch {
      scores = null;
    } finally {
      try { srcBuf?.destroy?.(); } catch {}
      try { dstBuf?.destroy?.(); } catch {}
      try { readBuf?.destroy?.(); } catch {}
      try { device?.destroy?.(); } catch {}
    }
  }

  if (!scores) {
    scores = cpuReduce(inputHashes);
  }

  const digestBytes = new Uint8Array(scores.buffer, scores.byteOffset, scores.byteLength);
  const digestHex = await sha256HexAsync(digestBytes);
  return {
    backend,
    processedCount: encodedItems.length,
    digestHex,
    elapsedMs: Math.max(0, Date.now() - startedAt),
  };
}

/**
 * Manages USB WebSerial (115200 baud) and Web Bluetooth Nordic UART GATT LoRa radios
 * using exact KISS/CRC-16-CCITT framing with overflow discard and isolated listeners.
 */
export class RadioBridgeController {
  constructor() {
    this.mode = null;
    this.serialPort = null;
    this.serialReader = null;
    this.serialWriter = null;
    this.bleDevice = null;
    this.bleRxChar = null;
    this.bleTxChar = null;
    this.rxBuffer = [];
    this.discardingUntilFend = false;
    this.frameListeners = new Set();
    this.reading = false;
    this._bleNotifyHandler = (ev) => {
      const val = ev?.target?.value;
      if (val) this._emitBytes(new Uint8Array(val.buffer, val.byteOffset, val.byteLength));
    };
    this._bleDisconnectHandler = () => {
      this.disconnect().catch(() => null);
    };
  }

  onFrame(cb) {
    this.frameListeners.add(cb);
    return () => this.frameListeners.delete(cb);
  }

  _dispatchFrame(decoded) {
    for (const fn of this.frameListeners) {
      try {
        fn(decoded);
      } catch {
        // Isolate listener failures so subsequent listeners still receive the frame.
      }
    }
  }

  _emitBytes(chunk) {
    for (let i = 0; i < chunk.length; i += 1) {
      const b = chunk[i];
      if (b === KISS_FEND) {
        if (this.discardingUntilFend) {
          this.discardingUntilFend = false;
          this.rxBuffer = [];
          continue;
        }
        if (this.rxBuffer.length >= 4) {
          const frame = new Uint8Array([KISS_FEND, ...this.rxBuffer, KISS_FEND]);
          this.rxBuffer = [];
          let decoded = null;
          try {
            decoded = kissDecodeFrame(frame);
          } catch {
            decoded = null;
          }
          if (decoded) this._dispatchFrame(decoded);
        } else {
          this.rxBuffer = [];
        }
      } else if (this.discardingUntilFend) {
        // Wait cleanly for next FEND delimiter after overflow.
      } else if (this.rxBuffer.length < KISS_MAX_ENCODED_BYTES - 2) {
        this.rxBuffer.push(b);
      } else {
        this.rxBuffer = [];
        this.discardingUntilFend = true;
      }
    }
  }

  isConnected() {
    return this.mode !== null;
  }

  async connectSerial() {
    if (!(typeof navigator !== "undefined" && navigator.serial && typeof navigator.serial.requestPort === "function")) {
      throw new Error("USB radio bridge requires desktop Chrome or Edge");
    }
    await this.disconnect();
    const port = await navigator.serial.requestPort();
    try {
      await port.open({ baudRate: 115200 });
      this.serialPort = port;
      this.serialWriter = port.writable ? port.writable.getWriter() : null;
      this.serialReader = port.readable ? port.readable.getReader() : null;
      this.mode = "serial";
      this.reading = true;
      if (this.serialReader) {
        this._pumpSerialReader().catch(() => null);
      }
      return { mode: "serial", label: "USB Serial 115200 baud" };
    } catch (err) {
      try { await port.close?.(); } catch {}
      await this.disconnect();
      throw err;
    }
  }

  async _pumpSerialReader() {
    try {
      while (this.reading && this.serialReader) {
        const { value, done } = await this.serialReader.read();
        if (done) break;
        if (value && value.length) this._emitBytes(value);
      }
    } finally {
      if (this.mode === "serial") {
        await this.disconnect();
      }
    }
  }

  async connectBle() {
    if (!(typeof navigator !== "undefined" && navigator.bluetooth && typeof navigator.bluetooth.requestDevice === "function")) {
      throw new Error("Bluetooth radio bridge requires Chrome or Edge");
    }
    await this.disconnect();
    const dev = await navigator.bluetooth.requestDevice({
      filters: [{ services: [BLE_NUS_SERVICE_UUID] }],
      optionalServices: [BLE_NUS_SERVICE_UUID],
    });
    const server = await dev.gatt.connect();
    const svc = await server.getPrimaryService(BLE_NUS_SERVICE_UUID);
    const rxChar = await svc.getCharacteristic(BLE_NUS_RX_CHAR_UUID);
    const txChar = await svc.getCharacteristic(BLE_NUS_TX_CHAR_UUID);
    try {
      dev.addEventListener?.("gattserverdisconnected", this._bleDisconnectHandler);
      txChar.addEventListener("characteristicvaluechanged", this._bleNotifyHandler);
      await txChar.startNotifications();
    } catch (err) {
      try { txChar.removeEventListener?.("characteristicvaluechanged", this._bleNotifyHandler); } catch {}
      try { dev.removeEventListener?.("gattserverdisconnected", this._bleDisconnectHandler); } catch {}
      try { if (dev.gatt?.connected) dev.gatt.disconnect(); } catch {}
      throw err;
    }
    this.bleDevice = dev;
    this.bleRxChar = rxChar;
    this.bleTxChar = txChar;
    this.mode = "ble";
    return { mode: "ble", label: dev.name || "BLE LoRa Radio" };
  }

  async sendPayload(payloadBytes) {
    const kissFrame = kissEncodeFrame(payloadBytes);
    if (this.mode === "serial" && this.serialWriter) {
      await this.serialWriter.write(kissFrame);
      return { mode: "serial", bytesSent: kissFrame.byteLength };
    }
    if (this.mode === "ble" && this.bleRxChar) {
      const canNoResp = this.bleRxChar.properties?.writeWithoutResponse !== false && typeof this.bleRxChar.writeValueWithoutResponse === "function";
      for (let off = 0; off < kissFrame.byteLength; off += BLE_MTU_CHUNK_BYTES) {
        const slice = kissFrame.slice(off, Math.min(off + BLE_MTU_CHUNK_BYTES, kissFrame.byteLength));
        if (canNoResp) {
          await this.bleRxChar.writeValueWithoutResponse(slice);
        } else {
          await this.bleRxChar.writeValue(slice);
        }
      }
      return { mode: "ble", bytesSent: kissFrame.byteLength };
    }
    const verified = kissDecodeFrame(kissFrame);
    return { mode: "loopback", bytesSent: kissFrame.byteLength, verifiedLen: verified.byteLength };
  }

  async disconnect() {
    this.reading = false;
    this.rxBuffer = [];
    this.discardingUntilFend = false;
    const reader = this.serialReader;
    const writer = this.serialWriter;
    const port = this.serialPort;
    const txChar = this.bleTxChar;
    const dev = this.bleDevice;
    this.serialReader = null;
    this.serialWriter = null;
    this.serialPort = null;
    this.bleTxChar = null;
    this.bleRxChar = null;
    this.bleDevice = null;
    this.mode = null;
    try { if (reader) { await reader.cancel().catch(() => null); reader.releaseLock?.(); } } catch {}
    try { if (writer) { await writer.close().catch(() => null); writer.releaseLock?.(); } } catch {}
    try { if (port) await port.close().catch(() => null); } catch {}
    try {
      if (txChar) {
        txChar.removeEventListener?.("characteristicvaluechanged", this._bleNotifyHandler);
        await txChar.stopNotifications().catch(() => null);
      }
    } catch {}
    try {
      if (dev) {
        dev.removeEventListener?.("gattserverdisconnected", this._bleDisconnectHandler);
        if (dev.gatt?.connected) dev.gatt.disconnect();
      }
    } catch {}
  }
}

/**
 * Screen Wake Lock helper keeping the Phone Node tab awake while toggled ON.
 */
export class WakeLockController {
  constructor() {
    this.enabled = false;
    this.sentinel = null;
    this._onVis = () => {
      if (this.enabled && typeof document !== "undefined" && document.visibilityState === "visible") {
        this._acquire().catch(() => null);
      }
    };
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", this._onVis);
    }
  }

  async _acquire() {
    if (!(typeof navigator !== "undefined" && navigator.wakeLock && typeof navigator.wakeLock.request === "function")) {
      return false;
    }
    if (this.sentinel && !this.sentinel.released) return true;
    const s = await navigator.wakeLock.request("screen");
    if (!this.enabled) {
      await s?.release?.().catch(() => null);
      return false;
    }
    this.sentinel = s;
    s.addEventListener?.("release", () => {
      if (this.sentinel === s) this.sentinel = null;
    });
    return true;
  }

  async enable() {
    this.enabled = true;
    return this._acquire();
  }

  async disable() {
    this.enabled = false;
    const s = this.sentinel;
    this.sentinel = null;
    if (s && typeof s.release === "function") {
      await s.release().catch(() => null);
    }
  }
}

/**
 * Probes browser WebGPU buffer limits, device RAM, and storage headroom to classify nodes
 * into `heavy_gpu` / `mid_gpu` / `cpu_micro` and `storage_node` / `relay_micro`.
 */
export async function detectComputeCapabilityTier() {
  let maxBufferMb = 0;
  let hasGpu = false;
  try {
    if (typeof navigator !== "undefined" && navigator.gpu && typeof navigator.gpu.requestAdapter === "function") {
      const adapter = await navigator.gpu.requestAdapter();
      if (adapter?.limits?.maxBufferSize) {
        maxBufferMb = Math.floor(Number(adapter.limits.maxBufferSize) / (1024 * 1024));
        hasGpu = maxBufferMb > 0;
      }
    }
  } catch {}
  const deviceMemGb = (typeof navigator !== "undefined" && Number(navigator.deviceMemory)) || 0;
  let freePct = 0;
  let freeGb = 0;
  try {
    if (typeof navigator !== "undefined" && navigator.storage && typeof navigator.storage.estimate === "function") {
      const est = await navigator.storage.estimate();
      const quota = Number(est.quota || 0);
      const usage = Number(est.usage || 0);
      if (quota > 0) {
        const freeBytes = Math.max(0, quota - usage);
        freeGb = Math.floor(freeBytes / (1024 * 1024 * 1024));
        freePct = Math.floor((freeBytes * 100) / quota);
      }
    }
  } catch {}
  const tier = hasGpu && maxBufferMb >= 2048 && (deviceMemGb === 0 || deviceMemGb >= 8)
    ? "heavy_gpu"
    : (hasGpu && maxBufferMb >= 1024 ? "mid_gpu" : "cpu_micro");
  const storageTier = freeGb >= 32 && freePct >= 15 ? "storage_node" : "relay_micro";
  return { tier, storageTier, maxBufferMb, deviceMemGb, freeGb, freePct, hasGpu };
}

/**
 * OPFS-backed (with in-memory fallback) bounded inverted-token feed index for instant
 * offline search on mobile browsers (`Rank #4 / #96`).
 * Caps: max 5,000 posts, max 16 MiB serialized snapshot, batched 30s / 64-item flushes.
 */
export class OpfsFeedIndex {
  static _boundedInt(val, fallback, min, max) {
    const n = Number(val);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, Math.floor(n)));
  }

  static _utf8ByteLength(str) {
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(str).byteLength;
    }
    return str.length * 3;
  }

  constructor({ maxPosts = 5000, maxBytes = 16 * 1024 * 1024, flushBatchSize = 64, flushIntervalMs = 30000 } = {}) {
    this.maxPosts = OpfsFeedIndex._boundedInt(maxPosts, 5000, 1, 5000);
    this.maxBytes = OpfsFeedIndex._boundedInt(maxBytes, 16 * 1024 * 1024, 4096, 16 * 1024 * 1024);
    this.flushBatchSize = OpfsFeedIndex._boundedInt(flushBatchSize, 64, 1, 256);
    this.flushIntervalMs = OpfsFeedIndex._boundedInt(flushIntervalMs, 30000, 1000, 120000);
    this.posts = new Map(); // id -> { id, createdAt, text, tags }
    this.inverted = new Map(); // token -> Set<id>
    this.dirtyCount = 0;
    this.lastFlushMs = Date.now();
    this.epoch = 0;
    this._activeFlushes = new Set();
    this.backend = "memory";
    this.fileName = "sion-feed-index-v1.json";
  }

  static tokenize(text) {
    if (typeof text !== "string" || !text) return [];
    const parts = text.toLowerCase().slice(0, 4096).split(/[^\p{L}\p{M}\p{N}_-]+/u);
    const seen = new Set();
    for (let i = 0; i < parts.length && seen.size < 64; i++) {
      const tok = parts[i];
      if (tok.length >= 2) seen.add(tok);
    }
    return Array.from(seen);
  }

  static _tokenizeRecord(rec) {
    const out = new Set();
    for (const t of OpfsFeedIndex.tokenize(rec.text)) out.add(t);
    for (const t of OpfsFeedIndex.tokenize(rec.tags)) out.add(t);
    return Array.from(out);
  }

  _removeFromInverted(id, prev) {
    if (!prev) return;
    for (const tok of OpfsFeedIndex._tokenizeRecord(prev)) {
      const bucket = this.inverted.get(tok);
      if (bucket) {
        bucket.delete(id);
        if (bucket.size === 0) this.inverted.delete(tok);
      }
    }
  }

  upsert(post) {
    if (!post || typeof post.id !== "string" || !post.id || post.id.length > 128) return false;
    const rec = {
      id: post.id,
      createdAt: Number(post.createdAt) || 0,
      text: typeof post.text === "string" ? post.text.slice(0, 4096) : "",
      tags: typeof post.tags === "string" ? post.tags.slice(0, 512) : "",
    };
    const existing = this.posts.get(rec.id);
    if (existing) this._removeFromInverted(rec.id, existing);
    while (!existing && this.posts.size >= this.maxPosts) {
      const oldestKey = this.posts.keys().next().value;
      if (oldestKey === undefined) break;
      this._removeFromInverted(oldestKey, this.posts.get(oldestKey));
      this.posts.delete(oldestKey);
    }
    this.posts.set(rec.id, rec);
    for (const tok of OpfsFeedIndex._tokenizeRecord(rec)) {
      let bucket = this.inverted.get(tok);
      if (!bucket) {
        bucket = new Set();
        this.inverted.set(tok, bucket);
      }
      bucket.add(rec.id);
    }
    this.dirtyCount += 1;
    return true;
  }

  search(query, limit = 50) {
    const cap = OpfsFeedIndex._boundedInt(limit, 50, 1, 200);
    const qToks = OpfsFeedIndex.tokenize(String(query || "").slice(0, 256)).slice(0, 8);
    if (qToks.length === 0) return [];
    const sets = qToks.map((t) => this.inverted.get(t)).filter(Boolean);
    if (sets.length !== qToks.length) return [];
    sets.sort((a, b) => a.size - b.size);
    const matches = [];
    for (const id of sets[0]) {
      let allMatch = true;
      for (let i = 1; i < sets.length; i++) {
        if (!sets[i].has(id)) {
          allMatch = false;
          break;
        }
      }
      if (allMatch) {
        const rec = this.posts.get(id);
        if (rec) matches.push(rec);
      }
    }
    matches.sort((a, b) => b.createdAt - a.createdAt || (a.id < b.id ? -1 : 1));
    return matches.slice(0, cap);
  }

  async flushIfDue(force = false, nowMs = Date.now()) {
    if (this.dirtyCount === 0) return false;
    if (!force && this.dirtyCount < this.flushBatchSize && (nowMs - this.lastFlushMs) < this.flushIntervalMs) {
      return false;
    }
    const flushEpoch = this.epoch;
    const payload = JSON.stringify(Array.from(this.posts.values()));
    if (OpfsFeedIndex._utf8ByteLength(payload) > this.maxBytes) {
      throw new Error("OpfsFeedIndex snapshot exceeds UTF-8 byte quota cap");
    }
    const op = (async () => {
      if (typeof navigator !== "undefined" && navigator.storage && typeof navigator.storage.getDirectory === "function") {
        const root = await navigator.storage.getDirectory();
        if (this.epoch !== flushEpoch) return false;
        const fh = await root.getFileHandle(this.fileName, { create: true });
        if (this.epoch !== flushEpoch) return false;
        const writable = await fh.createWritable();
        if (this.epoch !== flushEpoch) {
          await writable.abort().catch(() => null);
          return false;
        }
        await writable.write(payload);
        if (this.epoch !== flushEpoch) {
          await writable.abort().catch(() => null);
          return false;
        }
        await writable.close();
        if (this.epoch !== flushEpoch) {
          // Wipe happened while close() was in flight: delete committed file unconditionally.
          await root.removeEntry(this.fileName).catch(() => null);
          return false;
        }
        this.backend = "opfs";
      } else {
        this.backend = "memory";
      }
      if (this.epoch !== flushEpoch) return false;
      this.dirtyCount = 0;
      this.lastFlushMs = nowMs;
      return true;
    })();
    this._activeFlushes.add(op);
    try {
      return await op;
    } finally {
      this._activeFlushes.delete(op);
    }
  }

  async wipeAll() {
    this.epoch += 1;
    this.posts.clear();
    this.inverted.clear();
    this.dirtyCount = 0;
    // Wait for every in-flight flush (including suspended writable.close()) to settle before deleting.
    while (this._activeFlushes.size > 0) {
      await Promise.allSettled(Array.from(this._activeFlushes));
    }
    if (typeof navigator !== "undefined" && navigator.storage && typeof navigator.storage.getDirectory === "function") {
      try {
        const root = await navigator.storage.getDirectory();
        await root.removeEntry(this.fileName);
      } catch {}
    }
  }
}

/**
 * WebAuthn PRF Passkey vault wrapper (`Rank #9 / #101`):
 * - Uses `navigator.credentials.create/get` with `extensions.prf.eval.first`.
 * - Rejects missing/short/all-zero PRF outputs; derives AES-256-GCM wrapping key via HKDF-SHA256.
 * - Falls back cleanly to `{ ok: false, fallbackRequired: "pin_or_guardian", reason }`.
 */
export class PasskeyPrfVault {
  static _isSafeAadField(s) {
    if (typeof s !== "string" || s.length === 0 || s.length > 256 || s.includes("|")) return false;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c <= 0x20 || c >= 0x7f) return false;
    }
    return true;
  }

  static _b64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  static _unb64Strict(str) {
    if (typeof str !== "string" || str.length === 0 || !/^[A-Za-z0-9_-]+$/.test(str)) {
      throw new Error("corrupt base64url");
    }
    const norm = str.replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm + "=".repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  static _toByteView(raw, maxBytes = 8192) {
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

  static async _deriveKey(prfRaw, saltBytes) {
    const prf = PasskeyPrfVault._toByteView(prfRaw, 64);
    const salt = PasskeyPrfVault._toByteView(saltBytes, 64);
    if (!prf || !salt) {
      throw new Error("invalid PRF");
    }
    try {
      if (prf.byteLength < 32 || salt.byteLength !== 32 || prf.every((b) => b === 0)) {
        throw new Error("invalid PRF");
      }
      const baseKey = await crypto.subtle.importKey("raw", prf, "HKDF", false, ["deriveKey"]);
      return await crypto.subtle.deriveKey(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt,
          info: new TextEncoder().encode("SION-PASSKEY-PRF-WRAP-V1"),
        },
        baseKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );
    } finally {
      prf.fill(0);
    }
  }

  static _hasWebAuthn() {
    return (
      typeof navigator !== "undefined" &&
      navigator.credentials &&
      typeof navigator.credentials.create === "function" &&
      typeof navigator.credentials.get === "function"
    );
  }

  static async enrollAndWrap(vaultPlaintextBytes, rpId, userName) {
    if (!PasskeyPrfVault._isSafeAadField(rpId)) {
      return { ok: false, fallbackRequired: "pin_or_guardian", reason: "invalid_rp_id" };
    }
    if (!PasskeyPrfVault._hasWebAuthn()) {
      return { ok: false, fallbackRequired: "pin_or_guardian", reason: "webauthn_unavailable" };
    }
    const salt = new Uint8Array(32);
    crypto.getRandomValues(salt);
    const challenge = new Uint8Array(32);
    crypto.getRandomValues(challenge);
    const userId = new Uint8Array(16);
    crypto.getRandomValues(userId);
    try {
      const cred = await navigator.credentials.create({
        publicKey: {
          challenge,
          rp: { name: "Sira SiON", id: rpId },
          user: { id: userId, name: userName, displayName: userName },
          pubKeyCredParams: [{ alg: -7, type: "public-key" }],
          authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
          extensions: { prf: { eval: { first: salt } } },
        },
      });
      const prfOut = cred?.getClientExtensionResults?.()?.prf?.results?.first;
      if (!prfOut) {
        return { ok: false, fallbackRequired: "pin_or_guardian", reason: "prf_unsupported" };
      }
      const rawIdBytes = PasskeyPrfVault._toByteView(cred?.rawId, 1024);
      if (!rawIdBytes) {
        return { ok: false, fallbackRequired: "pin_or_guardian", reason: "invalid_credential_id" };
      }
      const credIdB64 = PasskeyPrfVault._b64(rawIdBytes);
      if (!PasskeyPrfVault._isSafeAadField(credIdB64)) {
        return { ok: false, fallbackRequired: "pin_or_guardian", reason: "invalid_credential_id" };
      }
      const key = await PasskeyPrfVault._deriveKey(prfOut, salt);
      const iv = new Uint8Array(12);
      crypto.getRandomValues(iv);
      const aad = new TextEncoder().encode(`SION-PASSKEY-PRF-V1|${rpId}|${credIdB64}`);
      const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, vaultPlaintextBytes);
      return {
        ok: true,
        wrapped: {
          credentialIdB64: credIdB64,
          saltB64: PasskeyPrfVault._b64(salt),
          ivB64: PasskeyPrfVault._b64(iv),
          ciphertextB64: PasskeyPrfVault._b64(new Uint8Array(ct)),
        },
      };
    } catch {
      return { ok: false, fallbackRequired: "pin_or_guardian", reason: "passkey_enroll_failed" };
    }
  }

  static async unlockAndUnwrap(wrapped, rpId) {
    if (!PasskeyPrfVault._isSafeAadField(rpId) || !PasskeyPrfVault._isSafeAadField(wrapped?.credentialIdB64)) {
      return { ok: false, fallbackRequired: "pin_or_guardian", reason: "invalid_metadata" };
    }
    if (!PasskeyPrfVault._hasWebAuthn()) {
      return { ok: false, fallbackRequired: "pin_or_guardian", reason: "webauthn_unavailable" };
    }
    try {
      const salt = PasskeyPrfVault._unb64Strict(wrapped.saltB64);
      const iv = PasskeyPrfVault._unb64Strict(wrapped.ivB64);
      const ct = PasskeyPrfVault._unb64Strict(wrapped.ciphertextB64);
      const rawId = PasskeyPrfVault._unb64Strict(wrapped.credentialIdB64);
      if (salt.byteLength !== 32 || iv.byteLength !== 12 || ct.byteLength < 16) {
        return { ok: false, fallbackRequired: "pin_or_guardian", reason: "corrupt_envelope" };
      }
      const challenge = new Uint8Array(32);
      crypto.getRandomValues(challenge);
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge,
          rpId,
          allowCredentials: [{ id: rawId, type: "public-key" }],
          userVerification: "required",
          extensions: { prf: { eval: { first: salt } } },
        },
      });
      const prfOut = assertion?.getClientExtensionResults?.()?.prf?.results?.first;
      if (!prfOut) {
        return { ok: false, fallbackRequired: "pin_or_guardian", reason: "prf_unsupported" };
      }
      const key = await PasskeyPrfVault._deriveKey(prfOut, salt);
      const aad = new TextEncoder().encode(`SION-PASSKEY-PRF-V1|${rpId}|${wrapped.credentialIdB64}`);
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, ct);
      return { ok: true, plaintext: new Uint8Array(pt) };
    } catch {
      return { ok: false, fallbackRequired: "pin_or_guardian", reason: "passkey_unlock_failed" };
    }
  }
}
