/**
 * Sandboxed kind:33888 Mini-App Bridge enforcing UTF-8 64 KiB cap, monotonic 60/min
 * sliding window (immune to clock rewind), strict envelope keys, normalized forbidden
 * method check, and decoy lock.
 */

export type MiniAppPermission = "read_ward_geo" | "read_public_feed";

export const MINIAPP_MAX_MSG_BYTES = 65_536;
export const MINIAPP_MAX_CALLS_PER_MIN = 60;
const ALLOWED_ENVELOPE_KEYS = new Set(["id", "method", "params"]);
const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF]/g;

export const MINIAPP_FORBIDDEN_METHODS = new Set<string>([
  "export_nsec",
  "get_private_key",
  "read_duress_pin",
  "wipe_vault",
  "raw_sign_without_prompt",
  "get_vault_snapshot",
]);

export interface MiniAppBridgeRequest {
  id: string;
  method: string;
  params?: Record<string, unknown>;
}

export interface MiniAppBridgeResponse {
  id: string;
  ok: boolean;
  result?: unknown;
  error?: string;
}

export interface MiniAppBridgeContext {
  getWardId: () => string;
  getPublicFeedCount: () => number;
  isDecoyMode: () => boolean;
  nowMs?: () => number;
}

function utf8ByteLength(str: string): number {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(str).byteLength;
  }
  let bytes = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code <= 0x7f) bytes += 1;
    else if (code <= 0x7ff) bytes += 2;
    else if (code >= 0xd800 && code <= 0xdbff) {
      bytes += 4;
      i += 1;
    } else bytes += 3;
  }
  return bytes;
}

export class MobileMiniAppBridge {
  private readonly granted: Set<MiniAppPermission>;
  private rateWindow = -1;
  private rateCount = 0;

  constructor(
    public readonly appId: string,
    permissions: MiniAppPermission[],
    private readonly ctx: MiniAppBridgeContext
  ) {
    this.granted = new Set(permissions);
  }

  dispatchJson(rawJson: string): MiniAppBridgeResponse {
    if (this.ctx.isDecoyMode()) {
      return { id: "", ok: false, error: "Blocked: Mini-Apps are disabled in safe decoy mode" };
    }
    if (typeof rawJson !== "string" || utf8ByteLength(rawJson) > MINIAPP_MAX_MSG_BYTES) {
      return { id: "", ok: false, error: "Blocked: Mini-App message exceeds 64 KiB UTF-8 limit" };
    }
    let parsed: Record<string, unknown>;
    try {
      const val: unknown = JSON.parse(rawJson);
      if (!val || typeof val !== "object" || Array.isArray(val)) {
        return { id: "", ok: false, error: "Invalid Mini-App request envelope" };
      }
      parsed = val as Record<string, unknown>;
    } catch {
      return { id: "", ok: false, error: "Malformed JSON request" };
    }

    for (const key of Object.keys(parsed)) {
      if (!ALLOWED_ENVELOPE_KEYS.has(key)) {
        return { id: "", ok: false, error: "Rejected unexpected envelope field" };
      }
    }
    if (
      parsed.params !== undefined &&
      (parsed.params === null || typeof parsed.params !== "object" || Array.isArray(parsed.params))
    ) {
      return { id: "", ok: false, error: "Invalid Mini-App params object" };
    }

    const rawId = parsed.id;
    const rawMethod = parsed.method;
    if (typeof rawId !== "string" || rawId.trim().length === 0 || rawId.length > 64) {
      return { id: "", ok: false, error: "Invalid Mini-App request id" };
    }
    if (typeof rawMethod !== "string" || rawMethod.length === 0 || rawMethod.length > 64) {
      return { id: rawId, ok: false, error: "Invalid Mini-App method name" };
    }

    const now = this.ctx.nowMs ? this.ctx.nowMs() : Date.now();
    const win = Math.floor(now / 60_000);
    // Monotonic window: backwards clock jump MUST NOT reset the rate counter.
    if (win > this.rateWindow) {
      this.rateWindow = win;
      this.rateCount = 0;
    }
    if (this.rateCount >= MINIAPP_MAX_CALLS_PER_MIN) {
      return { id: rawId, ok: false, error: "Rate limit exceeded (60 calls/min)" };
    }
    this.rateCount += 1;

    const normalizedMethod = rawMethod.replace(ZERO_WIDTH_RE, "").trim().toLowerCase();
    if (MINIAPP_FORBIDDEN_METHODS.has(normalizedMethod)) {
      return {
        id: rawId,
        ok: false,
        error: "Blocked: Mini-Apps can never access secret keys or emergency controls",
      };
    }
    if (rawMethod === "ward.get_coarse_geo" && this.granted.has("read_ward_geo")) {
      return { id: rawId, ok: true, result: { ward: this.ctx.getWardId() } };
    }
    if (rawMethod === "feed.get_public_count" && this.granted.has("read_public_feed")) {
      return { id: rawId, ok: true, result: { count: this.ctx.getPublicFeedCount() } };
    }
    return { id: rawId, ok: false, error: "Permission not granted" };
  }
}
