/**
 * Strict backup relay URL validator mirroring `apps/web-pwa-nsite/public/pwa_hardware.js` (e3f1321).
 * Fail-closed: defaults `isMinor = true`. Uses an allow-by-construction public DNS hostname check
 * for external `wss://` relays — eliminating ALL IPv6 (`::ffff:*`, `fe80::/10`, `fc00::/7`),
 * IPv4/numeric/hex, multicast, trailing-dot, and `.local`/`.internal` SSRF bypasses at once.
 */

export const MAX_CUSTOM_RELAYS = 5;

const BLOCKED_DNS_SUFFIXES = [".localhost", ".local", ".internal", ".lan", ".home.arpa"];
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export interface RelayValidationOptions {
  isMinor?: boolean;
  originHost?: string;
  expectedProtocol?: "wss:" | "ws:";
}

function isPublicDnsHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  if (!h || h.endsWith(".") || h.includes(":") || h.startsWith("[") || h.endsWith("]")) return false;
  if (h === "localhost") return false;
  for (const sfx of BLOCKED_DNS_SUFFIXES) {
    if (h.endsWith(sfx)) return false;
  }
  if (/^\d+(?:\.\d+)*$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return false;
  if (!h.includes(".")) return false;
  for (const lbl of h.split(".")) {
    if (!DNS_LABEL_RE.test(lbl)) return false;
  }
  return true;
}

function normalizeHostPort(hostPort: string, proto: string): string {
  const lower = hostPort.trim().toLowerCase();
  if (proto === "wss:" && lower.endsWith(":443")) return lower.slice(0, -4);
  if (proto === "ws:" && lower.endsWith(":80")) return lower.slice(0, -3);
  return lower;
}

export function validateRelayUrl(rawUrl: string, options: RelayValidationOptions = {}): string {
  const { isMinor = true, originHost = "", expectedProtocol = "wss:" } = options;
  if (typeof rawUrl !== "string") {
    throw new Error("Relay URL must be a string");
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 256) {
    throw new Error("Relay URL length invalid");
  }
  const schemeEnd = trimmed.indexOf("://");
  if (schemeEnd === -1) {
    throw new Error("Invalid relay URL format");
  }
  const afterScheme = trimmed.slice(schemeEnd + 3);
  const authEnd = afterScheme.search(/[/?#\\]/);
  const authority = authEnd === -1 ? afterScheme : afterScheme.slice(0, authEnd);
  if (authority.includes("@")) {
    throw new Error("Relay URL must not contain embedded credentials");
  }
  // Check raw authority host before URL() strips trailing dots on IPv4 literals.
  const rawHostOnly = authority.startsWith("[")
    ? authority.slice(0, authority.indexOf("]") + 1)
    : authority.split(":")[0];
  if (rawHostOnly.endsWith(".")) {
    throw new Error("Relay URL hostname must not end with a trailing dot");
  }

  let parsed: URL;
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

  const normalizedOrigin = originHost ? normalizeHostPort(originHost, expectedProtocol) : "";
  const normalizedTarget = normalizeHostPort(parsed.host, proto);
  const isSameOriginHost = Boolean(normalizedOrigin && normalizedTarget === normalizedOrigin);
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
    throw new Error("External backup relays are locked until 18+ age verification (under-18 lock)");
  } else if (proto === "ws:" && isDevLoopback && expectedProtocol === "ws:" && !originHost) {
    // Allow explicit local dev ws:// only when expectedProtocol is ws: and no differing originHost is set.
  } else if (proto === "wss:") {
    if (!isPublicDnsHostname(host)) {
      throw new Error("External backup relay must use a valid public DNS hostname");
    }
  } else {
    throw new Error("Relay URL must use wss:// (ws:// is allowed only for localhost)");
  }

  const withoutHash = parsed.toString().split("#")[0];
  return withoutHash.replace(/\/$/, "");
}
