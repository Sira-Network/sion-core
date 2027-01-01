/**
 * Shared Nostr deep-link, safe HTTPS linkifier, and NIP-92 `imeta`/Blossom media parser
 * maintaining strict 1:1 parity with `apps/web-pwa-nsite/public/{nostr_crypto,app}.js`.
 */

export const NOSTR_EVENT_ID_RE = /^[0-9a-f]{64}$/;
export const BLOSSOM_HEX64_RE = /^[0-9a-f]{64}$/;
const BLOSSOM_PATH_RE = /^\/api\/cdn\/blossom\/([0-9a-f]{64})$/;
const HLS_PATH_RE = /^\/api\/cdn\/hls\/([A-Za-z0-9_-]{1,80})\/master\.m3u8$/;
const DIM_RE = /^(\d{1,5})x(\d{1,5})$/;

export const MAX_IMETA_ATTACHMENTS = 4;
export const MAX_IMETA_BYTES = 64 * 1024 * 1024;
export const MAX_IMETA_THUMB_CHARS = 4096;

export const SAFE_BLOSSOM_MIMES = new Set<string>([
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

export type MediaKind = "image" | "audio" | "video" | "pdf";

export interface ParsedMediaAttachment {
  kind: MediaKind;
  url: string;
  mimeType: string;
  sha256: string;
  width: number | null;
  height: number | null;
  sizeBytes: number | null;
  filename: string;
  alt: string;
  thumbDataUrl: string | null;
  hlsUrl: string | null;
}

export function isValidNostrEventId(id: unknown): id is string {
  return typeof id === "string" && NOSTR_EVENT_ID_RE.test(id);
}

export function sanitizeMediaDataUrl(url: unknown, kind: "image" | "audio" | "any" = "any"): string | null {
  if (typeof url !== "string" || url.length > 56000) return null;
  const imgRe = /^data:image\/(webp|jpeg|png);base64,[A-Za-z0-9+/=]+$/;
  const audRe = /^data:audio\/(webm|ogg|mp4|mpeg|wav)(;codecs=[a-zA-Z0-9._-]+)?;base64,[A-Za-z0-9+/=]+$/;
  if (kind === "image") return imgRe.test(url) ? url : null;
  if (kind === "audio") return audRe.test(url) ? url : null;
  return imgRe.test(url) || audRe.test(url) ? url : null;
}

export function sanitizeAttachmentFilename(raw: unknown, fallback = "attachment"): string {
  const s = String(raw ?? "")
    .replace(/[\u0000-\u001f\u007f/\\]+/g, "")
    .replace(/[^A-Za-z0-9._ -]+/g, "_")
    .trim()
    .slice(0, 80);
  if (!s || s === "." || s === "..") return fallback;
  return s;
}

export function formatAttachmentBytes(bytes: number | null | undefined): string {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return "";
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  if (n >= 1024) return `${Math.round(n / 1024)} KB`;
  return `${Math.round(n)} B`;
}

export function isSafeSameOriginBlossomUrl(
  rawUrl: unknown,
  expectedOrigin = "",
): { url: string; sha256: string; isHls: boolean } | null {
  if (typeof rawUrl !== "string" || !rawUrl || /[\u0000-\u001f\u007f\s?#\\]/.test(rawUrl)) {
    return null;
  }
  let pathname = rawUrl;
  if (rawUrl.startsWith("https://")) {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return null;
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) return null;
    if (!expectedOrigin) return null;
    let expOrigin: string;
    try {
      expOrigin = new URL(expectedOrigin).origin;
    } catch {
      return null;
    }
    if (parsed.origin !== expOrigin) return null;
    pathname = parsed.pathname;
  } else if (!rawUrl.startsWith("/")) {
    return null;
  }
  if (pathname.includes("..")) return null;
  const bMatch = pathname.match(BLOSSOM_PATH_RE);
  if (bMatch) return { url: pathname, sha256: bMatch[1], isHls: false };
  const hMatch = pathname.match(HLS_PATH_RE);
  if (hMatch) return { url: pathname, sha256: "", isHls: true };
  return null;
}

function classifyMediaKind(mimeType: string, isHls: boolean): MediaKind | null {
  if (isHls) {
    return mimeType === "application/vnd.apple.mpegurl" || mimeType.startsWith("video/") ? "video" : null;
  }
  if (mimeType === "application/vnd.apple.mpegurl" || mimeType.startsWith("video/")) return "video";
  if (mimeType.startsWith("image/")) return "image";
  if (mimeType.startsWith("audio/")) return "audio";
  if (mimeType === "application/pdf") return "pdf";
  return null;
}

export function parseImetaTags(
  tags: unknown,
  options: { origin?: string } = {},
): ParsedMediaAttachment[] {
  if (!Array.isArray(tags)) return [];
  const origin = options.origin ?? "";
  const results: ParsedMediaAttachment[] = [];
  const seenUrls = new Set<string>();

  for (const tg of tags) {
    if (results.length >= MAX_IMETA_ATTACHMENTS) break;
    if (!Array.isArray(tg) || tg[0] !== "imeta") continue;

    const fields: Record<string, string> = Object.create(null);
    for (let i = 1; i < tg.length; i += 1) {
      const part = String(tg[i] ?? "");
      const sp = part.indexOf(" ");
      if (sp <= 0) continue;
      const k = part.slice(0, sp).trim().toLowerCase();
      const v = part.slice(sp + 1).trim();
      if (k && v && !Object.prototype.hasOwnProperty.call(fields, k)) fields[k] = v;
    }

    const safeUrl = isSafeSameOriginBlossomUrl(fields.url ?? "", origin);
    if (!safeUrl) continue;
    const mime = String(fields.m ?? "").toLowerCase().split(";", 1)[0].trim();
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

    let width: number | null = null;
    let height: number | null = null;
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

    let sizeBytes: number | null = null;
    if (fields.size && /^\d+$/.test(fields.size)) {
      const sz = Number(fields.size);
      if (Number.isSafeInteger(sz) && sz > 0 && sz <= MAX_IMETA_BYTES) {
        sizeBytes = sz;
      }
    }

    let thumbDataUrl: string | null = null;
    if (fields.thumb && fields.thumb.length <= MAX_IMETA_THUMB_CHARS) {
      thumbDataUrl = sanitizeMediaDataUrl(fields.thumb, "image");
    }

    let hlsUrl: string | null = null;
    if (fields.hls) {
      const safeHls = isSafeSameOriginBlossomUrl(fields.hls, origin);
      if (safeHls && safeHls.isHls) hlsUrl = safeHls.url;
    }

    const defaultExt = kind === "pdf" ? "document.pdf" : kind === "video" ? "video.mp4" : kind === "audio" ? "audio.ogg" : "image.webp";
    const filename = sanitizeAttachmentFilename(fields.filename ?? "", defaultExt);
    const alt = String(fields.alt ?? "").replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, 280);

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
      const sha = String(tg[1] ?? "").trim();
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
      });
    }
  }
  return results;
}

export function parsePostDeepLink(
  search = "",
  hash = "",
): { present: boolean; valid: boolean; postId: string | null; source: string | null } {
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

export function extractSafeHttpsSegments(
  text: string,
): Array<{ type: "text"; value: string } | { type: "link"; value: string; href: string }> {
  const raw = String(text || "");
  if (!raw) return [];
  const segments: Array<{ type: "text"; value: string } | { type: "link"; value: string; href: string }> = [];
  const re = /https:\/\/[^\s<>"]+/g;
  let lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw)) !== null) {
    if (m.index > lastIndex) segments.push({ type: "text", value: raw.slice(lastIndex, m.index) });
    const token = m[0];
    const prevChar = m.index > 0 ? raw[m.index - 1] : "";
    const validBoundary = m.index === 0 || /[\s([{"'<]/.test(prevChar);
    let end = token.length;
    while (end > 8) {
      const ch = token[end - 1];
      if (ch === "." || ch === "," || ch === ";" || ch === "!" || ch === "?" || ch === ":") {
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
        if (u.protocol === "https:" && !u.username && !u.password && u.hostname.length > 0) {
          safeHref = u.href;
        }
      }
    } catch {
      safeHref = "";
    }
    if (safeHref) {
      segments.push({ type: "link", value: candidate, href: safeHref });
      if (trailing) segments.push({ type: "text", value: trailing });
    } else {
      segments.push({ type: "text", value: token });
    }
    lastIndex = m.index + token.length;
  }
  if (lastIndex < raw.length) segments.push({ type: "text", value: raw.slice(lastIndex) });
  return segments;
}
