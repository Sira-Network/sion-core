const B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_VALID_RE = /^[A-Za-z0-9+/]*={0,2}$/;

function encodeUtf8Bytes(text: string): number[] {
  const bytes: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        const cp = 0x10000 + (((code - 0xd800) << 10) | (next - 0xdc00));
        bytes.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f)
        );
        i++;
      } else {
        bytes.push(0xef, 0xbf, 0xbd);
      }
    } else if (code >= 0xd800 && code <= 0xdfff) {
      bytes.push(0xef, 0xbf, 0xbd);
    } else {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }
  return bytes;
}

/**
 * Strict RFC 3629 UTF-8 decoder emitting U+FFFD per ill-formed byte (no overlongs,
 * no encoded UTF-16 surrogates, no code points > U+10FFFF, never swallows ASCII).
 */
function decodeUtf8Bytes(bytes: number[]): string {
  let out = "";
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
      i++;
      continue;
    }
    if (b0 >= 0xc2 && b0 <= 0xdf) {
      if (i + 1 < bytes.length && (bytes[i + 1] & 0xc0) === 0x80) {
        out += String.fromCharCode(((b0 & 0x1f) << 6) | (bytes[i + 1] & 0x3f));
        i += 2;
      } else {
        out += "\uFFFD";
        i++;
      }
      continue;
    }
    if (b0 >= 0xe0 && b0 <= 0xef) {
      const b1Min = b0 === 0xe0 ? 0xa0 : 0x80;
      const b1Max = b0 === 0xed ? 0x9f : 0xbf;
      if (
        i + 2 < bytes.length &&
        bytes[i + 1] >= b1Min &&
        bytes[i + 1] <= b1Max &&
        (bytes[i + 2] & 0xc0) === 0x80
      ) {
        out += String.fromCharCode(
          ((b0 & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f)
        );
        i += 3;
      } else {
        out += "\uFFFD";
        i++;
        if (i < bytes.length && bytes[i] >= b1Min && bytes[i] <= b1Max) {
          i++;
        }
      }
      continue;
    }
    if (b0 >= 0xf0 && b0 <= 0xf4) {
      const b1Min = b0 === 0xf0 ? 0x90 : 0x80;
      const b1Max = b0 === 0xf4 ? 0x8f : 0xbf;
      if (
        i + 3 < bytes.length &&
        bytes[i + 1] >= b1Min &&
        bytes[i + 1] <= b1Max &&
        (bytes[i + 2] & 0xc0) === 0x80 &&
        (bytes[i + 3] & 0xc0) === 0x80
      ) {
        const cp =
          ((b0 & 0x07) << 18) |
          ((bytes[i + 1] & 0x3f) << 12) |
          ((bytes[i + 2] & 0x3f) << 6) |
          (bytes[i + 3] & 0x3f);
        const adj = cp - 0x10000;
        out += String.fromCharCode(0xd800 + (adj >> 10), 0xdc00 + (adj & 0x3ff));
        i += 4;
      } else {
        out += "\uFFFD";
        i++;
        if (i < bytes.length && bytes[i] >= b1Min && bytes[i] <= b1Max) {
          i++;
          if (i < bytes.length && (bytes[i] & 0xc0) === 0x80) {
            i++;
          }
        }
      }
      continue;
    }
    out += "\uFFFD";
    i++;
  }
  return out;
}

/**
 * Pure-JS RFC 4648 Base64 UTF-8 encoder safe on Hermes, Node, and browsers (no Buffer needed).
 */
export function utf8ToBase64(text: string): string {
  const bytes = encodeUtf8Bytes(text);
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const hasB = i + 1 < bytes.length;
    const hasC = i + 2 < bytes.length;
    const b = hasB ? bytes[i + 1] : 0;
    const c = hasC ? bytes[i + 2] : 0;
    const n = (a << 16) | (b << 8) | c;
    out += B64_CHARS[(n >> 18) & 0x3f];
    out += B64_CHARS[(n >> 12) & 0x3f];
    out += hasB ? B64_CHARS[(n >> 6) & 0x3f] : "=";
    out += hasC ? B64_CHARS[n & 0x3f] : "=";
  }
  return out;
}

/**
 * Strict pure-JS RFC 4648 Base64 UTF-8 decoder safe on Hermes, Node, and browsers (no Buffer needed).
 */
export function base64ToUtf8(b64: string): string {
  const compact = b64.replace(/\s+/g, "");
  if (compact.length === 0) {
    return "";
  }
  if (compact.length % 4 !== 0 || !B64_VALID_RE.test(compact)) {
    throw new Error("Invalid base64 input");
  }
  const bytes: number[] = [];
  for (let i = 0; i < compact.length; i += 4) {
    const c0 = compact[i];
    const c1 = compact[i + 1];
    const c2 = compact[i + 2];
    const c3 = compact[i + 3];
    const v0 = B64_CHARS.indexOf(c0);
    const v1 = B64_CHARS.indexOf(c1);
    const pad2 = c2 === "=";
    const pad3 = c3 === "=";
    if (v0 < 0 || v1 < 0) {
      throw new Error("Invalid base64 input");
    }
    if (pad2 && !pad3) {
      throw new Error("Invalid base64 padding");
    }
    const v2 = pad2 ? 0 : B64_CHARS.indexOf(c2);
    const v3 = pad3 ? 0 : B64_CHARS.indexOf(c3);
    if (v2 < 0 || v3 < 0) {
      throw new Error("Invalid base64 input");
    }
    if (pad2 && (v1 & 0x0f) !== 0) {
      throw new Error("Invalid non-canonical base64 padding bits");
    }
    if (!pad2 && pad3 && (v2 & 0x03) !== 0) {
      throw new Error("Invalid non-canonical base64 padding bits");
    }
    bytes.push((v0 << 2) | (v1 >> 4));
    if (!pad2) {
      bytes.push(((v1 & 0x0f) << 4) | (v2 >> 2));
      if (!pad3) {
        bytes.push(((v2 & 0x03) << 6) | v3);
      }
    }
  }
  return decodeUtf8Bytes(bytes);
}
