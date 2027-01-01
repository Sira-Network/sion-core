import * as fs from "fs";
import * as path from "path";
import {
  extractSafeHttpsSegments,
  formatAttachmentBytes,
  isSafeSameOriginBlossomUrl,
  isValidNostrEventId,
  parseImetaTags,
  parsePostDeepLink,
  sanitizeAttachmentFilename,
} from "../src/utils/mediaImeta";

const SHA_IMG = "1".repeat(64);
const SHA_AUD = "2".repeat(64);
const SHA_VID = "3".repeat(64);
const SHA_PDF = "4".repeat(64);
const ORIGIN = "https://sionhub.com";

describe("Android / Web 1:1 Blossom imeta & deep-link parity (#112)", () => {
  test("parses all 4 media types with strict same-origin validation", () => {
    const tags = [
      ["imeta", `url /api/cdn/blossom/${SHA_IMG}`, "m image/webp", `x ${SHA_IMG}`, "dim 1200x628", "size 27372", "alt Scorecard"],
      ["imeta", `url https://sionhub.com/api/cdn/blossom/${SHA_AUD}`, "m audio/ogg", `x ${SHA_AUD}`, "size 14200", "filename voice.ogg"],
      ["imeta", `url /api/cdn/blossom/${SHA_VID}`, "m video/mp4", `x ${SHA_VID}`, "dim 1280x720", "size 524288", "hls /api/cdn/hls/clip-01/master.m3u8"],
      ["imeta", `url /api/cdn/blossom/${SHA_PDF}`, "m application/pdf", `x ${SHA_PDF}`, "size 1048576", "filename ../../evil/gazette.pdf"],
    ];
    const parsed = parseImetaTags(tags, { origin: ORIGIN });
    expect(parsed).toHaveLength(4);
    expect(parsed.map((p) => p.kind)).toEqual(["image", "audio", "video", "pdf"]);
    expect(parsed[0]).toMatchObject({ url: `/api/cdn/blossom/${SHA_IMG}`, width: 1200, height: 628, sizeBytes: 27372 });
    expect(parsed[1]).toMatchObject({ url: `/api/cdn/blossom/${SHA_AUD}`, mimeType: "audio/ogg", filename: "voice.ogg" });
    expect(parsed[2]).toMatchObject({ url: `/api/cdn/blossom/${SHA_VID}`, hlsUrl: "/api/cdn/hls/clip-01/master.m3u8" });
    expect(parsed[3]).toMatchObject({ url: `/api/cdn/blossom/${SHA_PDF}`, mimeType: "application/pdf", filename: "....evilgazette.pdf" });
    expect(formatAttachmentBytes(parsed[3].sizeBytes)).toBe("1.0 MB");
  });

  test("rejects SVG, HTML, external origins, SHA mismatch, path traversal, and oversized thumbs", () => {
    const evilTags = [
      ["imeta", `url /api/cdn/blossom/${SHA_IMG}`, "m image/svg+xml", `x ${SHA_IMG}`],
      ["imeta", `url /api/cdn/blossom/${SHA_IMG}`, "m text/html", `x ${SHA_IMG}`],
      ["imeta", `url https://evil.example/api/cdn/blossom/${SHA_IMG}`, "m image/webp", `x ${SHA_IMG}`],
      ["imeta", `url /api/cdn/blossom/${SHA_IMG}`, "m image/webp", `x ${SHA_AUD}`],
      ["imeta", "url /api/cdn/blossom/../secret", "m image/webp"],
      ["imeta", "url javascript:alert(1)", "m image/webp"],
      ["imeta", "url /api/cdn/hls/bad-pdf/master.m3u8", "m application/pdf"],
    ];
    expect(parseImetaTags(evilTags, { origin: ORIGIN })).toEqual([]);
    expect(isSafeSameOriginBlossomUrl(`/blossom/${SHA_IMG}`, ORIGIN)).toBeNull();
    expect(isSafeSameOriginBlossomUrl("/hls/clip-01/master.m3u8", ORIGIN)).toBeNull();
    expect(isSafeSameOriginBlossomUrl("https://evil.example/blossom/" + SHA_IMG, ORIGIN)).toBeNull();
    expect(isSafeSameOriginBlossomUrl("/api/cdn/blossom/" + SHA_IMG + "?x=1", ORIGIN)).toBeNull();

    const hugeThumb = "data:image/webp;base64," + "A".repeat(4200);
    const [withHugeThumb] = parseImetaTags(
      [["imeta", `url /api/cdn/blossom/${SHA_IMG}`, "m image/webp", `x ${SHA_IMG}`, `thumb ${hugeThumb}`]],
      { origin: ORIGIN },
    );
    expect(withHugeThumb.thumbDataUrl).toBeNull();
  });

  test("caps attachments at 4 per post and deduplicates identical URLs", () => {
    const tags = Array.from({ length: 7 }, (_, i) => {
      const s = String(i).repeat(64);
      return ["imeta", `url /api/cdn/blossom/${s}`, "m image/webp", `x ${s}`];
    });
    tags.unshift(tags[0]);
    expect(parseImetaTags(tags, { origin: ORIGIN })).toHaveLength(4);
    const legacyX = parseImetaTags([["x", SHA_IMG], ["x", "bad"], ["x", SHA_IMG], ["x", SHA_AUD]], { origin: ORIGIN });
    expect(legacyX).toHaveLength(2);
    expect(legacyX[0]).toMatchObject({ kind: "image", url: `/api/cdn/blossom/${SHA_IMG}`, sha256: SHA_IMG });
  });

  test("deep-link parser & safe HTTPS linkifier match web PWA rules", () => {
    const id = "44ddd6d597574aeace044780f2e2a62504f16fc7a57f29211a52077afbd883d4";
    expect(isValidNostrEventId(id)).toBe(true);
    expect(isValidNostrEventId(id.toUpperCase())).toBe(false);
    expect(parsePostDeepLink(`?post=${id}&src=bsky`, "")).toEqual({
      present: true,
      valid: true,
      postId: id,
      source: "bsky",
    });
    expect(parsePostDeepLink("?post=<script>alert(1)</script>", "")).toEqual({
      present: true,
      valid: false,
      postId: null,
      source: null,
    });
    expect(extractSafeHttpsSegments("https://evil.example\\@sionhub.com").some((s) => s.type === "link")).toBe(false);
    expect(extractSafeHttpsSegments("javascript:https://sionhub.com/").some((s) => s.type === "link")).toBe(false);
    expect(extractSafeHttpsSegments("See https://sionhub.com/").filter((s) => s.type === "link")).toHaveLength(1);
    expect(sanitizeAttachmentFilename("..\\..\\bad\nname.pdf")).toBe("....badname.pdf");
  });

  test("App.tsx wires all SocialFeedScreen media/deep-link props and resolves HLS on Play", () => {
    const appSrc = fs.readFileSync(path.resolve(__dirname, "../src/App.tsx"), "utf8");
    const screenSrc = fs.readFileSync(path.resolve(__dirname, "../src/screens/SocialFeedScreen.tsx"), "utf8");
    for (const prop of [
      "originUrl=",
      "focusedPostId=",
      "isSignedIn=",
      "onRequireSignIn=",
      "onClearFocus=",
      "onAttachMedia=",
      "onPlayMedia=",
      "onOpenPdfInline=",
      "onDownloadMedia=",
    ]) {
      expect(appSrc).toContain(prop);
    }
    expect(appSrc).toContain("Linking.getInitialURL");
    expect(appSrc).toContain("openVerifiedBlossomUrl(att.hlsUrl || att.url)");
    expect(screenSrc).toContain("hlsSafe ? playUri : null");
  });
});
