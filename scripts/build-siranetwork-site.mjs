#!/usr/bin/env node
/**
 * Zero-dependency static content builder for siranetwork.org (Pages CMS compatible).
 * Reads:
 *   - apps/siranetwork-site/content/site.json
 *   - apps/siranetwork-site/content/posts/*.md (YAML frontmatter + Markdown body)
 * Writes:
 *   - apps/siranetwork-site/public/content.json
 *   - apps/siranetwork-site/public/sitemap.xml
 *   - apps/siranetwork-site/public/feed.xml
 *   - apps/siranetwork-site/public/robots.txt
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const SITE_DIR = path.join(ROOT, "apps/siranetwork-site");
const CONTENT_DIR = path.join(SITE_DIR, "content");
const POSTS_DIR = path.join(CONTENT_DIR, "posts");
const PUB_DIR = path.join(SITE_DIR, "public");
const BASE_URL = "https://siranetwork.org";

const MAX_POSTS = 200;
const MAX_FILE_BYTES = 128 * 1024;
const ALLOWED_TAGS = new Set(["Release", "Privacy", "Community"]);

function escXml(raw) {
  return String(raw ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function parseFrontmatter(raw) {
  const normalized = raw.replace(/\r\n/g, "\n");
  if (!normalized.startsWith("---\n")) return { meta: {}, body: normalized.trim() };
  const end = normalized.indexOf("\n---\n", 4);
  if (end === -1) return { meta: {}, body: normalized.trim() };
  const header = normalized.slice(4, end);
  const body = normalized.slice(end + 5).trim();
  const meta = {};
  for (const line of header.split("\n")) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    let val = line.slice(idx + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    meta[key] = val.replace(/\\"/g, '"');
  }
  return { meta, body };
}

function build() {
  fs.mkdirSync(PUB_DIR, { recursive: true });
  const sitePath = path.join(CONTENT_DIR, "site.json");
  const siteStat = fs.lstatSync(sitePath);
  if (!siteStat.isFile() || siteStat.size > 64 * 1024) {
    throw new Error("site.json must be a regular file <= 64 KiB");
  }
  const siteRaw = fs.readFileSync(sitePath, "utf8");
  const site = JSON.parse(siteRaw);
  const stats = Array.isArray(site.stats) ? site.stats.slice(0, 6) : [];

  const files = fs.existsSync(POSTS_DIR)
    ? fs.readdirSync(POSTS_DIR).filter((f) => /^[a-zA-Z0-9._-]+\.md$/.test(f)).sort().reverse().slice(0, MAX_POSTS)
    : [];

  const posts = [];
  for (const file of files) {
    const full = path.join(POSTS_DIR, file);
    const st = fs.lstatSync(full);
    if (!st.isFile() || st.size > MAX_FILE_BYTES) continue;
    const { meta, body } = parseFrontmatter(fs.readFileSync(full, "utf8"));
    const title = String(meta.title || "").trim().slice(0, 140);
    const summary = String(meta.summary || "").trim().slice(0, 320);
    const date = /^\d{4}-\d{2}-\d{2}$/.test(String(meta.date || "")) ? String(meta.date) : "2027-01-01";
    const tag = ALLOWED_TAGS.has(meta.tag) ? meta.tag : "Community";
    const slug = file.replace(/\.md$/, "");
    if (!title) continue;
    posts.push({ slug, title, tag, date, summary, body: body.slice(0, 16000) });
  }
  posts.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : a.slug.localeCompare(b.slug)));

  const contentPayload = {
    generatedAt: new Date().toISOString().slice(0, 10),
    site: {
      heroHeadline: String(site.heroHeadline || "").slice(0, 180),
      heroSub: String(site.heroSub || "").slice(0, 360),
      aboutTitle: String(site.aboutTitle || "").slice(0, 140),
      aboutBody: String(site.aboutBody || "").slice(0, 1200),
      ...(site.archTitle ? { archTitle: String(site.archTitle).slice(0, 140) } : {}),
      ...(site.installTitle ? { installTitle: String(site.installTitle).slice(0, 140) } : {}),
      ...(site.installSub ? { installSub: String(site.installSub).slice(0, 300) } : {}),
      stats: stats.map((s) => ({ label: String(s.label || "").slice(0, 40), value: String(s.value || "").slice(0, 32) })),
    },
    posts,
  };

  fs.writeFileSync(path.join(PUB_DIR, "content.json"), JSON.stringify(contentPayload, null, 2) + "\n");

  const sitemapUrls = [
    `${BASE_URL}/`,
    `${BASE_URL}/feed.xml`,
  ];
  const sitemapXml =
    `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
    sitemapUrls.map((u) => `  <url><loc>${escXml(u)}</loc></url>`).join("\n") +
    `\n</urlset>\n`;
  fs.writeFileSync(path.join(PUB_DIR, "sitemap.xml"), sitemapXml);

  const feedXml =
    `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<rss version="2.0"><channel>\n` +
    `  <title>Sira Network — SiON Core Updates</title>\n` +
    `  <link>${escXml(BASE_URL)}</link>\n` +
    `  <description>Open-core releases, privacy notes, and community updates.</description>\n` +
    posts
      .map((p) => {
        const ms = Date.parse(p.date + "T00:00:00Z");
        const pubDate = Number.isFinite(ms) ? new Date(ms).toUTCString() : new Date(0).toUTCString();
        return `  <item><title>${escXml(p.title)}</title><link>${escXml(BASE_URL)}/#post-${escXml(p.slug)}</link><guid isPermaLink="false">${escXml(p.slug)}</guid><pubDate>${escXml(pubDate)}</pubDate><description>${escXml(p.summary)}</description></item>`;
      })
      .join("\n") +
    `\n</channel></rss>\n`;
  fs.writeFileSync(path.join(PUB_DIR, "feed.xml"), feedXml);

  fs.writeFileSync(
    path.join(PUB_DIR, "robots.txt"),
    `User-agent: *\nAllow: /\nSitemap: ${BASE_URL}/sitemap.xml\n`
  );

  console.log(`Built siranetwork.org content.json (${posts.length} posts), sitemap.xml, feed.xml, robots.txt`);
}

build();
