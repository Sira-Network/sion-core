/**
 * Builds March-2026 NIP-5A compliant site manifest events for all three Module 10 web apps:
 * - Root Site (`kind: 15128`, NO `d` tag) for `apps/web-pwa-nsite/public`
 * - Named Site (`kind: 35128`, `["d", "vmn"]`) for `apps/vmn-captive-featurephone-ui/public`
 *
 * Each event includes `["path", "/file.ext", "<sha256>"]` tags and an aggregate
 * `["x", "<aggregate_sha256>", "aggregate"]` tag.
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APPS_DIR = path.resolve(__dirname, "..");

function walkFiles(dir, baseDir = dir) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  let results = [];
  for (const ent of entries) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      results = results.concat(walkFiles(full, baseDir));
    } else if (ent.name !== "nip5a-manifest.json") {
      const rel = "/" + path.relative(baseDir, full).split(path.sep).join("/");
      results.push({ absPath: full, webPath: rel });
    }
  }
  return results.sort((a, b) => a.webPath.localeCompare(b.webPath));
}

export function generateNip5aEventForSite({ publicDir, namedSiteDTag, title, description, servers }) {
  if (namedSiteDTag !== null) {
    if (!/^[a-z0-9-]{1,13}$/.test(namedSiteDTag) || namedSiteDTag.endsWith("-")) {
      throw new Error(`Invalid NIP-5A named site d-tag '${namedSiteDTag}'`);
    }
  }

  const files = walkFiles(publicDir);
  const pathPairs = [];
  let totalBytes = 0;

  for (const f of files) {
    const raw = fs.readFileSync(f.absPath);
    totalBytes += raw.byteLength;
    const hash = crypto.createHash("sha256").update(raw).digest("hex");
    pathPairs.push([f.webPath, hash]);
  }

  const aggHasher = crypto.createHash("sha256");
  for (const [p, h] of pathPairs) {
    aggHasher.update(`${p}:${h}\n`);
  }
  const aggregateHex = aggHasher.digest("hex");

  const tags = [];
  if (namedSiteDTag !== null) {
    tags.push(["d", namedSiteDTag]);
  }
  for (const [webPath, sha] of pathPairs) {
    tags.push(["path", webPath, sha]);
  }
  tags.push(["x", aggregateHex, "aggregate"]);
  tags.push(["title", title]);
  tags.push(["description", description]);
  for (const srv of servers) {
    tags.push(["server", srv]);
  }

  return {
    totalBytes,
    unsignedEvent: {
      kind: namedSiteDTag === null ? 15128 : 35128,
      created_at: 1766041200,
      tags,
      content: "",
    },
  };
}

const TARGETS = [
  {
    folder: "web-pwa-nsite",
    namedSiteDTag: null,
    title: "Nostr Civic Ward Accountability PWA",
    description: "Unbannable NIP-5A static civic accountability web app.",
  },
  {
    folder: "vmn-captive-featurephone-ui",
    namedSiteDTag: "vmn",
    title: "Village Mesh Node Feature-Phone Captive Portal",
    description: "Sub-30KB keypad & D-Pad civic portal for JioBharat and KaiOS.",
  },
];

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  for (const t of TARGETS) {
    const pubDir = path.join(APPS_DIR, t.folder, "public");
    const built = generateNip5aEventForSite({
      publicDir: pubDir,
      namedSiteDTag: t.namedSiteDTag,
      title: t.title,
      description: t.description,
      servers: ["https://blossom.civic-swarm.example", "https://nostr.download"],
    });
    fs.writeFileSync(
      path.join(pubDir, "nip5a-manifest.json"),
      JSON.stringify(built, null, 2) + "\n"
    );
    console.log(`${t.folder}: kind=${built.unsignedEvent.kind}, bytes=${built.totalBytes}`);
  }
}
