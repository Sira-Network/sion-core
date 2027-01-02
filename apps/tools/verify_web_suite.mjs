/**
 * End-to-End Node Verification Suite for Module 10 (`apps/web-pwa-nsite`,
 * `apps/vmn-captive-featurephone-ui`, and optional private portal suites).
 */

import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createRequire } from "node:module";
import { generateNip5aEventForSite } from "./build_nip5a_manifests.mjs";
import {
  IsomorphicWebRuntime,
  buildPostDeepLinkFilters,
  extractSafeHttpsSegments,
  isValidNostrEventId,
  parsePostDeepLink,
} from "../web-pwa-nsite/public/app.js";
import { LANGUAGES, TRANSLATIONS } from "../web-pwa-nsite/public/i18n.js";
import { INDIA_LOCATIONS, buildCustomWardRecord, isValidGeohash7 } from "../web-pwa-nsite/public/locations.js";
import {
  buildGroundIssueContent,
  generateSecretKeyHex,
  getPublicKeyHex,
  sanitizeMediaDataUrl,
  signNip01Event,
  verifyNip01Event,
} from "../web-pwa-nsite/public/nostr_crypto.js";
import {
  OpfsChunkStore,
  RadioBridgeController,
  WakeLockController,
  crc16Ccitt,
  kissDecodeFrame,
  kissEncodeFrame,
  runOnDeviceComputeTask,
  sha256HexAsync,
  validateRelayUrl,
} from "../web-pwa-nsite/public/pwa_hardware.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
if (!globalThis.crypto) {
  globalThis.crypto = webcrypto;
}
const vmnPortal = require("../vmn-captive-featurephone-ui/public/dpad_app.js");

// 1. Verify NIP-5A Root (`kind: 15128`, NO d-tag) & Named (`kind: 35128`, valid d-tag, <150 KB VMN)
const rootBuilt = generateNip5aEventForSite({
  publicDir: path.resolve(__dirname, "../web-pwa-nsite/public"),
  namedSiteDTag: null,
  title: "Civic PWA",
  description: "Root nsite",
  servers: ["https://blossom.civic-swarm.example"],
});
assert.equal(rootBuilt.unsignedEvent.kind, 15128);
assert.equal(rootBuilt.unsignedEvent.tags.some((t) => t[0] === "d"), false, "kind:15128 MUST NOT have d tag");
assert.equal(rootBuilt.unsignedEvent.tags.some((t) => t[0] === "path" && t[1] === "/index.html"), true);

const vmnBuilt = generateNip5aEventForSite({
  publicDir: path.resolve(__dirname, "../vmn-captive-featurephone-ui/public"),
  namedSiteDTag: "vmn",
  title: "VMN Portal",
  description: "Feature-phone captive UI",
  servers: ["https://blossom.civic-swarm.example"],
});
assert.equal(vmnBuilt.unsignedEvent.kind, 35128);
assert.ok(vmnBuilt.totalBytes < 150 * 1024, `VMN captive bundle ${vmnBuilt.totalBytes} B exceeded 150 KB budget!`);

// 2. Verify Feature-Phone 52B summary budget (exact sync with Rust 198B header) & 23 languages
assert.equal(vmnPortal.validateLoRa250Budget("School drain overflow"), true);
assert.equal(vmnPortal.validateLoRa250Budget("X".repeat(52)), true);
assert.equal(vmnPortal.validateLoRa250Budget("X".repeat(53)), false);
assert.equal(vmnPortal.validateLoRa250Budget("X".repeat(61)), false);
assert.equal(Object.keys(vmnPortal.I18N).length, 23, "Feature-phone UI must cover all 22 Scheduled Languages + English");
const sms = vmnPortal.buildStructuredSmsPayload("IN-KA-BLR-W148", "INFRA_SEWAGE_001", "tdr1v9q", "School gate sewage");
assert.equal(sms, "CIVIC2|IN-KA-BLR-W148|INFRA_SEWAGE_001|tdr1v9q|School gate sewage");


// 4. Verify PWA IsomorphicWebRuntime <2s Vote, 9-Cell Dedup, Traveler Cross-Ward, Social Post & Duress Wipe
const rt = new IsomorphicWebRuntime("IN-KA-BLR-W148", "tdr1v9q");
rt.dispatch(JSON.stringify({ op: "provision_vault", primary_pin: "456789", duress_pin: "999000" }));
const r1 = JSON.parse(
  rt.dispatch(
    JSON.stringify({
      op: "submit_photo_report",
      statutory_rule_id: "INFRA_SEWAGE_001",
      title: "School drain",
      summary: "Overflow",
      geohash_7: "tdr1v9q",
      rgb_preview_base64: "PREVIEW_HASH_001",
    })
  )
);
assert.equal(r1.action, "CREATED_CANONICAL_ISSUE");

const rTravel = JSON.parse(
  rt.dispatch(
    JSON.stringify({
      op: "submit_photo_report",
      statutory_rule_id: "INFRA_POTHOLE_002",
      ward_id: "IN-DL-NDL-W104",
      reporter_role: "visitor",
      title: "Karol Bagh road trench",
      summary: "Reported while visiting Delhi",
      geohash_7: "ttnfv2n",
      rgb_preview_base64: "TRAVEL_HASH_002",
    })
  )
);
assert.equal(rTravel.action, "CREATED_CANONICAL_ISSUE");
assert.equal(rt.issues[0].ward_id, "IN-DL-NDL-W104");
assert.equal(rt.issues[0].reporter_role, "visitor");

const socialOut = JSON.parse(
  rt.dispatch(
    JSON.stringify({
      op: "publish_social_post",
      ward_id: "IN-KA-BLR-W148",
      reporter_role: "resident",
      text: "Water supply restored on 12th Main!",
    })
  )
);
assert.equal(socialOut.post.kind, 1);

const r2 = JSON.parse(
  rt.dispatch(
    JSON.stringify({
      op: "submit_photo_report",
      statutory_rule_id: "INFRA_SEWAGE_001",
      title: "Same drain north cell",
      summary: "Overflow",
      geohash_7: "tdr1v9w",
      rgb_preview_base64: "PREVIEW_HASH_001",
    })
  )
);
assert.equal(r2.action, "PROMPT_ONE_TAP_COSIGN");

const rti = JSON.parse(
  rt.dispatch(JSON.stringify({ op: "export_rti_and_syndication", issue_id: r1.created_issue_id }))
);
assert.ok(Buffer.from(rti.pdf_base64, "base64").toString("utf8").startsWith("%PDF-1.4"));

const duress = JSON.parse(rt.dispatch(JSON.stringify({ op: "unlock_vault", pin: "999000" })));
assert.equal(duress.mode, "DECOY_READ_ONLY");
assert.equal(duress.primary_wiped, true);

// 5. Verify Pure-JS BIP-340 Schnorr Sign/Verify + Tamper Rejection + GroundIssueRecord Builder
const sk = generateSecretKeyHex();
const pk = getPublicKeyHex(sk);
const signedSocial = signNip01Event(sk, { kind: 1, tags: [["ward", "IN-KA-BLR-W148"]], content: "Hello neighbors!" });
assert.equal(signedSocial.pubkey, pk);
assert.equal(verifyNip01Event(signedSocial), true);

// Tamper 1 char of content -> MUST fail
assert.equal(verifyNip01Event({ ...signedSocial, content: "Hello neighbors?" }), false);
// Flip 1 hex digit of signature -> MUST fail
const badHex = signedSocial.sig[0] === "a" ? "b" : "a";
assert.equal(verifyNip01Event({ ...signedSocial, sig: badHex + signedSocial.sig.slice(1) }), false);

const groundRec = buildGroundIssueContent({
  issueId: "issue-test-01",
  wardId: "IN-MH-BOM-W098",
  geohash7: "te7u15k",
  ruleId: "INFRA_POTHOLE_002",
  title: "Road cut near Bandra station",
  summary: "Needs cones urgently",
  createdAtUtc: 1766041200,
  mediaSha256Hex: "aa".repeat(32),
  pubkeyHex: pk,
});
assert.equal(groundRec.stage, "REPORTED");
assert.equal(groundRec.geohash_7, "te7u15k");

// 6. Verify XSS Media Allowlist (reject SVG/HTML/JS URIs, allow WebP & WebM)
assert.equal(sanitizeMediaDataUrl("javascript:alert(1)"), null);
assert.equal(sanitizeMediaDataUrl("data:image/svg+xml;base64,PHN2Zz4="), null);
assert.equal(sanitizeMediaDataUrl("data:text/html;base64,PHNjcmlwdD4="), null);
assert.ok(sanitizeMediaDataUrl("data:image/webp;base64,UklGRh4AAABXRUJQVlA4", "image"));
assert.ok(sanitizeMediaDataUrl("data:audio/webm;base64,GkXfo59ChoEBQveBAULygQ==", "audio"));

// 7. Verify All 23 Languages (22 Scheduled + English, RTL, complete keys) & All 36 Indian Regions
assert.equal(LANGUAGES.length, 23, "Must define all 22 Scheduled Languages + English");
const baseKeys = Object.keys(TRANSLATIONS["en-IN"]);
for (const lang of LANGUAGES) {
  assert.ok(TRANSLATIONS[lang.code], `Missing translation dict for ${lang.code}`);
  for (const k of baseKeys) {
    assert.ok(TRANSLATIONS[lang.code][k] && TRANSLATIONS[lang.code][k].length > 0, `Missing key ${k} in ${lang.code}`);
  }
}
for (const rtlCode of ["ur-IN", "ks-IN", "sd-IN"]) {
  assert.equal(LANGUAGES.find((l) => l.code === rtlCode).dir, "rtl");
}

assert.equal(INDIA_LOCATIONS.length, 36, "Must include all 28 States + 8 Union Territories");
for (const st of INDIA_LOCATIONS) {
  for (const city of st.cities) {
    assert.equal(isValidGeohash7(city.defaultGeohash7), true, `Invalid default geohash for ${city.name}`);
    for (const w of city.wards) {
      assert.equal(isValidGeohash7(w.geohash7), true, `Invalid ward geohash for ${w.id}`);
    }
  }
}
const customVillage = buildCustomWardRecord("UP", "Sultanpur", "Station Road");
assert.ok(customVillage.id.startsWith("IN-UP-"));
assert.equal(isValidGeohash7(customVillage.geohash7), true);

// 8. Verify Zero Forbidden Protocol Jargon on Visible Default UI Screens across HTML files & I18N
const FORBIDDEN_JARGON = /\b(merkle|nip-\d+|nip\s+[a-z0-9]+|40\s*kb\s*webp|webp|nostr|cashu|frostr|nut-10|nut-11|strfry|geohash|dhash|kind:\s*\d+)\b/i;
for (const relHtml of [
  "../web-pwa-nsite/public/index.html",
  "../vmn-captive-featurephone-ui/public/index.html",
]) {
  const htmlPath = path.resolve(__dirname, relHtml);
  if (!fs.existsSync(htmlPath)) continue;
  const html = fs.readFileSync(htmlPath, "utf8");
  const visibleOnly = html
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<details\s+class="tech-details">[\s\S]*?<\/details>/g, " ")
    .replace(/<script[\s\S]*?<\/script>/g, " ")
    .replace(/<[^>]+>/g, " ");
  const match = visibleOnly.match(FORBIDDEN_JARGON);
  assert.equal(match, null, `Found forbidden jargon '${match?.[0]}' in visible HTML of ${relHtml}`);
}
for (const lang of LANGUAGES) {
  for (const [k, v] of Object.entries(TRANSLATIONS[lang.code])) {
    const match = String(v).match(FORBIDDEN_JARGON);
    assert.equal(match, null, `Found forbidden jargon '${match?.[0]}' in i18n ${lang.code}.${k}`);
  }
}

// 9. SION Horizon Strict CSP, Social-First Isolation, & Mini-App Regression Checks
{
  const pwaHtmlPath = path.resolve(__dirname, "../web-pwa-nsite/public/index.html");
  const pwaHtml = fs.readFileSync(pwaHtmlPath, "utf8");

  // Strict CSP: zero inline scripts and zero inline on*= event handlers
  const inlineScriptMatches = [...pwaHtml.matchAll(/<script\b([^>]*)>/gi)];
  for (const m of inlineScriptMatches) {
    assert.match(m[1], /\bsrc=/i, "Every <script> tag must use external src= for strict CSP");
  }
  assert.equal(/\son[a-z]+\s*=/i.test(pwaHtml), false, "Inline event handlers (on*=) are forbidden under strict CSP");

  // Strict Mini-App isolation: #view-civic-fix starts hidden and owns #civic-report-form with location pickers
  assert.match(pwaHtml, /<section\b[^>]*id="view-civic-fix"[^>]*\bhidden\b/i, "Civic Fix Mini-App must start hidden by default");
  const socialFormMatch = pwaHtml.match(/<form\b[^>]*id="social-composer-form"[\s\S]*?<\/form>/i);
  assert.ok(socialFormMatch, "#social-composer-form must exist");
  assert.equal(/<select\b/i.test(socialFormMatch[0]), false, "Social composer must stay clean without location/category dropdowns");

  const civicViewMatch = pwaHtml.match(/<section\b[^>]*id="view-civic-fix"[\s\S]*?<\/section>/i);
  assert.ok(civicViewMatch, "#view-civic-fix section must exist");
  for (const reqId of ["civic-report-form", "loc-state", "loc-city", "loc-ward"]) {
    assert.ok(civicViewMatch[0].includes(`id="${reqId}"`), `Civic Fix view must contain #${reqId}`);
  }

  // Clean 5-icon Mobile Bottom Navigation Bar (feed, explore, civic-fix, chat, apps)
  const dockMatch = pwaHtml.match(/<nav\b[^>]*class="horizon-dock"[\s\S]*?<\/nav>/i);
  assert.ok(dockMatch, ".horizon-dock must exist");
  for (const viewName of ["feed", "explore", "civic-fix", "chat", "apps"]) {
    assert.ok(dockMatch[0].includes(`data-view="${viewName}"`), `.horizon-dock must include data-view="${viewName}"`);
  }

  // Service worker & manifest freshness
  const swJs = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/sw.js"), "utf8");
  assert.match(swJs, /const\s+CACHE_NAME\s*=\s*"sion-web-v(1[6-9]|[2-9]\d)"/, "sw.js must bump CACHE_NAME to >= sion-web-v16");
  assert.ok(pwaHtml.includes('id="edge-gallery-card"'), "index.html must include Google AI Edge Gallery card");
  assert.ok(pwaHtml.includes('rel="noopener noreferrer"'), "external links must include rel=noopener noreferrer");
  const hwJs = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/pwa_hardware.js"), "utf8");
  assert.ok(hwJs.includes("export async function detectComputeCapabilityTier"), "pwa_hardware.js must export detectComputeCapabilityTier");
  assert.ok(pwaHtml.includes('id="live-audio-card"'), "index.html must include Live Audio Rooms card");
  assert.ok(pwaHtml.includes('id="lan-cluster-card"'), "index.html must include Home Wi-Fi Helper Cluster card");
  assert.ok(pwaHtml.includes('id="miniapps-card"'), "index.html must include Community Mini-Apps card");
  assert.ok(pwaHtml.includes(">Sponsored<"), "Local Bazaar must render non-removable Sponsored badge");
  assert.ok(pwaHtml.includes('id="bazaar-live-list"'), "Local Bazaar must render live kind:30405 container");
  assert.ok(pwaHtml.includes('id="age-gate-card"'), "index.html must include Age & Safety Check card");
  assert.ok(!pwaHtml.includes('max="2026"'), "age birth year must not hardcode max=2026");
  assert.ok(pwaHtml.includes('id="social-ai-flag"'), "index.html must include AI-generated checkbox");
  const pwaAppSrc = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/app.js"), "utf8");
  assert.ok(pwaAppSrc.includes('surface_id: "horizon_pwa"'), "app.js analytics must send surface_id: horizon_pwa");
  assert.equal(pwaAppSrc.includes('surface_id: "pwa"'), false, "app.js must not send deprecated surface_id: pwa");
  assert.ok(pwaAppSrc.includes('setAttribute("sandbox", "allow-scripts")'), "Mini-App iframe must use sandbox=allow-scripts");
  assert.equal(pwaAppSrc.includes("allow-same-origin"), false, "Mini-App iframe must never include allow-same-origin");
  assert.equal(pwaAppSrc.includes("iframe.srcdoc"), false, "Mini-App iframe must use external src, not CSP-blocked srcdoc inline scripts");
  const maHtml = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/miniapps/ward-water-tracker/index.html"), "utf8");
  assert.match(maHtml, /<script\s+src="app\.js"/i, "Mini-App HTML must load external app.js");
  const duressCallCount = (pwaAppSrc.match(/triggerDuressCleanup\(\);/g) || []).length;
  assert.ok(duressCallCount >= 2, `both duress wipe paths must invoke triggerDuressCleanup() (got ${duressCallCount})`);
  assert.ok(pwaAppSrc.includes('localStorage.removeItem("sion_age_tier_v1")'), "triggerDuressCleanup must clear sion_age_tier_v1");
  assert.ok(swJs.includes("isImmutableAsset") && swJs.includes("wasm"), "sw.js must cache WebAssembly on demand as immutable asset");
  assert.ok(swJs.includes("/pwa_frontier.js"), "sw.js must precache pwa_frontier.js");
  assert.ok(swJs.includes('sion-outbox-sync'), "sw.js must handle sion-outbox-sync background sync");
  assert.ok(swJs.includes('"/api/"'), "sw.js must skip caching /api/ endpoints");


  // My Phone Node & Private Chat mini-apps: hidden by default, reachable from the Apps hub / dock, and every DOM id used by app.js exists.
  assert.match(pwaHtml, /<section\b[^>]*id="view-node"[^>]*\bhidden\b/i, "My Phone Node view must start hidden");
  assert.match(pwaHtml, /<section\b[^>]*id="view-chat"[^>]*\bhidden\b/i, "Private Chat view must start hidden");
  assert.ok(pwaHtml.includes('id="card-app-node"') && pwaHtml.includes('data-view="node"'), "Apps hub must include card for My Phone Node");
  assert.ok(dockMatch[0].includes('data-view="chat"'), ".horizon-dock must include data-view=\"chat\"");
  const appJsSrc = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/app.js"), "utf8");
  const referencedIds = new Set([...appJsSrc.matchAll(/\$\("([a-zA-Z0-9_-]+)"\)/g)].map((m) => m[1]));
  for (const id of referencedIds) {
    assert.ok(pwaHtml.includes(`id="${id}"`), `app.js references #${id} but index.html does not define it`);
  }

  // CSP: WebAssembly allowed, JS eval / inline scripts still forbidden.
  const csp = fs.readFileSync(path.resolve(__dirname, "../../deploy/docker/nginx-security-headers.conf"), "utf8");
  assert.ok(csp.includes("script-src 'self' 'wasm-unsafe-eval';"), "CSP script-src must be 'self' 'wasm-unsafe-eval' only");
  assert.equal(csp.split("script-src")[1].split(";")[0].includes("unsafe-inline"), false, "script-src must not allow unsafe-inline");

  const appJs = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/app.js"), "utf8");
  assert.equal(/\binnerHTML\b/.test(appJs), false, "app.js must never assign innerHTML");
  const frontierJs = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/pwa_frontier.js"), "utf8");
  assert.equal(/\binnerHTML\b/.test(frontierJs), false, "pwa_frontier.js must never assign innerHTML");
  const dpadJs = fs.readFileSync(path.resolve(__dirname, "../vmn-captive-featurephone-ui/public/dpad_app.js"), "utf8");
  assert.equal(/\binnerHTML\b/.test(dpadJs), false, "dpad_app.js must never assign innerHTML");
}

// 10. Real compiled Rust WebAssembly engine (all 13 phone-side crates) executed under Node
{
  const wasmDir = path.resolve(__dirname, "../web-pwa-nsite/public/wasm");
  const jsPath = path.join(wasmDir, "civic_ffi_core.js");
  const wasmPath = path.join(wasmDir, "civic_ffi_core_bg.wasm");
  assert.ok(
    fs.existsSync(jsPath) && fs.existsSync(wasmPath),
    "WASM engine missing: build civic-ffi-core for wasm32-unknown-unknown"
  );
  const wasmBytes = fs.readFileSync(wasmPath);
  assert.ok(wasmBytes.length < 4 * 1024 * 1024, "WASM engine must stay under 4 MB");
  const mod = await import(pathToFileURL(jsPath).href);
  mod.initSync({ module: wasmBytes });
  const call = (client, cmd) => JSON.parse(client.dispatch(JSON.stringify(cmd)));
  const NOW = 1_766_041_200;

  const c1 = new mod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
  const diag = call(c1, { op: "run_self_diagnostics", now_utc: NOW });
  const failing = diag.engines.filter((e) => !e.passed).map((e) => `${e.crate_name}: ${e.detail}`);
  assert.deepEqual(failing, [], "all engines must pass on-device self-test");
  assert.equal(diag.total_engines, 14);
  assert.equal(diag.passed_engines, 14);
  assert.equal(diag.all_passed, true);

  // Endpoint validation fails closed.
  assert.throws(() => call(c1, { op: "configure_endpoints", relay_url: "javascript:alert(1)", mint_url: null }));
  call(c1, { op: "configure_endpoints", relay_url: "wss://relay.example.org/relay", mint_url: null });

  // Vault: provision, persist, duress wipe, restart -> primary PIN permanently dead.
  const t0 = performance.now();
  call(c1, { op: "provision_vault", primary_pin: "492817", duress_pin: "911000" });
  const provisionMs = performance.now() - t0;
  const snap1 = call(c1, { op: "export_vault_snapshot" }).snapshot_json;
  assert.ok(!snap1.includes("492817") && !snap1.includes("911000"), "snapshot must not contain PINs");

  const c2 = new mod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
  call(c2, { op: "import_vault_snapshot", snapshot_json: snap1 });
  const t1 = performance.now();
  const primary = call(c2, { op: "unlock_vault", pin: "492817" });
  const unlockMs = performance.now() - t1;
  assert.equal(primary.mode, "PRIMARY_CITIZEN");
  assert.ok(provisionMs + unlockMs < 3000, `vault KDF too slow: provision ${provisionMs | 0} ms + unlock ${unlockMs | 0} ms`);

  // Engine-signed events must verify with the browser's own BIP-340 verifier (producer/consumer agree).
  const vote = call(c2, { op: "cast_poll_vote", poll_event_id_hex: "aa".repeat(32), option_code: "opt1", now_utc: NOW }).signed_event;
  assert.equal(verifyNip01Event(vote), true, "browser verifier must accept engine-signed events");

  const c3 = new mod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
  call(c3, { op: "import_vault_snapshot", snapshot_json: snap1 });
  const duress = call(c3, { op: "unlock_vault", pin: "911000" });
  assert.equal(duress.mode, "DECOY_READ_ONLY");
  assert.equal(duress.primary_wiped, true);
  const snap2 = call(c3, { op: "export_vault_snapshot" }).snapshot_json;

  const c4 = new mod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
  call(c4, { op: "import_vault_snapshot", snapshot_json: snap2 });
  assert.throws(() => call(c4, { op: "unlock_vault", pin: "492817" }), "primary PIN must be dead after duress wipe");
  assert.throws(() => call(c4, { op: "import_vault_snapshot", snapshot_json: "x".repeat(5 * 1024 * 1024) }));
  // UI contract: the exact JSON shapes that app.js sends must be accepted by the engine.
  const ui = new mod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
  const tick = call(ui, {
    op: "tick_hardware_governor",
    telemetry: {
      sampled_at_utc: NOW,
      battery_pct: 80,
      is_charging: false,
      thermal_celsius_tenths: 300,
      swarm_ram_used_mb: 90,
      storage_used_mb: 100,
      link_type: "OfflineRadioOnly",
      estimated_task_network_bytes: 0,
    },
  });
  assert.equal(tick.active_transport_stage, 4, "offline must fall back to radio stage 4");
  const hot = call(ui, { op: "tick_hardware_governor", telemetry: { sampled_at_utc: NOW + 5, battery_pct: 80, is_charging: false, thermal_celsius_tenths: 400, swarm_ram_used_mb: 90, storage_used_mb: 100, link_type: "WifiUnmetered", estimated_task_network_bytes: 0 } });
  assert.equal(hot.paused_by_governor, true, "hot phone must pause");
  call(ui, { op: "create_whistleblower_room", room_id: "ui-contract", now_utc: NOW });
  const frame = call(ui, { op: "encrypt_marmot_message", room_id: "ui-contract", plaintext_utf8: "hello neighbours" });
  assert.throws(() => call(ui, { op: "decrypt_marmot_message", room_id: "ui-contract", frame }), "replay must be rejected");
  const audit = call(ui, { op: "audit_stage1_cache_censorship", suspect_endpoint_id: "stage1-swarm-cache", suspect_known_event_ids_hex: [], now_utc: NOW });
  assert.equal(audit.censorship_confirmed, false);
  const webp = Buffer.concat([Buffer.from("RIFF"), Buffer.from([12, 0, 0, 0]), Buffer.from("WEBPVP8 "), Buffer.from([4, 0, 0, 0, 0x9d, 0x01, 0x2a, 0x00])]);
  const rgb = Buffer.alloc(36 * 32 * 3);
  for (let y = 0; y < 32; y++) for (let x = 0; x < 36; x++) { const d2 = (x - 18) ** 2 + (y - 16) ** 2; const v = d2 < 81 ? 35 + d2 : 180 + ((x * 5 + y * 9) % 30); const o = (y * 36 + x) * 3; rgb[o] = rgb[o + 1] = rgb[o + 2] = v; }
  const photo = call(ui, { op: "submit_photo_report", statutory_rule_id: "INFRA_SEWAGE_001", title: "t", summary: "s", geohash_7: "tdr1v9q", raw_image_base64: webp.toString("base64"), rgb_width: 36, rgb_height: 32, rgb_preview_base64: rgb.toString("base64"), now_utc: NOW });
  assert.equal(photo.action, "CREATED_CANONICAL_ISSUE");
  const dup = call(ui, { op: "submit_photo_report", statutory_rule_id: "INFRA_SEWAGE_001", title: "t2", summary: "s2", geohash_7: "tdr1v9w", raw_image_base64: webp.toString("base64"), rgb_width: 36, rgb_height: 32, rgb_preview_base64: rgb.toString("base64"), now_utc: NOW + 10 });
  assert.equal(dup.action, "PROMPT_ONE_TAP_COSIGN", "nearby duplicate must be caught");
  const audioBytes = Buffer.from(Array.from({ length: 600 }, (_, i) => ((i * 97) % 251) | 0x80));
  const voice = call(ui, { op: "submit_voice_report", bcp47_lang: "hi-IN", geohash_7: "tdr1v9q", duration_ms: 5000, audio_mime_type: "audio/webm", audio_base64: audioBytes.toString("base64"), transcript_hint: "मुख्य सड़क पर बड़ा गड्ढा है", now_utc: NOW + 20 });
  assert.equal(voice.issue.statutory_rule_id, "INFRA_POTHOLE_002");

  // 2-phone encrypted group chat (Marmot MLS invite -> join -> encrypt -> decrypt -> replay block)
  const phoneA = new mod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
  const phoneB = new mod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
  const kpB = call(phoneB, { op: "create_marmot_key_package", now_utc: NOW });
  call(phoneA, { op: "create_whistleblower_room", room_id: "ward-safe-chat", now_utc: NOW });
  const inv = call(phoneA, { op: "invite_marmot_member", room_id: "ward-safe-chat", key_package_public_json: kpB.key_package_public_json, now_utc: NOW + 1 });
  const joined = call(phoneB, { op: "join_marmot_room_from_welcome", welcome_frame: inv.welcome_frame });
  assert.equal(joined.room_id, "ward-safe-chat");
  assert.equal(joined.member_count, 2);
  const msgAB = call(phoneA, { op: "encrypt_marmot_message", room_id: "ward-safe-chat", plaintext_utf8: "Meet at park gate 7pm" });
  const decB = call(phoneB, { op: "decrypt_marmot_message", room_id: "ward-safe-chat", frame: msgAB });
  assert.equal(decB.plaintext_utf8, "Meet at park gate 7pm");
  assert.throws(() => call(phoneB, { op: "decrypt_marmot_message", room_id: "ward-safe-chat", frame: msgAB }));
  const msgBA = call(phoneB, { op: "encrypt_marmot_message", room_id: "ward-safe-chat", plaintext_utf8: "On my way" });
  const decA = call(phoneA, { op: "decrypt_marmot_message", room_id: "ward-safe-chat", frame: msgBA });
  assert.equal(decA.plaintext_utf8, "On my way");

  // Persistent duplicate-photo history across reload
  const dedupIdx = call(ui, { op: "export_dedup_index" }).index_json;
  const reloaded = new mod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
  assert.equal(call(reloaded, { op: "import_dedup_index", index_json: dedupIdx }).imported_count, 2);
  const dupAfterReload = call(reloaded, { op: "submit_photo_report", statutory_rule_id: "INFRA_SEWAGE_001", title: "t3", summary: "s3", geohash_7: "tdr1v9w", raw_image_base64: webp.toString("base64"), rgb_width: 36, rgb_height: 32, rgb_preview_base64: rgb.toString("base64"), now_utc: NOW + 30 });
  assert.equal(dupAfterReload.action, "PROMPT_ONE_TAP_COSIGN", "duplicate check must survive reload");

  // Strong passphrase + remote Guardian vault leaves ZERO Share #2 in browser snapshot
  const rem = call(reloaded, { op: "provision_vault_remote", primary_pin: "Morning-Park-Chai-2026-Strong!", duress_pin: "Quiet-Grocery-List-2026-Safe!" });
  assert.equal(rem.enroll_sig_hex.length, 128, "enroll_sig_hex must be 64-byte BIP-340 proof-of-possession");
  const share2Hex = Buffer.from(rem.cloud_share.secret_share_bytes).toString("hex");
  const remSnap = call(reloaded, { op: "export_vault_snapshot" }).snapshot_json;
  assert.equal(remSnap.includes(share2Hex), false, "Share #2 must never appear in browser snapshot");
  assert.equal(JSON.parse(remSnap).frostr_cloud_share, null, "frostr_cloud_share must be null");

  // Wave 1 WASM ops: statutory rule IDs, real Chaum-Pedersen DLEQ, NIP-44 v2 + NIP-17 gift wrap, ward CHI, decoy guards
  for (const st of ["KA", "MH", "DL", "TN", "UP", "WB"]) {
    const r = call(ui, { op: "resolve_statutory_rule_id", state_code: st, category: "pothole" });
    assert.ok(r.rule_id && r.rule_id.length >= 6, `resolve_statutory_rule_id failed for ${st}`);
  }
  const dleqProof = call(ui, { op: "generate_residency_dleq_proof", ward_id: "IN-KA-BLR-W148", scope_id: "issue-wave1" });
  assert.equal(dleqProof.ultraplonk_proof_hex.length, 1424, "ResidencyMerkleDleqProof must be 712 bytes (1424 hex chars)");
  assert.notEqual(dleqProof.ultraplonk_proof_hex, "aa".repeat(64));

  const peerA = new mod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
  const peerB = new mod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
  const pkA = call(peerA, { op: "get_protocol_info" }).active_npub_hex;
  const pkB = call(peerB, { op: "get_protocol_info" }).active_npub_hex;
  const ct = call(peerA, { op: "nip44_encrypt", recipient_xonly_pk_hex: pkB, plaintext: "Wave 1 NIP-44 v2 encrypted hello" }).ciphertext_b64;
  const pt = call(peerB, { op: "nip44_decrypt", sender_xonly_pk_hex: pkA, payload_b64: ct }).plaintext;
  assert.equal(pt, "Wave 1 NIP-44 v2 encrypted hello");

  const skA = "11".repeat(32);
  const skB = "22".repeat(32);
  const pubB = getPublicKeyHex(skB);
  const pubA = getPublicKeyHex(skA);
  const wrapped = call(peerA, { op: "nip17_wrap_dm", sender_sk_hex: skA, recipient_xonly_pk_hex: pubB, plaintext: "Secret NIP-17 DM", now_utc: NOW }).gift_wrap;
  assert.equal(wrapped.kind, 1059);
  assert.notEqual(wrapped.pubkey, pubA, "gift wrap must use ephemeral pubkey");
  assert.equal(verifyNip01Event(wrapped), true, "gift wrap signature must verify");
  const unwrapped = call(peerB, { op: "nip17_unwrap_dm", recipient_sk_hex: skB, gift_wrap: wrapped });
  assert.equal(unwrapped.sender_pubkey_hex, pubA);
  assert.equal(unwrapped.content, "Secret NIP-17 DM");

  // DecoyReadOnly mode must fail closed on NIP-44, NIP-17, and DLEQ ops
  assert.throws(() => call(c3, { op: "nip44_encrypt", recipient_xonly_pk_hex: pkB, plaintext: "blocked" }));
  assert.throws(() => call(c3, { op: "nip17_wrap_dm", sender_sk_hex: skA, recipient_xonly_pk_hex: pubB, plaintext: "blocked", now_utc: NOW }));
  assert.throws(() => call(c3, { op: "generate_residency_dleq_proof", ward_id: "IN-KA-BLR-W148", scope_id: "blocked" }));

  const chi = call(ui, { op: "compute_ward_chi", ward_id: "IN-KA-BLR-W148", records: [], population_factor: 1.0, now_utc: NOW });
  assert.ok(chi.scorecard && chi.scorecard.chi && typeof chi.scorecard.chi.chi_score === "number", "compute_ward_chi must return scorecard.chi.chi_score");

  // Wave 2 WASM ops: SIRA consent gate, offline Vault 2 Edge MCP, shard audit, vault manifest
  const defConsent = call(ui, { op: "get_sira_consent" }).config;
  assert.equal(defConsent.public_scraper, false, "public_scraper must default OFF");
  assert.throws(() => call(ui, { op: "sira_call_edge_mcp", tool_name: "get_person", params: {} }));
  const gaz = call(ui, { op: "sira_call_edge_mcp", tool_name: "search_gazette_lite", params: { query: "DPDP" } }).result;
  assert.ok(gaz.count >= 1, "starter offline gazette search must return hits");
  const auditProof = call(ui, { op: "compute_shard_audit_proof", shard_base64: Buffer.from("shard-1").toString("base64"), nonce_hex: "42".repeat(32) }).proof_hex;
  assert.equal(call(ui, { op: "verify_shard_audit_proof", shard_base64: Buffer.from("shard-1").toString("base64"), nonce_hex: "42".repeat(32), claimed_proof_hex: auditProof }).valid, true);
  const v2Manifest = call(ui, { op: "publish_sira_vault_manifest", kind: 33886, vault_id: "v2-test", root_sha256_hex: "ab".repeat(32), shard_count: 35, now_utc: NOW }).signed_event;
  assert.equal(v2Manifest.kind, 33886);
  assert.equal(verifyNip01Event(v2Manifest), true);

  console.log(`WASM engine OK (14/14 engines; vault provision ${provisionMs | 0} ms, unlock ${unlockMs | 0} ms)`);
}

// Wave 7 Self-Attack & Browser-Ceiling Verification (KISS LoRa, OPFS, Relay URLs, Compute Guard, NIP-5A)
assert.equal(rootBuilt.unsignedEvent.tags.some((t) => t[0] === "path" && t[1] === "/pwa_hardware.js"), true, "NIP-5A root manifest must include /pwa_hardware.js");

// Self-Attack #2: KISS LoRa bounds, escaping (0xC0/0xDB), CRC-16-CCITT, bit-flip, truncated escape
assert.equal(crc16Ccitt(Buffer.from("123456789")), 0x29b1, "CRC-16-CCITT must match standard 0x29B1 vector");
const beaconBytes = Buffer.from("CIVIC-IN865-SOLAR-VMN-BEACON");
const specialBytes = Buffer.concat([Buffer.from([0xc0, 0x01, 0xdb, 0x02]), beaconBytes, Buffer.from([0xdb, 0xc0])]);
const framedSpecial = kissEncodeFrame(specialBytes);
assert.equal(framedSpecial[0], 0xc0);
assert.equal(framedSpecial[1], 0x00);
assert.equal(framedSpecial[framedSpecial.length - 1], 0xc0);
assert.deepEqual(Buffer.from(kissDecodeFrame(framedSpecial)), specialBytes);
assert.throws(() => kissEncodeFrame(new Uint8Array(251)), /out of bounds/, "251 B LoRa payload must reject");
assert.throws(() => kissEncodeFrame(new Uint8Array(0)), /out of bounds/, "empty LoRa payload must reject");
const flipped = new Uint8Array(framedSpecial);
flipped[Math.floor(flipped.length / 2)] ^= 0x01;
assert.throws(() => kissDecodeFrame(flipped), /CRC-16|escape|header/, "1-bit flip must fail KISS decode");
assert.throws(() => kissDecodeFrame(new Uint8Array([0xc0, 0x00, 0x01, 0x02, 0xdb, 0xc0])), /Truncated/, "truncated 0xDB escape must fail");

// Self-Attack #1: OPFS traversal, SHA-256 mismatch on put, tamper detection & eviction on get, LRU cap
const chunkStore = new OpfsChunkStore({ maxChunks: 2 });
const chunkA = Buffer.from("public-gazette-chunk-A");
const shaA = await sha256HexAsync(chunkA);
await assert.rejects(() => chunkStore.put("../evil", chunkA), /SHA-256/);
await assert.rejects(() => chunkStore.put(shaA, Buffer.from("wrong-bytes")), /mismatch/);
await chunkStore.put(shaA, chunkA);
assert.deepEqual(Buffer.from(await chunkStore.get(shaA)), chunkA);
chunkStore.memory.get(shaA)[0] ^= 0xff; // simulate on-disk tampering
await assert.rejects(() => chunkStore.get(shaA), /integrity failure/);
assert.equal(await chunkStore.get(shaA), null, "tampered chunk must be evicted");
const c1 = Buffer.from("c1"); const c2 = Buffer.from("c2"); const c3 = Buffer.from("c3");
await chunkStore.put(await sha256HexAsync(c1), c1);
await chunkStore.put(await sha256HexAsync(c2), c2);
await chunkStore.put(await sha256HexAsync(c3), c3);
assert.equal(chunkStore.stats().chunks, 2, "OPFS LRU must evict oldest entry above maxChunks");
assert.equal(await chunkStore.get(await sha256HexAsync(c1)), null, "oldest chunk must be evicted");
await chunkStore.wipeAll();
assert.equal(chunkStore.stats().chunks, 0, "wipeAll must clear all chunks");

// Self-Attack #3: Relay URL SSRF / downgrade / credentials / minor lock (fail-closed defaults)
assert.throws(() => validateRelayUrl("wss://relay.example.org/"), /18\+|locked|verified/, "omitted isMinor must fail closed");
assert.equal(validateRelayUrl("wss://relay.example.org/", { isMinor: false }), "wss://relay.example.org");
assert.equal(validateRelayUrl("ws://127.0.0.1:7777", { isMinor: false, expectedProtocol: "ws:" }), "ws://127.0.0.1:7777");
assert.throws(() => validateRelayUrl("javascript:alert(1)", { isMinor: false }));
assert.throws(() => validateRelayUrl("http://x.test", { isMinor: false }));
assert.throws(() => validateRelayUrl("ws://evil.test/relay", { isMinor: false }));
assert.throws(() => validateRelayUrl("wss://user:pass@relay.test", { isMinor: false }));
assert.throws(() => validateRelayUrl("wss://:@relay.test", { isMinor: false }), /credentials/);
assert.throws(() => validateRelayUrl("wss://relay.example.", { isMinor: false }), /trailing dot/);
assert.throws(() => validateRelayUrl("wss://169.254.169.254/relay", { isMinor: false }), /public DNS/);
assert.throws(() => validateRelayUrl("wss://10.0.0.1/relay", { isMinor: false }), /public DNS/);
assert.throws(() => validateRelayUrl("wss://1.1.1.1/relay", { isMinor: false }), /public DNS/);
assert.throws(() => validateRelayUrl("wss://[::ffff:127.0.0.1]/relay", { isMinor: false }), /public DNS/);
assert.throws(() => validateRelayUrl("wss://[::ffff:169.254.169.254]/relay", { isMinor: false }), /public DNS/);
assert.throws(() => validateRelayUrl("wss://[::ffff:10.0.0.1]/relay", { isMinor: false }), /public DNS/);
assert.throws(() => validateRelayUrl("wss://[fe90::1]/relay", { isMinor: false }), /public DNS/);
assert.throws(() => validateRelayUrl("wss://relay.local/relay", { isMinor: false }), /public DNS/);
assert.throws(() => validateRelayUrl("ws://127.0.0.1:8080/relay", { isMinor: true, originHost: "127.0.0.1:8080", expectedProtocol: "wss:" }), /scheme/);
assert.throws(() => validateRelayUrl("wss://127.0.0.1:8080/not-relay?x=1", { isMinor: true, originHost: "127.0.0.1:8080", expectedProtocol: "wss:" }), /Only the origin/);
assert.throws(() => validateRelayUrl("wss://relay.example", { isMinor: true, originHost: "203.0.113.10:8443", expectedProtocol: "wss:" }));
assert.equal(validateRelayUrl("wss://203.0.113.10:8443/relay", { isMinor: true, originHost: "203.0.113.10:8443", expectedProtocol: "wss:" }), "wss://203.0.113.10:8443/relay");

// R373 Round 2 Regression: OpfsChunkStore reload hydration + wipeAll() clears persisted entries
{
  const fakeDisk = new Map();
  const makeMockDir = () => ({
    async getFileHandle(name, { create } = {}) {
      if (!fakeDisk.has(name)) {
        if (!create) throw new Error("NotFound");
        fakeDisk.set(name, new Uint8Array());
      }
      return {
        async createWritable() {
          let buf = new Uint8Array();
          return {
            async write(d) { buf = new Uint8Array(d); },
            async close() { fakeDisk.set(name, buf); },
            async abort() {},
          };
        },
        async getFile() {
          const data = fakeDisk.get(name);
          return { size: data.byteLength, async arrayBuffer() { return data.slice().buffer; } };
        },
      };
    },
    async removeEntry(name) { fakeDisk.delete(name); },
    async *entries() {
      for (const [k, v] of fakeDisk.entries()) {
        yield [k, { async getFile() { return { size: v.byteLength }; } }];
      }
    },
    async *keys() { for (const k of fakeDisk.keys()) yield k; },
  });
  const s1 = new OpfsChunkStore({ rootDir: makeMockDir(), maxChunks: 2 });
  const payload = Buffer.from("persist-across-reload");
  const pSha = await sha256HexAsync(payload);
  await s1.put(pSha, payload);
  assert.equal(fakeDisk.size, 1);
  const s2 = new OpfsChunkStore({ rootDir: makeMockDir(), maxChunks: 2 });
  await s2.wipeAll();
  assert.equal(fakeDisk.size, 0, "wipeAll after reload must delete persisted OPFS entries");
}

// Self-Attack #4: On-device compute privacy, strict booleans, toJSON TOCTOU, decoy & size bounds
await assert.rejects(() => runOnDeviceComputeTask({ classification: "PrivateUserData", items: ["x"], consentEnabled: true, decoyMode: false }));
await assert.rejects(() => runOnDeviceComputeTask({ classification: "PublicPublishedVerified", items: ["x"], consentEnabled: true, decoyMode: true }));
await assert.rejects(() => runOnDeviceComputeTask({ classification: "PublicPublishedVerified", items: ["x"], consentEnabled: true })); // omitted decoyMode
await assert.rejects(() => runOnDeviceComputeTask({ classification: "PublicPublishedVerified", items: ["x"], consentEnabled: "false", decoyMode: false })); // string truthy
await assert.rejects(() => runOnDeviceComputeTask({ classification: "PublicPublishedVerified", items: ["x"], consentEnabled: false, decoyMode: false }));
await assert.rejects(() => runOnDeviceComputeTask({ classification: "PublicPublishedVerified", items: ["A".repeat(70000)], consentEnabled: true, decoyMode: false }));
let toJsonCalls = 0;
const toctouItem = { toJSON() { toJsonCalls += 1; return toJsonCalls === 1 ? "ok" : "X".repeat(100_000); } };
await runOnDeviceComputeTask({ classification: "PublicPublishedVerified", items: [toctouItem], consentEnabled: true, decoyMode: false });
assert.equal(toJsonCalls, 1, "items must be serialized exactly once to prevent toJSON TOCTOU");
const computeOut = await runOnDeviceComputeTask({
  classification: "PublicPublishedVerified",
  items: ["DPDP summary", "RTI guide"],
  consentEnabled: true,
  decoyMode: false,
});
assert.equal(computeOut.processedCount, 2);
assert.match(computeOut.digestHex, /^[0-9a-f]{64}$/);

// R373 Round 2 Regression: RadioBridgeController overflow discard & listener error isolation
{
  const rb = new RadioBridgeController();
  let got = 0;
  rb.onFrame(() => { got += 1; });
  const tail = kissEncodeFrame(Buffer.from("HI"));
  rb._emitBytes(new Uint8Array([...new Array(521).fill(0x41), ...tail.slice(1)]));
  assert.equal(got, 0, "overflow tail without leading FEND must be discarded");
  rb._emitBytes(tail);
  assert.equal(got, 1, "next valid framed packet after FEND must decode");

  let secondCalled = false;
  const rb2 = new RadioBridgeController();
  rb2.onFrame(() => { throw new Error("boom"); });
  rb2.onFrame(() => { secondCalled = true; });
  rb2._emitBytes(tail);
  assert.equal(secondCalled, true, "throwing listener must not suppress subsequent listeners");
}

// R373 Round 2 Regression: WakeLockController disable() race releases pending sentinel
{
  const origNav = globalThis.navigator;
  let released = false;
  let resolveReq;
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      wakeLock: {
        request: () => new Promise((res) => { resolveReq = res; }),
      },
    },
  });
  try {
    const wl = new WakeLockController();
    const p = wl.enable();
    await wl.disable();
    resolveReq({ released: false, addEventListener() {}, async release() { released = true; } });
    await p;
    assert.equal(released, true, "pending sentinel resolved after disable() must be released");
    assert.equal(wl.sentinel, null);
  } finally {
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: origNav });
  }
}
console.log(`Wave 7 browser-ceiling OK (KISS/CRC-16, OPFS tamper+reload+LRU, Relay URLs, Compute guard, Radio overflow, WakeLock race via ${computeOut.backend})`);

// Verify sw.js bumped to sion-web-v16 and caches pwa_hardware.js & horizon_spec.js, plus zero unsafe DOM sinks
const swSrc = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/sw.js"), "utf8");
assert.ok(/const\s+CACHE_NAME\s*=\s*"sion-web-v(1[6-9]|[2-9]\d)"/.test(swSrc) && swSrc.includes('"/pwa_hardware.js"') && swSrc.includes('"/horizon_spec.js"') && swSrc.includes('periodicsync'), "sw.js must be >= v16 with pwa_hardware.js, horizon_spec.js & periodicsync");
const unsafeDomRe = /(\.innerHTML|\bouterHTML\b|insertAdjacentHTML|document\.write)/;
const appSrc = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/app.js"), "utf8");
assert.equal(unsafeDomRe.test(appSrc), false, "app.js must never use unsafe DOM sinks");
const horizonSpecSrc = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/horizon_spec.js"), "utf8");
assert.equal(unsafeDomRe.test(horizonSpecSrc), false, "horizon_spec.js must never use unsafe DOM sinks");

// Verify shared/ui-spec/ parity with generated horizon_spec.js
const horizonSpec = await import("../web-pwa-nsite/public/horizon_spec.js");
const specTokens = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../shared/ui-spec/tokens.json"), "utf8"));
const specModules = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../shared/ui-spec/modules.json"), "utf8")).modules;
const specScreens = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../shared/ui-spec/screens.json"), "utf8")).screens;
assert.deepEqual(horizonSpec.HORIZON_TOKENS, specTokens, "horizon_spec.js tokens drifted from shared/ui-spec/tokens.json");
assert.deepEqual(horizonSpec.HORIZON_MODULES, specModules, "horizon_spec.js modules drifted from shared/ui-spec/modules.json");
assert.deepEqual(horizonSpec.HORIZON_SCREENS, specScreens, "horizon_spec.js screens drifted from shared/ui-spec/screens.json");
assert.ok(horizonSpec.HORIZON_MODULES.some((m) => m.id === "social_feed" && m.required === true));
assert.ok(horizonSpec.HORIZON_MODULES.some((m) => m.id === "background_relay" && m.requiresMicroRelay === true && m.defaultEnabled === false));

// Wave 21 (#87 + #83) + Wave A (v35): Undo Repost, 7 Civic Reactions (incl. Disagree & Dissent) across all 23 languages, and 16 kbps Opus
const requiredReactionKeys = ["undoRepostBtn", "reactSupport", "reactHelpful", "reactUrgent", "reactImpact", "reactDisagree", "reactDissent"];
for (const lang of LANGUAGES) {
  for (const key of requiredReactionKeys) {
    assert.ok(
      typeof TRANSLATIONS[lang.code]?.[key] === "string" && TRANSLATIONS[lang.code][key].trim().length > 0,
      `Missing i18n key ${lang.code}.${key}`
    );
  }
}
assert.ok(appSrc.includes("CIVIC_REACTIONS") && appSrc.includes("parseCivicReactionFromEvent"), "app.js missing 7 civic reactions allowlist");
assert.ok(appSrc.includes("undoRepostBtn") && appSrc.includes("repostEventIds"), "app.js missing Undo Repost");
assert.ok(appSrc.includes("audioBitsPerSecond: 16000") && appSrc.includes("audio/ogg;codecs=opus"), "app.js missing 16 kbps Opus capture");
assert.ok(appSrc.includes('"disagree"') && appSrc.includes('"dissent"') && appSrc.includes("openReactionPopover"), "app.js must retain dissent reactions inside expandable popover");

// Wave 22 (#77 + #78 + #80): Earnings Advisor, Pricing Epoch, Egress Offload & 8 Anti-Sybil Switches
const pwaHtmlSrc = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/index.html"), "utf8");
assert.ok(pwaHtmlSrc.includes("earnings-advisor-card") && appSrc.includes("capped_4g") && appSrc.includes("wireEarningsAdvisor"), "PWA missing Earnings Advisor & Capped-4G guard");

// Wave 27 (#96): OpfsFeedIndex 2,000-post offline search benchmark & duress wipe
{
  const { OpfsFeedIndex } = await import("../web-pwa-nsite/public/pwa_hardware.js");
  const idx = new OpfsFeedIndex({ maxPosts: 5000, flushBatchSize: 64, flushIntervalMs: 30000 });
  const rawList = [];
  for (let i = 0; i < 2000; i++) {
    const special = i % 100 === 42;
    const rec = {
      id: `ev-${String(i).padStart(4, "0")}`,
      createdAt: 1800000000 + i,
      text: special ? `Transformer outage reported near ward ${i}` : `Routine streetlight note ${i}`,
      tags: special ? "IN-KA-BLR-W042 civic" : "IN-MH-MUM-W011 civic",
    };
    idx.upsert(rec);
    rawList.push(rec);
  }
  const tIdx0 = performance.now();
  const idxHits = idx.search("transformer IN-KA-BLR-W042", 50);
  const idxMs = performance.now() - tIdx0;
  const tLin0 = performance.now();
  const linHits = rawList.filter((r) => `${r.text} ${r.tags}`.toLowerCase().includes("transformer") && `${r.text} ${r.tags}`.toLowerCase().includes("in-ka-blr-w042"));
  const linMs = performance.now() - tLin0;
  assert.equal(idxHits.length, 20);
  assert.equal(linHits.length, 20);
  assert.ok(idxMs < 15, `OpfsFeedIndex search too slow: ${idxMs.toFixed(2)} ms`);
  console.log(`BENCH_PWA_OPFS_INDEX_2000: indexed=${idxMs.toFixed(3)}ms linear=${linMs.toFixed(3)}ms hits=${idxHits.length}`);
  // R373 Round 1 regressions: NaN bounds, Devanagari UTF-8 quota, Indic tokenization, 4096-char tags
  const nanIdx = new OpfsFeedIndex({ maxPosts: NaN, maxBytes: NaN });
  assert.equal(nanIdx.maxPosts, 5000);
  assert.equal(nanIdx.maxBytes, 16 * 1024 * 1024);
  const quotaIdx = new OpfsFeedIndex({ maxPosts: 10, maxBytes: 4096 });
  quotaIdx.upsert({ id: "ind1", createdAt: 1, text: "सड़क".repeat(400), tags: "IN-DL-W001" });
  await assert.rejects(() => quotaIdx.flushIfDue(true), /UTF-8 byte quota/);
  const longIdx = new OpfsFeedIndex();
  longIdx.upsert({ id: "long1", createdAt: 1, text: "a".repeat(4096), tags: "ward42tag बेंगलुरु" });
  assert.equal(longIdx.search("ward42tag", 10).length, 1);
  assert.equal(longIdx.search("बेंगलुरु", 10).length, 1);
  // Regression test: wipeAll() racing with suspended writable.close() leaves zero files behind
  {
    const prevNav = globalThis.navigator;
    const files = new Map();
    let releaseClose;
    let closeEntered;
    const closeReady = new Promise((r) => { closeEntered = r; });
    const mockRoot = {
      async getFileHandle(name) {
        let pending = "";
        return {
          async createWritable() {
            return {
              async write(data) { pending = data; },
              async abort() { pending = ""; },
              async close() {
                closeEntered();
                await new Promise((r) => { releaseClose = r; });
                files.set(name, pending);
              },
            };
          },
        };
      },
      async removeEntry(name) { files.delete(name); },
    };
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: { storage: { getDirectory: async () => mockRoot } },
    });
    try {
      const raceIdx = new OpfsFeedIndex();
      raceIdx.upsert({ id: "prewipe", createdAt: 1, text: "PRE-WIPE-DATA", tags: "" });
      const flushP = raceIdx.flushIfDue(true);
      await closeReady;
      const wipeP = raceIdx.wipeAll();
      releaseClose();
      const [flushRes] = await Promise.all([flushP, wipeP]);
      assert.equal(flushRes, false, "flush interrupted by wipeAll must return false");
      assert.equal(files.size, 0, `duress wipeAll left pre-wipe file behind: ${[...files.keys()]}`);
    } finally {
      Object.defineProperty(globalThis, "navigator", { configurable: true, value: prevNav });
    }
  }
  await idx.wipeAll();
  assert.equal(idx.search("transformer", 50).length, 0);
}

// Wave 30 (#101): PasskeyPrfVault round-trip, tamper reject, all-zero PRF reject, unsupported fallback
{
  const { PasskeyPrfVault } = await import("../web-pwa-nsite/public/pwa_hardware.js");
  const prevNav = globalThis.navigator;
  const fakePrf = new Uint8Array(32);
  for (let i = 0; i < 32; i++) fakePrf[i] = (i * 13 + 5) & 0xff;
  const fakeRawId = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  let mode = "ok";
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      credentials: {
        async create() {
          if (mode === "no_prf") return { rawId: fakeRawId.buffer, getClientExtensionResults: () => ({}) };
          if (mode === "zero_prf") return { rawId: fakeRawId.buffer, getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).buffer } } }) };
          return { rawId: fakeRawId.buffer, getClientExtensionResults: () => ({ prf: { results: { first: fakePrf.slice().buffer } } }) };
        },
        async get() {
          if (mode === "no_prf") return { getClientExtensionResults: () => ({}) };
          return { getClientExtensionResults: () => ({ prf: { results: { first: fakePrf.slice().buffer } } }) };
        },
      },
    },
  });
  try {
    const t0 = performance.now();
    const secret = new TextEncoder().encode("sion-pwa-frostr-share-1");
    const enrolled = await PasskeyPrfVault.enrollAndWrap(secret, "sion.sira.org", "asha");
    assert.equal(enrolled.ok, true);
    const unlocked = await PasskeyPrfVault.unlockAndUnwrap(enrolled.wrapped, "sion.sira.org");
    assert.equal(unlocked.ok, true);
    assert.equal(new TextDecoder().decode(unlocked.plaintext), "sion-pwa-frostr-share-1");
    console.log(`BENCH_PASSKEY_PRF_ROUNDTRIP_MS: ${(performance.now() - t0).toFixed(2)}ms`);

    // Wrong rpId (AAD mismatch) -> fallback required
    const wrongRp = await PasskeyPrfVault.unlockAndUnwrap(enrolled.wrapped, "evil.example");
    assert.equal(wrongRp.ok, false);
    assert.equal(wrongRp.fallbackRequired, "pin_or_guardian");

    // 1-byte tamper in ciphertext, iv, and salt -> fallback required
    const flipFirstByteB64 = (b64) => {
      const b = Buffer.from(b64, "base64url");
      b[0] ^= 0x01;
      return b.toString("base64url");
    };
    assert.equal((await PasskeyPrfVault.unlockAndUnwrap({ ...enrolled.wrapped, ciphertextB64: flipFirstByteB64(enrolled.wrapped.ciphertextB64) }, "sion.sira.org")).ok, false);
    assert.equal((await PasskeyPrfVault.unlockAndUnwrap({ ...enrolled.wrapped, ivB64: flipFirstByteB64(enrolled.wrapped.ivB64) }, "sion.sira.org")).ok, false);
    assert.equal((await PasskeyPrfVault.unlockAndUnwrap({ ...enrolled.wrapped, saltB64: flipFirstByteB64(enrolled.wrapped.saltB64) }, "sion.sira.org")).ok, false);

    // Corrupt base64url ("%%%") rejected without throwing
    const badB64 = await PasskeyPrfVault.unlockAndUnwrap({ ...enrolled.wrapped, ciphertextB64: "%%%" }, "sion.sira.org");
    assert.equal(badB64.ok, false);
    assert.equal(badB64.fallbackRequired, "pin_or_guardian");

    // rpId containing delimiter "|" rejected
    const pipedEnroll = await PasskeyPrfVault.enrollAndWrap(secret, "sion.sira.org|evil", "asha");
    assert.equal(pipedEnroll.ok, false);
    assert.equal(pipedEnroll.reason, "invalid_rp_id");
    const pipedUnlock = await PasskeyPrfVault.unlockAndUnwrap(enrolled.wrapped, "sion.sira.org|evil");
    assert.equal(pipedUnlock.ok, false);
    assert.equal(pipedUnlock.reason, "invalid_metadata");

    // Short PRF (<32 bytes) rejected
    mode = "short_prf";
    const origCreate = globalThis.navigator.credentials.create;
    globalThis.navigator.credentials.create = async () => ({
      rawId: fakeRawId.buffer,
      getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(16).fill(7).buffer } } }),
    });
    const shortRes = await PasskeyPrfVault.enrollAndWrap(secret, "sion.sira.org", "asha");
    globalThis.navigator.credentials.create = origCreate;
    assert.equal(shortRes.ok, false);
    assert.equal(shortRes.fallbackRequired, "pin_or_guardian");

    // All-zero PRF rejected
    mode = "zero_prf";
    const zeroRes = await PasskeyPrfVault.enrollAndWrap(secret, "sion.sira.org", "asha");
    assert.equal(zeroRes.ok, false);
    assert.equal(zeroRes.fallbackRequired, "pin_or_guardian");

    // Missing PRF extension falls back cleanly to PIN/Guardian
    mode = "no_prf";
    const noPrf = await PasskeyPrfVault.enrollAndWrap(secret, "sion.sira.org", "asha");
    assert.equal(noPrf.ok, false);
    assert.equal(noPrf.fallbackRequired, "pin_or_guardian");

    // Unavailable WebAuthn falls back cleanly
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: {} });
    const unavail = await PasskeyPrfVault.enrollAndWrap(secret, "sion.sira.org", "asha");
    assert.equal(unavail.ok, false);
    assert.equal(unavail.reason, "webauthn_unavailable");
  } finally {
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: prevNav });
  }
}

// #92: Verify trust_config.js exposes a valid public Ed25519 SPKI key loaded before pwa_frontier.js
{
  const trustCfgSrc = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/trust_config.js"), "utf8");
  const keyMatch = trustCfgSrc.match(/window\.__SION_TRUST_PUBKEY_SPKI_B64__\s*=\s*"([A-Za-z0-9+/=]+)"/);
  assert.ok(keyMatch, "trust_config.js must define window.__SION_TRUST_PUBKEY_SPKI_B64__");
  const spkiBytes = Buffer.from(keyMatch[1], "base64");
  assert.equal(spkiBytes.length, 44, "Ed25519 SPKI DER key must be 44 bytes");
  await globalThis.crypto.subtle.importKey("spki", spkiBytes, { name: "Ed25519" }, false, ["verify"]);
  const idxTrust = pwaHtmlSrc.indexOf('src="/trust_config.js"');
  const idxFrontier = pwaHtmlSrc.indexOf('src="/pwa_frontier.js"');
  assert.ok(idxTrust > 0 && idxFrontier > idxTrust, "index.html must load /trust_config.js before /pwa_frontier.js");
  assert.ok(swSrc.includes('"/trust_config.js"'), "sw.js must precache /trust_config.js");
}

// Wave 2: Onboarding v2, Handle Validation, Bunker SSRF Guard, QR E2E Pairing & Branded Lock checks
{
  const onb = await import("../web-pwa-nsite/public/onboarding_v2.js");
  assert.equal(onb.validateHandleLocal("asha").ok, true);
  assert.equal(onb.validateHandleLocal("mayor").ok, false);
  assert.equal(onb.validateHandleLocal("admin").ok, false);
  assert.equal(onb.validateHandleLocal("_bad").ok, false);
  assert.equal(onb.validateHandleLocal("a__b").ok, false);
  assert.equal(onb.validateHandleLocal("ab").ok, false);
  assert.ok(onb.suggestHandlesLocal("asha").length >= 3);

  const goodPk = "a".repeat(64);
  assert.equal(onb.validateBunkerUri(`bunker://${goodPk}?relay=wss://relay.damus.io`).ok, true);
  assert.equal(onb.validateBunkerUri(`javascript:alert(1)`).ok, false);
  assert.equal(onb.validateBunkerUri(`bunker://${goodPk}?relay=ws://relay.damus.io`).ok, false);
  assert.equal(onb.validateBunkerUri(`bunker://${goodPk}?relay=wss://127.0.0.1:7777`).ok, false);
  assert.equal(onb.validateBunkerUri(`bunker://${goodPk}?relay=wss://192.168.1.1:7777`).ok, false);
  assert.equal(onb.validateBunkerUri(`bunker://short?relay=wss://relay.damus.io`).ok, false);

  const keyBytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const ct = await onb.encryptQrPairingPayload({ handle: "@asha", name: "Asha" }, keyBytes);
  const pt = await onb.decryptQrPairingPayload(ct, keyBytes);
  assert.equal(pt.handle, "@asha");
  const wrongKey = globalThis.crypto.getRandomValues(new Uint8Array(32));
  let decryptFailed = false;
  try { await onb.decryptQrPairingPayload(ct, wrongKey); } catch { decryptFailed = true; }
  assert.equal(decryptFailed, true, "QR pairing decrypt MUST fail with wrong key");

  assert.ok(pwaHtmlSrc.includes('id="sion-lock-shell"'), "index.html must include branded normal lock screen");
  assert.ok(pwaHtmlSrc.includes('What should we call you?'), "index.html must use 'What should we call you?'");
  assert.ok(!pwaHtmlSrc.includes("Free NIP-05"), "onboarding UI must not contain 'Free NIP-05' jargon");
  assert.ok(!pwaHtmlSrc.includes("coercion"), "onboarding UI must not contain 'coercion' jargon");
  assert.ok(!pwaHtmlSrc.includes("bank or UPI"), "onboarding UI must not contain bank/UPI analogy");
  assert.ok(swSrc.includes('"/onboarding_v2.js"'), "sw.js must precache /onboarding_v2.js");
  assert.ok(swSrc.includes('"/altcha_solver.js"'), "sw.js must precache /altcha_solver.js");
  assert.ok(swSrc.includes('"/altcha_worker.js"'), "sw.js must precache /altcha_worker.js");
  assert.ok(swSrc.includes('"/i18n_core.js"'), "sw.js must precache /i18n_core.js");
  assert.ok(!swSrc.includes('"/wasm/civic_ffi_core_bg.wasm"'), "sw.js must not eagerly precache 3MB WASM");
  assert.ok(!swSrc.includes('"/vendor/jsqr.js"'), "sw.js must not eagerly precache jsQR");
  assert.equal(onb.HELP_ARTICLES.length, 6, "Help center must include all 6 plain-English articles");
}

// ALTCHA v1 (MIT) silent SHA-256 Proof-of-Work solver assertions
{
  const altchaMod = await import("../web-pwa-nsite/public/altcha_solver.js");
  const salt = "0123456789abcdef01234567?expires=1899999999";
  const secretNum = 1337;
  const hashBuf = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`${salt}${secretNum}`)
  );
  const challenge = Array.from(new Uint8Array(hashBuf)).map((b) => b.toString(16).padStart(2, "0")).join("");
  const ch = {
    algorithm: "SHA-256",
    challenge,
    maxnumber: 5000,
    salt,
    signature: "aa".repeat(32),
  };
  const solvedB64 = await altchaMod.solveAltchaChallenge(ch);
  const solved = JSON.parse(atob(solvedB64));
  assert.equal(solved.number, secretNum, "ALTCHA solver must find exact secret number");
  assert.equal(solved.algorithm, "SHA-256");
  assert.equal(solved.challenge, challenge);
  assert.equal(altchaMod.sha256HexSync("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sync SHA-256 must match NIST vector");
  assert.equal(altchaMod.sha256HexSync(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sync SHA-256 empty vector");

  let badAlgRejected = false;
  try { await altchaMod.solveAltchaChallenge({ ...ch, algorithm: "MD5" }); } catch { badAlgRejected = true; }
  assert.equal(badAlgRejected, true, "ALTCHA solver must reject unsupported algorithm");

  let bigMaxRejected = false;
  try { await altchaMod.solveAltchaChallenge({ ...ch, maxnumber: 500001 }); } catch { bigMaxRejected = true; }
  assert.equal(bigMaxRejected, true, "ALTCHA solver must reject oversized maxnumber");
}

// #110: Deep-link ?post=<event_id> reader, safe HTTPS linkifier & non-blocking guest banner checks
{
  const validId = "44ddd6d597574aeace044780f2e2a62504f16fc7a57f29211a52077afbd883d4";
  assert.equal(isValidNostrEventId(validId), true);
  assert.equal(isValidNostrEventId(validId.toUpperCase()), false);
  assert.equal(isValidNostrEventId(validId.slice(0, 63)), false);
  assert.equal(isValidNostrEventId(validId + " "), false);
  assert.equal(isValidNostrEventId("<script>alert(1)</script>"), false);

  assert.deepEqual(parsePostDeepLink(`?post=${validId}&src=bsky`, ""), {
    present: true,
    valid: true,
    postId: validId,
    source: "bsky",
  });
  assert.deepEqual(parsePostDeepLink("", `#post-${validId}`), {
    present: true,
    valid: true,
    postId: validId,
    source: null,
  });
  assert.deepEqual(parsePostDeepLink("", ""), {
    present: false,
    valid: false,
    postId: null,
    source: null,
  });
  assert.deepEqual(parsePostDeepLink("?post=%3Cscript%3Ealert(1)%3C/script%3E&src=bad!src", ""), {
    present: true,
    valid: false,
    postId: null,
    source: null,
  });
  assert.deepEqual(parsePostDeepLink(`?post=${validId.toUpperCase()}`, ""), {
    present: true,
    valid: false,
    postId: null,
    source: null,
  });
  assert.deepEqual(parsePostDeepLink(`?post=${validId.slice(0, 16)}`, ""), {
    present: true,
    valid: false,
    postId: null,
    source: null,
  });
  assert.deepEqual(parsePostDeepLink(`?post=${validId}%20`, ""), {
    present: true,
    valid: false,
    postId: null,
    source: null,
  });
  assert.deepEqual(parsePostDeepLink(`?post=../${validId}`, ""), {
    present: true,
    valid: false,
    postId: null,
    source: null,
  });

  const filters = buildPostDeepLinkFilters(validId);
  assert.deepEqual(filters, [
    { ids: [validId] },
    { kinds: [1, 5, 6, 7], "#e": [validId], limit: 200 },
    { kinds: [33891], "#d": [validId], limit: 5 },
  ]);
  assert.throws(() => buildPostDeepLinkFilters("not-a-valid-id"), RangeError);
  assert.throws(() => buildPostDeepLinkFilters(validId.toUpperCase()), RangeError);

  const sampleText = "See https://sionhub.com/gazette/279172?src=nostr. Ignore javascript:alert(1) and data:text/html,<svg> and http://insecure.example/x";
  const segs = extractSafeHttpsSegments(sampleText);
  assert.equal(segs.map((s) => s.value).join(""), sampleText, "linkifier must preserve exact text");
  const links = segs.filter((s) => s.type === "link");
  assert.equal(links.length, 1);
  assert.equal(links[0].value, "https://sionhub.com/gazette/279172?src=nostr");
  assert.equal(links[0].href, "https://sionhub.com/gazette/279172?src=nostr");

  const credUrl = "Bad https://user:pass@evil.example/x link";
  assert.equal(extractSafeHttpsSegments(credUrl).filter((s) => s.type === "link").length, 0);
  assert.equal(extractSafeHttpsSegments("Bad https://@evil.example/x link").filter((s) => s.type === "link").length, 0);
  assert.equal(extractSafeHttpsSegments("Bad https://evil.example\\@sionhub.com link").filter((s) => s.type === "link").length, 0);
  assert.equal(extractSafeHttpsSegments("Bad https://sionhub.com/\u202eevil link").filter((s) => s.type === "link").length, 0);
  assert.equal(extractSafeHttpsSegments("javascript:https://sionhub.com/").filter((s) => s.type === "link").length, 0);
  assert.equal(extractSafeHttpsSegments("data:text/html,https://sionhub.com/").filter((s) => s.type === "link").length, 0);
  assert.equal(extractSafeHttpsSegments("Bad https://127.0.0.1:8447/").filter((s) => s.type === "link").length, 0);
  assert.equal(extractSafeHttpsSegments("Bad https://localhost:8447/").filter((s) => s.type === "link").length, 0);
  assert.equal(extractSafeHttpsSegments("Bad https://192.168.1.1/admin").filter((s) => s.type === "link").length, 0);
  assert.equal(extractSafeHttpsSegments("Bad https://10.0.0.1/").filter((s) => s.type === "link").length, 0);
  assert.equal(extractSafeHttpsSegments("Bad https://[::1]:8447/").filter((s) => s.type === "link").length, 0);
  const quotedLinks = extractSafeHttpsSegments("Check 'https://sionhub.com/a' and `https://sionhub.com/b`.").filter((s) => s.type === "link");
  assert.equal(quotedLinks.length, 2);
  assert.equal(quotedLinks[0].value, "https://sionhub.com/a");
  assert.equal(quotedLinks[1].value, "https://sionhub.com/b");
  assert.deepEqual(parsePostDeepLink("?src=bsky", `#post-${validId}`), {
    present: true,
    valid: true,
    postId: validId,
    source: "bsky",
  });

  const parenUrl = "Ref (https://sionhub.com/wiki/Rule_(2026)).";
  const parenLinks = extractSafeHttpsSegments(parenUrl).filter((s) => s.type === "link");
  assert.equal(parenLinks.length, 1);
  assert.equal(parenLinks[0].value, "https://sionhub.com/wiki/Rule_(2026)");

  const appSrc = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "../web-pwa-nsite/public/app.js"), "utf8");
  assert.ok(appSrc.includes("resumeDeepLinkAfterUnlock"), "app.js must resume deep-link fetch after vault unlock");
  assert.ok(appSrc.includes("${delId}:${ev.pubkey}"), "app.js must key pendingDeletions by eventId:pubkey");
  assert.ok(
    appSrc.includes("bucket.some((r) => r.id && r.id.toLowerCase() === evIdLow)"),
    "app.js must dedupe replies by event id"
  );

  assert.equal((pwaHtmlSrc.match(/id="post-spotlight-section"/g) || []).length, 1, "index.html must include exactly one post spotlight section");
  assert.equal((pwaHtmlSrc.match(/id="guest-post-banner"/g) || []).length, 1, "index.html must include exactly one guest post banner");
  assert.equal((pwaHtmlSrc.match(/id="onb-open-store-picker"/g) || []).length, 1, "onboarding dialog must have exactly one link to store picker");
  assert.ok(pwaHtmlSrc.includes('app.js?v=57'), "index.html must bump app.js?v=57");
  assert.ok(pwaHtmlSrc.includes('styles.css?v=57'), "index.html must bump styles.css?v=57");
  assert.ok(pwaHtmlSrc.includes('theme_boot.js?v=57'), "index.html must load theme_boot.js?v=57");
  assert.ok(pwaHtmlSrc.includes('<meta name="color-scheme" content="light dark" />'), "index.html must declare color-scheme meta");
  assert.ok(pwaHtmlSrc.includes('id="reply-composer-dialog"'), "index.html must include X.com-style reply modal");
  assert.ok(pwaHtmlSrc.includes('id="rail-profile"'), "index.html must include Profile in left rail");
  assert.ok(pwaHtmlSrc.includes('data-palette-opt="skyline"') && pwaHtmlSrc.includes('data-palette-opt="amethyst"'), "index.html must include Skyline and Amethyst palettes without brand names");
  assert.ok(!pwaHtmlSrc.toLowerCase().includes("mastodon.social"), "UI must not expose original theme brand names");
  assert.ok(pwaHtmlSrc.includes('>Settings</h1>'), "vault-dialog heading must be Settings");
  assert.ok(pwaHtmlSrc.includes('id="settings-tab-moderation"') && pwaHtmlSrc.includes('id="settings-panel-moderation"'), "Settings must embed Moderation tab");
  assert.ok(!pwaHtmlSrc.includes('id="muted-words-dialog"') && !pwaHtmlSrc.includes('id="btn-menu-muted-words"'), "Standalone muted-words dialog and menu item must be removed");
  assert.ok(pwaHtmlSrc.includes('id="media-lightbox"') && pwaHtmlSrc.includes('id="media-lightbox-img"'), "index.html must include reusable media lightbox dialog (#121)");
  assert.ok(!appSrc.includes("`@siranetwork.org`") && !appSrc.includes("${cleanHandle}@siranetwork.org"), "app.js must not register passkeys under @siranetwork.org");
  assert.ok(swSrc.includes('const CACHE_NAME = "sion-web-v57";'), "sw.js must bump CACHE_NAME to sion-web-v57");
  assert.ok(swSrc.includes('"/app.js?v=57"') && swSrc.includes('"/styles.css?v=57"') && swSrc.includes('"/theme_boot.js?v=57"') && swSrc.includes('"/session_lock.js?v=57"') && !swSrc.includes("?v=56"), "sw.js PRECACHE_ROUTES must use ?v=57");

  // Sidecar freshness guard: recursively fail if any .br / .gz / .zst is older than its source file
  const pubDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "../web-pwa-nsite/public");
  const stylesV57Src = fs.readFileSync(path.join(pubDir, "styles.css"), "utf8");
  assert.ok(stylesV57Src.includes('data-theme-palette="skyline"') && stylesV57Src.includes('data-theme-palette="amethyst"'), "styles.css must define Skyline & Amethyst palettes");
  assert.ok(stylesV57Src.includes(".post-author-btn") && stylesV57Src.includes("appearance: none"), "styles.css must reset button box on .post-author-btn");
  assert.ok(stylesV57Src.includes(".feed-subtabs .subtab-btn") && stylesV57Src.includes("white-space: nowrap"), "styles.css must prevent feed tab wrapping");
  assert.ok(stylesV57Src.includes(".media-lightbox[open]") && stylesV57Src.includes(".post-media-trigger"), "styles.css must style media lightbox scoped with [open] (#121)");
  function assertFreshSidecars(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const fullPath = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        assertFreshSidecars(fullPath);
        continue;
      }
      for (const ext of [".br", ".gz", ".zst"]) {
        if (!ent.name.endsWith(ext)) continue;
        const srcName = ent.name.slice(0, -ext.length);
        const srcPath = path.join(dir, srcName);
        if (!fs.existsSync(srcPath)) continue;
        const sideStat = fs.statSync(fullPath);
        const srcStat = fs.statSync(srcPath);
        assert.ok(
          sideStat.mtimeMs + 1000 >= srcStat.mtimeMs,
          `Stale compressed sidecar detected: ${path.relative(pubDir, fullPath)} is older than ${srcName}`
        );
      }
    }
  }
  assertFreshSidecars(pubDir);
  // R373 regression guards: fail-closed idle timer, lock modal cleanup, and authGeneration race guard
  assert.ok(appSrc.includes("let authGeneration = 0;") && appSrc.includes("inMemorySessionSealedAtMs"), "app.js must track authGeneration and in-memory sealed session timestamp");
  assert.ok(appSrc.includes("MAX_ABSOLUTE_SESSION_AGE_MS") && !appSrc.includes("if (rawLast <= 0) return;"), "app.js idle timer must enforce 24h cap and never fail open on missing sessionStorage");
  assert.ok((appSrc.match(/document\.querySelectorAll\("dialog\[open\]"\)/g) || []).length >= 3, "btn-lock-app, triggerDuressCleanup, and performLocalSignOut must close all open dialogs including media-lightbox");
  assert.ok((appSrc.match(/media-lightbox-img"\)\?\.removeAttribute\?\.\("src"\)/g) || []).length >= 2, "duress and sign-out must synchronously clear media-lightbox-img src");
  assert.ok(pwaHtmlSrc.includes('src="/app.js?v=57"') && pwaHtmlSrc.includes('href="/styles.css?v=57"'), "index.html must use root-relative app.js/styles.css paths");
  assert.ok(appSrc.includes('if (!storedPubSpki)'), "unlockWebBiometric must fail closed when passkey_pub_spki_b64 is missing");
  assert.ok((appSrc.match(/"passkey_pub_spki_b64"/g) || []).length >= 5, "passkey_pub_spki_b64 must be saved, checked, and wiped in all cleanup paths");
  const manifestObj = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/manifest.webmanifest"), "utf8"));
  assert.equal(manifestObj.theme_color, "#0f1115", "manifest.webmanifest theme_color must match obsidian palette");
  assert.ok(Array.isArray(manifestObj.icons) && manifestObj.icons.length >= 2, "manifest.webmanifest must declare 192 & 512 PNG icons");
  assert.ok(swSrc.includes('"/icons/icon-192.png"') && swSrc.includes('"/icons/icon-512.png"'), "sw.js must precache manifest icons");
  assert.ok(appSrc.includes("SION-QR-PAIR-V2|") && !appSrc.includes("decryptQrPairingPayload(j.ciphertext_b64, keyBytes, `SION-QR-PAIR-V1|${pairId}`, true)"), "app.js must enforce V2 AAD without legacy no-AAD fallback");
  // Wave A security & perf regression guards
  assert.ok(!appSrc.includes("sha256Hex(enc.encode(p1))"), "app.js must NOT use unsalted SHA-256 for fallback PIN hashing");
  assert.ok(appSrc.includes("hashFallbackPinPbkdf2") && appSrc.includes("local_sk_vault") && appSrc.includes("persistProfileSafe"), "app.js must encrypt local_sk_vault and use PBKDF2 fallback PIN");
  assert.ok(appSrc.includes('localStorage.removeItem(OUTBOX_STORAGE_KEY)'), "performLocalSignOut must wipe outbox storage");
  // v57 self-attack unit checks: passkey @sionhub.com, Signal API guards, list handle sanitization, lightbox allowlist
  {
    const {
      formatPasskeyUsername,
      isValidBase64Url,
      sanitizeListMemberHandle,
      isSafeLightboxImageSrc,
      signalPasskeyUserDetails,
    } = await import("../web-pwa-nsite/public/app.js");
    assert.equal(formatPasskeyUsername("@siranetwork"), "siranetwork@sionhub.com");
    assert.equal(formatPasskeyUsername("siranetwork@siranetwork.org"), "siranetwork@sionhub.com");
    assert.equal(formatPasskeyUsername("", "cbff6510ffa6c7037c068e0990db69d9c3e69b4caff18bac3e5e7aedf4c4eb98"), "cbff6510ffa6@sionhub.com");
    assert.equal(isValidBase64Url("dGVzdC1jcmVkLTE"), true);
    assert.equal(isValidBase64Url("bad+pad=="), false);
    assert.equal(isValidBase64Url("a"), false);
    assert.equal(sanitizeListMemberHandle("@SiraNetwork"), "@siranetwork");
    assert.equal(sanitizeListMemberHandle("alice@sionhub.com"), "@alice");
    assert.equal(sanitizeListMemberHandle("<img onerror=alert(1)>"), "@imgonerroralert1");
    assert.equal(sanitizeListMemberHandle("!!!"), "");
    const sha64 = "a".repeat(64);
    assert.equal(isSafeLightboxImageSrc(`https://sionhub.com/api/cdn/blossom/${sha64}`, "https://sionhub.com"), `/api/cdn/blossom/${sha64}`);
    assert.equal(isSafeLightboxImageSrc("data:image/webp;base64,UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=", "https://sionhub.com") !== null, true);
    assert.equal(isSafeLightboxImageSrc("https://evil.example/x.png", "https://sionhub.com"), null);
    assert.equal(isSafeLightboxImageSrc("javascript:alert(1)", "https://sionhub.com"), null);
    assert.equal(isSafeLightboxImageSrc("data:image/svg+xml;base64,PHN2Zz4=", "https://sionhub.com"), null);
    // Signal API safely no-ops when missing API or missing rpId (no throw, no console.error)
    assert.equal(await signalPasskeyUserDetails({ rpId: "", pubkeyHex: sha64, handle: "@siranetwork", displayName: "Sira" }), false);
    assert.equal(await signalPasskeyUserDetails({ rpId: "sionhub.com", pubkeyHex: "bad", handle: "@siranetwork", displayName: "Sira" }), false);
    let signalCalledWith = null;
    const prevPkc = globalThis.PublicKeyCredential;
    globalThis.PublicKeyCredential = {
      signalCurrentUserDetails: async (opts) => { signalCalledWith = opts; },
    };
    try {
      const okSig = await signalPasskeyUserDetails({ rpId: "sionhub.com", pubkeyHex: sha64, handle: "@siranetwork@siranetwork.org", displayName: "Sira Network" });
      assert.equal(okSig, true);
      assert.equal(signalCalledWith.rpId, "sionhub.com");
      assert.equal(signalCalledWith.name, "siranetwork@sionhub.com");
      assert.equal(isValidBase64Url(signalCalledWith.userId), true);
    } finally {
      globalThis.PublicKeyCredential = prevPkc;
    }
  }
  {
    const siraSiteJs = fs.readFileSync(path.resolve(__dirname, "../siranetwork-site/public/app.js"), "utf8");
    const drawBody = siraSiteJs.match(/function drawMeshFrame\(\) \{([\s\S]*?)\n\}/)?.[1] || "";
    assert.ok(!drawBody.includes("getComputedStyle") && !drawBody.includes("getBoundingClientRect"), "siranetwork-site drawMeshFrame must not force layout/style recalc");
    assert.ok(siraSiteJs.includes("openPostFromHash"), "siranetwork-site must handle #post-<slug> deep links");
  }
  // v46 cross-device passkey sync assertions
  assert.ok(!appSrc.includes("No passkey saved in this browser yet."), "app.js must NOT pre-block passkey sign-in on localStorage");
  assert.ok(appSrc.includes("/api/guardian/auth/passkey/login/start") && appSrc.includes("/api/guardian/auth/passkey/login/finish"), "app.js must call Guardian passkey login endpoints");
  assert.ok(appSrc.includes("/api/guardian/auth/passkey/register/start") && appSrc.includes("/api/guardian/auth/passkey/register/finish"), "app.js must call Guardian passkey register endpoints");
  assert.ok(pwaHtmlSrc.includes('id="onb-passkey-pin"') && pwaHtmlSrc.includes('id="form-onb-passkey-pin"'), "index.html must include onb-passkey-pin step");
  {
    const {
      encryptPinVaultEnvelope,
      decryptPinVaultEnvelope,
      parseCreationOptionsCompat,
      parseRequestOptionsCompat,
      bytesToBase64Url,
    } = await import("../web-pwa-nsite/public/app.js");
    const testNpub = "a".repeat(64);
    const samplePayload = { snapshot_json: "{}", secret_key_hex: "b".repeat(64), handle: "@alice", name: "Alice" };
    const envB64 = await encryptPinVaultEnvelope(samplePayload, "482910", "sionhub.com", testNpub);
    const envObj = JSON.parse(Buffer.from(envB64, "base64").toString("utf8"));
    assert.equal(envObj.v, 1);
    assert.equal(envObj.mode, "pin_vault");
    assert.ok(!envB64.includes("482910") && !envB64.includes("b".repeat(32)), "envelope must be encrypted");
    const decOk = await decryptPinVaultEnvelope(envB64, "482910", "sionhub.com", testNpub);
    assert.deepEqual(decOk, samplePayload);
    await assert.rejects(() => decryptPinVaultEnvelope(envB64, "999999", "sionhub.com", testNpub), "wrong PIN must fail");
    await assert.rejects(() => decryptPinVaultEnvelope(envB64, "482910", "evil.example", testNpub), "wrong rpId AAD must fail");
    await assert.rejects(() => decryptPinVaultEnvelope(envB64, "482910", "sionhub.com", "c".repeat(64)), "wrong npub AAD must fail");
    const chalB64 = bytesToBase64Url(new Uint8Array([1, 2, 3, 4]));
    const uidB64 = bytesToBase64Url(new Uint8Array([5, 6, 7, 8]));
    const cOpts = parseCreationOptionsCompat({ challenge: chalB64, rp: { id: "sionhub.com", name: "SiON" }, user: { id: uidB64, name: "a", displayName: "A" } });
    assert.equal(cOpts.challenge.byteLength, 4);
    assert.equal(cOpts.user.id.byteLength, 4);
    const rOpts = parseRequestOptionsCompat({ challenge: chalB64, rpId: "sionhub.com", allowCredentials: [{ type: "public-key", id: uidB64 }] });
    assert.equal(rOpts.challenge.byteLength, 4);
    assert.equal(rOpts.allowCredentials[0].id.byteLength, 4);
  }
  assert.ok(pwaHtmlSrc.includes('id="btn-social-file"'), "index.html must include Video / PDF composer button");
  {
    const { isSafeSameOriginBlossomUrl, parseImetaTags } = await import("../web-pwa-nsite/public/nostr_crypto.js");
    const s1 = "1".repeat(64);
    const s2 = "2".repeat(64);
    const s3 = "3".repeat(64);
    const s4 = "4".repeat(64);
    const parsed = parseImetaTags([
      ["imeta", `url /api/cdn/blossom/${s1}`, "m image/webp", `x ${s1}`, "dim 1200x628", "size 27372", "alt Scorecard"],
      ["imeta", `url https://sionhub.com/api/cdn/blossom/${s2}`, "m audio/ogg", `x ${s2}`, "size 14200", "filename voice.ogg"],
      ["imeta", `url /api/cdn/blossom/${s3}`, "m video/mp4", `x ${s3}`, "dim 1280x720", "hls /api/cdn/hls/clip-01/master.m3u8"],
      ["imeta", `url /api/cdn/blossom/${s4}`, "m application/pdf", `x ${s4}`, "size 1048576", "filename gazette.pdf"],
      ["imeta", `url /api/cdn/blossom/${s1}`, "m image/svg+xml", `x ${s1}`],
      ["imeta", `url https://evil.example/api/cdn/blossom/${s1}`, "m image/webp", `x ${s1}`],
      ["imeta", `url /api/cdn/blossom/${s1}`, "m image/webp", `x ${s2}`],
      ["imeta", "url /api/cdn/hls/bad-pdf/master.m3u8", "m application/pdf"],
    ], { origin: "https://sionhub.com" });
    assert.equal(parsed.length, 4, "parseImetaTags must accept 4 valid types and reject SVG/external/SHA-mismatch/non-video-HLS");
    assert.deepEqual(parsed.map((p) => p.kind), ["image", "audio", "video", "pdf"]);
    assert.equal(isSafeSameOriginBlossomUrl(`/blossom/${s1}`, "https://sionhub.com"), null, "BLOSSOM_PATH_RE must require /api/cdn/blossom/<sha>");
    assert.equal(isSafeSameOriginBlossomUrl("/hls/clip-01/master.m3u8", "https://sionhub.com"), null, "HLS_PATH_RE must require /api/cdn/hls/");
    assert.equal(isSafeSameOriginBlossomUrl(`https://evil.example/api/cdn/blossom/${s1}`, "https://sionhub.com"), null);
    assert.equal(isSafeSameOriginBlossomUrl(`/api/cdn/blossom/${s1}?x=1`, "https://sionhub.com"), null);
    const legacyX = parseImetaTags([["x", s1], ["x", "not-a-sha"], ["x", s1], ["x", s2]], { origin: "https://sionhub.com" });
    assert.equal(legacyX.length, 2, "legacy x fallback must synthesize unique valid Blossom entries");
    assert.equal(legacyX[0].url, `/api/cdn/blossom/${s1}`);
    assert.equal(legacyX[0].fromLegacyX, true, "legacy x fallback must be flagged so quarantined author preview takes precedence");
    assert.ok(appSrc.includes("post-pdf-iframe") && appSrc.includes("Preview PDF"), "app.js must render inline PDF preview toggle");
    assert.ok(appSrc.includes("12 * 1024 * 1024") && appSrc.includes("fallbackDataUrl"), "app.js must enforce 12 MiB cap and quarantined image fallback");
    assert.ok(appSrc.includes('"quarantined-media"') && pwaHtmlSrc.includes('accept="video/mp4,video/webm,audio/ogg,audio/mp4,application/pdf"'), "quarantined extra media must not emit legacy x tag and input must accept audio/ogg,audio/mp4");
    const photoQBlock = appSrc.match(/if \(isQuarantined\) \{([\s\S]*?)\n\s*\} else \{/)?.[1] || "";
    assert.ok(photoQBlock.includes("localQuarantinedPreviews.set") && photoQBlock.includes('"quarantined-media"'), "quarantined photos must stay local-only and emit quarantined-media tag");
    assert.equal(photoQBlock.includes('["image",'), false, "quarantined photos MUST NEVER publish raw image dataUrl to the public relay");
  }
  assert.ok(appSrc.includes("create_marmot_dm_room") && appSrc.includes("rotate_marmot_epoch"), "app.js must use forward-secret 2-member Marmot DM rooms with epoch rotation");
  assert.ok(appSrc.includes("encrypt_private_follows") && appSrc.includes("decrypt_private_follows"), "app.js must encrypt NIP-51 private follow lists");
  assert.ok(appSrc.includes("/api/search?q="), "app.js must query global /api/search index");
  assert.ok(appSrc.includes("/api/guardian/auth/google/config") && appSrc.includes("/api/guardian/zklogin/verify"), "app.js must wire live Private Google Sign-In");
  assert.equal(/Private Google Sign-In is coming soon/i.test(appSrc), false, "app.js must not leave Google Sign-In stub toast");
  const cbHtml = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/auth/google/callback.html"), "utf8");
  const cbJs = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/auth/google/callback.js"), "utf8");
  assert.equal(/<script(?![^>]*\bsrc=)/i.test(cbHtml), false, "OAuth callback.html must forbid inline scripts");
  assert.ok(cbJs.includes("window.location.origin") && !cbJs.includes("innerHTML"), "OAuth callback.js must pin postMessage origin and avoid innerHTML");
  assert.ok(cbJs.includes('BroadcastChannel("sion_google_oidc_v1")'), "OAuth callback.js must fall back to BroadcastChannel");
  assert.ok(swSrc.includes('url.pathname.startsWith("/auth/")'), "sw.js must bypass caching for /auth/ callbacks");
  assert.equal(appSrc.includes("noopener=no"), false, "app.js must not pass noopener=no to window.open");
  // P0 Passkey/1Password BufferSource normalization & stuck onboarding feedback regressions
  {
    const { normalizeBufferSource } = await import("../web-pwa-nsite/public/app.js");
    const { PasskeyPrfVault } = await import("../web-pwa-nsite/public/pwa_hardware.js");
    const u8 = new Uint8Array([1, 2, 3, 4]);
    assert.ok(normalizeBufferSource(u8) instanceof Uint8Array);
    assert.deepEqual([...normalizeBufferSource(u8)], [1, 2, 3, 4]);
    assert.deepEqual([...normalizeBufferSource(u8.buffer)], [1, 2, 3, 4]);
    assert.deepEqual([...normalizeBufferSource([9, 8, 7])], [9, 8, 7]);
    const serialized = Object.fromEntries(Array.from({ length: 32 }, (_, i) => [String(i), i + 1]));
    const normSer = normalizeBufferSource(serialized);
    assert.ok(normSer instanceof Uint8Array && normSer.byteLength === 32 && normSer[0] === 1 && normSer[31] === 32);
    assert.equal(normalizeBufferSource({}), null);
    assert.equal(normalizeBufferSource("not-bytes"), null);
    assert.equal(normalizeBufferSource(null), null);
    assert.equal(normalizeBufferSource(undefined), null);
    // Sparse array holes and oversized inputs MUST be rejected
    const sparse = [1];
    sparse.length = 32;
    assert.equal(normalizeBufferSource(sparse), null, "sparse array must fail closed");
    const bigArr = new Array(8193).fill(1);
    assert.equal(normalizeBufferSource(bigArr), null, "oversized array must fail closed");
    assert.equal(normalizeBufferSource(new Uint8Array(8193)), null, "oversized Uint8Array must fail closed");
    const bigObj = {};
    for (let i = 0; i < 8193; i++) bigObj[String(i)] = 1;
    assert.equal(normalizeBufferSource(bigObj), null, "oversized plain object must fail closed");
    let sparsePrfErr = "";
    try {
      await PasskeyPrfVault._deriveKey(sparse, new Uint8Array(32));
    } catch (e) {
      sparsePrfErr = String(e?.message || e);
    }
    assert.equal(sparsePrfErr, "invalid PRF", "PasskeyPrfVault._deriveKey must reject sparse array");
    let prfErr = "";
    try {
      await PasskeyPrfVault._deriveKey({}, new Uint8Array(32));
    } catch (e) {
      prfErr = String(e?.message || e);
    }
    assert.equal(prfErr, "invalid PRF", "PasskeyPrfVault._deriveKey must reject {} with invalid PRF (never raw importKey TypeError)");
  }
  assert.ok(/function showOnboardingStep\(stepId\)\s*\{\s*clearDialogFeedback\("onb-feedback"\)/.test(appSrc), "showOnboardingStep must clear #onb-feedback");
  assert.ok(/const finishToStep4 = \(\) => \{\s*clearDialogFeedback\("onb-feedback"\)/.test(appSrc), "finishToStep4 must clear #onb-feedback");
  assert.equal(/Fingerprint setup failed:\s*" \+ \(e\?\.name/.test(appSrc), false, "enrollWebBiometric must not surface raw SubtleCrypto/TypeError text");
  // v45: NIP-44 v2, NIP-07/NIP-46 signing, Safe Logout, 2-Tab UX, MWG forms/PIN toggles
  {
    const {
      generateSecretKeyHex,
      getPublicKeyHex,
      nip44ConversationKey,
      nip44DecryptV2,
      nip44EncryptV2,
      signNip01Event,
      verifyExternalSignedEvent,
    } = await import("../web-pwa-nsite/public/nostr_crypto.js");
    const skA = generateSecretKeyHex();
    const pkA = getPublicKeyHex(skA);
    const skB = generateSecretKeyHex();
    const pkB = getPublicKeyHex(skB);
    const convAB = await nip44ConversationKey(skA, pkB);
    const convBA = await nip44ConversationKey(skB, pkA);
    const ct = await nip44EncryptV2('{"method":"sign_event","id":"1"}', convAB);
    assert.equal(await nip44DecryptV2(ct, convBA), '{"method":"sign_event","id":"1"}', "NIP-44 v2 roundtrip must match");
    const rawCt = Buffer.from(ct, "base64");
    rawCt[rawCt.length - 1] ^= 0x01;
    await assert.rejects(() => nip44DecryptV2(rawCt.toString("base64"), convBA), /MAC verification failed/, "tampered NIP-44 MAC must fail closed");
    await assert.rejects(() => nip44DecryptV2(` ${ct} `, convBA), /Invalid NIP-44 base64/, "padded whitespace NIP-44 must fail closed");
    const signedEv = signNip01Event(skA, { kind: 1, created_at: 1800000000, tags: [], content: "hello" });
    assert.equal(verifyExternalSignedEvent(signedEv, pkA), true);
    assert.equal(verifyExternalSignedEvent(signedEv, pkB), false, "mismatched external signer pubkey must fail");
    assert.equal(verifyExternalSignedEvent({ ...signedEv, content: "tampered" }, pkA), false, "tampered external signer event must fail");
  }
  assert.ok(appSrc.includes("window.nostr.signEvent") && appSrc.includes("signEventWithNip46Bunker"), "signWithGuardianOrLocal must wire real NIP-07 and NIP-46 signing");
  assert.ok(appSrc.includes("payload.signup_proof_token = pendingSignupEmailProof"), "claimHandleIfPossible must forward signup_proof_token");
  assert.ok(appSrc.includes("vj.returning_user") && appSrc.includes("performLocalSignOut"), "app.js must handle Google returning_user and safe local sign-out");
  for (const id of ['id="signout-dialog"', 'id="btn-menu-signout"', 'id="onb-tab-signin"', 'id="onb-tab-signup"', 'id="form-normal-unlock"', 'id="onb-restore-word-count"', 'btn-pin-toggle']) {
    assert.ok(pwaHtmlSrc.includes(id), `index.html missing v45 auth/UX control: ${id}`);
  }
  assert.ok(pwaHtmlSrc.includes('autocorrect="off" autocapitalize="none" spellcheck="false"'), "index.html must disable autocorrect on identifier/seed fields");
  const nginxSrc = fs.readFileSync(path.resolve(__dirname, "../../deploy/docker/nginx-web.conf"), "utf8");
  assert.ok(nginxSrc.includes("real_ip_header CF-Connecting-IP;"), "nginx-web.conf must restore real client IP behind proxy");
  assert.ok(nginxSrc.includes("location ~* ^/api/guardian/(admin(/|$)|auth/admin-session(/|$))"), "nginx-web.conf must block public Guardian admin routes");
  assert.ok((nginxSrc.match(/location = \/\.well-known\/nostr\.json/g) || []).length >= 3, "nginx-web.conf must serve NIP-05 on siranetwork.org as well as sionhub.com");
  assert.equal(/location = \/relay[\s\S]{0,400}X-Forwarded-For \$remote_addr/.test(nginxSrc), false, "nginx-web.conf must strip client IPs on /relay");
  assert.ok(nginxSrc.includes("server_name siranetwork.org www.siranetwork.org;"), "nginx-web.conf must route siranetwork.org to Concept A static site");
  const siraHtml = fs.readFileSync(path.resolve(__dirname, "../../apps/siranetwork-site/public/index.html"), "utf8");
  assert.equal(/F-Droid/i.test(siraHtml), false, "siranetwork.org must not include F-Droid");
  assert.ok(pwaHtmlSrc.includes('id="reaction-popover"'), "index.html must include shared #reaction-popover");
  assert.ok(pwaHtmlSrc.includes('id="new-chat-dialog"'), "index.html must include #new-chat-dialog");
  assert.ok(pwaHtmlSrc.includes('id="toggle-beta-optin"'), "index.html must include Wave B beta opt-in toggle");
  const headerPopoverBlock = pwaHtmlSrc.match(/id="header-menu-popover"[\s\S]*?<\/div>\s*\n\s*<div class="x-layout"/)?.[0] || "";
  assert.equal(headerPopoverBlock.includes("toggle-beta-optin"), false, "toggle-beta-optin must NOT be in header menu popover");
  const vaultDialogBlock = pwaHtmlSrc.match(/id="vault-dialog"[\s\S]*?<\/dialog>/)?.[0] || "";
  assert.ok(vaultDialogBlock.includes("toggle-beta-optin"), "toggle-beta-optin must live inside #vault-dialog account settings");
  assert.ok(appSrc.includes('if (isSignedIn() && betaOptIn) qs.set("beta", "1")'), "beta flags must only be requested when signed in");
  assert.equal(/F-Droid \(In Review\)/i.test(pwaHtmlSrc), false, "index.html must remove F-Droid (In Review)");
  const reactionsBlock = appSrc.match(/const CIVIC_REACTIONS = \[[\s\S]*?\];/)?.[0] || "";
  for (const em of ["❤️", "💡", "🚨", "👀", "👎", "😠"]) {
    assert.ok(reactionsBlock.includes(em), `CIVIC_REACTIONS must include ${em}`);
  }
  assert.equal(/🤝|📍|"care"/.test(reactionsBlock), false, "CIVIC_REACTIONS must contain exactly the 6 approved emojis");
  const pwaFrontierSrc = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/pwa_frontier.js"), "utf8");
  const aboutLeakSrc = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/about.html"), "utf8");
  const leakRe = /OAuth Client ID|SION_OIDC_GOOGLE_CLIENT_ID|GOOGLE_DRIVE_CLIENT_ID|Operator Console|:8447|PayU sign-off|SLSA provenance|F-Droid \(In Review\)/i;
  for (const [name, src] of [["index.html", pwaHtmlSrc], ["about.html", aboutLeakSrc], ["pwa_frontier.js", pwaFrontierSrc]]) {
    assert.equal(leakRe.test(src), false, `${name} must not leak internal config/vendor/F-Droid copy`);
  }
  const w15Check = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/unified_wave15.js"), "utf8");
  assert.equal(leakRe.test(w15Check), false, "unified_wave15.js must not leak internal config/vendor copy");
  assert.ok(pwaHtmlSrc.includes('id="btn-rail-account-menu"'), "index.html must include desktop left-rail Account/Menu button");
  assert.ok(pwaHtmlSrc.includes('id="btn-mobile-fab"'), "index.html must include mobile floating compose FAB");
  const stylesSrc = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/styles.css"), "utf8");
  const w15Src = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/unified_wave15.js"), "utf8");
  const aboutSrc = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/about.html"), "utf8");
  assert.ok(stylesSrc.includes("--bg-dark: #0f1115;") && stylesSrc.includes("--accent-dark: #60a5fa;") && stylesSrc.includes("--accent-2-dark: #2563eb;"), "styles.css must use WCAG AA neutral obsidian/blue Horizon palette");
  assert.equal(/radial-gradient\(circle at top center,\s*rgba\(99,\s*102,\s*241/.test(stylesSrc), false, "styles.css must remove old purple radial gradient");
  assert.equal(/#6366f1|#8b5cf6|#4f46e5|#7c3aed/i.test(stylesSrc), false, "styles.css must contain zero stale purple hexes");
  assert.ok(/#app-shell\s*>\s*\.horizon-header[\s\S]*?display:\s*none\s*!important/.test(stylesSrc), "styles.css must scope desktop top header hide to #app-shell so info pages keep header");
  assert.ok(/\.reaction-popover\s*\{[\s\S]*?max-width:\s*calc\(100vw\s*-\s*16px\)/.test(stylesSrc), ".reaction-popover must clamp width on narrow viewports");
  assert.equal(/sion-air-mode/.test(w15Src) || /querySelectorAll\(["']\.view-section["']\)/.test(w15Src), false, "unified_wave15.js must delegate view switching and Air Mode to app.js");
  assert.equal(/Verified/i.test(aboutSrc.match(/id="verified-download-card"|Direct APK[\s\S]{0,160}/)?.[0] || ""), false, "about.html APK card must drop 'Verified' copy");
  assert.ok(appSrc.includes("post-actions-row"), "app.js must render single 4-action X.com post row");
  assert.equal(/Get Verified Android App/i.test(pwaHtmlSrc), false, "index.html must drop 'Verified' from Get Android App");
  assert.equal((pwaHtmlSrc.match(/class="dock-btn\b/g) || []).length, 6, "mobile bottom dock must have 6 compact icons (Home, Explore, Civic, Messages, Apps, Profile)");
  assert.ok(appSrc.includes('authRequired.has(nextView) && !isSignedIn()'), "switchView must gate Chat/Civic/Apps behind sign-in");
  assert.ok(appSrc.includes("scheduleRender("), "app.js must coalesce relay feed renders");
  assert.ok(!appSrc.includes('import jsQR from "./vendor/jsqr.js"'), "app.js must lazy-load jsQR");
  // Regression guard: executePairClaim must validate & import paired snapshot into live WASM engine BEFORE persisting or locking
  const pairClaimBlock = appSrc.match(/const executePairClaim = async[\s\S]{0,4000}?\n    \};/)?.[0] || "";
  assert.ok(pairClaimBlock.includes('import_vault_snapshot'), "executePairClaim must call import_vault_snapshot");
  assert.ok(
    pairClaimBlock.indexOf("import_vault_snapshot") < pairClaimBlock.indexOf('saveJsonStorage("vault_snapshot"'),
    "executePairClaim must import snapshot into live WASM engine BEFORE saving vault_snapshot"
  );
  assert.ok(pairClaimBlock.includes("await ensureEngineBooted()"), "executePairClaim must await ensureEngineBooted()");
  assert.equal(appSrc.includes("ensureEngineReady"), false, "app.js must never call undefined ensureEngineReady()");
  // Exactly 1 signNip01Event(profile.secretKeyHex call allowed (inside signWithGuardianOrLocal step 4)
  const directProfileSigns = (appSrc.match(/signNip01Event\(profile\.secretKeyHex/g) || []).length;
  assert.equal(directProfileSigns, 1, `Expected exactly 1 signNip01Event(profile.secretKeyHex (inside signWithGuardianOrLocal), found ${directProfileSigns}`);
  assert.ok(appSrc.includes("let openQrScannerRef = null;") && appSrc.includes("openQrScannerRef = openQrScanner;"), "app.js must hoist openQrScannerRef for btn-nc-scan-qr");
  assert.ok(appSrc.includes("verifyWebAuthnAssertionSignature") && appSrc.includes("gotRpHash"), "unlockWebBiometric must verify credential ID, rpIdHash, and signature");
  // Runtime WASM security checks: bounded kind:0 on cold-start, FROSTR Share #2 isolation, and locked vault fail closed
  {
    const wasmMod = await import("../web-pwa-nsite/public/wasm/civic_ffi_core.js");
    const wasmBytes = fs.readFileSync(path.resolve(__dirname, "../web-pwa-nsite/public/wasm/civic_ffi_core_bg.wasm"));
    await wasmMod.default({ module_or_path: wasmBytes });
    const c0 = new wasmMod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
    const k0 = JSON.parse(c0.dispatch(JSON.stringify({
      op: "sign_privacy_event",
      kind: 0,
      tags: [],
      content: JSON.stringify({ name: "Sira", display_name: "Sira", handle: "@sira" }),
      now_utc: 1767240000,
    })));
    assert.equal(k0.signed_event.kind, 0, "fresh WASM must sign bounded kind:0 metadata on cold-start");
    assert.throws(() => c0.dispatch(JSON.stringify({
      op: "sign_privacy_event",
      kind: 0,
      tags: [],
      content: "x".repeat(4097),
      now_utc: 1767240000,
    })), "fresh WASM must reject oversized kind:0 content (>4096 B)");
    assert.throws(() => c0.dispatch(JSON.stringify({
      op: "sign_privacy_event",
      kind: 0,
      tags: [["p", "a".repeat(64)]],
      content: "{}",
      now_utc: 1767240000,
    })), "fresh WASM must reject non-empty tags on kind:0 metadata");
    const c1 = new wasmMod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
    c1.dispatch(JSON.stringify({ op: "provision_vault_from_secret", primary_pin: "482910" }));
    assert.throws(() => c1.dispatch(JSON.stringify({
      op: "sign_privacy_event",
      kind: 0,
      tags: [],
      content: "{}",
      now_utc: 1767240000,
    })), /FROSTR cloud share unavailable/i, "FROSTR vault must not keep Share #2 locally");
    const snap = JSON.parse(c1.dispatch(JSON.stringify({ op: "export_vault_snapshot" }))).snapshot_json;
    const locked = new wasmMod.WasmCivicClient("IN-KA-BLR-W148", "tdr1v9q", 512);
    locked.dispatch(JSON.stringify({ op: "import_vault_snapshot", snapshot_json: snap }));
    assert.throws(() => locked.dispatch(JSON.stringify({
      op: "sign_privacy_event",
      kind: 0,
      tags: [],
      content: "{}",
      now_utc: 1767240000,
    })), /vault is locked/i, "fresh WASM must reject signing while vault is locked");
  }
  // Regression guard: reassigned Guardian handle sync & vault/Guardian-backed kind:0 profile publishing
  assert.ok(appSrc.includes("async function syncAssignedHandleFromGuardian"), "app.js must define syncAssignedHandleFromGuardian");
  assert.ok(appSrc.includes("/api/guardian/handles/by-pubkey?pubkey="), "app.js must query /api/guardian/handles/by-pubkey");
  assert.ok(appSrc.includes("async function publishProfileKind0"), "app.js must define publishProfileKind0");
  const saveProfileBlock = appSrc.match(/\$\("btn-save-profile"\)\?\.addEventListener\("click"[\s\S]{0,800}?\}\);/)?.[0] || "";
  assert.ok(saveProfileBlock.includes("publishProfileKind0()"), "#btn-save-profile must call publishProfileKind0()");
  assert.equal(saveProfileBlock.includes("if (profile.secretKeyHex)"), false, "#btn-save-profile must not silently skip kind:0 when secretKeyHex is empty");
  // Regression guard: Continue with Google surfaced on Sign In tab (#onb-step-1)
  const step1Block = pwaHtmlSrc.match(/<div id="onb-step-1"[\s\S]*?<\/div>\s*\n\s*<div id="onb-step-2"/)?.[0] || "";
  assert.ok(step1Block.includes('id="onb-signin-google"'), "#onb-step-1 must include #onb-signin-google button");
  assert.ok(appSrc.includes('$("onb-signin-google")?.addEventListener("click"'), "app.js must wire #onb-signin-google");
}

console.log("All Module 10 & SION Horizon assertions passed!");
