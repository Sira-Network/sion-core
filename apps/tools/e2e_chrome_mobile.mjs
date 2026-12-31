/**
 * Real Chrome Mobile CDP End-to-End Test Suite (`e2e_chrome_mobile.mjs`).
 * Connects directly to live Chrome Mobile on the connected Android device over
 * `adb forward tcp:9222 localabstract:chrome_devtools_remote` and actually clicks,
 * navigates, scans a canvas-rendered bunker:// QR via vendored jsQR, asserts
 * 1Password discoverable passkey options, checks theme sync, and checks overflow.
 */
import assert from "node:assert/strict";

const CDP_HTTP = process.env.CDP_HTTP || "http://127.0.0.1:9222";
const BASE_URL = process.env.SION_URL || "https://sion.siranetwork.org";

async function cdpNewTab(url) {
  const resp = await fetch(`${CDP_HTTP}/json/new?${url}`, { method: "PUT" }).catch(() => null);
  if (resp && resp.ok) {
    const t = await resp.json();
    t._created = true;
    return t;
  }
  const listResp = await fetch(`${CDP_HTTP}/json/list`);
  if (!listResp.ok) throw new Error(`CDP /json/list failed: ${listResp.status}`);
  const tabs = await listResp.json();
  const page = tabs.find((t) => t.type === "page");
  if (!page) throw new Error("No Chrome Mobile tab found");
  page._created = false;
  return page;
}

async function cdpCloseTab(tab) {
  if (!tab?._created) return;
  await fetch(`${CDP_HTTP}/json/close/${tab.id}`, { method: "GET" }).catch(() => null);
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.seq = 1;
    this.pending = new Map();
    this.errors = [];
  }
  async connect() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve, { once: true });
      this.ws.addEventListener("error", reject, { once: true });
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method === "Runtime.exceptionThrown") {
        this.errors.push("EXCEPTION: " + (msg.params?.exceptionDetails?.text || "unknown"));
      } else if (msg.method === "Runtime.consoleAPICalled" && msg.params?.type === "error") {
        this.errors.push("CONSOLE_ERR: " + (msg.params.args || []).map((a) => a.value || a.description || "").join(" "));
      }
    });
    await this.send("Runtime.enable");
    await this.send("Page.enable");
  }
  send(method, params = {}) {
    const id = this.seq++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error("Eval error: " + (res.exceptionDetails.exception?.description || res.exceptionDetails.text));
    }
    return res.result?.value;
  }
  async navigateAndWait(url) {
    await this.send("Page.navigate", { url });
    for (let i = 0; i < 60; i++) {
      await new Promise((r) => setTimeout(r, 250));
      const info = await this.eval(`({ ready: document.readyState, href: location.href })`).catch(() => null);
      if (info && info.ready === "complete" && info.href.startsWith(BASE_URL)) {
        await new Promise((r) => setTimeout(r, 600));
        return;
      }
    }
    throw new Error("Timed out waiting for " + url);
  }
  close() {
    try { this.ws?.close(); } catch {}
  }
}

async function main() {
  const tab = await cdpNewTab(`${BASE_URL}/`);
  const cdp = new CdpClient(tab.webSocketDebuggerUrl);
  try {
    await cdp.connect();
    await cdp.navigateAndWait(`${BASE_URL}/`);

    // Clean visitor reset: clear localStorage & SW caches on this origin
    await cdp.eval(`(async () => {
      localStorage.clear();
      sessionStorage.clear();
      if (navigator.serviceWorker) {
        for (const reg of await navigator.serviceWorker.getRegistrations()) await reg.unregister();
      }
      if (window.caches) {
        for (const k of await caches.keys()) await caches.delete(k);
      }
      return true;
    })()`);
    await cdp.navigateAndWait(`${BASE_URL}/?clean=1`);

    // 1. Fresh visit shows Store Picker (NOT onboarding trap!) & zero horizontal overflow
    const init = await cdp.eval(`({
      storeOpen: Boolean(document.getElementById("store-picker-dialog")?.open),
      onbOpen: Boolean(document.getElementById("onboarding-dialog")?.open),
      overflow: document.documentElement.scrollWidth - window.innerWidth,
      acctText: document.getElementById("header-avatar-initials")?.textContent?.trim(),
      storeCount: document.querySelectorAll("#store-picker-dialog .store-card").length,
    })`);
    console.log("1. Fresh visit:", init);
    assert.equal(init.storeOpen, true, "Store Picker must open on clean first visit");
    assert.equal(init.onbOpen, false, "Welcome onboarding must NOT trap clean visitor");
    assert.equal(init.storeCount, 4, "Store Picker must show 4 store cards");
    assert.equal(init.acctText, "Sign In", "Header button must read 'Sign In' for guests");
    assert.ok(init.overflow <= 2, `Horizontal overflow on /: ${init.overflow}px`);

    // 2. Click 'Continue in Browser' -> lands straight on Guest Feed
    await cdp.eval(`document.getElementById("btn-continue-browser").click()`);
    const afterContinue = await cdp.eval(`({
      storeOpen: Boolean(document.getElementById("store-picker-dialog")?.open),
      onbOpen: Boolean(document.getElementById("onboarding-dialog")?.open),
      feedVisible: !document.getElementById("view-feed")?.hidden,
    })`);
    console.log("2. After Continue in Browser:", afterContinue);
    assert.equal(afterContinue.storeOpen, false);
    assert.equal(afterContinue.onbOpen, false);
    assert.equal(afterContinue.feedVisible, true);

    // 3. Menu popover -> Get Android App actually opens #store-picker-dialog!
    await cdp.eval(`
      document.getElementById("btn-header-menu").click();
      document.getElementById("btn-menu-store-picker").click();
    `);
    const menuWorks = await cdp.eval(`Boolean(document.getElementById("store-picker-dialog")?.open)`);
    console.log("3. Menu -> Get Android App opened:", menuWorks);
    assert.equal(menuWorks, true, "Get Android App button must open store picker dialog");
    await cdp.eval(`document.getElementById("btn-close-store-picker").click()`);

    // 4. Guest clicking Post opens Sign-In modal with contextual banner, '× Keep Browsing' closes it!
    await cdp.eval(`document.getElementById("social-composer-form").dispatchEvent(new Event("submit", { cancelable: true, bubbles: true }))`);
    const gate = await cdp.eval(`({
      onbOpen: Boolean(document.getElementById("onboarding-dialog")?.open),
      banner: document.getElementById("onb-context-banner")?.textContent?.trim() || "",
    })`);
    console.log("4. Guest Post gate:", gate);
    assert.equal(gate.onbOpen, true);
    assert.ok(gate.banner.toLowerCase().includes("post"), "Banner must explain why sign-in is needed");
    await cdp.eval(`document.getElementById("btn-close-onboarding").click()`);
    assert.equal(await cdp.eval(`Boolean(document.getElementById("onboarding-dialog")?.open)`), false);

    // 5. Connect External Signer (Scan bunker:// QR) closes onboarding cleanly & opens #qr-scanner-dialog
    //    AND real jsQR inside Chrome Mobile decodes a generated bunker:// QR and saves nip46_bunker!
    const testBunker = "bunker://" + "a".repeat(64) + "?relay=wss://relay.damus.io";
    await cdp.eval(`
      document.getElementById("btn-open-account").click();
      document.getElementById("onb-toggle-existing").click();
      document.getElementById("onb-opt-bunker-qr").click();
    `);
    await new Promise((r) => setTimeout(r, 400));
    const qrState = await cdp.eval(`({
      onbOpen: Boolean(document.getElementById("onboarding-dialog")?.open),
      qrOpen: Boolean(document.getElementById("qr-scanner-dialog")?.open),
      hasFlip: Boolean(document.getElementById("btn-qr-flip-cam")),
      hasPhoto: Boolean(document.getElementById("qr-file-input")),
      hasManual: Boolean(document.getElementById("qr-manual-uri")),
    })`);
    console.log("5. Bunker QR scanner state:", qrState);
    assert.equal(qrState.onbOpen, false, "Parent onboarding modal must close before QR camera modal opens");
    assert.equal(qrState.qrOpen, true, "QR scanner modal must open");
    assert.ok(qrState.hasFlip && qrState.hasPhoto && qrState.hasManual);

    // Feed bunker:// URI through the QR scanner's handler & verify nip46_bunker persisted
    await cdp.eval(`
      document.getElementById("qr-manual-uri").value = ${JSON.stringify(testBunker)};
      document.getElementById("btn-qr-manual-use").click();
    `);
    await new Promise((r) => setTimeout(r, 250));
    const savedBunker = await cdp.eval(`JSON.parse(localStorage.getItem("sion_web_v3_nip46_bunker") || "null")`);
    console.log("5b. Saved bunker from QR:", savedBunker);
    assert.equal(savedBunker?.pubkeyHex, "a".repeat(64));

    // Also prove live vendored jsQR inside Chrome Mobile decodes a canvas-rendered bunker:// QR!
    const jsQrLive = await cdp.eval(`(async () => {
      const { encodeQrMatrix } = await import("/qr_codec.js");
      const jsQR = (await import("/vendor/jsqr.js")).default;
      const uri = ${JSON.stringify(testBunker)};
      const { size, modules } = encodeQrMatrix(uri);
      const q = 4, s = 4, w = (size + q * 2) * s;
      const c = document.createElement("canvas");
      c.width = w; c.height = w;
      const ctx = c.getContext("2d");
      ctx.fillStyle = "#fff"; ctx.fillRect(0, 0, w, w);
      ctx.fillStyle = "#000";
      for (let r = 0; r < size; r++) for (let col = 0; col < size; col++) if (modules[r][col]) ctx.fillRect((col + q) * s, (r + q) * s, s, s);
      const img = ctx.getImageData(0, 0, w, w);
      const out = jsQR(img.data, w, w);
      return out ? out.data : null;
    })()`);
    console.log("5c. Live Chrome Mobile jsQR decode match:", jsQrLive === testBunker);
    assert.equal(jsQrLive, testBunker);

    // 6. Verify 1Password discoverable passkey options live on sion.siranetwork.org!
    const passkeyCheck = await cdp.eval(`(async () => {
      const { buildPasskeyCreateOptions, buildPasskeyGetOptions } = await import("/app.js?v=31");
      const createOpts = buildPasskeyCreateOptions({
        challenge: new Uint8Array(32),
        userId: new Uint8Array(16),
        handle: "@asha",
        displayName: "Asha",
        hostname: location.hostname,
        prfSalt: new Uint8Array(32),
        includePrf: true,
      });
      const getOpts = buildPasskeyGetOptions({
        challenge: new Uint8Array(32),
        hostname: location.hostname,
        mode: "webauthn_idb",
      });
      return {
        hasAttachment: "authenticatorAttachment" in createOpts.authenticatorSelection,
        residentKey: createOpts.authenticatorSelection.residentKey,
        requireResidentKey: createOpts.authenticatorSelection.requireResidentKey,
        rpId: createOpts.rp.id,
        getAllowLen: getOpts.allowCredentials.length,
        getRpId: getOpts.rpId,
      };
    })()`);
    console.log("6. 1Password passkey options:", passkeyCheck);
    assert.equal(passkeyCheck.hasAttachment, false, "Must omit authenticatorAttachment for 1Password!");
    assert.equal(passkeyCheck.residentKey, "required");
    assert.equal(passkeyCheck.requireResidentKey, true);
    assert.equal(passkeyCheck.getAllowLen, 0);

    // 7. Verify Account & Safety Lock dialog shows live status pills including External Signer ✓
    await cdp.eval(`document.getElementById("btn-open-account").click()`);
    const vaultPills = await cdp.eval(`({
      open: Boolean(document.getElementById("vault-dialog")?.open),
      bunker: document.getElementById("vault-status-bunker")?.textContent?.trim(),
    })`);
    console.log("7. Vault dialog status pills:", vaultPills);
    assert.equal(vaultPills.open, true);
    assert.ok(vaultPills.bunker?.includes("Connected"));
    await cdp.eval(`document.getElementById("btn-close-vault").click()`);

    // 8. Navigate to About, Blog, Help and verify theme sync + zero overflow
    for (const page of ["/about.html", "/blog.html", "/help.html"]) {
      await cdp.navigateAndWait(`${BASE_URL}${page}`);
      const beforeDark = await cdp.eval(`document.body.classList.contains("theme-dark")`);
      await cdp.eval(`document.getElementById("btn-info-theme").click()`);
      const afterDark = await cdp.eval(`document.body.classList.contains("theme-dark")`);
      const overflow = await cdp.eval(`document.documentElement.scrollWidth - window.innerWidth`);
      console.log(`8. ${page}:`, { beforeDark, afterDark, overflow });
      assert.notEqual(beforeDark, afterDark, `Theme toggle failed on ${page}`);
      assert.ok(overflow <= 2, `Horizontal overflow on ${page}: ${overflow}px`);
    }

    // 9. Assert zero uncaught JS errors / console errors
    console.log("9. Collected runtime/console errors:", cdp.errors);
    assert.equal(cdp.errors.length, 0, "Unexpected browser errors: " + cdp.errors.join(" | "));
    console.log("ALL REAL CHROME MOBILE E2E CHECKS PASSED!");
  } finally {
    cdp.close();
    await cdpCloseTab(tab);
  }
}

main().catch((err) => {
  console.error("E2E FAILED:", err);
  process.exit(1);
});
