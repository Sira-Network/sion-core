"use strict";

// Wave 15 Unified Citizen Journey + Zero-Knowledge Encrypted Backup (.sion.enc)
// Strictly DOM-API-only (zero innerHTML). PBKDF2-SHA256 (600k) + AES-256-GCM via WebCrypto.

(function () {
  const $ = (id) => document.getElementById(id);
  const PBKDF2_ITERS = 600000;
  const MIN_PASSPHRASE_LEN = 12;
  const MAX_EXPORT_BYTES = 3.5 * 1024 * 1024;
  const MAX_BACKUP_BYTES = 5 * 1024 * 1024;
  const BACKUP_ALG = "PBKDF2-SHA256-600K+AES-256-GCM";
  const BACKUP_AAD = "sion-backup-v1|" + BACKUP_ALG;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function bufToB64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function b64ToBuf(b64) {
    const bin = atob(b64.trim());
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function deriveKey(pin, saltBytes) {
    const base = await crypto.subtle.importKey("raw", encoder.encode(pin), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations: PBKDF2_ITERS, hash: "SHA-256" },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encryptPayload(pin, obj) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(pin, salt);
    const pt = encoder.encode(JSON.stringify(obj));
    if (pt.byteLength > MAX_EXPORT_BYTES) {
      throw new Error("Backup exceeds 3.5 MiB pre-encryption cap");
    }
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: encoder.encode(BACKUP_AAD) },
      key,
      pt
    );
    return JSON.stringify({
      v: 1,
      alg: BACKUP_ALG,
      salt: bufToB64(salt),
      iv: bufToB64(iv),
      ct: bufToB64(ct),
      ts: Math.floor(Date.now() / 1000),
    });
  }

  async function decryptPayload(pin, envelopeStr) {
    if (envelopeStr.length > MAX_BACKUP_BYTES) {
      throw new Error("Encrypted payload exceeds 5 MiB cap");
    }
    const env = JSON.parse(envelopeStr);
    if (!env || env.v !== 1 || env.alg !== BACKUP_ALG || !env.salt || !env.iv || !env.ct) {
      throw new Error("Invalid backup envelope");
    }
    const saltBytes = b64ToBuf(env.salt);
    const ivBytes = b64ToBuf(env.iv);
    const ctBytes = b64ToBuf(env.ct);
    if (saltBytes.length !== 16 || ivBytes.length !== 12 || ctBytes.length < 16) {
      throw new Error("Malformed encryption parameters");
    }
    const key = await deriveKey(pin, saltBytes);
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: ivBytes, additionalData: encoder.encode(BACKUP_AAD) },
      key,
      ctBytes
    );
    return JSON.parse(decoder.decode(pt));
  }

  const SAFE_BACKUP_KEY_PREFIXES = [
    "sion_web_v3_profile",
    "sion_web_v3_prefs",
    "sion_web_v3_following",
    "sion_web_v3_replies",
    "sion_web_v3_custom_relays",
    "sion_web_v3_liked",
    "sion_web_v3_reposted",
    "sion_web_v3_pollVotes",
    "sion_web_v3_enabled_modules",
    "sion_web_v3_vault_snapshot",
    "sion_web_v3_guardian_npub",
    "sion_web_v3_local_sk_vault",
    "sion_web_v3_pins",
    "sion_web_v3_has_duress_pin",
    "sion_web_v3_onboarding_v2_done",
  ];

  function hasSignedInAccount() {
    try {
      if (localStorage.getItem("sion_web_v3_vault_snapshot")) return true;
      if (localStorage.getItem("sion_web_v3_local_sk_vault")) return true;
      if (localStorage.getItem("sion_web_v3_onboarding_v2_done") === "true") return true;
      if (localStorage.getItem("sion_web_v3_nip46_bunker")) return true;
      if (localStorage.getItem("sion_web_v3_use_nip07") === "true") return true;
    } catch {}
    return false;
  }

  function snapshotLocalData() {
    const entries = {};
    for (const k of SAFE_BACKUP_KEY_PREFIXES) {
      const v = localStorage.getItem(k);
      if (v !== null) entries[k] = v;
    }
    return { app: "sion", exported_at: new Date().toISOString(), entries };
  }

  function restoreLocalData(data) {
    if (!data || data.app !== "sion" || typeof data.entries !== "object" || !data.entries) {
      throw new Error("Unexpected backup contents");
    }
    const prev = {};
    const applied = [];
    try {
      for (const [k, v] of Object.entries(data.entries)) {
        if (SAFE_BACKUP_KEY_PREFIXES.includes(k) && typeof v === "string" && v.length <= 512 * 1024) {
          prev[k] = localStorage.getItem(k);
          applied.push(k);
          localStorage.setItem(k, v);
        }
      }
    } catch (err) {
      for (const k of applied) {
        if (prev[k] === null) localStorage.removeItem(k);
        else localStorage.setItem(k, prev[k]);
      }
      throw err;
    }
    return applied.length;
  }

  function isSessionUnlocked() {
    const shell = $("app-shell");
    return Boolean(shell && !shell.hidden);
  }

  function switchToView(viewName) {
    if (typeof window.__sionSwitchView === "function") {
      return window.__sionSwitchView(viewName);
    }
    return false;
  }

  function handleDeepLinks() {
    const h = location.hash;
    if (h === "#bazaar-promote") {
      if (!switchToView("bazaar")) return;
      const seg = document.querySelector('[data-seg-group="bazaar"] [data-seg-target="bazaar-promote"]');
      if (seg) seg.click();
      const target = $("bazaar-promote");
      if (target && !target.hidden) target.scrollIntoView({ behavior: "smooth" });
    } else if (h === "#official-desk") {
      switchToView("official-desk");
    }
  }

  function init() {
    // Air Mode & Official Desk navigation are owned solely by app.js (switchView / applyThemeAndSenior).
    document.querySelectorAll("[data-w15-off]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.getAttribute("data-w15-off");
        ["verify", "apply", "propose"].forEach((k) => {
          const el = $(`w15-off-${k}`);
          if (el) el.hidden = k !== key;
        });
      });
    });

    // 3. Promote My Shop live 40/40/20 split calculator
    const budgetInp = $("w15-shop-budget");
    const splitEl = $("w15-split-preview");
    function updateSplit() {
      if (!budgetInp || !splitEl) return;
      const v = Math.max(0, Number(budgetInp.value) || 0);
      splitEl.textContent = `Split: ₹${Math.round(v * 0.4).toLocaleString("en-IN")} Neighbors · ₹${Math.round(v * 0.4).toLocaleString("en-IN")} Helper Phones · ₹${Math.round(v * 0.2).toLocaleString("en-IN")} Street Repair`;
    }
    if (budgetInp) budgetInp.addEventListener("input", updateSplit);
    const promForm = $("w15-promote-form");
    if (promForm) {
      promForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const st = $("w15-promote-status");
        if (st) st.textContent = `Saved promotion preview for "${$("w15-shop-name").value.trim()}" (Preview mode — payments are currently paused).`;
      });
    }

    // 4. Official Desk live backend hooks (/api/ops/v1/*)
    const loadWardsBtn = $("w15-btn-load-wards");
    if (loadWardsBtn) {
      loadWardsBtn.addEventListener("click", async () => {
        const st = $("w15-wards-status");
        try {
          const res = await fetch("/api/ops/v1/wards", { cache: "no-store" });
          if (!res.ok) {
            st.textContent = `Could not load wards (HTTP ${res.status}).`;
            return;
          }
          const j = await res.json();
          const filter = ($("w15-ward-filter")?.value || "").trim().toUpperCase();
          const list = (j.wards || []).filter((w) => !filter || w.code.includes(filter));
          st.textContent = list.length
            ? `Active wards (${list.length}): ` + list.map((w) => `${w.code} ${w.name} [Owner: ${w.owner_name}]`).join(" · ")
            : "No matching wards found.";
        } catch (err) {
          st.textContent = `Could not load wards: ${String(err)}`;
        }
      });
    }

    const verForm = $("w15-verify-form");
    if (verForm) {
      verForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (typeof window.__sionRequireSignedIn === "function" && !window.__sionRequireSignedIn("Sign in or create an account to submit to Official Desk.")) return;
        const st = $("w15-ver-status");
        try {
          const res = await fetch("/api/ops/v1/verified/apply", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              name: $("w15-ver-name").value.trim(),
              badge_type: $("w15-ver-type").value,
              area: $("w15-ver-area").value.trim(),
              proof_summary: $("w15-ver-proof").value.trim(),
            }),
          });
          const j = await res.json();
          st.textContent = res.ok ? `Submitted! Ref ${j.id} — awaiting Operator review.` : `Error: ${j.error || res.status}`;
          if (res.ok) verForm.reset();
        } catch (err) {
          st.textContent = `Network error: ${String(err)}`;
        }
      });
    }

    const propForm = $("w15-prop-form");
    if (propForm) {
      propForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (typeof window.__sionRequireSignedIn === "function" && !window.__sionRequireSignedIn("Sign in or create an account to submit to Official Desk.")) return;
        const st = $("w15-prop-status");
        try {
          const res = await fetch("/api/ops/v1/wards/proposals", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              state: $("w15-prop-state").value.trim(),
              city: $("w15-prop-city").value.trim(),
              name: $("w15-prop-name").value.trim(),
              proposed_code: $("w15-prop-code").value.trim(),
            }),
          });
          const j = await res.json();
          st.textContent = res.ok ? `Proposal sent! Ref ${j.id} — awaiting Operator approval.` : `Error: ${j.error || res.status}`;
          if (res.ok) propForm.reset();
        } catch (err) {
          st.textContent = `Network error: ${String(err)}`;
        }
      });
    }

    // 5. Real WebCrypto Zero-Knowledge Encrypted Backup (.sion.enc) & Device-Link Pairing
    const backupSt = $("w15-backup-status");
    const getPin = () => String($("w15-backup-pin")?.value || "");
    const clearPin = () => { if ($("w15-backup-pin")) $("w15-backup-pin").value = ""; };

    const expBtn = $("w15-btn-export-enc");
    if (expBtn) {
      expBtn.addEventListener("click", async () => {
        if (!isSessionUnlocked() || !hasSignedInAccount()) {
          backupSt.textContent = "Sign in and unlock your account before exporting a backup.";
          return;
        }
        const pin = getPin();
        if (pin.length < MIN_PASSPHRASE_LEN) {
          backupSt.textContent = `Enter a strong Backup Passphrase of at least ${MIN_PASSPHRASE_LEN} characters first.`;
          return;
        }
        try {
          const blobStr = await encryptPayload(pin, snapshotLocalData());
          clearPin();
          const blob = new Blob([blobStr], { type: "application/octet-stream" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = `sion-backup-${new Date().toISOString().slice(0, 10)}.sion.enc`;
          a.click();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          backupSt.textContent = "Encrypted backup (.sion.enc) downloaded and passphrase cleared. Neither Google nor SiON can read it.";
        } catch (err) {
          clearPin();
          backupSt.textContent = `Encryption failed: ${String(err)}`;
        }
      });
    }

    const impInp = $("w15-import-enc");
    if (impInp) {
      impInp.addEventListener("change", async () => {
        if (!isSessionUnlocked()) {
          backupSt.textContent = "Unlock your account before restoring a backup.";
          impInp.value = "";
          return;
        }
        const file = impInp.files && impInp.files[0];
        if (!file) return;
        const pin = getPin();
        if (pin.length < MIN_PASSPHRASE_LEN) {
          backupSt.textContent = `Enter your Backup Passphrase (${MIN_PASSPHRASE_LEN}+ chars) before restoring.`;
          impInp.value = "";
          return;
        }
        if (file.size > MAX_BACKUP_BYTES) {
          backupSt.textContent = "Backup file exceeds 5 MiB safety limit.";
          impInp.value = "";
          clearPin();
          return;
        }
        try {
          const text = await file.text();
          const data = await decryptPayload(pin, text);
          const restored = restoreLocalData(data);
          backupSt.textContent = `Restored ${restored} encrypted record(s). Refresh page to apply.`;
        } catch {
          backupSt.textContent = "Wrong passphrase, tampered file, or storage full — restore blocked safely.";
        } finally {
          impInp.value = "";
          clearPin();
        }
      });
    }

    const pairCreate = $("w15-btn-pair-create");
    if (pairCreate) {
      pairCreate.addEventListener("click", async () => {
        if (!isSessionUnlocked()) {
          backupSt.textContent = "Unlock your account before creating a device-link code.";
          return;
        }
        const pin = getPin();
        if (pin.length < MIN_PASSPHRASE_LEN) {
          backupSt.textContent = `Enter a strong Pairing Passphrase (${MIN_PASSPHRASE_LEN}+ chars) first.`;
          return;
        }
        try {
          $("w15-pair-box").value = await encryptPayload(pin, snapshotLocalData());
          clearPin();
          backupSt.textContent = "Encrypted device-link code ready. Copy/paste on your 2nd device with the same passphrase.";
        } catch (err) {
          clearPin();
          backupSt.textContent = `Failed to create code: ${String(err)}`;
        }
      });
    }

    const pairImp = $("w15-btn-pair-import");
    if (pairImp) {
      pairImp.addEventListener("click", async () => {
        if (!isSessionUnlocked()) {
          backupSt.textContent = "Unlock your account before linking a device.";
          return;
        }
        const pin = getPin();
        const raw = ($("w15-pair-box")?.value || "").trim();
        if (pin.length < MIN_PASSPHRASE_LEN || !raw) {
          backupSt.textContent = `Enter the Pairing Passphrase (${MIN_PASSPHRASE_LEN}+ chars) and paste the encrypted device-link code.`;
          return;
        }
        if (raw.length > MAX_BACKUP_BYTES) {
          backupSt.textContent = "Device-link code exceeds 5 MiB safety limit.";
          clearPin();
          return;
        }
        try {
          const data = await decryptPayload(pin, raw);
          const n = restoreLocalData(data);
          backupSt.textContent = `Device linked! Synced ${n} record(s). Refresh page to load.`;
        } catch {
          backupSt.textContent = "Wrong passphrase or invalid device-link code.";
        } finally {
          clearPin();
        }
      });
    }

    const gdriveBtn = $("w15-btn-gdrive-toggle");
    if (gdriveBtn) {
      gdriveBtn.disabled = true;
      gdriveBtn.textContent = "Cloud Drive Backup (Coming Soon)";
      gdriveBtn.addEventListener("click", () => {
        backupSt.textContent = "Automatic cloud backup is coming soon. You can download your encrypted backup file (.sion.enc) and save it anywhere you prefer.";
      });
    }

    window.addEventListener("hashchange", handleDeepLinks);
    handleDeepLinks();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
