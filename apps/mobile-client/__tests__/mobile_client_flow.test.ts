import { base64ToUtf8, utf8ToBase64 } from "@civic/utils/base64";
import { CivicMobileClient, InMemoryCivicCoreBridge } from "../src/bridge/CivicMobileClient";
import { NodeRoleFlags } from "../src/bridge/NativeCivicCoreSpec";
import { CivicAppController } from "../src/state/CivicAppController";

describe("Nostr Civic V2 Mobile Client End-to-End State & Hardware Governor Flow", () => {
  test("BJ Fogg <2s QR cold-start vote -> FROSTR upgrade -> 9-cell dedup -> 22-lang voice -> thermal latch -> Duress Decoy wipe", async () => {
    const bridge = new InMemoryCivicCoreBridge();
    const client = new CivicMobileClient(bridge);
    const controller = new CivicAppController(client, "IN-KA-BLR-W148", "tdr1v9q");
    await controller.boot();

    // 1. <2s Cold-Start QR Poll Vote works immediately with zero account creation
    const voteJson = await controller.handleOneTapQrVote("aa".repeat(32), "fix_school_sewage");
    expect(JSON.parse(voteJson).kind).toBe(1018);
    expect(controller.getState().shineBannerMessage).toContain("IN-KA-BLR-W148");

    // 2. Citizen upgrades to 2-of-3 FROSTR Dual-PIN Vault
    const npub = await controller.provisionDualPinIdentity("583920", "911911");
    expect(npub).toHaveLength(64);
    expect(controller.getState().vaultMode).toBe("PRIMARY_CITIZEN");

    // 3. Submit Street Photo -> canonical kind:30880 issue created; cross-border photo triggers 1-tap cosign prompt
    const rawImg = Buffer.from("RIFF-WEBP-PROOF-1", "utf8").toString("base64");
    const firstPhoto = await controller.submitPhotoHazard({
      statutoryRuleId: "INFRA_SEWAGE_001",
      title: "Overflowing school drain",
      summary: "Raw sewage blocking gate",
      geohash7: "tdr1v9q",
      rawImageBase64: rawImg,
      rgbWidth: 36,
      rgbHeight: 32,
      rgbPreviewBase64: rawImg,
    });
    expect(firstPhoto.action).toBe("CREATED_CANONICAL_ISSUE");
    expect(controller.getState().issues).toHaveLength(1);

    const crossBorderDup = await controller.submitPhotoHazard({
      statutoryRuleId: "INFRA_SEWAGE_001",
      title: "Same drain from across street",
      summary: "Northern geohash neighbor",
      geohash7: "tdr1v9w",
      rawImageBase64: rawImg,
      rgbWidth: 36,
      rgbHeight: 32,
      rgbPreviewBase64: rawImg,
    });
    expect(crossBorderDup.action).toBe("PROMPT_ONE_TAP_COSIGN");
    expect(controller.getState().pendingDuplicateIssueId).toBe(firstPhoto.created_issue_id);

    const updatedCosigns = await controller.confirmOneTapCosignOnDuplicate();
    expect(updatedCosigns).toBe(2);

    // 4. 15-Second Kannada Vernacular Voice Report (`ಒಳಚರಂಡಿ` -> `INFRA_SEWAGE_001`)
    const knAudioB64 = Buffer.from("ನಮ್ಮ ರಸ್ತೆಯಲ್ಲಿ ಒಳಚರಂಡಿ ಒಡೆದಿದೆ", "utf8").toString("base64");
    await controller.submitVoiceHazard15s({
      bcp47Lang: "kn-IN",
      durationMs: 6200,
      audioMimeType: "audio/opus",
      audioBase64: knAudioB64,
    });
    expect(controller.getState().issues).toHaveLength(2);

    // 5. Local Privacy-Matched Ad Impression (requires verified 18+ age gate) -> 40 sats viewer + 20 sats Ward Street Bounty
    controller.verifyAgeByBirthYear(1990, 2026);
    await controller.viewLocalCivicAd("ad-blr-coffee-01");
    expect(controller.getState().wallet.wallet_balance_sats).toBe(40);
    expect(controller.getState().wallet.active_ward_bounty_funded_sats).toBe(20);

    // 6. Hardware Governor 38.0 C thermal cutoff + 1.5 C hysteresis + Offline Blackout Stage 4 survival
    const hotTick = await controller.onHardwareTelemetrySample({
      batteryPct: 75,
      isCharging: false,
      thermalCelsiusTenths: 384, // 38.4 C >= 38.0 C ceiling
      swarmRamUsedMb: 90,
      storageUsedMb: 200,
      radioLinkMode: "wifi",
    });
    expect(hotTick.paused_by_governor).toBe(true);
    expect(hotTick.manifest_beacon_dirty).toBe(true);

    // 37.0 C (> 36.5 C hysteresis floor) remains latched
    const warmHoldTick = await controller.onHardwareTelemetrySample({
      batteryPct: 75,
      isCharging: false,
      thermalCelsiusTenths: 370,
      swarmRamUsedMb: 90,
      storageUsedMb: 200,
      radioLinkMode: "wifi",
    });
    expect(warmHoldTick.paused_by_governor).toBe(true);

    // Cool to 36.2 C + ISP Blackout (`offline`) -> BLE Mule & IN865 LoRa Bridge survive on Stage 4!
    const blackoutTick = await controller.onHardwareTelemetrySample({
      batteryPct: 75,
      isCharging: false,
      thermalCelsiusTenths: 362,
      swarmRamUsedMb: 90,
      storageUsedMb: 200,
      radioLinkMode: "offline",
    });
    expect(blackoutTick.paused_by_governor).toBe(false);
    expect(blackoutTick.active_transport_stage).toBe(4);
    expect(blackoutTick.admitted_roles_mask & NodeRoleFlags.BLE_MESH_MULE).toBeTruthy();
    expect(blackoutTick.queued_in865_lora_frames).toBe(2);

    // 7. Coercion Duress PIN ("911911") -> wipes primary issues/wallet & boots Decoy Municipal Bulletin!
    const mode = await controller.unlockWithPin("911911");
    expect(mode).toBe("DECOY_READ_ONLY");
    expect(controller.getState().issues).toHaveLength(0);
    expect(controller.getState().decoyFeed).toHaveLength(2);
    await expect(controller.unlockWithPin("583920")).rejects.toThrow(/wiped/);
  });

  test("Hermes-safe pure-JS base64 matches Buffer across ASCII, Indic scripts, and emoji via @civic/* alias", () => {
    const samples = [
      "",
      "f",
      "fo",
      "RIFF-WEBP-SCRUBBED",
      "ನಮ್ಮ ರಸ್ತೆಯಲ್ಲಿ ಒಳಚರಂಡಿ ಒಡೆದಿದೆ",
      "सड़क पर सीवर ओवरफ्लो",
      "civic-pin-🚨-2026",
    ];
    for (const s of samples) {
      const encoded = utf8ToBase64(s);
      expect(encoded).toBe(Buffer.from(s, "utf8").toString("base64"));
      expect(base64ToUtf8(encoded)).toBe(s);
    }
    expect(() => base64ToUtf8("not*valid!base64")).toThrow(/Invalid base64/);
    // Strict RFC 4648 rejection: invalid chars at positions 2/3, mid-string/excess '=', bad padding bits.
    for (const bad of ["ab!d", "abc!", "ab=d", "ab=c", "ab!=", "ab====", "abc", "AB==", "AAB="]) {
      expect(() => base64ToUtf8(bad)).toThrow(/Invalid/);
    }
    // Strict RFC 3629 UTF-8 edge cases (overlongs, surrogates, > U+10FFFF, lead+ASCII) match Node Buffer.
    const utf8Probes: number[][] = [
      [0xc0, 0x80],
      [0xc1, 0x81],
      [0xe0, 0x80, 0x80],
      [0xf0, 0x80, 0x80, 0x80],
      [0xed, 0xa0, 0x80],
      [0xf4, 0x90, 0x80, 0x80],
      [0xf7, 0xbf, 0xbf, 0xbf],
      [0xc2, 0x41],
      [0xe0, 0x80, 0x41],
    ];
    for (const raw of utf8Probes) {
      const b64 = Buffer.from(raw).toString("base64");
      expect(base64ToUtf8(b64)).toBe(Buffer.from(raw).toString("utf8"));
    }
  });
});
