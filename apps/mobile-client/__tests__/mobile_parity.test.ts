import { CivicMobileClient, InMemoryCivicCoreBridge } from "../src/bridge/CivicMobileClient";
import { MOBILE_LANGUAGES, getMobileLanguageMeta, tMobile } from "../src/i18n/languages";
import { CivicAppController } from "../src/state/CivicAppController";
import { validateRelayUrl } from "../src/utils/relayUrl";

describe("Wave 8 Native Android Full Parity with Horizon PWA", () => {
  test("covers all 22 scheduled Indian languages + English with RTL flags and translated safety text", () => {
    expect(MOBILE_LANGUAGES).toHaveLength(23);
    const rtlCodes = MOBILE_LANGUAGES.filter((l) => l.dir === "rtl").map((l) => l.code).sort();
    expect(rtlCodes).toEqual(["ks-IN", "sd-IN", "ur-IN"]);
    for (const lang of MOBILE_LANGUAGES) {
      expect(getMobileLanguageMeta(lang.code).code).toBe(lang.code);
      expect(tMobile(lang.code, "tabFeed").length).toBeGreaterThan(0);
    }
    // Verify real non-English translations for safety notices (not just English fallback)
    expect(tMobile("hi-IN", "minorLockNotice")).not.toBe(tMobile("en-IN", "minorLockNotice"));
    expect(tMobile("ur-IN", "miniAppsSafety")).not.toBe(tMobile("en-IN", "miniAppsSafety"));
  });

  test("fail-closed ageTier, real WebRpcCommand names/shapes, Social CRUD, Polls, Chat, DMs, Audio, Gazette, Relays", async () => {
    const sentOps: string[] = [];
    const inner = new InMemoryCivicCoreBridge();
    const spyBridge = Object.assign(Object.create(Object.getPrototypeOf(inner)), inner, {
      async dispatchJsonRpc(commandJson: string): Promise<string> {
        const parsed = JSON.parse(commandJson) as { op?: string };
        if (parsed.op) sentOps.push(parsed.op);
        return inner.dispatchJsonRpc(commandJson);
      },
    }) as InMemoryCivicCoreBridge;
    const ctrl = new CivicAppController(new CivicMobileClient(spyBridge), "IN-KA-BLR-W148", "tdr1v9q");
    await ctrl.boot();
    await ctrl.provisionDualPinIdentity("445566", "998877");

    // Default MUST be fail-closed minor_under18 (blocks payouts & external relays before age verification)
    expect(ctrl.getState().ageTier).toBe("minor_under18");
    expect(() => ctrl.addBackupRelay("wss://backup.example.org")).toThrow(/under-18|locked/);
    await expect(ctrl.viewLocalCivicAd("ad-1")).rejects.toThrow(/under-18/);
    // Under-18 birth year keeps lock; adult birth year unlocks
    expect(ctrl.verifyAgeByBirthYear(2015, 2026)).toBe("minor_under18");
    expect(ctrl.verifyAgeByBirthYear(1990, 2026)).toBe("adult18_plus");

    // Visitor cross-ward social post + invalid likes/shares clamped
    ctrl.setActiveWard("IN-DL-NDL-W104", "ttnfv2n", "visitor");
    const p1 = ctrl.publishSocialPost({ text: "Old post", authorPubkeyHex: "11".repeat(32), likes: -5, shares: Number.NaN, createdAtUtc: 100 });
    expect(p1.likes).toBe(0);
    expect(p1.shares).toBe(0);
    ctrl.setActiveWard("IN-KA-BLR-W148", "tdr1v9q", "resident");
    const p2 = ctrl.publishSocialPost({ text: "Nearby popular post", authorPubkeyHex: "22".repeat(32), likes: 5, shares: 4, createdAtUtc: 200 });
    const p3 = ctrl.publishSocialPost({ text: "Newest high-like post", authorPubkeyHex: "33".repeat(32), wardId: "IN-MH-MUM-W01", geohash7: "te7u123", likes: 9, shares: 0, createdAtUtc: 300 });

    ctrl.toggleLikePost(p1.post_id);
    ctrl.addPostReply(p2.post_id, "Thanks for sharing!");
    ctrl.toggleFollowAuthor("22".repeat(32));
    expect(ctrl.getState().followingPubkeys).toEqual(["22".repeat(32)]);

    ctrl.setFeedSortMode("chronological");
    expect(ctrl.getSortedSocialPosts().map((p) => p.post_id)).toEqual([p3.post_id, p2.post_id, p1.post_id]);
    ctrl.setFeedSortMode("likes");
    expect(ctrl.getSortedSocialPosts().map((p) => p.post_id)).toEqual([p3.post_id, p2.post_id, p1.post_id]);
    ctrl.setFeedSortMode("location");
    expect(ctrl.getSortedSocialPosts()[0].post_id).toBe(p2.post_id);
    ctrl.setFeedSortMode("popularity");
    expect(ctrl.getSortedSocialPosts()[0].post_id).toBe(p2.post_id);

    // Encrypted group chat (real Rust op: encrypt_marmot_message returning MarmotGroupFrame)
    // and DMs: UI path uses vault-backed nip44_encrypt (no hardcoded secret key); explicit sk uses nip17_wrap_dm
    const room = await ctrl.createEncryptedGroupRoom("Street Safety");
    await ctrl.inviteGroupMember(room.room_id, "{\"kp\":\"mock\"}");
    await ctrl.sendGroupMessage(room.room_id, "Meet at park gate");
    await ctrl.sendGroupMessage(room.room_id, "Second rapid message");
    const roomMsgs = ctrl.getState().chatRooms[0].messages;
    expect(ctrl.getState().chatRooms[0].member_count).toBe(2);
    expect(roomMsgs[0].plaintext_utf8).toBe("Meet at park gate");
    expect(roomMsgs[0].msg_id).not.toBe(roomMsgs[1].msg_id);
    expect(roomMsgs[0].ciphertext_b64).toHaveLength(64);
    const vaultDm = await ctrl.sendDirectMessage("aa".repeat(32), "Vault DM");
    expect(vaultDm.wrapped_kind).toBe(44);
    const giftDm = await ctrl.sendDirectMessage("aa".repeat(32), "Gift DM", "22".repeat(32));
    expect(giftDm.wrapped_kind).toBe(1059);
    await expect(ctrl.sendDirectMessage("aa".repeat(32), "Bad sk", "bad")).rejects.toThrow(/64 hex/);
    expect(sentOps).toContain("encrypt_marmot_message");
    expect(sentOps).toContain("nip44_encrypt");
    expect(sentOps).toContain("nip17_wrap_dm");
    expect(sentOps).not.toContain("encrypt_marmot_room_message");
    expect(sentOps).not.toContain("get_transparency_summary");

    // Polls: invalid option must NOT burn vote; double-vote ignored
    const poll = ctrl.createCommunityPoll("Fix lights first?", ["North lane", "South lane"]);
    ctrl.voteCommunityPoll(poll.poll_id, "non-existent");
    expect(ctrl.getState().polls[0].voted_option_id).toBeNull();
    ctrl.voteCommunityPoll(poll.poll_id, "opt-1");
    expect(ctrl.getState().polls[0].options[0].votes).toBe(1);
    ctrl.voteCommunityPoll(poll.poll_id, "opt-2");
    expect(ctrl.getState().polls[0].options[1].votes).toBe(0);

    // Audio Room, Offline Gazette (rejects empty query, returns doc_key/ministry), Transparency
    const audio = await ctrl.createLiveAudioRoom("Ward Budget Talk");
    expect(audio.kind).toBe(30311);
    await expect(ctrl.searchOfflineGazette("   ")).rejects.toThrow(/keyword/);
    const hits = await ctrl.searchOfflineGazette("DPDP");
    expect(hits.length).toBeGreaterThanOrEqual(1);
    expect(hits[0].doc_key).toBeTruthy();
    expect(hits[0].ministry).toBeTruthy();
    const tr = await ctrl.refreshTransparencySummary();
    expect(tr.band_delay_secs).toBe(86400);

    // Relay URL validation (structural allow-by-construction public DNS)
    expect(() => validateRelayUrl("wss://backup.example.org/")).toThrow(/under-18|locked/);
    expect(validateRelayUrl("wss://backup.example.org/", { isMinor: false })).toBe("wss://backup.example.org");
    for (const bad of [
      "javascript:alert(1)",
      "http://insecure.example",
      "ws://remote.example/relay",
      "wss://u:p@relay.example",
      "wss://:@relay.example",
      "wss://relay.example.",
      "wss://169.254.169.254/relay",
      "wss://10.0.0.1/relay",
      "wss://198.18.0.1/relay",
      "wss://224.0.0.1/relay",
      "wss://[::ffff:127.0.0.1]/relay",
      "wss://[::ffff:169.254.169.254]/relay",
      "wss://[::ffff:10.0.0.1]/relay",
      "wss://[febf::1]/relay",
      "wss://[ff02::1]/relay",
      "wss://[64:ff9b::169.254.169.254]/relay",
      "wss://relay.local/relay",
      "wss://relay.internal/relay",
    ]) {
      expect(() => validateRelayUrl(bad, { isMinor: false })).toThrow();
    }
    expect(() => validateRelayUrl("wss://127.0.0.1./relay", { isMinor: true, originHost: "127.0.0.1", expectedProtocol: "wss:" })).toThrow(/trailing dot/);
    expect(() => validateRelayUrl("wss://127.0.0.1.\\relay", { isMinor: true, originHost: "127.0.0.1", expectedProtocol: "wss:" })).toThrow(/trailing dot/);
    expect(() => validateRelayUrl("ws://127.0.0.1:8080/relay", { isMinor: true, originHost: "127.0.0.1:8080", expectedProtocol: "wss:" })).toThrow(/scheme/);
    expect(() => validateRelayUrl("wss://127.0.0.1:8080/other?x=1", { isMinor: true, originHost: "127.0.0.1:8080", expectedProtocol: "wss:" })).toThrow(/Only the origin/);
    expect(validateRelayUrl("wss://example.com:443/relay", { isMinor: true, originHost: "example.com:443", expectedProtocol: "wss:" })).toBe("wss://example.com/relay");
    expect(validateRelayUrl("wss://203.0.113.10:8443/relay", { isMinor: true, originHost: "203.0.113.10:8443", expectedProtocol: "wss:" })).toBe("wss://203.0.113.10:8443/relay");

    ctrl.addBackupRelay("wss://backup.example.org");
    expect(ctrl.getState().customRelays).toEqual(["wss://backup.example.org"]);
    ctrl.setAgeTier("minor_under18");
    expect(ctrl.getState().customRelays).toEqual([]);
  });

  test("Self-Attack #5: Mini-App UTF-8 bounds, clock-rewind immunity, envelope strictness, and complete Duress wipe even on decoy fetch failure", async () => {
    const bridge = new InMemoryCivicCoreBridge();
    const client = new CivicMobileClient(bridge);
    const ctrl = new CivicAppController(client, "IN-KA-BLR-W148", "tdr1v9q");
    await ctrl.boot();
    await ctrl.provisionDualPinIdentity("112233", "911911");
    ctrl.verifyAgeByBirthYear(1990, 2026);

    ctrl.setLanguage("ur-IN");
    ctrl.setActiveWard("IN-DL-NDL-W104", "ttnfv2n", "visitor");
    ctrl.publishSocialPost({ text: "Sensitive post" });
    ctrl.toggleFollowAuthor("55".repeat(32));
    await ctrl.createEncryptedGroupRoom("Private Room");
    await ctrl.sendDirectMessage("66".repeat(32), "Hidden DM");
    await ctrl.createLiveAudioRoom("Hidden Room");
    await ctrl.searchOfflineGazette("RTI");
    ctrl.addBackupRelay("wss://backup.example.org");
    await ctrl.onHardwareTelemetrySample({
      batteryPct: 80,
      isCharging: false,
      thermalCelsiusTenths: 300,
      swarmRamUsedMb: 50,
      storageUsedMb: 100,
      radioLinkMode: "offline",
    });

    let clockMs = 1_700_000_000_000;
    ctrl.openMiniApp("ward-water-tracker", ["read_ward_geo"], () => clockMs);
    expect(ctrl.dispatchMiniAppRequest(JSON.stringify({ id: "1", method: "ward.get_coarse_geo" })).ok).toBe(true);
    expect(ctrl.dispatchMiniAppRequest(JSON.stringify({ id: "2", method: "export_nsec" })).ok).toBe(false);
    expect(ctrl.dispatchMiniAppRequest(JSON.stringify({ id: "3", method: "EXPORT_NSEC\u200b" })).ok).toBe(false);
    expect(ctrl.dispatchMiniAppRequest(JSON.stringify({ id: "4", method: "read_duress_pin", extra: true })).ok).toBe(false);
    expect(ctrl.dispatchMiniAppRequest(JSON.stringify({ id: "arr", method: "ward.get_coarse_geo", params: [1, 2, 3] })).ok).toBe(false);
    expect(ctrl.dispatchMiniAppRequest(JSON.stringify({ id: "   ", method: "ward.get_coarse_geo" })).ok).toBe(false);
    expect(ctrl.dispatchMiniAppRequest(JSON.stringify({ id: "5", method: "ward.get_coarse_geo" + "x".repeat(60) })).ok).toBe(false);
    // Multi-byte UTF-8 > 64 KiB even though JS .length < 65536
    const utf8Bomb = JSON.stringify({ id: "u8", method: "ward.get_coarse_geo", params: { p: "😀".repeat(20_000) } });
    expect(utf8Bomb.length).toBeLessThan(65_536);
    expect(ctrl.dispatchMiniAppRequest(utf8Bomb).ok).toBe(false);

    // Rate-limit clock rewind must NOT reset 60/min window
    clockMs += 120_000;
    for (let i = 0; i < 60; i++) {
      expect(ctrl.dispatchMiniAppRequest(JSON.stringify({ id: `r-${i}`, method: "ward.get_coarse_geo" })).ok).toBe(true);
    }
    clockMs -= 60_000;
    expect(ctrl.dispatchMiniAppRequest(JSON.stringify({ id: "r-61", method: "ward.get_coarse_geo" })).ok).toBe(false);

    // Simulate getDecoyNewsFeed throwing after duress wipe -> must STILL transition to DECOY_READ_ONLY!
    client.getDecoyNewsFeed = async () => { throw new Error("decoy fetch failed"); };
    const mode = await ctrl.unlockWithPin("911911");
    expect(mode).toBe("DECOY_READ_ONLY");
    const s = ctrl.getState();
    expect(s.wardId).toBe("IN-DEFAULT");
    expect(s.bazaarNotices).toHaveLength(0);
    expect(s.socialPosts).toHaveLength(0);
    expect(s.followingPubkeys).toHaveLength(0);
    expect(s.chatRooms).toHaveLength(0);
    expect(s.directMessages).toHaveLength(0);
    expect(s.polls).toHaveLength(0);
    expect(s.audioRooms).toHaveLength(0);
    expect(s.gazetteResults).toHaveLength(0);
    expect(s.customRelays).toHaveLength(0);
    expect(s.lastSwarmTick).toBeNull();
    expect(s.governorSliders.geohashShards).toEqual([]);
    expect(s.activeMiniAppId).toBeNull();
    expect(s.transparency).toBeNull();
    expect(s.ageTier).toBe("minor_under18");
    expect(s.language).toBe("en-IN");
    expect(s.decoyFeed).toHaveLength(2);
    expect(ctrl.dispatchMiniAppRequest(JSON.stringify({ id: "after", method: "ward.get_coarse_geo" })).ok).toBe(false);
    await expect(ctrl.provisionDualPinIdentity("777777", "888888")).rejects.toThrow(/decoy/);
    await expect(bridge.provisionCitizenVault("777777", "888888")).rejects.toThrow(/wiped/);
  });
});
