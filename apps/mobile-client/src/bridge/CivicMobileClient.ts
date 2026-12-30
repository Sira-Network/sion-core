import { base64ToUtf8 } from "../utils/base64";
import {
  BazaarNoticeDto,
  ChatRoomDto,
  CommunityPollDto,
  DecoyNewsItemDto,
  DirectMessageDto,
  GazetteEntryDto,
  GroundIssueSummary,
  LiveAudioRoomDto,
  MediaIntakeOutcomeDto,
  NativeCivicCoreModule,
  NodeRoleFlags,
  RadioLinkMode,
  ReporterRole,
  RtiAndSyndicationExportDto,
  SocialPostDto,
  SwarmTickOutcomeDto,
  TransparencySummaryDto,
  UnlockStatusDto,
  WalletAndYieldSummaryDto,
} from "./NativeCivicCoreSpec";

export interface GovernorSliderConfig {
  storageQuotaMb: number;
  minBatteryPct: number;
  runWhenCharging: boolean;
  maxThermalCelsiusTenths: number;
  maxRamMb: number;
  unmeteredWifiOnly: boolean;
  dailyCellularCapMb: number;
  rolesMask: number;
  geohashShards: string[];
}

/**
 * Deterministic in-process mirror of `CivicFfiHandle` used when running Jest unit tests
 * or previewing UI flows on a desktop machine without JNI/XCFramework loaded.
 */
export class InMemoryCivicCoreBridge implements NativeCivicCoreModule {
  private wardId = "IN-KA-BLR-W148";
  private defaultGeohash7 = "tdr1v9q";
  private primaryPin: string | null = null;
  private duressPin: string | null = null;
  private primaryWiped = false;
  private decoyActive = false;
  private activeNpubHex: string = "a9".repeat(32);
  private thermalLatched = false;
  private governorConfig: GovernorSliderConfig = {
    storageQuotaMb: 2048,
    minBatteryPct: 35,
    runWhenCharging: true,
    maxThermalCelsiusTenths: 380,
    maxRamMb: 256,
    unmeteredWifiOnly: true,
    dailyCellularCapMb: 50,
    rolesMask:
      NodeRoleFlags.WARD_CACHE |
      NodeRoleFlags.BLOSSOM_MIRROR |
      NodeRoleFlags.CVM_AI_WORKER |
      NodeRoleFlags.BLE_MESH_MULE |
      NodeRoleFlags.LORA_VMN_BRIDGE,
    geohashShards: ["tdr1v"],
  };
  private seenPhotoSignatures = new Map<string, string>();
  private issues = new Map<string, GroundIssueSummary>();
  private chatRooms = new Map<string, ChatRoomDto>();
  private directMessages: DirectMessageDto[] = [];
  private polls = new Map<string, CommunityPollDto>();
  private audioRooms: LiveAudioRoomDto[] = [];
  private walletBalanceSats = 0;
  private wardBountySats = 0;

  async initRuntime(wardId: string, defaultGeohash7: string, storageQuotaMb: number): Promise<void> {
    this.wardId = wardId;
    this.defaultGeohash7 = defaultGeohash7;
    this.governorConfig.storageQuotaMb = Math.min(15360, Math.max(50, storageQuotaMb));
  }

  async castColdStartPollVote(pollIdHex: string, optionCode: string, nowUtc: number): Promise<string> {
    this.assertNotDecoy();
    return JSON.stringify({
      kind: 1018,
      pubkey: this.activeNpubHex,
      created_at: nowUtc,
      tags: [
        ["e", pollIdHex],
        ["response", optionCode],
        ["ward", this.wardId],
        ["g", this.defaultGeohash7],
      ],
      content: "",
    });
  }

  async provisionCitizenVault(primaryPin: string, duressPin: string): Promise<string> {
    if (primaryPin === duressPin) {
      throw new Error("Primary PIN and Duress PIN must not be identical");
    }
    if (primaryPin.length < 4 || duressPin.length < 4) {
      throw new Error("PIN must be between 4 and 32 ASCII characters");
    }
    if (this.primaryWiped || this.decoyActive) {
      throw new Error("vault has been cryptographically wiped; restart app to provision a new identity");
    }
    this.primaryPin = primaryPin;
    this.duressPin = duressPin;
    this.primaryWiped = false;
    this.decoyActive = false;
    this.activeNpubHex = "24653eac434488002cc06bbfb7f10fe18991e35f9fe4302dbea6d2353dc0ab1c";
    return this.activeNpubHex;
  }

  async unlockWithPin(pin: string, _storageDirPath: string | null): Promise<UnlockStatusDto> {
    if (this.duressPin !== null && pin === this.duressPin) {
      this.primaryWiped = true;
      this.decoyActive = true;
      this.primaryPin = null;
      this.duressPin = null;
      this.activeNpubHex = "";
      this.wardId = "IN-DEFAULT";
      this.defaultGeohash7 = "tdr1v9q";
      this.thermalLatched = false;
      this.governorConfig.geohashShards = [];
      this.seenPhotoSignatures.clear();
      this.issues.clear();
      this.chatRooms.clear();
      this.directMessages = [];
      this.polls.clear();
      this.audioRooms = [];
      this.walletBalanceSats = 0;
      this.wardBountySats = 0;
      return {
        mode: "DECOY_READ_ONLY",
        primary_wiped: true,
        decoy_headlines_count: 2,
        active_npub_xonly_hex: null,
      };
    }
    if (this.primaryWiped) {
      throw new Error("primary citizen vault is locked or has been cryptographically wiped");
    }
    if (this.primaryPin !== null && pin === this.primaryPin) {
      this.decoyActive = false;
      return {
        mode: "PRIMARY_CITIZEN",
        primary_wiped: false,
        decoy_headlines_count: 0,
        active_npub_xonly_hex: this.activeNpubHex,
      };
    }
    throw new Error("PIN authentication failed");
  }

  async submitPhotoReport(
    statutoryRuleId: string,
    title: string,
    summary: string,
    geohash7: string,
    rawImageBase64: string,
    _rgbWidth: number,
    _rgbHeight: number,
    rgbPreviewBase64: string,
    nowUtc: number
  ): Promise<MediaIntakeOutcomeDto> {
    this.assertNotDecoy();
    const cellPrefix5 = geohash7.slice(0, 5);
    const dedupKey = `${cellPrefix5}:${statutoryRuleId}:${rgbPreviewBase64.slice(0, 24)}`;
    const existingId = this.seenPhotoSignatures.get(dedupKey);
    const pseudoHash = this.hexDigest(rawImageBase64);
    const dhashHex = pseudoHash.slice(0, 16);

    if (existingId) {
      return {
        action: "PROMPT_ONE_TAP_COSIGN",
        matched_existing_issue_id: existingId,
        created_issue_id: null,
        blossom_sha256_hex: pseudoHash,
        dhash_hex: dhashHex,
        signed_nostr_event_json: null,
      };
    }

    const issueId = `issue-${this.wardId}-${geohash7}-${pseudoHash.slice(0, 10)}`;
    this.seenPhotoSignatures.set(dedupKey, issueId);
    const activeDepts =
      statutoryRuleId === "INFRA_SEWAGE_001"
        ? ["BWSSB_Executive_Engineer", "BBMP_Ward_Health_Officer"]
        : ["BBMP_Road_Infrastructure_AE", "BWSSB_Pipeline_Restoration_Cell"];

    const issue: GroundIssueSummary = {
      issue_id: issueId,
      ward_id: this.wardId,
      geohash_7: geohash7,
      statutory_rule_id: statutoryRuleId,
      title,
      summary,
      stage: "REPORTED",
      created_at_utc: nowUtc,
      sla_deadline_utc: null,
      official_silent_on_breach: false,
      cosign_count: 1,
      active_departments: activeDepts,
      bottleneck_desk: null,
    };
    this.issues.set(issueId, issue);

    return {
      action: "CREATED_CANONICAL_ISSUE",
      matched_existing_issue_id: null,
      created_issue_id: issueId,
      blossom_sha256_hex: pseudoHash,
      dhash_hex: dhashHex,
      signed_nostr_event_json: JSON.stringify({
        kind: 30880,
        pubkey: this.activeNpubHex,
        created_at: nowUtc,
        content: JSON.stringify(issue),
      }),
    };
  }

  async submitVernacularVoiceReport(
    bcp47Lang: string,
    geohash7: string,
    durationMs: number,
    _audioMimeType: string,
    audioBase64: string,
    nowUtc: number
  ): Promise<string> {
    this.assertNotDecoy();
    if (durationMs <= 0 || durationMs > 15000) {
      throw new Error(`Voice note duration ${durationMs}ms exceeds 15,000ms limit`);
    }
    const decodedText = base64ToUtf8(audioBase64);
    const isSewage =
      decodedText.includes("ಒಳಚರಂಡಿ") ||
      decodedText.includes("सीवर") ||
      decodedText.includes("சாக்கடை") ||
      decodedText.toLowerCase().includes("sewage");
    const ruleId = isSewage ? "INFRA_SEWAGE_001" : "INFRA_POTHOLE_002";
    const issueId = `issue-voice-${this.hexDigest(audioBase64).slice(0, 12)}`;

    const issue: GroundIssueSummary = {
      issue_id: issueId,
      ward_id: this.wardId,
      geohash_7: geohash7,
      statutory_rule_id: ruleId,
      title: `[${bcp47Lang}] ${isSewage ? "sewage overflow" : "dangerous road excavation"}`,
      summary: decodedText,
      stage: "REPORTED",
      created_at_utc: nowUtc,
      sla_deadline_utc: null,
      official_silent_on_breach: false,
      cosign_count: 1,
      active_departments: isSewage
        ? ["BWSSB_Executive_Engineer", "BBMP_Ward_Health_Officer"]
        : ["BBMP_Road_Infrastructure_AE"],
      bottleneck_desk: null,
    };
    this.issues.set(issueId, issue);
    return JSON.stringify({ issue, kind: 30880, pubkey: this.activeNpubHex });
  }

  async tickHardwareGovernor(
    batteryPct: number,
    isCharging: boolean,
    thermalCelsiusTenths: number,
    swarmRamUsedMb: number,
    _storageUsedMb: number,
    radioLinkMode: RadioLinkMode,
    nowUtc: number
  ): Promise<SwarmTickOutcomeDto> {
    const maxT = this.governorConfig.maxThermalCelsiusTenths;
    const resumeT = maxT - 15; // 1.5 C hysteresis
    const prevPaused = this.thermalLatched;

    if (thermalCelsiusTenths >= maxT) {
      this.thermalLatched = true;
    } else if (this.thermalLatched && thermalCelsiusTenths <= resumeT) {
      this.thermalLatched = false;
    }

    const batteryOk =
      batteryPct >= this.governorConfig.minBatteryPct ||
      (isCharging && this.governorConfig.runWhenCharging);
    const ramOk = swarmRamUsedMb < this.governorConfig.maxRamMb;

    let admitted = 0;
    if (!this.thermalLatched && batteryOk && ramOk) {
      if (radioLinkMode === "wifi") {
        admitted = this.governorConfig.rolesMask;
      } else if (radioLinkMode === "offline") {
        admitted =
          this.governorConfig.rolesMask &
          (NodeRoleFlags.BLE_MESH_MULE | NodeRoleFlags.LORA_VMN_BRIDGE);
      } else if (!this.governorConfig.unmeteredWifiOnly) {
        admitted = this.governorConfig.rolesMask;
      }
    }

    const paused = admitted === 0;
    const dirty = prevPaused !== this.thermalLatched;
    const stage: 1 | 2 | 3 | 4 = radioLinkMode === "offline" ? 4 : 1;

    return {
      admitted_roles_mask: admitted,
      paused_by_governor: paused,
      manifest_beacon_dirty: dirty,
      signed_manifest_event_json: dirty
        ? JSON.stringify({ kind: 33885, created_at: nowUtc, status: paused ? "paused" : "active" })
        : null,
      active_transport_stage: stage,
      selected_endpoint_uri:
        stage === 4
          ? "ble+in865://street-blackout-mesh"
          : "webrtc+cep41://local-ward-cache-swarm",
      pruned_stale_streams: 0,
      queued_in865_lora_frames: stage === 4 ? this.issues.size : 0,
    };
  }

  async dispatchJsonRpc(commandJson: string): Promise<string> {
    const cmd = JSON.parse(commandJson) as Record<string, unknown>;
    switch (cmd.op) {
      case "get_protocol_info":
        return JSON.stringify({
          protocol_version: "2.0.0",
          ward_id: this.wardId,
          default_geohash_7: this.defaultGeohash7,
          active_npub_hex: this.decoyActive ? null : this.activeNpubHex,
        });
      case "list_ward_issues":
        this.assertNotDecoy();
        return JSON.stringify({ issues: Array.from(this.issues.values()) });
      case "get_decoy_news_feed":
        return JSON.stringify({
          decoy_news: [
            {
              item_id: "decoy-01",
              ward_id: this.wardId,
              headline: "Monthly Horticulture & Composting Drive",
              summary: "Free saplings distributed Saturday morning at Ward Park.",
              published_at_utc: 1766030400,
            },
            {
              item_id: "decoy-02",
              ward_id: this.wardId,
              headline: "Library Reading Room Weekend Timings",
              summary: "Public reading hall open 8 AM to 8 PM.",
              published_at_utc: 1766034000,
            },
          ] satisfies DecoyNewsItemDto[],
        });
      case "one_tap_cosign": {
        this.assertNotDecoy();
        const id = String(cmd.issue_id ?? "");
        const item = this.issues.get(id);
        if (!item) {
          throw new Error(`Unknown issue ${id}`);
        }
        item.cosign_count += 1;
        return JSON.stringify({ cosign_count: item.cosign_count });
      }
      case "settle_ad_view": {
        this.assertNotDecoy();
        this.walletBalanceSats += 40;
        this.wardBountySats += 20;
        return JSON.stringify({
          nutzap_p2pk_pubkey_hex: "02" + "ab".repeat(32),
          wallet_balance_sats: this.walletBalanceSats,
          cvm_earned_units: 12,
          active_ward_bounty_funded_sats: this.wardBountySats,
        } satisfies WalletAndYieldSummaryDto);
      }
      case "update_governor_sliders": {
        this.assertNotDecoy();
        const partial = cmd.config as Partial<GovernorSliderConfig>;
        this.governorConfig = { ...this.governorConfig, ...partial };
        return JSON.stringify({ updated: true, config: this.governorConfig });
      }
      case "get_wallet_summary":
        return JSON.stringify({
          nutzap_p2pk_pubkey_hex: "02" + "ab".repeat(32),
          wallet_balance_sats: this.walletBalanceSats,
          cvm_earned_units: 12,
          active_ward_bounty_funded_sats: this.wardBountySats,
        } satisfies WalletAndYieldSummaryDto);
      case "create_whistleblower_room": {
        this.assertNotDecoy();
        const roomId = String(cmd.room_id ?? "");
        const now = Number(cmd.now_utc ?? Math.floor(Date.now() / 1000));
        if (!roomId) throw new Error("room_id is required");
        const hTag = this.hexDigest(`h:${roomId}`).slice(0, 64);
        const room: ChatRoomDto = {
          room_id: roomId,
          title: roomId,
          invite_code: `INV-${hTag.slice(0, 6).toUpperCase()}`,
          member_count: 1,
          messages: [],
          created_at_utc: now,
        };
        this.chatRooms.set(roomId, room);
        return JSON.stringify({ blinded_h_tag: hTag });
      }
      case "invite_marmot_member": {
        this.assertNotDecoy();
        const roomId = String(cmd.room_id ?? "");
        const room = this.chatRooms.get(roomId);
        if (!room) throw new Error(`Unknown chat room ${roomId}`);
        room.member_count += 1;
        const hTag = this.hexDigest(`h:${roomId}`).slice(0, 64);
        return JSON.stringify({
          room_id: roomId,
          epoch: room.member_count,
          blinded_h_tag: hTag,
          commit_frame: { epoch: room.member_count },
          welcome_frame: { room_id: roomId, invite_code: room.invite_code },
        });
      }
      case "encrypt_marmot_message": {
        this.assertNotDecoy();
        const roomId = String(cmd.room_id ?? "");
        const room = this.chatRooms.get(roomId);
        if (!room) throw new Error(`Unknown chat room ${roomId}`);
        const plaintext = String(cmd.plaintext_utf8 ?? "");
        const now = Math.floor(Date.now() / 1000);
        const hTag = this.hexDigest(`h:${roomId}`).slice(0, 64);
        const cipherHex = this.hexDigest(`${roomId}:${room.messages.length}:${plaintext}`);
        const generation = room.messages.length;
        room.messages.push({
          msg_id: `msg-${roomId}-${room.member_count}-${generation}`,
          room_id: roomId,
          sender_label: "You",
          ciphertext_b64: cipherHex,
          plaintext_utf8: plaintext,
          created_at_utc: now,
        });
        return JSON.stringify({
          frame_kind: "application_message",
          blinded_h_tag: hTag,
          app: {
            epoch: room.member_count,
            sender_leaf_index: 0,
            generation,
            ciphertext_hex: cipherHex,
          },
        });
      }
      case "nip44_encrypt": {
        this.assertNotDecoy();
        const peerPubkey = String(cmd.recipient_xonly_pk_hex ?? "");
        const text = String(cmd.plaintext ?? "");
        if (!/^[0-9a-f]{64}$/i.test(peerPubkey) || !text) {
          throw new Error("valid recipient_xonly_pk_hex and plaintext required");
        }
        const ctB64 = `nip44v2:${this.hexDigest(`${peerPubkey}:${text}`).slice(0, 32)}`;
        return JSON.stringify({ ciphertext_b64: ctB64 });
      }
      case "nip17_wrap_dm": {
        this.assertNotDecoy();
        const senderSk = String(cmd.sender_sk_hex ?? "");
        const peerPubkey = String(cmd.recipient_xonly_pk_hex ?? "");
        const text = String(cmd.plaintext ?? "");
        const now = Number(cmd.now_utc ?? Math.floor(Date.now() / 1000));
        if (!/^[0-9a-f]{64}$/i.test(senderSk) || !/^[0-9a-f]{64}$/i.test(peerPubkey) || !text) {
          throw new Error("valid sender_sk_hex, recipient_xonly_pk_hex, and plaintext required");
        }
        const giftWrap = {
          id: this.hexDigest(`gw:${peerPubkey}:${text}:${now}`),
          kind: 1059,
          pubkey: this.hexDigest(`eph:${now}`),
          created_at: now,
          tags: [["p", peerPubkey]],
          content: `nip44:${this.hexDigest(text).slice(0, 24)}`,
        };
        this.directMessages.push({
          dm_id: giftWrap.id.slice(0, 12),
          peer_pubkey_hex: peerPubkey,
          text,
          wrapped_kind: 1059,
          created_at_utc: now,
        });
        return JSON.stringify({ gift_wrap: giftWrap });
      }
      case "sign_live_audio_room": {
        this.assertNotDecoy();
        const roomId = String(cmd.room_id ?? "");
        const title = String(cmd.title ?? "").trim();
        const now = Number(cmd.now_utc ?? Math.floor(Date.now() / 1000));
        if (!/^[a-zA-Z0-9_-]{3,64}$/.test(roomId) || !title || title.length > 120) {
          throw new Error("Invalid audio room ID or title (1..=120 bytes)");
        }
        const room: LiveAudioRoomDto = {
          room_id: roomId,
          title,
          host_pubkey_hex: this.activeNpubHex,
          speaker_count: 1,
          kind: 30311,
          created_at_utc: now,
        };
        this.audioRooms.unshift(room);
        return JSON.stringify({
          signed_event: {
            kind: 30311,
            pubkey: this.activeNpubHex,
            created_at: now,
            tags: [["d", roomId], ["title", title], ["status", "live"]],
            content: title,
          },
        });
      }
      case "sira_call_edge_mcp": {
        this.assertNotDecoy();
        const query = String((cmd.params as Record<string, unknown> | undefined)?.query ?? "").trim().toLowerCase();
        if (!query) {
          throw new Error("search_gazette_lite requires a non-empty query");
        }
        const catalog: GazetteEntryDto[] = [
          { doc_key: "gz-dpdp-2023", ministry: "MeitY", title: "DPDP Act 2023 — Section 9 Child Safety", summary: "Strict verifiable parental consent and no behavioral tracking for under-18 users.", source_sha256: "a".repeat(64) },
          { doc_key: "gz-rti-2005", ministry: "DoPT", title: "RTI Act 2005 — Section 6(1) Filing Guide", summary: "Citizen right to request public municipal records within 30 days.", source_sha256: "b".repeat(64) },
          { doc_key: "gz-it-2021", ministry: "MeitY", title: "IT Rules 2021 — Grievance & Transparency", summary: "Due-process notice logging and public monthly compliance summaries.", source_sha256: "c".repeat(64) },
        ];
        const matches = catalog.filter(
          (e) =>
            e.title.toLowerCase().includes(query) ||
            e.summary.toLowerCase().includes(query) ||
            e.ministry.toLowerCase().includes(query)
        );
        return JSON.stringify({ result: { count: matches.length, matches } });
      }
      default:
        throw new Error(`Unsupported RPC op: ${String(cmd.op)}`);
    }
  }

  private assertNotDecoy(): void {
    if (this.decoyActive) {
      throw new Error("operation blocked: vault is in read-only decoy mode");
    }
  }

  private hexDigest(input: string): string {
    let h1 = 0x811c9dc5;
    let h2 = 0xc9dc5118;
    for (let i = 0; i < input.length; i++) {
      const c = input.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ (c + i), 0x01000193) >>> 0;
    }
    return (h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0")).repeat(4);
  }
}

/**
 * High-level typed mobile client facade consumed by React Native screens,
 * Android Instant App bridges, and iOS App Clip controllers.
 */
export class CivicMobileClient {
  constructor(private readonly nativeModule: NativeCivicCoreModule) {}

  async initialize(wardId: string, geohash7: string, storageQuotaMb = 2048): Promise<void> {
    await this.nativeModule.initRuntime(wardId, geohash7, storageQuotaMb);
  }

  async castInstantQrVote(pollIdHex: string, optionCode: string, nowUtc = Math.floor(Date.now() / 1000)): Promise<string> {
    return this.nativeModule.castColdStartPollVote(pollIdHex, optionCode, nowUtc);
  }

  async upgradeToFrostrDualPinVault(primaryPin: string, duressPin: string): Promise<string> {
    return this.nativeModule.provisionCitizenVault(primaryPin, duressPin);
  }

  async unlockVault(pin: string, storageDirPath: string | null = null): Promise<UnlockStatusDto> {
    return this.nativeModule.unlockWithPin(pin, storageDirPath);
  }

  async reportStreetPhoto(params: {
    statutoryRuleId: string;
    title: string;
    summary: string;
    geohash7: string;
    rawImageBase64: string;
    rgbWidth: number;
    rgbHeight: number;
    rgbPreviewBase64: string;
    nowUtc?: number;
  }): Promise<MediaIntakeOutcomeDto> {
    return this.nativeModule.submitPhotoReport(
      params.statutoryRuleId,
      params.title,
      params.summary,
      params.geohash7,
      params.rawImageBase64,
      params.rgbWidth,
      params.rgbHeight,
      params.rgbPreviewBase64,
      params.nowUtc ?? Math.floor(Date.now() / 1000)
    );
  }

  async reportVernacularVoice15s(params: {
    bcp47Lang: string;
    geohash7: string;
    durationMs: number;
    audioMimeType: string;
    audioBase64: string;
    nowUtc?: number;
  }): Promise<string> {
    return this.nativeModule.submitVernacularVoiceReport(
      params.bcp47Lang,
      params.geohash7,
      params.durationMs,
      params.audioMimeType,
      params.audioBase64,
      params.nowUtc ?? Math.floor(Date.now() / 1000)
    );
  }

  async oneTapCosignExistingIssue(issueId: string): Promise<number> {
    const raw = await this.nativeModule.dispatchJsonRpc(
      JSON.stringify({ op: "one_tap_cosign", issue_id: issueId })
    );
    const parsed = JSON.parse(raw) as { cosign_count: number };
    return parsed.cosign_count;
  }

  async listWardIssues(): Promise<GroundIssueSummary[]> {
    const raw = await this.nativeModule.dispatchJsonRpc(JSON.stringify({ op: "list_ward_issues" }));
    return (JSON.parse(raw) as { issues: GroundIssueSummary[] }).issues;
  }

  async getDecoyNewsFeed(): Promise<DecoyNewsItemDto[]> {
    const raw = await this.nativeModule.dispatchJsonRpc(
      JSON.stringify({ op: "get_decoy_news_feed" })
    );
    return (JSON.parse(raw) as { decoy_news: DecoyNewsItemDto[] }).decoy_news;
  }

  async updateGovernorSliders(config: Partial<GovernorSliderConfig>): Promise<void> {
    await this.nativeModule.dispatchJsonRpc(
      JSON.stringify({ op: "update_governor_sliders", config })
    );
  }

  async settleVerifiedAdImpression(campaignId: string): Promise<WalletAndYieldSummaryDto> {
    const raw = await this.nativeModule.dispatchJsonRpc(
      JSON.stringify({ op: "settle_ad_view", campaign_id: campaignId })
    );
    return JSON.parse(raw) as WalletAndYieldSummaryDto;
  }

  async exportRtiAndSyndication(params: {
    issueId: string;
    ngoProxyName: string;
    ngoRegRef: string;
    filingAddress: string;
    nsiteGatewayBase: string;
    nowUtc?: number;
  }): Promise<RtiAndSyndicationExportDto> {
    const raw = await this.nativeModule.dispatchJsonRpc(
      JSON.stringify({
        op: "export_rti_and_syndication",
        issue_id: params.issueId,
        ngo_proxy_name: params.ngoProxyName,
        ngo_reg_ref: params.ngoRegRef,
        filing_address: params.filingAddress,
        nsite_gateway_base: params.nsiteGatewayBase,
        now_utc: params.nowUtc ?? Math.floor(Date.now() / 1000),
      })
    );
    return JSON.parse(raw) as RtiAndSyndicationExportDto;
  }

  async tickTelemetry(params: {
    batteryPct: number;
    isCharging: boolean;
    thermalCelsiusTenths: number;
    swarmRamUsedMb: number;
    storageUsedMb: number;
    radioLinkMode: RadioLinkMode;
    nowUtc?: number;
  }): Promise<SwarmTickOutcomeDto> {
    return this.nativeModule.tickHardwareGovernor(
      params.batteryPct,
      params.isCharging,
      params.thermalCelsiusTenths,
      params.swarmRamUsedMb,
      params.storageUsedMb,
      params.radioLinkMode,
      params.nowUtc ?? Math.floor(Date.now() / 1000)
    );
  }

  async createEncryptedGroupRoom(roomId: string, title: string, nowUtc = Math.floor(Date.now() / 1000)): Promise<ChatRoomDto> {
    const raw = await this.nativeModule.dispatchJsonRpc(
      JSON.stringify({ op: "create_whistleblower_room", room_id: roomId, now_utc: nowUtc })
    );
    const parsed = JSON.parse(raw) as { blinded_h_tag?: string };
    const hTag = String(parsed.blinded_h_tag ?? "");
    return {
      room_id: roomId,
      title: title.trim() || roomId,
      invite_code: `INV-${hTag.slice(0, 6).toUpperCase()}`,
      member_count: 1,
      messages: [],
      created_at_utc: nowUtc,
    };
  }

  async inviteGroupMember(roomId: string, keyPackageJson: string, nowUtc = Math.floor(Date.now() / 1000)): Promise<{ room_id: string; epoch: number; blinded_h_tag: string }> {
    const raw = await this.nativeModule.dispatchJsonRpc(
      JSON.stringify({ op: "invite_marmot_member", room_id: roomId, key_package_public_json: keyPackageJson, now_utc: nowUtc })
    );
    const parsed = JSON.parse(raw) as { room_id: string; epoch: number; blinded_h_tag: string };
    return parsed;
  }

  async sendGroupMessage(roomId: string, plaintextUtf8: string, nowUtc = Math.floor(Date.now() / 1000)): Promise<ChatRoomDto["messages"][number]> {
    const raw = await this.nativeModule.dispatchJsonRpc(
      JSON.stringify({ op: "encrypt_marmot_message", room_id: roomId, plaintext_utf8: plaintextUtf8 })
    );
    const frame = JSON.parse(raw) as {
      frame_kind?: string;
      app?: { epoch?: number; sender_leaf_index?: number; generation?: number; ciphertext_hex?: string };
    };
    if (
      frame.frame_kind !== "application_message" ||
      !frame.app ||
      typeof frame.app.ciphertext_hex !== "string" ||
      !frame.app.ciphertext_hex
    ) {
      throw new Error("Invalid MarmotGroupFrame response from native engine");
    }
    const epoch = Number(frame.app.epoch ?? 0);
    const generation = Number(frame.app.generation ?? 0);
    return {
      msg_id: `msg-${roomId}-${epoch}-${generation}`,
      room_id: roomId,
      sender_label: "You",
      ciphertext_b64: frame.app.ciphertext_hex,
      plaintext_utf8: plaintextUtf8,
      created_at_utc: nowUtc,
    };
  }

  async sendVaultDirectMessage(
    recipientXonlyPkHex: string,
    plaintext: string,
    nowUtc = Math.floor(Date.now() / 1000)
  ): Promise<DirectMessageDto> {
    const raw = await this.nativeModule.dispatchJsonRpc(
      JSON.stringify({
        op: "nip44_encrypt",
        recipient_xonly_pk_hex: recipientXonlyPkHex,
        plaintext,
      })
    );
    const parsed = JSON.parse(raw) as { ciphertext_b64?: string };
    if (typeof parsed.ciphertext_b64 !== "string" || !parsed.ciphertext_b64) {
      throw new Error("Invalid nip44_encrypt response from native engine");
    }
    return {
      dm_id: `dm44-${nowUtc}-${parsed.ciphertext_b64.slice(-8)}`,
      peer_pubkey_hex: recipientXonlyPkHex,
      text: plaintext,
      wrapped_kind: 44,
      created_at_utc: nowUtc,
    };
  }

  async sendDirectMessage(
    senderSkHex: string,
    recipientXonlyPkHex: string,
    plaintext: string,
    nowUtc = Math.floor(Date.now() / 1000)
  ): Promise<DirectMessageDto> {
    const raw = await this.nativeModule.dispatchJsonRpc(
      JSON.stringify({
        op: "nip17_wrap_dm",
        sender_sk_hex: senderSkHex,
        recipient_xonly_pk_hex: recipientXonlyPkHex,
        plaintext,
        now_utc: nowUtc,
      })
    );
    const parsed = JSON.parse(raw) as { gift_wrap?: { id?: string; kind?: number; created_at?: number } };
    const gw = parsed.gift_wrap ?? {};
    return {
      dm_id: String(gw.id ?? `dm-${nowUtc}`).slice(0, 12),
      peer_pubkey_hex: recipientXonlyPkHex,
      text: plaintext,
      wrapped_kind: 1059,
      created_at_utc: Number(gw.created_at ?? nowUtc),
    };
  }

  async createLiveAudioRoom(roomId: string, title: string, nowUtc = Math.floor(Date.now() / 1000)): Promise<LiveAudioRoomDto> {
    const raw = await this.nativeModule.dispatchJsonRpc(
      JSON.stringify({ op: "sign_live_audio_room", room_id: roomId, title, now_utc: nowUtc })
    );
    const parsed = JSON.parse(raw) as { signed_event?: { pubkey?: string; created_at?: number } };
    const ev = parsed.signed_event ?? {};
    return {
      room_id: roomId,
      title: title.trim(),
      host_pubkey_hex: String(ev.pubkey ?? ""),
      speaker_count: 1,
      kind: 30311,
      created_at_utc: Number(ev.created_at ?? nowUtc),
    };
  }

  async searchOfflineGazette(query: string): Promise<GazetteEntryDto[]> {
    const trimmed = query.trim();
    if (!trimmed) {
      throw new Error("Please enter a search keyword (e.g. DPDP, RTI)");
    }
    const raw = await this.nativeModule.dispatchJsonRpc(
      JSON.stringify({ op: "sira_call_edge_mcp", tool_name: "search_gazette_lite", params: { query: trimmed } })
    );
    const parsed = JSON.parse(raw) as { result?: { matches?: GazetteEntryDto[] } };
    return parsed.result?.matches ?? [];
  }

  async fetchTransparencySummary(baseUrl = ""): Promise<TransparencySummaryDto> {
    if (baseUrl) {
      let parsed: URL;
      try {
        parsed = new URL(baseUrl);
      } catch {
        throw new Error("Invalid transparency endpoint URL");
      }
      const host = parsed.hostname.toLowerCase();
      const isLoopback = host === "localhost" || host === "127.0.0.1";
      if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
        throw new Error("Transparency endpoint must use https://");
      }
      if (typeof fetch !== "function") {
        throw new Error("fetch unavailable in this runtime");
      }
      const res = await fetch(`${parsed.origin}/api/compliance/v1/legal/transparency`);
      if (!res.ok) throw new Error(`Transparency endpoint status ${res.status}`);
      return (await res.json()) as TransparencySummaryDto;
    }
    return {
      publishable_legal: 0,
      deficient_rejected: 0,
      restored: 0,
      csam_silent_band: "0",
      rule16_confidential_band: "0",
      band_delay_secs: 86400,
    };
  }
}

export type { SocialPostDto, BazaarNoticeDto, CommunityPollDto, ReporterRole };
