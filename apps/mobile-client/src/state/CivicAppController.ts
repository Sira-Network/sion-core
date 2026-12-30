import { CivicMobileClient, GovernorSliderConfig } from "../bridge/CivicMobileClient";
import {
  MiniAppBridgeResponse,
  MiniAppPermission,
  MobileMiniAppBridge,
} from "../bridge/MiniAppBridge";
import {
  AgeTier,
  BazaarNoticeDto,
  ChatRoomDto,
  CommunityPollDto,
  DecoyNewsItemDto,
  DirectMessageDto,
  FeedSortMode,
  GazetteEntryDto,
  GroundIssueSummary,
  LiveAudioRoomDto,
  MediaIntakeOutcomeDto,
  NodeRoleFlags,
  RadioLinkMode,
  ReporterRole,
  SocialPostDto,
  SwarmTickOutcomeDto,
  TransparencySummaryDto,
  VaultOperatingMode,
  WalletAndYieldSummaryDto,
} from "../bridge/NativeCivicCoreSpec";
import { isSupportedLanguage } from "../i18n/languages";
import { MAX_CUSTOM_RELAYS, validateRelayUrl } from "../utils/relayUrl";

export type ActiveTab =
  | "SOCIAL_FEED"
  | "WARD_FEED"
  | "REPORT_HAZARD"
  | "PRIVATE_CHAT"
  | "POLLS_BAZAAR"
  | "COMMUNITY_HUB"
  | "MINI_APPS"
  | "SWARM_GOVERNOR"
  | "PIN_UNLOCK";

export interface CivicAppState {
  wardId: string;
  geohash7: string;
  reporterRole: ReporterRole;
  language: string;
  ageTier: AgeTier;
  vaultMode: VaultOperatingMode;
  activeTab: ActiveTab;
  activeNpubHex: string | null;
  shineBannerMessage: string | null;
  pendingDuplicateIssueId: string | null;
  issues: GroundIssueSummary[];
  socialPosts: SocialPostDto[];
  feedSortMode: FeedSortMode;
  followingPubkeys: string[];
  chatRooms: ChatRoomDto[];
  directMessages: DirectMessageDto[];
  polls: CommunityPollDto[];
  bazaarNotices: BazaarNoticeDto[];
  audioRooms: LiveAudioRoomDto[];
  gazetteResults: GazetteEntryDto[];
  transparency: TransparencySummaryDto | null;
  customRelays: string[];
  activeMiniAppId: string | null;
  decoyFeed: DecoyNewsItemDto[];
  wallet: WalletAndYieldSummaryDto;
  lastSwarmTick: SwarmTickOutcomeDto | null;
  governorSliders: GovernorSliderConfig;
}

type Listener = (state: CivicAppState) => void;

const MAX_SOCIAL_POSTS = 500;
const MAX_REPLIES_PER_POST = 100;
const MAX_FOLLOWING = 500;
const MAX_POLLS = 100;
const HEX64_RE = /^[0-9a-f]{64}$/i;

const STATIC_FALLBACK_DECOY_FEED: DecoyNewsItemDto[] = [
  {
    item_id: "decoy-static-1",
    ward_id: "IN-DEFAULT",
    headline: "Monthly Parks & Composting Drive",
    summary: "Free saplings distributed Saturday morning at the local park counter.",
    published_at_utc: 1766030400,
  },
  {
    item_id: "decoy-static-2",
    ward_id: "IN-DEFAULT",
    headline: "Public Library Weekend Timings",
    summary: "Reading room open 8 AM to 8 PM Monday through Sunday.",
    published_at_utc: 1766034000,
  },
];

const DEFAULT_BAZAAR_NOTICES: BazaarNoticeDto[] = [
  {
    ad_id: "ad-in-w148-pharmacy",
    ward_id: "IN-KA-BLR-W148",
    merchant_name: "Lakshmi General & Pharmacy",
    headline: "Open till 10:30 PM · Medicine home delivery",
    region: "IN",
    currency_unit: "INR",
    sponsored: true,
  },
  {
    ad_id: "ad-in-w148-ev",
    ward_id: "IN-KA-BLR-W148",
    merchant_name: "Shakti Cycle & EV Repair",
    headline: "Instant puncture & battery check near Station Road",
    region: "IN",
    currency_unit: "INR",
    sponsored: true,
  },
];

function defaultGovernorSliders(geohashPrefix: string): GovernorSliderConfig {
  return {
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
    geohashShards: geohashPrefix ? [geohashPrefix] : [],
  };
}

function utf8Len(str: string): number {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(str).byteLength;
  }
  let bytes = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code <= 0x7f) bytes += 1;
    else if (code <= 0x7ff) bytes += 2;
    else if (code >= 0xd800 && code <= 0xdbff) {
      bytes += 4;
      i += 1;
    } else bytes += 3;
  }
  return bytes;
}

/**
 * Framework-agnostic reactive state controller powering React Native screens and Jest integration tests.
 * Defaults fail-closed (`ageTier: "minor_under18"` until verified 18+) and performs complete atomic
 * multi-slice wipe on Duress PIN unlock.
 */
export class CivicAppController {
  private state: CivicAppState;
  private listeners = new Set<Listener>();
  private miniAppBridge: MobileMiniAppBridge | null = null;
  private postSeq = 1;
  private pollSeq = 1;

  constructor(
    private readonly client: CivicMobileClient,
    wardId = "IN-KA-BLR-W148",
    geohash7 = "tdr1v9q"
  ) {
    this.state = {
      wardId,
      geohash7,
      reporterRole: "resident",
      language: "en-IN",
      ageTier: "minor_under18", // fail-closed until birth-year verification confirms 18+
      vaultMode: "COLD_START_EPHEMERAL",
      activeTab: "WARD_FEED",
      activeNpubHex: null,
      shineBannerMessage: null,
      pendingDuplicateIssueId: null,
      issues: [],
      socialPosts: [],
      feedSortMode: "chronological",
      followingPubkeys: [],
      chatRooms: [],
      directMessages: [],
      polls: [
        {
          poll_id: "poll-default-1",
          ward_id: wardId,
          question: "Which street fix should come first this week?",
          options: [
            { option_id: "drain", label: "Fix School Gate Drain Line", votes: 42 },
            { option_id: "pothole", label: "Repair Main Road Potholes", votes: 37 },
          ],
          voted_option_id: null,
          created_at_utc: 1766030400,
        },
      ],
      bazaarNotices: DEFAULT_BAZAAR_NOTICES.map((n) => ({ ...n, ward_id: wardId })),
      audioRooms: [],
      gazetteResults: [],
      transparency: null,
      customRelays: [],
      activeMiniAppId: null,
      decoyFeed: [],
      wallet: {
        nutzap_p2pk_pubkey_hex: "",
        wallet_balance_sats: 0,
        cvm_earned_units: 0,
        active_ward_bounty_funded_sats: 0,
      },
      lastSwarmTick: null,
      governorSliders: defaultGovernorSliders(geohash7.slice(0, 5)),
    };
  }

  getState(): CivicAppState {
    return this.state;
  }

  subscribe(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private patch(partial: Partial<CivicAppState>): void {
    this.state = { ...this.state, ...partial };
    for (const fn of this.listeners) {
      fn(this.state);
    }
  }

  private assertNotDecoy(): void {
    if (this.state.vaultMode === "DECOY_READ_ONLY") {
      throw new Error("Operation blocked in safe decoy mode");
    }
  }

  async boot(): Promise<void> {
    await this.client.initialize(
      this.state.wardId,
      this.state.geohash7,
      this.state.governorSliders.storageQuotaMb
    );
  }

  setTab(tab: ActiveTab): void {
    if (this.state.vaultMode === "DECOY_READ_ONLY") {
      return;
    }
    this.patch({ activeTab: tab });
  }

  setLanguage(langCode: string): void {
    this.assertNotDecoy();
    if (!isSupportedLanguage(langCode)) {
      throw new Error(`Unsupported language code: ${langCode}`);
    }
    this.patch({ language: langCode });
  }

  setActiveWard(wardId: string, geohash7: string, role: ReporterRole): void {
    this.assertNotDecoy();
    if (!wardId.trim() || !/^[0-9a-z]{5,12}$/.test(geohash7)) {
      throw new Error("Invalid ward ID or geohash");
    }
    this.patch({ wardId: wardId.trim(), geohash7, reporterRole: role });
  }

  setAgeTier(tier: AgeTier): void {
    this.assertNotDecoy();
    const nextRelays = tier === "minor_under18" ? [] : this.state.customRelays;
    this.patch({ ageTier: tier, customRelays: nextRelays });
  }

  /**
   * Evaluates birth year conservatively (subtract 1 to avoid claiming 18 before birthday).
   */
  verifyAgeByBirthYear(birthYear: number, nowYear = new Date().getUTCFullYear()): AgeTier {
    this.assertNotDecoy();
    if (!Number.isInteger(birthYear) || birthYear < 1900 || birthYear > nowYear) {
      throw new Error("Please enter a valid 4-digit birth year.");
    }
    const approxAge = nowYear - birthYear - 1;
    const tier: AgeTier = approxAge >= 18 ? "adult18_plus" : "minor_under18";
    this.setAgeTier(tier);
    return tier;
  }

  async handleOneTapQrVote(pollIdHex: string, optionCode: string): Promise<string> {
    this.assertNotDecoy();
    const signedJson = await this.client.castInstantQrVote(pollIdHex, optionCode);
    this.patch({
      shineBannerMessage: `Vote cryptographically signed for ${this.state.wardId}! Back up your civic key with 1-Click Passkey/PIN whenever ready.`,
    });
    return signedJson;
  }

  async provisionDualPinIdentity(primaryPin: string, duressPin: string): Promise<string> {
    this.assertNotDecoy();
    const npub = await this.client.upgradeToFrostrDualPinVault(primaryPin, duressPin);
    this.patch({
      vaultMode: "PRIMARY_CITIZEN",
      activeNpubHex: npub,
      shineBannerMessage: "2-of-3 FROSTR Sovereign Identity & Anti-Coercion Vault active.",
    });
    return npub;
  }

  /**
   * Complete atomic duress wipe when unlocking with Duress PIN.
   * Always transitions to DECOY_READ_ONLY even if fetching dynamic decoy headlines throws.
   */
  async unlockWithPin(pin: string, storageDir: string | null = null): Promise<VaultOperatingMode> {
    const res = await this.client.unlockVault(pin, storageDir);
    if (res.mode === "DECOY_READ_ONLY") {
      this.miniAppBridge = null;
      this.postSeq = 1;
      this.pollSeq = 1;
      let decoyFeed: DecoyNewsItemDto[] = STATIC_FALLBACK_DECOY_FEED;
      try {
        const fetched = await this.client.getDecoyNewsFeed();
        if (Array.isArray(fetched) && fetched.length > 0) {
          decoyFeed = fetched;
        }
      } catch {
        decoyFeed = STATIC_FALLBACK_DECOY_FEED;
      }
      this.patch({
        wardId: "IN-DEFAULT",
        geohash7: "tdr1v9q",
        reporterRole: "resident",
        language: "en-IN",
        ageTier: "minor_under18",
        vaultMode: "DECOY_READ_ONLY",
        activeTab: "WARD_FEED",
        activeNpubHex: null,
        shineBannerMessage: null,
        pendingDuplicateIssueId: null,
        issues: [],
        socialPosts: [],
        feedSortMode: "chronological",
        followingPubkeys: [],
        chatRooms: [],
        directMessages: [],
        polls: [],
        bazaarNotices: [],
        audioRooms: [],
        gazetteResults: [],
        transparency: null,
        customRelays: [],
        activeMiniAppId: null,
        lastSwarmTick: null,
        governorSliders: defaultGovernorSliders(""),
        wallet: {
          nutzap_p2pk_pubkey_hex: "",
          wallet_balance_sats: 0,
          cvm_earned_units: 0,
          active_ward_bounty_funded_sats: 0,
        },
        decoyFeed,
      });
      return "DECOY_READ_ONLY";
    }

    const issues = await this.client.listWardIssues();
    this.patch({
      vaultMode: "PRIMARY_CITIZEN",
      activeNpubHex: res.active_npub_xonly_hex,
      issues,
      decoyFeed: [],
    });
    return "PRIMARY_CITIZEN";
  }

  // ---- Social Feed ----
  publishSocialPost(params: {
    text: string;
    authorName?: string;
    authorPubkeyHex?: string;
    wardId?: string;
    geohash7?: string;
    reporterRole?: ReporterRole;
    likes?: number;
    shares?: number;
    createdAtUtc?: number;
  }): SocialPostDto {
    this.assertNotDecoy();
    const text = params.text.trim();
    if (!text) throw new Error("Post text cannot be empty");
    if (utf8Len(text) > 4096) throw new Error("Post exceeds 4 KB limit");
    const safeLikes =
      typeof params.likes === "number" && Number.isFinite(params.likes) && params.likes >= 0
        ? Math.floor(params.likes)
        : 0;
    const safeShares =
      typeof params.shares === "number" && Number.isFinite(params.shares) && params.shares >= 0
        ? Math.floor(params.shares)
        : 0;
    const post: SocialPostDto = {
      post_id: `post-${this.postSeq++}`,
      author_pubkey_hex: params.authorPubkeyHex ?? this.state.activeNpubHex ?? "00".repeat(32),
      author_name: (params.authorName ?? "You").slice(0, 80),
      ward_id: params.wardId ?? this.state.wardId,
      geohash_7: params.geohash7 ?? this.state.geohash7,
      reporter_role: params.reporterRole ?? this.state.reporterRole,
      text,
      likes: safeLikes,
      liked_by_me: false,
      shares: safeShares,
      replies: [],
      created_at_utc: params.createdAtUtc ?? Math.floor(Date.now() / 1000),
    };
    const next = [post, ...this.state.socialPosts].slice(0, MAX_SOCIAL_POSTS);
    this.patch({ socialPosts: next });
    return post;
  }

  toggleLikePost(postId: string): void {
    this.assertNotDecoy();
    const next = this.state.socialPosts.map((p) => {
      if (p.post_id !== postId) return p;
      const liked = !p.liked_by_me;
      return { ...p, liked_by_me: liked, likes: Math.max(0, p.likes + (liked ? 1 : -1)) };
    });
    this.patch({ socialPosts: next });
  }

  addPostReply(postId: string, text: string, nowUtc = Math.floor(Date.now() / 1000)): void {
    this.assertNotDecoy();
    const trimmed = text.trim();
    if (!trimmed || utf8Len(trimmed) > 1024) return;
    const next = this.state.socialPosts.map((p) => {
      if (p.post_id !== postId || p.replies.length >= MAX_REPLIES_PER_POST) return p;
      return {
        ...p,
        replies: [
          ...p.replies,
          {
            reply_id: `rep-${p.post_id}-${p.replies.length + 1}`,
            author_pubkey_hex: this.state.activeNpubHex ?? "00".repeat(32),
            author_name: "You",
            text: trimmed,
            created_at_utc: nowUtc,
          },
        ],
      };
    });
    this.patch({ socialPosts: next });
  }

  toggleFollowAuthor(pubkeyHex: string): void {
    this.assertNotDecoy();
    if (!HEX64_RE.test(pubkeyHex)) throw new Error("Invalid author pubkey hex");
    const exists = this.state.followingPubkeys.includes(pubkeyHex);
    const next = exists
      ? this.state.followingPubkeys.filter((k) => k !== pubkeyHex)
      : [...this.state.followingPubkeys, pubkeyHex].slice(0, MAX_FOLLOWING);
    this.patch({ followingPubkeys: next });
  }

  setFeedSortMode(mode: FeedSortMode): void {
    this.assertNotDecoy();
    this.patch({ feedSortMode: mode });
  }

  getSortedSocialPosts(): SocialPostDto[] {
    const items = [...this.state.socialPosts];
    const myPrefix = this.state.geohash7.slice(0, 5);
    switch (this.state.feedSortMode) {
      case "likes":
        return items.sort((a, b) => b.likes - a.likes || b.created_at_utc - a.created_at_utc || a.post_id.localeCompare(b.post_id));
      case "location":
        return items.sort((a, b) => {
          const aMatch = a.geohash_7.startsWith(myPrefix) ? 1 : 0;
          const bMatch = b.geohash_7.startsWith(myPrefix) ? 1 : 0;
          return bMatch - aMatch || b.created_at_utc - a.created_at_utc || a.post_id.localeCompare(b.post_id);
        });
      case "popularity":
        return items.sort(
          (a, b) =>
            b.likes + b.shares * 2 + b.replies.length - (a.likes + a.shares * 2 + a.replies.length) ||
            b.created_at_utc - a.created_at_utc ||
            a.post_id.localeCompare(b.post_id)
        );
      case "chronological":
      default:
        return items.sort((a, b) => b.created_at_utc - a.created_at_utc || a.post_id.localeCompare(b.post_id));
    }
  }

  // ---- Encrypted Group Chat & NIP-17 DMs ----
  async createEncryptedGroupRoom(title: string): Promise<ChatRoomDto> {
    this.assertNotDecoy();
    const safeTitle = title.trim();
    if (!safeTitle || utf8Len(safeTitle) > 120) throw new Error("Group name must be 1..=120 bytes");
    const roomId = `room-${this.state.chatRooms.length + 1}-${Date.now().toString(36)}`;
    const room = await this.client.createEncryptedGroupRoom(roomId, safeTitle);
    this.patch({ chatRooms: [room, ...this.state.chatRooms] });
    return room;
  }

  async inviteGroupMember(roomId: string, keyPackageJson: string): Promise<void> {
    this.assertNotDecoy();
    const updated = await this.client.inviteGroupMember(roomId, keyPackageJson);
    this.patch({
      chatRooms: this.state.chatRooms.map((r) =>
        r.room_id === roomId ? { ...r, member_count: Math.max(r.member_count + 1, updated.epoch) } : r
      ),
    });
  }

  async sendGroupMessage(roomId: string, plaintext: string): Promise<void> {
    this.assertNotDecoy();
    const clean = plaintext.trim();
    if (!clean) return;
    if (utf8Len(clean) > 4096) throw new Error("Message exceeds 4 KB limit");
    const msg = await this.client.sendGroupMessage(roomId, clean);
    this.patch({
      chatRooms: this.state.chatRooms.map((r) =>
        r.room_id === roomId ? { ...r, messages: [...r.messages, msg] } : r
      ),
    });
  }

  async sendDirectMessage(
    peerPubkeyHex: string,
    plaintext: string,
    senderSkHex?: string
  ): Promise<DirectMessageDto> {
    this.assertNotDecoy();
    const peer = peerPubkeyHex.trim();
    const clean = plaintext.trim();
    if (!HEX64_RE.test(peer)) throw new Error("Recipient public ID must be 64 hex characters");
    if (!clean || utf8Len(clean) > 4096) throw new Error("Message must be 1..=4096 bytes");
    if (senderSkHex !== undefined) {
      if (!HEX64_RE.test(senderSkHex)) throw new Error("Sender key must be 64 hex characters");
      const dm = await this.client.sendDirectMessage(senderSkHex, peer, clean);
      this.patch({ directMessages: [dm, ...this.state.directMessages] });
      return dm;
    }
    // Vault-backed NIP-44 encryption: secret key never crosses into JS.
    const dm = await this.client.sendVaultDirectMessage(peer, clean);
    this.patch({ directMessages: [dm, ...this.state.directMessages] });
    return dm;
  }

  // ---- Polls & Bazaar ----
  createCommunityPoll(question: string, optionLabels: string[], nowUtc = Math.floor(Date.now() / 1000)): CommunityPollDto {
    this.assertNotDecoy();
    const cleanQ = question.trim();
    const labels = optionLabels.map((l) => l.trim()).filter(Boolean);
    if (!cleanQ || utf8Len(cleanQ) > 240 || labels.length < 2) {
      throw new Error("Poll needs a question (<= 240 B) and at least 2 options");
    }
    const poll: CommunityPollDto = {
      poll_id: `poll-${this.pollSeq++}`,
      ward_id: this.state.wardId,
      question: cleanQ,
      options: labels.slice(0, 8).map((label, idx) => ({ option_id: `opt-${idx + 1}`, label: label.slice(0, 80), votes: 0 })),
      voted_option_id: null,
      created_at_utc: nowUtc,
    };
    this.patch({ polls: [poll, ...this.state.polls].slice(0, MAX_POLLS) });
    return poll;
  }

  voteCommunityPoll(pollId: string, optionId: string): void {
    this.assertNotDecoy();
    this.patch({
      polls: this.state.polls.map((poll) => {
        if (poll.poll_id !== pollId || poll.voted_option_id !== null) return poll;
        if (!poll.options.some((opt) => opt.option_id === optionId)) return poll;
        return {
          ...poll,
          voted_option_id: optionId,
          options: poll.options.map((opt) =>
            opt.option_id === optionId ? { ...opt, votes: opt.votes + 1 } : opt
          ),
        };
      }),
    });
  }

  // ---- Community Hub (Live Audio, Offline Gazette, Transparency, Multi-Relay) ----
  async createLiveAudioRoom(title: string): Promise<LiveAudioRoomDto> {
    this.assertNotDecoy();
    const clean = title.trim();
    if (!clean || utf8Len(clean) > 120) {
      throw new Error("Room topic must be 1..=120 bytes");
    }
    const roomId = `audio-${this.state.audioRooms.length + 1}-${Date.now().toString(36)}`;
    const room = await this.client.createLiveAudioRoom(roomId, clean);
    this.patch({ audioRooms: [room, ...this.state.audioRooms] });
    return room;
  }

  async searchOfflineGazette(query: string): Promise<GazetteEntryDto[]> {
    this.assertNotDecoy();
    const results = await this.client.searchOfflineGazette(query);
    this.patch({ gazetteResults: results });
    return results;
  }

  async refreshTransparencySummary(baseUrl = ""): Promise<TransparencySummaryDto> {
    this.assertNotDecoy();
    const summary = await this.client.fetchTransparencySummary(baseUrl);
    this.patch({ transparency: summary });
    return summary;
  }

  addBackupRelay(rawUrl: string, originHost = "", expectedProtocol: "wss:" | "ws:" = "wss:"): string {
    this.assertNotDecoy();
    if (this.state.customRelays.length >= MAX_CUSTOM_RELAYS) {
      throw new Error(`Maximum ${MAX_CUSTOM_RELAYS} backup relays allowed`);
    }
    const normalized = validateRelayUrl(rawUrl, {
      isMinor: this.state.ageTier !== "adult18_plus",
      originHost,
      expectedProtocol,
    });
    if (!this.state.customRelays.includes(normalized)) {
      this.patch({ customRelays: [...this.state.customRelays, normalized] });
    }
    return normalized;
  }

  removeBackupRelay(url: string): void {
    this.assertNotDecoy();
    this.patch({ customRelays: this.state.customRelays.filter((u) => u !== url) });
  }

  // ---- Sandboxed Mini-Apps ----
  openMiniApp(
    appId: "ward-water-tracker",
    permissions: MiniAppPermission[] = ["read_ward_geo"],
    nowMs?: () => number
  ): void {
    this.assertNotDecoy();
    this.miniAppBridge = new MobileMiniAppBridge(appId, permissions, {
      getWardId: () => this.state.wardId,
      getPublicFeedCount: () => this.state.socialPosts.length,
      isDecoyMode: () => this.state.vaultMode === "DECOY_READ_ONLY",
      nowMs,
    });
    this.patch({ activeMiniAppId: appId });
  }

  closeMiniApp(): void {
    this.miniAppBridge = null;
    this.patch({ activeMiniAppId: null });
  }

  dispatchMiniAppRequest(rawJson: string): MiniAppBridgeResponse {
    if (!this.miniAppBridge || this.state.vaultMode === "DECOY_READ_ONLY") {
      return { id: "", ok: false, error: "Blocked: no active Mini-App sandbox" };
    }
    return this.miniAppBridge.dispatchJson(rawJson);
  }

  // ---- Existing Civic Reporting, Ad View & Hardware Governor ----
  async submitPhotoHazard(params: {
    statutoryRuleId: string;
    title: string;
    summary: string;
    geohash7?: string;
    rawImageBase64: string;
    rgbWidth: number;
    rgbHeight: number;
    rgbPreviewBase64: string;
  }): Promise<MediaIntakeOutcomeDto> {
    this.assertNotDecoy();
    const out = await this.client.reportStreetPhoto({
      ...params,
      geohash7: params.geohash7 ?? this.state.geohash7,
    });

    if (out.action === "PROMPT_ONE_TAP_COSIGN" && out.matched_existing_issue_id) {
      this.patch({ pendingDuplicateIssueId: out.matched_existing_issue_id });
    } else {
      const issues = await this.client.listWardIssues();
      this.patch({ issues, pendingDuplicateIssueId: null, activeTab: "WARD_FEED" });
    }
    return out;
  }

  async confirmOneTapCosignOnDuplicate(): Promise<number> {
    this.assertNotDecoy();
    const dupId = this.state.pendingDuplicateIssueId;
    if (!dupId) {
      throw new Error("No pending duplicate issue to co-sign");
    }
    const newCount = await this.client.oneTapCosignExistingIssue(dupId);
    const issues = await this.client.listWardIssues();
    this.patch({
      issues,
      pendingDuplicateIssueId: null,
      activeTab: "WARD_FEED",
      shineBannerMessage: `Co-signed canonical ticket (${newCount} verified residents)!`,
    });
    return newCount;
  }

  async submitVoiceHazard15s(params: {
    bcp47Lang: string;
    durationMs: number;
    audioMimeType: string;
    audioBase64: string;
  }): Promise<void> {
    this.assertNotDecoy();
    await this.client.reportVernacularVoice15s({
      ...params,
      geohash7: this.state.geohash7,
    });
    const issues = await this.client.listWardIssues();
    this.patch({ issues, activeTab: "WARD_FEED" });
  }

  async updateCitizenGovernorSliders(partial: Partial<GovernorSliderConfig>): Promise<void> {
    this.assertNotDecoy();
    const merged = { ...this.state.governorSliders, ...partial };
    await this.client.updateGovernorSliders(merged);
    this.patch({ governorSliders: merged });
  }

  async viewLocalCivicAd(campaignId: string): Promise<void> {
    this.assertNotDecoy();
    if (this.state.ageTier !== "adult18_plus") {
      throw new Error("Rewards and payouts are locked for under-18 accounts");
    }
    const wallet = await this.client.settleVerifiedAdImpression(campaignId);
    this.patch({ wallet });
  }

  async onHardwareTelemetrySample(params: {
    batteryPct: number;
    isCharging: boolean;
    thermalCelsiusTenths: number;
    swarmRamUsedMb: number;
    storageUsedMb: number;
    radioLinkMode: RadioLinkMode;
  }): Promise<SwarmTickOutcomeDto> {
    this.assertNotDecoy();
    const tick = await this.client.tickTelemetry(params);
    this.patch({ lastSwarmTick: tick });
    return tick;
  }
}
