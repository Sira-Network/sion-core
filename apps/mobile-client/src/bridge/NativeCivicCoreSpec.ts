/**
 * Native TurboModule specification & deterministic test/dev simulator bridging
 * React Native TypeScript to `crates/civic-ffi-core` (`CivicFfiHandle`).
 */

export type VaultOperatingMode = "COLD_START_EPHEMERAL" | "PRIMARY_CITIZEN" | "DECOY_READ_ONLY";

export type RadioLinkMode = "wifi" | "cellular" | "offline";

export interface UnlockStatusDto {
  mode: "PRIMARY_CITIZEN" | "DECOY_READ_ONLY";
  primary_wiped: boolean;
  decoy_headlines_count: number;
  active_npub_xonly_hex: string | null;
}

export interface MediaIntakeOutcomeDto {
  action: "CREATED_CANONICAL_ISSUE" | "PROMPT_ONE_TAP_COSIGN";
  matched_existing_issue_id: string | null;
  created_issue_id: string | null;
  blossom_sha256_hex: string;
  dhash_hex: string;
  signed_nostr_event_json: string | null;
}

export interface SwarmTickOutcomeDto {
  admitted_roles_mask: number;
  paused_by_governor: boolean;
  manifest_beacon_dirty: boolean;
  signed_manifest_event_json: string | null;
  active_transport_stage: 1 | 2 | 3 | 4;
  selected_endpoint_uri: string;
  pruned_stale_streams: number;
  queued_in865_lora_frames: number;
}

export interface WalletAndYieldSummaryDto {
  nutzap_p2pk_pubkey_hex: string;
  wallet_balance_sats: number;
  cvm_earned_units: number;
  active_ward_bounty_funded_sats: number;
}

export interface RtiAndSyndicationExportDto {
  rti_reference_id: string;
  pdf_base64: string;
  rss20_xml: string;
  activitypub_json: string;
}

export interface GroundIssueSummary {
  issue_id: string;
  ward_id: string;
  geohash_7: string;
  statutory_rule_id: string;
  title: string;
  summary: string;
  stage:
    | "REPORTED"
    | "CORROBORATED"
    | "LOCKED_SLA_ACTIVE"
    | "BOTTLENECK_TAGGED"
    | "BREACHED_ESCALATED"
    | "PENDING_VERIFICATION"
    | "RESOLVED"
    | "FLAGGED_FRAUDULENT";
  created_at_utc: number;
  sla_deadline_utc: number | null;
  official_silent_on_breach: boolean;
  cosign_count: number;
  active_departments: string[];
  bottleneck_desk: string | null;
}

export interface DecoyNewsItemDto {
  item_id: string;
  ward_id: string;
  headline: string;
  summary: string;
  published_at_utc: number;
}

export type ReporterRole = "resident" | "visitor";
export type FeedSortMode = "chronological" | "likes" | "location" | "popularity";
export type AgeTier = "minor_under18" | "adult18_plus";

export interface SocialReplyDto {
  reply_id: string;
  author_pubkey_hex: string;
  author_name: string;
  text: string;
  created_at_utc: number;
}

export interface MediaAttachmentDto {
  kind: "image" | "audio" | "video" | "pdf";
  url: string;
  mimeType: string;
  sha256: string;
  width?: number | null;
  height?: number | null;
  sizeBytes?: number | null;
  filename?: string;
  alt?: string;
  thumbDataUrl?: string | null;
  hlsUrl?: string | null;
}

export interface SocialPostDto {
  post_id: string;
  author_pubkey_hex: string;
  author_name: string;
  ward_id: string;
  geohash_7: string;
  reporter_role: ReporterRole;
  text: string;
  likes: number;
  liked_by_me: boolean;
  shares: number;
  replies: SocialReplyDto[];
  mediaAttachments?: MediaAttachmentDto[];
  created_at_utc: number;
}

export interface ChatMessageDto {
  msg_id: string;
  room_id: string;
  sender_label: string;
  ciphertext_b64: string;
  plaintext_utf8: string;
  created_at_utc: number;
}

export interface ChatRoomDto {
  room_id: string;
  title: string;
  invite_code: string;
  member_count: number;
  messages: ChatMessageDto[];
  created_at_utc: number;
}

export interface DirectMessageDto {
  dm_id: string;
  peer_pubkey_hex: string;
  text: string;
  wrapped_kind: 1059 | 44;
  created_at_utc: number;
}

export interface CommunityPollOptionDto {
  option_id: string;
  label: string;
  votes: number;
}

export interface CommunityPollDto {
  poll_id: string;
  ward_id: string;
  question: string;
  options: CommunityPollOptionDto[];
  voted_option_id: string | null;
  created_at_utc: number;
}

export interface BazaarNoticeDto {
  ad_id: string;
  ward_id: string;
  merchant_name: string;
  headline: string;
  region: "IN" | "GLOBAL";
  currency_unit: "INR" | "SATS";
  sponsored: true;
}

export interface LiveAudioRoomDto {
  room_id: string;
  title: string;
  host_pubkey_hex: string;
  speaker_count: number;
  kind: 30311;
  created_at_utc: number;
}

export interface GazetteEntryDto {
  doc_key: string;
  ministry: string;
  title: string;
  summary: string;
  source_sha256: string;
}

export interface TransparencySummaryDto {
  publishable_legal: number;
  deficient_rejected: number;
  restored: number;
  csam_silent_band: string;
  rule16_confidential_band: string;
  band_delay_secs: number;
}

export interface NativeCivicCoreModule {
  initRuntime(wardId: string, defaultGeohash7: string, storageQuotaMb: number): Promise<void>;
  castColdStartPollVote(pollIdHex: string, optionCode: string, nowUtc: number): Promise<string>;
  provisionCitizenVault(primaryPin: string, duressPin: string): Promise<string>;
  unlockWithPin(pin: string, storageDirPath: string | null): Promise<UnlockStatusDto>;
  submitPhotoReport(
    statutoryRuleId: string,
    title: string,
    summary: string,
    geohash7: string,
    rawImageBase64: string,
    rgbWidth: number,
    rgbHeight: number,
    rgbPreviewBase64: string,
    nowUtc: number
  ): Promise<MediaIntakeOutcomeDto>;
  submitVernacularVoiceReport(
    bcp47Lang: string,
    geohash7: string,
    durationMs: number,
    audioMimeType: string,
    audioBase64: string,
    nowUtc: number
  ): Promise<string>;
  tickHardwareGovernor(
    batteryPct: number,
    isCharging: boolean,
    thermalCelsiusTenths: number,
    swarmRamUsedMb: number,
    storageUsedMb: number,
    radioLinkMode: RadioLinkMode,
    nowUtc: number
  ): Promise<SwarmTickOutcomeDto>;
  dispatchJsonRpc(commandJson: string): Promise<string>;
}

/**
 * NodeRole bitflags matching `crates/civic-types/src/manifest.rs`.
 */
export const NodeRoleFlags = {
  WARD_CACHE: 0b0000_0001,
  FROSTR_GUARDIAN: 0b0000_0010,
  BLOSSOM_MIRROR: 0b0000_0100,
  CVM_AI_WORKER: 0b0000_1000,
  BLE_MESH_MULE: 0b0001_0000,
  LORA_VMN_BRIDGE: 0b0010_0000,
} as const;
