/**
 * Typed TypeScript SDK wrapping `WasmCivicClient` (`civic-ffi-core` WASM build)
 * for `apps/web-pwa-nsite` (`NIP-5A` PWA).
 */

export interface RawWasmCivicClient {
  dispatch(commandJson: string): string;
}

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

export class CivicWebSdk {
  constructor(private readonly wasm: RawWasmCivicClient) {}

  private call<T>(payload: Record<string, unknown>): T {
    const raw = this.wasm.dispatch(JSON.stringify(payload));
    return JSON.parse(raw) as T;
  }

  getProtocolInfo(): {
    protocol_version: string;
    ward_id: string;
    default_geohash_7: string;
    active_npub_hex: string | null;
  } {
    return this.call({ op: "get_protocol_info" });
  }

  castInstantColdstartPollVote(
    pollEventIdHex: string,
    optionCode: string,
    nowUtc = Math.floor(Date.now() / 1000)
  ): { signed_event: unknown } {
    return this.call({
      op: "cast_poll_vote",
      poll_event_id_hex: pollEventIdHex,
      option_code: optionCode,
      now_utc: nowUtc,
    });
  }

  provisionVault(primaryPin: string, duressPin: string): { npub_xonly_hex: string } {
    return this.call({
      op: "provision_vault",
      primary_pin: primaryPin,
      duress_pin: duressPin,
    });
  }

  unlockVault(pin: string): UnlockStatusDto {
    return this.call({ op: "unlock_vault", pin });
  }

  submitPhotoReport(params: {
    statutory_rule_id: string;
    title: string;
    summary: string;
    geohash_7: string;
    raw_image_base64: string;
    rgb_width: number;
    rgb_height: number;
    rgb_preview_base64: string;
    now_utc?: number;
  }): MediaIntakeOutcomeDto {
    return this.call({
      op: "submit_photo_report",
      ...params,
      now_utc: params.now_utc ?? Math.floor(Date.now() / 1000),
    });
  }

  evaluateWardScorecard(
    populationFactor = 100.0,
    nowUtc = Math.floor(Date.now() / 1000)
  ): { scorecard: unknown; spatial_cascades: unknown[] } {
    return this.call({
      op: "evaluate_ward_scorecard",
      population_factor: populationFactor,
      now_utc: nowUtc,
    });
  }

  exportRtiAndSyndication(params: {
    issue_id: string;
    ngo_proxy_name: string;
    ngo_reg_ref: string;
    filing_address: string;
    nsite_gateway_base: string;
    now_utc?: number;
  }): RtiAndSyndicationExportDto {
    return this.call({
      op: "export_rti_and_syndication",
      ...params,
      now_utc: params.now_utc ?? Math.floor(Date.now() / 1000),
    });
  }

  getWalletSummary(): WalletAndYieldSummaryDto {
    return this.call({ op: "get_wallet_summary" });
  }
}
