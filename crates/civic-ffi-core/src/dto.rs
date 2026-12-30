use serde::{Deserialize, Serialize};

/// Returned across FFI after Primary or Duress PIN entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi-bindings", derive(uniffi::Record))]
pub struct UnlockStatusDto {
    /// `"PRIMARY_CITIZEN"` or `"DECOY_READ_ONLY"`.
    pub mode: String,
    pub primary_wiped: bool,
    pub decoy_headlines_count: u32,
    pub active_npub_xonly_hex: Option<String>,
    /// Populated only when Duress wipes an unlocked session so the client can also revoke Share #2 remotely.
    #[serde(default)]
    pub guardian_auth_token_for_revoke: Option<String>,
}

/// Returned when a citizen captures a street hazard photo (`<= 40 KB` scrubbed WebP/AVIF/JPEG).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi-bindings", derive(uniffi::Record))]
pub struct MediaIntakeOutcomeDto {
    /// `"CREATED_CANONICAL_ISSUE"` or `"PROMPT_ONE_TAP_COSIGN"`.
    pub action: String,
    pub matched_existing_issue_id: Option<String>,
    pub created_issue_id: Option<String>,
    pub blossom_sha256_hex: String,
    pub dhash_hex: String,
    pub signed_nostr_event_json: Option<String>,
}

/// Returned on every OS background/foreground telemetry tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi-bindings", derive(uniffi::Record))]
pub struct SwarmTickOutcomeDto {
    pub admitted_roles_mask: u32,
    pub paused_by_governor: bool,
    pub manifest_beacon_dirty: bool,
    pub signed_manifest_event_json: Option<String>,
    pub active_transport_stage: u8,
    pub selected_endpoint_uri: String,
    pub pruned_stale_streams: u32,
    pub queued_in865_lora_frames: u32,
}

/// Statutory RTI PDF + RSS 2.0 + ActivityPub export package for a breached/fraudulent ward issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi-bindings", derive(uniffi::Record))]
pub struct RtiAndSyndicationExportDto {
    pub rti_reference_id: String,
    pub pdf_base64: String,
    pub rss20_xml: String,
    pub activitypub_json: String,
}

/// Summary of the citizen's non-custodial `NIP-60` Cashu wallet and mobile node earnings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi-bindings", derive(uniffi::Record))]
pub struct WalletAndYieldSummaryDto {
    pub nutzap_p2pk_pubkey_hex: String,
    pub wallet_balance_sats: u64,
    pub cvm_earned_units: u64,
    pub active_ward_bounty_funded_sats: u64,
}

/// One engine's pass/fail line in the on-device self-test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi-bindings", derive(uniffi::Record))]
pub struct EngineDiagnosticItemDto {
    pub crate_name: String,
    pub display_name: String,
    pub passed: bool,
    pub detail: String,
}

/// Result of the 13-engine on-device self-test (`run_self_diagnostics`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi-bindings", derive(uniffi::Record))]
pub struct DiagnosticsReportDto {
    pub all_passed: bool,
    pub total_engines: u32,
    pub passed_engines: u32,
    pub protocol_version: String,
    pub engines: Vec<EngineDiagnosticItemDto>,
}
