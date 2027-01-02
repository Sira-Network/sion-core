use serde::{Deserialize, Serialize};

/// Canonical Nostr NIP kinds and V2 Civic-NIP extension kinds.
///
/// Custom Civic-NIP addressable events reside in the NIP-01 parameterized
/// replaceable range (`30000..=39999`) so unmodified relays (`strfry`, `Citrine`,
/// `nostr-rs-relay`) index, store, and NIP-77 reconcile them natively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum CivicEventKind {
    // --- Standard Nostr Protocol Kinds ---
    /// NIP-01 User Metadata
    Metadata = 0,
    /// NIP-01 Short Text Note
    TextNote = 1,
    /// NIP-02 Contact / Follow List
    ContactList = 3,
    /// NIP-09 Event Deletion Request (rejected on locked civic accountability relays)
    DeletionRequest = 5,
    /// NIP-18 Repost (supports Undo via NIP-09 `kind: 5` on social posts)
    Repost = 6,
    /// NIP-25 Reaction (`support`, `impact`, `urgent`, `helpful`, `care` via `civic-reaction` tag)
    Reaction = 7,
    /// NIP-17 / NIP-44 Private 1-on-1 Direct Message Rumor
    Nip44DirectMessage = 14,
    /// Legacy NIP-EE Marmot KeyPackage (read-only migration; emit `30443`)
    LegacyMarmotKeyPackage = 443,
    /// Marmot Protocol Welcome Message
    MarmotWelcome = 444,
    /// Marmot Protocol Encrypted Group Commit / Application Frame
    MarmotGroupEvent = 445,
    /// NIP-88 Poll Response (1-person-1-vote when paired with ZK nullifier tag)
    PollResponse = 1018,
    /// NIP-03 OpenTimestamps Bitcoin Attestation Proof (upstream unrecommended; prefer RFC 3161 + epoch roots)
    OpenTimestamps = 1040,
    /// NIP-59 Gift Wrap Envelope (carries NIP-44 v2 encrypted rumors)
    GiftWrap = 1059,
    /// NIP-88 Civic Poll Definition
    PollDefinition = 1068,
    /// NIP-A0 Vernacular Citizen Voice Message (15s voice-to-ticket intake)
    VoiceMessage = 1222,
    /// SION-NIP-01 Two-Party Signed CDN Bandwidth Receipt (PRIVATE_TRANSPORT_ONLY)
    BandwidthDeliveryReceipt = 3880,
    /// SION-NIP-02 Signed Edge Inference Job Result (PRIVATE_TRANSPORT_ONLY)
    InferenceJobResult = 3881,
    /// SION-NIP-03 Individual Payout Statement (PRIVATE_TRANSPORT_ONLY)
    PayoutStatement = 3882,
    /// SION-NIP-04 M-of-N Publishable Scoped Withholding / Restore Notice (non-Rule-16, non-CSAM only)
    ScopedWithholdingNotice = 3883,
    /// SION-NIP-04 Public Redacted Legal-Order Transparency Record
    LegalOrderTransparencyRecord = 3884,
    /// NIP-5A Static Web App (`nsite`) Manifest Entry
    NsiteManifest = 5128,
    /// NIP-75 Neighborhood Street-Repair / Civic Zap Goal
    ZapGoal = 9041,
    /// NIP-61 Cashu P2PK Nutzap Micropayment Receipt (disabled for India INR)
    CashuNutzap = 9321,
    /// NIP-51 Mute List (private NIP-44 self-encrypted threads + words)
    MuteList = 10000,
    /// NIP-51 Pin List (author pinned post event ID)
    PinList = 10001,
    /// NIP-65 Relay List Metadata (Outbox / Inbox Gossip Routing; also replaces legacy 10051)
    RelayListMetadata = 10002,
    /// NIP-51 Bookmark List (private NIP-44 self-encrypted post IDs)
    BookmarkList = 10003,
    /// NIP-51 Interests List (local on-device preference list; interest *sets* are kind 30015)
    InterestList = 10015,
    /// NIP-85 Trusted Assertion Provider Declaration
    TrustedAssertionProviders = 10040,
    /// Deprecated legacy NIP-EE Marmot Relay List (superseded by NIP-65 `kind: 10002`)
    MarmotRelayList = 10051,
    /// NIP-5A Root Site Mapping
    NsiteRoot = 15128,
    /// SION-NIP-01 Cooperative Node Liveness Ping (ephemeral; NOT for stealth storage audits)
    NodeLivenessPing = 23880,
    /// SION-NIP-01 Cooperative Node Liveness Pong (ephemeral)
    NodeLivenessPong = 23881,
    /// NIP-46 Nostr Connect / FROSTR Guardian Co-Signing RPC (NIP-44 encrypted)
    NostrConnectRpc = 24133,
    /// NIP-85 Trusted Assertion: User Web-of-Trust Rank (Relatr)
    TrustedUserAssertion = 30382,
    /// NIP-85 Trusted Assertion: Event Spam/Authenticity Score
    TrustedEventAssertion = 30383,
    /// NIP-99 Classified Listing Base
    ClassifiedListing = 30402,
    /// Current Marmot Protocol MLS KeyPackage (replaces removed NIP-EE kind 443)
    MarmotKeyPackage = 30443,

    // --- V2 Custom Civic-NIP & SION-NIP Extension Suite ---
    /// Sira Phase 4 raw scraper envelope (FORBIDDEN on public strfry relays — private transport only)
    SiraScraperEnvelope = 3885,
    /// SION-SPEC-05 Two-Party Compute Escrow Receipt (PRIVATE_TRANSPORT_ONLY)
    ComputeEscrowReceipt = 3886,
    /// Legacy kind 30166 (collides with NIP-66 Relay Discovery; replaced by `33885`)
    LegacyMobileNodeManifest = 30166,
    /// Privacy-Preserving Geohash Civic Ad Campaign (India INR mode forbids `cashu_mint_url`)
    CivicAdCampaign = 30405,
    /// 8-Stage Ground Issue Statutory Accountability State Machine
    GroundIssueLifecycle = 30880,
    /// Multi-Sig Statutory Legal & Constitutional Rules Register (`legal_register.json`)
    StatutoryLegalRegister = 30881,
    /// Opposition Party / Press Cryptographic Commitment (`ENDORSE_CAUSE`)
    EndorseCause = 30882,
    /// SION-NIP-01 CDN Node Offer
    CdnNodeOffer = 33880,
    /// SION-NIP-02 Compute Node Offer
    ComputeNodeOffer = 33881,
    /// SION-NIP-01 Storage Deal Manifest (cleared asset)
    StorageDealManifest = 33882,
    /// SION-NIP-04 Moderation Policy Set & M-of-N Moderator Keys
    ModerationPolicySet = 33883,
    /// SION-NIP-03 Salted Payout Epoch Merkle Root
    PayoutEpochRoot = 33884,
    /// SION-NIP-05 User-Defined Mobile Edge Node Resource & Role Manifest (replaces colliding 30166)
    MobileNodeManifest = 33885,
    /// Sira Vault 2 Public Read Edge two-level manifest root pointer (`~500 B`, index in Blossom)
    SiraVault2RootManifest = 33886,
    /// Sira Vault 1 Encrypted DR Vault two-level manifest root pointer (NIP-44 encrypted to owner)
    SiraVault1EncryptedRoot = 33887,
    /// SION-NIP-06 Signed Sandboxed Mini-App Manifest (replaces colliding 33886)
    MiniAppManifest = 33888,
    /// SION-SPEC-04 Quorum-Verified Breaking Alert Epoch Marker (coarse bucket wake index)
    BreakingAlertEpochMarker = 33889,
    /// SION-SPEC-05 Signed Compute Grant Notice (parameterized replaceable)
    ComputeGrantNotice = 33890,
    /// SION-SPEC-06 Author-Signed Post Interaction Settings (`d = post_id`, reply/quote/visibility gate)
    PostInteractionSettings = 33891,
    /// SION-SPEC-06 Scoped Single-Author Follow Attestation (`d = author_pubkey`, proves follow without public kind:3)
    ScopedFollowAttestation = 33892,
}

impl CivicEventKind {
    /// Numeric Nostr `kind` integer.
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Parses a raw Nostr event kind integer if recognized by the Civic V2 engine.
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::Metadata),
            1 => Some(Self::TextNote),
            3 => Some(Self::ContactList),
            5 => Some(Self::DeletionRequest),
            6 => Some(Self::Repost),
            7 => Some(Self::Reaction),
            14 => Some(Self::Nip44DirectMessage),
            443 => Some(Self::LegacyMarmotKeyPackage),
            444 => Some(Self::MarmotWelcome),
            445 => Some(Self::MarmotGroupEvent),
            1018 => Some(Self::PollResponse),
            1040 => Some(Self::OpenTimestamps),
            1059 => Some(Self::GiftWrap),
            1068 => Some(Self::PollDefinition),
            1222 => Some(Self::VoiceMessage),
            3880 => Some(Self::BandwidthDeliveryReceipt),
            3881 => Some(Self::InferenceJobResult),
            3882 => Some(Self::PayoutStatement),
            3883 => Some(Self::ScopedWithholdingNotice),
            3884 => Some(Self::LegalOrderTransparencyRecord),
            3885 => Some(Self::SiraScraperEnvelope),
            3886 => Some(Self::ComputeEscrowReceipt),
            5128 => Some(Self::NsiteManifest),
            9041 => Some(Self::ZapGoal),
            9321 => Some(Self::CashuNutzap),
            10000 => Some(Self::MuteList),
            10001 => Some(Self::PinList),
            10002 => Some(Self::RelayListMetadata),
            10003 => Some(Self::BookmarkList),
            10015 => Some(Self::InterestList),
            10040 => Some(Self::TrustedAssertionProviders),
            10051 => Some(Self::MarmotRelayList),
            15128 => Some(Self::NsiteRoot),
            23880 => Some(Self::NodeLivenessPing),
            23881 => Some(Self::NodeLivenessPong),
            24133 => Some(Self::NostrConnectRpc),
            30166 => Some(Self::LegacyMobileNodeManifest),
            30382 => Some(Self::TrustedUserAssertion),
            30383 => Some(Self::TrustedEventAssertion),
            30402 => Some(Self::ClassifiedListing),
            30405 => Some(Self::CivicAdCampaign),
            30443 => Some(Self::MarmotKeyPackage),
            30880 => Some(Self::GroundIssueLifecycle),
            30881 => Some(Self::StatutoryLegalRegister),
            30882 => Some(Self::EndorseCause),
            33880 => Some(Self::CdnNodeOffer),
            33881 => Some(Self::ComputeNodeOffer),
            33882 => Some(Self::StorageDealManifest),
            33883 => Some(Self::ModerationPolicySet),
            33884 => Some(Self::PayoutEpochRoot),
            33885 => Some(Self::MobileNodeManifest),
            33886 => Some(Self::SiraVault2RootManifest),
            33887 => Some(Self::SiraVault1EncryptedRoot),
            33888 => Some(Self::MiniAppManifest),
            33889 => Some(Self::BreakingAlertEpochMarker),
            33890 => Some(Self::ComputeGrantNotice),
            33891 => Some(Self::PostInteractionSettings),
            33892 => Some(Self::ScopedFollowAttestation),
            _ => None,
        }
    }

    /// True if public relays MUST reject this event kind (private TLS / NIP-44 transport only).
    #[inline]
    pub const fn is_private_transport_only(self) -> bool {
        matches!(
            self,
            Self::BandwidthDeliveryReceipt
                | Self::InferenceJobResult
                | Self::PayoutStatement
                | Self::SiraScraperEnvelope
                | Self::ComputeEscrowReceipt
        )
    }

    /// True if the kind falls in NIP-01 parameterized replaceable range (`30000..40000`),
    /// addressed deterministically by `(pubkey, kind, d-tag)`.
    #[inline]
    pub const fn is_parameterized_replaceable(self) -> bool {
        let k = self as u16;
        k >= 30000 && k < 40000
    }

    /// True if the kind falls in NIP-01 ephemeral range (`20000..30000`).
    #[inline]
    pub const fn is_ephemeral(self) -> bool {
        let k = self as u16;
        k >= 20000 && k < 30000
    }

    /// True if civic accountability relays must reject NIP-09 (`kind: 5`) deletions
    /// and enforce strict monotonic anti-backdating on `created_at`.
    #[inline]
    pub const fn is_immutable_accountability_record(self) -> bool {
        matches!(
            self,
            Self::PollDefinition
                | Self::PollResponse
                | Self::OpenTimestamps
                | Self::GroundIssueLifecycle
                | Self::StatutoryLegalRegister
                | Self::EndorseCause
        )
    }
}

/// Maximum byte length accepted for an inbound NIP-25 reaction content string.
pub const MAX_REACTION_CONTENT_BYTES: usize = 32;

/// Canonical 5 constructive civic reactions mapped onto standard NIP-25 `kind: 7`.
///
/// Intentionally excludes outrage/anger buttons to avoid amplifying misinformation
/// while giving citizens actionable solidarity, local confirmation, and escalation signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CivicReaction {
    Support,
    Impact,
    Urgent,
    Helpful,
    Care,
}

impl CivicReaction {
    /// Canonical ordered list of all 5 supported civic reactions.
    pub const ALL: [Self; 5] = [
        Self::Support,
        Self::Impact,
        Self::Urgent,
        Self::Helpful,
        Self::Care,
    ];

    /// Stable machine code used in `["civic-reaction", "<code>"]` tags and storage keys.
    #[inline]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Support => "support",
            Self::Impact => "impact",
            Self::Urgent => "urgent",
            Self::Helpful => "helpful",
            Self::Care => "care",
        }
    }

    /// Standard NIP-25 `kind: 7` event `content` string.
    #[inline]
    pub const fn nip25_content(self) -> &'static str {
        match self {
            Self::Support => "+",
            Self::Impact => "📍",
            Self::Urgent => "🚨",
            Self::Helpful => "💡",
            Self::Care => "🤝",
        }
    }

    /// Parses a reaction strictly from the 5-code allowlist (fails closed on unknown/oversized input).
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "support" => Some(Self::Support),
            "impact" => Some(Self::Impact),
            "urgent" => Some(Self::Urgent),
            "helpful" => Some(Self::Helpful),
            "care" => Some(Self::Care),
            _ => None,
        }
    }

    /// Parses an inbound NIP-25 `kind: 7` event strictly from the 5-reaction allowlist.
    /// Accepts explicit `["civic-reaction", code]` tag first (when valid), falling back to
    /// safe content symbols (including legacy `"+"` and heart emoji mapped to `Support`).
    pub fn from_nip25(content: &str, civic_tag: Option<&str>) -> Option<Self> {
        if content.len() > MAX_REACTION_CONTENT_BYTES {
            return None;
        }
        let by_content = match content.trim() {
            "+" | "+1" | "❤" | "❤️" | "♥" | "♥️" => Some(Self::Support),
            "📍" => Some(Self::Impact),
            "🚨" => Some(Self::Urgent),
            "💡" => Some(Self::Helpful),
            "🤝" => Some(Self::Care),
            _ => None,
        };
        if let Some(tag) = civic_tag {
            if tag.len() > MAX_REACTION_CONTENT_BYTES {
                return None;
            }
            let by_tag = Self::from_code(tag)?;
            // Reject mismatched hostile content even when tag claims a valid code
            return match by_content {
                Some(c) if c == by_tag => Some(by_tag),
                None if content.trim().is_empty() => Some(by_tag),
                _ => None,
            };
        }
        by_content
    }
}

/// Relay bounds mirroring `services/bootstrap-cache-relay/config/strfry.conf` (Audit #4).
pub const STRFRY_MAX_CONTENT_BYTES: usize = 49_152;
pub const STRFRY_MAX_TAG_VAL_BYTES: usize = 1024;
pub const STRFRY_MAX_EVENT_BYTES: usize = 65_536;

/// Fail-closed check ensuring an event stays within `strfry` size caps before publishing/accepting.
/// Estimates full JSON envelope size conservatively (content + tags + fixed event framing overhead).
pub fn validate_strfry_bounds(content: &str, tags: &[Vec<String>]) -> Result<(), String> {
    let content_bytes = content.len();
    if content_bytes > STRFRY_MAX_CONTENT_BYTES {
        return Err(format!(
            "event content {content_bytes} B exceeds strfry cap {STRFRY_MAX_CONTENT_BYTES} B"
        ));
    }
    let mut tags_bytes: usize = 2; // outer []
    for tag in tags {
        tags_bytes += 2; // inner []
        let is_indexed = tag.first().is_some_and(|k| k.len() == 1);
        for val in tag {
            if is_indexed && val.len() > STRFRY_MAX_TAG_VAL_BYTES {
                return Err(format!(
                    "indexed tag value {} B exceeds cap {STRFRY_MAX_TAG_VAL_BYTES} B",
                    val.len()
                ));
            }
            if val.len() > STRFRY_MAX_EVENT_BYTES {
                return Err(format!(
                    "tag value {} B exceeds event cap {STRFRY_MAX_EVENT_BYTES} B",
                    val.len()
                ));
            }
            // Account for quotes + comma + possible escaping margin (conservative JSON sizing)
            tags_bytes += val.len() + 4;
        }
    }
    let estimated_event_bytes = content_bytes + tags_bytes + 320;
    if estimated_event_bytes >= STRFRY_MAX_EVENT_BYTES {
        return Err(format!(
            "estimated serialized event {estimated_event_bytes} B must be < {STRFRY_MAX_EVENT_BYTES} B"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod sira_kinds_tests {
    use super::*;

    #[test]
    fn vault_manifest_kinds_roundtrip() {
        assert_eq!(
            CivicEventKind::from_u16(33886),
            Some(CivicEventKind::SiraVault2RootManifest)
        );
        assert_eq!(
            CivicEventKind::from_u16(33887),
            Some(CivicEventKind::SiraVault1EncryptedRoot)
        );
        assert!(CivicEventKind::SiraVault2RootManifest.is_parameterized_replaceable());
        assert!(CivicEventKind::SiraVault1EncryptedRoot.is_parameterized_replaceable());
        assert_eq!(
            CivicEventKind::from_u16(3885),
            Some(CivicEventKind::SiraScraperEnvelope)
        );
        assert_eq!(
            CivicEventKind::from_u16(3886),
            Some(CivicEventKind::ComputeEscrowReceipt)
        );
        assert!(CivicEventKind::ComputeEscrowReceipt.is_private_transport_only());
        assert_eq!(
            CivicEventKind::from_u16(33890),
            Some(CivicEventKind::ComputeGrantNotice)
        );
        assert!(CivicEventKind::ComputeGrantNotice.is_parameterized_replaceable());
        assert_eq!(CivicEventKind::from_u16(10000), Some(CivicEventKind::MuteList));
        assert_eq!(CivicEventKind::from_u16(10001), Some(CivicEventKind::PinList));
        assert_eq!(CivicEventKind::from_u16(10003), Some(CivicEventKind::BookmarkList));
        assert_eq!(
            CivicEventKind::from_u16(33891),
            Some(CivicEventKind::PostInteractionSettings)
        );
        assert_eq!(
            CivicEventKind::from_u16(33892),
            Some(CivicEventKind::ScopedFollowAttestation)
        );
        assert!(CivicEventKind::PostInteractionSettings.is_parameterized_replaceable());
        assert!(CivicEventKind::ScopedFollowAttestation.is_parameterized_replaceable());
        assert!(!CivicEventKind::PostInteractionSettings.is_private_transport_only());
        assert!(!CivicEventKind::PostInteractionSettings.is_immutable_accountability_record());
        assert!(!CivicEventKind::ScopedFollowAttestation.is_private_transport_only());
        assert!(!CivicEventKind::ScopedFollowAttestation.is_immutable_accountability_record());
    }

    #[test]
    fn strfry_bounds_accepts_compact_and_rejects_oversize() {
        let tags = vec![vec!["d".to_string(), "sira-v2-effectiveness".to_string()]];
        assert!(validate_strfry_bounds(r#"{"index_sha256":"abc"}"#, &tags).is_ok());

        let big_content = "x".repeat(STRFRY_MAX_CONTENT_BYTES + 1);
        assert!(validate_strfry_bounds(&big_content, &[]).is_err());

        let big_tag = vec![vec!["x".to_string(), "a".repeat(STRFRY_MAX_TAG_VAL_BYTES + 1)]];
        assert!(validate_strfry_bounds("ok", &big_tag).is_err());

        let many_tags: Vec<Vec<String>> = (0..90)
            .map(|_| vec!["t".to_string(), "b".repeat(200)])
            .collect();
        let max_content = "c".repeat(STRFRY_MAX_CONTENT_BYTES);
        assert!(validate_strfry_bounds(&max_content, &many_tags).is_err());
    }

    #[test]
    fn civic_reactions_allowlist_and_hostile_rejections() {
        assert_eq!(CivicEventKind::from_u16(6), Some(CivicEventKind::Repost));
        assert_eq!(CivicEventKind::from_u16(7), Some(CivicEventKind::Reaction));
        assert_eq!(CivicReaction::ALL.len(), 5);
        for r in CivicReaction::ALL {
            assert_eq!(CivicReaction::from_code(r.code()), Some(r));
            assert_eq!(CivicReaction::from_nip25(r.nip25_content(), Some(r.code())), Some(r));
            assert_eq!(CivicReaction::from_nip25(r.nip25_content(), None), Some(r));
        }
        // Legacy NIP-25 heart / plus map cleanly to Support
        assert_eq!(CivicReaction::from_nip25("+", None), Some(CivicReaction::Support));
        assert_eq!(CivicReaction::from_nip25("❤️", None), Some(CivicReaction::Support));
        // Hostile / unsupported / rage-bait inputs fail closed
        assert_eq!(CivicReaction::from_nip25("😡", None), None);
        assert_eq!(CivicReaction::from_nip25("😡", Some("support")), None);
        assert_eq!(CivicReaction::from_nip25("<script>alert(1)</script>", None), None);
        assert_eq!(CivicReaction::from_nip25("+", Some("angry")), None);
        assert_eq!(CivicReaction::from_nip25("+1", None), Some(CivicReaction::Support));
        let huge = "x".repeat(MAX_REACTION_CONTENT_BYTES + 1);
        assert_eq!(CivicReaction::from_nip25(&huge, None), None);
    }
}
