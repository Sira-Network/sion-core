//! # `civic-types`
//!
//! Foundation wire-protocol crate for the Nostr Civic V2 platform.
//! Provides zero-I/O, deterministic data structures, binary codecs, spatial math,
//! and Nostr event tag mappers shared across mobile FFI, WASM PWAs, ContextVM swarm
//! workers, and WPC `IN865` solar LoRa Village Mesh Node gateways.

pub mod ads_cvm;
pub mod errors;
pub mod geohash;
pub mod issue;
pub mod kinds;
pub mod legal;
pub mod manifest;
pub mod reliability_tier;
pub mod time_utc;

/// Semantic protocol version embedded in wire manifests and binary frames.
pub const CIVIC_PROTOCOL_VERSION: &str = "2.0.0";

/// Single-byte binary protocol version tag for 128B co-signs and 250B LoRa frames.
pub const CIVIC_BINARY_WIRE_VERSION: u8 = 2;

pub mod prelude {
    pub use crate::ads_cvm::{
        canonicalize_jcs, cep8_invocation_hash, AdPayoutSplit, Cep41StreamFrame, CivicAdCampaign,
        CurrencyUnit,
    };
    pub use crate::errors::CivicTypeError;
    pub use crate::geohash::{
        decode_geohash_bbox, decode_geohash_center, encode_geohash, haversine_meters,
        nine_cell_neighborhood, spatial_cascade_grid_id, GeoBoundingBox, GeoCoord,
    };
    pub use crate::issue::{
        build_merkle_inclusion_proof, compute_cosign_merkle_root, verify_merkle_inclusion_proof,
        BottleneckDeskRecord, CompactCosignWire, DepartmentJurisdictionState, EndorseCausePayload,
        GroundIssueRecord, IssueStage, LoRaVmnTicketFrame, MerkleProofStep, ProximityWitnessSig,
        StatuteUntagProof, VerificationVote, ZkResidencyProofRef,
    };
    pub use crate::kinds::{CivicEventKind, CivicReaction, MAX_REACTION_CONTENT_BYTES};
    pub use crate::legal::{
        bengaluru_bootstrap_register, ChiBreakdown, ChiTicketSample, EscalationLevel,
        LegalRegister, StatutoryRule,
    };
    pub use crate::manifest::{
        AvailabilityWindow, MobileNodeManifest, NetworkMode, NodeRole, ResourceBudget,
    };
    pub use crate::reliability_tier::{
        evaluate_broker_tier, BackgroundKillReason, BackgroundReliabilityTier,
        KillRecoveryBannerGate, ReliabilityHeartbeatTracker, KILL_RECOVERY_COOLDOWN_SECS,
        RELIABILITY_MIN_HEARTBEAT_HOURS_24H, RELIABILITY_MIN_SPAN_HOURS,
        RELIABILITY_MIN_UPTIME_BPS, RELIABILITY_WINDOW_HOURS,
    };
    pub use crate::time_utc::UtcDateTime;
}
