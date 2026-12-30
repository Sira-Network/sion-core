//! # `civic-dedup-media`
//!
//! Perceptual deduplication and cryptographic media hygiene crate for Nostr Civic V2:
//! - Deterministic integer 64-bit `dHash` (`9x8` luminance gradient) without FPU drift.
//! - Borderless 9-cell `geohash_7` + statutory `rule_id` + `<= 500 m` Haversine duplicate detector.
//! - Lossless JPEG, WebP, and AVIF/ISO-BMFF EXIF/XMP/GPS container metadata scrubber
//!   with `<= 40 KB` default (`<= 50 KB` rural fallback) Blossom proof budget enforcement.
//! - BIP-340 Schnorr-signed Camera-to-Chain (`CivicCaptureClaim`) & `NIP-03` (`kind: 1040`)
//!   OpenTimestamps anchor event builder.

pub mod c2pa_claim;
pub mod c2pa_credentials;
pub mod dedup_engine;
pub mod dhash;
pub mod errors;
pub mod exif_scrub;

pub mod prelude {
    pub use crate::c2pa_claim::{CivicCaptureClaim, OpenTimestampsAnchorDraft};
    pub use crate::c2pa_credentials::{
        C2paCivicManifest, HardwareAttestationProof, HardwareAttestationTier,
        MAX_C2PA_ASSERTIONS, MAX_C2PA_CLOCK_SKEW_SECS, MAX_C2PA_IMAGE_DIM,
    };
    pub use crate::dedup_engine::{
        CandidateTicketIndexEntry, DedupConfig, DedupDecision, NineCellDedupEngine,
        MAX_DEDUP_INDEX_ENTRIES, MAX_DEDUP_SNAPSHOT_BYTES,
    };
    pub use crate::dhash::{
        compute_dhash_from_gray, compute_dhash_from_rgb, dhash_from_hex16, dhash_to_hex16,
        downsample_rgb_to_gray_9x8, hamming_distance_64,
    };
    pub use crate::errors::DedupMediaError;
    pub use crate::exif_scrub::{
        detect_media_format, scrub_container_metadata, verify_safe_image_dimensions, MediaFormat,
        ScrubbedMediaReport, DEFAULT_PROOF_BUDGET_BYTES, RURAL_FALLBACK_BUDGET_BYTES,
    };
}
