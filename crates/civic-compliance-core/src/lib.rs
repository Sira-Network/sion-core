//! # `civic-compliance-core`
//!
//! Pure-Rust, zero-C-dependency compliance and free-speech defence engine implementing
//! Wave 3 (`Sira/SION#58`, `SION-SPEC-01 §1.1/§3`, `SION-SPEC-02 §2–§7`):
//! - **`mod_gate` (`UC-49`, feature `media-decode`)**: Mandatory quarantine ingest gate,
//!   bounded pixel-domain PNG/JPEG/WebP decoder & clean PNG re-encoder (`<= 15 MiB`, `<= 16 MP`),
//!   256-bit pixel-domain dHash blocklist matcher, strict container-scoped C2PA detector,
//!   BIP-340 `ModerationClearanceToken`, and fail-closed PhotoDNA/NCMEC/StopNCII partner gate.
//! - **`legal_gateway` (`UC-50`, `UC-51`)**: Due-process order validator (India `Rule 3(1)(d)`
//!   3h, `s.69A` 6-ground, `Rule 3(2)(b)` 2h, Court, EU DSA `Art 9`, US DMCA `§512`),
//!   compile-time `DisclosureClass` separation (`Rule16Confidential`/`CsamSilent` ->
//!   `PrivateOpaqueEvict` with HMAC-SHA256 `opaque_id`), encrypted `ChaCha20-Poly1305` WORM
//!   evidence vault with metadata-bound AAD, strict M-of-N `kind:3883` multisig verifier,
//!   reversible geo-scoped `451` table, and pure deterministic `rank_public_feed`.
//! - **`age_vpc` (`UC-52`)**: DPDP Act 2023 `s.9` age gate (`<18` locks external relays,
//!   payouts, and tracking) + fail-closed DigiLocker VPC attestation verifier.

pub mod age_vpc;
pub mod legal_gateway;
#[cfg(feature = "media-decode")]
pub mod mod_gate;

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ComplianceError {
    #[error("unconfigured external adapter: {0}")]
    Unconfigured(String),
    #[error("media rejected by quarantine gate: {0}")]
    MediaRejected(String),
    #[error("media not found or not cleared")]
    NotFound,
    #[error("record already exists: {0}")]
    AlreadyExists(String),
    #[error("storage I/O error: {0}")]
    Io(String),
    #[error("cryptographic verification failed: {0}")]
    Crypto(String),
    #[error("policy validation failed: {0}")]
    Invalid(String),
    #[error("legal order rejected (deficient): {0}")]
    DeficientOrder(String),
}

pub(crate) fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn is_hex_range(s: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn apply_safe_open_flags(opts: &mut std::fs::OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW | O_NONBLOCK (stable Linux/Unix flags via libc-free constants)
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            const O_NONBLOCK: i32 = 0o4000;
            #[cfg(target_arch = "aarch64")]
            const O_NOFOLLOW: i32 = 0o100000;
            #[cfg(not(target_arch = "aarch64"))]
            const O_NOFOLLOW: i32 = 0o400000;
            opts.custom_flags(O_NONBLOCK | O_NOFOLLOW);
        }
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        {
            opts.custom_flags(0x0100 | 0x0004);
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd"
        )))]
        let _ = opts;
    }
}

pub(crate) fn fsync_parent_dir(path: &std::path::Path) -> Result<(), ComplianceError> {
    if let Some(parent) = path.parent() {
        let dir = std::fs::File::open(parent).map_err(|e| ComplianceError::Io(e.to_string()))?;
        dir.sync_all().map_err(|e| ComplianceError::Io(e.to_string()))?;
    }
    Ok(())
}

pub(crate) fn reject_if_symlink(path: &std::path::Path) -> Result<(), ComplianceError> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(ComplianceError::Io(format!(
            "refusing symlink path: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ComplianceError::Io(e.to_string())),
    }
}

pub mod prelude {
    pub use crate::age_vpc::{
        days_in_month_pub, evaluate_dob_policy, verify_digilocker_vpc_attestation,
        AgePolicyDecision, AgeTier, DigiLockerVpcAttestation, DigiLockerVpcConfig,
        VpcClearanceToken,
    };
    pub use crate::legal_gateway::{
        is_valid_iso_country, kind3883_signing_digest, rank_public_feed, verify_kind3883_multisig,
        DeficiencyNoticeDraft, DisclosureClass, EvictionDirective, FeedEventItem, FeedSortMode,
        IssuingAuthorityRank, LegalOrderInput, LegalOrderStateMachine, OrderType,
        PublicWithholdingPayload, ReadDecision, Sec69AGround, ValidatedOrder, WithholdingEntry,
        WithholdingStateTable, WormEvidenceVault,
    };
    #[cfg(feature = "media-decode")]
    pub use crate::mod_gate::{
        canonicalize_media_bytes, compute_perceptual_hash_256, detect_c2pa_jumbf,
        hamming_distance_256, sign_clearance_token, verify_clearance_token, BlocklistRegistry,
        CanonicalMedia, ClearanceOutcome, ModerationClearanceToken, NcmecConfig,
        PartnerGateConfig, PartnerStatus, PhotoDnaConfig, QuarantineMediaStore, ScanVerdict,
        StopNciiConfig, MAX_IMAGE_PIXELS, MAX_QUARANTINE_BYTES, MAX_QUARANTINE_FILES,
        MAX_UPLOAD_BYTES,
    };
    pub use crate::ComplianceError;
}
