use civic_accountability_engine::errors::AccountabilityError;
use civic_cashu_ads::errors::CashuAdsError;
use civic_crypto_frostr::errors::FrostrCryptoError;
use civic_cvm_npu::errors::CvmNpuError;
use civic_dedup_media::errors::DedupMediaError;
use civic_legal_rti::errors::LegalRtiError;
use civic_marmot_mls::errors::MarmotMlsError;
use civic_media_blossom::errors::MediaBlossomError;
use civic_router_transport::errors::RouterTransportError;
use civic_storage_duress::errors::StorageDuressError;
use civic_swarm_governor::errors::GovernorError;
use civic_types::errors::CivicTypeError;
use thiserror::Error;

/// Unified cross-FFI error boundary mapping all 12 underlying Nostr Civic V2 crates
/// into structured diagnostic variants for Kotlin, Swift, and TypeScript/WASM callers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi-bindings", derive(uniffi::Error))]
#[cfg_attr(feature = "uniffi-bindings", uniffi(flat_error))]
pub enum CivicFfiError {
    #[error("protocol type error: {message}")]
    Types { message: String },

    #[error("duress vault / storage error: {message}")]
    StorageDuress { message: String },

    #[error("media deduplication / scrubbing error: {message}")]
    DedupMedia { message: String },

    #[error("FROSTR threshold / ZK error: {message}")]
    FrostrCrypto { message: String },

    #[error("accountability state machine error: {message}")]
    Accountability { message: String },

    #[error("legal register / RTI / syndication error: {message}")]
    LegalRti { message: String },

    #[error("mobile swarm governor error: {message}")]
    SwarmGovernor { message: String },

    #[error("multi-stage transport router error: {message}")]
    RouterTransport { message: String },

    #[error("Marmot MLS group room error: {message}")]
    MarmotMls { message: String },

    #[error("Blossom swarm / OpenTimestamps error: {message}")]
    MediaBlossom { message: String },

    #[error("Cashu NIP-60/61 / Ad escrow error: {message}")]
    CashuAds { message: String },

    #[error("ContextVM / IndicASR NPU error: {message}")]
    CvmNpu { message: String },

    #[error("operation blocked: vault is in read-only decoy mode")]
    VaultReadOnlyDecoy,

    #[error("internal runtime mutex poisoned")]
    MutexPoisoned,

    #[error("invalid FFI argument: {message}")]
    InvalidArgument { message: String },
}

impl CivicFfiError {
    #[inline]
    pub fn invalid_arg(msg: impl Into<String>) -> Self {
        Self::InvalidArgument {
            message: msg.into(),
        }
    }
}

impl From<CivicTypeError> for CivicFfiError {
    fn from(e: CivicTypeError) -> Self {
        Self::Types {
            message: e.to_string(),
        }
    }
}

impl From<StorageDuressError> for CivicFfiError {
    fn from(e: StorageDuressError) -> Self {
        if matches!(e, StorageDuressError::ReadOnlyDecoyActive) {
            Self::VaultReadOnlyDecoy
        } else {
            Self::StorageDuress {
                message: e.to_string(),
            }
        }
    }
}

impl From<DedupMediaError> for CivicFfiError {
    fn from(e: DedupMediaError) -> Self {
        Self::DedupMedia {
            message: e.to_string(),
        }
    }
}

impl From<FrostrCryptoError> for CivicFfiError {
    fn from(e: FrostrCryptoError) -> Self {
        Self::FrostrCrypto {
            message: e.to_string(),
        }
    }
}

impl From<AccountabilityError> for CivicFfiError {
    fn from(e: AccountabilityError) -> Self {
        Self::Accountability {
            message: e.to_string(),
        }
    }
}

impl From<LegalRtiError> for CivicFfiError {
    fn from(e: LegalRtiError) -> Self {
        Self::LegalRti {
            message: e.to_string(),
        }
    }
}

impl From<GovernorError> for CivicFfiError {
    fn from(e: GovernorError) -> Self {
        Self::SwarmGovernor {
            message: e.to_string(),
        }
    }
}

impl From<RouterTransportError> for CivicFfiError {
    fn from(e: RouterTransportError) -> Self {
        Self::RouterTransport {
            message: e.to_string(),
        }
    }
}

impl From<MarmotMlsError> for CivicFfiError {
    fn from(e: MarmotMlsError) -> Self {
        Self::MarmotMls {
            message: e.to_string(),
        }
    }
}

impl From<MediaBlossomError> for CivicFfiError {
    fn from(e: MediaBlossomError) -> Self {
        Self::MediaBlossom {
            message: e.to_string(),
        }
    }
}

impl From<CashuAdsError> for CivicFfiError {
    fn from(e: CashuAdsError) -> Self {
        Self::CashuAds {
            message: e.to_string(),
        }
    }
}

impl From<CvmNpuError> for CivicFfiError {
    fn from(e: CvmNpuError) -> Self {
        Self::CvmNpu {
            message: e.to_string(),
        }
    }
}
