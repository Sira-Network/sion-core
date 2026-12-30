use civic_types::errors::CivicTypeError;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MarmotMlsError {
    #[error("invalid Marmot KeyPackage (`kind: 443`): {0}")]
    InvalidKeyPackage(String),

    #[error("expired Marmot KeyPackage (expires_at {expires_at_utc}, now {now_utc})")]
    ExpiredKeyPackage { expires_at_utc: i64, now_utc: i64 },

    #[error("unsupported MLS ciphersuite '{0}'")]
    UnsupportedCiphersuite(String),

    #[error("member '{0}' is already active in this Marmot group")]
    DuplicateGroupMember(String),

    #[error("member or leaf index not active in ratchet tree: {0}")]
    MemberNotFound(String),

    #[error("epoch mismatch: local room at epoch {expected}, incoming frame for epoch {actual}")]
    EpochMismatch { expected: u64, actual: u64 },

    #[error("blinded epoch routing tag `h` mismatch")]
    EpochRoutingTagMismatch,

    #[error("forward-secrecy ratchet rejected replayed or out-of-window generation {0}")]
    ReplayOrConsumedGeneration(u32),

    #[error("HPKE / ChaCha20-Poly1305 AEAD cryptographic failure: {0}")]
    CryptoFailure(String),

    #[error("protocol type error: {0}")]
    ProtocolError(#[from] CivicTypeError),
}
