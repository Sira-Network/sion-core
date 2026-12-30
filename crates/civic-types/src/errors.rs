use thiserror::Error;

/// Unified error hierarchy for protocol validation, spatial encoding,
/// Merkle verification, and binary wire codecs.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CivicTypeError {
    #[error("invalid geohash '{0}': expected 1..=12 lowercase base32 characters")]
    InvalidGeohash(String),

    #[error("latitude {lat_microdeg} microdeg or longitude {lon_microdeg} microdeg out of range")]
    InvalidCoordinates {
        lat_microdeg: i64,
        lon_microdeg: i64,
    },

    #[error("unsupported or mismatched Nostr event kind: expected {expected}, got {actual}")]
    InvalidEventKind { expected: u16, actual: u16 },

    #[error("missing required Nostr tag '{0}'")]
    MissingRequiredTag(&'static str),

    #[error("malformed Nostr tag '{tag}': {reason}")]
    MalformedTag { tag: String, reason: String },

    #[error("payout split basis points must sum to 10000, got {0}")]
    BasisPointsMismatch(u32),

    #[error("resource budget out of safe bounds: {0}")]
    InvalidResourceBudget(String),

    #[error("illegal accountability stage transition from {from:?} to {to:?}: {reason}")]
    InvalidStageTransition {
        from: String,
        to: String,
        reason: String,
    },

    #[error("jurisdiction untag requires signed statutory citation")]
    MissingStatuteCitation,

    #[error("proximity witness RSSI {0} dBm outside plausible BLE verification envelope [-100, -20]")]
    ImplausibleBleRssi(i8),

    #[error("wire payload size {actual} bytes exceeds strict budget of {max} bytes")]
    PayloadBudgetExceeded { actual: usize, max: usize },

    #[error("binary frame decode failure: {0}")]
    BinaryDecodeError(String),

    #[error("cryptographic signature or Merkle proof verification failed: {0}")]
    CryptoVerificationFailed(String),

    #[error("RFC 8785 JCS canonicalization error: {0}")]
    CanonicalJsonError(String),

    #[error("JSON serialization error: {0}")]
    JsonError(String),

    #[error("hex decode error: {0}")]
    HexError(String),
}
