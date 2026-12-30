use thiserror::Error;

/// Error variants for dual-vault storage, PIN evaluation, duress wipe, and LRU quota management.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StorageDuressError {
    #[error("PIN or passphrase must be between 4 and 128 printable bytes without control characters")]
    InvalidPinFormat,

    #[error("primary PIN and duress PIN must not be identical")]
    PinCollision,

    #[error("PIN authentication failed")]
    AuthenticationFailed,

    #[error("primary citizen vault is locked or has been cryptographically wiped")]
    VaultLocked,

    #[error("vault is in read-only decoy mode; state-mutating citizen operations are disabled")]
    ReadOnlyDecoyActive,

    #[error("single item size {item_bytes} B exceeds total ring-buffer quota {quota_bytes} B")]
    ItemExceedsTotalQuota { item_bytes: u64, quota_bytes: u64 },

    #[error("unable to free {needed_bytes} B: all remaining ring-buffer entries are protected statutory evidence")]
    ProtectedEvidenceQuotaFull { needed_bytes: u64 },

    #[error("AEAD encryption or authentication tag verification failed")]
    AeadCryptoFailure,

    #[error("HKDF/HMAC key derivation error")]
    KeyDerivationFailure,

    #[error("corrupted vault persistence envelope: {0}")]
    CorruptedEnvelope(String),

    #[error("JSON serialization failure: {0}")]
    SerializationError(String),

    #[error("filesystem I/O failure: {0}")]
    IoError(String),

    #[error("compressed event envelope rejected: {0}")]
    CodecError(String),

    #[error("compressed event dictionary SHA-256 mismatch")]
    DictionaryMismatch,

    #[error("event size {size_bytes} B exceeds maximum allowed {max_bytes} B")]
    EventTooLarge { size_bytes: usize, max_bytes: usize },
}
