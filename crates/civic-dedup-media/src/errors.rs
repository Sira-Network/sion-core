use civic_types::errors::CivicTypeError;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DedupMediaError {
    #[error("image dimensions {width}x{height} invalid or buffer length {actual} != expected {expected}")]
    InvalidPixelBuffer {
        width: usize,
        height: usize,
        expected: usize,
        actual: usize,
    },

    #[error("invalid 16-character hex dHash '{0}'")]
    InvalidDhashHex(String),

    #[error("unsupported or unrecognized media container (expected AVIF, WebP, or JPEG)")]
    UnsupportedMediaFormat,

    #[error("malformed {format} container: {reason}")]
    CorruptedContainer { format: &'static str, reason: String },

    #[error("scrubbed media size {actual_bytes} B exceeds statutory proof budget {max_bytes} B")]
    MediaBudgetExceeded {
        actual_bytes: usize,
        max_bytes: usize,
    },

    #[error("privacy gate failed: residual EXIF/GPS signature still present after scrubbing")]
    ResidualMetadataDetected,

    #[error("cryptographic signing or verification error: {0}")]
    CryptoError(String),

    #[error("civic-types protocol error: {0}")]
    ProtocolTypeError(#[from] CivicTypeError),
}
