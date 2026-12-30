use civic_storage_duress::errors::StorageDuressError;
use civic_types::errors::CivicTypeError;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MediaBlossomError {
    #[error("Blossom SHA-256 integrity mismatch: expected {expected}, computed {actual}")]
    Sha256Mismatch { expected: String, actual: String },

    #[error("incomplete or out-of-order Blossom chunk stream: {0}")]
    InvalidChunkStream(String),

    #[error("Blossom BUD-01 (`kind: 24242`) authorization invalid or expired: {0}")]
    InvalidBlossomAuth(String),

    #[error("blob '{0}' not found in local Blossom swarm ring-buffer")]
    BlobNotFound(String),

    #[error("invalid NIP-5A nsite route or signature: {0}")]
    InvalidNsiteManifest(String),

    #[error("invalid NIP-03 OpenTimestamps binary `.ots` proof: {0}")]
    InvalidOpenTimestampsProof(String),

    #[error("storage ring error: {0}")]
    StorageError(#[from] StorageDuressError),

    #[error("invalid media profile configuration: {0}")]
    InvalidConfig(String),

    #[error("protocol type error: {0}")]
    ProtocolError(#[from] CivicTypeError),
}
