use civic_storage_duress::errors::StorageDuressError;
use civic_types::errors::CivicTypeError;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FrostrCryptoError {
    #[error("invalid threshold quorum configuration: {0}")]
    InvalidQuorum(String),

    #[error("invalid secp256k1 scalar or curve point commitment: {0}")]
    InvalidPointCommitment(&'static str),

    #[error("byzantine partial signature detected from participant {participant}")]
    ByzantinePartialSignature { participant: String },

    #[error("final BIP-340 Schnorr signature verification failed")]
    Bip340VerificationFailed,

    #[error("NIP-46 / NIP-44 ECDH-AEAD envelope failure: {0}")]
    Nip46EnvelopeError(String),

    #[error("NIP-46 RPC request expired or replayed (timestamp {req_utc}, now {now_utc})")]
    RpcReplayOrExpired { req_utc: i64, now_utc: i64 },

    #[error("zkLogin proof verification failed: {0}")]
    ZkLoginVerificationFailed(String),

    #[error("offline electoral residency credential invalid: {0}")]
    InvalidElectoralCredential(String),

    #[error("backup word phrase invalid: {0}")]
    InvalidMnemonic(String),

    #[error("ZK-Residency Merkle or nullifier proof verification failed: {0}")]
    ZkResidencyVerificationFailed(String),

    #[error("duplicate vote or co-sign blocked: nullifier {nullifier_hex} already spent in scope {scope_id}")]
    DuplicateNullifierSpent {
        scope_id: String,
        nullifier_hex: String,
    },

    #[error("duress vault error: {0}")]
    VaultError(#[from] StorageDuressError),

    #[error("protocol type error: {0}")]
    ProtocolError(#[from] CivicTypeError),
}
