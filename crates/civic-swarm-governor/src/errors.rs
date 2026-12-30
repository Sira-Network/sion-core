use civic_types::errors::CivicTypeError;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GovernorError {
    #[error("requested swarm role '{role}' paused by citizen hardware governor: {reason}")]
    RolePausedByGovernor { role: &'static str, reason: String },

    #[error("Nutzap mint URL '{actual}' does not match node manifest mint '{expected}'")]
    UntrustedCashuMint { expected: String, actual: String },

    #[error("Nutzap P2PK lock key '{actual}' does not match node P2PK pubkey '{expected}'")]
    P2pkLockMismatch { expected: String, actual: String },

    #[error("Nutzap amount {offered} below required tool price {required}")]
    InsufficientNutzapPayment { required: u64, offered: u64 },

    #[error("duplicate Cashu proof secret digest '{0}' rejected (double-spend attempt)")]
    DuplicateCashuProofSpent(String),

    #[error("protocol type error: {0}")]
    ProtocolError(#[from] CivicTypeError),

    #[error("invalid user node limit setting: {0}")]
    InvalidUserLimits(String),
}
