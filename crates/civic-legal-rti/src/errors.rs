use civic_types::errors::CivicTypeError;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LegalRtiError {
    #[error("legal register multi-sig quorum failed: required {required} valid maintainer signatures, got {valid}")]
    InsufficientMaintainerQuorum { required: usize, valid: usize },

    #[error("statutory rule '{0}' not found in legal register")]
    RuleNotFound(String),

    #[error("RTI application generation requires a breached or fraudulent issue, got stage '{0}'")]
    IssueNotEligibleForStatutoryRti(String),

    #[error("cryptographic signature error: {0}")]
    CryptoError(String),

    #[error("serialization error: {0}")]
    SerializationError(String),

    #[error("protocol type error: {0}")]
    ProtocolError(#[from] CivicTypeError),
}
