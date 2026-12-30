use civic_types::errors::CivicTypeError;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AccountabilityError {
    #[error("statutory rule '{0}' not found in verified LegalRegister")]
    UnknownStatutoryRule(String),

    #[error("proximity witness distance {distance_m} m exceeds 200 m BLE Proof-of-Presence limit")]
    WitnessOutOfRange { distance_m: u32 },

    #[error("neighbor verifier distance {distance_m} m exceeds 500 m Verification Veto limit")]
    VerifierOutOfRange { distance_m: u32 },

    #[error("duplicate witness or voter nullifier '{0}' rejected")]
    DuplicateActorNullifier(String),

    #[error("duplicate witness, cosigner, or voter pubkey '{0}' rejected")]
    DuplicateActorPubkey(String),

    #[error("reporter cannot act as their own independent proximity witness")]
    SelfWitnessForbidden,

    #[error("official pubkey '{0}' is not authorized for department '{1}'")]
    UnauthorizedOfficial(String, String),

    #[error("department '{0}' is not currently bound with active liability on this issue")]
    EntityNotActivelyBound(String),

    #[error("Trap 1 violation: cannot untag '{0}' by redirecting to itself")]
    SelfRedirectForbidden(String),

    #[error("Trap 2 violation: concrete desk designation and file reference code are mandatory")]
    EmptyBottleneckDesignation,

    #[error("official resolution proof requires a valid 64-char Blossom SHA-256 hex digest")]
    InvalidResolutionMediaHash,

    #[error("cryptographic BIP-340 signature verification failed: {0}")]
    InvalidSignature(String),

    #[error("ticket stage '{current}' does not permit action '{action}'")]
    ActionDisallowedInStage {
        current: String,
        action: &'static str,
    },

    #[error("protocol type validation error: {0}")]
    ProtocolType(#[from] CivicTypeError),
}
