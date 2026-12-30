use civic_types::errors::CivicTypeError;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CashuAdsError {
    #[error("malformed NUT-10 / NUT-11 P2PK secret or tag: {0}")]
    MalformedNut10Secret(String),

    #[error("NUT-11 P2PK witness verification failed: {0}")]
    InvalidP2pkWitness(String),

    #[error("NUT-11 SIG_ALL swap constraint violated: {0}")]
    SigAllConstraintViolation(String),

    #[error("insufficient unspent Cashu balance in mint '{mint}' ({unit:?}): needed {needed}, available {available}")]
    InsufficientWalletBalance {
        mint: String,
        unit: civic_types::ads_cvm::CurrencyUnit,
        needed: u64,
        available: u64,
    },

    #[error("NIP-60 wallet AEAD encryption or decryption failed: {0}")]
    WalletCryptoError(String),

    #[error("NIP-61 Nutzap validation failed: {0}")]
    InvalidNutzap(String),

    #[error("ad campaign escrow exhausted or reader ineligible: {0}")]
    AdEscrowRejected(String),

    #[error("ad escrow refund locked until unix timestamp {locktime_utc} (now {now_utc})")]
    RefundTimelockActive { locktime_utc: i64, now_utc: i64 },

    #[error("duplicate ad impression or spent proof rejected: {0}")]
    DuplicateSpendOrImpression(String),

    #[error("settlement rail blocked for jurisdiction: {0}")]
    JurisdictionRailBlocked(String),

    #[error("settlement rail unconfigured: {0}")]
    Unconfigured(String),

    #[error("protocol type error: {0}")]
    ProtocolError(#[from] CivicTypeError),
}
