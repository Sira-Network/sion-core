use civic_types::errors::CivicTypeError;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RouterTransportError {
    #[error("no healthy transport endpoints available across Stages 1..=4")]
    AllTransportsExhausted,

    #[error("unknown transport endpoint '{0}'")]
    UnknownEndpoint(String),

    #[error("hardened BitChat BLE handshake verification failed: {0}")]
    BleHandshakeFailed(String),

    #[error("BLE session AEAD encryption or authentication failed")]
    BleSessionCryptoError,

    #[error("WPC IN865 regulatory violation: frequency {freq_hz} Hz outside license-exempt 865.000-868.000 MHz band")]
    FrequencyOutsideIn865Band { freq_hz: u32 },

    #[error("WPC IN865 regulatory violation: ERP {erp_dbm} dBm exceeds 30 dBm (1W) statutory ceiling")]
    ErpExceedsWpcLimit { erp_dbm: i8 },

    #[error("invalid SX1262 LoRa modem parameter: {0}")]
    InvalidLoRaModemConfig(&'static str),

    #[error("WPC IN865 1-hour sliding duty-cycle cap exhausted ({used_ms} ms + {packet_ms} ms > {max_ms} ms)")]
    DutyCycleBudgetExhausted {
        used_ms: u64,
        packet_ms: u64,
        max_ms: u64,
    },

    #[error("invalid CGNAT traversal configuration: {0}")]
    InvalidConfig(String),

    #[error("protocol type error: {0}")]
    ProtocolError(#[from] CivicTypeError),
}
