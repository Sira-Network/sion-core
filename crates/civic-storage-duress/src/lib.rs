//! # `civic-storage-duress`
//!
//! Anti-coercion persistence layer for the Nostr Civic V2 client and mobile micro-relay.
//! Separates citizen signing keys and active accountability drafts from a plausible,
//! read-only decoy civic news feed, and enforces the citizen's `kind: 30166` disk quota.

pub mod errors;
pub mod event_codec;
pub mod lru_ring;
pub mod pin_router;
#[cfg(all(feature = "sqlcipher", not(target_arch = "wasm32")))]
pub mod sqlcipher_store;
pub mod vault;

pub mod prelude {
    pub use crate::errors::StorageDuressError;
    pub use crate::event_codec::{
        decode_event_json, decode_event_json_ruzstd, encode_event_json, EVENT_CODEC_MAGIC,
        EVENT_CODEC_VERSION, MAX_EVENT_UNCOMPRESSED_BYTES, NOSTR_CIVIC_ZSTD_DICT_V1_SHA256,
    };
    pub use crate::lru_ring::{CacheItemMeta, LruStorageRing, PinPriority};
    pub use crate::pin_router::{
        ConstantTimePinRouter, PinUnlockOutcome, VaultMode, MAX_PASSPHRASE_BYTES,
    };
    #[cfg(all(feature = "sqlcipher", not(target_arch = "wasm32")))]
    pub use crate::sqlcipher_store::{
        EventWriteCoalescer, PendingEvent, SqlCipherVaultStore, DEFAULT_COALESCER_BATCH_SIZE,
        DEFAULT_COALESCER_FLUSH_SECS, MAX_COALESCER_BATCH_SIZE, MAX_COALESCER_FLUSH_SECS,
    };
    pub use crate::vault::{
        DecoyNewsItem, DualVaultStore, EncryptedEnvelope, PrimarySecretsBundle,
        VaultEncryptedSnapshot, MAX_VAULT_SNAPSHOT_BYTES,
    };
}
