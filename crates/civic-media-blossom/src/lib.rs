//! # `civic-media-blossom`
//!
//! Uncensorable content-addressed media & web-app distribution layer for Nostr Civic V2:
//! - **P2P `NIP-B7` Blossom Swarm**: `16 KB` WebRTC data-channel chunking, `SHA-256` whole-blob
//!   and Merkle-chunk verification, `BUD-01` (`kind: 24242`) signed upload/mirror authorization,
//!   and statutory-priority integration with `civic-storage-duress::LruStorageRing`.
//! - **`NIP-5A` Static `nsite` Hosting (`kinds: 5128, 15128`)**: Publishes and verifies
//!   censorship-immune Progressive Web App manifests served directly from citizen Blossom caches.
//! - **`NIP-03` OpenTimestamps (`kind: 1040`)**: Encodes, parses, and verifies binary `.ots`
//!   hash-operation chains (`SHA-256`, `Append`, `Prepend`) anchoring street evidence to
//!   Bitcoin block header Merkle roots.

pub mod blossom_swarm;
pub mod errors;
pub mod media_profiles;
pub mod nsite_manifest;
pub mod opentimestamps;
pub mod rs_erasure;
pub mod shard_audit;

pub mod prelude {
    pub use crate::blossom_swarm::{
        BlossomActionVerb, BlossomAuthToken, BlossomChunkPacket, BlossomChunkedSwarmStore,
        BLOSSOM_AUTH_KIND, DEFAULT_WEBRTC_CHUNK_BYTES,
    };
    pub use crate::errors::MediaBlossomError;
    pub use crate::media_profiles::{
        DeviceMediaCapabilities, ImageCodecChoice, MediaCodecLadder, OpusDredProfile,
        VideoCodecChoice, MAX_OPUS_BITRATE_BPS, MAX_OPUS_DRED_DURATION_MS, MIN_OPUS_BITRATE_BPS,
    };
    pub use crate::nsite_manifest::{NsiteAssetRoute, NsiteRootIndex, SignedNsiteManifest};
    pub use crate::opentimestamps::{
        build_ots_binary_proof, verify_nip03_ots_anchor, verify_ots_binary_proof, OtsStepOp,
        OTS_MAGIC_HEADER,
    };
    pub use crate::rs_erasure::{encode_shards_rs, padded_shard_len, reconstruct_shards_rs};
    pub use crate::shard_audit::{
        compute_shard_audit_proof, evaluate_vault_health, verify_shard_audit_proof,
        ShardAuditChallenge, VaultHealthStatus,
    };
}
