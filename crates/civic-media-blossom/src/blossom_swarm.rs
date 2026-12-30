use crate::errors::MediaBlossomError;
use civic_storage_duress::lru_ring::{LruStorageRing, PinPriority};
use civic_types::ads_cvm::canonicalize_jcs;
use k256::schnorr::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

/// Standard Blossom `BUD-01` / `NIP-B7` HTTP & WebRTC authorization event kind.
pub const BLOSSOM_AUTH_KIND: u16 = 24242;

/// `16 KB` chunk size safe for mobile WebRTC SCTP DataChannels without fragmentation stalls.
pub const DEFAULT_WEBRTC_CHUNK_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlossomActionVerb {
    Get,
    Upload,
    List,
    Delete,
}

impl BlossomActionVerb {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Upload => "upload",
            Self::List => "list",
            Self::Delete => "delete",
        }
    }
}

/// Signed `BUD-01` (`kind: 24242`) Blossom authorization event binding a specific `SHA-256`
/// content hash (`x` tag), verb (`t` tag), and hard Unix `expiration`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlossomAuthToken {
    pub verb: BlossomActionVerb,
    pub sha256_hex: String,
    pub created_at_utc: i64,
    pub expiration_utc: i64,
    pub signer_xonly_pubkey_hex: String,
    pub schnorr_sig_hex: String,
}

impl BlossomAuthToken {
    fn signing_digest(&self) -> Result<[u8; 32], MediaBlossomError> {
        let obj = json!({
            "created_at_utc": self.created_at_utc,
            "expiration_utc": self.expiration_utc,
            "kind": BLOSSOM_AUTH_KIND,
            "sha256_hex": self.sha256_hex,
            "signer_xonly_pubkey_hex": self.signer_xonly_pubkey_hex,
            "verb": self.verb.as_str(),
        });
        let jcs = canonicalize_jcs(&obj)?;
        let mut h = Sha256::new();
        h.update(b"CIVICv2-BLOSSOM-BUD01-24242|");
        h.update(jcs.as_bytes());
        Ok(h.finalize().into())
    }

    pub fn sign_new(
        sk: &SigningKey,
        verb: BlossomActionVerb,
        sha256_hex: String,
        created_at_utc: i64,
        expiration_utc: i64,
    ) -> Result<Self, MediaBlossomError> {
        let norm_hash = normalize_sha256_hex(&sha256_hex)?;
        if expiration_utc <= created_at_utc {
            return Err(MediaBlossomError::InvalidBlossomAuth(
                "expiration_utc must exceed created_at_utc".to_string(),
            ));
        }

        let pk_bytes: [u8; 32] = sk.verifying_key().to_bytes().into();
        let mut tok = Self {
            verb,
            sha256_hex: norm_hash,
            created_at_utc,
            expiration_utc,
            signer_xonly_pubkey_hex: hex::encode(pk_bytes),
            schnorr_sig_hex: String::new(),
        };
        let digest = tok.signing_digest()?;
        let sig: Signature = sk.sign(&digest);
        tok.schnorr_sig_hex = hex::encode(sig.to_bytes());
        Ok(tok)
    }

    pub fn verify(
        &self,
        expected_verb: BlossomActionVerb,
        expected_sha256_hex: &str,
        now_utc: i64,
    ) -> Result<(), MediaBlossomError> {
        if self.verb != expected_verb {
            return Err(MediaBlossomError::InvalidBlossomAuth(
                "Blossom action verb mismatch".to_string(),
            ));
        }
        if !self.sha256_hex.eq_ignore_ascii_case(expected_sha256_hex) {
            return Err(MediaBlossomError::InvalidBlossomAuth(
                "Blossom x-tag SHA-256 mismatch".to_string(),
            ));
        }
        if now_utc >= self.expiration_utc {
            return Err(MediaBlossomError::InvalidBlossomAuth(
                "Blossom auth token expired".to_string(),
            ));
        }

        let pk_bytes = hex::decode(&self.signer_xonly_pubkey_hex)
            .map_err(|e| MediaBlossomError::InvalidBlossomAuth(e.to_string()))?;
        let vk = VerifyingKey::from_slice(pk_bytes.as_slice())
            .map_err(|e| MediaBlossomError::InvalidBlossomAuth(e.to_string()))?;
        let sig_bytes = hex::decode(&self.schnorr_sig_hex)
            .map_err(|e| MediaBlossomError::InvalidBlossomAuth(e.to_string()))?;
        let sig = Signature::try_from(sig_bytes.as_slice())
            .map_err(|e| MediaBlossomError::InvalidBlossomAuth(e.to_string()))?;

        let digest = self.signing_digest()?;
        vk.verify(&digest, &sig)
            .map_err(|e| MediaBlossomError::InvalidBlossomAuth(e.to_string()))
    }

    pub fn to_nostr_tags(&self) -> Vec<Vec<String>> {
        vec![
            vec!["t".to_string(), self.verb.as_str().to_string()],
            vec!["x".to_string(), self.sha256_hex.clone()],
            vec!["expiration".to_string(), self.expiration_utc.to_string()],
        ]
    }
}

/// WebRTC P2P data-channel chunk carrying a verified slice of a `NIP-B7` Blossom blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlossomChunkPacket {
    pub blob_sha256_hex: String,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub chunk_sha256_hex: String,
    pub data: Vec<u8>,
}

pub(crate) fn normalize_sha256_hex(h: &str) -> Result<String, MediaBlossomError> {
    if h.len() != 64 || hex::decode(h).is_err() {
        return Err(MediaBlossomError::InvalidBlossomAuth(format!(
            "invalid 64-char SHA-256 hex '{h}'"
        )));
    }
    Ok(h.to_ascii_lowercase())
}

/// Citizen smartphone Blossom (`NIP-B7`) content-addressed media store backed by
/// Module 2's `LruStorageRing` so statutory SLA-breach proofs are protected while
/// transient cache blobs auto-evict within the citizen's `kind: 30166` disk quota.
#[derive(Debug, Clone)]
pub struct BlossomChunkedSwarmStore {
    ring: LruStorageRing,
}

impl BlossomChunkedSwarmStore {
    pub fn with_quota_bytes(quota_bytes: u64) -> Self {
        Self {
            ring: LruStorageRing::with_quota_bytes(quota_bytes),
        }
    }

    pub fn with_quota_mb(quota_mb: u32) -> Self {
        Self {
            ring: LruStorageRing::with_quota_mb(quota_mb),
        }
    }

    #[inline]
    pub fn used_bytes(&self) -> u64 {
        self.ring.used_bytes()
    }

    /// Computes `SHA-256(blob)`, verifies `expected_sha256_hex` (if provided) and optional
    /// `BUD-01` upload token, and stores the verified bytes in the statutory-aware LRU ring.
    pub fn put_verified_blob(
        &mut self,
        expected_sha256_hex: Option<&str>,
        blob: Vec<u8>,
        priority: PinPriority,
        upload_auth: Option<(&BlossomAuthToken, i64)>,
    ) -> Result<String, MediaBlossomError> {
        let actual_hex = hex::encode(Sha256::digest(&blob));
        if let Some(exp) = expected_sha256_hex {
            let norm_exp = normalize_sha256_hex(exp)?;
            if actual_hex != norm_exp {
                return Err(MediaBlossomError::Sha256Mismatch {
                    expected: norm_exp,
                    actual: actual_hex,
                });
            }
        }
        if let Some((token, now_utc)) = upload_auth {
            token.verify(BlossomActionVerb::Upload, &actual_hex, now_utc)?;
        }

        let _ = self.ring.put(actual_hex.clone(), blob, priority)?;
        Ok(actual_hex)
    }

    /// Fetches a blob by its `SHA-256` hex address and re-verifies integrity on read.
    pub fn get_verified_blob(&mut self, sha256_hex: &str) -> Result<Vec<u8>, MediaBlossomError> {
        let norm = normalize_sha256_hex(sha256_hex)?;
        let bytes = self
            .ring
            .get(&norm)
            .ok_or_else(|| MediaBlossomError::BlobNotFound(norm.clone()))?
            .to_vec();
        let actual = hex::encode(Sha256::digest(&bytes));
        if actual != norm {
            return Err(MediaBlossomError::Sha256Mismatch {
                expected: norm,
                actual,
            });
        }
        Ok(bytes)
    }

    /// Splits a stored Blossom blob into `chunk_size`-byte `BlossomChunkPacket`s for
    /// CGNAT-traversal WebRTC P2P seeding across nearby citizen smartphones.
    pub fn export_webrtc_chunks(
        &mut self,
        sha256_hex: &str,
        chunk_size: usize,
    ) -> Result<Vec<BlossomChunkPacket>, MediaBlossomError> {
        let step = chunk_size.max(512);
        let blob = self.get_verified_blob(sha256_hex)?;
        let norm = sha256_hex.to_ascii_lowercase();

        if blob.is_empty() {
            let empty_hash = hex::encode(Sha256::digest([]));
            return Ok(vec![BlossomChunkPacket {
                blob_sha256_hex: norm,
                chunk_index: 0,
                total_chunks: 1,
                chunk_sha256_hex: empty_hash,
                data: Vec::new(),
            }]);
        }

        let slices: Vec<&[u8]> = blob.chunks(step).collect();
        let total = slices.len() as u32;
        let mut packets = Vec::with_capacity(slices.len());
        for (idx, part) in slices.into_iter().enumerate() {
            let chunk_sha256_hex = hex::encode(Sha256::digest(part));
            packets.push(BlossomChunkPacket {
                blob_sha256_hex: norm.clone(),
                chunk_index: idx as u32,
                total_chunks: total,
                chunk_sha256_hex,
                data: part.to_vec(),
            });
        }
        Ok(packets)
    }

    /// Reassembles incoming P2P `BlossomChunkPacket`s (even if delivered out-of-order across
    /// multiple citizen WebRTC peers!), verifies every per-chunk `SHA-256` AND the final
    /// whole-blob `SHA-256`, and commits the reconstructed blob to the local LRU ring.
    pub fn ingest_webrtc_chunks(
        &mut self,
        expected_blob_sha256_hex: &str,
        mut chunks: Vec<BlossomChunkPacket>,
        priority: PinPriority,
    ) -> Result<usize, MediaBlossomError> {
        let norm_target = normalize_sha256_hex(expected_blob_sha256_hex)?;
        if chunks.is_empty() {
            return Err(MediaBlossomError::InvalidChunkStream(
                "empty chunk vector".to_string(),
            ));
        }

        chunks.sort_by_key(|c| c.chunk_index);
        let expected_total = chunks[0].total_chunks;
        if expected_total == 0 || chunks.len() != expected_total as usize {
            return Err(MediaBlossomError::InvalidChunkStream(format!(
                "expected {expected_total} chunks, received {}",
                chunks.len()
            )));
        }

        let mut assembled = Vec::new();
        for (expected_idx, pkt) in chunks.into_iter().enumerate() {
            if pkt.chunk_index != expected_idx as u32 || pkt.total_chunks != expected_total {
                return Err(MediaBlossomError::InvalidChunkStream(
                    "missing or duplicate chunk index".to_string(),
                ));
            }
            if !pkt.blob_sha256_hex.eq_ignore_ascii_case(&norm_target) {
                return Err(MediaBlossomError::InvalidChunkStream(
                    "chunk belongs to different blob SHA-256".to_string(),
                ));
            }
            let actual_chunk_hash = hex::encode(Sha256::digest(&pkt.data));
            if !actual_chunk_hash.eq_ignore_ascii_case(&pkt.chunk_sha256_hex) {
                return Err(MediaBlossomError::Sha256Mismatch {
                    expected: pkt.chunk_sha256_hex,
                    actual: actual_chunk_hash,
                });
            }
            assembled.extend_from_slice(&pkt.data);
        }

        let total_bytes = assembled.len();
        let _ = self.put_verified_blob(Some(&norm_target), assembled, priority, None)?;
        Ok(total_bytes)
    }
}
