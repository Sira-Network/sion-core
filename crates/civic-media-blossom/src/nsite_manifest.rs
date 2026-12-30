use crate::blossom_swarm::{normalize_sha256_hex, BlossomChunkedSwarmStore};
use crate::errors::MediaBlossomError;
use civic_types::ads_cvm::canonicalize_jcs;
use civic_types::kinds::CivicEventKind;
use k256::schnorr::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

/// Single `NIP-5A` (`kind: 5128`) path-to-Blossom-SHA256 static web asset mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NsiteAssetRoute {
    /// Absolute URL path beginning with `'/'` (e.g. `"/index.html"`, `"/civic_wasm_bg.wasm"`).
    pub path: String,
    pub blossom_sha256_hex: String,
    pub mime_type: String,
    pub size_bytes: u64,
}

impl NsiteAssetRoute {
    pub const KIND: CivicEventKind = CivicEventKind::NsiteManifest;

    pub fn validate(&self) -> Result<(), MediaBlossomError> {
        if !self.path.starts_with('/') || self.path.contains("..") {
            return Err(MediaBlossomError::InvalidNsiteManifest(format!(
                "illegal nsite route path '{}'",
                self.path
            )));
        }
        let _ = normalize_sha256_hex(&self.blossom_sha256_hex)?;
        Ok(())
    }

    pub fn to_nostr_tags(&self) -> Vec<Vec<String>> {
        vec![
            vec!["d".to_string(), self.path.clone()],
            vec!["x".to_string(), self.blossom_sha256_hex.clone()],
            vec!["m".to_string(), self.mime_type.clone()],
        ]
    }
}

/// `NIP-5A` (`kind: 15128`) Root Site Index listing all routes and fallback mirrors
/// for an unbannable Progressive Web App release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NsiteRootIndex {
    pub app_version: String,
    pub entrypoint_path: String,
    pub spa_fallback_path: String,
    pub routes: Vec<NsiteAssetRoute>,
    pub published_at_utc: i64,
}

/// BIP-340 Schnorr-signed `NIP-5A` (`kind: 15128`) release bundle verified by citizen browsers
/// and Village Mesh Node (`VMN`) local web caches before serving any HTML/JS/WASM bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNsiteManifest {
    pub index: NsiteRootIndex,
    pub publisher_xonly_pubkey_hex: String,
    pub schnorr_sig_hex: String,
}

impl SignedNsiteManifest {
    pub const KIND: CivicEventKind = CivicEventKind::NsiteRoot;

    fn signing_digest(
        index: &NsiteRootIndex,
        publisher_xonly_pubkey_hex: &str,
    ) -> Result<[u8; 32], MediaBlossomError> {
        if index.routes.is_empty() {
            return Err(MediaBlossomError::InvalidNsiteManifest(
                "nsite manifest must contain at least one route".to_string(),
            ));
        }
        for r in &index.routes {
            r.validate()?;
        }
        let val = json!({
            "index": index,
            "publisher_xonly_pubkey_hex": publisher_xonly_pubkey_hex,
        });
        let jcs = canonicalize_jcs(&val)?;
        let mut h = Sha256::new();
        h.update(b"CIVICv2-NIP5A-NSITE-15128|");
        h.update(jcs.as_bytes());
        Ok(h.finalize().into())
    }

    pub fn sign_release(
        publisher_sk: &SigningKey,
        index: NsiteRootIndex,
    ) -> Result<Self, MediaBlossomError> {
        let pk_bytes: [u8; 32] = publisher_sk.verifying_key().to_bytes().into();
        let publisher_xonly_pubkey_hex = hex::encode(pk_bytes);
        let digest = Self::signing_digest(&index, &publisher_xonly_pubkey_hex)?;
        let sig: Signature = publisher_sk.sign(&digest);

        Ok(Self {
            index,
            publisher_xonly_pubkey_hex,
            schnorr_sig_hex: hex::encode(sig.to_bytes()),
        })
    }

    /// Verifies the publisher's BIP-340 release signature against `pinned_publisher_pubkeys`.
    pub fn verify_release(&self, pinned_publisher_pubkeys: &[String]) -> Result<(), MediaBlossomError> {
        if !pinned_publisher_pubkeys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&self.publisher_xonly_pubkey_hex))
        {
            return Err(MediaBlossomError::InvalidNsiteManifest(
                "nsite publisher pubkey not in trusted release keyset".to_string(),
            ));
        }

        let pk_bytes = hex::decode(&self.publisher_xonly_pubkey_hex)
            .map_err(|e| MediaBlossomError::InvalidNsiteManifest(e.to_string()))?;
        let vk = VerifyingKey::from_slice(pk_bytes.as_slice())
            .map_err(|e| MediaBlossomError::InvalidNsiteManifest(e.to_string()))?;
        let sig_bytes = hex::decode(&self.schnorr_sig_hex)
            .map_err(|e| MediaBlossomError::InvalidNsiteManifest(e.to_string()))?;
        let sig = Signature::try_from(sig_bytes.as_slice())
            .map_err(|e| MediaBlossomError::InvalidNsiteManifest(e.to_string()))?;

        let digest = Self::signing_digest(&self.index, &self.publisher_xonly_pubkey_hex)?;
        vk.verify(&digest, &sig)
            .map_err(|e| MediaBlossomError::InvalidNsiteManifest(e.to_string()))
    }

    /// Resolves an HTTP request path (falling back to `spa_fallback_path` for deep-linked
    /// ward routes like `/ward/IN-KA-BLR-W148/issue/123`) and serves the `SHA-256`-verified
    /// asset bytes directly out of `BlossomChunkedSwarmStore`.
    pub fn resolve_and_load_asset(
        &self,
        request_path: &str,
        blossom_store: &mut BlossomChunkedSwarmStore,
    ) -> Result<(String, Vec<u8>), MediaBlossomError> {
        let normalized_req = if request_path.is_empty() || request_path == "/" {
            self.index.entrypoint_path.as_str()
        } else {
            request_path
        };

        let route = self
            .index
            .routes
            .iter()
            .find(|r| r.path == normalized_req)
            .or_else(|| {
                self.index
                    .routes
                    .iter()
                    .find(|r| r.path == self.index.spa_fallback_path)
            })
            .ok_or_else(|| {
                MediaBlossomError::InvalidNsiteManifest(format!(
                    "route '{normalized_req}' and SPA fallback missing"
                ))
            })?;

        let bytes = blossom_store.get_verified_blob(&route.blossom_sha256_hex)?;
        Ok((route.mime_type.clone(), bytes))
    }
}
