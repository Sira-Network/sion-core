use crate::dhash::dhash_from_hex16;
use crate::errors::DedupMediaError;
use civic_types::ads_cvm::canonicalize_jcs;
use civic_types::geohash::validate_geohash;
use civic_types::kinds::CivicEventKind;
use k256::schnorr::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

/// Cryptographic Camera-to-Chain capture claim inspired by C2PA content credentials,
/// optimized for compact Nostr + Blossom (`NIP-B7`) civic evidence verification.
///
/// Privacy-by-design: binds location at `geohash_7` (~153 m street block) rather than
/// raw GPS sub-meter coordinates so a citizen photographing illegal dumping from their
/// balcony does not leak their exact apartment window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CivicCaptureClaim {
    pub claim_version: String,
    pub content_sha256_hex: String,
    pub perceptual_dhash_hex: String,
    pub mime_type: String,
    pub geohash_7: String,
    pub captured_at_utc: i64,
    /// Optional SHA-256 digest of hardware attestation token (Android KeyAttestation / Apple AppAttest).
    pub hardware_attestation_sha256_hex: Option<String>,
    pub signer_xonly_pubkey_hex: String,
    pub schnorr_sig_hex: String,
}

impl CivicCaptureClaim {
    fn canonical_signing_digest(&self) -> Result<[u8; 32], DedupMediaError> {
        let unsigned = json!({
            "captured_at_utc": self.captured_at_utc,
            "claim_version": self.claim_version,
            "content_sha256_hex": self.content_sha256_hex,
            "geohash_7": self.geohash_7,
            "hardware_attestation_sha256_hex": self.hardware_attestation_sha256_hex,
            "mime_type": self.mime_type,
            "perceptual_dhash_hex": self.perceptual_dhash_hex,
            "signer_xonly_pubkey_hex": self.signer_xonly_pubkey_hex,
        });
        let jcs = canonicalize_jcs(&unsigned)?;
        let mut h = Sha256::new();
        h.update(b"CIVIC-C2PA-CLAIM-v2|");
        h.update(jcs.as_bytes());
        Ok(h.finalize().into())
    }

    /// Creates and BIP-340 Schnorr-signs a tamper-evident capture claim.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        signing_key: &SigningKey,
        content_sha256_hex: String,
        perceptual_dhash_hex: String,
        mime_type: String,
        geohash_7: String,
        captured_at_utc: i64,
        hardware_attestation_sha256_hex: Option<String>,
    ) -> Result<Self, DedupMediaError> {
        if geohash_7.len() != 7 {
            return Err(CivicCaptureClaim::geo_err(&geohash_7));
        }
        validate_geohash(&geohash_7)?;
        let _ = dhash_from_hex16(&perceptual_dhash_hex)?;

        let pubkey_bytes: [u8; 32] = signing_key.verifying_key().to_bytes().into();
        let mut claim = Self {
            claim_version: "2.0.0".to_string(),
            content_sha256_hex: content_sha256_hex.to_ascii_lowercase(),
            perceptual_dhash_hex: perceptual_dhash_hex.to_ascii_lowercase(),
            mime_type,
            geohash_7,
            captured_at_utc,
            hardware_attestation_sha256_hex,
            signer_xonly_pubkey_hex: hex::encode(pubkey_bytes),
            schnorr_sig_hex: String::new(),
        };

        let digest = claim.canonical_signing_digest()?;
        let sig: Signature = signing_key.sign(&digest);
        claim.schnorr_sig_hex = hex::encode(sig.to_bytes());
        Ok(claim)
    }

    fn geo_err(gh: &str) -> DedupMediaError {
        DedupMediaError::ProtocolTypeError(civic_types::errors::CivicTypeError::InvalidGeohash(
            gh.to_string(),
        ))
    }

    /// Verifies both the BIP-340 Schnorr signature and that `actual_media_bytes` matches
    /// the claimed NIP-B7 Blossom `SHA-256` digest.
    pub fn verify_against_media(&self, actual_media_bytes: &[u8]) -> Result<(), DedupMediaError> {
        if self.geohash_7.len() != 7 {
            return Err(Self::geo_err(&self.geohash_7));
        }
        validate_geohash(&self.geohash_7)?;
        let _ = dhash_from_hex16(&self.perceptual_dhash_hex)?;

        let mut h = Sha256::new();
        h.update(actual_media_bytes);
        let actual_hex = hex::encode(h.finalize());
        if actual_hex != self.content_sha256_hex {
            return Err(DedupMediaError::CryptoError(
                "media SHA-256 does not match signed C2PA capture claim".to_string(),
            ));
        }

        let pk_bytes = hex::decode(&self.signer_xonly_pubkey_hex)
            .map_err(|e| DedupMediaError::CryptoError(e.to_string()))?;
        let vk = VerifyingKey::from_slice(pk_bytes.as_slice())
            .map_err(|e| DedupMediaError::CryptoError(e.to_string()))?;

        let sig_bytes = hex::decode(&self.schnorr_sig_hex)
            .map_err(|e| DedupMediaError::CryptoError(e.to_string()))?;
        let sig = Signature::try_from(sig_bytes.as_slice())
            .map_err(|e| DedupMediaError::CryptoError(e.to_string()))?;

        let digest = self.canonical_signing_digest()?;
        vk.verify(&digest, &sig)
            .map_err(|e| DedupMediaError::CryptoError(e.to_string()))
    }
}

/// Builder for a `NIP-03` (`kind: 1040`) OpenTimestamps attestation event anchoring
/// a `kind: 30880` civic evidence record and its Blossom `SHA-256` media hash to Bitcoin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenTimestampsAnchorDraft {
    pub target_event_id_hex: String,
    pub relay_hint: String,
    pub media_blossom_sha256_hex: String,
    /// Base64-encoded binary `.ots` proof returned by an OpenTimestamps calendar / ContextVM node.
    pub ots_proof_base64: String,
}

impl OpenTimestampsAnchorDraft {
    pub const KIND: CivicEventKind = CivicEventKind::OpenTimestamps;

    pub fn to_nostr_tags(&self) -> Vec<Vec<String>> {
        vec![
            vec![
                "e".to_string(),
                self.target_event_id_hex.clone(),
                self.relay_hint.clone(),
            ],
            vec![
                "k".to_string(),
                CivicEventKind::GroundIssueLifecycle.as_u16().to_string(),
            ],
            vec!["x".to_string(), self.media_blossom_sha256_hex.clone()],
        ]
    }
}
