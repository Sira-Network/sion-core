//! C2PA-compatible Content Credentials with tiered StrongBox/TEE hardware attestation (`Rank #8 / #100`).
//!
//! Note: `verify_against_image` validates manifest format, PII allowlist, scrubbed container
//! hygiene, Wuffs dimensions, image SHA-256, proof format bounds, and the BIP-340 Schnorr claim
//! signature. Full root-CA Android Hardware Attestation certificate-chain verification runs
//! on the trusted server/verifier tier.

use crate::errors::DedupMediaError;
use crate::exif_scrub::{
    detect_media_format, scrub_container_metadata, verify_safe_image_dimensions, MediaFormat,
};
use civic_types::ads_cvm::canonicalize_jcs;
use civic_types::geohash::validate_geohash;
use k256::schnorr::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Maximum pixel dimension admitted for C2PA civic evidence images.
pub const MAX_C2PA_IMAGE_DIM: u32 = 8_192;
/// Maximum custom assertions allowed inside a C2PA civic manifest.
pub const MAX_C2PA_ASSERTIONS: usize = 16;
/// Maximum byte length of any single assertion value.
pub const MAX_C2PA_ASSERTION_VALUE_BYTES: usize = 256;
/// Maximum allowed clock skew (seconds) during manifest verification.
pub const MAX_C2PA_CLOCK_SKEW_SECS: u64 = 7 * 86_400;

/// Exact allowlist of non-PII assertion keys (structurally blocks camelCase, hyphenated,
/// infix, synonym, whitespace-padded, and Unicode PII leakage attempts).
const ALLOWED_ASSERTION_KEYS: &[&str] = &[
    "capture_app",
    "capture_mode",
    "civic_category",
    "ward_code",
    "mime_hint",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareAttestationTier {
    StrongBoxHardware,
    TeeKeystore,
    SoftwareUnattested,
}

impl HardwareAttestationTier {
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::StrongBoxHardware => "Hardware-Verified Camera (StrongBox)",
            Self::TeeKeystore => "Trusted Camera (TEE Keystore)",
            Self::SoftwareUnattested => "Unattested Capture",
        }
    }

    pub const fn trust_score(self) -> u8 {
        match self {
            Self::StrongBoxHardware => 95,
            Self::TeeKeystore => 75,
            Self::SoftwareUnattested => 20,
        }
    }

    pub const fn requires_hardware_proof(self) -> bool {
        matches!(self, Self::StrongBoxHardware | Self::TeeKeystore)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareAttestationProof {
    pub tier: HardwareAttestationTier,
    pub cert_chain_sha256_hex: String,
    pub key_attestation_sig_hex: String,
    pub key_algorithm: String,
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn is_all_zero_hex(s: &str) -> bool {
    s.bytes().all(|b| b == b'0')
}

fn is_valid_sig_hex(s: &str) -> bool {
    s.len() >= 128
        && s.len() <= 1_024
        && s.len() % 2 == 0
        && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && !is_all_zero_hex(s)
}

fn validate_attestation(
    tier: HardwareAttestationTier,
    proof: &Option<HardwareAttestationProof>,
) -> Result<(), DedupMediaError> {
    match (tier.requires_hardware_proof(), proof) {
        (true, None) => Err(DedupMediaError::CryptoError(format!(
            "tier {:?} requires cryptographic hardware attestation proof",
            tier
        ))),
        (true, Some(p)) => {
            if p.tier != tier {
                return Err(DedupMediaError::CryptoError(
                    "attestation proof tier mismatch".to_string(),
                ));
            }
            if !is_lower_hex64(&p.cert_chain_sha256_hex)
                || is_all_zero_hex(&p.cert_chain_sha256_hex)
                || !is_valid_sig_hex(&p.key_attestation_sig_hex)
                || !matches!(p.key_algorithm.as_str(), "ECDSA-P256-SHA256" | "Ed25519")
            {
                return Err(DedupMediaError::CryptoError(
                    "invalid or zero hardware attestation proof fields".to_string(),
                ));
            }
            Ok(())
        }
        (false, Some(_)) => Err(DedupMediaError::CryptoError(
            "software_unattested tier must not attach hardware proof".to_string(),
        )),
        (false, None) => Ok(()),
    }
}

fn validate_assertions(assertions: &BTreeMap<String, String>) -> Result<(), DedupMediaError> {
    if assertions.len() > MAX_C2PA_ASSERTIONS {
        return Err(DedupMediaError::CryptoError(
            "too many C2PA assertions".to_string(),
        ));
    }
    for (k, v) in assertions {
        if k.is_empty()
            || k.len() > 64
            || !k.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
            || !ALLOWED_ASSERTION_KEYS.contains(&k.as_str())
        {
            return Err(DedupMediaError::CryptoError(format!(
                "disallowed C2PA assertion key rejected"
            )));
        }
        if v.len() > MAX_C2PA_ASSERTION_VALUE_BYTES || v.bytes().any(|b| b == 0) {
            return Err(DedupMediaError::CryptoError(
                "invalid C2PA assertion value bounds".to_string(),
            ));
        }
    }
    Ok(())
}

/// Compact C2PA-inspired civic provenance manifest signed over EXIF-scrubbed image bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct C2paCivicManifest {
    pub manifest_version: String,
    pub content_sha256_hex: String,
    pub format: MediaFormat,
    pub width: u32,
    pub height: u32,
    pub geohash_7: String,
    pub captured_at_utc: i64,
    pub attestation_tier: HardwareAttestationTier,
    pub hardware_proof: Option<HardwareAttestationProof>,
    pub assertions: BTreeMap<String, String>,
    pub signer_xonly_pubkey_hex: String,
    pub schnorr_sig_hex: String,
}

impl C2paCivicManifest {
    fn canonical_digest(&self) -> Result<[u8; 32], DedupMediaError> {
        let unsigned = json!({
            "assertions": self.assertions,
            "attestation_tier": self.attestation_tier,
            "captured_at_utc": self.captured_at_utc,
            "content_sha256_hex": self.content_sha256_hex,
            "format": self.format,
            "geohash_7": self.geohash_7,
            "hardware_proof": self.hardware_proof,
            "height": self.height,
            "manifest_version": self.manifest_version,
            "signer_xonly_pubkey_hex": self.signer_xonly_pubkey_hex,
            "width": self.width,
        });
        let jcs = canonicalize_jcs(&unsigned)?;
        let mut h = Sha256::new();
        h.update(b"SION-C2PA-CRED-V1|");
        h.update(jcs.as_bytes());
        Ok(h.finalize().into())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_scrubbed_image(
        signing_key: &SigningKey,
        raw_image_bytes: &[u8],
        max_budget_bytes: usize,
        geohash_7: String,
        captured_at_utc: i64,
        attestation_tier: HardwareAttestationTier,
        hardware_proof: Option<HardwareAttestationProof>,
        assertions: BTreeMap<String, String>,
    ) -> Result<(Vec<u8>, Self), DedupMediaError> {
        if geohash_7.len() != 7 {
            return Err(DedupMediaError::ProtocolTypeError(
                civic_types::errors::CivicTypeError::InvalidGeohash(geohash_7),
            ));
        }
        validate_geohash(&geohash_7)?;
        validate_attestation(attestation_tier, &hardware_proof)?;
        validate_assertions(&assertions)?;

        let scrubbed = scrub_container_metadata(raw_image_bytes, max_budget_bytes)?;
        let (width, height) = match scrubbed.format {
            MediaFormat::Jpeg | MediaFormat::Webp => {
                verify_safe_image_dimensions(&scrubbed.scrubbed_bytes, MAX_C2PA_IMAGE_DIM, MAX_C2PA_IMAGE_DIM)?
            }
            MediaFormat::Avif | MediaFormat::Jxl => {
                return Err(DedupMediaError::CorruptedContainer {
                    format: "C2PA",
                    reason: "Wuffs dimension probe requires JPEG or WebP for C2PA capture claim".to_string(),
                });
            }
        };

        let pk_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let mut manifest = Self {
            manifest_version: "1.0.0".to_string(),
            content_sha256_hex: scrubbed.blossom_sha256_hex,
            format: scrubbed.format,
            width,
            height,
            geohash_7,
            captured_at_utc,
            attestation_tier,
            hardware_proof,
            assertions,
            signer_xonly_pubkey_hex: pk_hex,
            schnorr_sig_hex: String::new(),
        };
        let digest = manifest.canonical_digest()?;
        let sig: Signature = signing_key.sign(&digest);
        manifest.schnorr_sig_hex = hex::encode(sig.to_bytes());
        Ok((scrubbed.scrubbed_bytes, manifest))
    }

    pub fn verify_against_image(&self, media_bytes: &[u8], now_utc: i64) -> Result<(), DedupMediaError> {
        if self.manifest_version != "1.0.0" {
            return Err(DedupMediaError::CryptoError("unsupported C2PA manifest version".to_string()));
        }
        if self.geohash_7.len() != 7 {
            return Err(DedupMediaError::ProtocolTypeError(
                civic_types::errors::CivicTypeError::InvalidGeohash(self.geohash_7.clone()),
            ));
        }
        validate_geohash(&self.geohash_7)?;
        validate_attestation(self.attestation_tier, &self.hardware_proof)?;
        validate_assertions(&self.assertions)?;
        if now_utc.abs_diff(self.captured_at_utc) > MAX_C2PA_CLOCK_SKEW_SECS {
            return Err(DedupMediaError::CryptoError(
                "C2PA capture timestamp outside allowed skew window".to_string(),
            ));
        }
        if !is_lower_hex64(&self.content_sha256_hex) {
            return Err(DedupMediaError::CryptoError(
                "content_sha256_hex must be exact lowercase 64-hex".to_string(),
            ));
        }
        let detected_fmt = detect_media_format(media_bytes)?;
        if detected_fmt != self.format {
            return Err(DedupMediaError::CryptoError(
                "C2PA image container format mismatch".to_string(),
            ));
        }
        if media_bytes.windows(6).any(|w| w == b"Exif\0\0")
            || media_bytes.windows(10).any(|w| w == b"<x:xmpmeta")
        {
            return Err(DedupMediaError::ResidualMetadataDetected);
        }
        let actual_sha = hex::encode(Sha256::digest(media_bytes));
        if actual_sha != self.content_sha256_hex {
            return Err(DedupMediaError::CryptoError(
                "C2PA image SHA-256 mismatch (edited/cropped/replaced)".to_string(),
            ));
        }
        let (w, h) = verify_safe_image_dimensions(media_bytes, MAX_C2PA_IMAGE_DIM, MAX_C2PA_IMAGE_DIM)?;
        if w != self.width || h != self.height {
            return Err(DedupMediaError::CryptoError("C2PA image dimension mismatch".to_string()));
        }
        let pk_bytes = hex::decode(&self.signer_xonly_pubkey_hex)
            .map_err(|e| DedupMediaError::CryptoError(e.to_string()))?;
        let vk = VerifyingKey::from_slice(&pk_bytes)
            .map_err(|e| DedupMediaError::CryptoError(e.to_string()))?;
        let sig_bytes = hex::decode(&self.schnorr_sig_hex)
            .map_err(|e| DedupMediaError::CryptoError(e.to_string()))?;
        let sig = Signature::try_from(sig_bytes.as_slice())
            .map_err(|e| DedupMediaError::CryptoError(e.to_string()))?;
        let digest = self.canonical_digest()?;
        vk.verify(&digest, &sig)
            .map_err(|e| DedupMediaError::CryptoError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn minimal_jpeg_with_exif() -> Vec<u8> {
        let mut jpeg = vec![0xFF, 0xD8];
        let exif = b"Exif\0\0II*\0fake-gps-12.9716";
        let len = (exif.len() + 2) as u16;
        jpeg.extend_from_slice(&[0xFF, 0xE1]);
        jpeg.extend_from_slice(&len.to_be_bytes());
        jpeg.extend_from_slice(exif);
        jpeg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
        jpeg.extend_from_slice(&[16_u8; 64]);
        jpeg.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
        ]);
        jpeg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x1F, 0x00, 0x00, 0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            0x07, 0x08, 0x09, 0x0A, 0x0B,
        ]);
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x7F]);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        jpeg
    }

    #[test]
    fn c2pa_strongbox_scrubs_exif_signs_verifies_and_blocks_attacks() {
        let sk = SigningKey::from_slice(&[0x55_u8; 32]).expect("sk");
        let raw_jpeg = minimal_jpeg_with_exif();
        let now = 1_766_200_000_i64;
        let proof = HardwareAttestationProof {
            tier: HardwareAttestationTier::StrongBoxHardware,
            cert_chain_sha256_hex: "ab".repeat(32),
            key_attestation_sig_hex: "cd".repeat(64),
            key_algorithm: "ECDSA-P256-SHA256".to_string(),
        };
        let mut assertions = BTreeMap::new();
        assertions.insert("capture_app".to_string(), "sira-camera-v2".to_string());

        let t0 = Instant::now();
        let (scrubbed, manifest) = C2paCivicManifest::sign_scrubbed_image(
            &sk,
            &raw_jpeg,
            40_000,
            "tdr1v9q".to_string(),
            now,
            HardwareAttestationTier::StrongBoxHardware,
            Some(proof.clone()),
            assertions,
        )
        .expect("sign");
        assert!(!scrubbed.windows(8).any(|w| w == b"fake-gps"));
        manifest.verify_against_image(&scrubbed, now + 10).expect("verify");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        println!("BENCH_C2PA_SIGN_VERIFY_MS: elapsed={ms:.2}ms score={}", manifest.attestation_tier.trust_score());

        // 1-byte tamper rejected
        let mut tampered = scrubbed.clone();
        tampered[0] ^= 0x01;
        assert!(manifest.verify_against_image(&tampered, now).is_err());

        // Uppercase content_sha256_hex rejected
        let mut upper = manifest.clone();
        upper.content_sha256_hex = upper.content_sha256_hex.to_ascii_uppercase();
        assert!(upper.verify_against_image(&scrubbed, now).is_err());

        // Format mismatch rejected
        let mut wrong_fmt = manifest.clone();
        wrong_fmt.format = MediaFormat::Webp;
        assert!(wrong_fmt.verify_against_image(&scrubbed, now).is_err());

        // Dummy 1-byte sig and all-zero cert chain rejected
        let bad_sig = HardwareAttestationProof {
            key_attestation_sig_hex: "00".to_string(),
            ..proof.clone()
        };
        let zero_cert = HardwareAttestationProof {
            cert_chain_sha256_hex: "00".repeat(32),
            ..proof.clone()
        };
        for bp in [bad_sig, zero_cert] {
            assert!(C2paCivicManifest::sign_scrubbed_image(
                &sk,
                &raw_jpeg,
                40_000,
                "tdr1v9q".to_string(),
                now,
                HardwareAttestationTier::StrongBoxHardware,
                Some(bp),
                BTreeMap::new(),
            )
            .is_err());
        }

        // Allowlist blocks camelCase, hyphens, infix, synonyms, whitespace-padded & Unicode PII
        for bad_key in [
            "gps",
            "userLocation",
            "gpsLat",
            "exifData",
            "x-gps",
            "user_gps_raw",
            "phone",
            "email",
            " capture_app ",
            "capturе_app", // Cyrillic е homoglyph
        ] {
            let mut bad = BTreeMap::new();
            bad.insert(bad_key.to_string(), "leak".to_string());
            assert!(
                C2paCivicManifest::sign_scrubbed_image(
                    &sk,
                    &raw_jpeg,
                    40_000,
                    "tdr1v9q".to_string(),
                    now,
                    HardwareAttestationTier::StrongBoxHardware,
                    Some(proof.clone()),
                    bad,
                )
                .is_err(),
                "disallowed assertion key must fail: {bad_key}"
            );
        }

        // i64::MIN timestamp skew overflow fails cleanly without panic
        assert!(manifest.verify_against_image(&scrubbed, now.wrapping_sub(i64::MIN)).is_err());
    }
}
