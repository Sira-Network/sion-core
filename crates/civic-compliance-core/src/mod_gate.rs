//! `SION-MOD` Mandatory Quarantine Ingest Gate (`UC-49`, `SION-SPEC-01 §3`).
//!
//! Defenses enforced by construction:
//! - Bounded pixel-domain decoding (`image::Limits`, `<= 4096x4096`, `<= 16 MP`, `<= 64 MiB` alloc)
//!   and clean metadata-free PNG re-encoding (eliminates EXIF/COM/APP/tEXt/zTXt/iTXt/XMP/polyglot/bomb vectors).
//! - Container-scoped C2PA provenance marker check (never scans past container end markers).
//! - Real 256-bit pixel-domain luminance difference hash (`17x16` grayscale dHash) invariant to metadata & re-encoding.
//! - Fail-closed external partner gate (PhotoDNA/NCMEC/StopNCII) with explicit local-dev opt-in.
//! - Confined `quarantine/` and `verified/` dirs only (`O_NOFOLLOW | O_NONBLOCK`, `fstat` regular file,
//!   parent dir `fsync`, bounded quarantine file/byte quota). No unencrypted evidence vault on disk.

use crate::{
    apply_safe_open_flags, fsync_parent_dir, is_hex64, reject_if_symlink, ComplianceError,
};
use image::codecs::png::PngEncoder;
use image::imageops::{resize, FilterType};
use image::{ExtendedColorType, ImageEncoder, ImageFormat, ImageReader, Limits};
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

/// Hard maximum media upload size (`15 MiB`).
pub const MAX_UPLOAD_BYTES: usize = 15 * 1024 * 1024;
/// Hard maximum decoded image pixel count (`16 MP` — blocks decompression bombs).
pub const MAX_IMAGE_PIXELS: u64 = 16_000_000;
/// Hard maximum decoded image width or height (`4096 px`).
pub const MAX_IMAGE_DIM: u32 = 4096;
/// Hard maximum decoder allocation (`64 MiB`).
pub const MAX_DECODE_ALLOC_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum stored entries in each `BlocklistRegistry` table.
pub const MAX_BLOCKLIST_ENTRIES: usize = 50_000;
/// Maximum Hamming distance (bits out of 256) considered a perceptual match.
pub const PERCEPTUAL_MATCH_MAX_BITS: u32 = 31;
/// Maximum number of files kept in `quarantine/` (prevents disk exhaustion).
pub const MAX_QUARANTINE_FILES: usize = 2_000;
/// Maximum total bytes kept in `quarantine/` (`512 MiB`).
pub const MAX_QUARANTINE_BYTES: u64 = 512 * 1024 * 1024;
/// Adult classifier auto-reject threshold (`>= 0.92`).
pub const NSFW_REJECT_THRESHOLD: f64 = 0.92;
/// Adult classifier 2-hour human review threshold (`0.60..0.92`).
pub const NSFW_REVIEW_THRESHOLD: f64 = 0.60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartnerStatus {
    Unconfigured,
    Configured,
}

#[derive(Debug, Clone, Default)]
pub struct PhotoDnaConfig {
    pub api_key_configured: bool,
}
impl PhotoDnaConfig {
    pub fn from_env() -> Self {
        Self {
            api_key_configured: std::env::var("PHOTODNA_API_KEY")
                .ok()
                .is_some_and(|s| !s.trim().is_empty()),
        }
    }
    pub const fn status(&self) -> PartnerStatus {
        if self.api_key_configured {
            PartnerStatus::Configured
        } else {
            PartnerStatus::Unconfigured
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct NcmecConfig {
    pub esp_configured: bool,
}
impl NcmecConfig {
    pub fn from_env() -> Self {
        Self {
            esp_configured: std::env::var("NCMEC_ESP_TOKEN")
                .ok()
                .is_some_and(|s| !s.trim().is_empty()),
        }
    }
    pub const fn status(&self) -> PartnerStatus {
        if self.esp_configured {
            PartnerStatus::Configured
        } else {
            PartnerStatus::Unconfigured
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct StopNciiConfig {
    pub token_configured: bool,
}
impl StopNciiConfig {
    pub fn from_env() -> Self {
        Self {
            token_configured: std::env::var("STOPNCII_API_TOKEN")
                .ok()
                .is_some_and(|s| !s.trim().is_empty()),
        }
    }
    pub const fn status(&self) -> PartnerStatus {
        if self.token_configured {
            PartnerStatus::Configured
        } else {
            PartnerStatus::Unconfigured
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PartnerGateConfig {
    pub photodna: PhotoDnaConfig,
    pub ncmec: NcmecConfig,
    pub stopncii: StopNciiConfig,
    /// Explicitly allow local-only review when external partner APIs are unset (dev/self-check only).
    pub allow_local_only_review: bool,
}

impl PartnerGateConfig {
    pub fn from_env() -> Self {
        let allow_local_only_review = std::env::var("SION_MOD_LOCAL_ONLY_DEV")
            .ok()
            .is_some_and(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"));
        Self {
            photodna: PhotoDnaConfig::from_env(),
            ncmec: NcmecConfig::from_env(),
            stopncii: StopNciiConfig::from_env(),
            allow_local_only_review,
        }
    }

    pub const fn partners_ready_for_promotion(&self) -> bool {
        self.allow_local_only_review
            || (self.photodna.api_key_configured && self.stopncii.token_configured)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalMedia {
    pub mime_type: &'static str,
    pub width: u32,
    pub height: u32,
    pub bytes: Vec<u8>,
    pub sha256_hex: String,
    pub perceptual_hash_256: [u8; 32],
    pub c2pa_present: bool,
}

fn check_dims(w: u32, h: u32) -> Result<(), ComplianceError> {
    if w == 0 || h == 0 || w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM {
        return Err(ComplianceError::MediaRejected(format!(
            "image dimensions {w}x{h} outside allowed 1..={MAX_IMAGE_DIM} bounds"
        )));
    }
    let pixels = u64::from(w).saturating_mul(u64::from(h));
    if pixels > MAX_IMAGE_PIXELS {
        return Err(ComplianceError::MediaRejected(format!(
            "image dimensions {w}x{h} ({pixels} px) exceed 16 MP bomb cap"
        )));
    }
    Ok(())
}

fn detect_format(raw: &[u8]) -> Result<ImageFormat, ComplianceError> {
    if raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Ok(ImageFormat::Png);
    }
    if raw.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Ok(ImageFormat::Jpeg);
    }
    if raw.len() >= 12 && &raw[..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
        return Ok(ImageFormat::WebP);
    }
    Err(ComplianceError::MediaRejected(
        "unsupported media format (only PNG, JPEG, or WebP accepted)".to_string(),
    ))
}

/// Inspects ONLY valid container metadata boxes strictly within container bounds
/// (never scans trailing bytes after PNG `IEND`, JPEG `SOS`/`EOI`, or WebP RIFF end).
pub fn detect_c2pa_jumbf(raw: &[u8]) -> bool {
    if raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        let mut pos = 8_usize;
        while pos + 12 <= raw.len() {
            let len = u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
            let ctype = &raw[pos + 4..pos + 8];
            let Some(next) = pos.checked_add(12).and_then(|v| v.checked_add(len)) else {
                return false;
            };
            if next > raw.len() {
                return false;
            }
            if ctype == b"IEND" {
                return false;
            }
            if ctype == b"caBX" && len > 0 {
                return true;
            }
            pos = next;
        }
        return false;
    }

    if raw.starts_with(&[0xFF, 0xD8, 0xFF]) {
        let mut pos = 2_usize;
        while pos + 1 < raw.len() {
            if raw[pos] != 0xFF {
                return false;
            }
            while pos < raw.len() && raw[pos] == 0xFF {
                pos += 1;
            }
            if pos >= raw.len() {
                return false;
            }
            let marker = raw[pos];
            pos += 1;
            if marker == 0xDA || marker == 0xD9 {
                return false;
            }
            if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
                continue;
            }
            if pos + 2 > raw.len() {
                return false;
            }
            let seg_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
            if seg_len < 2 || pos + seg_len > raw.len() {
                return false;
            }
            if marker == 0xEB {
                let payload = &raw[pos + 2..pos + seg_len];
                if payload.windows(4).any(|w| w == b"jumb" || w == b"c2pa") {
                    return true;
                }
            }
            pos += seg_len;
        }
        return false;
    }

    if raw.len() >= 12 && &raw[..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
        let riff_size = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
        let Some(total_len) = riff_size.checked_add(8) else {
            return false;
        };
        if total_len < 20 || total_len > raw.len() {
            return false;
        }
        let mut pos = 12_usize;
        while pos + 8 <= total_len {
            let tag = &raw[pos..pos + 4];
            let sz = u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
            let padded = sz.saturating_add(sz & 1);
            let Some(end) = pos.checked_add(8).and_then(|v| v.checked_add(sz)) else {
                return false;
            };
            let Some(next) = pos.checked_add(8).and_then(|v| v.checked_add(padded)) else {
                return false;
            };
            if end > total_len || next > total_len {
                return false;
            }
            if tag == b"C2PA" {
                return true;
            }
            if tag == b"XMP " {
                let payload = &raw[pos + 8..end];
                if payload.windows(4).any(|w| w == b"c2pa" || w == b"jumb") {
                    return true;
                }
            }
            pos = next;
        }
    }
    false
}

fn dhash_from_rgb(rgb: &image::RgbImage) -> [u8; 32] {
    let gray = image::imageops::grayscale(rgb);
    let small = resize(&gray, 17, 16, FilterType::Triangle);
    let mut out = [0_u8; 32];
    let mut bit_idx = 0_usize;
    for y in 0..16_u32 {
        for x in 0..16_u32 {
            let left = small.get_pixel(x, y)[0];
            let right = small.get_pixel(x + 1, y)[0];
            if left > right {
                out[bit_idx / 8] |= 1 << (bit_idx % 8);
            }
            bit_idx += 1;
        }
    }
    out
}

fn decode_bounded_rgb(raw: &[u8]) -> Result<(image::RgbImage, bool), ComplianceError> {
    if raw.is_empty() {
        return Err(ComplianceError::MediaRejected("empty upload".to_string()));
    }
    if raw.len() > MAX_UPLOAD_BYTES {
        return Err(ComplianceError::MediaRejected(format!(
            "upload {} B exceeds 15 MiB cap",
            raw.len()
        )));
    }
    let fmt = detect_format(raw)?;
    let c2pa_present = detect_c2pa_jumbf(raw);

    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIM);
    limits.max_image_height = Some(MAX_IMAGE_DIM);
    limits.max_alloc = Some(MAX_DECODE_ALLOC_BYTES);

    let mut reader = ImageReader::with_format(Cursor::new(raw), fmt);
    reader.limits(limits.clone());
    let dims = reader
        .into_dimensions()
        .map_err(|_| ComplianceError::MediaRejected("invalid or oversized image header".to_string()))?;
    check_dims(dims.0, dims.1)?;

    let mut reader2 = ImageReader::with_format(Cursor::new(raw), fmt);
    reader2.limits(limits);
    let decoded = reader2
        .decode()
        .map_err(|_| ComplianceError::MediaRejected("image decode failed".to_string()))?;
    check_dims(decoded.width(), decoded.height())?;
    Ok((decoded.to_rgb8(), c2pa_present))
}

/// Decodes PNG/JPEG/WebP pixels with bounded memory, computes a real 256-bit pixel-domain
/// luminance dHash, and re-encodes a clean metadata-free PNG (`image/png`).
pub fn canonicalize_media_bytes(raw: &[u8]) -> Result<CanonicalMedia, ComplianceError> {
    let (rgb, c2pa_present) = decode_bounded_rgb(raw)?;
    let width = rgb.width();
    let height = rgb.height();
    let phash = dhash_from_rgb(&rgb);

    let mut clean_png = Vec::new();
    let encoder = PngEncoder::new(&mut clean_png);
    encoder
        .write_image(rgb.as_raw(), width, height, ExtendedColorType::Rgb8)
        .map_err(|_| ComplianceError::MediaRejected("clean PNG re-encode failed".to_string()))?;
    if clean_png.len() > MAX_UPLOAD_BYTES {
        return Err(ComplianceError::MediaRejected(
            "canonicalized image exceeds 15 MiB cap".to_string(),
        ));
    }
    let sha = hex::encode(Sha256::digest(&clean_png));
    Ok(CanonicalMedia {
        mime_type: "image/png",
        width,
        height,
        bytes: clean_png,
        sha256_hex: sha,
        perceptual_hash_256: phash,
        c2pa_present,
    })
}

/// Computes a real 256-bit pixel-domain luminance difference hash (`17x16` grayscale dHash).
pub fn compute_perceptual_hash_256(bytes: &[u8]) -> Result<[u8; 32], ComplianceError> {
    let (rgb, _) = decode_bounded_rgb(bytes)?;
    Ok(dhash_from_rgb(&rgb))
}

pub fn hamming_distance_256(a: &[u8; 32], b: &[u8; 32]) -> u32 {
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| (x ^ y).count_ones())
        .sum()
}

#[derive(Debug, Clone, Default)]
pub struct BlocklistRegistry {
    pub exact_restricted: HashSet<[u8; 32]>,
    pub perceptual_restricted: Vec<[u8; 32]>,
    pub perceptual_ncii: Vec<[u8; 32]>,
}

impl BlocklistRegistry {
    pub fn add_csam_exact_sha256(&mut self, sha: [u8; 32]) -> Result<(), ComplianceError> {
        if self.exact_restricted.len() >= MAX_BLOCKLIST_ENTRIES {
            return Err(ComplianceError::Invalid("exact blocklist full".to_string()));
        }
        self.exact_restricted.insert(sha);
        Ok(())
    }

    pub fn add_csam_perceptual_256(&mut self, phash: [u8; 32]) -> Result<(), ComplianceError> {
        if self.perceptual_restricted.len() >= MAX_BLOCKLIST_ENTRIES {
            return Err(ComplianceError::Invalid("perceptual blocklist full".to_string()));
        }
        self.perceptual_restricted.push(phash);
        Ok(())
    }

    pub fn add_ncii_perceptual_256(&mut self, phash: [u8; 32]) -> Result<(), ComplianceError> {
        if self.perceptual_ncii.len() >= MAX_BLOCKLIST_ENTRIES {
            return Err(ComplianceError::Invalid("NCII perceptual blocklist full".to_string()));
        }
        self.perceptual_ncii.push(phash);
        Ok(())
    }

    pub fn is_csam_match(&self, sha256: &[u8; 32], phash: &[u8; 32]) -> bool {
        self.exact_restricted.contains(sha256)
            || self
                .perceptual_restricted
                .iter()
                .any(|h| hamming_distance_256(h, phash) <= PERCEPTUAL_MATCH_MAX_BITS)
    }

    pub fn is_ncii_match(&self, phash: &[u8; 32]) -> bool {
        self.perceptual_ncii
            .iter()
            .any(|h| hamming_distance_256(h, phash) <= PERCEPTUAL_MATCH_MAX_BITS)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModerationClearanceToken {
    pub sha256_hex: String,
    pub mime_type: String,
    pub sgi_labeled: bool,
    pub c2pa_present: bool,
    pub cleared_at_utc: i64,
    pub expires_at_utc: i64,
    pub issuer_pubkey_hex: String,
    pub sig_hex: String,
}

fn clearance_digest(tok: &ModerationClearanceToken) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SION-MOD-CLEAR-V1|");
    h.update(tok.sha256_hex.to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(tok.mime_type.as_bytes());
    h.update(b"|");
    h.update([u8::from(tok.sgi_labeled), u8::from(tok.c2pa_present)]);
    h.update(tok.cleared_at_utc.to_be_bytes());
    h.update(tok.expires_at_utc.to_be_bytes());
    h.finalize().into()
}

pub fn sign_clearance_token(
    issuer_sk: &SigningKey,
    sha256_hex: String,
    mime_type: String,
    sgi_labeled: bool,
    c2pa_present: bool,
    now_utc: i64,
) -> Result<ModerationClearanceToken, ComplianceError> {
    let mut tok = ModerationClearanceToken {
        sha256_hex: sha256_hex.to_ascii_lowercase(),
        mime_type,
        sgi_labeled,
        c2pa_present,
        cleared_at_utc: now_utc,
        expires_at_utc: now_utc.saturating_add(30 * 86_400),
        issuer_pubkey_hex: hex::encode(issuer_sk.verifying_key().to_bytes()),
        sig_hex: String::new(),
    };
    let digest = clearance_digest(&tok);
    let mut aux = [0_u8; 32];
    getrandom::fill(&mut aux).map_err(|e| ComplianceError::Crypto(format!("CSPRNG: {e}")))?;
    let sig = issuer_sk
        .sign_raw(&digest, &aux)
        .map_err(|e| ComplianceError::Crypto(e.to_string()))?;
    tok.sig_hex = hex::encode(sig.to_bytes());
    Ok(tok)
}

pub fn verify_clearance_token(
    tok: &ModerationClearanceToken,
    expected_sha256_hex: &str,
    trusted_issuer_pubkey_hex: &str,
    now_utc: i64,
) -> Result<(), ComplianceError> {
    if !tok.sha256_hex.eq_ignore_ascii_case(expected_sha256_hex) {
        return Err(ComplianceError::Crypto("clearance SHA-256 mismatch".to_string()));
    }
    if !tok
        .issuer_pubkey_hex
        .eq_ignore_ascii_case(trusted_issuer_pubkey_hex)
    {
        return Err(ComplianceError::Crypto("untrusted clearance issuer".to_string()));
    }
    if now_utc > tok.expires_at_utc || now_utc < tok.cleared_at_utc - 60 {
        return Err(ComplianceError::Crypto("clearance token expired".to_string()));
    }
    let pk_bytes = hex::decode(trusted_issuer_pubkey_hex.trim())
        .map_err(|e| ComplianceError::Crypto(e.to_string()))?;
    let vk = VerifyingKey::from_slice(&pk_bytes)
        .map_err(|e| ComplianceError::Crypto(e.to_string()))?;
    let sig_bytes =
        hex::decode(tok.sig_hex.trim()).map_err(|e| ComplianceError::Crypto(e.to_string()))?;
    let sig = Signature::try_from(sig_bytes.as_slice())
        .map_err(|e| ComplianceError::Crypto(e.to_string()))?;
    let digest = clearance_digest(tok);
    vk.verify_raw(&digest, &sig)
        .map_err(|e| ComplianceError::Crypto(e.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanVerdict {
    Cleared,
    PendingHumanReview2h,
    RejectedAdult,
    QuarantinedNcii,
    QuarantinedCsamSilent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClearanceOutcome {
    pub sha256_hex: String,
    pub verdict: ScanVerdict,
    pub sgi_labeled: bool,
    pub c2pa_present: bool,
    pub emit_public_kind_3883: bool,
    pub token: Option<ModerationClearanceToken>,
}

/// Confined two-directory store separating `quarantine/` and `verified/`.
/// Restricted matches are sealed solely in `WormEvidenceVault` by the caller and purged
/// from `quarantine/` — never persisted unencrypted.
pub struct QuarantineMediaStore {
    quarantine_dir: PathBuf,
    verified_dir: PathBuf,
    issuer_sk: SigningKey,
    issuer_pk_hex: String,
}

impl std::fmt::Debug for QuarantineMediaStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantineMediaStore")
            .field("verified_dir", &self.verified_dir)
            .field("issuer_pk_hex", &self.issuer_pk_hex)
            .finish()
    }
}

impl QuarantineMediaStore {
    pub fn open(base_dir: &Path, issuer_sk: SigningKey) -> Result<Self, ComplianceError> {
        let quarantine_dir = base_dir.join("quarantine");
        let verified_dir = base_dir.join("verified");
        for d in [&quarantine_dir, &verified_dir] {
            reject_if_symlink(d)?;
            fs::create_dir_all(d).map_err(|_| ComplianceError::Io("storage init failed".to_string()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o700));
            }
        }
        let issuer_pk_hex = hex::encode(issuer_sk.verifying_key().to_bytes());
        Ok(Self {
            quarantine_dir,
            verified_dir,
            issuer_sk,
            issuer_pk_hex,
        })
    }

    pub fn issuer_pubkey_hex(&self) -> &str {
        &self.issuer_pk_hex
    }

    fn check_quarantine_quota(&self, adding_bytes: usize) -> Result<(), ComplianceError> {
        let mut files = 0_usize;
        let mut total_bytes = 0_u64;
        let entries = fs::read_dir(&self.quarantine_dir)
            .map_err(|_| ComplianceError::Io("quarantine read failed".to_string()))?;
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    files += 1;
                    total_bytes = total_bytes.saturating_add(meta.len());
                }
            }
        }
        if files >= MAX_QUARANTINE_FILES
            || total_bytes.saturating_add(adding_bytes as u64) > MAX_QUARANTINE_BYTES
        {
            return Err(ComplianceError::MediaRejected(
                "quarantine capacity limit reached".to_string(),
            ));
        }
        Ok(())
    }

    /// Writes clean re-encoded PNG bytes and required metadata into isolated `quarantine/`.
    pub fn put_quarantine(
        &self,
        raw: &[u8],
        ai_declared: bool,
    ) -> Result<CanonicalMedia, ComplianceError> {
        let raw_sha256_hex = hex::encode(Sha256::digest(raw));
        let canon = canonicalize_media_bytes(raw)?;
        self.check_quarantine_quota(canon.bytes.len())?;
        write_confined_atomic(&self.quarantine_dir, &canon.sha256_hex, &canon.bytes)?;
        // Preserve any prior raw_sha256_hex entries so a second upload yielding the same canonical PNG
        // cannot overwrite an earlier raw CSAM hash before async scanning completes.
        let mut raw_hashes: Vec<String> = vec![raw_sha256_hex.clone()];
        if let Ok(prev_raw) = read_confined(&self.quarantine_dir, &format!("{}.meta", canon.sha256_hex), 4096) {
            if let Ok(prev_meta) = serde_json::from_slice::<serde_json::Value>(&prev_raw) {
                if let Some(arr) = prev_meta["raw_sha256_list"].as_array() {
                    for h in arr.iter().filter_map(|v| v.as_str()).filter(|s| is_hex64(s)) {
                        if raw_hashes.len() < 32 && !raw_hashes.iter().any(|x| x == h) {
                            raw_hashes.push(h.to_string());
                        }
                    }
                } else if let Some(prev_one) = prev_meta["raw_sha256_hex"].as_str().filter(|s| is_hex64(s)) {
                    if !raw_hashes.iter().any(|x| x == prev_one) {
                        raw_hashes.push(prev_one.to_string());
                    }
                }
            }
        }
        let meta = serde_json::json!({
            "mime_type": canon.mime_type,
            "width": canon.width,
            "height": canon.height,
            "c2pa_present": canon.c2pa_present,
            "ai_declared": ai_declared,
            "perceptual_hash_hex": hex::encode(canon.perceptual_hash_256),
            "raw_sha256_hex": raw_sha256_hex,
            "raw_sha256_list": raw_hashes,
        });
        write_confined_atomic(
            &self.quarantine_dir,
            &format!("{}.meta", canon.sha256_hex),
            meta.to_string().as_bytes(),
        )?;
        Ok(canon)
    }

    /// Reads a quarantined clean PNG and its stored perceptual hash (for async blocklist screening).
    pub fn read_quarantine_item(
        &self,
        sha256_hex: &str,
    ) -> Result<(Vec<u8>, [u8; 32], bool, bool), ComplianceError> {
        let sha = sha256_hex.trim().to_ascii_lowercase();
        if !is_hex64(&sha) {
            return Err(ComplianceError::NotFound);
        }
        let blob = read_confined(&self.quarantine_dir, &sha, MAX_UPLOAD_BYTES)?;
        let meta_raw = read_confined(&self.quarantine_dir, &format!("{sha}.meta"), 4096)?;
        let meta: serde_json::Value =
            serde_json::from_slice(&meta_raw).map_err(|_| ComplianceError::Invalid("corrupt meta".to_string()))?;
        let ph_hex = meta["perceptual_hash_hex"]
            .as_str()
            .filter(|s| is_hex64(s))
            .ok_or_else(|| ComplianceError::Invalid("missing perceptual_hash_hex".to_string()))?;
        let phash: [u8; 32] = hex::decode(ph_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| ComplianceError::Invalid("bad perceptual hash".to_string()))?;
        let c2pa = meta["c2pa_present"]
            .as_bool()
            .ok_or_else(|| ComplianceError::Invalid("missing c2pa_present".to_string()))?;
        let ai_declared = meta["ai_declared"]
            .as_bool()
            .ok_or_else(|| ComplianceError::Invalid("missing ai_declared".to_string()))?;
        Ok((blob, phash, c2pa, ai_declared))
    }

    /// Reads all original pre-reencode upload SHA-256 hashes stored alongside a quarantined PNG.
    pub fn read_quarantine_raw_sha256_list(&self, sha256_hex: &str) -> Vec<[u8; 32]> {
        let sha = sha256_hex.trim().to_ascii_lowercase();
        if !is_hex64(&sha) {
            return Vec::new();
        }
        let Ok(meta_raw) = read_confined(&self.quarantine_dir, &format!("{sha}.meta"), 4096) else {
            return Vec::new();
        };
        let Ok(meta) = serde_json::from_slice::<serde_json::Value>(&meta_raw) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(arr) = meta["raw_sha256_list"].as_array() {
            for h in arr.iter().filter_map(|v| v.as_str()).filter(|s| is_hex64(s)) {
                if let Ok(b) = hex::decode(h) {
                    if let Ok(a) = <[u8; 32]>::try_from(b.as_slice()) {
                        out.push(a);
                    }
                }
            }
        } else if let Some(raw_hex) = meta["raw_sha256_hex"].as_str().filter(|s| is_hex64(s)) {
            if let Ok(b) = hex::decode(raw_hex) {
                if let Ok(a) = <[u8; 32]>::try_from(b.as_slice()) {
                    out.push(a);
                }
            }
        }
        out
    }

    /// Reads the original pre-reencode upload SHA-256 stored alongside a quarantined PNG.
    pub fn read_quarantine_raw_sha256(&self, sha256_hex: &str) -> Option<[u8; 32]> {
        self.read_quarantine_raw_sha256_list(sha256_hex).into_iter().next()
    }

    /// Removes quarantined blob and metadata after encrypted archival or rejection.
    pub fn remove_quarantine(&self, sha256_hex: &str) {
        let sha = sha256_hex.trim().to_ascii_lowercase();
        if !is_hex64(&sha) {
            return;
        }
        let _ = fs::remove_file(self.quarantine_dir.join(&sha));
        let _ = fs::remove_file(self.quarantine_dir.join(format!("{sha}.meta")));
    }

    /// Evaluates quarantined bytes against blocklists, partner gate, and classifier score.
    /// Promotes to `verified/` with a signed `ModerationClearanceToken` ONLY if verdict is `Cleared`.
    pub fn evaluate_and_promote(
        &self,
        sha256_hex: &str,
        blocklist: &BlocklistRegistry,
        partner_gate: &PartnerGateConfig,
        classifier_score: Option<f64>,
        ai_declared_override: bool,
        now_utc: i64,
    ) -> Result<ClearanceOutcome, ComplianceError> {
        let sha = sha256_hex.trim().to_ascii_lowercase();
        if !is_hex64(&sha) {
            return Err(ComplianceError::Invalid("sha256_hex must be 64-char hex".to_string()));
        }
        if !partner_gate.partners_ready_for_promotion() {
            return Err(ComplianceError::Unconfigured(
                "PhotoDNA/StopNCII partner APIs not configured (fail-closed)".to_string(),
            ));
        }
        let score = classifier_score
            .filter(|v| v.is_finite() && (0.0..=1.0).contains(v))
            .ok_or_else(|| {
                ComplianceError::MediaRejected("fail-closed: missing or invalid classifier score".to_string())
            })?;

        let (blob, phash, c2pa_present, stored_ai) = self.read_quarantine_item(&sha)?;
        let sgi_labeled = stored_ai || ai_declared_override || c2pa_present;
        let sha_arr: [u8; 32] = hex::decode(&sha)
            .map_err(|_| ComplianceError::Invalid("bad sha length".to_string()))?
            .try_into()
            .map_err(|_| ComplianceError::Invalid("bad sha length".to_string()))?;

        let raw_csam_hit = self
            .read_quarantine_raw_sha256_list(&sha)
            .iter()
            .any(|raw_arr| blocklist.is_csam_match(raw_arr, &phash));
        if raw_csam_hit || blocklist.is_csam_match(&sha_arr, &phash) {
            return Ok(ClearanceOutcome {
                sha256_hex: sha,
                verdict: ScanVerdict::QuarantinedCsamSilent,
                sgi_labeled,
                c2pa_present,
                emit_public_kind_3883: false,
                token: None,
            });
        }
        if blocklist.is_ncii_match(&phash) {
            return Ok(ClearanceOutcome {
                sha256_hex: sha,
                verdict: ScanVerdict::QuarantinedNcii,
                sgi_labeled,
                c2pa_present,
                emit_public_kind_3883: false,
                token: None,
            });
        }
        if score >= NSFW_REJECT_THRESHOLD {
            self.remove_quarantine(&sha);
            return Ok(ClearanceOutcome {
                sha256_hex: sha,
                verdict: ScanVerdict::RejectedAdult,
                sgi_labeled,
                c2pa_present,
                emit_public_kind_3883: false,
                token: None,
            });
        }
        if score >= NSFW_REVIEW_THRESHOLD {
            return Ok(ClearanceOutcome {
                sha256_hex: sha,
                verdict: ScanVerdict::PendingHumanReview2h,
                sgi_labeled,
                c2pa_present,
                emit_public_kind_3883: false,
                token: None,
            });
        }

        let tok = sign_clearance_token(
            &self.issuer_sk,
            sha.clone(),
            "image/png".to_string(),
            sgi_labeled,
            c2pa_present,
            now_utc,
        )?;
        let tok_json = serde_json::to_vec(&tok).map_err(|_| ComplianceError::Invalid("token encode failed".to_string()))?;
        write_confined_atomic(&self.verified_dir, &sha, &blob)?;
        write_confined_atomic(&self.verified_dir, &format!("{sha}.tok"), &tok_json)?;
        self.remove_quarantine(&sha);
        Ok(ClearanceOutcome {
            sha256_hex: sha,
            verdict: ScanVerdict::Cleared,
            sgi_labeled,
            c2pa_present,
            emit_public_kind_3883: false,
            token: Some(tok),
        })
    }

    /// Reads cleared bytes ONLY from `verified/` and verifies `ModerationClearanceToken` + SHA-256.
    pub fn get_verified(
        &self,
        sha256_hex: &str,
        now_utc: i64,
    ) -> Result<(Vec<u8>, ModerationClearanceToken), ComplianceError> {
        let sha = sha256_hex.trim().to_ascii_lowercase();
        if !is_hex64(&sha) {
            return Err(ComplianceError::NotFound);
        }
        let tok_raw = read_confined(&self.verified_dir, &format!("{sha}.tok"), 8192)
            .map_err(|_| ComplianceError::NotFound)?;
        let tok: ModerationClearanceToken =
            serde_json::from_slice(&tok_raw).map_err(|_| ComplianceError::NotFound)?;
        verify_clearance_token(&tok, &sha, &self.issuer_pk_hex, now_utc)
            .map_err(|_| ComplianceError::NotFound)?;
        let bytes = read_confined(&self.verified_dir, &sha, MAX_UPLOAD_BYTES)
            .map_err(|_| ComplianceError::NotFound)?;
        let actual_sha = hex::encode(Sha256::digest(&bytes));
        if actual_sha != sha {
            return Err(ComplianceError::Crypto("verified blob hash mismatch".to_string()));
        }
        Ok((bytes, tok))
    }
}

fn validate_flat_name(name: &str) -> Result<(), ComplianceError> {
    if name.is_empty()
        || name.len() > 128
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(ComplianceError::Invalid("invalid confined filename".to_string()));
    }
    Ok(())
}

fn read_confined(dir: &Path, name: &str, max_bytes: usize) -> Result<Vec<u8>, ComplianceError> {
    validate_flat_name(name)?;
    let path = dir.join(name);
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_safe_open_flags(&mut opts);
    let f = opts.open(&path).map_err(|_| ComplianceError::NotFound)?;
    let meta = f
        .metadata()
        .map_err(|_| ComplianceError::Io("metadata read failed".to_string()))?;
    if !meta.file_type().is_file() {
        return Err(ComplianceError::MediaRejected("non-regular file refused".to_string()));
    }
    let mut out = Vec::new();
    f.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| ComplianceError::Io("file read failed".to_string()))?;
    if out.len() > max_bytes {
        return Err(ComplianceError::MediaRejected("file exceeds size cap".to_string()));
    }
    Ok(out)
}

fn write_confined_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), ComplianceError> {
    validate_flat_name(name)?;
    let mut rnd = [0_u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| ComplianceError::Crypto(e.to_string()))?;
    let tmp = dir.join(format!(".{name}.tmp.{}", hex::encode(rnd)));
    let dst = dir.join(name);
    let res = (|| -> Result<(), ComplianceError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        apply_safe_open_flags(&mut opts);
        let mut f = opts
            .open(&tmp)
            .map_err(|_| ComplianceError::Io("temp create failed".to_string()))?;
        f.write_all(bytes)
            .map_err(|_| ComplianceError::Io("temp write failed".to_string()))?;
        f.sync_all()
            .map_err(|_| ComplianceError::Io("temp fsync failed".to_string()))?;
        drop(f);
        fs::rename(&tmp, &dst)
            .map_err(|_| ComplianceError::Io("atomic rename failed".to_string()))?;
        fsync_parent_dir(&dst)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}
