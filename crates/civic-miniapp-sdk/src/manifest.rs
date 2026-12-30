//! Signed `kind:33888` Mini-App Manifest & Bundle Verifier (`UC-55B`).

use crate::{has_unsafe_display_chars, is_hex128, is_hex64, MiniAppError};
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// SION-NIP registry kind for replaceable signed Mini-App manifests (avoids 33886 SiraVault2RootManifest).
pub const MINIAPP_MANIFEST_KIND: u16 = 33_888;
/// Hard cap on a single Mini-App bundle (`2 MiB`).
pub const MAX_BUNDLE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum allowed manifest validity window (`366 days`).
pub const MAX_MANIFEST_TTL_SECS: i64 = 366 * 86_400;

/// Strict capability enum. Structurally contains NO raw `nsec`, private key, or duress variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MiniAppPermission {
    ReadPublicFeed,
    ReadWardGeo,
    RequestCivicReportDraft,
    RequestSignedEventPrompt,
    LocalAppStorage,
}

impl MiniAppPermission {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadPublicFeed => "read_public_feed",
            Self::ReadWardGeo => "read_ward_geo",
            Self::RequestCivicReportDraft => "request_civic_report_draft",
            Self::RequestSignedEventPrompt => "request_signed_event_prompt",
            Self::LocalAppStorage => "local_app_storage",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiniAppManifest {
    pub kind: u16,
    pub app_id: String,
    pub version: String,
    pub name: String,
    pub bundle_sha256_hex: String,
    pub bundle_size_bytes: u64,
    pub permissions: Vec<MiniAppPermission>,
    pub developer_pubkey_hex: String,
    pub issued_at_utc: i64,
    pub expires_at_utc: i64,
    pub sig_hex: String,
}

fn valid_app_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
        && !id.contains("..")
}

fn validate_manifest_fields(m: &MiniAppManifest) -> Result<(), MiniAppError> {
    if m.kind != MINIAPP_MANIFEST_KIND {
        return Err(MiniAppError::Invalid("manifest kind must be 33888".to_string()));
    }
    if !valid_app_id(&m.app_id) || !valid_semver(&m.version) {
        return Err(MiniAppError::Invalid("invalid app_id or semver".to_string()));
    }
    if m.name.trim().is_empty() || m.name.len() > 64 || has_unsafe_display_chars(&m.name) {
        return Err(MiniAppError::Invalid("invalid Mini-App display name".to_string()));
    }
    if !is_hex64(&m.bundle_sha256_hex) {
        return Err(MiniAppError::Invalid("invalid bundle SHA-256".to_string()));
    }
    if m.bundle_size_bytes == 0 || m.bundle_size_bytes as usize > MAX_BUNDLE_BYTES {
        return Err(MiniAppError::Invalid("bundle_size_bytes exceeds 2 MiB limit".to_string()));
    }
    if m.permissions.len() > 5 {
        return Err(MiniAppError::Invalid("too many permissions requested".to_string()));
    }
    let uniq: BTreeSet<MiniAppPermission> = m.permissions.iter().copied().collect();
    if uniq.len() != m.permissions.len() {
        return Err(MiniAppError::Invalid("duplicate permissions forbidden".to_string()));
    }
    Ok(())
}

fn valid_semver(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn manifest_signing_digest(m: &MiniAppManifest) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SION-MINIAPP-33888-V1|");
    h.update(m.kind.to_be_bytes());
    for s in [
        m.app_id.as_str(),
        m.version.as_str(),
        m.name.as_str(),
        &m.bundle_sha256_hex.to_ascii_lowercase(),
        &m.developer_pubkey_hex.to_ascii_lowercase(),
    ] {
        h.update((s.len() as u32).to_be_bytes());
        h.update(s.as_bytes());
    }
    h.update(m.bundle_size_bytes.to_be_bytes());
    let sorted_perms: BTreeSet<&'static str> = m.permissions.iter().map(|p| p.as_str()).collect();
    h.update((sorted_perms.len() as u32).to_be_bytes());
    for p in sorted_perms {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p.as_bytes());
    }
    h.update(m.issued_at_utc.to_be_bytes());
    h.update(m.expires_at_utc.to_be_bytes());
    h.finalize().into()
}

pub fn sign_manifest(
    sk: &SigningKey,
    mut manifest: MiniAppManifest,
) -> Result<MiniAppManifest, MiniAppError> {
    manifest.developer_pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
    validate_manifest_fields(&manifest)?;
    let digest = manifest_signing_digest(&manifest);
    let mut aux = [0_u8; 32];
    getrandom::fill(&mut aux).map_err(|_| MiniAppError::Invalid("CSPRNG failed".to_string()))?;
    let sig = sk
        .sign_raw(&digest, &aux)
        .map_err(|_| MiniAppError::VerificationFailed("manifest sign failed".to_string()))?;
    manifest.sig_hex = hex::encode(sig.to_bytes());
    Ok(manifest)
}

pub fn verify_manifest_and_bundle(
    m: &MiniAppManifest,
    bundle_bytes: &[u8],
    now_utc: i64,
) -> Result<(), MiniAppError> {
    validate_manifest_fields(m)?;
    if !is_hex64(&m.developer_pubkey_hex) || !is_hex128(&m.sig_hex) {
        return Err(MiniAppError::Invalid("invalid developer pubkey or signature hex".to_string()));
    }
    if bundle_bytes.len() as u64 != m.bundle_size_bytes {
        return Err(MiniAppError::VerificationFailed(
            "bundle byte length mismatch".to_string(),
        ));
    }
    if now_utc > m.expires_at_utc
        || m.expires_at_utc <= m.issued_at_utc
        || m.issued_at_utc > now_utc + 300
        || m.expires_at_utc.saturating_sub(m.issued_at_utc) > MAX_MANIFEST_TTL_SECS
    {
        return Err(MiniAppError::VerificationFailed(
            "manifest expired or validity window out of bounds".to_string(),
        ));
    }
    let pk_b = hex::decode(&m.developer_pubkey_hex)
        .map_err(|_| MiniAppError::VerificationFailed("bad pubkey hex".to_string()))?;
    let sig_b = hex::decode(&m.sig_hex)
        .map_err(|_| MiniAppError::VerificationFailed("bad sig hex".to_string()))?;
    let vk = VerifyingKey::from_slice(&pk_b)
        .map_err(|_| MiniAppError::VerificationFailed("invalid developer pubkey".to_string()))?;
    let sig = Signature::try_from(sig_b.as_slice())
        .map_err(|_| MiniAppError::VerificationFailed("invalid signature".to_string()))?;
    let digest = manifest_signing_digest(m);
    vk.verify_raw(&digest, &sig)
        .map_err(|_| MiniAppError::VerificationFailed("BIP-340 manifest signature invalid".to_string()))?;
    let actual_sha = hex::encode(Sha256::digest(bundle_bytes));
    if !actual_sha.eq_ignore_ascii_case(&m.bundle_sha256_hex) {
        return Err(MiniAppError::VerificationFailed(
            "bundle SHA-256 mismatch (tampered bundle rejected)".to_string(),
        ));
    }
    Ok(())
}

/// Pinned-signer wrapper requiring `m.developer_pubkey_hex` to be in a non-empty allowlist
/// before verifying manifest fields, BIP-340 signature, and bundle SHA-256.
pub fn verify_manifest_and_bundle_pinned(
    m: &MiniAppManifest,
    bundle_bytes: &[u8],
    trusted_developer_pubkeys: &std::collections::HashSet<String>,
    now_utc: i64,
) -> Result<(), MiniAppError> {
    if trusted_developer_pubkeys.is_empty() {
        return Err(MiniAppError::Forbidden(
            "trusted_developer_pubkeys allowlist must not be empty".to_string(),
        ));
    }
    let dev_pk_lc = m.developer_pubkey_hex.trim().to_ascii_lowercase();
    if !is_hex64(&dev_pk_lc)
        || !trusted_developer_pubkeys
            .iter()
            .any(|k| k.trim().eq_ignore_ascii_case(&dev_pk_lc))
    {
        return Err(MiniAppError::Forbidden(
            "mini-app developer pubkey is not in trusted allowlist".to_string(),
        ));
    }
    verify_manifest_and_bundle(m, bundle_bytes, now_utc)
}
