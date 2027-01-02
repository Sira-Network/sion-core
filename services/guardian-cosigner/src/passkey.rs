//! Cross-device FIDO2/WebAuthn passkey registration & discoverable sign-in
//! powered by `webauthn-rs-core`.
//!
//! Security model:
//! - Guardian verifies real FIDO2/WebAuthn attestation & assertion signatures.
//! - Guardian stores ONLY an opaque, client-encrypted vault envelope (`wrapped_vault_b64`)
//!   bound to `(rp_id, npub_hex)` via AES-256-GCM AAD.
//! - In `pin_vault` mode (1Password, Edge, non-PRF managers), the envelope is encrypted with
//!   the user's Account PIN via PBKDF2-SHA256 (210,000 iterations) — Guardian NEVER sees the PIN
//!   or plaintext Nostr secret key.
//! - In `prf` mode (PRF-capable authenticators), the envelope is encrypted with the hardware PRF
//!   output so sign-in unlocks in one tap on any synced device.

use base64::{engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as BASE64URL}, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use url::Url;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, AuthenticationResult, AuthenticationState, COSEAlgorithm,
    CreationChallengeResponse, Credential, CredentialID, PublicKeyCredential,
    RegisterPublicKeyCredential, RegistrationState, RequestChallengeResponse,
    UserVerificationPolicy,
};
use webauthn_rs_core::WebauthnCore;

pub const MAX_PASSKEY_CREDENTIALS: usize = 100_000;
pub const MAX_PASSKEYS_PER_NPUB: usize = 10;
pub const MAX_PENDING_PASSKEY_CHALLENGES: usize = 512;
pub const MAX_PENDING_PASSKEY_REGS_PER_NPUB: usize = 3;
pub const MAX_PASSKEY_LOGIN_BUCKETS: usize = 4_096;
pub const PASSKEY_CHALLENGE_TTL_SECS: i64 = 180;
pub const MAX_PASSKEY_VAULT_BYTES: usize = 32_768;
pub const MAX_PASSKEY_LOGIN_STARTS_PER_MIN: u32 = 60;
pub const PASSKEY_POP_SKEW_SECS: i64 = 300;
pub const DEFAULT_WEBAUTHN_RP_ID: &str = "sionhub.com";
pub const DEFAULT_WEBAUTHN_RP_NAME: &str = "SiON";
pub const DEFAULT_WEBAUTHN_ORIGIN: &str = "https://sionhub.com";

#[derive(Debug, Clone)]
pub struct PasskeyConfig {
    pub rp_id: String,
    pub rp_name: String,
    pub allowed_origins: Vec<Url>,
}

impl Default for PasskeyConfig {
    fn default() -> Self {
        let origin = Url::parse(DEFAULT_WEBAUTHN_ORIGIN).expect("valid default WebAuthn origin");
        Self {
            rp_id: DEFAULT_WEBAUTHN_RP_ID.to_string(),
            rp_name: DEFAULT_WEBAUTHN_RP_NAME.to_string(),
            allowed_origins: vec![origin],
        }
    }
}

impl PasskeyConfig {
    pub fn from_env() -> Self {
        let rp_id = std::env::var("SION_WEBAUTHN_RP_ID")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 253
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            })
            .unwrap_or_else(|| DEFAULT_WEBAUTHN_RP_ID.to_string());

        let allowed_origins: Vec<Url> = std::env::var("SION_WEBAUTHN_ORIGINS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .filter_map(|item| {
                        let trimmed = item.trim();
                        if trimmed.is_empty() {
                            return None;
                        }
                        let url = Url::parse(trimmed).ok()?;
                        let host = url.host_str()?.to_ascii_lowercase();
                        let is_localhost = host == "localhost" || host == "127.0.0.1";
                        if url.scheme() != "https" && !is_localhost {
                            return None;
                        }
                        if url.username() != "" || url.password().is_some() {
                            return None;
                        }
                        Some(url)
                    })
                    .collect()
            })
            .filter(|v: &Vec<Url>| !v.is_empty())
            .unwrap_or_else(|| vec![Url::parse(DEFAULT_WEBAUTHN_ORIGIN).expect("valid default origin")]);

        Self {
            rp_id,
            rp_name: DEFAULT_WEBAUTHN_RP_NAME.to_string(),
            allowed_origins,
        }
    }

    pub fn build_core(&self) -> WebauthnCore {
        WebauthnCore::new_unsafe_experts_only(
            &self.rp_name,
            &self.rp_id,
            self.allowed_origins.clone(),
            Duration::from_secs(120),
            Some(false),
            Some(false),
        )
    }

    pub fn start_registration(
        &self,
        npub_hex: &str,
        user_name: &str,
        display_name: &str,
        exclude_credentials: Vec<CredentialID>,
    ) -> Result<(CreationChallengeResponse, RegistrationState), String> {
        let user_bytes = hex::decode(npub_hex).map_err(|_| "invalid npub_hex".to_string())?;
        if user_bytes.len() != 32 {
            return Err("npub_hex must be 32 bytes".to_string());
        }
        let safe_name = format_passkey_username(user_name, npub_hex);
        let safe_display = {
            let trimmed = display_name.trim();
            if trimmed.is_empty() {
                safe_name.clone()
            } else {
                trimmed.chars().take(64).collect::<String>()
            }
        };
        let core = self.build_core();
        let builder = core
            .new_challenge_register_builder(&user_bytes, &safe_name, &safe_display)
            .map_err(|e| format!("passkey registration init failed: {e}"))?
            .attestation(AttestationConveyancePreference::None)
            .credential_algorithms(vec![
                COSEAlgorithm::ES256,
                COSEAlgorithm::RS256,
                COSEAlgorithm::EDDSA,
            ])
            .require_resident_key(true)
            .authenticator_attachment(None)
            .user_verification_policy(UserVerificationPolicy::Required)
            .reject_synchronised_authenticators(false)
            .exclude_credentials(if exclude_credentials.is_empty() {
                None
            } else {
                Some(exclude_credentials)
            });

        core.generate_challenge_register(builder)
            .map_err(|e| format!("passkey challenge failed: {e}"))
    }

    pub fn finish_registration(
        &self,
        reg: &RegisterPublicKeyCredential,
        state: &RegistrationState,
    ) -> Result<Credential, String> {
        let core = self.build_core();
        core.register_credential(reg, state, None)
            .map_err(|e| format!("passkey attestation invalid: {e}"))
    }

    pub fn start_discoverable_authentication(
        &self,
    ) -> Result<(RequestChallengeResponse, AuthenticationState), String> {
        let core = self.build_core();
        let builder = core
            .new_challenge_authenticate_builder(Vec::new(), Some(UserVerificationPolicy::Required))
            .map_err(|e| format!("passkey auth init failed: {e}"))?;
        core.generate_challenge_authenticate(builder)
            .map_err(|e| format!("passkey auth challenge failed: {e}"))
    }

    pub fn finish_discoverable_authentication(
        &self,
        rsp: &PublicKeyCredential,
        state: &AuthenticationState,
        cred: &Credential,
    ) -> Result<AuthenticationResult, String> {
        let core = self.build_core();
        core.authenticate_single_credential(rsp, state, cred)
            .map_err(|e| format!("passkey assertion invalid: {e}"))
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredPasskeyRecord {
    pub cred_id_b64url: String,
    pub npub_hex: String,
    pub credential: Credential,
    pub handle: String,
    pub display_name: String,
    pub vault_mode: String,
    pub wrapped_vault_b64: String,
    pub registered_at_utc: i64,
    pub last_used_at_utc: i64,
}

impl std::fmt::Debug for StoredPasskeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredPasskeyRecord")
            .field("cred_id_b64url", &self.cred_id_b64url)
            .field("npub_hex", &self.npub_hex)
            .field("vault_mode", &self.vault_mode)
            .field("wrapped_vault_b64", &"[REDACTED]")
            .finish()
    }
}

pub struct PendingPasskeyReg {
    pub npub_hex: String,
    pub reg_state: RegistrationState,
    pub expires_at_utc: i64,
}

impl std::fmt::Debug for PendingPasskeyReg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingPasskeyReg")
            .field("npub_hex", &self.npub_hex)
            .field("expires_at_utc", &self.expires_at_utc)
            .field("reg_state", &"[REDACTED]")
            .finish()
    }
}

pub struct PendingPasskeyAuth {
    pub auth_state: AuthenticationState,
    pub expires_at_utc: i64,
}

impl std::fmt::Debug for PendingPasskeyAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingPasskeyAuth")
            .field("expires_at_utc", &self.expires_at_utc)
            .field("auth_state", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpaqueVaultEnvelope {
    v: u8,
    mode: String,
    salt_b64: String,
    iv_b64: String,
    ct_b64: String,
}

pub fn format_passkey_username(user_name: &str, npub_hex: &str) -> String {
    let raw = user_name.trim().trim_start_matches('@');
    let local_raw = raw.split('@').next().unwrap_or("");
    let local: String = local_raw
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(48)
        .collect();
    let final_local = if local.is_empty() {
        let fb: String = npub_hex
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .take(12)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if fb.is_empty() { "member".to_string() } else { fb }
    } else {
        local
    };
    format!("{final_local}@sionhub.com")
}

pub fn cred_id_to_b64url(cred_id: &[u8]) -> String {
    BASE64URL.encode(cred_id)
}

pub fn passkey_reg_start_pop_digest(npub_hex: &str, timestamp_utc: i64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SION-PASSKEY-REG-START-V1|");
    h.update(npub_hex.trim().to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(timestamp_utc.to_string().as_bytes());
    h.finalize().into()
}

pub fn passkey_reg_finish_pop_digest(
    npub_hex: &str,
    challenge_id: &str,
    vault_sha256_hex: &str,
    timestamp_utc: i64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SION-PASSKEY-REG-FINISH-V1|");
    h.update(npub_hex.trim().to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(challenge_id.trim().as_bytes());
    h.update(b"|");
    h.update(vault_sha256_hex.trim().to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(timestamp_utc.to_string().as_bytes());
    h.finalize().into()
}

/// Strict validator guaranteeing Guardian never stores plaintext keys or arbitrary blobs.
pub fn validate_passkey_vault_envelope(
    wrapped_vault_b64: &str,
    expected_mode: &str,
) -> Result<(), String> {
    if expected_mode != "prf" && expected_mode != "pin_vault" {
        return Err("vault_mode must be 'prf' or 'pin_vault'".to_string());
    }
    if wrapped_vault_b64.is_empty() || wrapped_vault_b64.len() > MAX_PASSKEY_VAULT_BYTES {
        return Err("wrapped_vault_b64 missing or exceeds size limit".to_string());
    }
    if wrapped_vault_b64.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("wrapped_vault_b64 must not contain whitespace".to_string());
    }
    let raw_json = BASE64
        .decode(wrapped_vault_b64.as_bytes())
        .map_err(|_| "wrapped_vault_b64 must be valid standard base64".to_string())?;
    let env: OpaqueVaultEnvelope = serde_json::from_slice(&raw_json)
        .map_err(|_| "wrapped_vault_b64 must match strict encrypted envelope schema".to_string())?;
    if env.v != 1 {
        return Err("unsupported vault envelope version".to_string());
    }
    if env.mode != expected_mode {
        return Err("vault envelope mode mismatch".to_string());
    }
    let salt = BASE64
        .decode(env.salt_b64.as_bytes())
        .map_err(|_| "invalid salt_b64".to_string())?;
    if !(16..=32).contains(&salt.len()) {
        return Err("salt_b64 must decode to 16..=32 bytes".to_string());
    }
    let iv = BASE64
        .decode(env.iv_b64.as_bytes())
        .map_err(|_| "invalid iv_b64".to_string())?;
    if iv.len() != 12 {
        return Err("iv_b64 must decode to exactly 12 bytes".to_string());
    }
    let ct = BASE64
        .decode(env.ct_b64.as_bytes())
        .map_err(|_| "invalid ct_b64".to_string())?;
    if ct.len() < 16 {
        return Err("ct_b64 must decode to at least 16 bytes".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::format_passkey_username;

    #[test]
    fn format_passkey_username_always_uses_sionhub_domain() {
        let pk = "cbff6510ffa6c7037c068e0990db69d9c3e69b4caff18bac3e5e7aedf4c4eb98";
        assert_eq!(format_passkey_username("@siranetwork", pk), "siranetwork@sionhub.com");
        assert_eq!(format_passkey_username("siranetwork@siranetwork.org", pk), "siranetwork@sionhub.com");
        assert_eq!(format_passkey_username("Alice.Dev_1@evil.example", pk), "alice.dev_1@sionhub.com");
        assert_eq!(format_passkey_username("", pk), "cbff6510ffa6@sionhub.com");
        assert_eq!(format_passkey_username("<script>", pk), "script@sionhub.com");
        assert_eq!(format_passkey_username("!!!", pk), "cbff6510ffa6@sionhub.com");
    }
}
