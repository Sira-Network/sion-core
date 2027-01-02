//! # `guardian-cosigner`
//!
//! Holds FROSTR Share #2 (and optional 3-of-5 recovery guardian sub-shares) off the citizen's
//! phone/browser so a stolen phone or copied browser storage cannot sign alone. Enforces:
//! - Encrypted-at-rest share storage (`ChaCha20-Poly1305`, unique `0o600` temp-write + `sync_all`
//!   + `rename` + dir `fsync`, persist-before-commit so I/O failures never mutate RAM).
//! - BIP-340 proof-of-possession signature verification on `/enroll` and `/recovery-enroll`.
//! - Coordinated `/refresh` verifying `next_scalar != 0` and `G * next_scalar == expected_sec1`.
//! - `zkLogin`-verified `/recovery-sign` enforcing 4-party hierarchical quorum (`3` guardians + `1` top-level).
//! - Constant-time bearer token check (only `SHA-256(auth_token)` stored).
//! - Single-use Round-1 nonces held strictly in RAM with TTL and active-session cap.
//! - Instant permanent revocation (`/revoke`) triggered automatically on Duress PIN.

pub mod altcha;
pub mod oidc_google;
pub mod passkey;
pub mod smtp_otp;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use civic_crypto_frostr::prelude::{
    frost_round1_commit, frost_round2_sign, verify_bip340_raw, verify_zklogin_proof,
    KeySharePackage, NonceCommitment, OidcProviderConfig, OidcPublicJwkRecord,
    PartialSignatureShare, ParticipantId, SigningNoncePair, SigningPackage,
    ZkLoginStatementProof,
};
use core::fmt;
use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{FieldBytes, ProjectivePoint, Scalar};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

const LEGACY_SHARE_STORE_AAD: &[u8] = b"SION-GUARDIAN-SHARE2-v1";
const SHARE_STORE_AAD: &[u8] = b"SION-GUARDIAN-SHARE2-v2";
const MASTER_KEY_FILE: &str = "master.key";
const SHARES_FILE: &str = "shares.enc";
const MAX_ENROLLED: usize = 10_000;
const MAX_RECOVERY_ENROLLED: usize = 20_000;
const MAX_PENDING_SESSIONS: usize = 1_024;
const MAX_ICE_REPLAY_ENTRIES: usize = 4_096;
const SESSION_TTL_SECS: i64 = 60;
const MAX_STORE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum accepted HTTP request body size (64 KiB).
pub const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;

/// HTTP-layer response returned by `GuardianCosignerService::handle_http_request`.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub status_text: &'static str,
    pub extra_headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn json<T: Serialize>(code: u16, text: &'static str, value: &T) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status_code: code,
            status_text: text,
            extra_headers: Vec::new(),
            body,
        }
    }

    pub fn with_header(mut self, name: &'static str, value: String) -> Self {
        self.extra_headers.push((name, value));
        self
    }

    pub fn err(code: u16, text: &'static str, msg: impl Into<String>) -> Self {
        Self::json(code, text, &serde_json::json!({ "ok": false, "error": msg.into() }))
    }
}

#[derive(Debug, Error)]
pub enum GuardianError {
    #[error("storage I/O error: {0}")]
    Io(String),
    #[error("encryption error")]
    Crypto,
    #[error("bad data format: {0}")]
    Format(String),
    #[error("guardian error: {0}")]
    Rejected(String),
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredRecord {
    #[zeroize(skip)]
    npub_hex: String,
    cloud_share: KeySharePackage,
    auth_token_sha256: [u8; 32],
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct RecoveryRecord {
    #[zeroize(skip)]
    npub_hex: String,
    #[zeroize(skip)]
    guardian_index: u8,
    guardian_share: KeySharePackage,
    zk_identity_commitment: [u8; 32],
    #[zeroize(skip)]
    trusted_provider: OidcProviderConfig,
    #[zeroize(skip)]
    pinned_jwk: OidcPublicJwkRecord,
    #[serde(default)]
    #[zeroize(skip)]
    oidc_sub_commitment: Option<String>,
}

/// Enforces trust-domain separation between Share #2 (PersonalCloud) and Share #3 (CitizenGuardian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardianRole {
    PersonalCloudOnly,
    RecoveryGuardianOnly,
    CombinedDev,
}

impl GuardianRole {
    pub fn from_env() -> Self {
        match std::env::var("GUARDIAN_ROLE")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "recovery_only" | "recovery_guardian_only" => Self::RecoveryGuardianOnly,
            "combined_dev" => Self::CombinedDev,
            _ => Self::PersonalCloudOnly,
        }
    }

    pub const fn allows_cloud(self) -> bool {
        matches!(self, Self::PersonalCloudOnly | Self::CombinedDev)
    }

    pub const fn allows_recovery(self) -> bool {
        matches!(self, Self::RecoveryGuardianOnly | Self::CombinedDev)
    }
}

const MAX_CONSUMED_RECOVERY_PROOFS: usize = 16_384;
const MAX_HANDLES: usize = 50_000;
const MAX_PAIR_MAILBOXES: usize = 256;
const PAIR_TTL_SECS: i64 = 300;
const MAX_PAIR_CIPHERTEXT_BYTES: usize = 32_768;
const HANDLE_CLAIM_SKEW_SECS: i64 = 300;
const MAX_HANDLE_CLAIMS_PER_MIN: u32 = 30;
const MAX_PAIR_CREATES_PER_MIN: u32 = 60;
const RESERVED_HANDLES: &[&str] = &[
    "admin", "administrator", "root", "system", "support", "security", "billing",
    "official", "mod", "moderator", "owner", "operator", "sira", "sion", "siranetwork",
    "sionhub", "staff", "help", "mayor", "police", "collector", "commissioner", "govt",
    "government", "nic", "india", "guardian", "relay", "noreply", "postmaster", "webmaster",
    "contact", "info", "api", "www",
];

#[derive(Clone, Serialize, Deserialize)]
struct HandleRecord {
    handle: String,
    npub_hex: String,
    claimed_at_utc: i64,
}

struct PairMailbox {
    ciphertext_b64: String,
    claim_token_sha256: [u8; 32],
    expires_at_utc: i64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct PersistedStateV2 {
    enrolled: BTreeMap<String, StoredRecord>,
    #[serde(default)]
    recovery: BTreeMap<String, RecoveryRecord>,
    #[serde(default)]
    revoked_npubs: BTreeSet<String>,
    #[serde(default)]
    consumed_recovery_proofs: BTreeMap<String, i64>,
    #[serde(default)]
    handles: BTreeMap<String, HandleRecord>,
    #[serde(default)]
    npub_to_handle: BTreeMap<String, String>,
    #[serde(default)]
    zklogin_used_nonces: BTreeMap<String, i64>,
    #[serde(default)]
    suspended_npubs: BTreeSet<String>,
    #[serde(default)]
    extra_reserved_handles: BTreeSet<String>,
    #[serde(default)]
    released_reserved_handles: BTreeSet<String>,
    #[serde(default)]
    google_sub_commitments: BTreeMap<String, i64>,
    #[serde(default)]
    passkeys: BTreeMap<String, passkey::StoredPasskeyRecord>,
    #[serde(default)]
    consumed_signup_tokens: BTreeMap<String, i64>,
}

#[derive(Serialize, Deserialize)]
struct SealedEnvelope {
    nonce: [u8; 12],
    ct: Vec<u8>,
}

struct PendingSession {
    npub_hex: String,
    guardian_index: Option<u8>,
    nonce_pair: SigningNoncePair,
    expires_at_utc: i64,
}

#[derive(Deserialize)]
struct EnrollReq {
    npub_hex: String,
    cloud_share: KeySharePackage,
    auth_token_sha256: String,
    enroll_sig_hex: String,
}

#[derive(Deserialize)]
struct AuthReq {
    npub_hex: String,
    auth_token: String,
}

#[derive(Deserialize)]
struct Round2Req {
    npub_hex: String,
    auth_token: String,
    session_id: String,
    signing_package: SigningPackage,
}

#[derive(Deserialize)]
struct RefreshReq {
    npub_hex: String,
    auth_token: String,
    delta_scalar_hex: String,
    expected_new_verifying_share_sec1_hex: String,
}

#[derive(Deserialize)]
struct RecoveryEnrollReq {
    npub_hex: String,
    guardian_share: KeySharePackage,
    zk_identity_commitment_hex: String,
    trusted_provider: OidcProviderConfig,
    pinned_jwk: OidcPublicJwkRecord,
    enroll_sig_hex: String,
    #[serde(default)]
    oidc_id_token: Option<String>,
    #[serde(default)]
    oidc_nonce: Option<String>,
}

#[derive(Deserialize)]
struct RecoverySignReq {
    step: String,
    npub_hex: String,
    guardian_index: u8,
    zk_login_proof: ZkLoginStatementProof,
    expected_ephemeral_pubkey_hex: String,
    ephemeral_sig_hex: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    signing_package: Option<SigningPackage>,
    #[serde(default)]
    oidc_id_token: Option<String>,
}

#[derive(Serialize)]
struct Round1Resp {
    ok: bool,
    session_id: String,
    commitment: NonceCommitment,
}

#[derive(Serialize)]
struct Round2Resp {
    ok: bool,
    partial_signature: PartialSignatureShare,
}

/// Optional TURN relay credential settings (`COTURN_SECRET` + `COTURN_URLS`).
#[derive(Clone, Default)]
pub struct TurnConfig {
    pub secret: Option<String>,
    pub urls: Vec<String>,
}

impl fmt::Debug for TurnConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnConfig")
            .field("secret_configured", &self.secret.is_some())
            .field("urls", &self.urls)
            .finish()
    }
}

impl TurnConfig {
    pub fn from_env() -> Self {
        let secret = std::env::var("COTURN_SECRET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let urls = std::env::var("COTURN_URLS")
            .unwrap_or_default()
            .split(',')
            .map(|u| u.trim().to_string())
            .filter(|u| {
                !u.is_empty()
                    && !u.bytes().any(|b| b <= 0x20 || b == 0x7F)
                    && (u.starts_with("turn:")
                        || u.starts_with("turns:")
                        || u.starts_with("stun:")
                        || u.starts_with("stuns:"))
            })
            .collect();
        Self { secret, urls }
    }

    pub fn is_configured(&self) -> bool {
        self.secret.is_some() && !self.urls.is_empty()
    }
}

/// Stateful Guardian Co-Signer holding encrypted Share #2 + recovery records and RAM-only single-use nonces.
pub struct GuardianCosignerService {
    data_dir: Option<PathBuf>,
    master_key: [u8; 32],
    state: PersistedStateV2,
    pending: BTreeMap<String, PendingSession>,
    ice_replay_cache: BTreeMap<String, i64>,
    turn_config: TurnConfig,
    role: GuardianRole,
    pair_mailboxes: BTreeMap<String, PairMailbox>,
    handle_claim_window: (i64, u32),
    pair_create_window: (i64, u32),
    oidc_google_client_id: Option<String>,
    oidc_google_issuer: String,
    oidc_pinned_jwks: Vec<OidcPublicJwkRecord>,
    oidc_google_jwks: Vec<oidc_google::GoogleRsaJwk>,
    oidc_jwks_has_static_override: bool,
    oidc_jwks_fetched_at: i64,
    oidc_jwks_last_attempt_at: i64,
    oidc_pending_nonces: BTreeMap<String, i64>,
    admin_token: Option<String>,
    otp_store: smtp_otp::EmailOtpStore,
    smtp_config: smtp_otp::SmtpConfig,
    altcha_store: altcha::AltchaStore,
    passkey_config: passkey::PasskeyConfig,
    pending_passkey_regs: BTreeMap<String, passkey::PendingPasskeyReg>,
    pending_passkey_auths: BTreeMap<String, passkey::PendingPasskeyAuth>,
    passkey_login_buckets: BTreeMap<String, (i64, u32)>,
}

impl fmt::Debug for GuardianCosignerService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardianCosignerService")
            .field("enrolled_count", &self.state.enrolled.len())
            .field("recovery_count", &self.state.recovery.len())
            .field("revoked_count", &self.state.revoked_npubs.len())
            .field("pending_sessions", &self.pending.len())
            .field("role", &self.role)
            .field("turn_configured", &self.turn_config.is_configured())
            .field("master_key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for GuardianCosignerService {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl GuardianCosignerService {
    /// Creates an ephemeral in-memory instance (used for `--self-check` and tests).
    pub fn new_in_memory() -> Result<Self, GuardianError> {
        let mut master_key = [0_u8; 32];
        getrandom::fill(&mut master_key).map_err(|_| GuardianError::Crypto)?;
        Ok(Self {
            data_dir: None,
            master_key,
            state: PersistedStateV2::default(),
            pending: BTreeMap::new(),
            ice_replay_cache: BTreeMap::new(),
            turn_config: TurnConfig::default(),
            role: GuardianRole::CombinedDev,
            pair_mailboxes: BTreeMap::new(),
            handle_claim_window: (0, 0),
            pair_create_window: (0, 0),
            oidc_google_client_id: std::env::var("SION_OIDC_GOOGLE_CLIENT_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            oidc_google_issuer: std::env::var("SION_OIDC_GOOGLE_ISSUER")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "https://accounts.google.com".to_string()),
            oidc_pinned_jwks: Self::load_oidc_pinned_jwks_from_env(),
            oidc_google_jwks: Self::load_oidc_google_jwks_from_env(),
            oidc_jwks_has_static_override: std::env::var("SION_OIDC_GOOGLE_JWKS_JSON")
                .ok()
                .is_some_and(|s| !s.trim().is_empty()),
            oidc_jwks_fetched_at: 0,
            oidc_jwks_last_attempt_at: 0,
            oidc_pending_nonces: BTreeMap::new(),
            admin_token: Self::load_admin_token_from_env(),
            otp_store: smtp_otp::EmailOtpStore::new(master_key).map_err(|_| GuardianError::Crypto)?,
            smtp_config: smtp_otp::SmtpConfig::from_env(),
            altcha_store: altcha::AltchaStore::new(master_key),
            passkey_config: passkey::PasskeyConfig::from_env(),
            pending_passkey_regs: BTreeMap::new(),
            pending_passkey_auths: BTreeMap::new(),
            passkey_login_buckets: BTreeMap::new(),
        })
    }

    fn load_admin_token_from_env() -> Option<String> {
        std::env::var("GUARDIAN_ADMIN_TOKEN")
            .ok()
            .or_else(|| std::env::var("SION_OWNER_TOKEN").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| s.len() >= 16)
    }

    pub fn set_admin_token(&mut self, token: Option<String>) {
        self.admin_token = token.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }

    pub fn set_role(&mut self, role: GuardianRole) {
        self.role = role;
    }

    pub fn set_turn_config(&mut self, cfg: TurnConfig) {
        self.turn_config = cfg;
    }

    /// Opens or initializes encrypted Share #2 storage in `data_dir`.
    pub fn open(data_dir: &Path) -> Result<Self, GuardianError> {
        fs::create_dir_all(data_dir).map_err(|e| GuardianError::Io(e.to_string()))?;
        let key_path = data_dir.join(MASTER_KEY_FILE);
        reject_if_symlink(&key_path)?;
        let master_key = if key_path.exists() {
            let bytes = read_bounded(&key_path, 64)?;
            if bytes.len() != 32 {
                return Err(GuardianError::Format("master.key must be 32 bytes".to_string()));
            }
            let mut k = [0_u8; 32];
            k.copy_from_slice(&bytes);
            k
        } else {
            let mut k = [0_u8; 32];
            getrandom::fill(&mut k).map_err(|_| GuardianError::Crypto)?;
            write_secret_key_file(&key_path, &k)?;
            k
        };

        let shares_path = data_dir.join(SHARES_FILE);
        reject_if_symlink(&shares_path)?;
        let (state, migrated_from_v1) = if shares_path.exists() {
            let raw = read_bounded(&shares_path, MAX_STORE_BYTES)?;
            let env: SealedEnvelope =
                serde_json::from_slice(&raw).map_err(|e| GuardianError::Format(e.to_string()))?;
            let cipher = ChaCha20Poly1305::new(&Key::from(master_key));
            if let Ok(mut pt) = cipher.decrypt(
                &Nonce::from(env.nonce),
                Payload {
                    msg: &env.ct,
                    aad: SHARE_STORE_AAD,
                },
            ) {
                let parsed: PersistedStateV2 = serde_json::from_slice(&pt).map_err(|e| {
                    pt.zeroize();
                    GuardianError::Format(e.to_string())
                })?;
                pt.zeroize();
                (parsed, false)
            } else {
                // Backward-compatible one-way migration from v1 (`BTreeMap<String, StoredRecord>`)
                let mut pt = cipher
                    .decrypt(
                        &Nonce::from(env.nonce),
                        Payload {
                            msg: &env.ct,
                            aad: LEGACY_SHARE_STORE_AAD,
                        },
                    )
                    .map_err(|_| GuardianError::Crypto)?;
                let legacy: BTreeMap<String, StoredRecord> =
                    serde_json::from_slice(&pt).map_err(|e| {
                        pt.zeroize();
                        GuardianError::Format(e.to_string())
                    })?;
                pt.zeroize();
                (
                    PersistedStateV2 {
                        enrolled: legacy,
                        recovery: BTreeMap::new(),
                        revoked_npubs: BTreeSet::new(),
                        consumed_recovery_proofs: BTreeMap::new(),
                        handles: BTreeMap::new(),
                        npub_to_handle: BTreeMap::new(),
                        zklogin_used_nonces: BTreeMap::new(),
                        suspended_npubs: BTreeSet::new(),
                        extra_reserved_handles: BTreeSet::new(),
                        released_reserved_handles: BTreeSet::new(),
                        google_sub_commitments: BTreeMap::new(),
                        passkeys: BTreeMap::new(),
                        consumed_signup_tokens: BTreeMap::new(),
                    },
                    true,
                )
            }
        } else {
            (PersistedStateV2::default(), false)
        };

        let role = GuardianRole::from_env();
        if role == GuardianRole::CombinedDev {
            eprintln!("WARN: GUARDIAN_ROLE=combined_dev shares Share #2 and Share #3 trust domains; use separate instances in production");
        }
        let svc = Self {
            data_dir: Some(data_dir.to_path_buf()),
            master_key,
            state,
            pending: BTreeMap::new(),
            ice_replay_cache: BTreeMap::new(),
            turn_config: TurnConfig::from_env(),
            role,
            pair_mailboxes: BTreeMap::new(),
            handle_claim_window: (0, 0),
            pair_create_window: (0, 0),
            oidc_google_client_id: std::env::var("SION_OIDC_GOOGLE_CLIENT_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            oidc_google_issuer: std::env::var("SION_OIDC_GOOGLE_ISSUER")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "https://accounts.google.com".to_string()),
            oidc_pinned_jwks: Self::load_oidc_pinned_jwks_from_env(),
            oidc_google_jwks: Self::load_oidc_google_jwks_from_env(),
            oidc_jwks_has_static_override: std::env::var("SION_OIDC_GOOGLE_JWKS_JSON")
                .ok()
                .is_some_and(|s| !s.trim().is_empty()),
            oidc_jwks_fetched_at: 0,
            oidc_jwks_last_attempt_at: 0,
            oidc_pending_nonces: BTreeMap::new(),
            admin_token: Self::load_admin_token_from_env(),
            otp_store: smtp_otp::EmailOtpStore::new(master_key).map_err(|_| GuardianError::Crypto)?,
            smtp_config: smtp_otp::SmtpConfig::from_env(),
            altcha_store: altcha::AltchaStore::new(master_key),
            passkey_config: passkey::PasskeyConfig::from_env(),
            pending_passkey_regs: BTreeMap::new(),
            pending_passkey_auths: BTreeMap::new(),
            passkey_login_buckets: BTreeMap::new(),
        };
        if migrated_from_v1 {
            svc.persist_state(&svc.state)?;
        }
        Ok(svc)
    }

    pub fn smtp_config(&self) -> &smtp_otp::SmtpConfig {
        &self.smtp_config
    }

    pub fn verify_altcha(&mut self, payload_b64: &str, now_utc: i64) -> Result<(), HttpResponse> {
        self.altcha_store
            .verify_and_consume(payload_b64, now_utc)
            .map_err(|(code, msg)| {
                let reason = match code {
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    503 => "Service Unavailable",
                    _ => "Error",
                };
                HttpResponse::err(code, reason, msg)
            })
    }

    fn issue_altcha_challenge(&self, now_utc: i64) -> HttpResponse {
        match self.altcha_store.create_challenge(now_utc) {
            Ok(ch) => HttpResponse::json(200, "OK", &ch),
            Err(err) => HttpResponse::err(500, "Internal Server Error", err),
        }
    }

    pub fn issue_email_otp(
        &mut self,
        email_raw: &str,
        purpose_raw: &str,
        now_utc: i64,
    ) -> Result<(String, String, smtp_otp::OtpPurpose), HttpResponse> {
        let email = smtp_otp::validate_email_strict(email_raw)
            .map_err(|e| HttpResponse::err(400, "Bad Request", e))?;
        let Some(purpose) = smtp_otp::OtpPurpose::parse(purpose_raw) else {
            return Err(HttpResponse::err(400, "Bad Request", "purpose must be 'signup' or 'admin'"));
        };
        if purpose == smtp_otp::OtpPurpose::Admin && !self.smtp_config.is_admin_email(&email) {
            return Err(HttpResponse::err(403, "Forbidden", "This email is not authorized for Admin Console access."));
        }
        if !self.smtp_config.is_configured() {
            return Err(HttpResponse::err(
                503,
                "Service Unavailable",
                "Email verification is temporarily unavailable.",
            ));
        }
        let code = self
            .otp_store
            .issue_code(&email, purpose, now_utc)
            .map_err(|(c, m)| HttpResponse::err(c, "Rejected", m))?;
        Ok((email, code, purpose))
    }

    /// Issues a fallback signup proof token ONLY for `OtpPurpose::Signup` after ALTCHA PoW passes.
    pub fn issue_signup_altcha_fallback(
        &self,
        email_raw: &str,
        now_utc: i64,
    ) -> Result<(String, String), HttpResponse> {
        let email = smtp_otp::validate_email_strict(email_raw)
            .map_err(|e| HttpResponse::err(400, "Bad Request", e))?;
        Ok(self.otp_store.issue_altcha_fallback_token(&email, now_utc))
    }

    pub fn enrolled_count(&self) -> usize {
        self.state.enrolled.len()
    }

    pub fn recovery_enrolled_count(&self) -> usize {
        self.state.recovery.len()
    }

    fn persist_state(&self, next: &PersistedStateV2) -> Result<(), GuardianError> {
        let Some(dir) = &self.data_dir else {
            return Ok(());
        };
        let mut pt = serde_json::to_vec(next).map_err(|e| GuardianError::Format(e.to_string()))?;
        let mut nonce = [0_u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| {
            pt.zeroize();
            GuardianError::Crypto
        })?;
        let cipher = ChaCha20Poly1305::new(&Key::from(self.master_key));
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &pt,
                    aad: SHARE_STORE_AAD,
                },
            )
            .map_err(|_| {
                pt.zeroize();
                GuardianError::Crypto
            })?;
        pt.zeroize();
        let env_bytes = serde_json::to_vec(&SealedEnvelope { nonce, ct })
            .map_err(|e| GuardianError::Format(e.to_string()))?;
        if env_bytes.len() > MAX_STORE_BYTES {
            return Err(GuardianError::Rejected(
                "guardian share store exceeds MAX_STORE_BYTES".to_string(),
            ));
        }
        atomic_write_file(dir, SHARES_FILE, &env_bytes)
    }

    fn prune_expired(&mut self, now_utc: i64) {
        self.pending.retain(|_, s| s.expires_at_utc > now_utc);
        self.state.consumed_recovery_proofs.retain(|_, exp| *exp >= now_utc);
        self.state.zklogin_used_nonces.retain(|_, exp| *exp >= now_utc);
        self.pair_mailboxes.retain(|_, m| m.expires_at_utc > now_utc);
        self.pending_passkey_regs.retain(|_, p| p.expires_at_utc > now_utc);
        self.pending_passkey_auths.retain(|_, p| p.expires_at_utc > now_utc);
        self.passkey_login_buckets.retain(|_, (win_start, _)| now_utc - *win_start < 60);
        self.state.consumed_signup_tokens.retain(|_, exp| *exp > now_utc);
    }

    pub fn is_public_origin(headers: &BTreeMap<String, String>) -> bool {
        headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-sion-public-origin") && v.trim() == "1")
    }

    fn load_oidc_pinned_jwks_from_env() -> Vec<OidcPublicJwkRecord> {
        std::env::var("SION_OIDC_GOOGLE_JWKS_JSON")
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<OidcPublicJwkRecord>>(&s).ok())
            .unwrap_or_default()
    }

    fn load_oidc_google_jwks_from_env() -> Vec<oidc_google::GoogleRsaJwk> {
        std::env::var("SION_OIDC_GOOGLE_JWKS_JSON")
            .ok()
            .and_then(|s| oidc_google::parse_google_jwks_json(&s).ok())
            .unwrap_or_default()
    }

    pub fn needs_google_jwks_refresh(&self, now_utc: i64, kid_hint: Option<&str>) -> bool {
        if self.oidc_google_client_id.is_none() || self.oidc_jwks_has_static_override {
            return false;
        }
        let since_attempt = now_utc.saturating_sub(self.oidc_jwks_last_attempt_at);
        if self.oidc_jwks_last_attempt_at != 0
            && since_attempt < oidc_google::GOOGLE_JWKS_REFRESH_COOLDOWN_SECS
        {
            return false;
        }
        let age = now_utc.saturating_sub(self.oidc_jwks_fetched_at);
        if self.oidc_google_jwks.is_empty() {
            return true;
        }
        if age >= oidc_google::GOOGLE_JWKS_TTL_SECS {
            return true;
        }
        if let Some(kid) = kid_hint {
            if !self.oidc_google_jwks.iter().any(|k| k.kid == kid) {
                return true;
            }
        }
        false
    }

    /// Single-flight cooldown reservation: stamps `oidc_jwks_last_attempt_at` under the write
    /// lock before spawning an outbound JWKS fetch so failures and concurrent requests obey the
    /// 60s cooldown.
    pub fn begin_google_jwks_refresh(&mut self, now_utc: i64, kid_hint: Option<&str>) -> bool {
        if !self.needs_google_jwks_refresh(now_utc, kid_hint) {
            return false;
        }
        self.oidc_jwks_last_attempt_at = now_utc;
        true
    }

    pub fn update_google_jwks(&mut self, keys: Vec<oidc_google::GoogleRsaJwk>, now_utc: i64) {
        if !keys.is_empty() {
            self.oidc_google_jwks = keys;
            self.oidc_jwks_fetched_at = now_utc;
        }
    }

    pub fn set_oidc_google_jwks(&mut self, keys: Vec<oidc_google::GoogleRsaJwk>, now_utc: i64) {
        self.oidc_google_jwks = keys;
        self.oidc_jwks_fetched_at = now_utc;
        self.oidc_jwks_has_static_override = true;
    }

    pub fn set_oidc_google_client_id(&mut self, client_id: Option<String>) {
        self.oidc_google_client_id = client_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
    }

    pub fn set_oidc_pinned_jwks(&mut self, jwks: Vec<OidcPublicJwkRecord>) {
        self.oidc_pinned_jwks = jwks;
    }

    fn authenticate<'a>(
        &'a self,
        npub_hex: &str,
        auth_token: &str,
    ) -> Result<&'a StoredRecord, HttpResponse> {
        let key = normalize_hex_32(npub_hex).map_err(|e| HttpResponse::err(400, "Bad Request", e))?;
        if auth_token.is_empty() || auth_token.len() > 256 {
            return Err(HttpResponse::err(401, "Unauthorized", "invalid auth token"));
        }
        let rec = self
            .state
            .enrolled
            .get(&key)
            .ok_or_else(|| HttpResponse::err(404, "Not Found", "unknown guardian identity"))?;
        let candidate_hash = Sha256::digest(auth_token.as_bytes());
        if !bool::from(candidate_hash.as_slice().ct_eq(&rec.auth_token_sha256)) {
            return Err(HttpResponse::err(401, "Unauthorized", "authentication failed"));
        }
        Ok(rec)
    }

    /// Dispatches one HTTP request across `/health`, `/enroll`, `/round1`, `/round2`,
    /// `/refresh`, `/recovery-enroll`, `/recovery-sign`, `/ice-config`, and `/revoke`.
    pub fn handle_http_request(
        &mut self,
        method: &str,
        raw_path: &str,
        body: &[u8],
        now_utc: i64,
    ) -> HttpResponse {
        self.handle_http_request_with_headers(method, raw_path, body, &BTreeMap::new(), now_utc)
    }

    /// Fast-path dispatcher for pure read-only GET routes so concurrent readers share an `RwLock`.
    /// Returns `None` for mutating or non-listed routes so callers fall back to a write lock.
    pub fn handle_read_only_http_request(
        &self,
        method: &str,
        raw_path: &str,
        headers: &BTreeMap<String, String>,
        now_utc: i64,
    ) -> Option<HttpResponse> {
        if method != "GET" {
            return None;
        }
        let (path_only, query_str) = match raw_path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_path, ""),
        };
        let path = path_only.strip_prefix("/api/guardian").unwrap_or(path_only);
        if path.starts_with("/api/guardian") {
            return Some(HttpResponse::err(403, "Forbidden", "invalid path"));
        }
        match path {
            "/health" | "/" => Some(HttpResponse::json(
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "enrolled": self.state.enrolled.len(),
                    "recovery_enrolled": self.state.recovery.len(),
                    "revoked": self.state.revoked_npubs.len(),
                    "handles": self.state.handles.len(),
                    "role": format!("{:?}", self.role),
                    "turn_enabled": self.turn_config.is_configured(),
                    "zklogin_google_enabled": self.oidc_google_client_id.is_some(),
                    "email_otp_enabled": self.smtp_config.is_configured(),
                    "altcha_enabled": true,
                }),
            )),
            "/auth/altcha/challenge" => Some(self.issue_altcha_challenge(now_utc)),
            "/auth/google/config" => None, // mutates RAM-only single-use nonce map
            "/auth/admin-session/check" => Some(match self.require_admin(headers) {
                Ok(()) => HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true, "admin_authenticated": true })),
                Err(resp) => resp,
            }),
            "/handles/check" => Some(self.handle_check_handle(query_str)),
            "/handles/by-pubkey" => Some(self.handle_lookup_by_pubkey(query_str)),
            "/.well-known/nostr.json" => Some(self.handle_nip05_well_known(query_str)),
            "/admin/users" => Some(self.handle_admin_list_users(headers)),
            "/admin/reserved-handles" => Some(self.handle_admin_list_reserved(headers)),
            _ => None,
        }
    }

    /// Header-aware HTTP dispatcher supporting BIP-340 PoP auth headers on `/ice-config`.
    pub fn handle_http_request_with_headers(
        &mut self,
        method: &str,
        raw_path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
        now_utc: i64,
    ) -> HttpResponse {
        if body.len() > MAX_HTTP_BODY_BYTES {
            return HttpResponse::err(413, "Payload Too Large", "request body exceeds 64 KiB cap");
        }
        let (path_only, query_str) = match raw_path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_path, ""),
        };
        let path = path_only.strip_prefix("/api/guardian").unwrap_or(path_only);
        if path.starts_with("/api/guardian") {
            return HttpResponse::err(403, "Forbidden", "invalid path");
        }
        self.prune_expired(now_utc);

        match (method, path) {
            ("GET", "/health") | ("GET", "/") => HttpResponse::json(
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "enrolled": self.state.enrolled.len(),
                    "recovery_enrolled": self.state.recovery.len(),
                    "revoked": self.state.revoked_npubs.len(),
                    "handles": self.state.handles.len(),
                    "role": format!("{:?}", self.role),
                    "turn_enabled": self.turn_config.is_configured(),
                    "zklogin_google_enabled": self.oidc_google_client_id.is_some(),
                    "email_otp_enabled": self.smtp_config.is_configured(),
                    "altcha_enabled": true,
                    "passkey_sync_enabled": true,
                    "passkeys_registered": self.state.passkeys.len(),
                }),
            ),
            ("GET", "/auth/altcha/challenge") => self.issue_altcha_challenge(now_utc),
            ("POST", "/auth/email-otp/request") => self.handle_email_otp_request(body, now_utc),
            ("POST", "/auth/email-otp/verify") => self.handle_email_otp_verify(headers, body, now_utc),
            ("POST", "/auth/passkey/register/start") => self.handle_passkey_register_start(body, now_utc),
            ("POST", "/auth/passkey/register/finish") => self.handle_passkey_register_finish(body, now_utc),
            ("POST", "/auth/passkey/login/start") => self.handle_passkey_login_start(headers, now_utc),
            ("POST", "/auth/passkey/login/finish") => self.handle_passkey_login_finish(body, now_utc),
            ("GET", "/auth/admin-session/check") => match self.require_admin(headers) {
                Ok(()) => HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true, "admin_authenticated": true })),
                Err(resp) => resp,
            },
            ("POST", "/auth/admin-session/logout") => HttpResponse::json(
                200,
                "OK",
                &serde_json::json!({ "ok": true }),
            )
            .with_header(
                "Set-Cookie",
                "sion_admin_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0".to_string(),
            ),
            ("GET", "/ice-config") | ("POST", "/ice-config") => {
                self.handle_ice_config(headers, now_utc)
            }
            ("GET", "/handles/check") => self.handle_check_handle(query_str),
            ("GET", "/handles/by-pubkey") => self.handle_lookup_by_pubkey(query_str),
            ("POST", "/handles/claim") => self.handle_claim_handle(body, now_utc),
            ("GET", "/.well-known/nostr.json") => self.handle_nip05_well_known(query_str),
            ("POST", "/pair/create") => self.handle_pair_create(body, now_utc),
            ("POST", "/pair/claim") => self.handle_pair_claim(body, now_utc),
            ("GET", "/auth/google/config") => self.handle_google_auth_config(now_utc),
            ("POST", "/zklogin/verify") => self.handle_zklogin_verify(body, now_utc),
            ("POST", "/enroll") => self.handle_enroll(body),
            ("POST", "/round1") => self.handle_round1(body, now_utc),
            ("POST", "/round2") => self.handle_round2(body),
            ("POST", "/refresh") => self.handle_refresh(body),
            ("POST", "/recovery-enroll") => self.handle_recovery_enroll(body, now_utc),
            ("POST", "/recovery-sign") => self.handle_recovery_sign(body, now_utc),
            ("POST", "/revoke") => self.handle_revoke(body),
            ("GET", "/admin/users") => self.handle_admin_list_users(headers),
            ("POST", "/admin/users/suspend") => self.handle_admin_suspend_user(headers, body),
            ("POST", "/admin/users/delete") => self.handle_admin_delete_user(headers, body),
            ("POST", "/admin/handles/reassign") => self.handle_admin_reassign_handle(headers, body, now_utc),
            ("GET", "/admin/reserved-handles") => self.handle_admin_list_reserved(headers),
            ("POST", "/admin/reserved-handles") => self.handle_admin_update_reserved(headers, body),
            _ => HttpResponse::err(404, "Not Found", "unknown guardian endpoint"),
        }
    }

    fn handle_enroll(&mut self, body: &[u8]) -> HttpResponse {
        if !self.role.allows_cloud() {
            return HttpResponse::err(403, "Forbidden", "cloud Share #2 disabled on this guardian role");
        }
        let req: EnrollReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        if req.cloud_share.participant != ParticipantId::PersonalCloud {
            return HttpResponse::err(400, "Bad Request", "cloud_share must be PersonalCloud (Share #2)");
        }
        let Some(cur_sc) = scalar_nonzero_from_bytes32(&req.cloud_share.secret_share_bytes) else {
            return HttpResponse::err(400, "Bad Request", "invalid cloud_share scalar");
        };
        let _ = cur_sc;

        let npub_key = match normalize_hex_32(&req.npub_hex) {
            Ok(k) => k,
            Err(e) => return HttpResponse::err(400, "Bad Request", e),
        };
        let share_npub = hex::encode(req.cloud_share.group_xonly_pubkey);
        if share_npub != npub_key {
            return HttpResponse::err(400, "Bad Request", "cloud_share group key mismatch");
        }
        let hash_bytes = match hex::decode(req.auth_token_sha256.trim()) {
            Ok(b) if b.len() == 32 => b,
            _ => return HttpResponse::err(400, "Bad Request", "auth_token_sha256 must be 32-byte hex"),
        };
        let norm_auth_hash = hex::encode(&hash_bytes);
        let enroll_msg = enroll_pop_digest(&npub_key, &norm_auth_hash);
        if !verify_sig_hex(&req.cloud_share.group_xonly_pubkey, &enroll_msg, &req.enroll_sig_hex) {
            return HttpResponse::err(
                401,
                "Unauthorized",
                "invalid BIP-340 proof-of-possession signature for /enroll",
            );
        }
        if self.state.revoked_npubs.contains(&npub_key) {
            return HttpResponse::err(403, "Forbidden", "identity has been permanently revoked");
        }
        if self.state.enrolled.contains_key(&npub_key) {
            return HttpResponse::err(409, "Conflict", "identity already enrolled");
        }
        if self.state.enrolled.len() >= MAX_ENROLLED {
            return HttpResponse::err(503, "Service Unavailable", "enrollment capacity reached");
        }
        let mut auth_token_sha256 = [0_u8; 32];
        auth_token_sha256.copy_from_slice(&hash_bytes);

        let mut next = self.state.clone();
        next.enrolled.insert(
            npub_key.clone(),
            StoredRecord {
                npub_hex: npub_key,
                cloud_share: req.cloud_share,
                auth_token_sha256,
            },
        );
        if let Err(e) = self.persist_state(&next) {
            return HttpResponse::err(500, "Internal Server Error", e.to_string());
        }
        self.state = next;
        HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true, "enrolled": true }))
    }

    fn handle_round1(&mut self, body: &[u8], now_utc: i64) -> HttpResponse {
        if !self.role.allows_cloud() {
            return HttpResponse::err(403, "Forbidden", "cloud Share #2 disabled on this guardian role");
        }
        let req: AuthReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        if self.pending.len() >= MAX_PENDING_SESSIONS {
            return HttpResponse::err(503, "Service Unavailable", "too many pending signing sessions");
        }
        let rec = match self.authenticate(&req.npub_hex, &req.auth_token) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        if self.state.suspended_npubs.contains(&rec.npub_hex) {
            return HttpResponse::err(403, "Forbidden", "account is temporarily suspended by operator");
        }
        let npub_key = rec.npub_hex.clone();
        let share = rec.cloud_share.clone();

        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let (nonce_pair, commitment) = match frost_round1_commit(&mut rng, &share) {
            Ok(pair) => pair,
            Err(e) => return HttpResponse::err(500, "Internal Server Error", e.to_string()),
        };
        let mut sid_bytes = [0_u8; 16];
        if getrandom::fill(&mut sid_bytes).is_err() {
            return HttpResponse::err(500, "Internal Server Error", "CSPRNG error");
        }
        let session_id = hex::encode(sid_bytes);
        self.pending.insert(
            session_id.clone(),
            PendingSession {
                npub_hex: npub_key,
                guardian_index: None,
                nonce_pair,
                expires_at_utc: now_utc + SESSION_TTL_SECS,
            },
        );
        HttpResponse::json(
            200,
            "OK",
            &Round1Resp {
                ok: true,
                session_id,
                commitment,
            },
        )
    }

    fn handle_round2(&mut self, body: &[u8]) -> HttpResponse {
        if !self.role.allows_cloud() {
            return HttpResponse::err(403, "Forbidden", "cloud Share #2 disabled on this guardian role");
        }
        let req: Round2Req = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        let rec = match self.authenticate(&req.npub_hex, &req.auth_token) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        if self.state.suspended_npubs.contains(&rec.npub_hex) {
            return HttpResponse::err(403, "Forbidden", "account is temporarily suspended by operator");
        }
        let npub_key = rec.npub_hex.clone();
        let share = rec.cloud_share.clone();

        let Some(sess) = self.pending.remove(&req.session_id) else {
            return HttpResponse::err(400, "Bad Request", "unknown or expired signing session");
        };
        if sess.npub_hex != npub_key || sess.guardian_index.is_some() {
            return HttpResponse::err(401, "Unauthorized", "session does not belong to identity");
        }
        let partial = match frost_round2_sign(&share, sess.nonce_pair, &req.signing_package) {
            Ok(p) => p,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        HttpResponse::json(
            200,
            "OK",
            &Round2Resp {
                ok: true,
                partial_signature: partial,
            },
        )
    }

    /// Coordinated proactive refresh: verifies `delta != 0`, `next != 0`, AND that
    /// `G * next` matches the caller-attested `expected_new_verifying_share_sec1_hex`.
    fn handle_refresh(&mut self, body: &[u8]) -> HttpResponse {
        if !self.role.allows_cloud() {
            return HttpResponse::err(403, "Forbidden", "cloud Share #2 disabled on this guardian role");
        }
        let req: RefreshReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        let key = match self.authenticate(&req.npub_hex, &req.auth_token) {
            Ok(r) => r.npub_hex.clone(),
            Err(resp) => return resp,
        };
        if self.state.suspended_npubs.contains(&key) {
            return HttpResponse::err(403, "Forbidden", "account is temporarily suspended by operator");
        }
        let delta_bytes = match hex::decode(req.delta_scalar_hex.trim()) {
            Ok(b) if b.len() == 32 => b,
            _ => return HttpResponse::err(400, "Bad Request", "delta_scalar_hex must be 32-byte hex"),
        };
        let mut arr = [0_u8; 32];
        arr.copy_from_slice(&delta_bytes);
        let Some(delta_scalar) = scalar_nonzero_from_bytes32(&arr) else {
            return HttpResponse::err(400, "Bad Request", "delta scalar must be canonical and non-zero");
        };
        let expected_sec1 = match hex::decode(req.expected_new_verifying_share_sec1_hex.trim()) {
            Ok(b) if b.len() == 33 => b,
            _ => {
                return HttpResponse::err(
                    400,
                    "Bad Request",
                    "expected_new_verifying_share_sec1_hex must be 33-byte SEC1 hex",
                )
            }
        };

        let mut next = self.state.clone();
        let Some(rec) = next.enrolled.get_mut(&key) else {
            return HttpResponse::err(404, "Not Found", "unknown guardian identity");
        };
        let Some(cur_scalar) = scalar_nonzero_from_bytes32(&rec.cloud_share.secret_share_bytes) else {
            return HttpResponse::err(500, "Internal Server Error", "stored share corrupted");
        };
        let next_scalar = cur_scalar + delta_scalar;
        if next_scalar == Scalar::ZERO {
            return HttpResponse::err(400, "Bad Request", "refreshed share cannot be zero");
        }
        let actual_sec1 = (ProjectivePoint::GENERATOR * next_scalar)
            .to_affine()
            .to_sec1_point(true);
        if !bool::from(actual_sec1.as_bytes().ct_eq(expected_sec1.as_slice())) {
            return HttpResponse::err(
                400,
                "Bad Request",
                "expected_new_verifying_share_sec1_hex mismatch",
            );
        }
        let mut next_bytes = [0_u8; 32];
        next_bytes.copy_from_slice(next_scalar.to_repr().as_slice());
        rec.cloud_share.secret_share_bytes = next_bytes;

        if let Err(e) = self.persist_state(&next) {
            return HttpResponse::err(500, "Internal Server Error", e.to_string());
        }
        self.state = next;
        self.pending.retain(|_, s| s.npub_hex != key || s.guardian_index.is_some());
        HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true, "refreshed": true }))
    }

    fn handle_recovery_enroll(&mut self, body: &[u8], now_utc: i64) -> HttpResponse {
        if !self.role.allows_recovery() {
            return HttpResponse::err(403, "Forbidden", "recovery Share #3 disabled on this guardian role");
        }
        let req: RecoveryEnrollReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        let ParticipantId::CitizenGuardian(g_idx) = req.guardian_share.participant else {
            return HttpResponse::err(
                400,
                "Bad Request",
                "guardian_share must be CitizenGuardian(1..=5)",
            );
        };
        if !(1..=5).contains(&g_idx) {
            return HttpResponse::err(400, "Bad Request", "guardian index must be in 1..=5");
        }
        if scalar_nonzero_from_bytes32(&req.guardian_share.secret_share_bytes).is_none() {
            return HttpResponse::err(400, "Bad Request", "invalid guardian share scalar");
        }
        let npub_key = match normalize_hex_32(&req.npub_hex) {
            Ok(k) => k,
            Err(e) => return HttpResponse::err(400, "Bad Request", e),
        };
        if hex::encode(req.guardian_share.group_xonly_pubkey) != npub_key {
            return HttpResponse::err(400, "Bad Request", "guardian_share group key mismatch");
        }
        let id_bytes = match hex::decode(req.zk_identity_commitment_hex.trim()) {
            Ok(b) if b.len() == 32 => b,
            _ => {
                return HttpResponse::err(
                    400,
                    "Bad Request",
                    "zk_identity_commitment_hex must be 32-byte hex",
                )
            }
        };
        let norm_id_hex = hex::encode(&id_bytes);
        let msg = recovery_enroll_pop_digest(
            &npub_key,
            &req.guardian_share.participant.canonical_label(),
            &norm_id_hex,
        );
        if !verify_sig_hex(&req.guardian_share.group_xonly_pubkey, &msg, &req.enroll_sig_hex) {
            return HttpResponse::err(
                401,
                "Unauthorized",
                "invalid BIP-340 proof-of-possession signature for /recovery-enroll",
            );
        }
        if self.state.revoked_npubs.contains(&npub_key) {
            return HttpResponse::err(403, "Forbidden", "identity has been permanently revoked");
        }
        if self.state.suspended_npubs.contains(&npub_key) {
            return HttpResponse::err(403, "Forbidden", "account is temporarily suspended by operator");
        }
        let issuer = req.trusted_provider.issuer.trim();
        let issuer_ok = !issuer.bytes().any(|b| b <= 0x20 || b == 0x7f)
            && url::Url::parse(issuer).ok().is_some_and(|u| {
                u.scheme() == "https"
                    && u.username().is_empty()
                    && u.password().is_none()
                    && match u.host() {
                        Some(url::Host::Domain(d)) => {
                            let dl = d.to_ascii_lowercase();
                            !dl.is_empty() && dl != "localhost" && !dl.ends_with(".local")
                        }
                        _ => false,
                    }
            });
        if !issuer_ok {
            return HttpResponse::err(
                400,
                "Bad Request",
                "trusted_provider.issuer must be a public https:// origin",
            );
        }
        if let Some(client_id) = self.oidc_google_client_id.as_deref() {
            if req.trusted_provider.issuer != self.oidc_google_issuer
                || req.trusted_provider.client_audience != client_id
            {
                return HttpResponse::err(
                    400,
                    "Bad Request",
                    "trusted_provider must match configured server OIDC issuer and audience",
                );
            }
            if self.oidc_google_jwks.is_empty() {
                return HttpResponse::err(
                    503,
                    "Service Unavailable",
                    "Google signing keys unavailable — retry shortly",
                );
            }
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
            let jwk_match = self.oidc_google_jwks.iter().find(|k| k.kid == req.pinned_jwk.kid);
            let Some(verified_jwk) = jwk_match else {
                return HttpResponse::err(
                    401,
                    "Unauthorized",
                    "pinned_jwk kid is not present in verified Google JWKS",
                );
            };
            let Ok(n_bytes) = URL_SAFE_NO_PAD.decode(verified_jwk.n.trim()) else {
                return HttpResponse::err(500, "Internal Server Error", "corrupt server JWKS modulus");
            };
            let expected_mod_sha: [u8; 32] = Sha256::digest(&n_bytes).into();
            if expected_mod_sha != req.pinned_jwk.jwk_modulus_sha256 {
                return HttpResponse::err(
                    401,
                    "Unauthorized",
                    "pinned_jwk modulus hash does not match verified Google JWKS",
                );
            }
            let Some(id_token) = req.oidc_id_token.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                return HttpResponse::err(
                    401,
                    "Unauthorized",
                    "oidc_id_token is required for /recovery-enroll when OIDC is configured",
                );
            };
            let Some(oidc_nonce) = req.oidc_nonce.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                return HttpResponse::err(
                    401,
                    "Unauthorized",
                    "oidc_nonce is required for /recovery-enroll when OIDC is configured",
                );
            };
            let claims = match oidc_google::verify_google_rs256_id_token(
                id_token,
                client_id,
                &self.oidc_google_issuer,
                oidc_nonce,
                &self.oidc_google_jwks,
                now_utc,
            ) {
                Ok(c) => c,
                Err((code, msg)) => {
                    let reason = if code == 503 { "Service Unavailable" } else { "Unauthorized" };
                    return HttpResponse::err(code, reason, msg);
                }
            };
            let mut sub_h = Sha256::new();
            sub_h.update(self.master_key);
            sub_h.update(b"SION-OIDC-SUB-V1|");
            sub_h.update(claims.iss.as_bytes());
            sub_h.update(b"|");
            sub_h.update(claims.sub.as_bytes());
            let sub_commit_hex = hex::encode(sub_h.finalize());
            let slot_key = format!("{npub_key}:{g_idx}");
            if self.state.recovery.contains_key(&slot_key) {
                return HttpResponse::err(409, "Conflict", "guardian recovery slot already enrolled");
            }
            if self.state.recovery.len() >= MAX_RECOVERY_ENROLLED {
                return HttpResponse::err(503, "Service Unavailable", "recovery enrollment capacity reached");
            }
            let mut zk_identity_commitment = [0_u8; 32];
            zk_identity_commitment.copy_from_slice(&id_bytes);
            let mut next = self.state.clone();
            next.recovery.insert(
                slot_key,
                RecoveryRecord {
                    npub_hex: npub_key,
                    guardian_index: g_idx,
                    guardian_share: req.guardian_share,
                    zk_identity_commitment,
                    trusted_provider: req.trusted_provider,
                    pinned_jwk: req.pinned_jwk,
                    oidc_sub_commitment: Some(sub_commit_hex),
                },
            );
            if let Err(e) = self.persist_state(&next) {
                return HttpResponse::err(500, "Internal Server Error", e.to_string());
            }
            self.state = next;
            return HttpResponse::json(
                200,
                "OK",
                &serde_json::json!({ "ok": true, "recovery_enrolled": true, "guardian_index": g_idx, "oidc_bound": true }),
            );
        }
        let slot_key = format!("{npub_key}:{g_idx}");
        if self.state.recovery.contains_key(&slot_key) {
            return HttpResponse::err(409, "Conflict", "guardian recovery slot already enrolled");
        }
        if self.state.recovery.len() >= MAX_RECOVERY_ENROLLED {
            return HttpResponse::err(503, "Service Unavailable", "recovery enrollment capacity reached");
        }
        let mut zk_identity_commitment = [0_u8; 32];
        zk_identity_commitment.copy_from_slice(&id_bytes);

        let mut next = self.state.clone();
        next.recovery.insert(
            slot_key,
            RecoveryRecord {
                npub_hex: npub_key,
                guardian_index: g_idx,
                guardian_share: req.guardian_share,
                zk_identity_commitment,
                trusted_provider: req.trusted_provider,
                pinned_jwk: req.pinned_jwk,
                oidc_sub_commitment: None,
            },
        );
        if let Err(e) = self.persist_state(&next) {
            return HttpResponse::err(500, "Internal Server Error", e.to_string());
        }
        self.state = next;
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({ "ok": true, "recovery_enrolled": true, "guardian_index": g_idx }),
        )
    }

    fn handle_recovery_sign(&mut self, body: &[u8], now_utc: i64) -> HttpResponse {
        if !self.role.allows_recovery() {
            return HttpResponse::err(403, "Forbidden", "recovery Share #3 disabled on this guardian role");
        }
        let req: RecoverySignReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        let npub_key = match normalize_hex_32(&req.npub_hex) {
            Ok(k) => k,
            Err(e) => return HttpResponse::err(400, "Bad Request", e),
        };
        if self.state.revoked_npubs.contains(&npub_key) {
            return HttpResponse::err(403, "Forbidden", "identity has been permanently revoked");
        }
        if self.state.suspended_npubs.contains(&npub_key) {
            return HttpResponse::err(403, "Forbidden", "account is temporarily suspended by operator");
        }
        let eph_bytes = match hex::decode(req.expected_ephemeral_pubkey_hex.trim()) {
            Ok(b) if b.len() == 32 => b,
            _ => {
                return HttpResponse::err(
                    400,
                    "Bad Request",
                    "expected_ephemeral_pubkey_hex must be 32-byte hex",
                )
            }
        };
        let mut eph_arr = [0_u8; 32];
        eph_arr.copy_from_slice(&eph_bytes);

        let slot_key = format!("{npub_key}:{}", req.guardian_index);
        let Some(rec) = self.state.recovery.get(&slot_key).cloned() else {
            return HttpResponse::err(404, "Not Found", "unknown recovery guardian slot");
        };

        let mut providers = HashMap::new();
        providers.insert(
            rec.trusted_provider.issuer.clone(),
            rec.trusted_provider.clone(),
        );
        if let Some(client_id) = self.oidc_google_client_id.as_deref() {
            let Some(id_token) = req.oidc_id_token.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                return HttpResponse::err(
                    401,
                    "Unauthorized",
                    "oidc_id_token is required for /recovery-sign when OIDC is configured",
                );
            };
            if self.oidc_google_jwks.is_empty() {
                return HttpResponse::err(
                    503,
                    "Service Unavailable",
                    "Google signing keys unavailable — retry shortly",
                );
            }
            let expected_nonce = hex::encode(req.zk_login_proof.public_inputs.expected_oidc_nonce_hash);
            let claims = match oidc_google::verify_google_rs256_id_token(
                id_token,
                client_id,
                &self.oidc_google_issuer,
                &expected_nonce,
                &self.oidc_google_jwks,
                now_utc,
            ) {
                Ok(c) => c,
                Err((code, msg)) => {
                    let reason = if code == 503 { "Service Unavailable" } else { "Unauthorized" };
                    return HttpResponse::err(code, reason, msg);
                }
            };
            let mut sub_h = Sha256::new();
            sub_h.update(self.master_key);
            sub_h.update(b"SION-OIDC-SUB-V1|");
            sub_h.update(claims.iss.as_bytes());
            sub_h.update(b"|");
            sub_h.update(claims.sub.as_bytes());
            let sub_commitment_hex = hex::encode(sub_h.finalize());
            let Some(expected_sub) = rec.oidc_sub_commitment.as_deref() else {
                return HttpResponse::err(
                    403,
                    "Forbidden",
                    "recovery slot lacks bound OIDC subject commitment",
                );
            };
            if expected_sub.as_bytes().ct_eq(sub_commitment_hex.as_bytes()).unwrap_u8() != 1 {
                return HttpResponse::err(
                    403,
                    "Forbidden",
                    "OIDC subject does not match enrolled recovery identity",
                );
            }
        }
        if let Err(e) = verify_zklogin_proof(
            &req.zk_login_proof,
            &rec.zk_identity_commitment,
            &eph_arr,
            &providers,
            std::slice::from_ref(&rec.pinned_jwk),
            now_utc,
        ) {
            return HttpResponse::err(401, "Unauthorized", format!("zkLogin rejected: {e}"));
        }

        let pkg_sha: Option<[u8; 32]> = match req.signing_package.as_ref() {
            Some(pkg) => {
                let bytes = match serde_json::to_vec(pkg) {
                    Ok(b) => b,
                    Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
                };
                Some(Sha256::digest(&bytes).into())
            }
            None => None,
        };
        // Bind caller to possession of the ephemeral recovery session key (AND exact signing_package on round2!)
        let pop_msg = recovery_sign_pop_digest(
            &npub_key,
            req.guardian_index,
            req.step.as_str(),
            req.session_id.as_deref(),
            &req.zk_login_proof.public_inputs.expected_oidc_nonce_hash,
            pkg_sha.as_ref(),
        );
        if !verify_sig_hex(&eph_arr, &pop_msg, &req.ephemeral_sig_hex) {
            return HttpResponse::err(
                401,
                "Unauthorized",
                "invalid BIP-340 ephemeral session signature for /recovery-sign",
            );
        }

        let replay_key: String = {
            let mut h = Sha256::new();
            h.update(b"SION-REC-REPLAY-V1|");
            h.update(slot_key.as_bytes());
            h.update(b"|");
            h.update(req.zk_login_proof.public_inputs.expected_oidc_nonce_hash);
            h.update(b"|");
            h.update(req.step.as_bytes());
            hex::encode(h.finalize())
        };
        if self.state.consumed_recovery_proofs.contains_key(&replay_key) {
            return HttpResponse::err(409, "Conflict", "replayed zkLogin proof for /recovery-sign");
        }
        if self.state.consumed_recovery_proofs.len() >= MAX_CONSUMED_RECOVERY_PROOFS {
            return HttpResponse::err(429, "Too Many Requests", "recovery replay cache full");
        }

        match req.step.as_str() {
            "round1" => {
                if self.pending.len() >= MAX_PENDING_SESSIONS {
                    return HttpResponse::err(503, "Service Unavailable", "too many pending sessions");
                }
                let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
                let (nonce_pair, commitment) = match frost_round1_commit(&mut rng, &rec.guardian_share) {
                    Ok(pair) => pair,
                    Err(e) => return HttpResponse::err(500, "Internal Server Error", e.to_string()),
                };
                let mut sid_bytes = [0_u8; 16];
                if getrandom::fill(&mut sid_bytes).is_err() {
                    return HttpResponse::err(500, "Internal Server Error", "CSPRNG error");
                }
                let session_id = hex::encode(sid_bytes);
                let mut next = self.state.clone();
                next.consumed_recovery_proofs
                    .insert(replay_key, req.zk_login_proof.public_inputs.max_epoch_utc);
                if let Err(e) = self.persist_state(&next) {
                    return HttpResponse::err(500, "Internal Server Error", e.to_string());
                }
                self.state = next;
                self.pending.insert(
                    session_id.clone(),
                    PendingSession {
                        npub_hex: npub_key,
                        guardian_index: Some(req.guardian_index),
                        nonce_pair,
                        expires_at_utc: now_utc + SESSION_TTL_SECS,
                    },
                );
                HttpResponse::json(
                    200,
                    "OK",
                    &Round1Resp {
                        ok: true,
                        session_id,
                        commitment,
                    },
                )
            }
            "round2" => {
                let (Some(sid), Some(pkg)) = (req.session_id, req.signing_package) else {
                    return HttpResponse::err(
                        400,
                        "Bad Request",
                        "recovery round2 requires session_id and signing_package",
                    );
                };
                // Enforce exact hierarchical 4-party quorum (3 distinct CitizenGuardians + 1 top-level)
                if pkg.commitments.len() != 4 {
                    return HttpResponse::err(
                        400,
                        "Bad Request",
                        "recovery signing_package requires 3 CitizenGuardians + 1 top-level share",
                    );
                }
                let mut g_set = BTreeSet::new();
                let mut top_count = 0_usize;
                for pid in pkg.commitments.keys() {
                    match pid {
                        ParticipantId::CitizenGuardian(u) if (1..=5).contains(u) => {
                            g_set.insert(*u);
                        }
                        ParticipantId::DeviceEnclave | ParticipantId::PersonalCloud => {
                            top_count += 1;
                        }
                        _ => return HttpResponse::err(400, "Bad Request", "invalid participant"),
                    }
                }
                if g_set.len() != 3 || top_count != 1 {
                    return HttpResponse::err(
                        400,
                        "Bad Request",
                        "recovery quorum must be exactly 3 distinct guardians + 1 top-level share",
                    );
                }

                // Verify session ownership BEFORE removing so an attacker cannot burn a victim's session
                let Some(sess_ref) = self.pending.get(&sid) else {
                    return HttpResponse::err(400, "Bad Request", "unknown or expired recovery session");
                };
                if sess_ref.npub_hex != npub_key || sess_ref.guardian_index != Some(req.guardian_index) {
                    return HttpResponse::err(401, "Unauthorized", "recovery session mismatch");
                }
                let mut next = self.state.clone();
                next.consumed_recovery_proofs
                    .insert(replay_key, req.zk_login_proof.public_inputs.max_epoch_utc);
                if let Err(e) = self.persist_state(&next) {
                    return HttpResponse::err(500, "Internal Server Error", e.to_string());
                }
                self.state = next;
                let Some(sess) = self.pending.remove(&sid) else {
                    return HttpResponse::err(400, "Bad Request", "unknown or expired recovery session");
                };
                let partial = match frost_round2_sign(&rec.guardian_share, sess.nonce_pair, &pkg) {
                    Ok(p) => p,
                    Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
                };
                HttpResponse::json(
                    200,
                    "OK",
                    &Round2Resp {
                        ok: true,
                        partial_signature: partial,
                    },
                )
            }
            _ => HttpResponse::err(400, "Bad Request", "step must be 'round1' or 'round2'"),
        }
    }

    fn handle_ice_config(
        &mut self,
        headers: &BTreeMap<String, String>,
        now_utc: i64,
    ) -> HttpResponse {
        let (Some(secret), false) = (
            self.turn_config.secret.clone(),
            self.turn_config.urls.is_empty(),
        ) else {
            return HttpResponse::json(
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "mode": "lan_only",
                    "iceServers": [],
                }),
            );
        };
        let pubkey_hex = headers
            .get("x-sion-pubkey")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let ts_str = headers
            .get("x-sion-timestamp")
            .map(|s| s.trim())
            .unwrap_or("");
        let sig_hex = headers
            .get("x-sion-sig")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let Ok(pk_vec) = hex::decode(&pubkey_hex) else {
            return HttpResponse::err(401, "Unauthorized", "missing or invalid X-Sion-Pubkey");
        };
        let Ok(pk_32) = <[u8; 32]>::try_from(pk_vec.as_slice()) else {
            return HttpResponse::err(401, "Unauthorized", "X-Sion-Pubkey must be 32-byte hex");
        };
        if !self.state.enrolled.contains_key(&pubkey_hex) {
            return HttpResponse::err(
                403,
                "Forbidden",
                "TURN credentials require an enrolled guardian identity",
            );
        }
        if self.state.suspended_npubs.contains(&pubkey_hex) {
            return HttpResponse::err(403, "Forbidden", "account is temporarily suspended by operator");
        }
        let Ok(ts) = ts_str.parse::<i64>() else {
            return HttpResponse::err(401, "Unauthorized", "missing or invalid X-Sion-Timestamp");
        };
        if now_utc.saturating_sub(ts).abs() > 300 {
            return HttpResponse::err(401, "Unauthorized", "X-Sion-Timestamp outside 300s window");
        }
        let digest = ice_config_pop_digest(&pubkey_hex, ts);
        if !verify_sig_hex(&pk_32, &digest, &sig_hex) {
            return HttpResponse::err(401, "Unauthorized", "invalid BIP-340 PoP signature");
        }
        self.ice_replay_cache
            .retain(|_, seen_ts| now_utc.saturating_sub(*seen_ts).abs() <= 300);
        let replay_key = format!("{pubkey_hex}:{ts}:{sig_hex}");
        if self.ice_replay_cache.contains_key(&replay_key) {
            return HttpResponse::err(401, "Unauthorized", "replayed /ice-config signature");
        }
        if self.ice_replay_cache.len() >= MAX_ICE_REPLAY_ENTRIES {
            return HttpResponse::err(429, "Too Many Requests", "ICE replay cache full");
        }
        self.ice_replay_cache.insert(replay_key, ts);
        let resp = generate_turn_credentials(&secret, &self.turn_config.urls, &pubkey_hex, now_utc, 300);
        HttpResponse::json(200, "OK", &resp)
    }

    fn handle_revoke(&mut self, body: &[u8]) -> HttpResponse {
        let req: AuthReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        let npub_key = match self.authenticate(&req.npub_hex, &req.auth_token) {
            Ok(r) => r.npub_hex.clone(),
            Err(resp) => return resp,
        };
        // Duress revocation MUST succeed even if the account is temporarily suspended!
        let mut next = self.state.clone();
        next.revoked_npubs.insert(npub_key.clone());
        next.suspended_npubs.remove(&npub_key);
        next.enrolled.remove(&npub_key);
        next.passkeys.retain(|_, p| p.npub_hex != npub_key);
        next.handles.retain(|_, h| h.npub_hex != npub_key);
        next.npub_to_handle.remove(&npub_key);
        let rec_prefix = format!("{npub_key}:");
        next.recovery.retain(|k, _| !k.starts_with(&rec_prefix));
        if let Err(e) = self.persist_state(&next) {
            return HttpResponse::err(500, "Internal Server Error", e.to_string());
        }
        self.state = next;
        self.pending.retain(|_, s| s.npub_hex != npub_key);
        HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true, "revoked": true }))
    }
}

pub fn ice_config_pop_digest(pubkey_hex: &str, timestamp_utc: i64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SION-ICE-V1|");
    h.update(pubkey_hex.to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(timestamp_utc.to_string().as_bytes());
    h.finalize().into()
}

/// Generates ephemeral `coturn` `use-auth-secret` credentials (RFC 5389/5766 HMAC-SHA1).
pub fn generate_turn_credentials(
    secret: &str,
    urls: &[String],
    pubkey_hex: &str,
    now_utc: i64,
    ttl_secs: i64,
) -> serde_json::Value {
    let ttl = ttl_secs.clamp(60, 3_600);
    let expiry = now_utc.saturating_add(ttl);
    let short_pk = if pubkey_hex.len() >= 32 {
        &pubkey_hex[..32]
    } else {
        pubkey_hex
    };
    let username = format!("{expiry}:{short_pk}");
    let mac = hmac_sha1(secret.as_bytes(), username.as_bytes());
    let credential = BASE64.encode(mac);
    serde_json::json!({
        "ok": true,
        "mode": "turn_enabled",
        "ttl_secs": ttl,
        "iceServers": [
            {
                "urls": urls,
                "username": username,
                "credential": credential,
            }
        ]
    })
}

/// RFC 2104 HMAC-SHA1 for `coturn` ephemeral TURN credentials (zero external crates).
pub fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut k_block = [0_u8; 64];
    if key.len() > 64 {
        let hashed = sha1_fips180(key);
        k_block[..20].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5C_u8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(message);
    let inner_hash = sha1_fips180(&inner);
    let mut outer = Vec::with_capacity(84);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha1_fips180(&outer)
}

/// FIPS 180-4 SHA-1 used strictly for `coturn` `use-auth-secret` compatibility.
fn sha1_fips180(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0_u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0_u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

pub fn enroll_pop_digest(npub_hex: &str, auth_token_sha256_hex: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SION-GUARDIAN-ENROLL-V1|");
    h.update(npub_hex.to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(auth_token_sha256_hex.to_ascii_lowercase().as_bytes());
    h.finalize().into()
}

pub fn recovery_enroll_pop_digest(
    npub_hex: &str,
    participant_label: &str,
    zk_identity_commitment_hex: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SION-GUARDIAN-RECOVERY-ENROLL-V1|");
    h.update(npub_hex.to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(participant_label.as_bytes());
    h.update(b"|");
    h.update(zk_identity_commitment_hex.to_ascii_lowercase().as_bytes());
    h.finalize().into()
}

pub fn recovery_sign_pop_digest(
    npub_hex: &str,
    guardian_index: u8,
    step: &str,
    session_id: Option<&str>,
    zk_nonce_hash: &[u8; 32],
    signing_package_sha256: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SION-GUARDIAN-RECOVERY-SIGN-V2|");
    h.update(npub_hex.to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update([guardian_index]);
    h.update(b"|");
    h.update((step.len() as u32).to_be_bytes());
    h.update(step.as_bytes());
    let sid = session_id.unwrap_or("");
    h.update((sid.len() as u32).to_be_bytes());
    h.update(sid.as_bytes());
    h.update(zk_nonce_hash);
    match signing_package_sha256 {
        Some(d) => {
            h.update([1_u8]);
            h.update(d);
        }
        None => {
            h.update([0_u8]);
        }
    }
    h.finalize().into()
}

fn scalar_nonzero_from_bytes32(bytes: &[u8; 32]) -> Option<Scalar> {
    let sc = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(*bytes)))?;
    if sc == Scalar::ZERO {
        None
    } else {
        Some(sc)
    }
}

fn verify_sig_hex(group_xonly_pk: &[u8; 32], msg: &[u8; 32], sig_hex: &str) -> bool {
    let Ok(sig_vec) = hex::decode(sig_hex.trim()) else {
        return false;
    };
    let Ok(sig_64) = <[u8; 64]>::try_from(sig_vec.as_slice()) else {
        return false;
    };
    verify_bip340_raw(group_xonly_pk, msg, &sig_64).is_ok()
}

fn normalize_hex_32(input: &str) -> Result<String, String> {
    let s = input.trim().to_ascii_lowercase();
    if s.len() != 64 || hex::decode(&s).is_err() {
        return Err("npub_hex must be 64-character hex".to_string());
    }
    Ok(s)
}

fn reject_if_symlink(path: &Path) -> Result<(), GuardianError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(GuardianError::Io(format!(
            "refusing symlink path: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(GuardianError::Io(e.to_string())),
    }
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, GuardianError> {
    reject_if_symlink(path)?;
    let f = fs::File::open(path).map_err(|e| GuardianError::Io(e.to_string()))?;
    let mut buf = Vec::new();
    f.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| GuardianError::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(GuardianError::Format(format!("{} exceeds cap", path.display())));
    }
    Ok(buf)
}

fn write_secret_key_file(path: &Path, bytes: &[u8; 32]) -> Result<(), GuardianError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| GuardianError::Io(e.to_string()))?;
    f.write_all(bytes).map_err(|e| GuardianError::Io(e.to_string()))?;
    f.sync_all().map_err(|e| GuardianError::Io(e.to_string()))
}

fn atomic_write_file(dir: &Path, filename: &str, bytes: &[u8]) -> Result<(), GuardianError> {
    let mut rnd = [0_u8; 8];
    getrandom::fill(&mut rnd).map_err(|_| GuardianError::Crypto)?;
    let tmp = dir.join(format!(".{filename}.tmp.{}.{}", std::process::id(), hex::encode(rnd)));
    let res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, dir.join(filename))?;
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(GuardianError::Io(e.to_string()));
    }
    Ok(())
}

// --- Wave 1: Handle/NIP-05 Registry, QR E2E Pairing Mailbox & Zero-Trust zkLogin ---

#[derive(Deserialize)]
struct HandleClaimReq {
    handle: String,
    npub_hex: String,
    ts_utc: i64,
    sig_hex: String,
    #[serde(default)]
    altcha: String,
    #[serde(default)]
    signup_proof_token: Option<String>,
}

#[derive(Deserialize)]
struct PairCreateReq {
    ciphertext_b64: String,
    claim_token_sha256: String,
}

#[derive(Deserialize)]
struct PairClaimReq {
    pair_id: String,
    claim_token: String,
}

#[derive(Deserialize)]
struct ZkLoginVerifyReq {
    zk_login_proof: ZkLoginStatementProof,
}

fn url_decode_ascii_basic(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(url_decode_ascii_basic(v));
            }
        }
    }
    None
}

fn allow_window_hit(win: &mut (i64, u32), now_utc: i64, max_per_min: u32) -> bool {
    let bucket = now_utc.div_euclid(60);
    if win.0 != bucket {
        *win = (bucket, 1);
        return true;
    }
    if win.1 >= max_per_min {
        return false;
    }
    win.1 += 1;
    true
}

fn validate_handle_format(raw: &str) -> Result<String, &'static str> {
    let h = raw.trim().trim_start_matches('@').to_ascii_lowercase();
    if h.len() < 3 || h.len() > 24 {
        return Err("handle must be 3 to 24 characters");
    }
    if !h
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err("use only lowercase letters, numbers, and underscores");
    }
    if h.starts_with('_') || h.ends_with('_') || h.contains("__") {
        return Err("cannot start, end, or repeat underscores");
    }
    Ok(h)
}

#[cfg(test)]
fn validate_handle(raw: &str) -> Result<String, &'static str> {
    let h = validate_handle_format(raw)?;
    if RESERVED_HANDLES.contains(&h.as_str()) {
        return Err("this name is reserved");
    }
    Ok(h)
}

fn suggest_handles_with_reserved(
    base: &str,
    taken: &BTreeMap<String, HandleRecord>,
    reserved: &BTreeSet<String>,
) -> Vec<String> {
    let clean: String = base
        .trim()
        .trim_start_matches('@')
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
        .take(18)
        .collect();
    let stem = if clean.len() < 3 {
        "member".to_string()
    } else {
        clean.trim_matches('_').to_string()
    };
    let suffixes = ["_in", "26", "_1", "2026", "_del", "_blr", "_bom", "_hyd"];
    let mut out = Vec::new();
    for sfx in suffixes {
        let cand = format!("{stem}{sfx}");
        if cand.len() <= 24
            && validate_handle_format(&cand).is_ok()
            && !reserved.contains(&cand)
            && !taken.contains_key(&cand)
        {
            out.push(cand);
            if out.len() >= 3 {
                break;
            }
        }
    }
    out
}

impl GuardianCosignerService {
    fn effective_reserved_set(&self) -> BTreeSet<String> {
        let mut set: BTreeSet<String> = RESERVED_HANDLES.iter().map(|s| s.to_string()).collect();
        for rel in &self.state.released_reserved_handles {
            set.remove(rel);
        }
        for add in &self.state.extra_reserved_handles {
            set.insert(add.clone());
        }
        set
    }

    fn validate_handle_live(&self, raw: &str) -> Result<String, &'static str> {
        let h = validate_handle_format(raw)?;
        if self.effective_reserved_set().contains(&h) {
            return Err("this name is reserved");
        }
        Ok(h)
    }

    fn extract_admin_cookie(headers: &BTreeMap<String, String>) -> Option<&str> {
        let raw = headers.get("cookie")?;
        for part in raw.split(';') {
            let kv = part.trim();
            if let Some(val) = kv.strip_prefix("sion_admin_session=") {
                let t = val.trim();
                if !t.is_empty() {
                    return Some(t);
                }
            }
        }
        None
    }

    fn require_admin(&self, headers: &BTreeMap<String, String>) -> Result<(), HttpResponse> {
        let now_utc = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if let Some(cookie_tok) = Self::extract_admin_cookie(headers) {
            if self.otp_store.verify_signed_token(cookie_tok, smtp_otp::OtpPurpose::Admin, now_utc) {
                return Ok(());
            }
        }
        let Some(expected) = self.admin_token.as_deref() else {
            return Err(HttpResponse::err(
                503,
                "Service Unavailable",
                "Admin auth not configured (sign in with Gmail OTP or set GUARDIAN_ADMIN_TOKEN)",
            ));
        };
        let got = headers
            .get("x-sion-admin-token")
            .map(|s| s.trim())
            .unwrap_or("");
        let exp_hash = Sha256::digest(expected.as_bytes());
        let got_hash = Sha256::digest(got.as_bytes());
        if got.is_empty() || !bool::from(got_hash.as_slice().ct_eq(exp_hash.as_slice())) {
            return Err(HttpResponse::err(401, "Unauthorized", "Valid Gmail OTP session or Owner Pass required"));
        }
        Ok(())
    }

    fn handle_email_otp_request(&mut self, body: &[u8], now_utc: i64) -> HttpResponse {
        #[derive(Deserialize)]
        struct Req {
            email: String,
            #[serde(default = "default_signup")]
            purpose: String,
            #[serde(default)]
            altcha: String,
        }
        fn default_signup() -> String { "signup".to_string() }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return HttpResponse::err(400, "Bad Request", "invalid email-otp request JSON");
        };
        if req.purpose.trim().eq_ignore_ascii_case("signup") {
            if let Err(resp) = self.verify_altcha(&req.altcha, now_utc) {
                return resp;
            }
        }
        match self.issue_email_otp(&req.email, &req.purpose, now_utc) {
            Ok((_email, _code, purpose)) => HttpResponse::json(
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "sent": true,
                    "purpose": purpose.as_str(),
                    "expires_in_secs": smtp_otp::OTP_TTL_SECS,
                }),
            ),
            Err(resp) => resp,
        }
    }

    fn handle_email_otp_verify(&mut self, headers: &BTreeMap<String, String>, body: &[u8], now_utc: i64) -> HttpResponse {
        #[derive(Deserialize)]
        struct Req {
            email: String,
            code: String,
            #[serde(default = "default_signup")]
            purpose: String,
        }
        fn default_signup() -> String { "signup".to_string() }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return HttpResponse::err(400, "Bad Request", "invalid email-otp verify JSON");
        };
        let email = match smtp_otp::validate_email_strict(&req.email) {
            Ok(e) => e,
            Err(err) => return HttpResponse::err(400, "Bad Request", err),
        };
        let Some(purpose) = smtp_otp::OtpPurpose::parse(&req.purpose) else {
            return HttpResponse::err(400, "Bad Request", "purpose must be 'signup' or 'admin'");
        };
        if purpose != smtp_otp::OtpPurpose::Signup && Self::is_public_origin(headers) {
            return HttpResponse::err(
                403,
                "Forbidden",
                "Admin sign-in is only available on the Operator Console.",
            );
        }
        if purpose == smtp_otp::OtpPurpose::Admin && !self.smtp_config.is_admin_email(&email) {
            return HttpResponse::err(403, "Forbidden", "This email is not authorized for Admin Console access.");
        }
        match self.otp_store.verify_code(&email, &req.code, purpose, now_utc) {
            Ok(token) => {
                if purpose == smtp_otp::OtpPurpose::Admin {
                    let cookie = format!(
                        "sion_admin_session={token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
                        smtp_otp::ADMIN_SESSION_TTL_SECS
                    );
                    HttpResponse::json(
                        200,
                        "OK",
                        &serde_json::json!({ "ok": true, "verified": true, "admin_authenticated": true }),
                    )
                    .with_header("Set-Cookie", cookie)
                } else {
                    let prefix = token.split('.').nth(2).unwrap_or("").to_string();
                    HttpResponse::json(
                        200,
                        "OK",
                        &serde_json::json!({
                            "ok": true,
                            "verified": true,
                            "signup_proof_token": token,
                            "email_hash_prefix": prefix,
                        }),
                    )
                }
            }
            Err((c, msg)) => HttpResponse::err(c, "Unauthorized", msg),
        }
    }

    fn handle_admin_list_users(&self, headers: &BTreeMap<String, String>) -> HttpResponse {
        if let Err(resp) = self.require_admin(headers) {
            return resp;
        }
        let mut all_npubs: BTreeSet<String> = BTreeSet::new();
        for k in self.state.enrolled.keys() { all_npubs.insert(k.clone()); }
        for k in self.state.npub_to_handle.keys() { all_npubs.insert(k.clone()); }
        for k in &self.state.suspended_npubs { all_npubs.insert(k.clone()); }
        for k in &self.state.revoked_npubs { all_npubs.insert(k.clone()); }
        let users: Vec<serde_json::Value> = all_npubs
            .into_iter()
            .take(1_000)
            .map(|npub| {
                let handle = self.state.npub_to_handle.get(&npub).cloned();
                let claimed_at = handle
                    .as_ref()
                    .and_then(|h| self.state.handles.get(h))
                    .map(|r| r.claimed_at_utc);
                serde_json::json!({
                    "npub_hex": npub,
                    "handle": handle.map(|h| format!("@{h}")),
                    "claimed_at_utc": claimed_at,
                    "enrolled": self.state.enrolled.contains_key(&npub),
                    "suspended": self.state.suspended_npubs.contains(&npub),
                    "revoked": self.state.revoked_npubs.contains(&npub),
                })
            })
            .collect();
        HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true, "users": users }))
    }

    fn handle_admin_suspend_user(
        &mut self,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> HttpResponse {
        if let Err(resp) = self.require_admin(headers) {
            return resp;
        }
        #[derive(Deserialize)]
        struct SuspendReq { npub_hex: String, suspended: bool }
        let req: SuspendReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        let npub_key = match normalize_hex_32(&req.npub_hex) {
            Ok(k) => k,
            Err(e) => return HttpResponse::err(400, "Bad Request", e),
        };
        let mut next = self.state.clone();
        if req.suspended {
            next.suspended_npubs.insert(npub_key.clone());
        } else {
            next.suspended_npubs.remove(&npub_key);
        }
        if let Err(e) = self.persist_state(&next) {
            return HttpResponse::err(500, "Internal Server Error", e.to_string());
        }
        self.state = next;
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({ "ok": true, "npub_hex": npub_key, "suspended": req.suspended }),
        )
    }

    fn handle_admin_delete_user(
        &mut self,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> HttpResponse {
        if let Err(resp) = self.require_admin(headers) {
            return resp;
        }
        #[derive(Deserialize)]
        struct DeleteReq { npub_hex: String }
        let req: DeleteReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        let npub_key = match normalize_hex_32(&req.npub_hex) {
            Ok(k) => k,
            Err(e) => return HttpResponse::err(400, "Bad Request", e),
        };
        let mut next = self.state.clone();
        next.enrolled.remove(&npub_key);
        next.recovery.retain(|k, _| !k.starts_with(&format!("{npub_key}:")));
        if let Some(prev_handle) = next.npub_to_handle.remove(&npub_key) {
            next.handles.remove(&prev_handle);
        }
        next.suspended_npubs.remove(&npub_key);
        next.revoked_npubs.insert(npub_key.clone());
        next.passkeys.retain(|_, pk| pk.npub_hex != npub_key);
        if let Err(e) = self.persist_state(&next) {
            return HttpResponse::err(500, "Internal Server Error", e.to_string());
        }
        self.state = next;
        self.pending.retain(|_, s| s.npub_hex != npub_key);
        self.pending_passkey_regs.retain(|_, p| p.npub_hex != npub_key);
        HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true, "deleted": true, "npub_hex": npub_key }))
    }

    fn handle_admin_reassign_handle(
        &mut self,
        headers: &BTreeMap<String, String>,
        body: &[u8],
        now_utc: i64,
    ) -> HttpResponse {
        if let Err(resp) = self.require_admin(headers) {
            return resp;
        }
        #[derive(Deserialize)]
        struct ReassignReq {
            npub_hex: String,
            new_handle: String,
            #[serde(default)]
            allow_reserved: bool,
            #[serde(default)]
            force_transfer: bool,
        }
        let req: ReassignReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        let npub_key = match normalize_hex_32(&req.npub_hex) {
            Ok(k) => k,
            Err(e) => return HttpResponse::err(400, "Bad Request", e),
        };
        let norm = match validate_handle_format(&req.new_handle) {
            Ok(h) => h,
            Err(msg) => return HttpResponse::err(400, "Bad Request", msg),
        };
        if !req.allow_reserved && self.effective_reserved_set().contains(&norm) {
            return HttpResponse::err(409, "Conflict", "handle is reserved — enable Allow reserved to assign");
        }
        if let Some(existing) = self.state.handles.get(&norm) {
            if existing.npub_hex != npub_key && !req.force_transfer {
                return HttpResponse::err(409, "Conflict", "handle belongs to another user — enable force_transfer");
            }
        }
        let mut next = self.state.clone();
        if let Some(prev_owner_old) = next.handles.remove(&norm) {
            if prev_owner_old.npub_hex != npub_key {
                next.npub_to_handle.remove(&prev_owner_old.npub_hex);
            }
        }
        if let Some(old_h) = next.npub_to_handle.insert(npub_key.clone(), norm.clone()) {
            if old_h != norm {
                next.handles.remove(&old_h);
            }
        }
        next.handles.insert(
            norm.clone(),
            HandleRecord { handle: norm.clone(), npub_hex: npub_key.clone(), claimed_at_utc: now_utc },
        );
        if let Err(e) = self.persist_state(&next) {
            return HttpResponse::err(500, "Internal Server Error", e.to_string());
        }
        self.state = next;
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({ "ok": true, "npub_hex": npub_key, "handle": format!("@{norm}") }),
        )
    }

    fn handle_admin_list_reserved(&self, headers: &BTreeMap<String, String>) -> HttpResponse {
        if let Err(resp) = self.require_admin(headers) {
            return resp;
        }
        let effective: Vec<String> = self.effective_reserved_set().into_iter().collect();
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "ok": true,
                "handles": effective,
                "extra_count": self.state.extra_reserved_handles.len(),
                "released_count": self.state.released_reserved_handles.len(),
            }),
        )
    }

    fn handle_admin_update_reserved(
        &mut self,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> HttpResponse {
        if let Err(resp) = self.require_admin(headers) {
            return resp;
        }
        #[derive(Deserialize)]
        struct ResUpdateReq { action: String, handle: String }
        let req: ResUpdateReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        let norm = match validate_handle_format(&req.handle) {
            Ok(h) => h,
            Err(msg) => return HttpResponse::err(400, "Bad Request", msg),
        };
        let mut next = self.state.clone();
        match req.action.as_str() {
            "add" => {
                next.released_reserved_handles.remove(&norm);
                if !RESERVED_HANDLES.contains(&norm.as_str()) {
                    if next.extra_reserved_handles.len() >= 1_000 {
                        return HttpResponse::err(429, "Too Many Requests", "custom reserved handle cap reached");
                    }
                    next.extra_reserved_handles.insert(norm.clone());
                }
            }
            "release" => {
                next.extra_reserved_handles.remove(&norm);
                if RESERVED_HANDLES.contains(&norm.as_str()) {
                    next.released_reserved_handles.insert(norm.clone());
                }
            }
            _ => return HttpResponse::err(400, "Bad Request", "action must be 'add' or 'release'"),
        }
        if let Err(e) = self.persist_state(&next) {
            return HttpResponse::err(500, "Internal Server Error", e.to_string());
        }
        self.state = next;
        let effective: Vec<String> = self.effective_reserved_set().into_iter().collect();
        HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true, "handles": effective }))
    }

    fn handle_check_handle(&self, query: &str) -> HttpResponse {
        let raw = query_param(query, "name").unwrap_or_default();
        let reserved = self.effective_reserved_set();
        match self.validate_handle_live(&raw) {
            Ok(norm) => {
                let available = !self.state.handles.contains_key(&norm);
                let suggestions = if available {
                    Vec::new()
                } else {
                    suggest_handles_with_reserved(&norm, &self.state.handles, &reserved)
                };
                HttpResponse::json(
                    200,
                    "OK",
                    &serde_json::json!({
                        "ok": true,
                        "handle": norm,
                        "available": available,
                        "suggestions": suggestions,
                    }),
                )
            }
            Err(reason) => HttpResponse::json(
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "handle": raw.trim().trim_start_matches('@').to_ascii_lowercase(),
                    "available": false,
                    "reason": reason,
                    "suggestions": suggest_handles_with_reserved(&raw, &self.state.handles, &reserved),
                }),
            ),
        }
    }

    fn handle_claim_handle(&mut self, body: &[u8], now_utc: i64) -> HttpResponse {
        if !allow_window_hit(&mut self.handle_claim_window, now_utc, MAX_HANDLE_CLAIMS_PER_MIN) {
            return HttpResponse::err(429, "Too Many Requests", "handle claim rate limit exceeded");
        }
        let req: HandleClaimReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        if let Err(resp) = self.verify_altcha(&req.altcha, now_utc) {
            return resp;
        }
        let proof_required = self.smtp_config.is_configured() || self.oidc_google_client_id.is_some();
        let mut signup_proof_verified = false;
        let mut consumed_tok_hash: Option<[u8; 32]> = None;
        if let Some(raw_tok) = req.signup_proof_token.as_deref() {
            let tok = raw_tok.trim();
            if !tok.is_empty() {
                if tok.len() > 512 {
                    return HttpResponse::err(400, "Bad Request", "signup_proof_token too large");
                }
                if !self.otp_store.verify_signed_token(tok, smtp_otp::OtpPurpose::Signup, now_utc) {
                    return HttpResponse::err(401, "Unauthorized", "invalid or expired signup verification proof");
                }
                let th_hex = hex::encode(Sha256::digest(tok.as_bytes()));
                if self.state.consumed_signup_tokens.get(&th_hex).is_some_and(|exp| *exp > now_utc) {
                    return HttpResponse::err(401, "Unauthorized", "signup verification proof already used");
                }
                let mut th = [0_u8; 32];
                th.copy_from_slice(&Sha256::digest(tok.as_bytes()));
                consumed_tok_hash = Some(th);
                signup_proof_verified = true;
            }
        }
        if proof_required && !signup_proof_verified {
            return HttpResponse::err(
                401,
                "Unauthorized",
                "signup verification required (verify with Google or Email Code first)",
            );
        }
        let norm = match self.validate_handle_live(&req.handle) {
            Ok(h) => h,
            Err(msg) => return HttpResponse::err(400, "Bad Request", msg),
        };
        let npub_key = match normalize_hex_32(&req.npub_hex) {
            Ok(k) => k,
            Err(e) => return HttpResponse::err(400, "Bad Request", e),
        };
        if self.state.revoked_npubs.contains(&npub_key) {
            return HttpResponse::err(403, "Forbidden", "identity has been permanently revoked");
        }
        if self.state.suspended_npubs.contains(&npub_key) {
            return HttpResponse::err(403, "Forbidden", "account is temporarily suspended by operator");
        }
        if (now_utc - req.ts_utc).abs() > HANDLE_CLAIM_SKEW_SECS {
            return HttpResponse::err(401, "Unauthorized", "handle claim timestamp expired");
        }
        let Ok(decoded_pk) = hex::decode(&npub_key) else {
            return HttpResponse::err(400, "Bad Request", "invalid npub_hex");
        };
        let Ok(pk_bytes) = <[u8; 32]>::try_from(decoded_pk.as_slice()) else {
            return HttpResponse::err(400, "Bad Request", "invalid npub_hex length");
        };
        let digest: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"SION-HANDLE-CLAIM-V1|");
            h.update(norm.as_bytes());
            h.update(b"|");
            h.update(npub_key.as_bytes());
            h.update(b"|");
            h.update(req.ts_utc.to_be_bytes());
            h.finalize().into()
        };
        if !verify_sig_hex(&pk_bytes, &digest, &req.sig_hex) {
            return HttpResponse::err(401, "Unauthorized", "invalid BIP-340 handle claim signature");
        }
        if let Some(existing) = self.state.handles.get(&norm) {
            if existing.npub_hex != npub_key {
                let reserved = self.effective_reserved_set();
                return HttpResponse::json(
                    409,
                    "Conflict",
                    &serde_json::json!({
                        "ok": false,
                        "error": "username already taken",
                        "suggestions": suggest_handles_with_reserved(&norm, &self.state.handles, &reserved),
                    }),
                );
            }
            if req.ts_utc <= existing.claimed_at_utc {
                return HttpResponse::err(409, "Conflict", "replayed handle claim timestamp");
            }
            return HttpResponse::json(
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "handle": norm,
                    "nip05": format!("{norm}@siranetwork.org"),
                    "npub_hex": npub_key,
                    "signup_proof_verified": signup_proof_verified,
                }),
            );
        }
        if self.state.handles.len() >= MAX_HANDLES && !self.state.npub_to_handle.contains_key(&npub_key) {
            return HttpResponse::err(503, "Service Unavailable", "handle registry full");
        }
        let mut next = self.state.clone();
        if let Some(prev) = next.npub_to_handle.insert(npub_key.clone(), norm.clone()) {
            next.handles.remove(&prev);
        }
        next.handles.insert(
            norm.clone(),
            HandleRecord {
                handle: norm.clone(),
                npub_hex: npub_key.clone(),
                claimed_at_utc: now_utc,
            },
        );
        if let Some(th) = consumed_tok_hash {
            next.consumed_signup_tokens.retain(|_, exp| *exp > now_utc);
            if next.consumed_signup_tokens.len() >= 8_192 {
                return HttpResponse::err(
                    503,
                    "Service Unavailable",
                    "signup token ledger full — please retry shortly",
                );
            }
            next.consumed_signup_tokens
                .insert(hex::encode(th), now_utc + smtp_otp::SIGNUP_PROOF_TTL_SECS);
        }
        if let Err(e) = self.persist_state(&next) {
            return HttpResponse::err(500, "Internal Server Error", e.to_string());
        }
        self.state = next;
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "ok": true,
                "handle": norm,
                "nip05": format!("{norm}@siranetwork.org"),
                "npub_hex": npub_key,
                "signup_proof_verified": signup_proof_verified,
            }),
        )
    }

    fn handle_lookup_by_pubkey(&self, query: &str) -> HttpResponse {
        let raw = query_param(query, "pubkey").unwrap_or_default();
        let npub_key = match normalize_hex_32(&raw) {
            Ok(k) => k,
            Err(e) => return HttpResponse::err(400, "Bad Request", e),
        };
        if let Some(h) = self.state.npub_to_handle.get(&npub_key) {
            HttpResponse::json(
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "found": true,
                    "handle": h,
                    "nip05": format!("{h}@siranetwork.org"),
                    "npub_hex": npub_key,
                }),
            )
        } else {
            HttpResponse::json(
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "found": false,
                    "handle": serde_json::Value::Null,
                    "nip05": serde_json::Value::Null,
                    "npub_hex": npub_key,
                }),
            )
        }
    }

    fn handle_nip05_well_known(&self, query: &str) -> HttpResponse {
        let mut names = serde_json::Map::new();
        if let Some(raw_name) = query_param(query, "name") {
            let norm = raw_name.trim().trim_start_matches('@').to_ascii_lowercase();
            if let Some(rec) = self.state.handles.get(&norm) {
                names.insert(rec.handle.clone(), serde_json::Value::String(rec.npub_hex.clone()));
            }
        }
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "names": names,
                "relays": {},
            }),
        )
    }

    fn handle_pair_create(&mut self, body: &[u8], now_utc: i64) -> HttpResponse {
        if !allow_window_hit(&mut self.pair_create_window, now_utc, MAX_PAIR_CREATES_PER_MIN) {
            return HttpResponse::err(429, "Too Many Requests", "pairing rate limit exceeded");
        }
        if self.pair_mailboxes.len() >= MAX_PAIR_MAILBOXES {
            return HttpResponse::err(429, "Too Many Requests", "pairing queue busy — try again shortly");
        }
        let req: PairCreateReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        if req.ciphertext_b64.is_empty() || req.ciphertext_b64.len() > MAX_PAIR_CIPHERTEXT_BYTES {
            return HttpResponse::err(413, "Payload Too Large", "pairing payload exceeds 32 KiB cap");
        }
        if BASE64.decode(req.ciphertext_b64.as_bytes()).is_err() {
            return HttpResponse::err(400, "Bad Request", "invalid base64 ciphertext");
        }
        let tok_hex = match normalize_hex_32(&req.claim_token_sha256) {
            Ok(h) => h,
            Err(_) => return HttpResponse::err(400, "Bad Request", "invalid claim_token_sha256"),
        };
        let Ok(decoded_tok) = hex::decode(&tok_hex) else {
            return HttpResponse::err(400, "Bad Request", "invalid claim_token_sha256");
        };
        let Ok(claim_hash) = <[u8; 32]>::try_from(decoded_tok.as_slice()) else {
            return HttpResponse::err(400, "Bad Request", "invalid claim_token_sha256 length");
        };
        let mut id_bytes = [0_u8; 8];
        if getrandom::fill(&mut id_bytes).is_err() {
            return HttpResponse::err(500, "Internal Server Error", "rng error");
        }
        let pair_id = hex::encode(id_bytes);
        let expires_at_utc = now_utc + PAIR_TTL_SECS;
        self.pair_mailboxes.insert(
            pair_id.clone(),
            PairMailbox {
                ciphertext_b64: req.ciphertext_b64,
                claim_token_sha256: claim_hash,
                expires_at_utc,
            },
        );
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "ok": true,
                "pair_id": pair_id,
                "expires_at_utc": expires_at_utc,
            }),
        )
    }

    fn handle_pair_claim(&mut self, body: &[u8], now_utc: i64) -> HttpResponse {
        let req: PairClaimReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        if req.pair_id.len() != 16 || req.claim_token.is_empty() || req.claim_token.len() > 256 {
            return HttpResponse::err(400, "Bad Request", "invalid pairing request");
        }
        let Some(mb) = self.pair_mailboxes.get(&req.pair_id) else {
            return HttpResponse::err(404, "Not Found", "pairing code expired or already used");
        };
        if mb.expires_at_utc <= now_utc {
            self.pair_mailboxes.remove(&req.pair_id);
            return HttpResponse::err(404, "Not Found", "pairing code expired");
        }
        let cand_hash = Sha256::digest(req.claim_token.as_bytes());
        if !bool::from(cand_hash.as_slice().ct_eq(&mb.claim_token_sha256)) {
            return HttpResponse::err(401, "Unauthorized", "invalid pairing claim token");
        }
        // Atomic single-use removal so a second claim ALWAYS fails closed.
        let taken = self.pair_mailboxes.remove(&req.pair_id);
        match taken {
            Some(entry) => HttpResponse::json(
                200,
                "OK",
                &serde_json::json!({
                    "ok": true,
                    "ciphertext_b64": entry.ciphertext_b64,
                }),
            ),
            None => HttpResponse::err(404, "Not Found", "pairing code already used"),
        }
    }

    fn handle_google_auth_config(&mut self, now_utc: i64) -> HttpResponse {
        let Some(ref client_id) = self.oidc_google_client_id else {
            return HttpResponse::json(200, "OK", &serde_json::json!({ "ok": true, "enabled": false }));
        };
        // Prune expired RAM-only nonces (>300s) and cap map at 4096 entries
        self.oidc_pending_nonces
            .retain(|_, ts| now_utc.saturating_sub(*ts) <= 300);
        if self.oidc_pending_nonces.len() >= 4096 {
            if let Some(oldest) = self
                .oidc_pending_nonces
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            {
                self.oidc_pending_nonces.remove(&oldest);
            }
        }
        let mut nonce_b = [0_u8; 16];
        let mut state_b = [0_u8; 16];
        if getrandom::fill(&mut nonce_b).is_err() || getrandom::fill(&mut state_b).is_err() {
            return HttpResponse::err(500, "Internal Server Error", "CSPRNG unavailable");
        }
        let nonce = hex::encode(nonce_b);
        let state = hex::encode(state_b);
        self.oidc_pending_nonces.insert(nonce.clone(), now_utc);
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "ok": true,
                "enabled": true,
                "client_id": client_id,
                "issuer": self.oidc_google_issuer,
                "nonce": nonce,
                "state": state,
                "expires_in_secs": 300,
            }),
        )
    }

    fn handle_zklogin_verify(&mut self, body: &[u8], now_utc: i64) -> HttpResponse {
        let Some(ref client_id) = self.oidc_google_client_id else {
            return HttpResponse::err(
                503,
                "Service Unavailable",
                "Private Google Sign-In is not configured on this server",
            );
        };
        if self.oidc_google_jwks.is_empty() {
            return HttpResponse::err(
                503,
                "Service Unavailable",
                "Google signing keys unavailable — retry shortly",
            );
        }
        #[derive(Deserialize)]
        struct VerifyReq {
            id_token: String,
            nonce: String,
        }
        let req: VerifyReq = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(_) => return HttpResponse::err(400, "Bad Request", "invalid Google verification payload"),
        };
        let nonce = req.nonce.trim().to_ascii_lowercase();
        if nonce.len() != 32 || !nonce.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return HttpResponse::err(401, "Unauthorized", "invalid or expired sign-in challenge");
        }
        // Single-use nonce consumption: remove immediately before verification so replays always fail 401
        let Some(issued_at) = self.oidc_pending_nonces.remove(&nonce) else {
            return HttpResponse::err(401, "Unauthorized", "unknown or already-used sign-in challenge");
        };
        if now_utc.saturating_sub(issued_at) > 300 {
            return HttpResponse::err(401, "Unauthorized", "sign-in challenge expired");
        }
        let claims = match oidc_google::verify_google_rs256_id_token(
            &req.id_token,
            client_id,
            &self.oidc_google_issuer,
            &nonce,
            &self.oidc_google_jwks,
            now_utc,
        ) {
            Ok(c) => c,
            Err((code, msg)) => {
                let reason = if code == 503 { "Service Unavailable" } else { "Unauthorized" };
                return HttpResponse::err(code, reason, msg);
            }
        };
        // Derive keyed HMAC commitment from (iss, sub); NEVER store email, name, or raw Google sub!
        let mut mac_digest = Sha256::new();
        mac_digest.update(self.master_key);
        mac_digest.update(b"SION-OIDC-SUB-V1|");
        mac_digest.update(claims.iss.as_bytes());
        mac_digest.update(b"|");
        mac_digest.update(claims.sub.as_bytes());
        let commitment_hex = hex::encode(mac_digest.finalize());
        let returning_user = self.state.google_sub_commitments.contains_key(&commitment_hex);
        if !returning_user && self.state.google_sub_commitments.len() < 100_000 {
            let mut next = self.state.clone();
            next.google_sub_commitments.insert(commitment_hex.clone(), now_utc);
            if self.persist_state(&next).is_err() {
                return HttpResponse::err(500, "Internal Server Error", "could not persist verification state");
            }
            self.state = next;
        }
        let (signup_proof_token, identity_prefix) = self
            .otp_store
            .issue_signup_proof_for_commitment(&commitment_hex, now_utc);
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "ok": true,
                "verified": true,
                "auth_mode": "google_oidc_private",
                "signup_proof_token": signup_proof_token,
                "identity_prefix": identity_prefix,
                "returning_user": returning_user,
                "message": "✓ Verified with Google! Your Gmail address is NOT stored.",
            }),
        )
    }

    fn handle_passkey_register_start(&mut self, body: &[u8], now_utc: i64) -> HttpResponse {
        #[derive(Deserialize)]
        struct Req {
            npub_hex: String,
            #[serde(default)]
            handle: String,
            #[serde(default)]
            display_name: String,
            timestamp_utc: i64,
            pop_sig_hex: String,
        }
        let req: Req = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        let npub_key = match normalize_hex_32(&req.npub_hex) {
            Ok(k) => k,
            Err(e) => return HttpResponse::err(400, "Bad Request", e),
        };
        if (now_utc - req.timestamp_utc).abs() > passkey::PASSKEY_POP_SKEW_SECS {
            return HttpResponse::err(401, "Unauthorized", "passkey registration timestamp expired");
        }
        let pk_bytes = match hex::decode(&npub_key) {
            Ok(b) if b.len() == 32 => {
                let mut arr = [0_u8; 32];
                arr.copy_from_slice(&b);
                arr
            }
            _ => return HttpResponse::err(400, "Bad Request", "invalid npub_hex"),
        };
        let digest = passkey::passkey_reg_start_pop_digest(&npub_key, req.timestamp_utc);
        if !verify_sig_hex(&pk_bytes, &digest, &req.pop_sig_hex) {
            return HttpResponse::err(401, "Unauthorized", "invalid passkey proof-of-possession signature");
        }
        if self.state.revoked_npubs.contains(&npub_key) {
            return HttpResponse::err(403, "Forbidden", "identity has been permanently revoked");
        }
        if self.state.suspended_npubs.contains(&npub_key) {
            return HttpResponse::err(403, "Forbidden", "account is temporarily suspended by operator");
        }
        if self.state.passkeys.len() >= passkey::MAX_PASSKEY_CREDENTIALS {
            return HttpResponse::err(503, "Service Unavailable", "passkey storage capacity reached");
        }
        let user_count = self
            .state
            .passkeys
            .values()
            .filter(|r| r.npub_hex == npub_key)
            .count();
        if user_count >= passkey::MAX_PASSKEYS_PER_NPUB {
            return HttpResponse::err(429, "Too Many Requests", "maximum passkeys reached for this account");
        }
        if self.pending_passkey_regs.len() >= passkey::MAX_PENDING_PASSKEY_CHALLENGES {
            return HttpResponse::err(503, "Service Unavailable", "too many pending passkey registrations");
        }
        let pending_for_user = self
            .pending_passkey_regs
            .values()
            .filter(|p| p.npub_hex == npub_key)
            .count();
        if pending_for_user >= passkey::MAX_PENDING_PASSKEY_REGS_PER_NPUB {
            return HttpResponse::err(429, "Too Many Requests", "too many pending passkey registrations for this account");
        }
        let existing_ids = self
            .state
            .passkeys
            .values()
            .filter(|r| r.npub_hex == npub_key)
            .map(|r| r.credential.cred_id.clone())
            .collect();
        let (ccr, reg_state) = match self.passkey_config.start_registration(
            &npub_key,
            &req.handle,
            &req.display_name,
            existing_ids,
        ) {
            Ok(pair) => pair,
            Err(msg) => return HttpResponse::err(400, "Bad Request", msg),
        };
        let mut cid_bytes = [0_u8; 16];
        if getrandom::fill(&mut cid_bytes).is_err() {
            return HttpResponse::err(500, "Internal Server Error", "CSPRNG error");
        }
        let challenge_id = hex::encode(cid_bytes);
        self.pending_passkey_regs.insert(
            challenge_id.clone(),
            passkey::PendingPasskeyReg {
                npub_hex: npub_key,
                reg_state,
                expires_at_utc: now_utc + passkey::PASSKEY_CHALLENGE_TTL_SECS,
            },
        );
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "ok": true,
                "challenge_id": challenge_id,
                "publicKey": ccr.public_key,
            }),
        )
    }

    fn handle_passkey_register_finish(&mut self, body: &[u8], now_utc: i64) -> HttpResponse {
        #[derive(Deserialize)]
        struct Req {
            challenge_id: String,
            credential: webauthn_rs_core::proto::RegisterPublicKeyCredential,
            wrapped_vault_b64: String,
            vault_mode: String,
            #[serde(default)]
            handle: String,
            #[serde(default)]
            display_name: String,
            timestamp_utc: i64,
            pop_sig_hex: String,
        }
        let req: Req = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        // Unconditionally consume the single-use registration challenge on first attempt.
        let Some(pending) = self.pending_passkey_regs.remove(req.challenge_id.trim()) else {
            return HttpResponse::err(401, "Unauthorized", "passkey challenge expired or already used");
        };
        if pending.expires_at_utc <= now_utc {
            return HttpResponse::err(401, "Unauthorized", "passkey challenge expired");
        }
        if (now_utc - req.timestamp_utc).abs() > passkey::PASSKEY_POP_SKEW_SECS {
            return HttpResponse::err(401, "Unauthorized", "passkey finish timestamp expired");
        }
        if let Err(msg) = passkey::validate_passkey_vault_envelope(&req.wrapped_vault_b64, &req.vault_mode) {
            return HttpResponse::err(400, "Bad Request", msg);
        }
        let pk_bytes = match hex::decode(&pending.npub_hex) {
            Ok(b) if b.len() == 32 => {
                let mut arr = [0_u8; 32];
                arr.copy_from_slice(&b);
                arr
            }
            _ => return HttpResponse::err(400, "Bad Request", "invalid npub_hex"),
        };
        let vault_sha_hex = hex::encode(Sha256::digest(req.wrapped_vault_b64.as_bytes()));
        let digest = passkey::passkey_reg_finish_pop_digest(
            &pending.npub_hex,
            req.challenge_id.trim(),
            &vault_sha_hex,
            req.timestamp_utc,
        );
        if !verify_sig_hex(&pk_bytes, &digest, &req.pop_sig_hex) {
            return HttpResponse::err(401, "Unauthorized", "invalid passkey proof-of-possession signature");
        }
        if self.state.revoked_npubs.contains(&pending.npub_hex) {
            return HttpResponse::err(403, "Forbidden", "identity has been permanently revoked");
        }
        if self.state.suspended_npubs.contains(&pending.npub_hex) {
            return HttpResponse::err(403, "Forbidden", "account is temporarily suspended by operator");
        }
        let cred = match self.passkey_config.finish_registration(&req.credential, &pending.reg_state) {
            Ok(c) => c,
            Err(msg) => return HttpResponse::err(401, "Unauthorized", msg),
        };
        let cred_id_b64url = passkey::cred_id_to_b64url(cred.cred_id.as_slice());
        let is_same_user_update = match self.state.passkeys.get(&cred_id_b64url) {
            Some(existing) if existing.npub_hex != pending.npub_hex => {
                return HttpResponse::err(409, "Conflict", "passkey credential already linked to another account");
            }
            Some(_) => true,
            None => false,
        };
        if !is_same_user_update {
            if self.state.passkeys.len() >= passkey::MAX_PASSKEY_CREDENTIALS {
                return HttpResponse::err(503, "Service Unavailable", "passkey storage capacity reached");
            }
            let user_count = self
                .state
                .passkeys
                .values()
                .filter(|r| r.npub_hex == pending.npub_hex)
                .count();
            if user_count >= passkey::MAX_PASSKEYS_PER_NPUB {
                return HttpResponse::err(429, "Too Many Requests", "maximum passkeys reached for this account");
            }
        }
        let safe_handle = self
            .state
            .npub_to_handle
            .get(&pending.npub_hex)
            .map(|h| format!("@{h}"))
            .unwrap_or_else(|| req.handle.trim().chars().take(40).collect());
        let safe_display: String = req.display_name.trim().chars().take(64).collect();

        let mut next = self.state.clone();
        next.passkeys.insert(
            cred_id_b64url.clone(),
            passkey::StoredPasskeyRecord {
                cred_id_b64url: cred_id_b64url.clone(),
                npub_hex: pending.npub_hex.clone(),
                credential: cred,
                handle: safe_handle,
                display_name: safe_display,
                vault_mode: req.vault_mode.clone(),
                wrapped_vault_b64: req.wrapped_vault_b64,
                registered_at_utc: now_utc,
                last_used_at_utc: now_utc,
            },
        );
        if let Err(e) = self.persist_state(&next) {
            return HttpResponse::err(500, "Internal Server Error", e.to_string());
        }
        self.state = next;
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "ok": true,
                "credential_id": cred_id_b64url,
                "rp_id": self.passkey_config.rp_id,
                "vault_mode": req.vault_mode,
            }),
        )
    }

    fn handle_passkey_login_start(
        &mut self,
        headers: &BTreeMap<String, String>,
        now_utc: i64,
    ) -> HttpResponse {
        let bucket_key = headers
            .get("x-real-ip")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.len() <= 64)
            .unwrap_or_else(|| "global".to_string());
        if self.passkey_login_buckets.len() >= passkey::MAX_PASSKEY_LOGIN_BUCKETS
            && !self.passkey_login_buckets.contains_key(&bucket_key)
        {
            self.passkey_login_buckets
                .retain(|_, (win_start, _)| now_utc - *win_start < 60);
            if self.passkey_login_buckets.len() >= passkey::MAX_PASSKEY_LOGIN_BUCKETS {
                return HttpResponse::err(429, "Too Many Requests", "too many passkey sign-in attempts; wait a minute");
            }
        }
        let entry = self
            .passkey_login_buckets
            .entry(bucket_key)
            .or_insert((now_utc, 0));
        if now_utc - entry.0 >= 60 {
            *entry = (now_utc, 1);
        } else if entry.1 >= passkey::MAX_PASSKEY_LOGIN_STARTS_PER_MIN {
            return HttpResponse::err(429, "Too Many Requests", "too many passkey sign-in attempts; wait a minute");
        } else {
            entry.1 += 1;
        }
        if self.pending_passkey_auths.len() >= passkey::MAX_PENDING_PASSKEY_CHALLENGES {
            return HttpResponse::err(503, "Service Unavailable", "too many pending passkey sign-ins");
        }
        let (rcr, auth_state) = match self.passkey_config.start_discoverable_authentication() {
            Ok(pair) => pair,
            Err(msg) => return HttpResponse::err(500, "Internal Server Error", msg),
        };
        let mut cid_bytes = [0_u8; 16];
        if getrandom::fill(&mut cid_bytes).is_err() {
            return HttpResponse::err(500, "Internal Server Error", "CSPRNG error");
        }
        let challenge_id = hex::encode(cid_bytes);
        self.pending_passkey_auths.insert(
            challenge_id.clone(),
            passkey::PendingPasskeyAuth {
                auth_state,
                expires_at_utc: now_utc + passkey::PASSKEY_CHALLENGE_TTL_SECS,
            },
        );
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "ok": true,
                "challenge_id": challenge_id,
                "publicKey": rcr.public_key,
            }),
        )
    }

    fn handle_passkey_login_finish(&mut self, body: &[u8], now_utc: i64) -> HttpResponse {
        #[derive(Deserialize)]
        struct Req {
            challenge_id: String,
            credential: webauthn_rs_core::proto::PublicKeyCredential,
        }
        let req: Req = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => return HttpResponse::err(400, "Bad Request", e.to_string()),
        };
        // Unconditionally consume the single-use login challenge on first attempt.
        let Some(pending) = self.pending_passkey_auths.remove(req.challenge_id.trim()) else {
            return HttpResponse::err(401, "Unauthorized", "passkey challenge expired or already used");
        };
        if pending.expires_at_utc <= now_utc {
            return HttpResponse::err(401, "Unauthorized", "passkey challenge expired");
        }
        let cred_id_b64url = passkey::cred_id_to_b64url(req.credential.raw_id.as_slice());
        let Some(stored) = self.state.passkeys.get(&cred_id_b64url).cloned() else {
            return HttpResponse::json(
                404,
                "Not Found",
                &serde_json::json!({
                    "ok": false,
                    "code": "credential_not_found",
                    "error": "This passkey isn't linked for cross-device sign-in yet.",
                }),
            );
        };
        if self.state.revoked_npubs.contains(&stored.npub_hex) {
            return HttpResponse::err(403, "Forbidden", "identity has been permanently revoked");
        }
        if self.state.suspended_npubs.contains(&stored.npub_hex) {
            return HttpResponse::err(403, "Forbidden", "account is temporarily suspended by operator");
        }
        let auth_res = match self.passkey_config.finish_discoverable_authentication(
            &req.credential,
            &pending.auth_state,
            &stored.credential,
        ) {
            Ok(r) => r,
            Err(msg) => return HttpResponse::err(401, "Unauthorized", msg),
        };
        if !auth_res.user_verified() {
            return HttpResponse::err(
                401,
                "Unauthorized",
                "passkey assertion missing required user verification",
            );
        }
        let needs_persist = auth_res.needs_update();
        if needs_persist {
            let mut next = self.state.clone();
            if let Some(entry) = next.passkeys.get_mut(&cred_id_b64url) {
                entry.credential.counter = auth_res.counter();
                entry.credential.backup_eligible = auth_res.backup_eligible();
                entry.credential.backup_state = auth_res.backup_state();
                entry.last_used_at_utc = now_utc;
            }
            if let Err(e) = self.persist_state(&next) {
                return HttpResponse::err(500, "Internal Server Error", e.to_string());
            }
            self.state = next;
        } else if let Some(entry) = self.state.passkeys.get_mut(&cred_id_b64url) {
            entry.last_used_at_utc = now_utc;
        }
        let canonical_handle = self
            .state
            .npub_to_handle
            .get(&stored.npub_hex)
            .map(|h| format!("@{h}"))
            .unwrap_or(stored.handle);
        HttpResponse::json(
            200,
            "OK",
            &serde_json::json!({
                "ok": true,
                "npub_hex": stored.npub_hex,
                "handle": canonical_handle,
                "display_name": stored.display_name,
                "vault_mode": stored.vault_mode,
                "wrapped_vault_b64": stored.wrapped_vault_b64,
                "rp_id": self.passkey_config.rp_id,
            }),
        )
    }
}

#[cfg(test)]
mod wave1_onboarding_tests {
    use super::*;
    use civic_crypto_frostr::prelude::{produce_deterministic_zklogin_proof, ZkLoginWitness};
    use k256::schnorr::SigningKey;

    #[test]
    fn handle_claim_nip05_and_self_attacks() {
        let mut svc = GuardianCosignerService::new_in_memory().unwrap();
        let now = 1_800_000_000_i64;
        // Reserved handle rejected
        let r_res = svc.handle_http_request("GET", "/handles/check?name=mayor", &[], now);
        assert_eq!(r_res.status_code, 200);
        let j_res: serde_json::Value = serde_json::from_slice(&r_res.body).unwrap();
        assert_eq!(j_res["available"], false);

        // Valid claim with BIP-340 PoP succeeds
        let sk_bytes = [7_u8; 32];
        let sk = SigningKey::from_bytes((&sk_bytes).into()).unwrap();
        let npub_hex = hex::encode(sk.verifying_key().to_bytes());
        let digest: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"SION-HANDLE-CLAIM-V1|asha|");
            h.update(npub_hex.as_bytes());
            h.update(b"|");
            h.update(now.to_be_bytes());
            h.finalize().into()
        };
        let sig_hex = hex::encode(sk.sign_raw(&digest, &[0_u8; 32]).unwrap().to_bytes());
        let ch1 = svc.altcha_store.create_challenge(now).unwrap();
        let altcha1 = altcha::solve_for_test(&ch1);
        let body = serde_json::to_vec(&serde_json::json!({
            "handle": "asha",
            "npub_hex": npub_hex,
            "ts_utc": now,
            "sig_hex": sig_hex,
            "altcha": altcha1,
        }))
        .unwrap();
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &body, now).status_code, 200);
        // Replaying same ALTCHA payload fails 401
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &body, now).status_code, 401);

        // Missing ALTCHA fails closed (400)
        let missing_altcha = serde_json::to_vec(&serde_json::json!({
            "handle": "asha_no_pow",
            "npub_hex": npub_hex,
            "ts_utc": now,
            "sig_hex": sig_hex,
        }))
        .unwrap();
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &missing_altcha, now).status_code, 400);

        // signup_proof_token verification: valid Signup succeeds, tampered & Admin fail 401
        let (signup_tok, _) = svc.otp_store.issue_altcha_fallback_token("asha@example.com", now);
        let ch_sp = svc.altcha_store.create_challenge(now).unwrap();
        let ok_proof_body = serde_json::to_vec(&serde_json::json!({
            "handle": "asha",
            "npub_hex": npub_hex,
            "ts_utc": now + 1,
            "sig_hex": hex::encode(sk.sign_raw(&{
                let mut h = Sha256::new();
                h.update(b"SION-HANDLE-CLAIM-V1|asha|");
                h.update(npub_hex.as_bytes());
                h.update(b"|");
                h.update((now + 1).to_be_bytes());
                let d: [u8; 32] = h.finalize().into();
                d
            }, &[0_u8; 32]).unwrap().to_bytes()),
            "altcha": altcha::solve_for_test(&ch_sp),
            "signup_proof_token": signup_tok,
        }))
        .unwrap();
        let ok_sp_res = svc.handle_http_request("POST", "/handles/claim", &ok_proof_body, now + 1);
        assert_eq!(ok_sp_res.status_code, 200);
        let ok_sp_j: serde_json::Value = serde_json::from_slice(&ok_sp_res.body).unwrap();
        assert_eq!(ok_sp_j["signup_proof_verified"], true);

        let sig_hex_2 = hex::encode(sk.sign_raw(&{
            let mut h = Sha256::new();
            h.update(b"SION-HANDLE-CLAIM-V1|asha|");
            h.update(npub_hex.as_bytes());
            h.update(b"|");
            h.update((now + 2).to_be_bytes());
            let d: [u8; 32] = h.finalize().into();
            d
        }, &[0_u8; 32]).unwrap().to_bytes());
        let ch_bad = svc.altcha_store.create_challenge(now + 2).unwrap();
        let bad_proof_body = serde_json::to_vec(&serde_json::json!({
            "handle": "asha",
            "npub_hex": npub_hex,
            "ts_utc": now + 2,
            "sig_hex": sig_hex_2,
            "altcha": altcha::solve_for_test(&ch_bad),
            "signup_proof_token": format!("{signup_tok}x"),
        }))
        .unwrap();
        let bad_sp_res = svc.handle_http_request("POST", "/handles/claim", &bad_proof_body, now + 2);
        assert_eq!(bad_sp_res.status_code, 401);
        assert!(String::from_utf8_lossy(&bad_sp_res.body).contains("signup verification proof"));

        let admin_code = svc.otp_store.issue_code("admin@siranetwork.org", smtp_otp::OtpPurpose::Admin, now + 2).unwrap();
        let admin_tok = svc.otp_store.verify_code("admin@siranetwork.org", &admin_code, smtp_otp::OtpPurpose::Admin, now + 2).unwrap();
        let ch_adm = svc.altcha_store.create_challenge(now + 2).unwrap();
        let wrong_purpose_body = serde_json::to_vec(&serde_json::json!({
            "handle": "asha",
            "npub_hex": npub_hex,
            "ts_utc": now + 2,
            "sig_hex": sig_hex_2,
            "altcha": altcha::solve_for_test(&ch_adm),
            "signup_proof_token": admin_tok,
        }))
        .unwrap();
        let wp_res = svc.handle_http_request("POST", "/handles/claim", &wrong_purpose_body, now + 2);
        assert_eq!(wp_res.status_code, 401);
        assert!(String::from_utf8_lossy(&wp_res.body).contains("signup verification proof"));

        // NIP-05 lookup returns exact npub
        let wk = svc.handle_http_request("GET", "/.well-known/nostr.json?name=asha", &[], now);
        assert_eq!(wk.status_code, 200);
        let wk_j: serde_json::Value = serde_json::from_slice(&wk.body).unwrap();
        assert_eq!(wk_j["names"]["asha"], npub_hex);

        // Check taken returns suggestions
        let chk = svc.handle_http_request("GET", "/handles/check?name=asha", &[], now);
        let chk_j: serde_json::Value = serde_json::from_slice(&chk.body).unwrap();
        assert_eq!(chk_j["available"], false);
        assert!(!chk_j["suggestions"].as_array().unwrap().is_empty());

        // Rival claiming same handle fails 409; expired timestamp fails 401; forged sig fails 401
        let sk2 = SigningKey::from_bytes((&[9_u8; 32]).into()).unwrap();
        let npub2 = hex::encode(sk2.verifying_key().to_bytes());
        let digest2: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"SION-HANDLE-CLAIM-V1|asha|");
            h.update(npub2.as_bytes());
            h.update(b"|");
            h.update(now.to_be_bytes());
            h.finalize().into()
        };
        let sig2 = hex::encode(sk2.sign_raw(&digest2, &[0_u8; 32]).unwrap().to_bytes());
        let altcha2 = altcha::solve_for_test(&svc.altcha_store.create_challenge(now).unwrap());
        let rival = serde_json::to_vec(&serde_json::json!({
            "handle": "asha", "npub_hex": npub2, "ts_utc": now, "sig_hex": sig2, "altcha": altcha2,
        }))
        .unwrap();
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &rival, now).status_code, 409);

        let altcha3 = altcha::solve_for_test(&svc.altcha_store.create_challenge(now).unwrap());
        let expired = serde_json::to_vec(&serde_json::json!({
            "handle": "asha2", "npub_hex": npub2, "ts_utc": now - 900, "sig_hex": sig2, "altcha": altcha3,
        }))
        .unwrap();
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &expired, now).status_code, 401);

        let altcha4 = altcha::solve_for_test(&svc.altcha_store.create_challenge(now).unwrap());
        let forged = serde_json::to_vec(&serde_json::json!({
            "handle": "asha2", "npub_hex": npub2, "ts_utc": now, "sig_hex": "00".repeat(64), "altcha": altcha4,
        }))
        .unwrap();
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &forged, now).status_code, 401);
    }

    #[test]
    fn email_otp_altcha_fallback_is_signup_only_and_admin_fails_closed() {
        let mut svc = GuardianCosignerService::new_in_memory().unwrap();
        svc.smtp_config.user.clear();
        svc.smtp_config.app_password.clear();
        svc.smtp_config.admin_emails = vec!["admin@example.org".to_string()];
        let now = 1_767_000_000_i64;

        // 1. Admin OTP NEVER falls back when SMTP is unconfigured (fail closed 503).
        let admin_res = svc.issue_email_otp("admin@example.org", "admin", now);
        assert!(admin_res.is_err());
        assert_eq!(admin_res.unwrap_err().status_code, 503);

        // 2. Non-admin email rejected 403 for admin purpose.
        let non_admin = svc.issue_email_otp("user@example.org", "admin", now);
        assert_eq!(non_admin.unwrap_err().status_code, 403);

        // 3. Signup fallback requires valid email, mints valid Signup proof, NEVER valid as Admin!
        assert_eq!(svc.issue_signup_altcha_fallback("bad@@email", now).unwrap_err().status_code, 400);
        let (tok, prefix) = svc.issue_signup_altcha_fallback("citizen@example.org", now).unwrap();
        assert_eq!(prefix.len(), 16);
        assert!(svc.otp_store.verify_signed_token(&tok, smtp_otp::OtpPurpose::Signup, now));
        assert!(!svc.otp_store.verify_signed_token(&tok, smtp_otp::OtpPurpose::Admin, now));
        assert!(!svc.otp_store.verify_signed_token(&tok, smtp_otp::OtpPurpose::Signup, now + smtp_otp::SIGNUP_PROOF_TTL_SECS + 1));
    }

    #[test]
    fn qr_pair_single_use_ttl_and_bounds() {
        let mut svc = GuardianCosignerService::new_in_memory().unwrap();
        let now = 1_800_000_000_i64;
        let secret_tok = "tok-random-12345";
        let tok_sha = hex::encode(Sha256::digest(secret_tok.as_bytes()));
        let bad_big = serde_json::to_vec(&serde_json::json!({
            "ciphertext_b64": BASE64.encode(vec![1_u8; 30_000]),
            "claim_token_sha256": tok_sha,
        }))
        .unwrap();
        assert_eq!(svc.handle_http_request("POST", "/pair/create", &bad_big, now).status_code, 413);

        let ct = BASE64.encode(b"e2e-encrypted-payload");
        let create = serde_json::to_vec(&serde_json::json!({
            "ciphertext_b64": ct,
            "claim_token_sha256": tok_sha,
        }))
        .unwrap();
        let cr = svc.handle_http_request("POST", "/pair/create", &create, now);
        assert_eq!(cr.status_code, 200);
        let pair_id = serde_json::from_slice::<serde_json::Value>(&cr.body).unwrap()["pair_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Wrong token rejected
        let bad_tok = serde_json::to_vec(&serde_json::json!({
            "pair_id": pair_id, "claim_token": "wrong",
        }))
        .unwrap();
        assert_eq!(svc.handle_http_request("POST", "/pair/claim", &bad_tok, now).status_code, 401);

        // First real claim succeeds
        let ok_claim = serde_json::to_vec(&serde_json::json!({
            "pair_id": pair_id, "claim_token": secret_tok,
        }))
        .unwrap();
        let cl = svc.handle_http_request("POST", "/pair/claim", &ok_claim, now);
        assert_eq!(cl.status_code, 200);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&cl.body).unwrap()["ciphertext_b64"],
            ct
        );
        // Second claim fails closed (single-use)
        assert_eq!(svc.handle_http_request("POST", "/pair/claim", &ok_claim, now).status_code, 404);
    }

    #[test]
    fn zklogin_always_fails_closed_until_rs256_wired() {
        let mut svc = GuardianCosignerService::new_in_memory().unwrap();
        let now = 1_800_000_000_i64;
        assert_eq!(svc.handle_http_request("POST", "/zklogin/verify", b"{}", now).status_code, 503);

        let aud = "12345.apps.googleusercontent.com";
        svc.set_oidc_google_client_id(Some(aud.to_string()));
        let jwk_digest = [3_u8; 32];
        let witness = ZkLoginWitness {
            issuer: "https://accounts.google.com".to_string(),
            audience: aud.to_string(),
            subject_sub: "google-sub-opaque-123".to_string(),
            user_privacy_salt: [5_u8; 32],
            jwt_nonce_randomness: [7_u8; 16],
            jwk_modulus_sha256: jwk_digest,
            kid: "kid-1".to_string(),
        };
        let proof = produce_deterministic_zklogin_proof(&witness, [9_u8; 32], now + 3600).unwrap();
        let req_body = serde_json::to_vec(&serde_json::json!({ "zk_login_proof": proof })).unwrap();
        let jwk = OidcPublicJwkRecord {
            issuer: "https://accounts.google.com".to_string(),
            kid: "kid-1".to_string(),
            jwk_modulus_sha256: jwk_digest,
            expires_at_utc: now + 7200,
        };
        svc.set_oidc_pinned_jwks(vec![jwk]);
        // Even with client ID + legacy pinned JWK only (no RSA RS256 JWKS loaded), fails closed 503
        assert_eq!(svc.handle_http_request("POST", "/zklogin/verify", &req_body, now).status_code, 503);

        // Single-flight cooldown: failed refresh attempt blocks retries for 60s
        assert!(svc.begin_google_jwks_refresh(now, Some("missing-kid")));
        assert!(!svc.begin_google_jwks_refresh(now, Some("missing-kid")));
        assert!(!svc.begin_google_jwks_refresh(now + 30, Some("missing-kid")));
        assert!(svc.begin_google_jwks_refresh(now + 60, Some("missing-kid")));

        // /auth/google/config returns enabled=true with CSPRNG nonce & state when client ID is set
        let cfg_res = svc.handle_http_request("GET", "/auth/google/config", &[], now);
        assert_eq!(cfg_res.status_code, 200);
        let cfg_j: serde_json::Value = serde_json::from_slice(&cfg_res.body).unwrap();
        assert_eq!(cfg_j["enabled"], true);
        assert_eq!(cfg_j["nonce"].as_str().unwrap().len(), 32);
        assert_eq!(cfg_j["state"].as_str().unwrap().len(), 32);

        // Forged nonce fails closed 401 when RSA JWKS are loaded
        svc.set_oidc_google_jwks(
            vec![oidc_google::GoogleRsaJwk {
                kid: "k1".to_string(),
                kty: "RSA".to_string(),
                n: "AAAA".to_string(),
                e: "AQAB".to_string(),
                alg: Some("RS256".to_string()),
            }],
            now,
        );
        let bad_body = serde_json::to_vec(&serde_json::json!({
            "id_token": "a.b.c",
            "nonce": "0".repeat(32),
        }))
        .unwrap();
        assert_eq!(svc.handle_http_request("POST", "/zklogin/verify", &bad_body, now).status_code, 401);
        // Valid issued nonce with malformed token fails 401 AND consumes nonce (single-use)
        let real_nonce = cfg_j["nonce"].as_str().unwrap();
        let replay_body = serde_json::to_vec(&serde_json::json!({
            "id_token": "a.b.c",
            "nonce": real_nonce,
        }))
        .unwrap();
        assert_eq!(svc.handle_http_request("POST", "/zklogin/verify", &replay_body, now).status_code, 401);
        assert!(!svc.oidc_pending_nonces.contains_key(real_nonce));
    }

    #[test]
    fn nip05_blocks_bulk_enumeration_and_decodes_encoded_at() {
        let mut svc = GuardianCosignerService::new_in_memory().unwrap();
        let now = 1_800_000_000_i64;
        let sk_bytes = [11_u8; 32];
        let sk = SigningKey::from_bytes((&sk_bytes).into()).unwrap();
        let npub_hex = hex::encode(sk.verifying_key().to_bytes());
        let digest: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"SION-HANDLE-CLAIM-V1|meera|");
            h.update(npub_hex.as_bytes());
            h.update(b"|");
            h.update(now.to_be_bytes());
            h.finalize().into()
        };
        let sig_hex = hex::encode(sk.sign_raw(&digest, &[0_u8; 32]).unwrap().to_bytes());
        let a1 = altcha::solve_for_test(&svc.altcha_store.create_challenge(now).unwrap());
        let body = serde_json::to_vec(&serde_json::json!({
            "handle": "meera", "npub_hex": npub_hex, "ts_utc": now, "sig_hex": sig_hex, "altcha": a1,
        })).unwrap();
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &body, now).status_code, 200);
        // Replayed exact same ALTCHA fails 401
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &body, now).status_code, 401);
        // Fresh ALTCHA + replayed same timestamp fails 409
        let a2 = altcha::solve_for_test(&svc.altcha_store.create_challenge(now).unwrap());
        let body2 = serde_json::to_vec(&serde_json::json!({
            "handle": "meera", "npub_hex": npub_hex, "ts_utc": now, "sig_hex": sig_hex, "altcha": a2,
        })).unwrap();
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &body2, now).status_code, 409);

        // Signup email-otp requires ALTCHA (400 missing, 401 replayed, 503 when SMTP unset after valid PoW)
        let otp_missing = serde_json::to_vec(&serde_json::json!({
            "email": "meera@gmail.com", "purpose": "signup",
        })).unwrap();
        assert_eq!(svc.handle_http_request("POST", "/auth/email-otp/request", &otp_missing, now).status_code, 400);
        let ch_http = svc.handle_http_request("GET", "/auth/altcha/challenge", &[], now);
        assert_eq!(ch_http.status_code, 200);
        let ch_obj: altcha::AltchaChallenge = serde_json::from_slice(&ch_http.body).unwrap();
        let otp_sol = altcha::solve_for_test(&ch_obj);
        let otp_ok = serde_json::to_vec(&serde_json::json!({
            "email": "meera@gmail.com", "purpose": "signup", "altcha": otp_sol,
        })).unwrap();
        assert_eq!(svc.handle_http_request("POST", "/auth/email-otp/request", &otp_ok, now).status_code, 503);
        assert_eq!(svc.handle_http_request("POST", "/auth/email-otp/request", &otp_ok, now).status_code, 401);

        // No ?name= returns empty map (blocks bulk scraping)
        let bulk = svc.handle_http_request("GET", "/.well-known/nostr.json", &[], now);
        let bulk_j: serde_json::Value = serde_json::from_slice(&bulk.body).unwrap();
        assert!(bulk_j["names"].as_object().unwrap().is_empty());

        // URL-encoded %40meera resolves cleanly
        let dec = svc.handle_http_request("GET", "/.well-known/nostr.json?name=%40meera", &[], now);
        let dec_j: serde_json::Value = serde_json::from_slice(&dec.body).unwrap();
        assert_eq!(dec_j["names"]["meera"], npub_hex);
    }

    #[test]
    fn admin_user_lifecycle_and_reserved_handles() {
        let mut svc = GuardianCosignerService::new_in_memory().unwrap();
        let now = 1_800_000_000_i64;
        assert_eq!(svc.handle_http_request("GET", "/admin/users", &[], now).status_code, 503);

        svc.set_admin_token(Some("owner-test-token-123456".to_string()));
        let mut bad_hdr = BTreeMap::new();
        bad_hdr.insert("x-sion-admin-token".to_string(), "wrong".to_string());
        assert_eq!(svc.handle_http_request_with_headers("GET", "/admin/users", &[], &bad_hdr, now).status_code, 401);

        let mut hdr = BTreeMap::new();
        hdr.insert("x-sion-admin-token".to_string(), "owner-test-token-123456".to_string());
        let npub = "aa".repeat(32);

        let deny_res = serde_json::to_vec(&serde_json::json!({
            "npub_hex": npub, "new_handle": "sira", "allow_reserved": false,
        })).unwrap();
        assert_eq!(svc.handle_http_request_with_headers("POST", "/admin/handles/reassign", &deny_res, &hdr, now).status_code, 409);

        let ok_res = serde_json::to_vec(&serde_json::json!({
            "npub_hex": npub, "new_handle": "sira", "allow_reserved": true,
        })).unwrap();
        assert_eq!(svc.handle_http_request_with_headers("POST", "/admin/handles/reassign", &ok_res, &hdr, now).status_code, 200);

        let susp = serde_json::to_vec(&serde_json::json!({ "npub_hex": npub, "suspended": true })).unwrap();
        assert_eq!(svc.handle_http_request_with_headers("POST", "/admin/users/suspend", &susp, &hdr, now).status_code, 200);
        let list_j: serde_json::Value = serde_json::from_slice(&svc.handle_http_request_with_headers("GET", "/admin/users", &[], &hdr, now).body).unwrap();
        assert_eq!(list_j["users"][0]["suspended"], true);
        assert_eq!(list_j["users"][0]["handle"], "@sira");

        let add_r = serde_json::to_vec(&serde_json::json!({ "action": "add", "handle": "delhi_civic" })).unwrap();
        assert_eq!(svc.handle_http_request_with_headers("POST", "/admin/reserved-handles", &add_r, &hdr, now).status_code, 200);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&svc.handle_http_request("GET", "/handles/check?name=delhi_civic", &[], now).body).unwrap()["available"], false);
        let rel_r = serde_json::to_vec(&serde_json::json!({ "action": "release", "handle": "delhi_civic" })).unwrap();
        assert_eq!(svc.handle_http_request_with_headers("POST", "/admin/reserved-handles", &rel_r, &hdr, now).status_code, 200);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&svc.handle_http_request("GET", "/handles/check?name=delhi_civic", &[], now).body).unwrap()["available"], true);

        let del = serde_json::to_vec(&serde_json::json!({ "npub_hex": npub })).unwrap();
        assert_eq!(svc.handle_http_request_with_headers("POST", "/admin/users/delete", &del, &hdr, now).status_code, 200);
        let after_j: serde_json::Value = serde_json::from_slice(&svc.handle_http_request_with_headers("GET", "/admin/users", &[], &hdr, now).body).unwrap();
        assert_eq!(after_j["users"][0]["revoked"], true);
        assert!(after_j["users"][0]["handle"].is_null());
    }

    /// Minimal deterministic CBOR encoder helpers for constructing valid ES256 WebAuthn test fixtures.
    fn cbor_uint(out: &mut Vec<u8>, major: u8, n: u64) {
        let m = major << 5;
        if n < 24 {
            out.push(m | (n as u8));
        } else if n <= u8::MAX as u64 {
            out.push(m | 24);
            out.push(n as u8);
        } else if n <= u16::MAX as u64 {
            out.push(m | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            out.push(m | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
    }
    fn cbor_neg(out: &mut Vec<u8>, val: i64) {
        cbor_uint(out, 1, (-1 - val) as u64);
    }
    fn cbor_bytes(out: &mut Vec<u8>, b: &[u8]) {
        cbor_uint(out, 2, b.len() as u64);
        out.extend_from_slice(b);
    }
    fn cbor_text(out: &mut Vec<u8>, s: &str) {
        cbor_uint(out, 3, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }

    fn make_valid_envelope_b64(mode: &str) -> String {
        let json = serde_json::json!({
            "v": 1,
            "mode": mode,
            "salt_b64": BASE64.encode([7_u8; 16]),
            "iv_b64": BASE64.encode([9_u8; 12]),
            "ct_b64": BASE64.encode([42_u8; 32]),
        });
        BASE64.encode(serde_json::to_vec(&json).unwrap())
    }

    #[test]
    fn passkey_sync_roundtrip_and_self_attacks() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

        let mut svc = GuardianCosignerService::new_in_memory().unwrap();
        svc.passkey_config = passkey::PasskeyConfig::default();
        svc.set_admin_token(Some("owner-test-token-123456".to_string()));
        let now = 1_760_000_000_i64;

        let sk = SigningKey::from_bytes(&[0x42_u8; 32].into()).unwrap();
        let npub = hex::encode(sk.verifying_key().to_bytes());
        let sign_hex = |d: &[u8; 32]| hex::encode(sk.sign_raw(d, &[0_u8; 32]).unwrap().to_bytes());

        // Self-attack 1: bad PoP on register/start -> 401
        let bad_start = serde_json::to_vec(&serde_json::json!({
            "npub_hex": npub, "handle": "@alice", "display_name": "Alice",
            "timestamp_utc": now, "pop_sig_hex": "00".repeat(64),
        })).unwrap();
        assert_eq!(svc.handle_http_request("POST", "/auth/passkey/register/start", &bad_start, now).status_code, 401);

        // Valid register/start
        let start_sig = sign_hex(&passkey::passkey_reg_start_pop_digest(&npub, now));
        let start_body = serde_json::to_vec(&serde_json::json!({
            "npub_hex": npub, "handle": "@alice", "display_name": "Alice",
            "timestamp_utc": now, "pop_sig_hex": start_sig,
        })).unwrap();
        let start_resp = svc.handle_http_request("POST", "/auth/passkey/register/start", &start_body, now);
        assert_eq!(start_resp.status_code, 200);
        let start_j: serde_json::Value = serde_json::from_slice(&start_resp.body).unwrap();
        let challenge_id = start_j["challenge_id"].as_str().unwrap().to_string();
        let chal_b64url = start_j["publicKey"]["challenge"].as_str().unwrap().to_string();
        assert_eq!(start_j["publicKey"]["rp"]["id"], "sionhub.com");
        assert!(start_j["publicKey"]["authenticatorSelection"]["authenticatorAttachment"].is_null());

        // Self-attack 2: plaintext / extra field / oversized vault envelope rejected (400)
        assert!(passkey::validate_passkey_vault_envelope("nsec1secret", "pin_vault").is_err());
        let extra_env = BASE64.encode(serde_json::to_vec(&serde_json::json!({
            "v": 1, "mode": "pin_vault",
            "salt_b64": BASE64.encode([1_u8; 16]),
            "iv_b64": BASE64.encode([2_u8; 12]),
            "ct_b64": BASE64.encode([3_u8; 32]),
            "pin": "123456",
        })).unwrap());
        assert!(passkey::validate_passkey_vault_envelope(&extra_env, "pin_vault").is_err());
        assert!(passkey::validate_passkey_vault_envelope(&"A".repeat(40_000), "pin_vault").is_err());

        // Build real ES256 authenticator keypair + WebAuthn "none" attestation object
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let pub_sec1 = kp.public_key().as_ref(); // 0x04 || x(32) || y(32)
        assert_eq!(pub_sec1.len(), 65);
        let x_coord = &pub_sec1[1..33];
        let y_coord = &pub_sec1[33..65];

        let mut cose = Vec::new();
        cbor_uint(&mut cose, 5, 5); // map(5)
        cbor_uint(&mut cose, 0, 1); cbor_uint(&mut cose, 0, 2); // kty: EC2
        cbor_uint(&mut cose, 0, 3); cbor_neg(&mut cose, -7);    // alg: ES256
        cbor_neg(&mut cose, -1); cbor_uint(&mut cose, 0, 1);    // crv: P-256
        cbor_neg(&mut cose, -2); cbor_bytes(&mut cose, x_coord);
        cbor_neg(&mut cose, -3); cbor_bytes(&mut cose, y_coord);

        let cred_id = b"sion-test-cred-0123456789abcdef";
        let rp_id_hash = Sha256::digest(b"sionhub.com");
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_id_hash);
        auth_data.push(0x45); // UP(0x01) | UV(0x04) | AT(0x40)
        auth_data.extend_from_slice(&1_u32.to_be_bytes());
        auth_data.extend_from_slice(&[0_u8; 16]); // AAGUID
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&cose);

        let mut att_obj = Vec::new();
        cbor_uint(&mut att_obj, 5, 3); // map(3)
        cbor_text(&mut att_obj, "fmt"); cbor_text(&mut att_obj, "none");
        cbor_text(&mut att_obj, "attStmt"); cbor_uint(&mut att_obj, 5, 0);
        cbor_text(&mut att_obj, "authData"); cbor_bytes(&mut att_obj, &auth_data);

        let client_data_reg = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.create",
            "challenge": chal_b64url,
            "origin": "https://sionhub.com",
        })).unwrap();
        let cred_id_b64 = B64URL.encode(cred_id);
        let reg_cred_json = serde_json::json!({
            "id": cred_id_b64,
            "rawId": cred_id_b64,
            "type": "public-key",
            "response": {
                "attestationObject": B64URL.encode(&att_obj),
                "clientDataJSON": B64URL.encode(&client_data_reg),
            },
        });
        let env_b64 = make_valid_envelope_b64("pin_vault");
        let env_sha = hex::encode(Sha256::digest(env_b64.as_bytes()));
        let fin_sig = sign_hex(&passkey::passkey_reg_finish_pop_digest(&npub, &challenge_id, &env_sha, now));
        let fin_body = serde_json::to_vec(&serde_json::json!({
            "challenge_id": challenge_id,
            "credential": reg_cred_json,
            "wrapped_vault_b64": env_b64,
            "vault_mode": "pin_vault",
            "handle": "@alice",
            "display_name": "Alice",
            "timestamp_utc": now,
            "pop_sig_hex": fin_sig,
        })).unwrap();
        let fin_resp = svc.handle_http_request("POST", "/auth/passkey/register/finish", &fin_body, now);
        assert_eq!(fin_resp.status_code, 200, "finish failed: {}", String::from_utf8_lossy(&fin_resp.body));

        // Self-attack 3: replayed registration challenge -> 401
        assert_eq!(svc.handle_http_request("POST", "/auth/passkey/register/finish", &fin_body, now).status_code, 401);

        // Self-attack 4: login with unknown credential -> 404 + code=credential_not_found
        let login_start_resp = svc.handle_http_request("POST", "/auth/passkey/login/start", b"{}", now);
        assert_eq!(login_start_resp.status_code, 200);
        let ls1: serde_json::Value = serde_json::from_slice(&login_start_resp.body).unwrap();
        assert_eq!(ls1["publicKey"]["allowCredentials"], serde_json::json!([]));
        let unknown_id = B64URL.encode(b"unknown-cred-id-1234567890");
        let unk_body = serde_json::to_vec(&serde_json::json!({
            "challenge_id": ls1["challenge_id"],
            "credential": {
                "id": unknown_id, "rawId": unknown_id, "type": "public-key",
                "response": {
                    "authenticatorData": B64URL.encode([0_u8; 37]),
                    "clientDataJSON": B64URL.encode(b"{}"),
                    "signature": B64URL.encode([0_u8; 64]),
                },
            },
        })).unwrap();
        let unk_resp = svc.handle_http_request("POST", "/auth/passkey/login/finish", &unk_body, now);
        assert_eq!(unk_resp.status_code, 404);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&unk_resp.body).unwrap()["code"], "credential_not_found");

        // Self-attack 5: valid discoverable login roundtrip + counter advance + replay rejection
        let ls2: serde_json::Value = serde_json::from_slice(&svc.handle_http_request("POST", "/auth/passkey/login/start", b"{}", now).body).unwrap();
        let cid2 = ls2["challenge_id"].as_str().unwrap().to_string();
        let chal2 = ls2["publicKey"]["challenge"].as_str().unwrap().to_string();
        let make_assertion = |origin: &str, ctr: u32, chal: &str| {
            let mut ad = Vec::new();
            ad.extend_from_slice(&rp_id_hash);
            ad.push(0x05); // UP | UV
            ad.extend_from_slice(&ctr.to_be_bytes());
            let cd = serde_json::to_vec(&serde_json::json!({
                "type": "webauthn.get",
                "challenge": chal,
                "origin": origin,
            })).unwrap();
            let cd_hash = Sha256::digest(&cd);
            let mut signed = ad.clone();
            signed.extend_from_slice(&cd_hash);
            let sig = kp.sign(&rng, &signed).unwrap();
            serde_json::json!({
                "id": cred_id_b64,
                "rawId": cred_id_b64,
                "type": "public-key",
                "response": {
                    "authenticatorData": B64URL.encode(&ad),
                    "clientDataJSON": B64URL.encode(&cd),
                    "signature": B64URL.encode(sig.as_ref()),
                    "userHandle": B64URL.encode(hex::decode(&npub).unwrap()),
                },
            })
        };

        // Wrong origin rejected (401)
        let bad_origin_body = serde_json::to_vec(&serde_json::json!({
            "challenge_id": cid2,
            "credential": make_assertion("https://evil.example", 2, &chal2),
        })).unwrap();
        assert_eq!(svc.handle_http_request("POST", "/auth/passkey/login/finish", &bad_origin_body, now).status_code, 401);

        // Fresh valid login succeeds (200) and returns wrapped_vault_b64
        let ls3: serde_json::Value = serde_json::from_slice(&svc.handle_http_request("POST", "/auth/passkey/login/start", b"{}", now).body).unwrap();
        let cid3 = ls3["challenge_id"].as_str().unwrap().to_string();
        let chal3 = ls3["publicKey"]["challenge"].as_str().unwrap().to_string();
        let ok_body = serde_json::to_vec(&serde_json::json!({
            "challenge_id": cid3,
            "credential": make_assertion("https://sionhub.com", 2, &chal3),
        })).unwrap();
        let ok_resp = svc.handle_http_request("POST", "/auth/passkey/login/finish", &ok_body, now);
        assert_eq!(ok_resp.status_code, 200, "login failed: {}", String::from_utf8_lossy(&ok_resp.body));
        let ok_j: serde_json::Value = serde_json::from_slice(&ok_resp.body).unwrap();
        assert_eq!(ok_j["npub_hex"], npub);
        assert_eq!(ok_j["vault_mode"], "pin_vault");
        assert_eq!(ok_j["wrapped_vault_b64"], env_b64);

        // Replayed login challenge -> 401
        assert_eq!(svc.handle_http_request("POST", "/auth/passkey/login/finish", &ok_body, now).status_code, 401);

        // Suspended account blocked (403)
        let mut hdr = BTreeMap::new();
        hdr.insert("x-sion-admin-token".to_string(), "owner-test-token-123456".to_string());
        let susp = serde_json::to_vec(&serde_json::json!({ "npub_hex": npub, "suspended": true })).unwrap();
        assert_eq!(svc.handle_http_request_with_headers("POST", "/admin/users/suspend", &susp, &hdr, now).status_code, 200);
        let ls4: serde_json::Value = serde_json::from_slice(&svc.handle_http_request("POST", "/auth/passkey/login/start", b"{}", now).body).unwrap();
        let susp_body = serde_json::to_vec(&serde_json::json!({
            "challenge_id": ls4["challenge_id"],
            "credential": make_assertion("https://sionhub.com", 3, ls4["publicKey"]["challenge"].as_str().unwrap()),
        })).unwrap();
        assert_eq!(svc.handle_http_request("POST", "/auth/passkey/login/finish", &susp_body, now).status_code, 403);

        // Admin delete purges passkey -> login returns 404
        let del = serde_json::to_vec(&serde_json::json!({ "npub_hex": npub })).unwrap();
        assert_eq!(svc.handle_http_request_with_headers("POST", "/admin/users/delete", &del, &hdr, now).status_code, 200);
        assert_eq!(svc.state.passkeys.len(), 0);

        // Regression test: per-npub pending reg cap (3) & per-IP login/start isolation
        let sk2 = SigningKey::from_bytes(&[0x55_u8; 32].into()).unwrap();
        let npub2 = hex::encode(sk2.verifying_key().to_bytes());
        let s2_sig = hex::encode(sk2.sign_raw(&passkey::passkey_reg_start_pop_digest(&npub2, now), &[0_u8; 32]).unwrap().to_bytes());
        let s2_body = serde_json::to_vec(&serde_json::json!({
            "npub_hex": npub2, "handle": "@bob", "display_name": "Bob",
            "timestamp_utc": now, "pop_sig_hex": s2_sig,
        })).unwrap();
        for _ in 0..passkey::MAX_PENDING_PASSKEY_REGS_PER_NPUB {
            assert_eq!(svc.handle_http_request("POST", "/auth/passkey/register/start", &s2_body, now).status_code, 200);
        }
        assert_eq!(svc.handle_http_request("POST", "/auth/passkey/register/start", &s2_body, now).status_code, 429);

        let mut ip_a = BTreeMap::new();
        ip_a.insert("x-real-ip".to_string(), "198.51.100.10".to_string());
        let mut ip_b = BTreeMap::new();
        ip_b.insert("x-real-ip".to_string(), "198.51.100.20".to_string());
        for _ in 0..passkey::MAX_PASSKEY_LOGIN_STARTS_PER_MIN {
            assert_eq!(svc.handle_http_request_with_headers("POST", "/auth/passkey/login/start", b"{}", &ip_a, now).status_code, 200);
        }
        assert_eq!(svc.handle_http_request_with_headers("POST", "/auth/passkey/login/start", b"{}", &ip_a, now).status_code, 429);
        assert_eq!(svc.handle_http_request_with_headers("POST", "/auth/passkey/login/start", b"{}", &ip_b, now).status_code, 200);
    }

    #[test]
    fn wave_b_suspension_issuer_and_oidc_recovery_guards() {
        let mut svc = GuardianCosignerService::new_in_memory().unwrap();
        let now = 1_767_240_000_i64;
        let sk = SigningKey::from_bytes(&[0x51_u8; 32].into()).unwrap();
        let pk_bytes: [u8; 32] = sk.verifying_key().to_bytes().into();
        let npub_hex = hex::encode(pk_bytes);

        // Suspend user and verify /handles/claim rejects 403
        svc.state.suspended_npubs.insert(npub_hex.clone());
        let ch = svc.altcha_store.create_challenge(now).unwrap();
        let claim_dig: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"SION-HANDLE-CLAIM-V1|wbtst|");
            h.update(npub_hex.as_bytes());
            h.update(b"|");
            h.update(now.to_be_bytes());
            h.finalize().into()
        };
        let claim_body = serde_json::to_vec(&serde_json::json!({
            "handle": "wbtst",
            "npub_hex": npub_hex,
            "ts_utc": now,
            "sig_hex": hex::encode(sk.sign_raw(&claim_dig, &[0x12; 32]).unwrap().to_bytes()),
            "altcha": altcha::solve_for_test(&ch),
        })).unwrap();
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &claim_body, now).status_code, 403);

        // /recovery-enroll rejects non-HTTPS or localhost issuer
        let bad_iss_share = KeySharePackage {
            participant: ParticipantId::CitizenGuardian(1),
            secret_share_bytes: [0x22; 32],
            group_xonly_pubkey: pk_bytes,
        };
        let id_hex = "ab".repeat(32);
        let enroll_msg = recovery_enroll_pop_digest(
            &npub_hex,
            &bad_iss_share.participant.canonical_label(),
            &id_hex,
        );
        let enroll_sig = hex::encode(sk.sign_raw(&enroll_msg, &[0x13; 32]).unwrap().to_bytes());
        svc.state.suspended_npubs.remove(&npub_hex);
        for bad_issuer in [
            "http://accounts.google.com",
            "https://localhost/idp",
            "https://127.0.0.1/idp",
            "https://[::1]/idp",
            "https://accounts.google.com@evil.com",
        ] {
            let req = serde_json::to_vec(&serde_json::json!({
                "npub_hex": npub_hex,
                "guardian_share": bad_iss_share,
                "zk_identity_commitment_hex": id_hex,
                "trusted_provider": { "issuer": bad_issuer, "client_audience": "aud-1" },
                "pinned_jwk": {
                    "issuer": bad_issuer,
                    "kid": "k1",
                    "jwk_modulus_sha256": vec![0_u8; 32],
                    "expires_at_utc": now + 3600
                },
                "enroll_sig_hex": enroll_sig,
            })).unwrap();
            assert_eq!(
                svc.handle_http_request("POST", "/recovery-enroll", &req, now).status_code,
                400,
                "bad issuer should be rejected: {bad_issuer}"
            );
        }

        // Configured OIDC requires verified JWKS match + valid RS256 ID token on /recovery-enroll,
        // binds oidc_sub_commitment, and enforces matching sub on /recovery-sign!
        svc.oidc_google_client_id = Some("test-client-id.apps.googleusercontent.com".to_string());
        svc.oidc_google_issuer = "https://accounts.google.com".to_string();
        let (pkcs8, real_jwk) = oidc_google::tests::make_test_rsa_der();
        let real_n_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&real_jwk.n).unwrap();
        let real_n_sha: [u8; 32] = Sha256::digest(&real_n_bytes).into();
        let real_kid = real_jwk.kid.clone();
        svc.set_oidc_google_jwks(vec![real_jwk], now);

        // Mismatched pinned_jwk modulus -> 401
        let bad_jwk_enroll = serde_json::to_vec(&serde_json::json!({
            "npub_hex": npub_hex,
            "guardian_share": bad_iss_share,
            "zk_identity_commitment_hex": id_hex,
            "trusted_provider": { "issuer": "https://accounts.google.com", "client_audience": "test-client-id.apps.googleusercontent.com" },
            "pinned_jwk": {
                "issuer": "https://accounts.google.com",
                "kid": real_kid,
                "jwk_modulus_sha256": vec![0_u8; 32],
                "expires_at_utc": now + 3600
            },
            "enroll_sig_hex": enroll_sig,
        })).unwrap();
        assert_eq!(svc.handle_http_request("POST", "/recovery-enroll", &bad_jwk_enroll, now).status_code, 401);

        // Missing oidc_id_token -> 401
        let missing_tok_enroll = serde_json::to_vec(&serde_json::json!({
            "npub_hex": npub_hex,
            "guardian_share": bad_iss_share,
            "zk_identity_commitment_hex": id_hex,
            "trusted_provider": { "issuer": "https://accounts.google.com", "client_audience": "test-client-id.apps.googleusercontent.com" },
            "pinned_jwk": {
                "issuer": "https://accounts.google.com",
                "kid": real_kid,
                "jwk_modulus_sha256": real_n_sha.to_vec(),
                "expires_at_utc": now + 3600
            },
            "enroll_sig_hex": enroll_sig,
        })).unwrap();
        assert_eq!(svc.handle_http_request("POST", "/recovery-enroll", &missing_tok_enroll, now).status_code, 401);

        // Valid RS256 Google ID token -> 200 and binds oidc_sub_commitment
        let enroll_nonce = "enroll-nonce-123";
        let good_jwt = oidc_google::tests::sign_jwt(
            &pkcs8,
            serde_json::json!({"alg": "RS256", "kid": real_kid, "typ": "JWT"}),
            serde_json::json!({
                "iss": "https://accounts.google.com",
                "aud": "test-client-id.apps.googleusercontent.com",
                "sub": "google-sub-alice",
                "nonce": enroll_nonce,
                "iat": now - 10,
                "exp": now + 600
            }),
        );
        let good_enroll = serde_json::to_vec(&serde_json::json!({
            "npub_hex": npub_hex,
            "guardian_share": bad_iss_share,
            "zk_identity_commitment_hex": id_hex,
            "trusted_provider": { "issuer": "https://accounts.google.com", "client_audience": "test-client-id.apps.googleusercontent.com" },
            "pinned_jwk": {
                "issuer": "https://accounts.google.com",
                "kid": real_kid,
                "jwk_modulus_sha256": real_n_sha.to_vec(),
                "expires_at_utc": now + 3600
            },
            "enroll_sig_hex": enroll_sig,
            "oidc_id_token": good_jwt,
            "oidc_nonce": enroll_nonce,
        })).unwrap();
        let enroll_resp = svc.handle_http_request("POST", "/recovery-enroll", &good_enroll, now);
        assert_eq!(enroll_resp.status_code, 200);
        let rec = svc.state.recovery.get(&format!("{npub_hex}:1")).expect("enrolled slot");
        assert!(rec.oidc_sub_commitment.is_some(), "recovery record must bind oidc_sub_commitment");

        // Mismatched Google sub on /recovery-sign -> 403 Forbidden
        let nonce_hex = hex::encode([2_u8; 32]);
        let wrong_sub_jwt = oidc_google::tests::sign_jwt(
            &pkcs8,
            serde_json::json!({"alg": "RS256", "kid": real_kid, "typ": "JWT"}),
            serde_json::json!({
                "iss": "https://accounts.google.com",
                "aud": "test-client-id.apps.googleusercontent.com",
                "sub": "google-sub-mallory",
                "nonce": nonce_hex,
                "iat": now - 10,
                "exp": now + 600
            }),
        );
        let rs_wrong_sub = serde_json::to_vec(&serde_json::json!({
            "step": "round1",
            "npub_hex": npub_hex,
            "guardian_index": 1,
            "oidc_id_token": wrong_sub_jwt,
            "zk_login_proof": {
                "public_inputs": {
                    "circuit_id": "zk_login_oidc_v2",
                    "issuer": "https://accounts.google.com",
                    "kid": real_kid,
                    "jwk_modulus_sha256": real_n_sha.to_vec(),
                    "ephemeral_session_pubkey": vec![1_u8; 32],
                    "max_epoch_utc": now + 600,
                    "expected_oidc_nonce_hash": vec![2_u8; 32],
                    "zk_identity_commitment": vec![0xab_u8; 32]
                },
                "randomness_commitment": vec![3_u8; 32],
                "audience_commitment": vec![4_u8; 32],
                "ultraplonk_proof_bytes": vec![5_u8; 64]
            },
            "expected_ephemeral_pubkey_hex": "01".repeat(32),
            "ephemeral_sig_hex": "00".repeat(64)
        })).unwrap();
        assert_eq!(svc.handle_http_request("POST", "/recovery-sign", &rs_wrong_sub, now).status_code, 403);
        let rs_missing_tok = serde_json::to_vec(&serde_json::json!({
            "step": "round1",
            "npub_hex": npub_hex,
            "guardian_index": 1,
            "zk_login_proof": {
                "public_inputs": {
                    "circuit_id": "zk_login_oidc_v2",
                    "issuer": "https://accounts.google.com",
                    "kid": "k1",
                    "jwk_modulus_sha256": vec![0_u8; 32],
                    "ephemeral_session_pubkey": vec![1_u8; 32],
                    "max_epoch_utc": now + 600,
                    "expected_oidc_nonce_hash": vec![2_u8; 32],
                    "zk_identity_commitment": vec![0xab_u8; 32]
                },
                "randomness_commitment": vec![3_u8; 32],
                "audience_commitment": vec![4_u8; 32],
                "ultraplonk_proof_bytes": vec![5_u8; 64]
            },
            "expected_ephemeral_pubkey_hex": "01".repeat(32),
            "ephemeral_sig_hex": "00".repeat(64)
        })).unwrap();
        assert_eq!(svc.handle_http_request("POST", "/recovery-sign", &rs_missing_tok, now).status_code, 401);
    }

    #[test]
    fn lookup_handle_by_pubkey_reflects_admin_reassignment_and_rejects_bad_hex() {
        let dir = format!("/tmp/guardian-test-lookup-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = GuardianCosignerService::open(Path::new(&dir)).unwrap();
        svc.set_role(GuardianRole::CombinedDev);
        svc.admin_token = Some("adm-secret-token-for-test-1234567890".to_string());
        let mut admin_hdrs = BTreeMap::new();
        admin_hdrs.insert("x-sion-admin-token".to_string(), "adm-secret-token-for-test-1234567890".to_string());
        let now = 1_767_240_000_i64;

        // Bad hex -> 400 on both dispatchers
        assert_eq!(
            svc.handle_read_only_http_request("GET", "/handles/by-pubkey?pubkey=not-hex", &BTreeMap::new(), now)
                .unwrap()
                .status_code,
            400
        );
        assert_eq!(
            svc.handle_http_request("GET", "/handles/by-pubkey?pubkey=short", &[], now).status_code,
            400
        );

        // Valid unassigned pubkey -> 200 found: false
        let npub = "ab".repeat(32);
        let miss = svc
            .handle_read_only_http_request("GET", &format!("/handles/by-pubkey?pubkey={npub}"), &BTreeMap::new(), now)
            .unwrap();
        assert_eq!(miss.status_code, 200);
        let miss_v: serde_json::Value = serde_json::from_slice(&miss.body).unwrap();
        assert_eq!(miss_v["ok"], true);
        assert_eq!(miss_v["found"], false);
        assert!(miss_v["handle"].is_null());

        // Admin reassigns reserved handle -> 200 found: true with authoritative handle & nip05
        let reassign_body = serde_json::to_vec(&serde_json::json!({
            "npub_hex": npub,
            "new_handle": "siranetwork",
            "allow_reserved": true,
            "force_transfer": true
        })).unwrap();
        assert_eq!(
            svc.handle_http_request_with_headers("POST", "/admin/handles/reassign", &reassign_body, &admin_hdrs, now)
                .status_code,
            200
        );

        let hit_ro = svc
            .handle_read_only_http_request("GET", &format!("/handles/by-pubkey?pubkey={}", npub.to_uppercase()), &BTreeMap::new(), now)
            .unwrap();
        assert_eq!(hit_ro.status_code, 200);
        let hit_v: serde_json::Value = serde_json::from_slice(&hit_ro.body).unwrap();
        assert_eq!(hit_v["ok"], true);
        assert_eq!(hit_v["found"], true);
        assert_eq!(hit_v["handle"], "siranetwork");
        assert_eq!(hit_v["nip05"], "siranetwork@siranetwork.org");
        assert_eq!(hit_v["npub_hex"], npub);

        let hit_rw = svc.handle_http_request("GET", &format!("/handles/by-pubkey?pubkey={npub}"), &[], now);
        assert_eq!(hit_rw.status_code, 200);
        let hit_rw_v: serde_json::Value = serde_json::from_slice(&hit_rw.body).unwrap();
        assert_eq!(hit_rw_v["handle"], "siranetwork");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave_d1_double_prefix_public_origin_and_signup_proof_replay_guards() {
        let mut svc = GuardianCosignerService::new_in_memory().unwrap();
        let now = 1_767_240_000_i64;

        // 1. Double-prefix bypass rejected with 403 on both read-only and full dispatchers
        assert_eq!(
            svc.handle_read_only_http_request("GET", "/api/guardian/api/guardian/admin/users", &BTreeMap::new(), now)
                .unwrap()
                .status_code,
            403
        );
        assert_eq!(
            svc.handle_http_request("GET", "/api/guardian/api/guardian/admin/users", &[], now).status_code,
            403
        );

        // 2. Public origin helper catches X-Sion-Public-Origin: 1 case-insensitively
        let mut pub_hdrs = BTreeMap::new();
        pub_hdrs.insert("X-Sion-Public-Origin".to_string(), "1".to_string());
        assert!(GuardianCosignerService::is_public_origin(&pub_hdrs));
        assert!(!GuardianCosignerService::is_public_origin(&BTreeMap::new()));

        // 3. When OIDC is configured, omitting signup_proof_token on /handles/claim fails 401
        svc.oidc_google_client_id = Some("test-cid.apps.googleusercontent.com".to_string());
        let sk = SigningKey::from_slice(&[0x42_u8; 32]).unwrap();
        let pk_bytes: [u8; 32] = sk.verifying_key().to_bytes().into();
        let pk_hex = hex::encode(pk_bytes);
        let challenge: serde_json::Value =
            serde_json::from_slice(&svc.issue_altcha_challenge(now).body).unwrap();
        let max_n = challenge["maxnumber"].as_u64().unwrap_or(50_000);
        let salt = challenge["salt"].as_str().unwrap();
        let target_hex = challenge["challenge"].as_str().unwrap();
        let sig = challenge["signature"].as_str().unwrap();
        let mut solved_n = None;
        for n in 0..=max_n {
            let h = hex::encode(Sha256::digest(format!("{salt}{n}").as_bytes()));
            if h == target_hex {
                solved_n = Some(n);
                break;
            }
        }
        let altcha_b64 = base64::engine::general_purpose::STANDARD.encode(
            serde_json::to_vec(&serde_json::json!({
                "algorithm": "SHA-256",
                "challenge": target_hex,
                "number": solved_n.expect("altcha solution"),
                "salt": salt,
                "signature": sig,
            }))
            .unwrap(),
        );
        let claim_digest: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"SION-HANDLE-CLAIM-V1|");
            h.update(b"d1testuser|");
            h.update(pk_hex.as_bytes());
            h.update(b"|");
            h.update(now.to_be_bytes());
            h.finalize().into()
        };
        let sig_hex = hex::encode(sk.sign_raw(&claim_digest, &[0x11_u8; 32]).unwrap().to_bytes());
        let missing_tok_body = serde_json::to_vec(&serde_json::json!({
            "handle": "d1testuser",
            "npub_hex": pk_hex,
            "ts_utc": now,
            "sig_hex": sig_hex,
            "altcha": altcha_b64,
        }))
        .unwrap();
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &missing_tok_body, now).status_code, 401);

        // 4. First claim with valid token succeeds; replay of same token fails 401
        let (tok, _) = svc.issue_signup_altcha_fallback("u@example.com", now).unwrap();
        let ch2: serde_json::Value = serde_json::from_slice(&svc.issue_altcha_challenge(now).body).unwrap();
        let salt2 = ch2["salt"].as_str().unwrap();
        let tgt2 = ch2["challenge"].as_str().unwrap();
        let sig2 = ch2["signature"].as_str().unwrap();
        let n2 = (0..=ch2["maxnumber"].as_u64().unwrap_or(50_000))
            .find(|n| hex::encode(Sha256::digest(format!("{salt2}{n}").as_bytes())) == tgt2)
            .expect("altcha2");
        let a2 = base64::engine::general_purpose::STANDARD.encode(
            serde_json::to_vec(&serde_json::json!({
                "algorithm": "SHA-256", "challenge": tgt2, "number": n2, "salt": salt2, "signature": sig2
            })).unwrap(),
        );
        let ok_body = serde_json::to_vec(&serde_json::json!({
            "handle": "d1testuser",
            "npub_hex": pk_hex,
            "ts_utc": now,
            "sig_hex": sig_hex,
            "altcha": a2,
            "signup_proof_token": tok,
        }))
        .unwrap();
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &ok_body, now).status_code, 200);

        let ch3: serde_json::Value = serde_json::from_slice(&svc.issue_altcha_challenge(now).body).unwrap();
        let salt3 = ch3["salt"].as_str().unwrap();
        let tgt3 = ch3["challenge"].as_str().unwrap();
        let sig3 = ch3["signature"].as_str().unwrap();
        let n3 = (0..=ch3["maxnumber"].as_u64().unwrap_or(50_000))
            .find(|n| hex::encode(Sha256::digest(format!("{salt3}{n}").as_bytes())) == tgt3)
            .expect("altcha3");
        let a3 = base64::engine::general_purpose::STANDARD.encode(
            serde_json::to_vec(&serde_json::json!({
                "algorithm": "SHA-256", "challenge": tgt3, "number": n3, "salt": salt3, "signature": sig3
            })).unwrap(),
        );
        let replay_digest: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"SION-HANDLE-CLAIM-V1|");
            h.update(b"d1testuser2|");
            h.update(pk_hex.as_bytes());
            h.update(b"|");
            h.update(now.to_be_bytes());
            h.finalize().into()
        };
        let replay_sig = hex::encode(sk.sign_raw(&replay_digest, &[0x22_u8; 32]).unwrap().to_bytes());
        let replay_body = serde_json::to_vec(&serde_json::json!({
            "handle": "d1testuser2",
            "npub_hex": pk_hex,
            "ts_utc": now,
            "sig_hex": replay_sig,
            "altcha": a3,
            "signup_proof_token": tok,
        }))
        .unwrap();
        assert_eq!(svc.handle_http_request("POST", "/handles/claim", &replay_body, now).status_code, 401);
    }

    #[test]
    fn wave_d3_suspended_user_can_duress_revoke_and_purges_handles() {
        let dir = format!("/tmp/guardian-test-d3-revoke-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = GuardianCosignerService::open(Path::new(&dir)).unwrap();
        svc.set_role(GuardianRole::CombinedDev);
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let sk = k256::schnorr::SigningKey::from_slice(&[0x51_u8; 32]).unwrap();
        let pk_bytes: [u8; 32] = sk.verifying_key().to_bytes().into();
        let pk_hex = hex::encode(pk_bytes);
        let auth_tok = "duress-auth-token-0123456789abcdef";
        let auth_sha_hex = hex::encode(Sha256::digest(auth_tok.as_bytes()));
        let mut auth_sha = [0_u8; 32];
        auth_sha.copy_from_slice(&Sha256::digest(auth_tok.as_bytes()));
        let share = civic_crypto_frostr::prelude::deal_hierarchical_frostr_keys(&mut rng).unwrap().cloud_share;
        svc.state.enrolled.insert(
            pk_hex.clone(),
            StoredRecord { npub_hex: pk_hex.clone(), cloud_share: share, auth_token_sha256: auth_sha },
        );
        svc.state.handles.insert(
            "d3user".to_string(),
            HandleRecord { handle: "d3user".to_string(), npub_hex: pk_hex.clone(), claimed_at_utc: 1_767_240_000 },
        );
        svc.state.npub_to_handle.insert(pk_hex.clone(), "d3user".to_string());
        svc.state.suspended_npubs.insert(pk_hex.clone());
        let _ = auth_sha_hex;

        let body = serde_json::to_vec(&serde_json::json!({
            "npub_hex": pk_hex,
            "auth_token": auth_tok,
        }))
        .unwrap();
        let resp = svc.handle_http_request("POST", "/revoke", &body, 1_767_240_000);
        assert_eq!(resp.status_code, 200, "suspended user must still be able to duress /revoke");
        assert!(svc.state.revoked_npubs.contains(&pk_hex));
        assert!(!svc.state.suspended_npubs.contains(&pk_hex));
        assert!(!svc.state.enrolled.contains_key(&pk_hex));
        assert!(!svc.state.handles.contains_key("d3user"));
        assert!(!svc.state.npub_to_handle.contains_key(&pk_hex));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r373_public_origin_blocks_admin_otp_verify_and_persists_consumed_tokens() {
        let dir = format!("/tmp/guardian-test-r373-verify-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = GuardianCosignerService::open(Path::new(&dir)).unwrap();
        svc.set_role(GuardianRole::CombinedDev);
        let now = 1_767_240_000_i64;
        let mut pub_hdrs = BTreeMap::new();
        pub_hdrs.insert("x-sion-public-origin".to_string(), "1".to_string());
        let verify_body = serde_json::to_vec(&serde_json::json!({
            "email": "admin@siranetwork.org",
            "code": "123456",
            "purpose": "admin",
        }))
        .unwrap();
        assert_eq!(
            svc.handle_http_request_with_headers("POST", "/auth/email-otp/verify", &verify_body, &pub_hdrs, now).status_code,
            403
        );
        // Consumed signup tokens survive restart from disk
        let (tok, _) = svc.issue_signup_altcha_fallback("u@example.com", now).unwrap();
        let th_hex = hex::encode(Sha256::digest(tok.as_bytes()));
        let mut next = svc.state.clone();
        next.consumed_signup_tokens.insert(th_hex.clone(), now + 1800);
        svc.persist_state(&next).unwrap();
        drop(svc);
        let svc2 = GuardianCosignerService::open(Path::new(&dir)).unwrap();
        assert!(svc2.state.consumed_signup_tokens.contains_key(&th_hex));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
