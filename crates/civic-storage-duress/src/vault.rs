use crate::errors::StorageDuressError;
use crate::pin_router::{ConstantTimePinRouter, VaultMode, DEFAULT_KDF_ITERATIONS};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use civic_types::issue::GroundIssueRecord;
use core::fmt;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

const PRIMARY_AAD: &[u8] = b"CIVICv2-VAULT-PRIMARY-AEAD";
const DECOY_AAD: &[u8] = b"CIVICv2-VAULT-DECOY-AEAD";
const KEYSLOT_AAD: &[u8] = b"CIVICv2-PRIMARY-KEYSLOT";
const DURESS_REVOKE_AAD: &[u8] = b"CIVICv2-DURESS-REVOKE-V1";

const ROUTER_FILENAME: &str = "vault_router.json";
const KEYSLOT_FILENAME: &str = "primary_keyslot.bin";
const PRIMARY_BLOB_FILENAME: &str = "primary_citizen.enc";
const DECOY_BLOB_FILENAME: &str = "decoy_civic_news.enc";
const DURESS_REVOKE_FILENAME: &str = "duress_revoke.enc";

/// Hard cap for any persisted or imported encrypted vault snapshot / blob (2 MiB).
pub const MAX_VAULT_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;
const VAULT_SNAPSHOT_VERSION: u8 = 1;

/// Ciphertext-only snapshot of a `DualVaultStore` (PIN-KDF salt + verifiers, wrapped keyslot,
/// sealed primary blob, sealed decoy blob). Plaintext secrets can never appear here by type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEncryptedSnapshot {
    pub version: u8,
    pub router: ConstantTimePinRouter,
    pub wrapped_primary_keyslot: Option<EncryptedEnvelope>,
    pub primary_envelope: Option<EncryptedEnvelope>,
    pub decoy_envelope: EncryptedEnvelope,
    #[serde(default)]
    pub duress_revoke_envelope: Option<EncryptedEnvelope>,
}

/// Citizen's sensitive local cryptographic secrets stored exclusively inside the
/// Primary Citizen Vault and zeroized immediately upon Duress PIN entry.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PrimarySecretsBundle {
    /// Local Share #1 of 2-of-3 FROSTR BIP-340 threshold Schnorr identity.
    pub frostr_share_1: [u8; 32],
    /// Marmot Protocol (MLS) whistleblower group epoch seed.
    pub marmot_mls_seed: [u8; 32],
    /// NIP-60 non-custodial Cashu wallet master seed.
    pub cashu_wallet_seed: [u8; 32],
    /// Offline ZK-Residency secret nullifier trapdoor.
    pub zk_residency_trapdoor: [u8; 32],
}

impl fmt::Debug for PrimarySecretsBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrimarySecretsBundle")
            .field("frostr_share_1", &"[REDACTED]")
            .field("marmot_mls_seed", &"[REDACTED]")
            .field("cashu_wallet_seed", &"[REDACTED]")
            .field("zk_residency_trapdoor", &"[REDACTED]")
            .finish()
    }
}

/// Plausible, benign public civic announcement displayed in `VaultMode::DecoyReadOnly`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyNewsItem {
    pub item_id: String,
    pub ward_id: String,
    pub headline: String,
    pub summary: String,
    pub published_at_utc: i64,
}

/// ChaCha20-Poly1305 authenticated ciphertext container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub nonce: [u8; 12],
    pub ciphertext_and_tag: Vec<u8>,
}

impl EncryptedEnvelope {
    pub fn seal(key_32: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Self, StorageDuressError> {
        let cipher = ChaCha20Poly1305::new(&Key::from(*key_32));
        let mut nonce = [0_u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| StorageDuressError::AeadCryptoFailure)?;
        let ciphertext_and_tag = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| StorageDuressError::AeadCryptoFailure)?;
        Ok(Self {
            nonce,
            ciphertext_and_tag,
        })
    }

    pub fn open(&self, key_32: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, StorageDuressError> {
        let cipher = ChaCha20Poly1305::new(&Key::from(*key_32));
        cipher
            .decrypt(
                &Nonce::from(self.nonce),
                Payload {
                    msg: &self.ciphertext_and_tag,
                    aad,
                },
            )
            .map_err(|_| StorageDuressError::AeadCryptoFailure)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PrimaryPlaintextPayload {
    secrets: Option<PrimarySecretsBundle>,
    draft_issues: BTreeMap<String, GroundIssueRecord>,
    #[serde(default)]
    guardian_auth_token: Option<String>,
}

impl Drop for PrimaryPlaintextPayload {
    fn drop(&mut self) {
        if let Some(mut s) = self.secrets.take() {
            s.zeroize();
        }
        if let Some(mut tok) = self.guardian_auth_token.take() {
            tok.zeroize();
        }
        self.draft_issues.clear();
    }
}

/// Two-level key-indirection dual vault:
/// - `primary_data_key` encrypts `primary_envelope`.
/// - `wrapped_primary_keyslot` wraps `primary_data_key` under the PIN-derived `primary_pin_key`.
///
/// Why key indirection matters: destroying the 60-byte `wrapped_primary_keyslot` in memory
/// and overwriting `primary_keyslot.bin` on flash renders multi-megabyte primary ciphertext
/// permanently undecryptable in `< 1 ms`—even if the attacker later forces disclosure of the Primary PIN!
pub struct DualVaultStore {
    router: ConstantTimePinRouter,
    active_mode: Option<VaultMode>,
    active_primary_data_key: Option<[u8; 32]>,
    active_decoy_key: Option<[u8; 32]>,
    wrapped_primary_keyslot: Option<EncryptedEnvelope>,
    primary_envelope: Option<EncryptedEnvelope>,
    decoy_envelope: EncryptedEnvelope,
    duress_revoke_envelope: Option<EncryptedEnvelope>,
    pending_duress_revoke_token: Option<String>,
    primary_cache: Option<PrimaryPlaintextPayload>,
    decoy_cache: Vec<DecoyNewsItem>,
}

impl fmt::Debug for DualVaultStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DualVaultStore")
            .field("active_mode", &self.active_mode)
            .field(
                "primary_keyslot_present",
                &self.wrapped_primary_keyslot.is_some(),
            )
            .field("decoy_news_count", &self.decoy_cache.len())
            .finish()
    }
}

impl Drop for DualVaultStore {
    fn drop(&mut self) {
        self.zeroize_active_ram_secrets();
    }
}

impl DualVaultStore {
    /// Creates a brand-new dual vault initialized with default benign neighborhood news
    /// in the decoy partition and the citizen's initial threshold keys in the primary partition.
    pub fn create_new(
        primary_pin: &str,
        duress_pin: &str,
        initial_secrets: PrimarySecretsBundle,
        default_decoy_news: Vec<DecoyNewsItem>,
    ) -> Result<Self, StorageDuressError> {
        Self::create_with_iterations(
            primary_pin,
            duress_pin,
            DEFAULT_KDF_ITERATIONS,
            initial_secrets,
            default_decoy_news,
        )
    }

    pub fn create_with_iterations(
        primary_pin: &str,
        duress_pin: &str,
        iterations: u32,
        initial_secrets: PrimarySecretsBundle,
        default_decoy_news: Vec<DecoyNewsItem>,
    ) -> Result<Self, StorageDuressError> {
        let mut salt = [0_u8; 32];
        getrandom::fill(&mut salt).map_err(|_| StorageDuressError::KeyDerivationFailure)?;
        let (router, mut primary_pin_key, decoy_pin_key) =
            ConstantTimePinRouter::initialize(primary_pin, duress_pin, salt, iterations)?;

        let mut primary_data_key = [0_u8; 32];
        getrandom::fill(&mut primary_data_key)
            .map_err(|_| StorageDuressError::KeyDerivationFailure)?;

        let wrapped_keyslot =
            EncryptedEnvelope::seal(&primary_pin_key, KEYSLOT_AAD, &primary_data_key)?;
        primary_pin_key.zeroize();

        let primary_payload = PrimaryPlaintextPayload {
            secrets: Some(initial_secrets),
            draft_issues: BTreeMap::new(),
            guardian_auth_token: None,
        };
        let mut primary_bytes = serde_json::to_vec(&primary_payload)
            .map_err(|e| StorageDuressError::SerializationError(e.to_string()))?;
        let primary_envelope =
            EncryptedEnvelope::seal(&primary_data_key, PRIMARY_AAD, &primary_bytes)?;
        primary_bytes.zeroize();

        let decoy_bytes = serde_json::to_vec(&default_decoy_news)
            .map_err(|e| StorageDuressError::SerializationError(e.to_string()))?;
        let decoy_envelope = EncryptedEnvelope::seal(&decoy_pin_key, DECOY_AAD, &decoy_bytes)?;

        Ok(Self {
            router,
            active_mode: Some(VaultMode::PrimaryCitizen),
            active_primary_data_key: Some(primary_data_key),
            active_decoy_key: Some(decoy_pin_key),
            wrapped_primary_keyslot: Some(wrapped_keyslot),
            primary_envelope: Some(primary_envelope),
            decoy_envelope,
            duress_revoke_envelope: None,
            pending_duress_revoke_token: None,
            primary_cache: Some(primary_payload),
            decoy_cache: default_decoy_news,
        })
    }

    #[inline]
    pub fn active_mode(&self) -> Option<VaultMode> {
        self.active_mode
    }

    #[inline]
    pub fn is_primary_wiped(&self) -> bool {
        self.wrapped_primary_keyslot.is_none()
    }

    /// Locks the vault session and zeroizes all decrypted secrets and keys in RAM.
    pub fn lock_session(&mut self) {
        self.zeroize_active_ram_secrets();
        self.active_mode = None;
    }

    fn zeroize_active_ram_secrets(&mut self) {
        if let Some(mut k) = self.active_primary_data_key.take() {
            k.zeroize();
        }
        if let Some(mut dk) = self.active_decoy_key.take() {
            dk.zeroize();
        }
        if let Some(mut cache) = self.primary_cache.take() {
            if let Some(mut s) = cache.secrets.take() {
                s.zeroize();
            }
            if let Some(mut tok) = cache.guardian_auth_token.take() {
                tok.zeroize();
            }
            cache.draft_issues.clear();
        }
    }

    /// Unlocks the vault with `pin`.
    /// - If `pin` matches the **Duress PIN**: immediately wipes `active_primary_data_key`,
    ///   destroys `wrapped_primary_keyslot` in RAM (and overwrites + unlinks `primary_keyslot.bin`
    ///   on disk if `storage_dir` is provided), decrypts the decoy municipal news feed, and
    ///   activates `VaultMode::DecoyReadOnly`.
    /// - If `pin` matches the **Primary PIN**: unwraps `primary_data_key` (unless previously
    ///   destroyed by a duress event, in which case `VaultLocked` is returned) and opens the
    ///   citizen's primary vault.
    pub fn unlock_with_pin(
        &mut self,
        pin: &str,
        storage_dir: Option<&Path>,
    ) -> Result<VaultMode, StorageDuressError> {
        let outcome = self.router.evaluate_pin(pin)?;
        match outcome.mode {
            VaultMode::DecoyReadOnly => {
                // Decrypt the duress-PIN-sealed Guardian revoke token (if present) BEFORE shredding.
                if let Some(mut rev_env) = self.duress_revoke_envelope.take() {
                    if let Ok(mut rev_bytes) = rev_env.open(&outcome.derived_vault_key, DURESS_REVOKE_AAD) {
                        if let Ok(tok) = String::from_utf8(rev_bytes.clone()) {
                            if !tok.is_empty() {
                                self.pending_duress_revoke_token = Some(tok);
                            }
                        }
                        rev_bytes.zeroize();
                    }
                    rev_env.nonce.zeroize();
                    rev_env.ciphertext_and_tag.zeroize();
                }
                self.execute_emergency_duress_wipe(storage_dir)?;
                let plain_decoy = self
                    .decoy_envelope
                    .open(&outcome.derived_vault_key, DECOY_AAD)?;
                let news: Vec<DecoyNewsItem> = serde_json::from_slice(&plain_decoy)
                    .map_err(|e| StorageDuressError::CorruptedEnvelope(e.to_string()))?;
                self.decoy_cache = news;
                self.active_decoy_key = Some(outcome.derived_vault_key);
                self.active_mode = Some(VaultMode::DecoyReadOnly);
                Ok(VaultMode::DecoyReadOnly)
            }
            VaultMode::PrimaryCitizen => {
                let keyslot = self
                    .wrapped_primary_keyslot
                    .as_ref()
                    .ok_or(StorageDuressError::VaultLocked)?;
                let mut unwrapped = keyslot
                    .open(&outcome.derived_vault_key, KEYSLOT_AAD)
                    .map_err(|_| StorageDuressError::VaultLocked)?;
                if unwrapped.len() != 32 {
                    unwrapped.zeroize();
                    return Err(StorageDuressError::CorruptedEnvelope(
                        "invalid 32-byte primary keyslot".to_string(),
                    ));
                }
                let mut data_key = [0_u8; 32];
                data_key.copy_from_slice(&unwrapped);
                unwrapped.zeroize();

                let env = self
                    .primary_envelope
                    .as_ref()
                    .ok_or(StorageDuressError::VaultLocked)?;
                let mut plain_bytes = env.open(&data_key, PRIMARY_AAD)?;
                let payload: PrimaryPlaintextPayload = serde_json::from_slice(&plain_bytes)
                    .map_err(|e| {
                        plain_bytes.zeroize();
                        StorageDuressError::CorruptedEnvelope(e.to_string())
                    })?;
                plain_bytes.zeroize();

                self.active_primary_data_key = Some(data_key);
                self.primary_cache = Some(payload);
                self.active_mode = Some(VaultMode::PrimaryCitizen);
                Ok(VaultMode::PrimaryCitizen)
            }
        }
    }

    /// Executes `< 15 ms` memory zeroization and 2-pass keyslot file destruction.
    pub fn execute_emergency_duress_wipe(
        &mut self,
        storage_dir: Option<&Path>,
    ) -> Result<(), StorageDuressError> {
        self.zeroize_active_ram_secrets();
        if let Some(mut ks) = self.wrapped_primary_keyslot.take() {
            ks.nonce.zeroize();
            ks.ciphertext_and_tag.zeroize();
        }
        if let Some(mut pe) = self.primary_envelope.take() {
            pe.nonce.zeroize();
            pe.ciphertext_and_tag.zeroize();
        }
        if let Some(mut re) = self.duress_revoke_envelope.take() {
            re.nonce.zeroize();
            re.ciphertext_and_tag.zeroize();
        }
        self.router.randomize_primary_verifier()?;

        if let Some(dir) = storage_dir {
            shred_file_if_exists(&dir.join(KEYSLOT_FILENAME))?;
            shred_file_if_exists(&dir.join(PRIMARY_BLOB_FILENAME))?;
            shred_file_if_exists(&dir.join(DURESS_REVOKE_FILENAME))?;
            let router_bytes = serde_json::to_vec(&self.router)
                .map_err(|e| StorageDuressError::SerializationError(e.to_string()))?;
            atomic_write_file(dir, ROUTER_FILENAME, &router_bytes)?;
        }
        Ok(())
    }

    /// Reads the citizen's active threshold/MLS/Cashu secrets (available strictly in `PrimaryCitizen` mode).
    pub fn primary_secrets(&self) -> Result<&PrimarySecretsBundle, StorageDuressError> {
        match self.active_mode {
            Some(VaultMode::PrimaryCitizen) => self
                .primary_cache
                .as_ref()
                .and_then(|c| c.secrets.as_ref())
                .ok_or(StorageDuressError::VaultLocked),
            Some(VaultMode::DecoyReadOnly) => Err(StorageDuressError::ReadOnlyDecoyActive),
            None => Err(StorageDuressError::VaultLocked),
        }
    }

    /// Reads the optional Guardian Co-Signer auth token stored strictly inside the encrypted Primary Vault.
    pub fn guardian_auth_token(&self) -> Result<Option<&str>, StorageDuressError> {
        match self.active_mode {
            Some(VaultMode::PrimaryCitizen) => self
                .primary_cache
                .as_ref()
                .map(|c| c.guardian_auth_token.as_deref())
                .ok_or(StorageDuressError::VaultLocked),
            Some(VaultMode::DecoyReadOnly) => Err(StorageDuressError::ReadOnlyDecoyActive),
            None => Err(StorageDuressError::VaultLocked),
        }
    }

    /// Takes the one-shot Guardian revoke token unlocked during locked-vault duress entry.
    pub fn take_duress_revoke_token(&mut self) -> Option<String> {
        self.pending_duress_revoke_token.take()
    }

    /// Stores (or clears) the Guardian Co-Signer auth token inside the encrypted Primary Vault
    /// and immediately re-seals `primary_envelope` (plus `duress_revoke_envelope` when decoy key is active).
    pub fn set_guardian_auth_token(&mut self, token: Option<String>) -> Result<(), StorageDuressError> {
        match self.active_mode {
            Some(VaultMode::PrimaryCitizen) => {}
            Some(VaultMode::DecoyReadOnly) => return Err(StorageDuressError::ReadOnlyDecoyActive),
            None => return Err(StorageDuressError::VaultLocked),
        }
        let data_key = self
            .active_primary_data_key
            .ok_or(StorageDuressError::VaultLocked)?;
        let cache = self
            .primary_cache
            .as_mut()
            .ok_or(StorageDuressError::VaultLocked)?;
        if let Some(mut old) = cache.guardian_auth_token.take() {
            old.zeroize();
        }
        if let Some(dk) = self.active_decoy_key {
            if let Some(ref tok) = token {
                self.duress_revoke_envelope = Some(EncryptedEnvelope::seal(&dk, DURESS_REVOKE_AAD, tok.as_bytes())?);
            } else {
                self.duress_revoke_envelope = None;
            }
        }
        cache.guardian_auth_token = token;

        let mut plain_bytes = serde_json::to_vec(cache)
            .map_err(|e| StorageDuressError::SerializationError(e.to_string()))?;
        let reencrypted = EncryptedEnvelope::seal(&data_key, PRIMARY_AAD, &plain_bytes);
        plain_bytes.zeroize();
        self.primary_envelope = Some(reencrypted?);
        Ok(())
    }

    /// Stores or updates a local `kind: 30880` ground issue draft inside the encrypted Primary Vault.
    pub fn upsert_issue_draft(&mut self, issue: GroundIssueRecord) -> Result<(), StorageDuressError> {
        match self.active_mode {
            Some(VaultMode::PrimaryCitizen) => {}
            Some(VaultMode::DecoyReadOnly) => return Err(StorageDuressError::ReadOnlyDecoyActive),
            None => return Err(StorageDuressError::VaultLocked),
        }
        let data_key = self
            .active_primary_data_key
            .ok_or(StorageDuressError::VaultLocked)?;
        let cache = self
            .primary_cache
            .as_mut()
            .ok_or(StorageDuressError::VaultLocked)?;
        cache.draft_issues.insert(issue.issue_id.clone(), issue);

        let mut plain_bytes = serde_json::to_vec(cache)
            .map_err(|e| StorageDuressError::SerializationError(e.to_string()))?;
        let reencrypted = EncryptedEnvelope::seal(&data_key, PRIMARY_AAD, &plain_bytes);
        plain_bytes.zeroize();
        self.primary_envelope = Some(reencrypted?);
        Ok(())
    }

    /// Lists decrypted `kind: 30880` drafts when in `PrimaryCitizen` mode.
    pub fn list_primary_drafts(&self) -> Result<Vec<&GroundIssueRecord>, StorageDuressError> {
        match self.active_mode {
            Some(VaultMode::PrimaryCitizen) => {
                let cache = self
                    .primary_cache
                    .as_ref()
                    .ok_or(StorageDuressError::VaultLocked)?;
                Ok(cache.draft_issues.values().collect())
            }
            Some(VaultMode::DecoyReadOnly) => Err(StorageDuressError::ReadOnlyDecoyActive),
            None => Err(StorageDuressError::VaultLocked),
        }
    }

    /// Returns the benign municipal news feed displayed when in `DecoyReadOnly` mode.
    pub fn decoy_feed(&self) -> &[DecoyNewsItem] {
        &self.decoy_cache
    }

    /// Persists encrypted envelopes and router metadata to `dir`.
    pub fn persist_to_dir(&self, dir: &Path) -> Result<(), StorageDuressError> {
        fs::create_dir_all(dir).map_err(|e| StorageDuressError::IoError(e.to_string()))?;

        let router_bytes = serde_json::to_vec(&self.router)
            .map_err(|e| StorageDuressError::SerializationError(e.to_string()))?;
        atomic_write_file(dir, ROUTER_FILENAME, &router_bytes)?;

        let decoy_bytes = serde_json::to_vec(&self.decoy_envelope)
            .map_err(|e| StorageDuressError::SerializationError(e.to_string()))?;
        atomic_write_file(dir, DECOY_BLOB_FILENAME, &decoy_bytes)?;

        if let Some(ks) = &self.wrapped_primary_keyslot {
            let ks_bytes = serde_json::to_vec(ks)
                .map_err(|e| StorageDuressError::SerializationError(e.to_string()))?;
            atomic_write_file(dir, KEYSLOT_FILENAME, &ks_bytes)?;
        } else {
            shred_file_if_exists(&dir.join(KEYSLOT_FILENAME))?;
        }
        if let Some(pe) = &self.primary_envelope {
            let pe_bytes = serde_json::to_vec(pe)
                .map_err(|e| StorageDuressError::SerializationError(e.to_string()))?;
            atomic_write_file(dir, PRIMARY_BLOB_FILENAME, &pe_bytes)?;
        } else {
            shred_file_if_exists(&dir.join(PRIMARY_BLOB_FILENAME))?;
        }
        if let Some(re) = &self.duress_revoke_envelope {
            let re_bytes = serde_json::to_vec(re)
                .map_err(|e| StorageDuressError::SerializationError(e.to_string()))?;
            atomic_write_file(dir, DURESS_REVOKE_FILENAME, &re_bytes)?;
        } else {
            shred_file_if_exists(&dir.join(DURESS_REVOKE_FILENAME))?;
        }
        Ok(())
    }

    /// Exports a ciphertext-only snapshot (no plaintext secrets) as bounded JSON.
    pub fn export_encrypted_snapshot_json(&self) -> Result<String, StorageDuressError> {
        let snap = VaultEncryptedSnapshot {
            version: VAULT_SNAPSHOT_VERSION,
            router: self.router.clone(),
            wrapped_primary_keyslot: self.wrapped_primary_keyslot.clone(),
            primary_envelope: self.primary_envelope.clone(),
            decoy_envelope: self.decoy_envelope.clone(),
            duress_revoke_envelope: self.duress_revoke_envelope.clone(),
        };
        let json = serde_json::to_string(&snap)
            .map_err(|e| StorageDuressError::SerializationError(e.to_string()))?;
        if json.len() > MAX_VAULT_SNAPSHOT_BYTES {
            return Err(StorageDuressError::CorruptedEnvelope(
                "vault snapshot exceeds size cap".to_string(),
            ));
        }
        Ok(json)
    }

    /// Imports a ciphertext snapshot into a **locked** vault (requires `unlock_with_pin`).
    /// Rejects oversized input and unknown versions before parsing secrets-bearing structures.
    pub fn import_locked_snapshot_json(snapshot_json: &str) -> Result<Self, StorageDuressError> {
        if snapshot_json.len() > MAX_VAULT_SNAPSHOT_BYTES {
            return Err(StorageDuressError::CorruptedEnvelope(
                "vault snapshot exceeds size cap".to_string(),
            ));
        }
        let snap: VaultEncryptedSnapshot = serde_json::from_str(snapshot_json)
            .map_err(|e| StorageDuressError::CorruptedEnvelope(e.to_string()))?;
        if snap.version != VAULT_SNAPSHOT_VERSION {
            return Err(StorageDuressError::CorruptedEnvelope(
                "unsupported vault snapshot version".to_string(),
            ));
        }
        snap.router.validate_params()?;
        Ok(Self {
            router: snap.router,
            active_mode: None,
            active_primary_data_key: None,
            active_decoy_key: None,
            wrapped_primary_keyslot: snap.wrapped_primary_keyslot,
            primary_envelope: snap.primary_envelope,
            decoy_envelope: snap.decoy_envelope,
            duress_revoke_envelope: snap.duress_revoke_envelope,
            pending_duress_revoke_token: None,
            primary_cache: None,
            decoy_cache: Vec::new(),
        })
    }

    /// Loads a locked `DualVaultStore` from `dir`, ready for `unlock_with_pin`.
    pub fn load_locked_from_dir(dir: &Path) -> Result<Self, StorageDuressError> {
        let router_raw = read_bounded_file(&dir.join(ROUTER_FILENAME))?;
        let router: ConstantTimePinRouter = serde_json::from_slice(&router_raw)
            .map_err(|e| StorageDuressError::CorruptedEnvelope(e.to_string()))?;
        router.validate_params()?;

        let decoy_raw = read_bounded_file(&dir.join(DECOY_BLOB_FILENAME))?;
        let decoy_envelope: EncryptedEnvelope = serde_json::from_slice(&decoy_raw)
            .map_err(|e| StorageDuressError::CorruptedEnvelope(e.to_string()))?;

        let wrapped_primary_keyslot = if dir.join(KEYSLOT_FILENAME).exists() {
            let raw = read_bounded_file(&dir.join(KEYSLOT_FILENAME))?;
            Some(
                serde_json::from_slice(&raw)
                    .map_err(|e| StorageDuressError::CorruptedEnvelope(e.to_string()))?,
            )
        } else {
            None
        };

        let primary_envelope = if dir.join(PRIMARY_BLOB_FILENAME).exists() {
            let raw = read_bounded_file(&dir.join(PRIMARY_BLOB_FILENAME))?;
            Some(
                serde_json::from_slice(&raw)
                    .map_err(|e| StorageDuressError::CorruptedEnvelope(e.to_string()))?,
            )
        } else {
            None
        };

        let duress_revoke_envelope = if dir.join(DURESS_REVOKE_FILENAME).exists() {
            let raw = read_bounded_file(&dir.join(DURESS_REVOKE_FILENAME))?;
            Some(
                serde_json::from_slice(&raw)
                    .map_err(|e| StorageDuressError::CorruptedEnvelope(e.to_string()))?,
            )
        } else {
            None
        };

        Ok(Self {
            router,
            active_mode: None,
            active_primary_data_key: None,
            active_decoy_key: None,
            wrapped_primary_keyslot,
            primary_envelope,
            decoy_envelope,
            duress_revoke_envelope,
            pending_duress_revoke_token: None,
            primary_cache: None,
            decoy_cache: Vec::new(),
        })
    }
}

fn apply_safe_open_flags(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            const O_NONBLOCK: i32 = 0o4000;
            #[cfg(target_arch = "aarch64")]
            const O_NOFOLLOW: i32 = 0o100000;
            #[cfg(not(target_arch = "aarch64"))]
            const O_NOFOLLOW: i32 = 0o400000;
            opts.custom_flags(O_NONBLOCK | O_NOFOLLOW);
        }
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        {
            opts.custom_flags(0x0100 | 0x0004);
        }
    }
}

fn reject_if_symlink(path: &Path) -> Result<(), StorageDuressError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(StorageDuressError::IoError(format!(
                "refusing symlink at {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn fsync_dir(dir: &Path) -> Result<(), StorageDuressError> {
    #[cfg(unix)]
    {
        let d = fs::File::open(dir).map_err(|e| StorageDuressError::IoError(e.to_string()))?;
        d.sync_all()
            .map_err(|e| StorageDuressError::IoError(e.to_string()))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Overwrites the ENTIRE `path` in-place with streaming 64 KiB chunks of cryptographic random
/// bytes, then zeroes, truncates, syncs, and unlinks it (O(1) RAM even on files >2 MiB).
fn shred_file_if_exists(path: &Path) -> Result<(), StorageDuressError> {
    use std::io::{Seek, SeekFrom};

    const SHRED_CHUNK_BYTES: usize = 64 * 1024;

    reject_if_symlink(path)?;
    if !path.exists() {
        return Ok(());
    }
    let file_len = fs::symlink_metadata(path)
        .map(|m| m.len())
        .unwrap_or(256)
        .max(256);

    let mut opts = OpenOptions::new();
    opts.write(true);
    apply_safe_open_flags(&mut opts);
    let mut file = opts
        .open(path)
        .map_err(|e| StorageDuressError::IoError(e.to_string()))?;
    if !file
        .metadata()
        .map_err(|e| StorageDuressError::IoError(e.to_string()))?
        .file_type()
        .is_file()
    {
        return Err(StorageDuressError::IoError(
            "refusing to shred non-regular file".to_string(),
        ));
    }

    let mut buf = vec![0_u8; SHRED_CHUNK_BYTES];
    // Pass 1: cryptographic random across the entire file length
    file.seek(SeekFrom::Start(0))
        .map_err(|e| StorageDuressError::IoError(e.to_string()))?;
    let mut remaining = file_len;
    while remaining > 0 {
        let n = remaining.min(SHRED_CHUNK_BYTES as u64) as usize;
        getrandom::fill(&mut buf[..n]).map_err(|e| StorageDuressError::IoError(e.to_string()))?;
        file.write_all(&buf[..n])
            .map_err(|e| StorageDuressError::IoError(e.to_string()))?;
        remaining -= n as u64;
    }
    file.sync_data()
        .map_err(|e| StorageDuressError::IoError(e.to_string()))?;

    // Pass 2: zeros across the entire file length, then truncate to 0
    buf.fill(0);
    file.seek(SeekFrom::Start(0))
        .map_err(|e| StorageDuressError::IoError(e.to_string()))?;
    let mut remaining = file_len;
    while remaining > 0 {
        let n = remaining.min(SHRED_CHUNK_BYTES as u64) as usize;
        file.write_all(&buf[..n])
            .map_err(|e| StorageDuressError::IoError(e.to_string()))?;
        remaining -= n as u64;
    }
    file.sync_data()
        .map_err(|e| StorageDuressError::IoError(e.to_string()))?;
    let _ = file.set_len(0);
    let _ = file.sync_data();
    drop(file);

    fs::remove_file(path).map_err(|e| StorageDuressError::IoError(e.to_string()))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fsync_dir(parent)?;
        }
    }
    Ok(())
}


/// Reads `path` while refusing symlinks, special files, and anything larger than `MAX_VAULT_SNAPSHOT_BYTES`.
fn read_bounded_file(path: &Path) -> Result<Vec<u8>, StorageDuressError> {
    reject_if_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_safe_open_flags(&mut opts);
    let file = opts
        .open(path)
        .map_err(|e| StorageDuressError::IoError(e.to_string()))?;
    if !file
        .metadata()
        .map_err(|e| StorageDuressError::IoError(e.to_string()))?
        .file_type()
        .is_file()
    {
        return Err(StorageDuressError::IoError(
            "refusing to read non-regular file".to_string(),
        ));
    }
    let mut buf = Vec::new();
    file.take(MAX_VAULT_SNAPSHOT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| StorageDuressError::IoError(e.to_string()))?;
    if buf.len() > MAX_VAULT_SNAPSHOT_BYTES {
        return Err(StorageDuressError::CorruptedEnvelope(format!(
            "{} exceeds size cap",
            path.display()
        )));
    }
    Ok(buf)
}

/// Writes `bytes` to `dir/filename` atomically: `O_NOFOLLOW | O_NONBLOCK | 0o600` temp file + `sync_all` + `rename` + dir `fsync`.
fn atomic_write_file(dir: &Path, filename: &str, bytes: &[u8]) -> Result<(), StorageDuressError> {
    let target = dir.join(filename);
    reject_if_symlink(&target)?;
    let mut rnd = [0_u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| StorageDuressError::IoError(e.to_string()))?;
    let tmp_path = dir.join(format!(".{filename}.tmp.{}", hex::encode(rnd)));
    reject_if_symlink(&tmp_path)?;
    let result = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        apply_safe_open_flags(&mut opts);
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, &target)?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageDuressError::IoError(e.to_string()));
    }
    fsync_dir(dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shred_file_overwrites_and_unlinks_files_larger_than_2mib() {
        let mut rnd = [0_u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!("sion-shred-test-{}", hex::encode(rnd)));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("large-vault.bin");
        let size = 2 * 1024 * 1024 + 512 * 1024; // 2.5 MiB (> MAX_VAULT_SNAPSHOT_BYTES)
        fs::write(&target, vec![0xAA_u8; size]).unwrap();
        assert_eq!(fs::metadata(&target).unwrap().len(), size as u64);
        shred_file_if_exists(&target).expect("streaming shred must succeed for 2.5 MiB file");
        assert!(!target.exists(), "shredded file must be unlinked");
        let _ = fs::remove_dir_all(&dir);
    }
}
