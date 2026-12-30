use crate::errors::StorageDuressError;
use argon2::{Algorithm, Argon2, Params, Version};
use core::fmt;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Argon2id KDF format version (`2` = Argon2id v1.3 single-pass + HKDF-SHA256 dual expand).
pub const KDF_VERSION_ARGON2ID: u8 = 2;

/// Production default Argon2id memory cost (19 MiB = 19_456 KiB, OWASP minimum).
pub const DEFAULT_ARGON2_M_KIB: u32 = 19_456;
pub const MIN_ARGON2_M_KIB: u32 = 4_096;
pub const MAX_ARGON2_M_KIB: u32 = 65_536;

/// Default Argon2id time cost (`t_cost`). Kept as `DEFAULT_KDF_ITERATIONS` for API compatibility.
pub const DEFAULT_ARGON2_T_COST: u32 = 2;
pub const MIN_ARGON2_T_COST: u32 = 1;
pub const MAX_ARGON2_T_COST: u32 = 10;
pub const DEFAULT_KDF_ITERATIONS: u32 = DEFAULT_ARGON2_T_COST;
pub const ARGON2_P_COST: u32 = 1;

fn default_kdf_version() -> u8 {
    KDF_VERSION_ARGON2ID
}

fn default_argon2_m_kib() -> u32 {
    DEFAULT_ARGON2_M_KIB
}

/// Maximum UTF-8 byte length for a citizen passphrase (supports 4-digit PINs through 128-byte passphrases).
pub const MAX_PASSPHRASE_BYTES: usize = 128;

/// Active operating posture of the dual-vault runtime after PIN entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultMode {
    /// Normal citizen posture: full signing, issue creation, and co-signing unlocked.
    PrimaryCitizen,
    /// Coercion posture: primary key material wiped; benign read-only municipal news feed active.
    DecoyReadOnly,
}

/// Output of a constant-time PIN unlock evaluation.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PinUnlockOutcome {
    #[zeroize(skip)]
    pub mode: VaultMode,
    /// 32-byte ChaCha20-Poly1305 AEAD key corresponding to the unlocked vault (`Primary` or `Decoy`).
    pub derived_vault_key: [u8; 32],
}

impl fmt::Debug for PinUnlockOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinUnlockOutcome")
            .field("mode", &self.mode)
            .field("derived_vault_key", &"[REDACTED]")
            .finish()
    }
}

/// Persisted salt, bounded Argon2id work parameters, and constant-time verifier tags
/// for Primary and Duress PINs.
///
/// Neither the raw PINs nor the primary vault encryption key are stored here;
/// the primary encryption key is re-derived on demand and wrapped with a random
/// `key_slot_secret` that gets zeroed and overwritten on disk when the Duress PIN is entered.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ConstantTimePinRouter {
    #[serde(default = "default_kdf_version")]
    pub kdf_version: u8,
    #[serde(default = "default_argon2_m_kib")]
    pub argon2_m_kib: u32,
    pub kdf_salt: [u8; 32],
    /// Argon2id `t_cost` (iterations), strictly bounded in `MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST`.
    pub iterations: u32,
    pub primary_verifier: [u8; 32],
    pub duress_verifier: [u8; 32],
}

impl fmt::Debug for ConstantTimePinRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConstantTimePinRouter")
            .field("kdf_version", &self.kdf_version)
            .field("argon2_m_kib", &self.argon2_m_kib)
            .field("iterations", &self.iterations)
            .field("kdf_salt", &hex::encode(&self.kdf_salt[..4]))
            .field("primary_verifier", &"[REDACTED]")
            .field("duress_verifier", &"[REDACTED]")
            .finish()
    }
}

fn validate_pin_str(pin: &str) -> Result<(), StorageDuressError> {
    let len = pin.len();
    if !(4..=MAX_PASSPHRASE_BYTES).contains(&len) || pin.chars().any(char::is_control) {
        return Err(StorageDuressError::InvalidPinFormat);
    }
    Ok(())
}

fn validate_kdf_params(kdf_version: u8, m_kib: u32, t_cost: u32) -> Result<(), StorageDuressError> {
    if kdf_version != KDF_VERSION_ARGON2ID {
        return Err(StorageDuressError::KeyDerivationFailure);
    }
    if !(MIN_ARGON2_M_KIB..=MAX_ARGON2_M_KIB).contains(&m_kib) {
        return Err(StorageDuressError::KeyDerivationFailure);
    }
    if !(MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&t_cost) {
        return Err(StorageDuressError::KeyDerivationFailure);
    }
    Ok(())
}

/// Computes single-pass Argon2id(`pin`, `salt`) producing a 32-byte master seed.
fn argon2id_master(
    pin: &str,
    salt: &[u8; 32],
    m_kib: u32,
    t_cost: u32,
) -> Result<[u8; 32], StorageDuressError> {
    validate_kdf_params(KDF_VERSION_ARGON2ID, m_kib, t_cost)?;
    let params = Params::new(m_kib, t_cost, ARGON2_P_COST, Some(32))
        .map_err(|_| StorageDuressError::KeyDerivationFailure)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0_u8; 32];
    argon2
        .hash_password_into(pin.as_bytes(), salt, &mut out)
        .map_err(|_| StorageDuressError::KeyDerivationFailure)?;
    Ok(out)
}

/// Expands a single-pass Argon2id master seed into domain-separated `(verifier_32, vault_aead_key_32)`.
fn expand_domain_pair(
    master_32: &[u8; 32],
    salt: &[u8; 32],
    domain: &[u8],
) -> Result<([u8; 32], [u8; 32]), StorageDuressError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), master_32);
    let mut ver_info = Vec::with_capacity(domain.len() + 24);
    ver_info.extend_from_slice(b"CIVICv2-PIN-VERIFIER|");
    ver_info.extend_from_slice(domain);
    let mut key_info = Vec::with_capacity(domain.len() + 24);
    key_info.extend_from_slice(b"CIVICv2-VAULT-AEAD-KEY|");
    key_info.extend_from_slice(domain);

    let mut verifier = [0_u8; 32];
    let mut vault_key = [0_u8; 32];
    hk.expand(&ver_info, &mut verifier)
        .map_err(|_| StorageDuressError::KeyDerivationFailure)?;
    hk.expand(&key_info, &mut vault_key)
        .map_err(|_| StorageDuressError::KeyDerivationFailure)?;
    Ok((verifier, vault_key))
}

impl ConstantTimePinRouter {
    /// Rejects legacy KDF versions or hostile/DoS Argon2id parameters fail-closed.
    pub fn validate_params(&self) -> Result<(), StorageDuressError> {
        validate_kdf_params(self.kdf_version, self.argon2_m_kib, self.iterations)
    }

    /// Initializes a new Dual-PIN router using default production Argon2id parameters
    /// after verifying in constant time that `primary_pin` and `duress_pin` do not collide.
    pub fn initialize(
        primary_pin: &str,
        duress_pin: &str,
        kdf_salt: [u8; 32],
        iterations: u32,
    ) -> Result<(Self, [u8; 32], [u8; 32]), StorageDuressError> {
        Self::initialize_with_memory(
            primary_pin,
            duress_pin,
            kdf_salt,
            DEFAULT_ARGON2_M_KIB,
            iterations,
        )
    }

    /// Initializes a new Dual-PIN router with explicit bounded Argon2id memory (`m_kib`) and `t_cost`.
    pub fn initialize_with_memory(
        primary_pin: &str,
        duress_pin: &str,
        kdf_salt: [u8; 32],
        argon2_m_kib: u32,
        iterations: u32,
    ) -> Result<(Self, [u8; 32], [u8; 32]), StorageDuressError> {
        validate_pin_str(primary_pin)?;
        validate_pin_str(duress_pin)?;
        validate_kdf_params(KDF_VERSION_ARGON2ID, argon2_m_kib, iterations)?;

        // Hash both PINs/passphrases for length-independent constant-time collision check up to 128 bytes.
        let p_hash = Sha256::digest(primary_pin.as_bytes());
        let d_hash = Sha256::digest(duress_pin.as_bytes());
        let same = bool::from(p_hash.ct_eq(&d_hash));
        if same {
            return Err(StorageDuressError::PinCollision);
        }

        let mut p_master = argon2id_master(primary_pin, &kdf_salt, argon2_m_kib, iterations)?;
        let (primary_verifier, primary_key) =
            expand_domain_pair(&p_master, &kdf_salt, b"PRIMARY-CITIZEN")?;
        p_master.zeroize();

        let mut d_master = argon2id_master(duress_pin, &kdf_salt, argon2_m_kib, iterations)?;
        let (duress_verifier, decoy_key) =
            expand_domain_pair(&d_master, &kdf_salt, b"DURESS-DECOY")?;
        d_master.zeroize();

        let router = Self {
            kdf_version: KDF_VERSION_ARGON2ID,
            argon2_m_kib,
            kdf_salt,
            iterations,
            primary_verifier,
            duress_verifier,
        };
        Ok((router, primary_key, decoy_key))
    }

    /// Replaces `primary_verifier` with fresh CSPRNG bytes upon duress wipe so the
    /// persisted router can no longer verify the old Primary PIN even offline.
    pub fn randomize_primary_verifier(&mut self) -> Result<(), StorageDuressError> {
        getrandom::fill(&mut self.primary_verifier)
            .map_err(|_| StorageDuressError::KeyDerivationFailure)
    }

    /// Evaluates `candidate_pin` with a single-pass Argon2id derivation and compares
    /// against BOTH Primary and Duress verifier tags in constant time.
    pub fn evaluate_pin(
        &self,
        candidate_pin: &str,
    ) -> Result<PinUnlockOutcome, StorageDuressError> {
        validate_pin_str(candidate_pin)?;
        self.validate_params()?;

        let mut master =
            argon2id_master(candidate_pin, &self.kdf_salt, self.argon2_m_kib, self.iterations)?;
        let (cand_prim_ver, mut cand_prim_key) =
            expand_domain_pair(&master, &self.kdf_salt, b"PRIMARY-CITIZEN")?;
        let (cand_dur_ver, mut cand_decoy_key) =
            expand_domain_pair(&master, &self.kdf_salt, b"DURESS-DECOY")?;
        master.zeroize();

        let is_primary = bool::from(cand_prim_ver.ct_eq(&self.primary_verifier));
        let is_duress = bool::from(cand_dur_ver.ct_eq(&self.duress_verifier));

        // Constant-time branchless byte selection of the output key
        let prim_mask = if is_primary { 0xFF_u8 } else { 0x00_u8 };
        let dur_mask = if is_duress { 0xFF_u8 } else { 0x00_u8 };
        let mut selected_key = [0_u8; 32];
        for i in 0..32 {
            selected_key[i] = (cand_prim_key[i] & prim_mask) | (cand_decoy_key[i] & dur_mask);
        }

        cand_prim_key.zeroize();
        cand_decoy_key.zeroize();

        if is_duress {
            Ok(PinUnlockOutcome {
                mode: VaultMode::DecoyReadOnly,
                derived_vault_key: selected_key,
            })
        } else if is_primary {
            Ok(PinUnlockOutcome {
                mode: VaultMode::PrimaryCitizen,
                derived_vault_key: selected_key,
            })
        } else {
            selected_key.zeroize();
            Err(StorageDuressError::AuthenticationFailed)
        }
    }
}
