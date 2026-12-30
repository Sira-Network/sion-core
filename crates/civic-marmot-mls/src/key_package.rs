use crate::errors::MarmotMlsError;
use civic_storage_duress::vault::PrimarySecretsBundle;
use civic_types::ads_cvm::canonicalize_jcs;
use civic_types::kinds::CivicEventKind;
use core::fmt;
use hkdf::Hkdf;
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::schnorr::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use k256::{AffinePoint, PublicKey, Sec1Point, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Canonical Marmot ciphersuite identifier combining `secp256k1` DHKEM,
/// `ChaCha20-Poly1305` AEAD, `HKDF-SHA256`, and `BIP-340` identity credentials.
pub const MARMOT_CIPHERSUITE_SECP256K1_CHACHA20_SHA256: &str =
    "MLS10_128_DHKEMSECP256K1_CHACHA20POLY1305_SHA256_BIP340";

/// Private HPKE init key material corresponding to a published `kind: 443` `MarmotKeyPackagePublic`.
/// Zeroized automatically on drop or when Module 2's Duress PIN wipes `PrimarySecretsBundle`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MarmotKeyPackagePrivate {
    pub key_package_id: String,
    hpke_init_secret_bytes: [u8; 32],
    hpke_leaf_secret_bytes: [u8; 32],
    identity_secret_bytes: [u8; 32],
}

impl fmt::Debug for MarmotKeyPackagePrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MarmotKeyPackagePrivate")
            .field("key_package_id", &self.key_package_id)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl MarmotKeyPackagePrivate {
    pub fn init_secret_key(&self) -> Result<SecretKey, MarmotMlsError> {
        SecretKey::from_slice(&self.hpke_init_secret_bytes)
            .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))
    }

    pub fn leaf_secret_bytes(&self) -> &[u8; 32] {
        &self.hpke_leaf_secret_bytes
    }

    pub fn identity_secret_bytes(&self) -> &[u8; 32] {
        &self.identity_secret_bytes
    }
}

/// `kind: 443` Marmot Protocol MLS KeyPackage published on relays listed in `kind: 10051`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarmotKeyPackagePublic {
    pub key_package_id: String,
    pub ciphersuite: String,
    pub identity_xonly_pubkey_hex: String,
    /// 33-byte compressed SEC1 public key used once to encrypt a `kind: 444` Welcome envelope.
    pub hpke_init_pubkey_sec1_hex: String,
    /// 33-byte compressed SEC1 leaf ratchet public key inserted into the room's `RatchetTreeState`.
    pub hpke_leaf_pubkey_sec1_hex: String,
    pub created_at_utc: i64,
    pub expires_at_utc: i64,
    pub credential_schnorr_sig_hex: String,
}

impl MarmotKeyPackagePublic {
    pub const KIND: CivicEventKind = CivicEventKind::MarmotKeyPackage;

    fn signing_digest(&self) -> Result<[u8; 32], MarmotMlsError> {
        let obj = json!({
            "ciphersuite": self.ciphersuite,
            "created_at_utc": self.created_at_utc,
            "expires_at_utc": self.expires_at_utc,
            "hpke_init_pubkey_sec1_hex": self.hpke_init_pubkey_sec1_hex,
            "hpke_leaf_pubkey_sec1_hex": self.hpke_leaf_pubkey_sec1_hex,
            "identity_xonly_pubkey_hex": self.identity_xonly_pubkey_hex,
            "key_package_id": self.key_package_id,
        });
        let jcs = canonicalize_jcs(&obj)?;
        let mut h = Sha256::new();
        h.update(b"CIVICv2-MARMOT-KP-443|");
        h.update(jcs.as_bytes());
        Ok(h.finalize().into())
    }

    /// Deterministically derives a numbered KeyPackage (`slot_index`) from the citizen's
    /// duress-protected `marmot_mls_seed` and signs it with their BIP-340 Nostr identity key.
    pub fn derive_from_duress_seed(
        duress_bundle: &PrimarySecretsBundle,
        identity_sk: &SigningKey,
        slot_index: u32,
        created_at_utc: i64,
        expires_at_utc: i64,
    ) -> Result<(Self, MarmotKeyPackagePrivate), MarmotMlsError> {
        Self::derive_from_raw_seed(
            &duress_bundle.marmot_mls_seed,
            identity_sk,
            slot_index,
            created_at_utc,
            expires_at_utc,
        )
    }

    pub fn derive_from_raw_seed(
        marmot_seed: &[u8; 32],
        identity_sk: &SigningKey,
        slot_index: u32,
        created_at_utc: i64,
        expires_at_utc: i64,
    ) -> Result<(Self, MarmotKeyPackagePrivate), MarmotMlsError> {
        if expires_at_utc <= created_at_utc {
            return Err(MarmotMlsError::InvalidKeyPackage(
                "expires_at_utc must exceed created_at_utc".to_string(),
            ));
        }

        let hk = Hkdf::<Sha256>::new(Some(&slot_index.to_be_bytes()), marmot_seed);
        let mut init_bytes = [0_u8; 32];
        let mut leaf_bytes = [0_u8; 32];
        hk.expand(b"marmot-v2-hpke-init-secret", &mut init_bytes)
            .map_err(|_| MarmotMlsError::CryptoFailure("HKDF init expand failed".to_string()))?;
        hk.expand(b"marmot-v2-hpke-leaf-secret", &mut leaf_bytes)
            .map_err(|_| MarmotMlsError::CryptoFailure("HKDF leaf expand failed".to_string()))?;

        let init_sk = SecretKey::from_slice(&init_bytes)
            .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))?;
        let leaf_sk = SecretKey::from_slice(&leaf_bytes)
            .map_err(|e| MarmotMlsError::CryptoFailure(e.to_string()))?;

        let init_sec1 = hex::encode(init_sk.public_key().to_sec1_point(true).as_bytes());
        let leaf_sec1 = hex::encode(leaf_sk.public_key().to_sec1_point(true).as_bytes());
        let id_xonly: [u8; 32] = identity_sk.verifying_key().to_bytes().into();
        let identity_xonly_pubkey_hex = hex::encode(id_xonly);

        let mut id_hash = Sha256::new();
        id_hash.update(identity_xonly_pubkey_hex.as_bytes());
        id_hash.update(slot_index.to_be_bytes());
        id_hash.update(init_sec1.as_bytes());
        let key_package_id = format!("mkp-{}", &hex::encode(id_hash.finalize())[..24]);

        let mut pub_kp = Self {
            key_package_id: key_package_id.clone(),
            ciphersuite: MARMOT_CIPHERSUITE_SECP256K1_CHACHA20_SHA256.to_string(),
            identity_xonly_pubkey_hex,
            hpke_init_pubkey_sec1_hex: init_sec1,
            hpke_leaf_pubkey_sec1_hex: leaf_sec1,
            created_at_utc,
            expires_at_utc,
            credential_schnorr_sig_hex: String::new(),
        };
        let digest = pub_kp.signing_digest()?;
        let sig: Signature = identity_sk.sign(&digest);
        pub_kp.credential_schnorr_sig_hex = hex::encode(sig.to_bytes());

        let priv_kp = MarmotKeyPackagePrivate {
            key_package_id,
            hpke_init_secret_bytes: init_bytes,
            hpke_leaf_secret_bytes: leaf_bytes,
            identity_secret_bytes: identity_sk.to_bytes().into(),
        };
        init_bytes.zeroize();
        leaf_bytes.zeroize();

        Ok((pub_kp, priv_kp))
    }

    /// Verifies BIP-340 credential binding, ciphersuite compatibility, curve validity, and expiry.
    pub fn verify(&self, now_utc: i64) -> Result<PublicKey, MarmotMlsError> {
        if self.ciphersuite != MARMOT_CIPHERSUITE_SECP256K1_CHACHA20_SHA256 {
            return Err(MarmotMlsError::UnsupportedCiphersuite(
                self.ciphersuite.clone(),
            ));
        }
        if now_utc >= self.expires_at_utc {
            return Err(MarmotMlsError::ExpiredKeyPackage {
                expires_at_utc: self.expires_at_utc,
                now_utc,
            });
        }

        let _leaf_pk = decode_sec1_pubkey(&self.hpke_leaf_pubkey_sec1_hex)?;
        let init_pk = decode_sec1_pubkey(&self.hpke_init_pubkey_sec1_hex)?;

        let id_bytes = hex::decode(&self.identity_xonly_pubkey_hex)
            .map_err(|e| MarmotMlsError::InvalidKeyPackage(e.to_string()))?;
        let vk = VerifyingKey::from_slice(id_bytes.as_slice())
            .map_err(|e| MarmotMlsError::InvalidKeyPackage(e.to_string()))?;
        let sig_bytes = hex::decode(&self.credential_schnorr_sig_hex)
            .map_err(|e| MarmotMlsError::InvalidKeyPackage(e.to_string()))?;
        let sig = Signature::try_from(sig_bytes.as_slice())
            .map_err(|e| MarmotMlsError::InvalidKeyPackage(e.to_string()))?;

        let digest = self.signing_digest()?;
        vk.verify(&digest, &sig)
            .map_err(|e| MarmotMlsError::InvalidKeyPackage(e.to_string()))?;
        Ok(init_pk)
    }

    pub fn to_nostr_tags(&self) -> Vec<Vec<String>> {
        vec![
            vec!["i".to_string(), self.key_package_id.clone()],
            vec!["mls_ciphersuite".to_string(), self.ciphersuite.clone()],
            vec!["expiration".to_string(), self.expires_at_utc.to_string()],
        ]
    }
}

pub(crate) fn decode_sec1_pubkey(hex_str: &str) -> Result<PublicKey, MarmotMlsError> {
    let raw = hex::decode(hex_str).map_err(|e| MarmotMlsError::InvalidKeyPackage(e.to_string()))?;
    if raw.len() != 33 {
        return Err(MarmotMlsError::InvalidKeyPackage(
            "expected 33-byte compressed SEC1 pubkey".to_string(),
        ));
    }
    let ep = Sec1Point::from_bytes(&raw)
        .map_err(|e| MarmotMlsError::InvalidKeyPackage(e.to_string()))?;
    let affine = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&ep))
        .ok_or_else(|| MarmotMlsError::InvalidKeyPackage("SEC1 point not on curve".to_string()))?;
    PublicKey::from_affine(affine).map_err(|e| MarmotMlsError::InvalidKeyPackage(e.to_string()))
}

/// `kind: 10051` Marmot KeyPackage Relay List declaring which redundant relays host
/// a citizen's `kind: 443` KeyPackages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarmotRelayListRecord {
    pub relays: Vec<String>,
}

impl MarmotRelayListRecord {
    pub const KIND: CivicEventKind = CivicEventKind::MarmotRelayList;

    pub fn to_nostr_tags(&self) -> Vec<Vec<String>> {
        self.relays
            .iter()
            .map(|url| vec!["relay".to_string(), url.clone()])
            .collect()
    }
}
