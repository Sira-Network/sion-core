use crate::errors::CivicFfiError;
use civic_crypto_frostr::prelude::{
    aggregate_bip340_signature, frost_round1_commit, frost_round2_sign, verify_bip340_raw,
    KeySharePackage, PublicVerificationPackage, SigningPackage,
};
use k256::schnorr::{Signature, SigningKey};
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Standard `NIP-01` Signed Nostr Event wire structure shared across WebSockets,
/// `CEP-41` WebRTC streams, and BitChat BLE store-and-forward gossip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nip01SignedEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: i64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

/// Computes the exact `NIP-01` canonical 32-byte event ID:
/// `SHA256(JSON([0, pubkey_lowercase_hex, created_at, kind, tags, content]))`.
pub fn xonly_pubkey_hex_from_secret(sk_bytes: &[u8; 32]) -> Result<String, CivicFfiError> {
    let sk = SigningKey::from_bytes(sk_bytes.into())
        .map_err(|_| CivicFfiError::invalid_arg("invalid secp256k1 secret key"))?;
    let pk_bytes: [u8; 32] = sk.verifying_key().to_bytes().into();
    Ok(hex::encode(pk_bytes))
}

/// Signs a 32-byte SHA-256 digest with a raw BIP-340 `SigningKey` (used for handle-claim PoP).
pub fn sign_bip340_digest_hex(sk_bytes: &[u8; 32], msg32: &[u8; 32]) -> Result<String, CivicFfiError> {
    let sk = SigningKey::from_bytes(sk_bytes.into())
        .map_err(|_| CivicFfiError::invalid_arg("invalid secp256k1 secret key"))?;
    let mut aux = [0_u8; 32];
    getrandom::fill(&mut aux).map_err(|e| CivicFfiError::FrostrCrypto {
        message: e.to_string(),
    })?;
    let sig: Signature = sk
        .sign_raw(msg32, &aux)
        .map_err(|_| CivicFfiError::invalid_arg("BIP-340 signing failed"))?;
    Ok(hex::encode(sig.to_bytes()))
}

pub fn compute_nip01_event_id(
    pubkey_xonly_hex: &str,
    created_at: i64,
    kind: u16,
    tags: &[Vec<String>],
    content: &str,
) -> Result<[u8; 32], CivicFfiError> {
    let norm_pk = pubkey_xonly_hex.trim().to_ascii_lowercase();
    if norm_pk.len() != 64 || hex::decode(&norm_pk).is_err() {
        return Err(CivicFfiError::invalid_arg(
            "NIP-01 pubkey must be 64-char lowercase hex",
        ));
    }
    let commitment_array = json!([0, norm_pk, created_at, kind, tags, content]);
    let serialized =
        serde_json::to_string(&commitment_array).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
    Ok(Sha256::digest(serialized.as_bytes()).into())
}

/// Signs a `NIP-01` Nostr event with an ephemeral single-device `SigningKey`
/// (used strictly for BJ Fogg `< 2s` zero-install App Clip / Instant App first tap
/// before the citizen upgrades to `2-of-3` `FROSTR` threshold ownership).
pub fn sign_ephemeral_nip01_event(
    ephemeral_sk: &SigningKey,
    created_at: i64,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
) -> Result<Nip01SignedEvent, CivicFfiError> {
    let pk_bytes: [u8; 32] = ephemeral_sk.verifying_key().to_bytes().into();
    let pubkey = hex::encode(pk_bytes);
    let id_bytes = compute_nip01_event_id(&pubkey, created_at, kind, &tags, &content)?;
    let mut aux = [0_u8; 32];
    getrandom::fill(&mut aux).map_err(|e| CivicFfiError::FrostrCrypto {
        message: e.to_string(),
    })?;
    let sig: Signature = ephemeral_sk
        .sign_raw(&id_bytes, &aux)
        .map_err(|e| CivicFfiError::FrostrCrypto {
            message: e.to_string(),
        })?;

    Ok(Nip01SignedEvent {
        id: hex::encode(id_bytes),
        pubkey,
        created_at,
        kind,
        tags,
        content,
        sig: hex::encode(sig.to_bytes()),
    })
}

/// Signs a standard `NIP-01` Nostr event using two local/cloud `FROSTR` threshold shares
/// (`Share #1` from `DualVaultStore` + `Share #2` from Personal Cloud) in ~5 ms without
/// reconstructing the citizen's master `nsec`!
#[allow(clippy::too_many_arguments)]
pub fn sign_frostr_2of2_nip01_event<R: CryptoRng>(
    rng: &mut R,
    share_a: &KeySharePackage,
    share_b: &KeySharePackage,
    public_pkg: &PublicVerificationPackage,
    created_at: i64,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
) -> Result<Nip01SignedEvent, CivicFfiError> {
    let pubkey = hex::encode(public_pkg.group_xonly_pubkey);
    let id_bytes = compute_nip01_event_id(&pubkey, created_at, kind, &tags, &content)?;

    let (n_a, c_a) = frost_round1_commit(rng, share_a)?;
    let (n_b, c_b) = frost_round1_commit(rng, share_b)?;

    let mut commitments = BTreeMap::new();
    commitments.insert(c_a.participant, c_a);
    commitments.insert(c_b.participant, c_b);

    let pkg = SigningPackage {
        group_xonly_pubkey: public_pkg.group_xonly_pubkey,
        message: id_bytes.to_vec(),
        commitments,
    };

    let p_a = frost_round2_sign(share_a, n_a, &pkg)?;
    let p_b = frost_round2_sign(share_b, n_b, &pkg)?;
    let sig_64 = aggregate_bip340_signature(&pkg, public_pkg, &[p_a, p_b])?;

    Ok(Nip01SignedEvent {
        id: hex::encode(id_bytes),
        pubkey,
        created_at,
        kind,
        tags,
        content,
        sig: hex::encode(sig_64),
    })
}

/// Verifies both the `NIP-01` canonical `event.id` SHA-256 hash AND the 64-byte raw BIP-340
/// Schnorr signature over `id_bytes`.
pub fn verify_nip01_event(event: &Nip01SignedEvent) -> Result<(), CivicFfiError> {
    let expected_id = compute_nip01_event_id(
        &event.pubkey,
        event.created_at,
        event.kind,
        &event.tags,
        &event.content,
    )?;
    if event.id != hex::encode(expected_id) {
        return Err(CivicFfiError::invalid_arg(
            "NIP-01 event.id SHA-256 mismatch",
        ));
    }

    let pk_vec =
        hex::decode(&event.pubkey).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
    let sig_vec =
        hex::decode(&event.sig).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
    if pk_vec.len() != 32 || sig_vec.len() != 64 {
        return Err(CivicFfiError::invalid_arg(
            "invalid NIP-01 pubkey or sig byte length",
        ));
    }

    let mut pk_32 = [0_u8; 32];
    pk_32.copy_from_slice(&pk_vec);
    let mut sig_64 = [0_u8; 64];
    sig_64.copy_from_slice(&sig_vec);

    verify_bip340_raw(&pk_32, &expected_id, &sig_64)?;
    Ok(())
}
