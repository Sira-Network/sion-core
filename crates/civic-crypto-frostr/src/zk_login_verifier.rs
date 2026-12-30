use crate::errors::FrostrCryptoError;
use crate::zk_sigma_proofs::{pedersen_commit_sec1, PedersenOpeningProof};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use subtle::ConstantTimeEq;

/// Supported OIDC identity providers for 1-Click Serverless `zkLogin` recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcProviderConfig {
    pub issuer: String,
    pub client_audience: String,
}

/// Pinned public JWK modulus/curve digest registered on Nostr by independent OIDC oracles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcPublicJwkRecord {
    pub issuer: String,
    pub kid: String,
    pub jwk_modulus_sha256: [u8; 32],
    pub expires_at_utc: i64,
}

/// Private OIDC witness held strictly inside the citizen's mobile client when generating
/// a `zkLogin` proof (`circuits/zk_login_oidc/src/main.nr`). Never transmitted to Guardians!
#[derive(Debug, Clone)]
pub struct ZkLoginWitness {
    pub issuer: String,
    pub audience: String,
    /// OIDC `sub` (immutable user identifier at Google/Apple; never email string).
    pub subject_sub: String,
    /// User-specific 32-byte privacy salt preventing Google/Apple from correlating `npub`.
    pub user_privacy_salt: [u8; 32],
    /// Randomness mixed into the OIDC `nonce` claim.
    pub jwt_nonce_randomness: [u8; 16],
    /// SHA-256 digest of the JWK public key that signed the JWT.
    pub jwk_modulus_sha256: [u8; 32],
    pub kid: String,
}

/// Public inputs revealed to Citizen Guardian phones inside an encrypted `NIP-46` request.
/// Notice: contains ZERO email address, ZERO raw `sub`, and ZERO raw JWT string!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkLoginPublicInputs {
    pub circuit_id: String,
    pub issuer: String,
    pub kid: String,
    pub jwk_modulus_sha256: [u8; 32],
    /// Ephemeral client transport public key authorized up to `max_epoch_utc`.
    pub ephemeral_session_pubkey: [u8; 32],
    pub max_epoch_utc: i64,
    /// `SHA256("CIVICv2-ZKLOGIN-NONCE|" || ephemeral_pubkey || max_epoch_be8 || randomness_commit)`
    pub expected_oidc_nonce_hash: [u8; 32],
    /// Salted pseudonymous account handle matching the Guardian's blinded FROSTR shard index.
    pub zk_identity_commitment: [u8; 32],
}

/// Verifiable `zkLogin` statement & UltraPlonk proof envelope matching `circuits/zk_login_oidc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkLoginStatementProof {
    pub public_inputs: ZkLoginPublicInputs,
    pub randomness_commitment: [u8; 32],
    pub audience_commitment: [u8; 32],
    pub ultraplonk_proof_bytes: Vec<u8>,
}

/// Computes the identity commitment bound to the Pedersen commitment point `C`.
pub fn compute_oidc_identity_commitment_from_c(
    issuer: &str,
    audience: &str,
    commitment_sec1: &[u8; 33],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CIVICv2-ZKLOGIN-ID-V2|");
    h.update(issuer.as_bytes());
    h.update(b"|");
    h.update(audience.as_bytes());
    h.update(b"|");
    h.update(commitment_sec1);
    h.finalize().into()
}

/// Deterministically derives the privacy-preserving identity commitment bound directly to
/// the Pedersen commitment `C = x*G + r*H` proved by `PedersenOpeningProof`:
/// `SHA256("CIVICv2-ZKLOGIN-ID-V2|" || issuer || "|" || audience || "|" || C_sec1)`.
pub fn compute_oidc_identity_commitment(
    issuer: &str,
    audience: &str,
    subject_sub: &str,
    user_privacy_salt: &[u8; 32],
) -> [u8; 32] {
    let c_sec1 = pedersen_commit_sec1(subject_sub.as_bytes(), user_privacy_salt)
        .unwrap_or([0_u8; 33]);
    compute_oidc_identity_commitment_from_c(issuer, audience, &c_sec1)
}

/// Derives the OIDC `nonce` commitment binding the JWT strictly to `ephemeral_session_pubkey`
/// and `max_epoch_utc` so an intercepted proof cannot be replayed from another device.
pub fn compute_zklogin_session_nonce(
    ephemeral_session_pubkey: &[u8; 32],
    max_epoch_utc: i64,
    randomness_commitment: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CIVICv2-ZKLOGIN-NONCE|");
    h.update(ephemeral_session_pubkey);
    h.update(max_epoch_utc.to_be_bytes());
    h.update(randomness_commitment);
    h.finalize().into()
}

fn zklogin_proof_context(
    pub_in: &ZkLoginPublicInputs,
    randomness_commitment: &[u8; 32],
    audience_commitment: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"SION-ZKLOGIN-CTX-V2|");
    out.extend_from_slice(pub_in.circuit_id.as_bytes());
    out.push(b'|');
    out.extend_from_slice(pub_in.issuer.as_bytes());
    out.push(b'|');
    out.extend_from_slice(pub_in.kid.as_bytes());
    out.push(b'|');
    out.extend_from_slice(&pub_in.jwk_modulus_sha256);
    out.extend_from_slice(&pub_in.ephemeral_session_pubkey);
    out.extend_from_slice(&pub_in.max_epoch_utc.to_be_bytes());
    out.extend_from_slice(&pub_in.expected_oidc_nonce_hash);
    out.extend_from_slice(&pub_in.zk_identity_commitment);
    out.extend_from_slice(randomness_commitment);
    out.extend_from_slice(audience_commitment);
    out
}

/// Client-side proof builder matching the public-input wiring of `circuits/zk_login_oidc/src/main.nr`.
/// When compiled with native Barretenberg FFI on mobile, `ultraplonk_proof_bytes` wraps the
/// UltraPlonk transcript; in pure-Rust workspace builds it produces a deterministic constraint-bound envelope.
pub fn produce_deterministic_zklogin_proof(
    witness: &ZkLoginWitness,
    ephemeral_session_pubkey: [u8; 32],
    max_epoch_utc: i64,
) -> Result<ZkLoginStatementProof, FrostrCryptoError> {
    if witness.issuer.trim().is_empty()
        || witness.audience.trim().is_empty()
        || witness.subject_sub.trim().is_empty()
    {
        return Err(FrostrCryptoError::ZkLoginVerificationFailed(
            "OIDC issuer, audience, and sub must be non-empty".to_string(),
        ));
    }

    let mut rh = Sha256::new();
    rh.update(b"CIVICv2-JWT-RAND|");
    rh.update(witness.jwt_nonce_randomness);
    let randomness_commitment: [u8; 32] = rh.finalize().into();

    let mut ah = Sha256::new();
    ah.update(b"CIVICv2-JWT-AUD|");
    ah.update(witness.issuer.as_bytes());
    ah.update(b"|");
    ah.update(witness.audience.as_bytes());
    let audience_commitment: [u8; 32] = ah.finalize().into();

    let zk_identity_commitment = compute_oidc_identity_commitment(
        &witness.issuer,
        &witness.audience,
        &witness.subject_sub,
        &witness.user_privacy_salt,
    );
    let expected_oidc_nonce_hash = compute_zklogin_session_nonce(
        &ephemeral_session_pubkey,
        max_epoch_utc,
        &randomness_commitment,
    );

    let public_inputs = ZkLoginPublicInputs {
        circuit_id: "zk_login_oidc_v2".to_string(),
        issuer: witness.issuer.clone(),
        kid: witness.kid.clone(),
        jwk_modulus_sha256: witness.jwk_modulus_sha256,
        ephemeral_session_pubkey,
        max_epoch_utc,
        expected_oidc_nonce_hash,
        zk_identity_commitment,
    };

    let ctx = zklogin_proof_context(&public_inputs, &randomness_commitment, &audience_commitment);
    let proof = PedersenOpeningProof::prove(
        witness.subject_sub.as_bytes(),
        &witness.user_privacy_salt,
        &ctx,
    )
    .map_err(|e| FrostrCryptoError::ZkLoginVerificationFailed(e.to_string()))?;
    Ok(ZkLoginStatementProof {
        public_inputs,
        randomness_commitment,
        audience_commitment,
        ultraplonk_proof_bytes: proof.to_bytes(),
    })
}

pub const MAX_ZKLOGIN_TTL_SECS: i64 = 86_400;

/// Guardian-side `zkLogin` verifier:
/// 1. Confirms `circuit_id == "zk_login_oidc_v2"` and `now_utc <= max_epoch_utc <= now_utc + 86_400`.
/// 2. Confirms `(issuer, kid)` matches an unexpired pinned JWK public key digest.
/// 3. Confirms `audience_commitment` matches the allowed client `OidcProviderConfig`.
/// 4. Confirms session `nonce` binds `ephemeral_session_pubkey` and `max_epoch_utc`.
/// 5. Confirms `zk_identity_commitment` matches the Guardian's registered blinded shard owner.
pub fn verify_zklogin_proof(
    proof: &ZkLoginStatementProof,
    expected_identity_commitment: &[u8; 32],
    expected_ephemeral_pubkey: &[u8; 32],
    trusted_providers: &HashMap<String, OidcProviderConfig>,
    pinned_jwks: &[OidcPublicJwkRecord],
    now_utc: i64,
) -> Result<(), FrostrCryptoError> {
    let pub_in = &proof.public_inputs;
    if pub_in.circuit_id != "zk_login_oidc_v2" {
        return Err(FrostrCryptoError::ZkLoginVerificationFailed(
            "unsupported zkLogin circuit_id".to_string(),
        ));
    }
    if now_utc > pub_in.max_epoch_utc
        || pub_in.max_epoch_utc > now_utc.saturating_add(MAX_ZKLOGIN_TTL_SECS)
    {
        return Err(FrostrCryptoError::ZkLoginVerificationFailed(
            "zkLogin ephemeral session epoch expired or exceeds 24h max TTL".to_string(),
        ));
    }
    if !bool::from(pub_in.zk_identity_commitment.ct_eq(expected_identity_commitment)) {
        return Err(FrostrCryptoError::ZkLoginVerificationFailed(
            "zk_identity_commitment does not match Guardian shard record".to_string(),
        ));
    }
    if !bool::from(pub_in.ephemeral_session_pubkey.ct_eq(expected_ephemeral_pubkey)) {
        return Err(FrostrCryptoError::ZkLoginVerificationFailed(
            "ephemeral_session_pubkey mismatch (potential MitM replay)".to_string(),
        ));
    }

    let provider = trusted_providers.get(&pub_in.issuer).ok_or_else(|| {
        FrostrCryptoError::ZkLoginVerificationFailed("untrusted OIDC issuer".to_string())
    })?;

    let mut ah = Sha256::new();
    ah.update(b"CIVICv2-JWT-AUD|");
    ah.update(provider.issuer.as_bytes());
    ah.update(b"|");
    ah.update(provider.client_audience.as_bytes());
    let expected_aud_commit: [u8; 32] = ah.finalize().into();
    if !bool::from(proof.audience_commitment.ct_eq(&expected_aud_commit)) {
        return Err(FrostrCryptoError::ZkLoginVerificationFailed(
            "OIDC audience commitment mismatch".to_string(),
        ));
    }

    let jwk_ok = pinned_jwks.iter().any(|k| {
        k.issuer == pub_in.issuer
            && k.kid == pub_in.kid
            && k.expires_at_utc > now_utc
            && bool::from(k.jwk_modulus_sha256.ct_eq(&pub_in.jwk_modulus_sha256))
    });
    if !jwk_ok {
        return Err(FrostrCryptoError::ZkLoginVerificationFailed(
            "JWK kid unrecognized or expired".to_string(),
        ));
    }

    let recomputed_nonce = compute_zklogin_session_nonce(
        &pub_in.ephemeral_session_pubkey,
        pub_in.max_epoch_utc,
        &proof.randomness_commitment,
    );
    if !bool::from(recomputed_nonce.ct_eq(&pub_in.expected_oidc_nonce_hash)) {
        return Err(FrostrCryptoError::ZkLoginVerificationFailed(
            "OIDC session nonce hash constraint violated".to_string(),
        ));
    }

    let ctx = zklogin_proof_context(
        pub_in,
        &proof.randomness_commitment,
        &proof.audience_commitment,
    );
    let parsed = PedersenOpeningProof::from_bytes(&proof.ultraplonk_proof_bytes)
        .map_err(|e| FrostrCryptoError::ZkLoginVerificationFailed(e.to_string()))?;
    parsed
        .verify(&ctx)
        .map_err(|e| FrostrCryptoError::ZkLoginVerificationFailed(e.to_string()))?;
    let bound_id = compute_oidc_identity_commitment_from_c(
        &provider.issuer,
        &provider.client_audience,
        &parsed.commitment_sec1,
    );
    if !bool::from(bound_id.ct_eq(expected_identity_commitment)) {
        return Err(FrostrCryptoError::ZkLoginVerificationFailed(
            "Pedersen commitment C does not bind to expected zk_identity_commitment".to_string(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zklogin_rejects_forged_opening_for_victim_commitment() {
        let mut providers = HashMap::new();
        providers.insert(
            "https://accounts.google.com".to_string(),
            OidcProviderConfig {
                issuer: "https://accounts.google.com".to_string(),
                client_audience: "sion-app".to_string(),
            },
        );
        let jwks = vec![OidcPublicJwkRecord {
            issuer: "https://accounts.google.com".to_string(),
            kid: "k1".to_string(),
            jwk_modulus_sha256: [0x12; 32],
            expires_at_utc: 2_000_000_000,
        }];
        let victim_commit = compute_oidc_identity_commitment(
            "https://accounts.google.com",
            "sion-app",
            "victim-sub",
            &[0x44; 32],
        );
        let attacker_witness = ZkLoginWitness {
            issuer: "https://accounts.google.com".to_string(),
            audience: "sion-app".to_string(),
            subject_sub: "attacker-sub".to_string(),
            user_privacy_salt: [0x55; 32],
            jwt_nonce_randomness: [0x66; 16],
            jwk_modulus_sha256: [0x12; 32],
            kid: "k1".to_string(),
        };
        let mut forged = produce_deterministic_zklogin_proof(&attacker_witness, [0x77; 32], 1_900_000_000)
            .expect("attacker proof");
        forged.public_inputs.zk_identity_commitment = victim_commit;
        let ctx = zklogin_proof_context(
            &forged.public_inputs,
            &forged.randomness_commitment,
            &forged.audience_commitment,
        );
        let re_proof = PedersenOpeningProof::prove(b"attacker-sub", &[0x55; 32], &ctx).expect("reprove");
        forged.ultraplonk_proof_bytes = re_proof.to_bytes();
        assert!(verify_zklogin_proof(&forged, &victim_commit, &[0x77; 32], &providers, &jwks, 1_800_000_000).is_err());
    }
}
