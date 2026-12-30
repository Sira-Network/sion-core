//! # `zk_residency_nullifier_v3` — Fully Unlinkable Pointcheval-Sanders Residency Proofs
//!
//! Uses Pointcheval-Sanders (2016) randomizable short signatures on BLS12-381 paired with
//! a zero-knowledge DLEQ scope nullifier (`Q = m * M(ward|scope)`):
//! - **Full issuer-and-verifier unlinkability (Blind PS16 issuance + ward-bound scalar):**
//!   - **Blind issuance (Pointcheval-Sanders CT-RSA 2016 §4.2):** The resident commits to their
//!     ward-bound scalar `m = H(ward_id, secret_seed)` as `C = b*G1 + m*Y1` with a Schnorr PoK of
//!     `(b, m)`. The ward issuer never sees `m` or `secret_seed`, yet returns a valid blind signature
//!     `(sigma_1, sigma_2_blind)` that the resident unblinds and pairing-verifies against `issuer_pk`.
//!   - **Cross-scope unlinkability:** Every proof re-randomizes `(sigma_1, sigma_2)` with fresh
//!     CSPRNG `(t, r)` so two proofs by the same resident on different scopes (issues/polls) are
//!     computationally unlinkable to both verifiers AND the ward issuer (zero shared bytes).
//! - **Ward-bound scalar derivation:** Reusing `secret_seed` across two different wards yields
//!   cryptographically independent scalars `m_1 != m_2`.
//! - **One-person-one-vote:** The scope nullifier `SHA-256(len(ward)||ward||len(scope)||scope||Q)`
//!   is completely deterministic per `(resident_secret, ward_id, scope_id)`.
//! - **Pure Rust, `unsafe`-free, WASM/Android compatible** (`ark-bls12-381` 0.6).

use crate::zk_sigma_proofs::verify_residency_merkle_dleq_hex;
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
use ark_ff::{PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const CIRCUIT_ID_V3: &str = "zk_residency_nullifier_v3";
pub const CIRCUIT_ID_V2: &str = "zk_residency_nullifier_v2";
pub const CIRCUIT_ID_V2_LOCAL_DEV: &str = "zk_residency_nullifier_v2_local_dev";
pub const CIRCUIT_ID_VMN_DEV: &str = "vmn_physical_presence_v2_dev";

const PS_ISSUER_DOMAIN: &[u8] = b"CIVICv3-PS-ISSUER|";
const H2G1_DOMAIN: &[u8] = b"SION-ZK-V3-H2G1|";
const NULLIFIER_DOMAIN: &[u8] = b"SION-ZK-V3-NULLIFIER|";
const CHALLENGE_DOMAIN: &[u8] = b"SION-ZK-RES-V3-PS-DLEQ|";
const SCALAR_DOMAIN: &[u8] = b"SION-ZK-V3-SCALAR-M|";
const BLIND_POK_DOMAIN: &[u8] = b"SION-ZK-V3-BLIND-POK|";

fn write_len_prefixed(h: &mut Sha256, data: &[u8]) {
    let len = data.len() as u64;
    h.update(len.to_be_bytes());
    h.update(data);
}

fn is_strict_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn random_fr(nonzero: bool) -> Result<Zeroizing<Fr>, &'static str> {
    let mut buf = Zeroizing::new([0_u8; 64]);
    for _ in 0..32 {
        getrandom::fill(&mut *buf).map_err(|_| "CSPRNG unavailable for v3 ZK proof")?;
        let s = Zeroizing::new(Fr::from_le_bytes_mod_order(&*buf));
        buf.zeroize();
        if !nonzero || !s.is_zero() {
            return Ok(s);
        }
    }
    Err("failed to sample non-zero BLS12-381 scalar")
}

fn hash_to_fr(domain: &[u8], parts: &[&[u8]]) -> Fr {
    let mut h = Sha256::new();
    h.update(domain);
    for p in parts {
        write_len_prefixed(&mut h, p);
    }
    let d1: Zeroizing<[u8; 32]> = Zeroizing::new(h.finalize().into());
    let mut h2 = Sha256::new();
    h2.update(domain);
    h2.update(b"EXT|");
    h2.update(*d1);
    let d2: Zeroizing<[u8; 32]> = Zeroizing::new(h2.finalize().into());
    let mut wide = Zeroizing::new([0_u8; 64]);
    wide[..32].copy_from_slice(&*d1);
    wide[32..].copy_from_slice(&*d2);
    Fr::from_le_bytes_mod_order(&*wide)
}

/// Derives the resident's private BLS12-381 scalar `m` bound strictly to `(ward_id, secret_seed)`.
/// Reusing `secret_seed` across different wards yields independent scalars `m_1 != m_2`.
pub fn derive_resident_scalar_v3(ward_id: &str, secret_seed: &[u8]) -> Fr {
    hash_to_fr(SCALAR_DOMAIN, &[ward_id.as_bytes(), secret_seed])
}

/// Hash-to-curve into the prime-order BLS12-381 `G1` subgroup using length-prefixed `(ward_id, scope_id)`.
pub fn hash_to_g1_scope_base(ward_id: &str, scope_id: &str) -> Result<G1Affine, &'static str> {
    for ctr in 0_u32..1024 {
        let mut h = Sha256::new();
        h.update(H2G1_DOMAIN);
        write_len_prefixed(&mut h, ward_id.as_bytes());
        write_len_prefixed(&mut h, scope_id.as_bytes());
        h.update(ctr.to_be_bytes());
        let d1: [u8; 32] = h.finalize().into();
        let mut h2 = Sha256::new();
        h2.update(H2G1_DOMAIN);
        h2.update(b"Y|");
        h2.update(d1);
        let d2: [u8; 32] = h2.finalize().into();
        let mut cand = [0_u8; 48];
        cand[..32].copy_from_slice(&d1);
        cand[32..48].copy_from_slice(&d2[..16]);
        if let Some(pt) = G1Affine::from_random_bytes(&cand) {
            let cleared = pt.clear_cofactor();
            if !cleared.is_zero() {
                return Ok(cleared);
            }
        }
    }
    Err("hash_to_g1_scope_base failed to find valid subgroup point")
}

/// Computes the length-prefixed deterministic scope nullifier bound to `Q = m * M(ward|scope)`.
pub fn derive_scope_nullifier_v3(ward_id: &str, scope_id: &str, q_compressed_48: &[u8; 48]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(NULLIFIER_DOMAIN);
    write_len_prefixed(&mut h, ward_id.as_bytes());
    write_len_prefixed(&mut h, scope_id.as_bytes());
    h.update(q_compressed_48);
    h.finalize().into()
}

fn serialize_g1_48(p: &G1Affine) -> Result<[u8; 48], &'static str> {
    let mut buf = [0_u8; 48];
    p.serialize_compressed(&mut buf[..])
        .map_err(|_| "failed to serialize G1 point")?;
    Ok(buf)
}

fn serialize_g2_96(p: &G2Affine) -> Result<[u8; 96], &'static str> {
    let mut buf = [0_u8; 96];
    p.serialize_compressed(&mut buf[..])
        .map_err(|_| "failed to serialize G2 point")?;
    Ok(buf)
}

fn serialize_fr_32(s: &Fr) -> Result<[u8; 32], &'static str> {
    let mut buf = [0_u8; 32];
    s.serialize_compressed(&mut buf[..])
        .map_err(|_| "failed to serialize Fr scalar")?;
    Ok(buf)
}

fn deserialize_g1_48(bytes: &[u8; 48]) -> Result<G1Affine, &'static str> {
    G1Affine::deserialize_compressed(&bytes[..]).map_err(|_| "invalid compressed BLS12-381 G1 point")
}

fn deserialize_g2_96(bytes: &[u8; 96]) -> Result<G2Affine, &'static str> {
    G2Affine::deserialize_compressed(&bytes[..]).map_err(|_| "invalid compressed BLS12-381 G2 point")
}

fn deserialize_fr_32(bytes: &[u8; 32]) -> Result<Fr, &'static str> {
    Fr::deserialize_compressed(&bytes[..]).map_err(|_| "invalid canonical BLS12-381 Fr scalar")
}

/// Computes the deterministic `v3` scope nullifier for `(secret_seed, ward_id, scope_id)`.
pub fn compute_v3_nullifier(
    secret_seed: &[u8],
    ward_id: &str,
    scope_id: &str,
) -> Result<[u8; 32], &'static str> {
    let m = Zeroizing::new(derive_resident_scalar_v3(ward_id, secret_seed));
    let m_pt = hash_to_g1_scope_base(ward_id, scope_id)?;
    let q_pt = (m_pt.into_group() * *m).into_affine();
    let q_48 = serialize_g1_48(&q_pt)?;
    Ok(derive_scope_nullifier_v3(ward_id, scope_id, &q_48))
}

/// Ward Electoral Authority public key for `zk_residency_nullifier_v3` (Pointcheval-Sanders on BLS12-381).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WardIssuerPublicKeyV3 {
    pub x_tilde_96: [u8; 96],
    pub y_tilde_96: [u8; 96],
}

impl WardIssuerPublicKeyV3 {
    /// Deterministic 32-byte ward root hash pinned in `WARD_MERKLE_ROOTS` for `v3` wards.
    pub fn ward_root_hash(&self, ward_id: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(PS_ISSUER_DOMAIN);
        write_len_prefixed(&mut h, ward_id.as_bytes());
        h.update(self.x_tilde_96);
        h.update(self.y_tilde_96);
        h.finalize().into()
    }
}

/// Secret Pointcheval-Sanders ward issuer keypair (zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WardIssuerKeypairV3 {
    x_bytes: [u8; 32],
    y_bytes: [u8; 32],
    #[zeroize(skip)]
    pk: WardIssuerPublicKeyV3,
}

impl std::fmt::Debug for WardIssuerKeypairV3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WardIssuerKeypairV3")
            .field("x_bytes", &"[REDACTED]")
            .field("y_bytes", &"[REDACTED]")
            .field("pk", &self.pk)
            .finish()
    }
}

/// Public parameters for blind PS16 credential issuance (`Y_1 = y * G_1` alongside `issuer_pk`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindIssuanceParamsV3 {
    pub issuer_pk: WardIssuerPublicKeyV3,
    pub y_1_48: [u8; 48],
}

impl BlindIssuanceParamsV3 {
    /// Pairing-verifies that `e(Y_1, G_2) == e(G_1, Y_tilde)` so a rogue issuer cannot supply
    /// a mismatched `Y_1` to extract or corrupt a citizen's commitment.
    pub fn verify_y1(&self) -> Result<(), &'static str> {
        let x_tilde = deserialize_g2_96(&self.issuer_pk.x_tilde_96)?;
        let y_tilde = deserialize_g2_96(&self.issuer_pk.y_tilde_96)?;
        let y_1 = deserialize_g1_48(&self.y_1_48)?;
        if x_tilde.is_zero() || y_tilde.is_zero() || y_1.is_zero() {
            return Err("identity point forbidden in blind issuance parameters");
        }
        let lhs = Bls12_381::pairing(y_1, G2Affine::generator());
        let rhs = Bls12_381::pairing(G1Affine::generator(), y_tilde);
        if lhs != rhs {
            return Err("blind issuance Y_1 does not match issuer y_tilde pairing");
        }
        Ok(())
    }
}

/// Blinded issuance request sent by resident to ward issuer: `C = b*G_1 + m*Y_1` plus Schnorr PoK of `(b, m)`.
/// Never reveals `m`, `b`, or `secret_seed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindIssuanceRequestV3 {
    pub ward_id: String,
    pub commitment_c_48: [u8; 48],
    pub pok_challenge_32: [u8; 32],
    pub pok_resp_b_32: [u8; 32],
    pub pok_resp_m_32: [u8; 32],
}

/// Blinded Pointcheval-Sanders signature returned by ward issuer (`sigma_2_blind = u*(x*G_1 + C)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindSignatureV3 {
    pub sigma_1_48: [u8; 48],
    pub sigma_2_blind_48: [u8; 48],
}

/// Client-side state held across a blind PS16 issuance exchange (secrets zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BlindIssuanceStateV3 {
    secret_m_bytes: [u8; 32],
    blind_b_bytes: [u8; 32],
    #[zeroize(skip)]
    ward_id: String,
    #[zeroize(skip)]
    issuer_pk: WardIssuerPublicKeyV3,
    #[zeroize(skip)]
    y_1_48: [u8; 48],
}

impl std::fmt::Debug for BlindIssuanceStateV3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlindIssuanceStateV3")
            .field("ward_id", &self.ward_id)
            .field("secret_m_bytes", &"[REDACTED]")
            .field("blind_b_bytes", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl BlindIssuanceStateV3 {
    /// Begins blind PS16 credential issuance by committing to `m = H(ward_id, secret_seed)` with
    /// fresh CSPRNG blinding scalar `b` and proving knowledge of `(b, m)` via Fiat-Shamir Schnorr PoK.
    pub fn begin(
        ward_id: &str,
        secret_seed: &[u8],
        params: &BlindIssuanceParamsV3,
    ) -> Result<(Self, BlindIssuanceRequestV3), &'static str> {
        if ward_id.is_empty() || secret_seed.is_empty() {
            return Err("ward_id and secret_seed must be non-empty for blind issuance");
        }
        params.verify_y1()?;
        let y_1 = deserialize_g1_48(&params.y_1_48)?;
        let m = Zeroizing::new(derive_resident_scalar_v3(ward_id, secret_seed));
        let b = random_fr(true)?;
        let g1 = G1Projective::generator();
        let c_pt = (g1 * *b + y_1.into_group() * *m).into_affine();
        if c_pt.is_zero() {
            return Err("degenerate zero commitment in blind issuance");
        }
        let c_48 = serialize_g1_48(&c_pt)?;

        let k_b = random_fr(false)?;
        let k_m = random_fr(false)?;
        let r_pt = (g1 * *k_b + y_1.into_group() * *k_m).into_affine();
        let r_48 = serialize_g1_48(&r_pt)?;
        let ch = hash_to_fr(
            BLIND_POK_DOMAIN,
            &[
                ward_id.as_bytes(),
                &params.issuer_pk.x_tilde_96,
                &params.issuer_pk.y_tilde_96,
                &params.y_1_48,
                &c_48,
                &r_48,
            ],
        );
        let s_b = *k_b + ch * *b;
        let s_m = *k_m + ch * *m;

        let state = Self {
            secret_m_bytes: serialize_fr_32(&m)?,
            blind_b_bytes: serialize_fr_32(&b)?,
            ward_id: ward_id.to_string(),
            issuer_pk: params.issuer_pk.clone(),
            y_1_48: params.y_1_48,
        };
        let req = BlindIssuanceRequestV3 {
            ward_id: ward_id.to_string(),
            commitment_c_48: c_48,
            pok_challenge_32: serialize_fr_32(&ch)?,
            pok_resp_b_32: serialize_fr_32(&s_b)?,
            pok_resp_m_32: serialize_fr_32(&s_m)?,
        };
        Ok((state, req))
    }

    /// Unblinds `sigma_2 = sigma_2_blind - b * sigma_1` and pairing-verifies the resulting
    /// `ResidentCredentialV3` against `issuer_pk` before accepting it.
    pub fn unblind_and_verify(self, sig: &BlindSignatureV3) -> Result<ResidentCredentialV3, &'static str> {
        let sigma_1 = deserialize_g1_48(&sig.sigma_1_48)?;
        let sigma_2_blind = deserialize_g1_48(&sig.sigma_2_blind_48)?;
        let x_tilde = deserialize_g2_96(&self.issuer_pk.x_tilde_96)?;
        let y_tilde = deserialize_g2_96(&self.issuer_pk.y_tilde_96)?;
        if sigma_1.is_zero() || x_tilde.is_zero() || y_tilde.is_zero() {
            return Err("identity point forbidden in blind signature");
        }
        let m = Zeroizing::new(deserialize_fr_32(&self.secret_m_bytes)?);
        let b = Zeroizing::new(deserialize_fr_32(&self.blind_b_bytes)?);
        let sigma_2 = (sigma_2_blind.into_group() - sigma_1.into_group() * *b).into_affine();
        let rhs_g2 = (x_tilde.into_group() + y_tilde.into_group() * *m).into_affine();
        let lhs = Bls12_381::pairing(sigma_1, rhs_g2);
        let rhs = Bls12_381::pairing(sigma_2, G2Affine::generator());
        if lhs != rhs {
            return Err("unblinded PS16 credential failed pairing verification");
        }
        Ok(ResidentCredentialV3 {
            secret_m_bytes: self.secret_m_bytes,
            sigma_1_48: sig.sigma_1_48,
            sigma_2_48: serialize_g1_48(&sigma_2)?,
        })
    }
}

impl WardIssuerKeypairV3 {
    pub fn generate() -> Result<Self, &'static str> {
        let x = random_fr(true)?;
        let y = random_fr(true)?;
        Self::from_scalars(&x, &y)
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, &'static str> {
        let x = Zeroizing::new(hash_to_fr(b"CIVICv3-PS-KEY-X|", &[seed]));
        let y = Zeroizing::new(hash_to_fr(b"CIVICv3-PS-KEY-Y|", &[seed]));
        if x.is_zero() || y.is_zero() {
            return Err("degenerate PS issuer seed");
        }
        Self::from_scalars(&x, &y)
    }

    fn from_scalars(x: &Fr, y: &Fr) -> Result<Self, &'static str> {
        let g2 = G2Projective::generator();
        let x_tilde = (g2 * *x).into_affine();
        let y_tilde = (g2 * *y).into_affine();
        Ok(Self {
            x_bytes: serialize_fr_32(x)?,
            y_bytes: serialize_fr_32(y)?,
            pk: WardIssuerPublicKeyV3 {
                x_tilde_96: serialize_g2_96(&x_tilde)?,
                y_tilde_96: serialize_g2_96(&y_tilde)?,
            },
        })
    }

    pub fn public_key(&self) -> &WardIssuerPublicKeyV3 {
        &self.pk
    }

    pub fn ward_root_hash(&self, ward_id: &str) -> [u8; 32] {
        self.pk.ward_root_hash(ward_id)
    }

    /// Computes the public `G1` generator commitment `Y_1 = y * G_1` required for blind PS16 issuance.
    pub fn y1_point_48(&self) -> Result<[u8; 48], &'static str> {
        let y = Zeroizing::new(deserialize_fr_32(&self.y_bytes)?);
        let y_1 = (G1Projective::generator() * *y).into_affine();
        serialize_g1_48(&y_1)
    }

    /// Exports the public parameters (`issuer_pk` + `Y_1`) for blind PS16 issuance.
    pub fn blind_issuance_params(&self) -> Result<BlindIssuanceParamsV3, &'static str> {
        Ok(BlindIssuanceParamsV3 {
            issuer_pk: self.pk.clone(),
            y_1_48: self.y1_point_48()?,
        })
    }

    /// Verifies a resident's Schnorr PoK for `C = b*G_1 + m*Y_1` and issues a blind PS16 signature
    /// without learning `m`, `b`, or `secret_seed` (full issuer-and-verifier unlinkability).
    ///
    /// **Deployment invariant:** Every ward MUST use a distinct `WardIssuerKeypairV3`; never share
    /// one issuer keypair across wards, because the PS16 signature itself binds to the issuer key
    /// and `m` (not `ward_id`).
    pub fn issue_blind_credential(
        &self,
        expected_ward_id: &str,
        req: &BlindIssuanceRequestV3,
    ) -> Result<BlindSignatureV3, &'static str> {
        if expected_ward_id.is_empty() || req.ward_id != expected_ward_id {
            return Err("blind issuance request ward_id mismatch");
        }
        let c_pt = deserialize_g1_48(&req.commitment_c_48)?;
        if c_pt.is_zero() {
            return Err("identity commitment forbidden in blind issuance");
        }
        let ch = deserialize_fr_32(&req.pok_challenge_32)?;
        let s_b = deserialize_fr_32(&req.pok_resp_b_32)?;
        let s_m = deserialize_fr_32(&req.pok_resp_m_32)?;
        let x = Zeroizing::new(deserialize_fr_32(&self.x_bytes)?);
        let y = Zeroizing::new(deserialize_fr_32(&self.y_bytes)?);
        let g1 = G1Projective::generator();
        let y_1 = (g1 * *y).into_affine();
        let y_1_48 = serialize_g1_48(&y_1)?;
        let r_p = (g1 * s_b + y_1.into_group() * s_m - c_pt.into_group() * ch).into_affine();
        let r_p_48 = serialize_g1_48(&r_p)?;
        let c_prime = hash_to_fr(
            BLIND_POK_DOMAIN,
            &[
                expected_ward_id.as_bytes(),
                &self.pk.x_tilde_96,
                &self.pk.y_tilde_96,
                &y_1_48,
                &req.commitment_c_48,
                &r_p_48,
            ],
        );
        let c_prime_32 = serialize_fr_32(&c_prime)?;
        if !bool::from(c_prime_32.ct_eq(&req.pok_challenge_32)) {
            return Err("blind issuance Schnorr PoK verification failed");
        }
        let u = random_fr(true)?;
        let sigma_1 = (g1 * *u).into_affine();
        if sigma_1.is_zero() {
            return Err("degenerate zero sigma_1 in blind issuance");
        }
        let sigma_2_blind = ((g1 * *x + c_pt.into_group()) * *u).into_affine();
        Ok(BlindSignatureV3 {
            sigma_1_48: serialize_g1_48(&sigma_1)?,
            sigma_2_blind_48: serialize_g1_48(&sigma_2_blind)?,
        })
    }

    /// Non-blind local test helper binding `m = H(ward_id, secret_seed)`.
    /// Prefer `issue_blind_credential` in production so the issuer never sees `m` or `secret_seed`.
    pub fn issue_credential(
        &self,
        ward_id: &str,
        secret_seed: &[u8],
    ) -> Result<ResidentCredentialV3, &'static str> {
        let m = Zeroizing::new(derive_resident_scalar_v3(ward_id, secret_seed));
        let x = Zeroizing::new(deserialize_fr_32(&self.x_bytes)?);
        let y = Zeroizing::new(deserialize_fr_32(&self.y_bytes)?);
        let u = random_fr(true)?;
        let h_pt = G1Projective::generator() * *u;
        let sigma_1 = h_pt.into_affine();
        let sigma_2 = (h_pt * (*x + *y * *m)).into_affine();
        Ok(ResidentCredentialV3 {
            secret_m_bytes: serialize_fr_32(&m)?,
            sigma_1_48: serialize_g1_48(&sigma_1)?,
            sigma_2_48: serialize_g1_48(&sigma_2)?,
        })
    }
}

/// Citizen's private randomizable Pointcheval-Sanders credential (`zk_residency_nullifier_v3`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ResidentCredentialV3 {
    secret_m_bytes: [u8; 32],
    #[zeroize(skip)]
    pub sigma_1_48: [u8; 48],
    #[zeroize(skip)]
    pub sigma_2_48: [u8; 48],
}

impl std::fmt::Debug for ResidentCredentialV3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResidentCredentialV3")
            .field("secret_m_bytes", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl ResidentCredentialV3 {
    /// Reconstructs a `ResidentCredentialV3` from canonical serialized parts (validates canonical non-zero `Fr` and `G1` points).
    pub fn from_parts(
        secret_m_bytes: [u8; 32],
        sigma_1_48: [u8; 48],
        sigma_2_48: [u8; 48],
    ) -> Result<Self, &'static str> {
        let m = Zeroizing::new(deserialize_fr_32(&secret_m_bytes)?);
        if m.is_zero() {
            return Err("zero scalar m forbidden in ResidentCredentialV3");
        }
        let s1 = deserialize_g1_48(&sigma_1_48)?;
        let _s2 = deserialize_g1_48(&sigma_2_48)?;
        if s1.is_zero() {
            return Err("identity sigma_1 forbidden in ResidentCredentialV3");
        }
        Ok(Self {
            secret_m_bytes,
            sigma_1_48,
            sigma_2_48,
        })
    }

    /// Pairing-verifies this credential directly against `issuer_pk` at load time so mismatched
    /// or corrupted credentials fail closed before enrolling.
    pub fn verify_against_issuer(&self, issuer_pk: &WardIssuerPublicKeyV3) -> Result<(), &'static str> {
        let m = Zeroizing::new(deserialize_fr_32(&self.secret_m_bytes)?);
        if m.is_zero() {
            return Err("zero scalar m forbidden in ResidentCredentialV3");
        }
        let sigma_1 = deserialize_g1_48(&self.sigma_1_48)?;
        let sigma_2 = deserialize_g1_48(&self.sigma_2_48)?;
        let x_tilde = deserialize_g2_96(&issuer_pk.x_tilde_96)?;
        let y_tilde = deserialize_g2_96(&issuer_pk.y_tilde_96)?;
        if sigma_1.is_zero() || x_tilde.is_zero() || y_tilde.is_zero() {
            return Err("identity point forbidden in ResidentCredentialV3");
        }
        let rhs_g2 = (x_tilde.into_group() + y_tilde.into_group() * *m).into_affine();
        if Bls12_381::pairing(sigma_1, rhs_g2) != Bls12_381::pairing(sigma_2, G2Affine::generator()) {
            return Err("ResidentCredentialV3 failed pairing verification against issuer_pk");
        }
        Ok(())
    }

    /// Exports raw `secret_m_bytes` strictly for saving into a `0600` credential file.
    pub fn export_secret_m_bytes(&self) -> [u8; 32] {
        self.secret_m_bytes
    }

    pub fn compute_scope_nullifier(&self, ward_id: &str, scope_id: &str) -> Result<[u8; 32], &'static str> {
        let m = Zeroizing::new(deserialize_fr_32(&self.secret_m_bytes)?);
        let m_pt = hash_to_g1_scope_base(ward_id, scope_id)?;
        let q_pt = (m_pt.into_group() * *m).into_affine();
        let q_48 = serialize_g1_48(&q_pt)?;
        Ok(derive_scope_nullifier_v3(ward_id, scope_id, &q_48))
    }
}

/// Serialized `432`-byte (`864` lowercase hex chars) fully unlinkable residency + nullifier proof.
///
/// Layout: `x_tilde (96B) || y_tilde (96B) || sigma_1' (48B) || sigma_2' (48B) || Q (48B) || c (32B) || s_m (32B) || s_r (32B)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidencyUnlinkableV3Proof {
    pub x_tilde_96: [u8; 96],
    pub y_tilde_96: [u8; 96],
    pub sigma_1_prime_48: [u8; 48],
    pub sigma_2_prime_48: [u8; 48],
    pub q_48: [u8; 48],
    pub challenge_c_32: [u8; 32],
    pub response_m_32: [u8; 32],
    pub response_r_32: [u8; 32],
}

impl ResidencyUnlinkableV3Proof {
    pub const WIRE_BYTES: usize = 96 + 96 + 48 + 48 + 48 + 32 + 32 + 32; // 432 bytes

    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        cred: &ResidentCredentialV3,
        issuer_pk: &WardIssuerPublicKeyV3,
        ward_id: &str,
        scope_id: &str,
        authoritative_ward_root: &[u8; 32],
        scope_nullifier: &[u8; 32],
    ) -> Result<Self, &'static str> {
        let expected_root = issuer_pk.ward_root_hash(ward_id);
        if !bool::from(expected_root.ct_eq(authoritative_ward_root)) {
            return Err("issuer_pk does not match authoritative ward root");
        }
        let m = Zeroizing::new(deserialize_fr_32(&cred.secret_m_bytes)?);
        let sigma_1 = deserialize_g1_48(&cred.sigma_1_48)?;
        let sigma_2 = deserialize_g1_48(&cred.sigma_2_48)?;
        let x_tilde = deserialize_g2_96(&issuer_pk.x_tilde_96)?;
        let y_tilde = deserialize_g2_96(&issuer_pk.y_tilde_96)?;
        if sigma_1.is_zero() || x_tilde.is_zero() || y_tilde.is_zero() {
            return Err("identity point not allowed in PS credential");
        }

        // Re-randomize credential with fresh CSPRNG (t, r) for complete cross-scope unlinkability
        let t = random_fr(true)?;
        let r = random_fr(false)?;
        let sigma_1_p = (sigma_1.into_group() * *t).into_affine();
        if sigma_1_p.is_zero() {
            return Err("degenerate re-randomized sigma_1");
        }
        let sigma_2_p = (sigma_2.into_group() * *t + sigma_1_p.into_group() * *r).into_affine();
        let sigma_1_p_48 = serialize_g1_48(&sigma_1_p)?;
        let sigma_2_p_48 = serialize_g1_48(&sigma_2_p)?;

        // Scope nullifier point Q = m * M(ward|scope)
        let m_base = hash_to_g1_scope_base(ward_id, scope_id)?;
        let q_pt = (m_base.into_group() * *m).into_affine();
        let q_48 = serialize_g1_48(&q_pt)?;
        let expected_nul = derive_scope_nullifier_v3(ward_id, scope_id, &q_48);
        if !bool::from(expected_nul.ct_eq(scope_nullifier)) {
            return Err("scope_nullifier does not bind to v3 credential and scope");
        }

        // Nonce commitments (R_gt in GT, R_q in G1)
        let k_m = random_fr(false)?;
        let k_r = random_fr(false)?;
        let g2 = G2Projective::generator();
        let r_gt_rhs = (y_tilde.into_group() * *k_m + g2 * *k_r).into_affine();
        let r_gt = Bls12_381::pairing(sigma_1_p, r_gt_rhs);
        let mut r_gt_bytes = Vec::with_capacity(576);
        r_gt.0
            .serialize_compressed(&mut r_gt_bytes)
            .map_err(|_| "failed to serialize R_gt")?;
        let r_q = (m_base.into_group() * *k_m).into_affine();
        let r_q_48 = serialize_g1_48(&r_q)?;

        let c = hash_to_fr(
            CHALLENGE_DOMAIN,
            &[
                ward_id.as_bytes(),
                scope_id.as_bytes(),
                &issuer_pk.x_tilde_96,
                &issuer_pk.y_tilde_96,
                &sigma_1_p_48,
                &sigma_2_p_48,
                &q_48,
                scope_nullifier,
                &r_gt_bytes,
                &r_q_48,
            ],
        );
        let s_m = *k_m + c * *m;
        let s_r = *k_r + c * *r;

        let out = Self {
            x_tilde_96: issuer_pk.x_tilde_96,
            y_tilde_96: issuer_pk.y_tilde_96,
            sigma_1_prime_48: sigma_1_p_48,
            sigma_2_prime_48: sigma_2_p_48,
            q_48,
            challenge_c_32: serialize_fr_32(&c)?,
            response_m_32: serialize_fr_32(&s_m)?,
            response_r_32: serialize_fr_32(&s_r)?,
        };
        out.verify(ward_id, scope_id, authoritative_ward_root, scope_nullifier)?;
        Ok(out)
    }

    pub fn verify(
        &self,
        ward_id: &str,
        scope_id: &str,
        authoritative_ward_root: &[u8; 32],
        scope_nullifier: &[u8; 32],
    ) -> Result<(), &'static str> {
        let issuer_pk = WardIssuerPublicKeyV3 {
            x_tilde_96: self.x_tilde_96,
            y_tilde_96: self.y_tilde_96,
        };
        let expected_root = issuer_pk.ward_root_hash(ward_id);
        if !bool::from(expected_root.ct_eq(authoritative_ward_root)) {
            return Err("v3 proof issuer key does not match authoritative ward root");
        }
        let expected_nul = derive_scope_nullifier_v3(ward_id, scope_id, &self.q_48);
        if !bool::from(expected_nul.ct_eq(scope_nullifier)) {
            return Err("v3 scope_nullifier does not bind to Q");
        }

        let x_tilde = deserialize_g2_96(&self.x_tilde_96)?;
        let y_tilde = deserialize_g2_96(&self.y_tilde_96)?;
        let sigma_1_p = deserialize_g1_48(&self.sigma_1_prime_48)?;
        let sigma_2_p = deserialize_g1_48(&self.sigma_2_prime_48)?;
        let q_pt = deserialize_g1_48(&self.q_48)?;
        if x_tilde.is_zero() || y_tilde.is_zero() || sigma_1_p.is_zero() || q_pt.is_zero() {
            return Err("identity point forbidden in v3 proof");
        }
        let c = deserialize_fr_32(&self.challenge_c_32)?;
        let s_m = deserialize_fr_32(&self.response_m_32)?;
        let s_r = deserialize_fr_32(&self.response_r_32)?;

        let m_base = hash_to_g1_scope_base(ward_id, scope_id)?;
        let r_q_p = (m_base.into_group() * s_m - q_pt.into_group() * c).into_affine();
        let r_q_p_48 = serialize_g1_48(&r_q_p)?;

        let g2 = G2Projective::generator();
        let rhs_1 = (y_tilde.into_group() * s_m + g2 * s_r + x_tilde.into_group() * c).into_affine();
        let rhs_2 = (-(g2 * c)).into_affine();
        let r_gt_p = Bls12_381::multi_pairing([sigma_1_p, sigma_2_p], [rhs_1, rhs_2]);
        let mut r_gt_p_bytes = Vec::with_capacity(576);
        r_gt_p
            .0
            .serialize_compressed(&mut r_gt_p_bytes)
            .map_err(|_| "failed to serialize R_gt'")?;

        let c_prime = hash_to_fr(
            CHALLENGE_DOMAIN,
            &[
                ward_id.as_bytes(),
                scope_id.as_bytes(),
                &self.x_tilde_96,
                &self.y_tilde_96,
                &self.sigma_1_prime_48,
                &self.sigma_2_prime_48,
                &self.q_48,
                scope_nullifier,
                &r_gt_p_bytes,
                &r_q_p_48,
            ],
        );
        let c_prime_32 = serialize_fr_32(&c_prime)?;
        if !bool::from(c_prime_32.ct_eq(&self.challenge_c_32)) {
            return Err("v3 Pointcheval-Sanders DLEQ proof verification failed");
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_BYTES);
        out.extend_from_slice(&self.x_tilde_96);
        out.extend_from_slice(&self.y_tilde_96);
        out.extend_from_slice(&self.sigma_1_prime_48);
        out.extend_from_slice(&self.sigma_2_prime_48);
        out.extend_from_slice(&self.q_48);
        out.extend_from_slice(&self.challenge_c_32);
        out.extend_from_slice(&self.response_m_32);
        out.extend_from_slice(&self.response_r_32);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != Self::WIRE_BYTES {
            return Err("invalid v3 unlinkable residency proof length (expected 432 bytes)");
        }
        let mut p = Self {
            x_tilde_96: [0_u8; 96],
            y_tilde_96: [0_u8; 96],
            sigma_1_prime_48: [0_u8; 48],
            sigma_2_prime_48: [0_u8; 48],
            q_48: [0_u8; 48],
            challenge_c_32: [0_u8; 32],
            response_m_32: [0_u8; 32],
            response_r_32: [0_u8; 32],
        };
        let mut off = 0;
        p.x_tilde_96.copy_from_slice(&bytes[off..off + 96]); off += 96;
        p.y_tilde_96.copy_from_slice(&bytes[off..off + 96]); off += 96;
        p.sigma_1_prime_48.copy_from_slice(&bytes[off..off + 48]); off += 48;
        p.sigma_2_prime_48.copy_from_slice(&bytes[off..off + 48]); off += 48;
        p.q_48.copy_from_slice(&bytes[off..off + 48]); off += 48;
        p.challenge_c_32.copy_from_slice(&bytes[off..off + 32]); off += 32;
        p.response_m_32.copy_from_slice(&bytes[off..off + 32]); off += 32;
        p.response_r_32.copy_from_slice(&bytes[off..off + 32]);
        Ok(p)
    }
}

/// Verifies a strict lowercase 864-char (`432B`) `ResidencyUnlinkableV3Proof` hex string.
pub fn verify_residency_unlinkable_v3_hex(
    proof_hex: &str,
    ward_id: &str,
    scope_id: &str,
    authoritative_ward_root: &[u8; 32],
    scope_nullifier: &[u8; 32],
) -> Result<(), &'static str> {
    if !is_strict_lower_hex(proof_hex, ResidencyUnlinkableV3Proof::WIRE_BYTES * 2) {
        return Err("v3 proof_hex must be exact lowercase 864-char hex (no whitespace)");
    }
    let raw = hex::decode(proof_hex).map_err(|_| "v3 proof_hex is not valid hex")?;
    let parsed = ResidencyUnlinkableV3Proof::from_bytes(&raw)?;
    parsed.verify(ward_id, scope_id, authoritative_ward_root, scope_nullifier)
}

/// Unified verifier strictly binding `circuit_id` to exact proof wire format.
/// Prevents mislabeling a linkable `v2` proof (`1424` hex) as `zk_residency_nullifier_v3`
/// or accepting arbitrary/dev-only `circuit_id` strings in production.
pub fn verify_residency_proof_for_circuit_hex(
    circuit_id: &str,
    allow_dev_circuits: bool,
    proof_hex: &str,
    ward_id: &str,
    scope_id: &str,
    authoritative_ward_root: &[u8; 32],
    scope_nullifier: &[u8; 32],
) -> Result<(), &'static str> {
    match (circuit_id, proof_hex.len()) {
        (CIRCUIT_ID_V3, 864) => verify_residency_unlinkable_v3_hex(
            proof_hex,
            ward_id,
            scope_id,
            authoritative_ward_root,
            scope_nullifier,
        ),
        (CIRCUIT_ID_V2, 1424) => verify_residency_merkle_dleq_hex(
            proof_hex,
            ward_id,
            scope_id,
            authoritative_ward_root,
            scope_nullifier,
        ),
        (CIRCUIT_ID_V2_LOCAL_DEV | CIRCUIT_ID_VMN_DEV, 1424) if allow_dev_circuits => {
            verify_residency_merkle_dleq_hex(
                proof_hex,
                ward_id,
                scope_id,
                authoritative_ward_root,
                scope_nullifier,
            )
        }
        _ => Err("circuit_id does not match residency proof format or is disallowed"),
    }
}

/// Unified verifier accepting either:
/// - `864` strict lowercase hex chars (`432B`): `zk_residency_nullifier_v3` (fully unlinkable PS BLS12-381)
/// - `1424` strict lowercase hex chars (`712B`): `zk_residency_nullifier_v2` (Merkle+DLEQ)
pub fn verify_residency_proof_hex(
    proof_hex: &str,
    ward_id: &str,
    scope_id: &str,
    authoritative_ward_root: &[u8; 32],
    scope_nullifier: &[u8; 32],
) -> Result<(), &'static str> {
    match proof_hex.len() {
        864 => verify_residency_unlinkable_v3_hex(
            proof_hex,
            ward_id,
            scope_id,
            authoritative_ward_root,
            scope_nullifier,
        ),
        1424 => verify_residency_merkle_dleq_hex(
            proof_hex,
            ward_id,
            scope_id,
            authoritative_ward_root,
            scope_nullifier,
        ),
        _ => Err("residency proof must be 864 hex (v3 unlinkable) or 1424 hex (v2 Merkle+DLEQ)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_unlinkable_proof_roundtrip_unlinkability_and_self_attacks() {
        let issuer = WardIssuerKeypairV3::from_seed(b"ward-148-electoral-authority").expect("issuer");
        let ward_id = "IN-KA-BLR-W148";
        let root = issuer.ward_root_hash(ward_id);
        let cred = issuer.issue_credential(ward_id, b"citizen-epic-secret-01").expect("cred");

        // 1. Valid proof on scope-A and scope-B
        let nul_a = cred.compute_scope_nullifier(ward_id, "issue-A").expect("nul_a");
        let nul_b = cred.compute_scope_nullifier(ward_id, "issue-B").expect("nul_b");
        assert_ne!(nul_a, nul_b);

        let pa = ResidencyUnlinkableV3Proof::prove(&cred, issuer.public_key(), ward_id, "issue-A", &root, &nul_a)
            .expect("prove A");
        let pb = ResidencyUnlinkableV3Proof::prove(&cred, issuer.public_key(), ward_id, "issue-B", &root, &nul_b)
            .expect("prove B");
        let hex_a = hex::encode(pa.to_bytes());
        let hex_b = hex::encode(pb.to_bytes());
        assert_eq!(hex_a.len(), 864);
        assert!(verify_residency_proof_hex(&hex_a, ward_id, "issue-A", &root, &nul_a).is_ok());
        assert!(verify_residency_proof_hex(&hex_b, ward_id, "issue-B", &root, &nul_b).is_ok());

        // 2. Cross-scope unlinkability: randomized sigma_1', sigma_2', Q, and nullifier must ALL differ
        assert_ne!(pa.sigma_1_prime_48, pb.sigma_1_prime_48);
        assert_ne!(pa.sigma_2_prime_48, pb.sigma_2_prime_48);
        assert_ne!(pa.q_48, pb.q_48);

        // 3. Same-scope deterministic nullifier (double-voting impossible)
        let pa2 = ResidencyUnlinkableV3Proof::prove(&cred, issuer.public_key(), ward_id, "issue-A", &root, &nul_a)
            .expect("prove A2");
        assert_ne!(pa.sigma_1_prime_48, pa2.sigma_1_prime_48);
        assert_eq!(pa.q_48, pa2.q_48);
        let nul_a2 = compute_v3_nullifier(b"citizen-epic-secret-01", ward_id, "issue-A").expect("nul_a2");
        assert_eq!(nul_a, nul_a2);

        // 4. Reject whitespace / uppercase hex
        assert!(verify_residency_proof_hex(&format!(" {hex_a}"), ward_id, "issue-A", &root, &nul_a).is_err());
        assert!(verify_residency_proof_hex(&hex_a.to_ascii_uppercase(), ward_id, "issue-A", &root, &nul_a).is_err());

        // 5. Reject cross-ward swap & wrong issuer root
        assert!(verify_residency_proof_hex(&hex_a, "IN-KA-BLR-W149", "issue-A", &root, &nul_a).is_err());
        let other_issuer = WardIssuerKeypairV3::from_seed(b"rogue-issuer").expect("rogue");
        let rogue_root = other_issuer.ward_root_hash(ward_id);
        assert!(verify_residency_proof_hex(&hex_a, ward_id, "issue-A", &rogue_root, &nul_a).is_err());

        // 6. Reject forged credential from rogue issuer
        let rogue_cred = other_issuer.issue_credential(ward_id, b"citizen-epic-secret-01").expect("rc");
        assert!(ResidencyUnlinkableV3Proof::prove(&rogue_cred, issuer.public_key(), ward_id, "issue-A", &root, &nul_a).is_err());

        // 7. Reject tampered sigma_2', identity sigma_1', sigma_2', Q, x_tilde, y_tilde
        let mut bad = pa.clone();
        bad.sigma_2_prime_48[0] ^= 0x01;
        assert!(bad.verify(ward_id, "issue-A", &root, &nul_a).is_err());

        let id_g1 = serialize_g1_48(&G1Affine::identity()).expect("id_g1");
        let id_g2 = serialize_g2_96(&G2Affine::identity()).expect("id_g2");
        let mut id_pt = pa.clone();
        id_pt.sigma_1_prime_48 = id_g1;
        assert!(id_pt.verify(ward_id, "issue-A", &root, &nul_a).is_err());

        let mut id_s2 = pa.clone();
        id_s2.sigma_2_prime_48 = id_g1;
        assert!(id_s2.verify(ward_id, "issue-A", &root, &nul_a).is_err());

        let mut id_q = pa.clone();
        id_q.q_48 = id_g1;
        assert!(id_q.verify(ward_id, "issue-A", &root, &nul_a).is_err());

        let mut id_x = pa.clone();
        id_x.x_tilde_96 = id_g2;
        assert!(id_x.verify(ward_id, "issue-A", &root, &nul_a).is_err());

        let mut id_y = pa.clone();
        id_y.y_tilde_96 = id_g2;
        assert!(id_y.verify(ward_id, "issue-A", &root, &nul_a).is_err());

        // 8. Reject non-canonical Fr >= r ([0xff; 32]) in c, s_m, s_r
        let mut bad_c = pa.clone();
        bad_c.challenge_c_32 = [0xff; 32];
        assert!(bad_c.verify(ward_id, "issue-A", &root, &nul_a).is_err());
        let mut bad_sm = pa.clone();
        bad_sm.response_m_32 = [0xff; 32];
        assert!(bad_sm.verify(ward_id, "issue-A", &root, &nul_a).is_err());
        let mut bad_sr = pa.clone();
        bad_sr.response_r_32 = [0xff; 32];
        assert!(bad_sr.verify(ward_id, "issue-A", &root, &nul_a).is_err());

        // 9. Reject invalid/off-curve G1 & G2 encodings
        let mut bad_g1 = pa.clone();
        bad_g1.q_48 = [0xff; 48];
        assert!(bad_g1.verify(ward_id, "issue-A", &root, &nul_a).is_err());
        let mut bad_g2 = pa;
        bad_g2.x_tilde_96 = [0xff; 96];
        assert!(bad_g2.verify(ward_id, "issue-A", &root, &nul_a).is_err());
    }

    #[test]
    fn circuit_id_binding_rejects_v2_v3_mislabeling_and_unauth_dev() {
        use crate::voter_qr_residency::WardResidencyMerkleTree;
        use crate::zk_sigma_proofs::{
            compute_dleq_nullifier, residency_commitment_sec1, residency_merkle_leaf_from_c,
            ResidencyMerkleDleqProof,
        };

        let ward_id = "IN-KA-BLR-W148";
        let scope_id = "issue-circuit-bind";

        // Build valid v3 proof
        let issuer = WardIssuerKeypairV3::from_seed(b"bind-issuer").expect("issuer");
        let root_v3 = issuer.ward_root_hash(ward_id);
        let cred = issuer.issue_credential(ward_id, b"bind-citizen").expect("cred");
        let nul_v3 = cred.compute_scope_nullifier(ward_id, scope_id).expect("nul_v3");
        let pv3 = ResidencyUnlinkableV3Proof::prove(&cred, issuer.public_key(), ward_id, scope_id, &root_v3, &nul_v3)
            .expect("pv3");
        let hex_v3 = hex::encode(pv3.to_bytes());

        // Build valid v2 proof
        let mut tree = WardResidencyMerkleTree::new(ward_id);
        let c_sec1 = residency_commitment_sec1(b"bind-citizen", b"bind-blind").expect("c");
        let leaf = residency_merkle_leaf_from_c(ward_id, &c_sec1);
        let idx = tree.append_leaf(leaf).expect("append");
        let root_v2 = tree.root();
        let mp = tree.prove(idx).expect("mp");
        let nul_v2 = compute_dleq_nullifier(b"bind-citizen", ward_id, scope_id).expect("nul_v2");
        let pv2 = ResidencyMerkleDleqProof::prove(
            b"bind-citizen",
            b"bind-blind",
            ward_id,
            scope_id,
            &root_v2,
            &nul_v2,
            mp.leaf_index,
            mp.siblings,
        )
        .expect("pv2");
        let hex_v2 = hex::encode(pv2.to_bytes());

        // Exact matches pass
        assert!(verify_residency_proof_for_circuit_hex(CIRCUIT_ID_V3, false, &hex_v3, ward_id, scope_id, &root_v3, &nul_v3).is_ok());
        assert!(verify_residency_proof_for_circuit_hex(CIRCUIT_ID_V2, false, &hex_v2, ward_id, scope_id, &root_v2, &nul_v2).is_ok());

        // Mislabeling rejected
        assert!(verify_residency_proof_for_circuit_hex(CIRCUIT_ID_V3, false, &hex_v2, ward_id, scope_id, &root_v2, &nul_v2).is_err());
        assert!(verify_residency_proof_for_circuit_hex(CIRCUIT_ID_V2, false, &hex_v3, ward_id, scope_id, &root_v3, &nul_v3).is_err());
        assert!(verify_residency_proof_for_circuit_hex("foo", true, &hex_v2, ward_id, scope_id, &root_v2, &nul_v2).is_err());
        assert!(verify_residency_proof_for_circuit_hex("foo", true, &hex_v3, ward_id, scope_id, &root_v3, &nul_v3).is_err());

        // Dev circuit ID rejected when allow_dev_circuits == false, accepted when true with valid 1424-hex v2 proof
        assert!(verify_residency_proof_for_circuit_hex(CIRCUIT_ID_V2_LOCAL_DEV, false, &hex_v2, ward_id, scope_id, &root_v2, &nul_v2).is_err());
        assert!(verify_residency_proof_for_circuit_hex(CIRCUIT_ID_V2_LOCAL_DEV, true, &hex_v2, ward_id, scope_id, &root_v2, &nul_v2).is_ok());
        assert!(verify_residency_proof_for_circuit_hex(CIRCUIT_ID_VMN_DEV, false, &hex_v2, ward_id, scope_id, &root_v2, &nul_v2).is_err());
        assert!(verify_residency_proof_for_circuit_hex(CIRCUIT_ID_VMN_DEV, true, &hex_v2, ward_id, scope_id, &root_v2, &nul_v2).is_ok());
    }

    #[test]
    fn blind_ps16_issuance_unlinkability_ward_isolation_and_self_attacks() {
        let issuer = WardIssuerKeypairV3::from_seed(b"blind-ward-148-issuer").expect("issuer");
        let params = issuer.blind_issuance_params().expect("params");
        let ward_id = "IN-KA-BLR-W148";
        let root = issuer.ward_root_hash(ward_id);
        let seed = b"citizen-secret-blind-01";

        // 1. Two blind issuances for same (ward_id, seed) are completely unlinkable to issuer
        let (st1, req1) = BlindIssuanceStateV3::begin(ward_id, seed, &params).expect("begin1");
        let (st2, req2) = BlindIssuanceStateV3::begin(ward_id, seed, &params).expect("begin2");
        assert_ne!(req1.commitment_c_48, req2.commitment_c_48);
        let sig1 = issuer.issue_blind_credential(ward_id, &req1).expect("issue1");
        let sig2 = issuer.issue_blind_credential(ward_id, &req2).expect("issue2");
        assert_ne!(sig1.sigma_1_48, sig2.sigma_1_48);
        assert_ne!(sig1.sigma_2_blind_48, sig2.sigma_2_blind_48);

        let cred1 = st1.unblind_and_verify(&sig1).expect("unblind1");
        let cred2 = st2.unblind_and_verify(&sig2).expect("unblind2");
        let nul1 = cred1.compute_scope_nullifier(ward_id, "poll-1").expect("nul1");
        let nul2 = cred2.compute_scope_nullifier(ward_id, "poll-1").expect("nul2");
        assert_eq!(nul1, nul2, "same citizen/ward/scope yields deterministic nullifier");
        let p1 = ResidencyUnlinkableV3Proof::prove(&cred1, issuer.public_key(), ward_id, "poll-1", &root, &nul1)
            .expect("p1");
        assert!(verify_residency_proof_for_circuit_hex(
            CIRCUIT_ID_V3,
            false,
            &hex::encode(p1.to_bytes()),
            ward_id,
            "poll-1",
            &root,
            &nul1
        )
        .is_ok());

        // 2. Ward-bound scalar isolation + distinct per-ward issuer enforcement
        let m_w148 = derive_resident_scalar_v3("IN-KA-BLR-W148", seed);
        let m_w149 = derive_resident_scalar_v3("IN-KA-BLR-W149", seed);
        assert_ne!(m_w148, m_w149);
        let issuer_w149 = WardIssuerKeypairV3::from_seed(b"blind-ward-149-issuer").expect("issuer 149");
        let params_w149 = issuer_w149.blind_issuance_params().expect("params 149");
        let root_w149 = issuer_w149.ward_root_hash("IN-KA-BLR-W149");
        let (st_other, req_other) =
            BlindIssuanceStateV3::begin("IN-KA-BLR-W149", seed, &params_w149).expect("begin other");
        let sig_other = issuer_w149
            .issue_blind_credential("IN-KA-BLR-W149", &req_other)
            .expect("issue other");
        let cred_other = st_other.unblind_and_verify(&sig_other).expect("unblind other");
        assert_ne!(cred1.export_secret_m_bytes(), cred_other.export_secret_m_bytes());
        assert!(cred1.verify_against_issuer(issuer.public_key()).is_ok());
        assert!(cred1.verify_against_issuer(issuer_w149.public_key()).is_err());
        let nul_cross = cred1.compute_scope_nullifier("IN-KA-BLR-W149", "poll-1").expect("nul_cross");
        assert!(ResidencyUnlinkableV3Proof::prove(
            &cred1,
            issuer_w149.public_key(),
            "IN-KA-BLR-W149",
            "poll-1",
            &root_w149,
            &nul_cross,
        )
        .is_err());

        // 3. Tampered / cross-ward / identity BlindIssuanceRequestV3 rejected
        let (_, req_bad) = BlindIssuanceStateV3::begin(ward_id, seed, &params).expect("begin bad");
        assert!(issuer.issue_blind_credential("IN-KA-BLR-W149", &req_bad).is_err());
        let mut t_c = req_bad.clone();
        t_c.commitment_c_48[0] ^= 0x01;
        assert!(issuer.issue_blind_credential(ward_id, &t_c).is_err());
        let mut t_ch = req_bad.clone();
        t_ch.pok_challenge_32[0] ^= 0x01;
        assert!(issuer.issue_blind_credential(ward_id, &t_ch).is_err());
        let mut t_sb = req_bad.clone();
        t_sb.pok_resp_b_32[0] ^= 0x01;
        assert!(issuer.issue_blind_credential(ward_id, &t_sb).is_err());
        let mut t_sm = req_bad.clone();
        t_sm.pok_resp_m_32[0] ^= 0x01;
        assert!(issuer.issue_blind_credential(ward_id, &t_sm).is_err());
        let mut id_c = req_bad;
        id_c.commitment_c_48 = serialize_g1_48(&G1Affine::identity()).expect("id_g1");
        assert!(issuer.issue_blind_credential(ward_id, &id_c).is_err());

        // 4. Malicious issuer y_1, identity sigma_1, and tampered sigma_2_blind rejected
        let other_issuer = WardIssuerKeypairV3::from_seed(b"evil-issuer").expect("evil");
        let mut bad_params = params.clone();
        bad_params.y_1_48 = other_issuer.y1_point_48().expect("evil y1");
        assert!(BlindIssuanceStateV3::begin(ward_id, seed, &bad_params).is_err());

        let (st_id, req_id) = BlindIssuanceStateV3::begin(ward_id, seed, &params).expect("begin id");
        let mut sig_id = issuer.issue_blind_credential(ward_id, &req_id).expect("issue id");
        sig_id.sigma_1_48 = serialize_g1_48(&G1Affine::identity()).expect("id_g1");
        assert!(st_id.unblind_and_verify(&sig_id).is_err());

        let (st_tam, req_tam) = BlindIssuanceStateV3::begin(ward_id, seed, &params).expect("begin tam");
        let mut sig_tam = issuer.issue_blind_credential(ward_id, &req_tam).expect("issue tam");
        sig_tam.sigma_2_blind_48[0] ^= 0x01;
        assert!(st_tam.unblind_and_verify(&sig_tam).is_err());
    }
}
