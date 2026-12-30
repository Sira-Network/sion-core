//! Pure-`k256` Zero-Knowledge Sigma Proofs (`unsafe_code = "forbid"`, `wasm32`-safe).
//!
//! Replaces placeholder hash-binding tags (`"aa".repeat(64)`) with non-interactive
//! Fiat-Shamir Sigma proofs over `secp256k1` whose public commitments/nullifiers are
//! cryptographically bound to the proof points:
//!
//! 1. **Pedersen Commitment (`C = x*G + r*H`) + Okamoto/Schnorr Proof of Knowledge:**
//!    Proves knowledge of secret opening `(x, r)` for a caller-checked commitment `C`.
//!    Generator `H` is derived via try-and-increment hash-to-curve with unknown discrete log
//!    relative to `G` (`NUMS` property).
//!    **Scope note:** Binding `C` to `zk_identity_commitment` prevents forging a proof for
//!    an existing identity commitment; full in-ZK OIDC RSA-2048 JWT verification requires
//!    the Barretenberg circuit verifier (`circuits/zk_login_oidc`).
//! 2. **Chaum-Pedersen DLEQ Equality Proof (`C = x*G + r*H`, `Q = x*M`):**
//!    Proves the deterministic scope nullifier point `Q = x * HashToCurve(ward_id|scope_id)`
//!    uses the exact same secret `x` committed inside `C`, and enforces
//!    `scope_nullifier == SHA256("SION-ZK-NULLIFIER-V2|" || ward_id || "|" || scope_id || "|" || Q)`.
//!    **Scope note:** Full anonymous Merkle-membership proving `C` is inside `ward_merkle_root`
//!    without revealing leaf position requires the Barretenberg circuit verifier
//!    (`circuits/zk_residency_nullifier`) or an external registrar commitment list.

use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::elliptic_curve::Group;
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar, Sec1Point};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const NUMS_H_DOMAIN: &[u8] = b"SION-ZK-NUMS-GENERATOR-H-SECP256K1-V1|";
const H2C_DOMAIN: &[u8] = b"SION-ZK-HASH-TO-CURVE-SECP256K1-V1|";
const OKAMOTO_DOMAIN: &[u8] = b"SION-ZK-OKAMOTO-PEDERSEN-V1|";
const RESIDENCY_DLEQ_DOMAIN: &[u8] = b"SION-ZK-RESIDENCY-DLEQ-V1|";
const NULLIFIER_BIND_DOMAIN: &[u8] = b"SION-ZK-NULLIFIER-V2|";

fn scalar_to_bytes32(s: &Scalar) -> [u8; 32] {
    let repr = s.to_repr();
    let mut out = [0_u8; 32];
    out.copy_from_slice(repr.as_slice());
    out
}

/// Converts arbitrary bytes to a non-zero secp256k1 scalar using domain-separated SHA-256.
pub fn hash_to_scalar(domain: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut counter: u32 = 0;
    loop {
        let mut h = Sha256::new();
        h.update(domain);
        h.update(counter.to_be_bytes());
        for p in parts {
            h.update((p.len() as u64).to_be_bytes());
            h.update(p);
        }
        let digest: [u8; 32] = h.finalize().into();
        let s = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(digest));
        if s != Scalar::ZERO {
            return s;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Deterministic try-and-increment hash-to-curve returning a valid non-identity secp256k1 point
/// with unknown discrete logarithm relative to `G`.
pub fn hash_to_point(domain: &[u8], label: &[u8]) -> ProjectivePoint {
    let mut counter: u32 = 0;
    loop {
        let mut h = Sha256::new();
        h.update(domain);
        h.update(counter.to_be_bytes());
        h.update((label.len() as u64).to_be_bytes());
        h.update(label);
        let x_bytes = h.finalize();

        let mut sec1 = [0_u8; 33];
        sec1[0] = 0x02;
        sec1[1..33].copy_from_slice(&x_bytes);
        if let Ok(encoded) = Sec1Point::from_bytes(sec1) {
            if let Some(aff) = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&encoded)) {
                let pt = ProjectivePoint::from(aff);
                if !bool::from(pt.is_identity()) {
                    return pt;
                }
            }
        }
        counter = counter.wrapping_add(1);
    }
}

/// Secondary NUMS generator `H` with unknown `log_G(H)`.
pub fn generator_h() -> ProjectivePoint {
    hash_to_point(NUMS_H_DOMAIN, b"pedersen-blinder-v1")
}

/// Compresses a non-identity point to 33-byte SEC1 form.
pub fn compress_point(pt: &ProjectivePoint) -> Result<[u8; 33], &'static str> {
    if bool::from(pt.is_identity()) {
        return Err("point at infinity rejected");
    }
    let ep = pt.to_affine().to_sec1_point(true);
    let mut out = [0_u8; 33];
    if ep.as_bytes().len() != 33 {
        return Err("invalid compressed point length");
    }
    out.copy_from_slice(ep.as_bytes());
    Ok(out)
}

/// Decompresses a 33-byte SEC1 point and rejects the point at infinity.
pub fn decompress_point(bytes: &[u8]) -> Result<ProjectivePoint, &'static str> {
    if bytes.len() != 33 || (bytes[0] != 0x02 && bytes[0] != 0x03) {
        return Err("expected 33-byte compressed SEC1 point");
    }
    let ep = Sec1Point::from_bytes(bytes).map_err(|_| "malformed SEC1 encoding")?;
    let aff = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&ep))
        .ok_or("point not on secp256k1 curve")?;
    let pt = ProjectivePoint::from(aff);
    if bool::from(pt.is_identity()) {
        return Err("point at infinity rejected");
    }
    Ok(pt)
}

fn scalar_from_32(bytes: &[u8]) -> Result<Scalar, &'static str> {
    if bytes.len() != 32 {
        return Err("scalar must be 32 bytes");
    }
    let mut arr = [0_u8; 32];
    arr.copy_from_slice(bytes);
    let opt = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(arr)));
    let s = opt.ok_or("scalar out of curve order range")?;
    if s == Scalar::ZERO {
        return Err("zero scalar rejected");
    }
    Ok(s)
}

/// Computes the compressed SEC1 Pedersen commitment `C = x*G + r*H`.
pub fn pedersen_commit_sec1(x_secret: &[u8], r_blind: &[u8]) -> Result<[u8; 33], &'static str> {
    let x = hash_to_scalar(b"SION-ZK-X-SCALAR|", &[x_secret]);
    let r = hash_to_scalar(b"SION-ZK-R-SCALAR|", &[r_blind]);
    let c_pt = ProjectivePoint::GENERATOR * x + generator_h() * r;
    compress_point(&c_pt)
}

/// Computes the compressed SEC1 Pedersen commitment `C = x*G + r*H` using the exact
/// `ResidencyDleqProof` scalar domains (`SION-ZK-RES-X|`, `SION-ZK-RES-R|`).
pub fn residency_commitment_sec1(
    secret_x_seed: &[u8],
    blind_r_seed: &[u8],
) -> Result<[u8; 33], &'static str> {
    let x = hash_to_scalar(b"SION-ZK-RES-X|", &[secret_x_seed]);
    let r = hash_to_scalar(b"SION-ZK-RES-R|", &[blind_r_seed]);
    let c_pt = ProjectivePoint::GENERATOR * x + generator_h() * r;
    compress_point(&c_pt)
}

/// Derives the canonical depth-16 Ward Merkle leaf commitment from `(ward_id, C_sec1)`.
pub fn residency_merkle_leaf_from_c(ward_id: &str, commitment_c_sec1: &[u8; 33]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CIVICv2-RESIDENCY-LEAF-C|");
    h.update((ward_id.len() as u64).to_be_bytes());
    h.update(ward_id.as_bytes());
    h.update(commitment_c_sec1);
    h.finalize().into()
}

/// Matches `WardResidencyMerkleTree` node hashing (`CIVICv2-WARD-MT-NODE|`).
#[inline]
pub fn residency_merkle_pair_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CIVICv2-WARD-MT-NODE|");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub const RESIDENCY_MERKLE_DEPTH: usize = 16;

/// Derives the canonical 32-byte scope nullifier bound to the DLEQ nullifier point `Q`.
pub fn derive_scope_nullifier_from_q(
    ward_id: &str,
    scope_id: &str,
    q_sec1: &[u8; 33],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(NULLIFIER_BIND_DOMAIN);
    h.update((ward_id.len() as u64).to_be_bytes());
    h.update(ward_id.as_bytes());
    h.update((scope_id.len() as u64).to_be_bytes());
    h.update(scope_id.as_bytes());
    h.update(q_sec1);
    h.finalize().into()
}

/// Computes the deterministic DLEQ-bound 32-byte scope nullifier from `secret_x_seed`, `ward_id`, and `scope_id`.
pub fn compute_dleq_nullifier(
    secret_x_seed: &[u8],
    ward_id: &str,
    scope_id: &str,
) -> Result<[u8; 32], &'static str> {
    let x = hash_to_scalar(b"SION-ZK-RES-X|", &[secret_x_seed]);
    let scope_label = format!("{ward_id}|{scope_id}");
    let m = hash_to_point(H2C_DOMAIN, scope_label.as_bytes());
    let q_sec1 = compress_point(&(m * x))?;
    Ok(derive_scope_nullifier_from_q(ward_id, scope_id, &q_sec1))
}

/// Generates a hedged CSPRNG non-zero nonce scalar for Fiat-Shamir Sigma proofs.
/// Fails closed if OS CSPRNG (`getrandom`) is unavailable — never falls back to a deterministic hash
/// that could reuse nonces across distinct challenges and leak the secret witness.
fn fresh_nonce(secret: &Scalar, extra_context: &[u8]) -> Result<Scalar, &'static str> {
    let mut rng_bytes = [0_u8; 32];
    getrandom::fill(&mut rng_bytes).map_err(|_| "CSPRNG unavailable for ZK proof nonce")?;
    let sec_bytes = scalar_to_bytes32(secret);
    Ok(hash_to_scalar(
        b"SION-ZK-SIGMA-NONCE-V1|",
        &[sec_bytes.as_slice(), extra_context, &rng_bytes],
    ))
}

/// Okamoto/Schnorr proof of knowledge of `(x, r)` opening Pedersen commitment `C = x*G + r*H`
/// bound to an arbitrary public context digest (`zkLogin` proof envelope).
///
/// Serialized binary layout (`130` bytes):
/// `C (33B) || R (33B) || s_x (32B) || s_r (32B)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PedersenOpeningProof {
    pub commitment_sec1: [u8; 33],
    pub nonce_r_sec1: [u8; 33],
    pub response_x: [u8; 32],
    pub response_r: [u8; 32],
}

impl PedersenOpeningProof {
    pub const WIRE_BYTES: usize = 130;

    pub fn prove(x_secret: &[u8], r_blind: &[u8], public_context: &[u8]) -> Result<Self, &'static str> {
        let x = hash_to_scalar(b"SION-ZK-X-SCALAR|", &[x_secret]);
        let r = hash_to_scalar(b"SION-ZK-R-SCALAR|", &[r_blind]);
        let g = ProjectivePoint::GENERATOR;
        let h = generator_h();
        let c_pt = g * x + h * r;
        let c_sec1 = compress_point(&c_pt)?;

        let mut nonce_ctx = Vec::with_capacity(public_context.len() + 33);
        nonce_ctx.extend_from_slice(&c_sec1);
        nonce_ctx.extend_from_slice(public_context);
        let k_x = fresh_nonce(&x, &nonce_ctx)?;
        let k_r = fresh_nonce(&r, &nonce_ctx)?;
        let r_pt = g * k_x + h * k_r;
        let r_sec1 = compress_point(&r_pt)?;

        let e = hash_to_scalar(OKAMOTO_DOMAIN, &[&c_sec1, &r_sec1, public_context]);
        let s_x = k_x + e * x;
        let s_r = k_r + e * r;

        Ok(Self {
            commitment_sec1: c_sec1,
            nonce_r_sec1: r_sec1,
            response_x: scalar_to_bytes32(&s_x),
            response_r: scalar_to_bytes32(&s_r),
        })
    }

    pub fn verify(&self, public_context: &[u8]) -> Result<(), &'static str> {
        let c_pt = decompress_point(&self.commitment_sec1)?;
        let r_pt = decompress_point(&self.nonce_r_sec1)?;
        let s_x = scalar_from_32(&self.response_x)?;
        let s_r = scalar_from_32(&self.response_r)?;
        let g = ProjectivePoint::GENERATOR;
        let h = generator_h();
        let e = hash_to_scalar(
            OKAMOTO_DOMAIN,
            &[&self.commitment_sec1, &self.nonce_r_sec1, public_context],
        );
        let lhs = g * s_x + h * s_r;
        let rhs = r_pt + c_pt * e;
        if lhs == rhs {
            Ok(())
        } else {
            Err("Pedersen opening proof equation failed")
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_BYTES);
        out.extend_from_slice(&self.commitment_sec1);
        out.extend_from_slice(&self.nonce_r_sec1);
        out.extend_from_slice(&self.response_x);
        out.extend_from_slice(&self.response_r);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != Self::WIRE_BYTES {
            return Err("invalid Pedersen opening proof length (expected 130 bytes)");
        }
        let mut c = [0_u8; 33];
        let mut r = [0_u8; 33];
        let mut sx = [0_u8; 32];
        let mut sr = [0_u8; 32];
        c.copy_from_slice(&bytes[0..33]);
        r.copy_from_slice(&bytes[33..66]);
        sx.copy_from_slice(&bytes[66..98]);
        sr.copy_from_slice(&bytes[98..130]);
        Ok(Self {
            commitment_sec1: c,
            nonce_r_sec1: r,
            response_x: sx,
            response_r: sr,
        })
    }
}

/// Real Chaum-Pedersen + Okamoto Zero-Knowledge Residency & Nullifier Proof:
/// Proves knowledge of secret `(x, r)` such that:
/// - `C = x*G + r*H` (citizen residency commitment)
/// - `Q = x*M` where `M = HashToCurve(ward_id || "|" || scope_id)` (deterministic scope nullifier)
///
/// Bound via Fiat-Shamir challenge to `(ward_id, scope_id, ward_merkle_root, scope_nullifier)`.
/// Serialized binary layout (`196` bytes):
/// `C (33B) || Q (33B) || R1 (33B) || R2 (33B) || s_x (32B) || s_r (32B)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidencyDleqProof {
    pub commitment_c_sec1: [u8; 33],
    pub nullifier_q_sec1: [u8; 33],
    pub nonce_r1_sec1: [u8; 33],
    pub nonce_r2_sec1: [u8; 33],
    pub response_x: [u8; 32],
    pub response_r: [u8; 32],
}

impl ResidencyDleqProof {
    pub const WIRE_BYTES: usize = 196;

    pub fn prove(
        secret_x_seed: &[u8],
        blind_r_seed: &[u8],
        ward_id: &str,
        scope_id: &str,
        ward_merkle_root: &[u8; 32],
        scope_nullifier: &[u8; 32],
    ) -> Result<Self, &'static str> {
        let x = hash_to_scalar(b"SION-ZK-RES-X|", &[secret_x_seed]);
        let r = hash_to_scalar(b"SION-ZK-RES-R|", &[blind_r_seed]);
        let g = ProjectivePoint::GENERATOR;
        let h = generator_h();
        let scope_label = format!("{ward_id}|{scope_id}");
        let m = hash_to_point(H2C_DOMAIN, scope_label.as_bytes());

        let c_pt = g * x + h * r;
        let q_pt = m * x;
        let c_sec1 = compress_point(&c_pt)?;
        let q_sec1 = compress_point(&q_pt)?;

        let expected_nul = derive_scope_nullifier_from_q(ward_id, scope_id, &q_sec1);
        if !bool::from(expected_nul.ct_eq(scope_nullifier)) {
            return Err("scope_nullifier must equal derive_scope_nullifier_from_q(ward_id, scope_id, Q)");
        }

        let mut nonce_ctx = Vec::with_capacity(scope_label.len() + 130);
        nonce_ctx.extend_from_slice(scope_label.as_bytes());
        nonce_ctx.extend_from_slice(ward_merkle_root);
        nonce_ctx.extend_from_slice(scope_nullifier);
        nonce_ctx.extend_from_slice(&c_sec1);
        nonce_ctx.extend_from_slice(&q_sec1);
        let k_x = fresh_nonce(&x, &nonce_ctx)?;
        let k_r = fresh_nonce(&r, &nonce_ctx)?;
        let r1_pt = g * k_x + h * k_r;
        let r2_pt = m * k_x;
        let r1_sec1 = compress_point(&r1_pt)?;
        let r2_sec1 = compress_point(&r2_pt)?;

        let e = hash_to_scalar(
            RESIDENCY_DLEQ_DOMAIN,
            &[
                ward_id.as_bytes(),
                scope_id.as_bytes(),
                ward_merkle_root,
                scope_nullifier,
                &c_sec1,
                &q_sec1,
                &r1_sec1,
                &r2_sec1,
            ],
        );
        let s_x = k_x + e * x;
        let s_r = k_r + e * r;

        Ok(Self {
            commitment_c_sec1: c_sec1,
            nullifier_q_sec1: q_sec1,
            nonce_r1_sec1: r1_sec1,
            nonce_r2_sec1: r2_sec1,
            response_x: scalar_to_bytes32(&s_x),
            response_r: scalar_to_bytes32(&s_r),
        })
    }

    pub fn verify(
        &self,
        ward_id: &str,
        scope_id: &str,
        ward_merkle_root: &[u8; 32],
        scope_nullifier: &[u8; 32],
    ) -> Result<(), &'static str> {
        let c_pt = decompress_point(&self.commitment_c_sec1)?;
        let q_pt = decompress_point(&self.nullifier_q_sec1)?;
        let expected_nul = derive_scope_nullifier_from_q(ward_id, scope_id, &self.nullifier_q_sec1);
        if !bool::from(expected_nul.ct_eq(scope_nullifier)) {
            return Err("scope_nullifier does not bind to DLEQ nullifier point Q");
        }
        let r1_pt = decompress_point(&self.nonce_r1_sec1)?;
        let r2_pt = decompress_point(&self.nonce_r2_sec1)?;
        let s_x = scalar_from_32(&self.response_x)?;
        let s_r = scalar_from_32(&self.response_r)?;

        let g = ProjectivePoint::GENERATOR;
        let h = generator_h();
        let scope_label = format!("{ward_id}|{scope_id}");
        let m = hash_to_point(H2C_DOMAIN, scope_label.as_bytes());

        let e = hash_to_scalar(
            RESIDENCY_DLEQ_DOMAIN,
            &[
                ward_id.as_bytes(),
                scope_id.as_bytes(),
                ward_merkle_root,
                scope_nullifier,
                &self.commitment_c_sec1,
                &self.nullifier_q_sec1,
                &self.nonce_r1_sec1,
                &self.nonce_r2_sec1,
            ],
        );

        let eq1 = (g * s_x + h * s_r) == (r1_pt + c_pt * e);
        let eq2 = (m * s_x) == (r2_pt + q_pt * e);
        if eq1 && eq2 {
            Ok(())
        } else {
            Err("Chaum-Pedersen DLEQ residency proof failed")
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_BYTES);
        out.extend_from_slice(&self.commitment_c_sec1);
        out.extend_from_slice(&self.nullifier_q_sec1);
        out.extend_from_slice(&self.nonce_r1_sec1);
        out.extend_from_slice(&self.nonce_r2_sec1);
        out.extend_from_slice(&self.response_x);
        out.extend_from_slice(&self.response_r);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != Self::WIRE_BYTES {
            return Err("invalid residency DLEQ proof length (expected 196 bytes)");
        }
        let mut c = [0_u8; 33];
        let mut q = [0_u8; 33];
        let mut r1 = [0_u8; 33];
        let mut r2 = [0_u8; 33];
        let mut sx = [0_u8; 32];
        let mut sr = [0_u8; 32];
        c.copy_from_slice(&bytes[0..33]);
        q.copy_from_slice(&bytes[33..66]);
        r1.copy_from_slice(&bytes[66..99]);
        r2.copy_from_slice(&bytes[99..132]);
        sx.copy_from_slice(&bytes[132..164]);
        sr.copy_from_slice(&bytes[164..196]);
        Ok(Self {
            commitment_c_sec1: c,
            nullifier_q_sec1: q,
            nonce_r1_sec1: r1,
            nonce_r2_sec1: r2,
            response_x: sx,
            response_r: sr,
        })
    }
}

fn is_strict_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Checks if a proof hex string is a known placeholder (`"aa".repeat(64)` etc.) or invalid DLEQ.
/// Rejects leading/trailing whitespace and uppercase hex to prevent string-keyed bypasses.
pub fn verify_residency_dleq_hex(
    proof_hex: &str,
    ward_id: &str,
    scope_id: &str,
    ward_merkle_root: &[u8; 32],
    scope_nullifier: &[u8; 32],
) -> Result<(), &'static str> {
    if !is_strict_lower_hex(proof_hex, ResidencyDleqProof::WIRE_BYTES * 2) {
        return Err("proof_hex must be exact lowercase 392-char hex (no whitespace)");
    }
    let raw = hex::decode(proof_hex).map_err(|_| "proof_hex is not valid hex")?;
    let parsed = ResidencyDleqProof::from_bytes(&raw)?;
    parsed.verify(ward_id, scope_id, ward_merkle_root, scope_nullifier)
}

/// Merkle-membership + Chaum-Pedersen DLEQ residency proof (`712` bytes = `196B` DLEQ +
/// `4B` leaf index + `16 * 32B` depth-16 sibling path).
///
/// Proves BOTH:
/// 1. Knowledge of `(x, r)` opening `C = x*G + r*H` and `Q = x*M(ward|scope)` bound to `scope_nullifier`.
/// 2. `SHA-256("CIVICv2-RESIDENCY-LEAF-C|" || len(ward) || ward || C)` hashes through the
///    depth-16 authentication path directly to the **authoritative relay-pinned `ward_merkle_root`**.
///
/// **Privacy limitation (`zk_residency_nullifier_v2`):** Because `commitment_c_sec1` (`0..33`)
/// and `leaf_index` (`196..200`) are carried in plaintext with a deterministic blinding seed,
/// actions emitted by the same resident in a ward are **pseudonymous and cross-scope linkable**.
/// Full cross-scope unlinkability requires `circuit_id: "zk_residency_nullifier_v3"` (in-ZK
/// Merkle path + blinded leaf opening under an external SNARK verifier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidencyMerkleDleqProof {
    pub dleq: ResidencyDleqProof,
    pub leaf_index: u32,
    pub siblings: [[u8; 32]; RESIDENCY_MERKLE_DEPTH],
}

impl ResidencyMerkleDleqProof {
    pub const WIRE_BYTES: usize = ResidencyDleqProof::WIRE_BYTES + 4 + (RESIDENCY_MERKLE_DEPTH * 32);

    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        secret_x_seed: &[u8],
        blind_r_seed: &[u8],
        ward_id: &str,
        scope_id: &str,
        authoritative_ward_root: &[u8; 32],
        scope_nullifier: &[u8; 32],
        leaf_index: u32,
        siblings: [[u8; 32]; RESIDENCY_MERKLE_DEPTH],
    ) -> Result<Self, &'static str> {
        let dleq = ResidencyDleqProof::prove(
            secret_x_seed,
            blind_r_seed,
            ward_id,
            scope_id,
            authoritative_ward_root,
            scope_nullifier,
        )?;
        let out = Self {
            dleq,
            leaf_index,
            siblings,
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
        if self.leaf_index >= (1_u32 << RESIDENCY_MERKLE_DEPTH) {
            return Err("residency Merkle leaf_index out of bounds");
        }
        self.dleq
            .verify(ward_id, scope_id, authoritative_ward_root, scope_nullifier)?;
        let mut cur = residency_merkle_leaf_from_c(ward_id, &self.dleq.commitment_c_sec1);
        let mut idx = self.leaf_index;
        for sib in &self.siblings {
            cur = if idx.is_multiple_of(2) {
                residency_merkle_pair_hash(&cur, sib)
            } else {
                residency_merkle_pair_hash(sib, &cur)
            };
            idx /= 2;
        }
        if !bool::from(cur.ct_eq(authoritative_ward_root)) {
            return Err("residency commitment C is not a member of authoritative ward_merkle_root");
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_BYTES);
        out.extend_from_slice(&self.dleq.to_bytes());
        out.extend_from_slice(&self.leaf_index.to_be_bytes());
        for sib in &self.siblings {
            out.extend_from_slice(sib);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != Self::WIRE_BYTES {
            return Err("invalid residency Merkle+DLEQ proof length (expected 712 bytes)");
        }
        let dleq = ResidencyDleqProof::from_bytes(&bytes[..ResidencyDleqProof::WIRE_BYTES])?;
        let idx_off = ResidencyDleqProof::WIRE_BYTES;
        let leaf_index = u32::from_be_bytes([
            bytes[idx_off],
            bytes[idx_off + 1],
            bytes[idx_off + 2],
            bytes[idx_off + 3],
        ]);
        let mut siblings = [[0_u8; 32]; RESIDENCY_MERKLE_DEPTH];
        let mut off = idx_off + 4;
        for slot in &mut siblings {
            slot.copy_from_slice(&bytes[off..off + 32]);
            off += 32;
        }
        Ok(Self {
            dleq,
            leaf_index,
            siblings,
        })
    }
}

/// Verifies a strict lowercase hex-encoded 712-byte (`1424` hex chars, no whitespace)
/// `ResidencyMerkleDleqProof` against the authoritative relay-pinned `authoritative_ward_root`.
pub fn verify_residency_merkle_dleq_hex(
    proof_hex: &str,
    ward_id: &str,
    scope_id: &str,
    authoritative_ward_root: &[u8; 32],
    scope_nullifier: &[u8; 32],
) -> Result<(), &'static str> {
    if !is_strict_lower_hex(proof_hex, ResidencyMerkleDleqProof::WIRE_BYTES * 2) {
        return Err("proof_hex must be exact lowercase 1424-char hex (no whitespace)");
    }
    let raw = hex::decode(proof_hex).map_err(|_| "proof_hex is not valid hex")?;
    let parsed = ResidencyMerkleDleqProof::from_bytes(&raw)?;
    parsed.verify(ward_id, scope_id, authoritative_ward_root, scope_nullifier)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pedersen_opening_sound_and_rejects_forgery() {
        let ctx = b"issuer|kid|ephemeral|nonce";
        let proof = PedersenOpeningProof::prove(b"sub-123", b"salt-456", ctx).expect("prove");
        let bytes = proof.to_bytes();
        assert_eq!(bytes.len(), PedersenOpeningProof::WIRE_BYTES);
        assert!(PedersenOpeningProof::from_bytes(&bytes)
            .expect("valid proof bytes")
            .verify(ctx)
            .is_ok());

        // Rejects wrong context
        assert!(proof.verify(b"issuer|kid|tampered|nonce").is_err());
        // Rejects placeholder "aa".repeat(64)
        assert!(PedersenOpeningProof::from_bytes(&[0xaa; 64]).is_err());
        // Rejects 1-byte flip
        let mut flipped = bytes;
        flipped[100] ^= 0x01;
        assert!(PedersenOpeningProof::from_bytes(&flipped)
            .expect("valid flipped frame")
            .verify(ctx)
            .is_err());
    }

    #[test]
    fn residency_dleq_sound_and_rejects_cross_scope_swap() {
        let root = [0x11_u8; 32];
        let nul = compute_dleq_nullifier(b"voter-secret", "W148", "issue-1").expect("nul");
        let proof = ResidencyDleqProof::prove(b"voter-secret", b"blind", "W148", "issue-1", &root, &nul)
            .expect("prove");
        let wire = proof.to_bytes();
        assert_eq!(wire.len(), ResidencyDleqProof::WIRE_BYTES);
        assert!(verify_residency_dleq_hex(&hex::encode(&wire), "W148", "issue-1", &root, &nul).is_ok());

        // Rejects unbound/forged nullifier even with matching proof points
        let bad_nul = [0x22_u8; 32];
        assert!(ResidencyDleqProof::prove(b"voter-secret", b"blind", "W148", "issue-1", &root, &bad_nul).is_err());
        assert!(verify_residency_dleq_hex(&hex::encode(&wire), "W148", "issue-1", &root, &bad_nul).is_err());

        // Rejects placeholder "aa".repeat(64)
        assert!(verify_residency_dleq_hex(&"aa".repeat(64), "W148", "issue-1", &root, &nul).is_err());
        // Rejects cross-issue scope swap
        assert!(verify_residency_dleq_hex(&hex::encode(&wire), "W148", "issue-2", &root, &nul).is_err());
        // Rejects wrong Merkle root
        let bad_root = [0x99_u8; 32];
        assert!(verify_residency_dleq_hex(&hex::encode(&wire), "W148", "issue-1", &bad_root, &nul).is_err());
        // Rejects flipped response scalar
        let mut bad_wire = wire;
        bad_wire[150] ^= 0x02;
        assert!(verify_residency_dleq_hex(&hex::encode(&bad_wire), "W148", "issue-1", &root, &nul).is_err());
    }
}
