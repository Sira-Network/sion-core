use crate::errors::FrostrCryptoError;
use civic_storage_duress::vault::PrimarySecretsBundle;
use core::fmt;
use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::schnorr::{Signature as SchnorrSignature, VerifyingKey as SchnorrVerifyingKey};
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar, Sec1Point};
use rand_core::CryptoRng;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Identifies a signing participant in the Hierarchical `2-of-3` + `3-of-5` FROSTR topology:
/// - `DeviceEnclave` = Top-Level Share #1 ($x = 1$)
/// - `PersonalCloud` = Top-Level Share #2 ($x = 2$)
/// - `CitizenGuardian(u)` = Guardian Sub-Share $u \in \{1..=5\}$ of Virtual Share #3 ($x = 3$)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParticipantId {
    DeviceEnclave,
    PersonalCloud,
    CitizenGuardian(u8),
}

impl ParticipantId {
    pub const fn top_level_index(self) -> u8 {
        match self {
            Self::DeviceEnclave => 1,
            Self::PersonalCloud => 2,
            Self::CitizenGuardian(_) => 3,
        }
    }

    pub fn canonical_label(self) -> String {
        match self {
            Self::DeviceEnclave => "top_1_device".to_string(),
            Self::PersonalCloud => "top_2_cloud".to_string(),
            Self::CitizenGuardian(u) => format!("top_3_guardian_{u}"),
        }
    }

    pub fn from_canonical_label(label: &str) -> Result<Self, FrostrCryptoError> {
        match label {
            "top_1_device" | "DeviceEnclave" => Ok(Self::DeviceEnclave),
            "top_2_cloud" | "PersonalCloud" => Ok(Self::PersonalCloud),
            other => {
                if let Some(rest) = other.strip_prefix("top_3_guardian_") {
                    let idx: u8 = rest.parse().map_err(|_| {
                        FrostrCryptoError::InvalidQuorum(format!(
                            "invalid guardian participant label '{label}'"
                        ))
                    })?;
                    let pid = Self::CitizenGuardian(idx);
                    pid.validate()?;
                    Ok(pid)
                } else {
                    Err(FrostrCryptoError::InvalidQuorum(format!(
                        "unknown participant label '{label}'"
                    )))
                }
            }
        }
    }

    pub fn validate(self) -> Result<(), FrostrCryptoError> {
        if let Self::CitizenGuardian(u) = self {
            if !(1..=5).contains(&u) {
                return Err(FrostrCryptoError::InvalidQuorum(format!(
                    "guardian index {u} must be in 1..=5"
                )));
            }
        }
        Ok(())
    }
}

impl fmt::Display for ParticipantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical_label())
    }
}

impl Serialize for ParticipantId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.canonical_label())
    }
}

impl<'de> Deserialize<'de> for ParticipantId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let label = String::deserialize(deserializer)?;
        Self::from_canonical_label(&label).map_err(de::Error::custom)
    }
}

/// Secret share package held by one participant (Device, Personal Cloud, or a Citizen Guardian).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KeySharePackage {
    #[zeroize(skip)]
    pub participant: ParticipantId,
    /// 32-byte big-endian secp256k1 scalar share (`s_i` or `g_u`).
    pub secret_share_bytes: [u8; 32],
    /// 32-byte BIP-340 even-Y x-only group public key (`npub` payload).
    #[zeroize(skip)]
    pub group_xonly_pubkey: [u8; 32],
}

impl fmt::Debug for KeySharePackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySharePackage")
            .field("participant", &self.participant)
            .field("secret_share_bytes", &"[REDACTED]")
            .field("group_xonly_pubkey", &hex::encode(self.group_xonly_pubkey))
            .finish()
    }
}

impl KeySharePackage {
    /// Copies the 32-byte Device Enclave Share #1 into `PrimarySecretsBundle.frostr_share_1`
    /// for storage inside Module 2's `DualVaultStore`.
    pub fn write_into_duress_bundle(
        &self,
        bundle: &mut PrimarySecretsBundle,
    ) -> Result<(), FrostrCryptoError> {
        if self.participant != ParticipantId::DeviceEnclave {
            return Err(FrostrCryptoError::InvalidQuorum(
                "only DeviceEnclave Share #1 may be stored in local duress vault".to_string(),
            ));
        }
        bundle.frostr_share_1 = self.secret_share_bytes;
        Ok(())
    }

    /// Rehydrates a `DeviceEnclave` `KeySharePackage` from `PrimarySecretsBundle`.
    pub fn from_duress_bundle(bundle: &PrimarySecretsBundle, group_xonly_pubkey: [u8; 32]) -> Self {
        Self {
            participant: ParticipantId::DeviceEnclave,
            secret_share_bytes: bundle.frostr_share_1,
            group_xonly_pubkey,
        }
    }
}

/// Public verification points (`Y_i = share_i * G` as 33-byte compressed SEC1 points)
/// allowing any coordinator to verify partial signatures and identify a Byzantine node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicVerificationPackage {
    pub group_xonly_pubkey: [u8; 32],
    pub verifying_shares_sec1: BTreeMap<ParticipantId, Vec<u8>>,
}

/// Complete output of dealing a citizen's 2-of-3 + 3-of-5 hierarchical Nostr identity.
/// Note: Virtual Share #3 (`F(3)`) is zeroized immediately after sub-dealing the 5 Guardians.
#[derive(Debug, Clone)]
pub struct HierarchicalKeyDeal {
    pub device_share: KeySharePackage,
    pub cloud_share: KeySharePackage,
    pub guardian_shares: [KeySharePackage; 5],
    pub public_package: PublicVerificationPackage,
}

/// Ephemeral single-use Round-1 secret nonces `(d_i, e_i)` zeroized immediately upon signing.
/// Intentionally NOT `Clone` so Rust's move semantics enforce single-use at compile time.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SigningNoncePair {
    #[zeroize(skip)]
    pub participant: ParticipantId,
    d_bytes: [u8; 32],
    e_bytes: [u8; 32],
}

impl fmt::Debug for SigningNoncePair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningNoncePair")
            .field("participant", &self.participant)
            .field("nonces", &"[REDACTED]")
            .finish()
    }
}

mod serde_bytes33 {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(bytes: &[u8; 33], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        bytes.as_slice().serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 33], D::Error>
    where
        D: Deserializer<'de>,
    {
        let vec = Vec::<u8>::deserialize(deserializer)?;
        let len = vec.len();
        vec.try_into()
            .map_err(|_| D::Error::invalid_length(len, &"33 bytes"))
    }
}

/// Public Round-1 FROST nonce commitments `(D_i = d_i * G, E_i = e_i * G)` in 33-byte SEC1 format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonceCommitment {
    pub participant: ParticipantId,
    #[serde(with = "serde_bytes33")]
    pub hiding_point_sec1: [u8; 33],
    #[serde(with = "serde_bytes33")]
    pub binding_point_sec1: [u8; 33],
}

/// Round-2 FROST signing package distributed to the active quorum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningPackage {
    pub group_xonly_pubkey: [u8; 32],
    /// Raw BIP-340 message (typically a 32-byte Nostr `NIP-01` `event.id`).
    pub message: Vec<u8>,
    pub commitments: BTreeMap<ParticipantId, NonceCommitment>,
}

/// Round-2 partial Schnorr signature share `z_i` returned by each active participant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialSignatureShare {
    pub participant: ParticipantId,
    pub z_scalar_bytes: [u8; 32],
}

// --- Internal Curve & Scalar Helpers (`unsafe`-free, panic-free) ---

fn random_nonzero_scalar<R: CryptoRng>(rng: &mut R) -> Scalar {
    loop {
        let mut wide = [0_u8; 32];
        rng.fill_bytes(&mut wide);
        let s = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(wide));
        wide.zeroize();
        if s != Scalar::ZERO {
            return s;
        }
    }
}

fn scalar_to_bytes32(s: &Scalar) -> [u8; 32] {
    let repr = s.to_repr();
    let mut out = [0_u8; 32];
    out.copy_from_slice(repr.as_slice());
    out
}

fn scalar_from_bytes32(bytes: &[u8; 32]) -> Result<Scalar, FrostrCryptoError> {
    let opt = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(*bytes)));
    match opt {
        Some(s) if s != Scalar::ZERO => Ok(s),
        _ => Err(FrostrCryptoError::InvalidPointCommitment(
            "non-canonical or zero secp256k1 scalar",
        )),
    }
}

fn scalar_from_bytes32_allow_zero(bytes: &[u8; 32]) -> Result<Scalar, FrostrCryptoError> {
    Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(*bytes))).ok_or(
        FrostrCryptoError::InvalidPointCommitment("non-canonical secp256k1 scalar"),
    )
}

fn point_to_sec1_33(point: &ProjectivePoint) -> Result<[u8; 33], FrostrCryptoError> {
    let ep = point.to_affine().to_sec1_point(true);
    let b = ep.as_bytes();
    if b.len() != 33 {
        return Err(FrostrCryptoError::InvalidPointCommitment(
            "point at infinity cannot be serialized as 33-byte SEC1",
        ));
    }
    let mut out = [0_u8; 33];
    out.copy_from_slice(b);
    Ok(out)
}

fn point_from_sec1_33(bytes: &[u8]) -> Result<ProjectivePoint, FrostrCryptoError> {
    if bytes.len() != 33 {
        return Err(FrostrCryptoError::InvalidPointCommitment(
            "expected 33-byte compressed SEC1 point",
        ));
    }
    let ep = Sec1Point::from_bytes(bytes)
        .map_err(|_| FrostrCryptoError::InvalidPointCommitment("malformed SEC1 point"))?;
    let affine = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&ep))
        .ok_or(FrostrCryptoError::InvalidPointCommitment("SEC1 point off curve"))?;
    Ok(ProjectivePoint::from(affine))
}

fn point_xonly_and_parity(point: &ProjectivePoint) -> Result<([u8; 32], bool), FrostrCryptoError> {
    let sec1 = point_to_sec1_33(point)?;
    let has_even_y = sec1[0] == 0x02;
    let mut x = [0_u8; 32];
    x.copy_from_slice(&sec1[1..33]);
    Ok((x, has_even_y))
}

fn bip340_tagged_hash(tag: &[u8], payload: &[u8]) -> [u8; 32] {
    let tag_digest: [u8; 32] = Sha256::digest(tag).into();
    let mut h = Sha256::new();
    h.update(tag_digest);
    h.update(tag_digest);
    h.update(payload);
    h.finalize().into()
}

fn bip340_challenge_scalar(rx: &[u8; 32], px: &[u8; 32], message: &[u8]) -> Scalar {
    let mut buf = Vec::with_capacity(64 + message.len());
    buf.extend_from_slice(rx);
    buf.extend_from_slice(px);
    buf.extend_from_slice(message);
    let digest = bip340_tagged_hash(b"BIP0340/challenge", &buf);
    <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(digest))
}

/// Computes Lagrange interpolation coefficient at $x = 0$:
/// $\lambda_i^{(S)} = \prod_{j \in S, j \ne i} \frac{-j}{i - j} \pmod n$.
fn lagrange_coeff_at_zero(target: u8, active_indices: &[u8]) -> Result<Scalar, FrostrCryptoError> {
    let x_i = Scalar::from(u64::from(target));
    let mut num = Scalar::ONE;
    let mut den = Scalar::ONE;

    for &j in active_indices {
        if j == target {
            continue;
        }
        let x_j = Scalar::from(u64::from(j));
        num *= -x_j;
        den *= x_i - x_j;
    }

    let den_inv = Option::<Scalar>::from(den.invert()).ok_or(
        FrostrCryptoError::InvalidQuorum("duplicate participant index in Lagrange set".to_string()),
    )?;
    Ok(num * den_inv)
}

/// Validates a Hierarchical `2-of-3` + `3-of-5` signing quorum and returns each active
/// participant's combined hierarchical interpolation weight $w_p \pmod n$ such that
/// $\sum_{p} w_p \cdot \text{share}_p = s_{\text{master}} \pmod n$.
pub fn compute_hierarchical_weights(
    participants: &BTreeSet<ParticipantId>,
) -> Result<BTreeMap<ParticipantId, Scalar>, FrostrCryptoError> {
    for p in participants {
        p.validate()?;
    }

    let has_device = participants.contains(&ParticipantId::DeviceEnclave);
    let has_cloud = participants.contains(&ParticipantId::PersonalCloud);
    let guardians: Vec<u8> = participants
        .iter()
        .filter_map(|p| match p {
            ParticipantId::CitizenGuardian(u) => Some(*u),
            _ => None,
        })
        .collect();

    let mut top_indices = Vec::with_capacity(3);
    if has_device {
        top_indices.push(1_u8);
    }
    if has_cloud {
        top_indices.push(2_u8);
    }
    if !guardians.is_empty() {
        if guardians.len() < 3 {
            return Err(FrostrCryptoError::InvalidQuorum(format!(
                "guardian sub-swarm requires >= 3 of 5 shares, got {}",
                guardians.len()
            )));
        }
        top_indices.push(3_u8);
    }

    if top_indices.len() < 2 {
        return Err(FrostrCryptoError::InvalidQuorum(
            "top-level FROSTR requires at least 2 of {Device, Cloud, GuardianQuorum}".to_string(),
        ));
    }

    // Use an exact minimal 2-of-3 top-level set (and exact 3 guardians if top #3 participates)
    // to reject redundant over-signing ambiguities.
    if top_indices.len() != 2 || (!guardians.is_empty() && guardians.len() != 3) {
        return Err(FrostrCryptoError::InvalidQuorum(
            "provide exact 2 top-level branches (and exact 3 guardians when using Share #3)"
                .to_string(),
        ));
    }

    let mut weights = BTreeMap::new();
    if has_device {
        weights.insert(
            ParticipantId::DeviceEnclave,
            lagrange_coeff_at_zero(1, &top_indices)?,
        );
    }
    if has_cloud {
        weights.insert(
            ParticipantId::PersonalCloud,
            lagrange_coeff_at_zero(2, &top_indices)?,
        );
    }
    if !guardians.is_empty() {
        let lam_top3 = lagrange_coeff_at_zero(3, &top_indices)?;
        for &u in &guardians {
            let mu_u = lagrange_coeff_at_zero(u, &guardians)?;
            weights.insert(ParticipantId::CitizenGuardian(u), lam_top3 * mu_u);
        }
    }
    Ok(weights)
}

/// Deals a new Hierarchical `2-of-3` + `3-of-5` BIP-340 threshold Nostr identity,
/// normalizing the secret key so the group public key $P$ has even $Y$, and immediately
/// zeroizing both the master secret and intermediate Share #3 in memory.
pub fn deal_hierarchical_frostr_keys<R: CryptoRng>(
    rng: &mut R,
) -> Result<HierarchicalKeyDeal, FrostrCryptoError> {
    let master_secret = random_nonzero_scalar(rng);
    deal_hierarchical_frostr_keys_from_scalar(master_secret, rng)
}

/// Splits an **existing** 32-byte Nostr secret key into Hierarchical `2-of-3` + `3-of-5`
/// FROSTR shares while **preserving the exact same BIP-340 x-only `npub`**.
pub fn deal_hierarchical_frostr_keys_from_secret<R: CryptoRng>(
    secret_32: &[u8; 32],
    rng: &mut R,
) -> Result<HierarchicalKeyDeal, FrostrCryptoError> {
    let master_secret = scalar_from_bytes32(secret_32)?;
    deal_hierarchical_frostr_keys_from_scalar(master_secret, rng)
}

fn deal_hierarchical_frostr_keys_from_scalar<R: CryptoRng>(
    mut master_secret: Scalar,
    rng: &mut R,
) -> Result<HierarchicalKeyDeal, FrostrCryptoError> {
    let mut group_point = ProjectivePoint::GENERATOR * master_secret;
    let (group_xonly_pubkey, even_y) = point_xonly_and_parity(&group_point)?;
    if !even_y {
        master_secret = -master_secret;
        group_point = -group_point;
    }
    let (verified_xonly, verified_even) = point_xonly_and_parity(&group_point)?;
    if !verified_even || verified_xonly != group_xonly_pubkey {
        return Err(FrostrCryptoError::InvalidPointCommitment(
            "failed to normalize BIP-340 even-Y public key",
        ));
    }

    // Top-level degree-1 polynomial F(x) = master_secret + a1 * x (threshold 2-of-3)
    let mut a1 = random_nonzero_scalar(rng);
    let s1 = master_secret + a1 * Scalar::from(1_u64);
    let s2 = master_secret + a1 * Scalar::from(2_u64);
    let mut s3 = master_secret + a1 * Scalar::from(3_u64);

    // Zeroize master secret and top-level slope immediately
    let mut ms_bytes = scalar_to_bytes32(&master_secret);
    ms_bytes.zeroize();
    master_secret = Scalar::ZERO;
    let _ = master_secret;
    a1 = Scalar::ZERO;
    let _ = a1;

    // Sub-level degree-2 polynomial G(u) = s3 + b1*u + b2*u^2 (threshold 3-of-5)
    let mut b1 = random_nonzero_scalar(rng);
    let mut b2 = random_nonzero_scalar(rng);

    let mut verifying_shares_sec1 = BTreeMap::new();
    verifying_shares_sec1.insert(
        ParticipantId::DeviceEnclave,
        point_to_sec1_33(&(ProjectivePoint::GENERATOR * s1))?.to_vec(),
    );
    verifying_shares_sec1.insert(
        ParticipantId::PersonalCloud,
        point_to_sec1_33(&(ProjectivePoint::GENERATOR * s2))?.to_vec(),
    );

    let device_share = KeySharePackage {
        participant: ParticipantId::DeviceEnclave,
        secret_share_bytes: scalar_to_bytes32(&s1),
        group_xonly_pubkey,
    };
    let cloud_share = KeySharePackage {
        participant: ParticipantId::PersonalCloud,
        secret_share_bytes: scalar_to_bytes32(&s2),
        group_xonly_pubkey,
    };

    let mut g_vec = Vec::with_capacity(5);
    for u in 1..=5_u8 {
        let u_sc = Scalar::from(u64::from(u));
        let gu = s3 + b1 * u_sc + b2 * (u_sc * u_sc);
        let pid = ParticipantId::CitizenGuardian(u);
        verifying_shares_sec1.insert(
            pid,
            point_to_sec1_33(&(ProjectivePoint::GENERATOR * gu))?.to_vec(),
        );
        g_vec.push(KeySharePackage {
            participant: pid,
            secret_share_bytes: scalar_to_bytes32(&gu),
            group_xonly_pubkey,
        });
    }

    // Zeroize virtual Share #3 and sub-polynomial slopes
    s3 = Scalar::ZERO;
    b1 = Scalar::ZERO;
    b2 = Scalar::ZERO;
    let _ = (s3, b1, b2);

    let guardian_shares: [KeySharePackage; 5] = g_vec.try_into().map_err(|_| {
        FrostrCryptoError::InvalidQuorum("failed to assemble 5 guardian shares".to_string())
    })?;

    Ok(HierarchicalKeyDeal {
        device_share,
        cloud_share,
        guardian_shares,
        public_package: PublicVerificationPackage {
            group_xonly_pubkey,
            verifying_shares_sec1,
        },
    })
}

/// Proactively refreshes all 5 Citizen Guardian sub-shares by adding a random zero-constant
/// degree-2 polynomial $Z(u) = \delta_1 u + \delta_2 u^2$ ($Z(0) = 0$), rotating every
/// Guardian's secret scalar without altering Virtual Share #3 or the citizen's `npub`!
pub fn proactive_refresh_guardian_shares<R: CryptoRng>(
    rng: &mut R,
    existing_guardians: &[KeySharePackage; 5],
    public_pkg: &mut PublicVerificationPackage,
) -> Result<[KeySharePackage; 5], FrostrCryptoError> {
    let delta1 = random_nonzero_scalar(rng);
    let delta2 = random_nonzero_scalar(rng);

    let mut refreshed = Vec::with_capacity(5);
    for (idx, old_pkg) in existing_guardians.iter().enumerate() {
        let u = (idx + 1) as u8;
        if old_pkg.participant != ParticipantId::CitizenGuardian(u) {
            return Err(FrostrCryptoError::InvalidQuorum(
                "guardian array must be ordered 1..=5".to_string(),
            ));
        }
        let old_sc = scalar_from_bytes32(&old_pkg.secret_share_bytes)?;
        let u_sc = Scalar::from(u64::from(u));
        let new_sc = old_sc + delta1 * u_sc + delta2 * (u_sc * u_sc);
        if new_sc == Scalar::ZERO {
            return Err(FrostrCryptoError::InvalidPointCommitment(
                "zero scalar encountered during proactive refresh",
            ));
        }

        public_pkg.verifying_shares_sec1.insert(
            old_pkg.participant,
            point_to_sec1_33(&(ProjectivePoint::GENERATOR * new_sc))?.to_vec(),
        );
        refreshed.push(KeySharePackage {
            participant: old_pkg.participant,
            secret_share_bytes: scalar_to_bytes32(&new_sc),
            group_xonly_pubkey: old_pkg.group_xonly_pubkey,
        });
    }

    refreshed.try_into().map_err(|_| {
        FrostrCryptoError::InvalidQuorum("failed to pack 5 refreshed guardian shares".to_string())
    })
}

/// FROST Round 1: Generates a single-use secret nonce pair `(d_i, e_i)` hedged with
/// share bytes + fresh CSPRNG entropy and returns public SEC1 commitments.
pub fn frost_round1_commit<R: CryptoRng>(
    rng: &mut R,
    share: &KeySharePackage,
) -> Result<(SigningNoncePair, NonceCommitment), FrostrCryptoError> {
    use hkdf::Hkdf;
    share.participant.validate()?;

    let mut ikm = Vec::with_capacity(64 + share.participant.canonical_label().len());
    ikm.extend_from_slice(&share.secret_share_bytes);
    ikm.extend_from_slice(&share.group_xonly_pubkey);
    ikm.extend_from_slice(share.participant.canonical_label().as_bytes());

    let derive_hedged = |rng: &mut R, label: &[u8]| -> Result<Scalar, FrostrCryptoError> {
        for _ in 0..8 {
            let mut rnd = [0_u8; 32];
            rng.fill_bytes(&mut rnd);
            let hk = Hkdf::<Sha256>::new(Some(&rnd), &ikm);
            let mut okm = [0_u8; 32];
            hk.expand(label, &mut okm)
                .map_err(|_| FrostrCryptoError::InvalidPointCommitment("HKDF nonce expand failed"))?;
            rnd.zeroize();
            let sc = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(okm));
            okm.zeroize();
            if sc != Scalar::ZERO {
                return Ok(sc);
            }
        }
        Err(FrostrCryptoError::InvalidPointCommitment("zero hedged nonce scalar"))
    };

    let d_res = derive_hedged(rng, b"FROSTRv2/nonce-d|");
    let e_res = derive_hedged(rng, b"FROSTRv2/nonce-e|");
    ikm.zeroize();
    let d = d_res?;
    let e = e_res?;

    let hiding_point_sec1 = point_to_sec1_33(&(ProjectivePoint::GENERATOR * d))?;
    let binding_point_sec1 = point_to_sec1_33(&(ProjectivePoint::GENERATOR * e))?;

    let secret_nonces = SigningNoncePair {
        participant: share.participant,
        d_bytes: scalar_to_bytes32(&d),
        e_bytes: scalar_to_bytes32(&e),
    };
    let commitment = NonceCommitment {
        participant: share.participant,
        hiding_point_sec1,
        binding_point_sec1,
    };
    Ok((secret_nonces, commitment))
}

fn compute_binding_factor(
    participant: ParticipantId,
    pkg: &SigningPackage,
    all_commitments_transcript: &[u8],
) -> Scalar {
    let mut h = Sha256::new();
    h.update(b"FROSTRv2/rho|");
    h.update(participant.canonical_label().as_bytes());
    h.update(b"|");
    h.update(pkg.group_xonly_pubkey);
    h.update((pkg.message.len() as u32).to_be_bytes());
    h.update(&pkg.message);
    h.update(all_commitments_transcript);
    let digest: [u8; 32] = h.finalize().into();
    <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(digest))
}

struct GroupCommitmentContext {
    weights: BTreeMap<ParticipantId, Scalar>,
    rhos: BTreeMap<ParticipantId, Scalar>,
    individual_r_points: BTreeMap<ParticipantId, ProjectivePoint>,
    group_rx: [u8; 32],
    negate_nonces: bool,
    challenge_e: Scalar,
}

fn evaluate_group_commitment(
    pkg: &SigningPackage,
) -> Result<GroupCommitmentContext, FrostrCryptoError> {
    let active_set: BTreeSet<ParticipantId> = pkg.commitments.keys().copied().collect();
    let weights = compute_hierarchical_weights(&active_set)?;

    let mut transcript = Vec::with_capacity(pkg.commitments.len() * 70);
    for (pid, comm) in &pkg.commitments {
        transcript.extend_from_slice(pid.canonical_label().as_bytes());
        transcript.extend_from_slice(&comm.hiding_point_sec1);
        transcript.extend_from_slice(&comm.binding_point_sec1);
    }

    let mut rhos = BTreeMap::new();
    let mut individual_r_points = BTreeMap::new();
    let mut agg_r = ProjectivePoint::IDENTITY;

    for (&pid, comm) in &pkg.commitments {
        if comm.participant != pid {
            return Err(FrostrCryptoError::InvalidQuorum(
                "commitment map key does not match participant field".to_string(),
            ));
        }
        let d_pt = point_from_sec1_33(&comm.hiding_point_sec1)?;
        let e_pt = point_from_sec1_33(&comm.binding_point_sec1)?;
        let rho = compute_binding_factor(pid, pkg, &transcript);
        let r_i = d_pt + (e_pt * rho);

        agg_r += r_i;
        rhos.insert(pid, rho);
        individual_r_points.insert(pid, r_i);
    }

    let (group_rx, has_even_y) = point_xonly_and_parity(&agg_r)?;
    let negate_nonces = !has_even_y;
    if negate_nonces {
        for pt in individual_r_points.values_mut() {
            *pt = -(*pt);
        }
    }

    let challenge_e = bip340_challenge_scalar(&group_rx, &pkg.group_xonly_pubkey, &pkg.message);
    Ok(GroupCommitmentContext {
        weights,
        rhos,
        individual_r_points,
        group_rx,
        negate_nonces,
        challenge_e,
    })
}

/// FROST Round 2: Consumes `nonces` by value (ensuring single-use zeroization on drop)
/// and produces the participant's BIP-340 partial signature share `z_i`.
pub fn frost_round2_sign(
    share: &KeySharePackage,
    nonces: SigningNoncePair,
    pkg: &SigningPackage,
) -> Result<PartialSignatureShare, FrostrCryptoError> {
    if share.participant != nonces.participant {
        return Err(FrostrCryptoError::InvalidQuorum(
            "share participant does not match nonce pair owner".to_string(),
        ));
    }
    if share.group_xonly_pubkey != pkg.group_xonly_pubkey {
        return Err(FrostrCryptoError::InvalidQuorum(
            "group pubkey mismatch in signing package".to_string(),
        ));
    }

    let ctx = evaluate_group_commitment(pkg)?;
    let weight = *ctx.weights.get(&share.participant).ok_or_else(|| {
        FrostrCryptoError::InvalidQuorum("signer absent from commitment set".to_string())
    })?;
    let rho = *ctx.rhos.get(&share.participant).ok_or_else(|| {
        FrostrCryptoError::InvalidQuorum("missing binding factor for signer".to_string())
    })?;

    let mut d = scalar_from_bytes32(&nonces.d_bytes)?;
    let mut e_sec = scalar_from_bytes32(&nonces.e_bytes)?;
    if ctx.negate_nonces {
        d = -d;
        e_sec = -e_sec;
    }

    let s_i = scalar_from_bytes32(&share.secret_share_bytes)?;
    let z_i = d + (rho * e_sec) + (weight * s_i * ctx.challenge_e);

    Ok(PartialSignatureShare {
        participant: share.participant,
        z_scalar_bytes: scalar_to_bytes32(&z_i),
    })
}

/// Verifies an individual participant's Round-2 partial signature share against their
/// public verification share $Y_i$:
/// $z_i \cdot G \stackrel{?}{=} R_i' + (w_i \cdot e) \cdot Y_i$.
pub fn verify_partial_share(
    pkg: &SigningPackage,
    public_pkg: &PublicVerificationPackage,
    partial: &PartialSignatureShare,
) -> Result<(), FrostrCryptoError> {
    let ctx = evaluate_group_commitment(pkg)?;
    verify_partial_with_ctx(&ctx, public_pkg, partial)
}

fn verify_partial_with_ctx(
    ctx: &GroupCommitmentContext,
    public_pkg: &PublicVerificationPackage,
    partial: &PartialSignatureShare,
) -> Result<(), FrostrCryptoError> {
    let weight = *ctx.weights.get(&partial.participant).ok_or_else(|| {
        FrostrCryptoError::InvalidQuorum("unexpected partial share participant".to_string())
    })?;
    let r_i = *ctx
        .individual_r_points
        .get(&partial.participant)
        .ok_or_else(|| {
            FrostrCryptoError::InvalidQuorum("missing R_i for participant".to_string())
        })?;
    let y_sec1 = public_pkg
        .verifying_shares_sec1
        .get(&partial.participant)
        .ok_or_else(|| {
            FrostrCryptoError::InvalidQuorum("missing public verification share".to_string())
        })?;
    let y_i = point_from_sec1_33(y_sec1)?;
    let z_i = scalar_from_bytes32_allow_zero(&partial.z_scalar_bytes)?;

    let lhs = ProjectivePoint::GENERATOR * z_i;
    let rhs = r_i + (y_i * (weight * ctx.challenge_e));
    if lhs != rhs {
        return Err(FrostrCryptoError::ByzantinePartialSignature {
            participant: partial.participant.canonical_label(),
        });
    }
    Ok(())
}

/// Aggregates Round-2 partial signature shares, pinpoints any Byzantine participant via
/// `verify_partial_share`, and outputs a standard 64-byte BIP-340 Schnorr signature `(R_x || s)`
/// verified against `k256::schnorr::VerifyingKey::verify_raw`.
pub fn aggregate_bip340_signature(
    pkg: &SigningPackage,
    public_pkg: &PublicVerificationPackage,
    partials: &[PartialSignatureShare],
) -> Result<[u8; 64], FrostrCryptoError> {
    if pkg.group_xonly_pubkey != public_pkg.group_xonly_pubkey {
        return Err(FrostrCryptoError::InvalidQuorum(
            "group pubkey mismatch between signing and public packages".to_string(),
        ));
    }
    if partials.len() != pkg.commitments.len() {
        return Err(FrostrCryptoError::InvalidQuorum(
            "partial signature count does not match Round-1 commitments".to_string(),
        ));
    }

    let ctx = evaluate_group_commitment(pkg)?;
    let mut z_sum = Scalar::ZERO;
    let mut seen = BTreeSet::new();

    for part in partials {
        if !seen.insert(part.participant) {
            return Err(FrostrCryptoError::InvalidQuorum(
                "duplicate partial signature from same participant".to_string(),
            ));
        }
        verify_partial_with_ctx(&ctx, public_pkg, part)?;
        let z_i = scalar_from_bytes32_allow_zero(&part.z_scalar_bytes)?;
        z_sum += z_i;
    }

    let mut sig_64 = [0_u8; 64];
    sig_64[0..32].copy_from_slice(&ctx.group_rx);
    sig_64[32..64].copy_from_slice(&scalar_to_bytes32(&z_sum));

    // Self-check against standard k256 BIP-340 verifier before emitting
    verify_bip340_raw(&pkg.group_xonly_pubkey, &pkg.message, &sig_64)?;
    Ok(sig_64)
}

/// Verifies a raw 64-byte BIP-340 Schnorr signature against a 32-byte x-only Nostr `npub`
/// using `k256::schnorr::VerifyingKey::verify_raw`.
pub fn verify_bip340_raw(
    group_xonly_pubkey: &[u8; 32],
    message: &[u8],
    sig_64: &[u8; 64],
) -> Result<(), FrostrCryptoError> {
    let vk = SchnorrVerifyingKey::from_slice(group_xonly_pubkey)
        .map_err(|_| FrostrCryptoError::Bip340VerificationFailed)?;
    let sig = SchnorrSignature::try_from(sig_64.as_slice())
        .map_err(|_| FrostrCryptoError::Bip340VerificationFailed)?;
    vk.verify_raw(message, &sig)
        .map_err(|_| FrostrCryptoError::Bip340VerificationFailed)
}
