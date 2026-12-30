use crate::errors::FrostrCryptoError;
use crate::zk_sigma_proofs::{
    compute_dleq_nullifier, residency_commitment_sec1, residency_merkle_leaf_from_c,
    residency_merkle_pair_hash, ResidencyMerkleDleqProof,
};
use civic_types::ads_cvm::canonicalize_jcs;
use civic_types::issue::ZkResidencyProofRef;
use k256::schnorr::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Fixed Ward Merkle tree height (`2^16 = 65,536` registered voters per municipal electoral ward).
pub const WARD_MERKLE_DEPTH: usize = 16;

/// Offline-verifiable Electoral Roll / EPIC Voter-QR credential parsed strictly on the
/// citizen's smartphone. Uses alphanumeric electoral roll reference codes (e.g. `KBLR148X9Q`)
/// signed by an Electoral Registration Officer / Ward NGO verifier key—zero PII leaves the phone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedElectoralQrCredential {
    pub ward_id: String,
    /// Alphanumeric Electoral Photo Identity Card / Ward Roll reference (`10` ASCII chars).
    pub epic_alphanumeric_ref: String,
    pub issued_at_utc: i64,
    pub expires_at_utc: i64,
    pub issuer_xonly_pubkey_hex: String,
    pub issuer_schnorr_sig_hex: String,
}

impl SignedElectoralQrCredential {
    fn canonical_digest(&self) -> Result<[u8; 32], FrostrCryptoError> {
        let obj = json!({
            "epic_alphanumeric_ref": self.epic_alphanumeric_ref,
            "expires_at_utc": self.expires_at_utc,
            "issued_at_utc": self.issued_at_utc,
            "issuer_xonly_pubkey_hex": self.issuer_xonly_pubkey_hex,
            "ward_id": self.ward_id,
        });
        let jcs = canonicalize_jcs(&obj)?;
        let mut h = Sha256::new();
        h.update(b"CIVICv2-ELECTORAL-QR-v2|");
        h.update(jcs.as_bytes());
        Ok(h.finalize().into())
    }

    /// Issues a signed offline QR credential (used by Electoral Roll registrars and unit tests).
    pub fn issue_signed(
        issuer_sk: &SigningKey,
        ward_id: String,
        epic_alphanumeric_ref: String,
        issued_at_utc: i64,
        expires_at_utc: i64,
    ) -> Result<Self, FrostrCryptoError> {
        Self::validate_epic_format(&epic_alphanumeric_ref)?;
        let pk_bytes: [u8; 32] = issuer_sk.verifying_key().to_bytes().into();
        let mut cred = Self {
            ward_id,
            epic_alphanumeric_ref,
            issued_at_utc,
            expires_at_utc,
            issuer_xonly_pubkey_hex: hex::encode(pk_bytes),
            issuer_schnorr_sig_hex: String::new(),
        };
        let digest = cred.canonical_digest()?;
        let sig: Signature = issuer_sk.sign(&digest);
        cred.issuer_schnorr_sig_hex = hex::encode(sig.to_bytes());
        Ok(cred)
    }

    fn validate_epic_format(epic: &str) -> Result<(), FrostrCryptoError> {
        // Require alphanumeric EPIC format (must start with ASCII uppercase letters, never pure numeric IDs)
        let has_alpha_prefix = epic.bytes().take(3).all(|b| b.is_ascii_uppercase());
        if !(8..=16).contains(&epic.len())
            || !has_alpha_prefix
            || !epic.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Err(FrostrCryptoError::InvalidElectoralCredential(
                "EPIC reference must be 8..=16 alphanumeric chars starting with 3 uppercase letters"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Parses and cryptographically verifies a scanned Voter-QR JSON string strictly offline.
    pub fn parse_and_verify_offline(
        qr_json: &str,
        trusted_issuer_pubkeys_hex: &[String],
        now_utc: i64,
    ) -> Result<Self, FrostrCryptoError> {
        let cred: Self = serde_json::from_str(qr_json)
            .map_err(|e| FrostrCryptoError::InvalidElectoralCredential(e.to_string()))?;
        Self::validate_epic_format(&cred.epic_alphanumeric_ref)?;

        if cred.ward_id.trim().is_empty() || now_utc >= cred.expires_at_utc {
            return Err(FrostrCryptoError::InvalidElectoralCredential(
                "credential expired or missing ward_id".to_string(),
            ));
        }
        if !trusted_issuer_pubkeys_hex
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&cred.issuer_xonly_pubkey_hex))
        {
            return Err(FrostrCryptoError::InvalidElectoralCredential(
                "electoral QR issuer pubkey not in ward trust anchor list".to_string(),
            ));
        }

        let pk_bytes = hex::decode(&cred.issuer_xonly_pubkey_hex)
            .map_err(|e| FrostrCryptoError::InvalidElectoralCredential(e.to_string()))?;
        let vk = VerifyingKey::from_slice(pk_bytes.as_slice())
            .map_err(|e| FrostrCryptoError::InvalidElectoralCredential(e.to_string()))?;
        let sig_bytes = hex::decode(&cred.issuer_schnorr_sig_hex)
            .map_err(|e| FrostrCryptoError::InvalidElectoralCredential(e.to_string()))?;
        let sig = Signature::try_from(sig_bytes.as_slice())
            .map_err(|e| FrostrCryptoError::InvalidElectoralCredential(e.to_string()))?;

        let digest = cred.canonical_digest()?;
        vk.verify(&digest, &sig)
            .map_err(|e| FrostrCryptoError::InvalidElectoralCredential(e.to_string()))?;
        Ok(cred)
    }

    /// Computes the citizen's blinded Ward Merkle leaf commitment from their Pedersen
    /// commitment `C = x*G + r*H` (bound to `ResidencyMerkleDleqProof` inside the tree!).
    pub fn compute_leaf_commitment(&self, citizen_trapdoor: &[u8; 32]) -> [u8; 32] {
        let mut secret_seed = Vec::with_capacity(32 + self.epic_alphanumeric_ref.len());
        secret_seed.extend_from_slice(citizen_trapdoor);
        secret_seed.extend_from_slice(self.epic_alphanumeric_ref.as_bytes());
        let mut blind_seed = Vec::with_capacity(self.ward_id.len() + 1 + secret_seed.len());
        blind_seed.extend_from_slice(self.ward_id.as_bytes());
        blind_seed.push(b'|');
        blind_seed.extend_from_slice(&secret_seed);
        let c_sec1 = residency_commitment_sec1(&secret_seed, &blind_seed).unwrap_or([0_u8; 33]);
        residency_merkle_leaf_from_c(&self.ward_id, &c_sec1)
    }
}

/// Computes the deterministic, DLEQ-bound scope nullifier preventing double-voting on a
/// `NIP-88` poll or double-co-signing on a `kind: 30880` ground issue:
/// `derive_scope_nullifier_from_q(ward_id, scope_id, HashToCurve(ward_id|scope_id) * x)`.
pub fn compute_scope_nullifier(
    ward_id: &str,
    scope_id: &str,
    epic_alphanumeric_ref: &str,
    citizen_trapdoor: &[u8; 32],
) -> [u8; 32] {
    let mut secret_seed = Vec::with_capacity(32 + epic_alphanumeric_ref.len());
    secret_seed.extend_from_slice(citizen_trapdoor);
    secret_seed.extend_from_slice(epic_alphanumeric_ref.as_bytes());
    compute_dleq_nullifier(&secret_seed, ward_id, scope_id).unwrap_or([0_u8; 32])
}

#[inline]
fn merkle_pair_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    residency_merkle_pair_hash(left, right)
}

/// Depth-16 authentication path inside a `WardResidencyMerkleTree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WardMerkleProof {
    pub leaf_index: u32,
    pub siblings: [[u8; 32]; WARD_MERKLE_DEPTH],
}

/// Sparse depth-16 Ward Residency Merkle Tree (`65,536` leaves) using precomputed
/// zero-subtree hashes so building and proving takes microseconds on mobile CPUs.
#[derive(Debug, Clone)]
pub struct WardResidencyMerkleTree {
    pub ward_id: String,
    zero_hashes: [[u8; 32]; WARD_MERKLE_DEPTH + 1],
    /// Level 0..=16 sparse node table: `nodes[level]` maps `index -> hash`.
    nodes: Vec<HashMap<u32, [u8; 32]>>,
    next_leaf_index: u32,
}

impl WardResidencyMerkleTree {
    pub fn new(ward_id: impl Into<String>) -> Self {
        let mut zero_hashes = [[0_u8; 32]; WARD_MERKLE_DEPTH + 1];
        zero_hashes[0] = Sha256::digest(b"CIVICv2-EMPTY-WARD-LEAF").into();
        for lvl in 0..WARD_MERKLE_DEPTH {
            zero_hashes[lvl + 1] = merkle_pair_hash(&zero_hashes[lvl], &zero_hashes[lvl]);
        }
        let nodes = (0..=WARD_MERKLE_DEPTH).map(|_| HashMap::new()).collect();
        Self {
            ward_id: ward_id.into(),
            zero_hashes,
            nodes,
            next_leaf_index: 0,
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.node_at(WARD_MERKLE_DEPTH, 0)
    }

    fn node_at(&self, level: usize, index: u32) -> [u8; 32] {
        self.nodes[level]
            .get(&index)
            .copied()
            .unwrap_or(self.zero_hashes[level])
    }

    /// Appends a verified citizen residency leaf commitment and updates $O(\text{depth})$ hashes.
    pub fn append_leaf(&mut self, leaf_commitment: [u8; 32]) -> Result<u32, FrostrCryptoError> {
        let max_leaves = 1_u32 << WARD_MERKLE_DEPTH;
        if self.next_leaf_index >= max_leaves {
            return Err(FrostrCryptoError::ZkResidencyVerificationFailed(
                "ward Merkle tree capacity (65,536 leaves) reached".to_string(),
            ));
        }
        let leaf_idx = self.next_leaf_index;
        self.next_leaf_index += 1;

        let mut cur_idx = leaf_idx;
        let mut cur_hash = leaf_commitment;
        self.nodes[0].insert(cur_idx, cur_hash);

        for lvl in 0..WARD_MERKLE_DEPTH {
            let sib_idx = cur_idx ^ 1;
            let sib_hash = self.node_at(lvl, sib_idx);
            let parent_hash = if cur_idx.is_multiple_of(2) {
                merkle_pair_hash(&cur_hash, &sib_hash)
            } else {
                merkle_pair_hash(&sib_hash, &cur_hash)
            };
            cur_idx /= 2;
            self.nodes[lvl + 1].insert(cur_idx, parent_hash);
            cur_hash = parent_hash;
        }
        Ok(leaf_idx)
    }

    /// Generates a depth-16 authentication path for `leaf_index`.
    pub fn prove(&self, leaf_index: u32) -> Result<WardMerkleProof, FrostrCryptoError> {
        if leaf_index >= self.next_leaf_index {
            return Err(FrostrCryptoError::ZkResidencyVerificationFailed(
                "leaf_index not enrolled in ward tree".to_string(),
            ));
        }
        let mut siblings = [[0_u8; 32]; WARD_MERKLE_DEPTH];
        let mut cur_idx = leaf_index;
        for (lvl, slot) in siblings.iter_mut().enumerate() {
            *slot = self.node_at(lvl, cur_idx ^ 1);
            cur_idx /= 2;
        }
        Ok(WardMerkleProof {
            leaf_index,
            siblings,
        })
    }

    /// Verifies a `WardMerkleProof` against `expected_root` (rejecting out-of-range leaf indices).
    pub fn verify_merkle_path(
        leaf_commitment: &[u8; 32],
        proof: &WardMerkleProof,
        expected_root: &[u8; 32],
    ) -> bool {
        if proof.leaf_index >= (1_u32 << WARD_MERKLE_DEPTH) {
            return false;
        }
        let mut cur_hash = *leaf_commitment;
        let mut cur_idx = proof.leaf_index;
        for sib in &proof.siblings {
            cur_hash = if cur_idx.is_multiple_of(2) {
                merkle_pair_hash(&cur_hash, sib)
            } else {
                merkle_pair_hash(sib, &cur_hash)
            };
            cur_idx /= 2;
        }
        bool::from(cur_hash.ct_eq(expected_root))
    }
}

/// Private witness consumed strictly on-device when generating a `ZkResidencyProofBundle`
/// (`circuits/zk_residency_nullifier/src/main.nr`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ResidencyPrivateWitness {
    pub citizen_trapdoor: [u8; 32],
    #[zeroize(skip)]
    pub merkle_proof: WardMerkleProof,
}

impl std::fmt::Debug for ResidencyPrivateWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResidencyPrivateWitness")
            .field("citizen_trapdoor", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Anonymous Zero-Knowledge Proof of Ward Residency + Scope Nullifier attached to
/// `kind: 30880` civic tickets, `CompactCosignWire` co-signs, and `NIP-88` (`kind: 1018`) poll votes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkResidencyProofBundle {
    pub circuit_id: String,
    pub ward_id: String,
    pub scope_id: String,
    pub ward_merkle_root: [u8; 32],
    pub scope_nullifier: [u8; 32],
    pub ultraplonk_proof_bytes: Vec<u8>,
}

impl ZkResidencyProofBundle {
    /// Converts into `civic_types::issue::ZkResidencyProofRef` for direct embedding in `GroundIssueRecord`.
    pub fn to_issue_proof_ref(&self) -> ZkResidencyProofRef {
        ZkResidencyProofRef {
            circuit_id: self.circuit_id.clone(),
            ward_merkle_root_hex: hex::encode(self.ward_merkle_root),
            issue_nullifier_hex: hex::encode(self.scope_nullifier),
            ultraplonk_proof_hex: hex::encode(&self.ultraplonk_proof_bytes),
        }
    }
}

/// Verifies the offline Electoral QR credential + Ward Merkle membership on-device and
/// emits a pseudonymous `ZkResidencyProofBundle` carrying a pure-`k256` `ResidencyMerkleDleqProof`.
///
/// Note (`zk_residency_nullifier_v2`): Proof bytes expose plaintext `C` and `leaf_index`
/// (within-ward cross-scope linkable). Full cross-scope unlinkability arrives in `v3`.
pub fn generate_zk_residency_proof(
    credential: &SignedElectoralQrCredential,
    trusted_issuer_pubkeys_hex: &[String],
    witness: &ResidencyPrivateWitness,
    expected_ward_merkle_root: [u8; 32],
    scope_id: &str,
    now_utc: i64,
) -> Result<ZkResidencyProofBundle, FrostrCryptoError> {
    if scope_id.trim().is_empty() {
        return Err(FrostrCryptoError::ZkResidencyVerificationFailed(
            "scope_id (issue_id or poll_id) cannot be empty".to_string(),
        ));
    }
    // Re-verify offline signature freshness before proving
    let raw_json = serde_json::to_string(credential)
        .map_err(|e| FrostrCryptoError::InvalidElectoralCredential(e.to_string()))?;
    let _ = SignedElectoralQrCredential::parse_and_verify_offline(
        &raw_json,
        trusted_issuer_pubkeys_hex,
        now_utc,
    )?;

    let leaf = credential.compute_leaf_commitment(&witness.citizen_trapdoor);
    if !WardResidencyMerkleTree::verify_merkle_path(
        &leaf,
        &witness.merkle_proof,
        &expected_ward_merkle_root,
    ) {
        return Err(FrostrCryptoError::ZkResidencyVerificationFailed(
            "citizen leaf commitment not present in ward_merkle_root".to_string(),
        ));
    }

    let scope_nullifier = compute_scope_nullifier(
        &credential.ward_id,
        scope_id,
        &credential.epic_alphanumeric_ref,
        &witness.citizen_trapdoor,
    );
    let mut secret_seed = Vec::with_capacity(32 + credential.epic_alphanumeric_ref.len());
    secret_seed.extend_from_slice(&witness.citizen_trapdoor);
    secret_seed.extend_from_slice(credential.epic_alphanumeric_ref.as_bytes());
    let mut blind_seed = Vec::with_capacity(credential.ward_id.len() + 1 + secret_seed.len());
    blind_seed.extend_from_slice(credential.ward_id.as_bytes());
    blind_seed.push(b'|');
    blind_seed.extend_from_slice(&secret_seed);
    let merkle_dleq = ResidencyMerkleDleqProof::prove(
        &secret_seed,
        &blind_seed,
        &credential.ward_id,
        scope_id,
        &expected_ward_merkle_root,
        &scope_nullifier,
        witness.merkle_proof.leaf_index,
        witness.merkle_proof.siblings,
    )
    .map_err(|e| FrostrCryptoError::ZkResidencyVerificationFailed(e.to_string()))?;

    Ok(ZkResidencyProofBundle {
        circuit_id: "zk_residency_nullifier_v2".to_string(),
        ward_id: credential.ward_id.clone(),
        scope_id: scope_id.to_string(),
        ward_merkle_root: expected_ward_merkle_root,
        scope_nullifier,
        ultraplonk_proof_bytes: merkle_dleq.to_bytes(),
    })
}

/// Public verifier executed by relays, ContextVM cache phones, and citizen clients:
/// checks Chaum-Pedersen DLEQ proof validity against the ward's active Merkle root without learning who voted.
pub fn verify_zk_residency_proof(
    bundle: &ZkResidencyProofBundle,
    active_ward_merkle_root: &[u8; 32],
    expected_ward_id: &str,
    expected_scope_id: &str,
) -> Result<(), FrostrCryptoError> {
    if bundle.circuit_id != "zk_residency_nullifier_v2" {
        return Err(FrostrCryptoError::ZkResidencyVerificationFailed(
            "unsupported residency circuit_id".to_string(),
        ));
    }
    if bundle.ward_id != expected_ward_id || bundle.scope_id != expected_scope_id {
        return Err(FrostrCryptoError::ZkResidencyVerificationFailed(
            "ward_id or scope_id mismatch".to_string(),
        ));
    }
    if !bool::from(bundle.ward_merkle_root.ct_eq(active_ward_merkle_root)) {
        return Err(FrostrCryptoError::ZkResidencyVerificationFailed(
            "ward_merkle_root does not match active ward electoral registry".to_string(),
        ));
    }
    if bundle.scope_nullifier == [0_u8; 32] {
        return Err(FrostrCryptoError::ZkResidencyVerificationFailed(
            "zero nullifier rejected".to_string(),
        ));
    }

    let proof = ResidencyMerkleDleqProof::from_bytes(&bundle.ultraplonk_proof_bytes)
        .map_err(|e| FrostrCryptoError::ZkResidencyVerificationFailed(e.to_string()))?;
    proof
        .verify(
            &bundle.ward_id,
            &bundle.scope_id,
            active_ward_merkle_root,
            &bundle.scope_nullifier,
        )
        .map_err(|e| FrostrCryptoError::ZkResidencyVerificationFailed(e.to_string()))?;
    Ok(())
}

/// Per-scope spent-nullifier set enforcing strict 1-Person-1-Vote on `NIP-88` polls
/// and 1-Person-1-Cosign on `kind: 30880` ground issues.
#[derive(Debug, Clone, Default)]
pub struct NullifierRegistry {
    spent_by_scope: HashMap<String, HashSet<[u8; 32]>>,
}

impl NullifierRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verifies `bundle` AND atomically records `scope_nullifier` as spent for `expected_scope_id`.
    pub fn verify_and_record(
        &mut self,
        bundle: &ZkResidencyProofBundle,
        active_ward_merkle_root: &[u8; 32],
        expected_ward_id: &str,
        expected_scope_id: &str,
    ) -> Result<(), FrostrCryptoError> {
        verify_zk_residency_proof(
            bundle,
            active_ward_merkle_root,
            expected_ward_id,
            expected_scope_id,
        )?;
        let set = self
            .spent_by_scope
            .entry(expected_scope_id.to_string())
            .or_default();
        if !set.insert(bundle.scope_nullifier) {
            return Err(FrostrCryptoError::DuplicateNullifierSpent {
                scope_id: expected_scope_id.to_string(),
                nullifier_hex: hex::encode(bundle.scope_nullifier),
            });
        }
        Ok(())
    }

    pub fn unique_voters_in_scope(&self, scope_id: &str) -> usize {
        self.spent_by_scope.get(scope_id).map_or(0, HashSet::len)
    }
}
