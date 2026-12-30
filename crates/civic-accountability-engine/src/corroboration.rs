use crate::errors::AccountabilityError;
use civic_types::ads_cvm::canonicalize_jcs;
use civic_types::geohash::{decode_geohash_center, haversine_meters, validate_geohash};
use civic_types::issue::{
    build_merkle_inclusion_proof, compute_cosign_merkle_root, CompactCosignWire,
    DepartmentJurisdictionState, GroundIssueRecord, IssueStage, MerkleProofStep,
    ProximityWitnessSig, COMPACT_COSIGN_WIRE_BYTES,
};
use civic_types::legal::LegalRegister;
use k256::schnorr::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// Minimum independent BLE proximity witnesses required to lock a statutory SLA.
pub const REQUIRED_POP_WITNESS_QUORUM: usize = 3;

/// Maximum physical separation (`200.0 m`) allowed for BLE Proof-of-Presence witnesses.
pub const MAX_POP_RADIUS_METERS: f64 = 200.0;

pub(crate) fn pop_witness_signing_digest(
    issue_id: &str,
    witness_nullifier_hex: &str,
    witness_xonly_pubkey_hex: &str,
    witness_geohash_7: &str,
    rssi_dbm: i8,
    observed_at_utc: i64,
) -> Result<[u8; 32], AccountabilityError> {
    let payload = json!({
        "issue_id": issue_id,
        "observed_at_utc": observed_at_utc,
        "rssi_dbm": rssi_dbm,
        "witness_geohash_7": witness_geohash_7,
        "witness_nullifier_hex": witness_nullifier_hex,
        "witness_xonly_pubkey_hex": witness_xonly_pubkey_hex,
    });
    let jcs = canonicalize_jcs(&payload)?;
    let mut h = Sha256::new();
    h.update(b"CIVICv2-POP-WITNESS|");
    h.update(jcs.as_bytes());
    Ok(h.finalize().into())
}

/// Signs a BLE RSSI Physical Proximity Proof-of-Presence (`PoP`) witness attestation.
pub fn sign_proximity_witness(
    witness_sk: &SigningKey,
    issue_id: &str,
    witness_nullifier_hex: String,
    witness_geohash_7: &str,
    rssi_dbm: i8,
    observed_at_utc: i64,
) -> Result<ProximityWitnessSig, AccountabilityError> {
    if witness_geohash_7.len() != 7 {
        return Err(AccountabilityError::ProtocolType(
            civic_types::errors::CivicTypeError::InvalidGeohash(witness_geohash_7.to_string()),
        ));
    }
    validate_geohash(witness_geohash_7)?;
    let pub_bytes: [u8; 32] = witness_sk.verifying_key().to_bytes().into();
    let witness_xonly_pubkey_hex = hex::encode(pub_bytes);

    let probe = ProximityWitnessSig {
        witness_nullifier_hex: witness_nullifier_hex.to_ascii_lowercase(),
        witness_xonly_pubkey_hex: witness_xonly_pubkey_hex.clone(),
        rssi_dbm,
        observed_at_utc,
        schnorr_sig_hex: String::new(),
        witness_geohash_7: Some(witness_geohash_7.to_string()),
        residency_proof_hex: None,
    };
    probe.validate_rssi()?;

    let digest = pop_witness_signing_digest(
        issue_id,
        &probe.witness_nullifier_hex,
        &witness_xonly_pubkey_hex,
        witness_geohash_7,
        rssi_dbm,
        observed_at_utc,
    )?;
    let sig: Signature = witness_sk.sign(&digest);

    Ok(ProximityWitnessSig {
        schnorr_sig_hex: hex::encode(sig.to_bytes()),
        ..probe
    })
}

/// Verifies a BLE proximity witness signature, checks `<= 200.0 m` physical distance and
/// nullifier uniqueness, attaches the witness, and once `>= 3` witnesses corroborate the
/// report, automatically locks the statutory SLA (`Reported -> Corroborated -> LockedSlaActive`)
/// and binds all overlapping departments under Trap 1!
pub fn verify_and_attach_proximity_witness(
    issue: &mut GroundIssueRecord,
    witness: ProximityWitnessSig,
    witness_geohash_7: &str,
    legal_register: &LegalRegister,
    lock_timestamp_utc: i64,
) -> Result<IssueStage, AccountabilityError> {
    if !matches!(issue.stage, IssueStage::Reported | IssueStage::Corroborated) {
        return Err(AccountabilityError::ActionDisallowedInStage {
            current: issue.stage.as_str().to_string(),
            action: "attach_proximity_witness",
        });
    }
    witness.validate_rssi()?;

    if witness
        .witness_nullifier_hex
        .eq_ignore_ascii_case(&issue.reporter_zk_proof.issue_nullifier_hex)
    {
        return Err(AccountabilityError::SelfWitnessForbidden);
    }
    if issue.proximity_witnesses.iter().any(|w| {
        w.witness_nullifier_hex
            .eq_ignore_ascii_case(&witness.witness_nullifier_hex)
    }) {
        return Err(AccountabilityError::DuplicateActorNullifier(
            witness.witness_nullifier_hex,
        ));
    }
    if issue.proximity_witnesses.iter().any(|w| {
        w.witness_xonly_pubkey_hex
            .eq_ignore_ascii_case(&witness.witness_xonly_pubkey_hex)
    }) {
        return Err(AccountabilityError::DuplicateActorPubkey(
            witness.witness_xonly_pubkey_hex,
        ));
    }

    if witness_geohash_7.len() != 7 {
        return Err(AccountabilityError::ProtocolType(
            civic_types::errors::CivicTypeError::InvalidGeohash(witness_geohash_7.to_string()),
        ));
    }
    let issue_center = decode_geohash_center(&issue.geohash_7)?;
    let witness_center = decode_geohash_center(witness_geohash_7)?;
    let dist_m = haversine_meters(issue_center, witness_center);
    if dist_m > MAX_POP_RADIUS_METERS {
        return Err(AccountabilityError::WitnessOutOfRange {
            distance_m: dist_m.round() as u32,
        });
    }

    // Verify BIP-340 Schnorr signature
    let pk_bytes = hex::decode(&witness.witness_xonly_pubkey_hex)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let vk = VerifyingKey::from_slice(pk_bytes.as_slice())
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let sig_bytes = hex::decode(&witness.schnorr_sig_hex)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let sig = Signature::try_from(sig_bytes.as_slice())
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;

    let digest = pop_witness_signing_digest(
        &issue.issue_id,
        &witness.witness_nullifier_hex,
        &witness.witness_xonly_pubkey_hex,
        witness_geohash_7,
        witness.rssi_dbm,
        witness.observed_at_utc,
    )?;
    vk.verify(&digest, &sig)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;

    let rule = legal_register
        .find_rule(&issue.statutory_rule_id)
        .ok_or_else(|| AccountabilityError::UnknownStatutoryRule(issue.statutory_rule_id.clone()))?;

    issue.proximity_witnesses.push(witness);

    if issue.stage == IssueStage::Reported
        && issue.proximity_witnesses.len() >= REQUIRED_POP_WITNESS_QUORUM
    {
        issue.transition_stage(IssueStage::Corroborated)?;

        // Bind Trap 1 Multi-Entity Jurisdiction Lock from statutory rule
        issue.jurisdictions = rule
            .responsible_entities
            .iter()
            .map(|code| DepartmentJurisdictionState {
                entity_code: code.clone(),
                active_liability: true,
                untag_proof: None,
            })
            .collect();

        let sla_secs = i64::from(rule.sla_hours) * 3600;
        issue.sla_locked_at_utc = Some(lock_timestamp_utc);
        issue.sla_deadline_utc = Some(lock_timestamp_utc + sla_secs);
        issue.transition_stage(IssueStage::LockedSlaActive)?;
    }

    Ok(issue.stage)
}

/// Manages 128-byte `"Me Too"` `CompactCosignWire` packets for a single canonical `kind: 30880`
/// ground issue, rejecting Sybil double-co-signs and rolling leaves into a deterministic Merkle root.
#[derive(Debug, Clone)]
pub struct CosignLedger {
    issue_digest: [u8; 32],
    seen_nullifier_prefixes: HashSet<[u8; 20]>,
    seen_pubkeys: HashSet<[u8; 32]>,
    leaves: Vec<[u8; COMPACT_COSIGN_WIRE_BYTES]>,
}

impl CosignLedger {
    pub fn for_issue_id(issue_id: &str) -> Self {
        let issue_digest: [u8; 32] = Sha256::digest(issue_id.as_bytes()).into();
        Self {
            issue_digest,
            seen_nullifier_prefixes: HashSet::new(),
            seen_pubkeys: HashSet::new(),
            leaves: Vec::new(),
        }
    }

    #[inline]
    pub fn issue_digest(&self) -> &[u8; 32] {
        &self.issue_digest
    }

    #[inline]
    pub fn cosign_count(&self) -> u32 {
        self.leaves.len() as u32
    }

    /// Verifies a 128-byte `CompactCosignWire`, enforces 1-person-1-cosign, appends the leaf,
    /// and synchronizes `issue.cosign_count` + `issue.cosign_merkle_root_hex`.
    pub fn ingest_cosign(
        &mut self,
        issue: &mut GroundIssueRecord,
        packet: &CompactCosignWire,
    ) -> Result<[u8; 32], AccountabilityError> {
        packet.verify_signature(&self.issue_digest)?;

        if self
            .seen_nullifier_prefixes
            .contains(&packet.nullifier_prefix)
        {
            return Err(AccountabilityError::DuplicateActorNullifier(hex::encode(
                packet.nullifier_prefix,
            )));
        }
        if self.seen_pubkeys.contains(&packet.xonly_pubkey) {
            return Err(AccountabilityError::DuplicateActorPubkey(hex::encode(
                packet.xonly_pubkey,
            )));
        }

        self.seen_nullifier_prefixes.insert(packet.nullifier_prefix);
        self.seen_pubkeys.insert(packet.xonly_pubkey);
        self.leaves.push(packet.to_wire_bytes());

        let root = compute_cosign_merkle_root(&self.leaves);
        // Include original reporter (+1) plus verified Merkle co-sign leaves
        issue.cosign_count = 1 + (self.leaves.len() as u32);
        issue.cosign_merkle_root_hex = hex::encode(root);
        Ok(root)
    }

    /// Verifies a 128-byte `CompactCosignWire` AND a 712-byte `ResidencyMerkleDleqProof`
    /// against the authoritative `ward_merkle_root`, binding the nullifier prefix before recording.
    pub fn ingest_cosign_with_residency(
        &mut self,
        issue: &mut GroundIssueRecord,
        packet: &CompactCosignWire,
        residency_proof_hex: &str,
        scope_nullifier_hex: &str,
        ward_merkle_root: &[u8; 32],
    ) -> Result<[u8; 32], AccountabilityError> {
        if scope_nullifier_hex.len() != 64
            || !scope_nullifier_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(AccountabilityError::InvalidSignature(
                "scope_nullifier_hex must be exact lowercase 64-char hex".to_string(),
            ));
        }
        let nul_bytes = hex::decode(scope_nullifier_hex)
            .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
        let nul_32: [u8; 32] = nul_bytes
            .as_slice()
            .try_into()
            .map_err(|_| AccountabilityError::InvalidSignature("nullifier must be 32 bytes".to_string()))?;
        if nul_32[..20] != packet.nullifier_prefix {
            return Err(AccountabilityError::InvalidSignature(
                "cosign nullifier_prefix does not match ZK residency nullifier".to_string(),
            ));
        }
        civic_crypto_frostr::zk_unlinkable_v3::verify_residency_proof_hex(
            residency_proof_hex,
            &issue.ward_id,
            &issue.issue_id,
            ward_merkle_root,
            &nul_32,
        )
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
        self.ingest_cosign(issue, packet)
    }

    /// Builds a domain-separated SHA-256 Merkle inclusion proof for `leaf_index`.
    pub fn inclusion_proof(
        &self,
        leaf_index: usize,
    ) -> Result<Vec<MerkleProofStep>, AccountabilityError> {
        Ok(build_merkle_inclusion_proof(&self.leaves, leaf_index)?)
    }

    pub fn raw_leaf(&self, leaf_index: usize) -> Option<&[u8; COMPACT_COSIGN_WIRE_BYTES]> {
        self.leaves.get(leaf_index)
    }
}
