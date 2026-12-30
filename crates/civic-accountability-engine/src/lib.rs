//! # `civic-accountability-engine`
//!
//! Game-theoretic state transition engine for `kind: 30880` Ground Issue records
//! and `kind: 30882` `ENDORSE_CAUSE` political commitments.

pub mod corroboration;
pub mod errors;
pub mod traps;

use civic_crypto_frostr::zk_unlinkable_v3::{
    verify_residency_proof_for_circuit_hex, verify_residency_proof_hex,
};
use civic_types::geohash::{decode_geohash_center, haversine_meters};
use civic_types::issue::GroundIssueRecord;
use k256::schnorr::{signature::Verifier, Signature, VerifyingKey};
use std::collections::{HashMap, HashSet};

pub use crate::corroboration::{MAX_POP_RADIUS_METERS, REQUIRED_POP_WITNESS_QUORUM};
pub use crate::errors::AccountabilityError;
pub use crate::traps::MAX_VERIFICATION_RADIUS_METERS;

/// Verifies every embedded accountability proof inside a `kind: 30880` `GroundIssueRecord`.
/// Delegates to `verify_embedded_accountability_proofs_strict` without external ward-root
/// or department-key overrides while STILL verifying Trap 1, Trap 2, and Trap 4 BIP-340 signatures.
pub fn verify_embedded_accountability_proofs(
    record: &GroundIssueRecord,
) -> Result<(), AccountabilityError> {
    verify_embedded_accountability_proofs_strict(record, None, None)
}

/// Strict verifier checking:
/// - Proximity witnesses: unique nullifier/pubkey, != reporter nullifier, RSSI, `<= 200 m`,
///   BIP-340 signature, AND (when `pinned_ward_root` is `Some`) 712-byte `ResidencyMerkleDleqProof`.
/// - Trap 4 verification votes: unique nullifier/pubkey, 64-hex evidence hash, `<= 500 m`,
///   BIP-340 signature, AND (when `pinned_ward_root` is `Some`) 712-byte `ResidencyMerkleDleqProof`.
/// - Trap 1 untag proofs, Trap 2 `current_bottleneck`, and Trap 4 `official_resolution_claim`:
///   mandatory BIP-340 signatures (plus `authorized_department_keys` check when provided).
pub fn verify_embedded_accountability_proofs_strict(
    record: &GroundIssueRecord,
    pinned_ward_root: Option<&[u8; 32]>,
    authorized_department_keys: Option<&HashMap<String, HashSet<String>>>,
) -> Result<(), AccountabilityError> {
    let issue_center = decode_geohash_center(&record.geohash_7)?;
    if !is_strict_lower_hex(&record.reporter_zk_proof.issue_nullifier_hex, 64) {
        return Err(AccountabilityError::InvalidSignature(
            "reporter issue_nullifier_hex must be exact lowercase 64-char hex".to_string(),
        ));
    }
    let reporter_nul = record.reporter_zk_proof.issue_nullifier_hex.as_str();

    if let Some(root) = pinned_ward_root {
        let rep_nul_arr = decode_hex32(reporter_nul)?;
        verify_residency_proof_for_circuit_hex(
            &record.reporter_zk_proof.circuit_id,
            false,
            &record.reporter_zk_proof.ultraplonk_proof_hex,
            &record.ward_id,
            &record.issue_id,
            root,
            &rep_nul_arr,
        )
        .map_err(|e| AccountabilityError::InvalidSignature(format!("reporter ZK proof: {e}")))?;
    }

    let mut witness_nuls = HashSet::new();
    let mut witness_pks = HashSet::new();
    for w in &record.proximity_witnesses {
        w.validate_rssi()?;
        if !is_strict_lower_hex(&w.witness_nullifier_hex, 64) {
            return Err(AccountabilityError::InvalidSignature(
                "witness_nullifier_hex must be exact lowercase 64-char hex".to_string(),
            ));
        }
        if !is_strict_lower_hex(&w.witness_xonly_pubkey_hex, 64) {
            return Err(AccountabilityError::InvalidSignature(
                "witness_xonly_pubkey_hex must be exact lowercase 64-char hex".to_string(),
            ));
        }
        let nul = w.witness_nullifier_hex.as_str();
        if nul == reporter_nul {
            return Err(AccountabilityError::SelfWitnessForbidden);
        }
        if !witness_nuls.insert(nul) {
            return Err(AccountabilityError::DuplicateActorNullifier(nul.to_string()));
        }
        let pk_low = w.witness_xonly_pubkey_hex.as_str();
        if !witness_pks.insert(pk_low) {
            return Err(AccountabilityError::DuplicateActorPubkey(pk_low.to_string()));
        }
        let gh = w
            .witness_geohash_7
            .as_deref()
            .unwrap_or(&record.geohash_7);
        let w_center = decode_geohash_center(gh)?;
        let dist_m = haversine_meters(issue_center, w_center);
        if dist_m > MAX_POP_RADIUS_METERS {
            return Err(AccountabilityError::WitnessOutOfRange {
                distance_m: dist_m.round() as u32,
            });
        }
        let digest = corroboration::pop_witness_signing_digest(
            &record.issue_id,
            nul,
            pk_low,
            gh,
            w.rssi_dbm,
            w.observed_at_utc,
        )?;
        verify_schnorr_hex(pk_low, &w.schnorr_sig_hex, &digest)?;
        if let Some(root) = pinned_ward_root {
            let p_hex = w.residency_proof_hex.as_deref().ok_or_else(|| {
                AccountabilityError::InvalidSignature("witness missing ZK Merkle residency proof".to_string())
            })?;
            let w_nul_arr = decode_hex32(nul)?;
            verify_residency_proof_hex(p_hex, &record.ward_id, &record.issue_id, root, &w_nul_arr)
                .map_err(|e| AccountabilityError::InvalidSignature(format!("witness ZK proof: {e}")))?;
        }
    }

    let mut vote_nuls = HashSet::new();
    let mut vote_pks = HashSet::new();
    for v in &record.verification_votes {
        if !is_strict_lower_hex(&v.fresh_evidence_sha256_hex, 64) {
            return Err(AccountabilityError::InvalidResolutionMediaHash);
        }
        if !is_strict_lower_hex(&v.voter_nullifier_hex, 64) {
            return Err(AccountabilityError::InvalidSignature(
                "voter_nullifier_hex must be exact lowercase 64-char hex".to_string(),
            ));
        }
        if !is_strict_lower_hex(&v.voter_xonly_pubkey_hex, 64) {
            return Err(AccountabilityError::InvalidSignature(
                "voter_xonly_pubkey_hex must be exact lowercase 64-char hex".to_string(),
            ));
        }
        let nul = v.voter_nullifier_hex.as_str();
        if !vote_nuls.insert(nul) {
            return Err(AccountabilityError::DuplicateActorNullifier(nul.to_string()));
        }
        let pk_low = v.voter_xonly_pubkey_hex.as_str();
        if !vote_pks.insert(pk_low) {
            return Err(AccountabilityError::DuplicateActorPubkey(pk_low.to_string()));
        }
        let v_center = decode_geohash_center(&v.voter_geohash_7)?;
        let dist_m = haversine_meters(issue_center, v_center);
        if dist_m > MAX_VERIFICATION_RADIUS_METERS {
            return Err(AccountabilityError::VerifierOutOfRange {
                distance_m: dist_m.round() as u32,
            });
        }
        let digest = traps::trap4_vote_digest(
            &record.issue_id,
            nul,
            pk_low,
            &v.voter_geohash_7,
            v.confirms_resolved,
            &v.fresh_evidence_sha256_hex,
            v.voted_at_utc,
        )?;
        verify_schnorr_hex(pk_low, &v.schnorr_sig_hex, &digest)?;
        if let Some(root) = pinned_ward_root {
            let p_hex = v.residency_proof_hex.as_deref().ok_or_else(|| {
                AccountabilityError::InvalidSignature("verification vote missing ZK Merkle residency proof".to_string())
            })?;
            let v_nul_arr = decode_hex32(nul)?;
            verify_residency_proof_hex(p_hex, &record.ward_id, &record.issue_id, root, &v_nul_arr)
                .map_err(|e| AccountabilityError::InvalidSignature(format!("voter ZK proof: {e}")))?;
        }
    }

    for j in &record.jurisdictions {
        if let Some(proof) = &j.untag_proof {
            if !is_strict_lower_hex(&proof.official_pubkey_hex, 64) {
                return Err(AccountabilityError::InvalidSignature(
                    "Trap 1 official_pubkey_hex must be exact lowercase 64-char hex".to_string(),
                ));
            }
            if j.entity_code.eq_ignore_ascii_case(proof.redirected_to_entity.trim()) {
                return Err(AccountabilityError::SelfRedirectForbidden(
                    j.entity_code.clone(),
                ));
            }
            check_dept_auth(authorized_department_keys, &j.entity_code, &proof.official_pubkey_hex)?;
            let digest = traps::trap1_untag_digest(
                &record.issue_id,
                &j.entity_code,
                &proof.official_pubkey_hex,
                &proof.official_designation,
                &proof.cited_statute_clause,
                &proof.redirected_to_entity,
                proof.signed_at_utc,
            )?;
            verify_schnorr_hex(&proof.official_pubkey_hex, &proof.schnorr_sig_hex, &digest)?;
        }
    }

    if let Some(bn) = &record.current_bottleneck {
        if bn.entity_code.trim().is_empty() || !is_strict_lower_hex(&bn.tagged_by_pubkey_hex, 64) {
            return Err(AccountabilityError::InvalidSignature(
                "Trap 2 bottleneck record missing entity_code or valid lowercase pubkey hex".to_string(),
            ));
        }
        if !record
            .jurisdictions
            .iter()
            .any(|j| j.entity_code == bn.entity_code && j.active_liability)
        {
            return Err(AccountabilityError::EntityNotActivelyBound(
                bn.entity_code.clone(),
            ));
        }
        check_dept_auth(authorized_department_keys, &bn.entity_code, &bn.tagged_by_pubkey_hex)?;
        let digest = traps::trap2_bottleneck_digest(
            &record.issue_id,
            &bn.entity_code,
            &bn.tagged_by_pubkey_hex,
            &bn.desk_designation,
            &bn.file_reference_code,
            bn.tagged_at_utc,
        )?;
        verify_schnorr_hex(&bn.tagged_by_pubkey_hex, &bn.schnorr_sig_hex, &digest)?;
    }

    if let Some(media_sha) = &record.official_resolution_media_sha256_hex {
        if !is_strict_lower_hex(media_sha, 64) {
            return Err(AccountabilityError::InvalidResolutionMediaHash);
        }
        let claim = record.official_resolution_claim.as_ref().ok_or_else(|| {
            AccountabilityError::InvalidSignature(
                "Trap 4 resolution media missing signed official_resolution_claim".to_string(),
            )
        })?;
        if !is_strict_lower_hex(&claim.resolution_media_sha256_hex, 64)
            || !is_strict_lower_hex(&claim.official_pubkey_hex, 64)
        {
            return Err(AccountabilityError::InvalidSignature(
                "Trap 4 claim contains malformed non-lowercase hex".to_string(),
            ));
        }
        if claim.resolution_media_sha256_hex != *media_sha {
            return Err(AccountabilityError::InvalidSignature(
                "Trap 4 official_resolution_claim media hash mismatch".to_string(),
            ));
        }
        if !record
            .jurisdictions
            .iter()
            .any(|j| j.entity_code == claim.entity_code && j.active_liability)
        {
            return Err(AccountabilityError::EntityNotActivelyBound(
                claim.entity_code.clone(),
            ));
        }
        check_dept_auth(authorized_department_keys, &claim.entity_code, &claim.official_pubkey_hex)?;
        let digest = traps::trap4_resolution_claim_digest(
            &record.issue_id,
            &claim.entity_code,
            &claim.official_pubkey_hex,
            &claim.resolution_media_sha256_hex,
            claim.signed_at_utc,
        )?;
        verify_schnorr_hex(&claim.official_pubkey_hex, &claim.schnorr_sig_hex, &digest)?;
    } else if let Some(claim) = &record.official_resolution_claim {
        if !is_strict_lower_hex(&claim.resolution_media_sha256_hex, 64)
            || !is_strict_lower_hex(&claim.official_pubkey_hex, 64)
        {
            return Err(AccountabilityError::InvalidSignature(
                "Trap 4 claim contains malformed non-lowercase hex".to_string(),
            ));
        }
        if !record
            .jurisdictions
            .iter()
            .any(|j| j.entity_code == claim.entity_code && j.active_liability)
        {
            return Err(AccountabilityError::EntityNotActivelyBound(
                claim.entity_code.clone(),
            ));
        }
        check_dept_auth(authorized_department_keys, &claim.entity_code, &claim.official_pubkey_hex)?;
        let digest = traps::trap4_resolution_claim_digest(
            &record.issue_id,
            &claim.entity_code,
            &claim.official_pubkey_hex,
            &claim.resolution_media_sha256_hex,
            claim.signed_at_utc,
        )?;
        verify_schnorr_hex(&claim.official_pubkey_hex, &claim.schnorr_sig_hex, &digest)?;
    }

    Ok(())
}

fn is_strict_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_hex32(s: &str) -> Result<[u8; 32], AccountabilityError> {
    if !is_strict_lower_hex(s, 64) {
        return Err(AccountabilityError::InvalidSignature(
            "expected exact lowercase 64-char hex (no whitespace)".to_string(),
        ));
    }
    let bytes = hex::decode(s).map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| AccountabilityError::InvalidSignature("expected 32-byte hex".to_string()))
}

fn check_dept_auth(
    registry: Option<&HashMap<String, HashSet<String>>>,
    entity_code: &str,
    pubkey_hex: &str,
) -> Result<(), AccountabilityError> {
    if let Some(reg) = registry {
        let allowed = reg.get(entity_code).ok_or_else(|| {
            AccountabilityError::UnauthorizedOfficial(pubkey_hex.to_string(), entity_code.to_string())
        })?;
        if !allowed.iter().any(|k| k.eq_ignore_ascii_case(pubkey_hex)) {
            return Err(AccountabilityError::UnauthorizedOfficial(
                pubkey_hex.to_string(),
                entity_code.to_string(),
            ));
        }
    }
    Ok(())
}

fn verify_schnorr_hex(
    pk_hex: &str,
    sig_hex: &str,
    digest: &[u8; 32],
) -> Result<(), AccountabilityError> {
    if !is_strict_lower_hex(pk_hex, 64) {
        return Err(AccountabilityError::InvalidSignature(
            "pubkey must be exact lowercase 64-char hex (no whitespace)".to_string(),
        ));
    }
    if !is_strict_lower_hex(sig_hex, 128) {
        return Err(AccountabilityError::InvalidSignature(
            "signature must be exact lowercase 128-char hex (no whitespace)".to_string(),
        ));
    }
    let pk_bytes = hex::decode(pk_hex).map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let vk = VerifyingKey::from_slice(&pk_bytes)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let sig_bytes = hex::decode(sig_hex).map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let sig = Signature::try_from(sig_bytes.as_slice())
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    vk.verify(digest, &sig)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))
}

pub mod prelude {
    pub use crate::corroboration::{
        sign_proximity_witness, verify_and_attach_proximity_witness, CosignLedger,
        MAX_POP_RADIUS_METERS, REQUIRED_POP_WITNESS_QUORUM,
    };
    pub use crate::errors::AccountabilityError;
    pub use crate::traps::{
        apply_statute_untag, attach_policy_precedents, cast_neighbor_verification_vote,
        evaluate_sla_and_escalation, sign_endorse_cause, sign_neighbor_verification_vote,
        sign_statute_untag_proof, submit_official_resolution_claim, tag_bottleneck_desk,
        verify_signed_endorse_cause, EscalationEvaluation, PrecedentArchive,
        SignedDepartmentKeyRegistry, SignedEndorseCauseEvent, HIGH_COSIGN_ESCALATION_THRESHOLD,
        MAX_PRECEDENTS_ATTACHED, MAX_VERIFICATION_RADIUS_METERS,
        REQUIRED_NEIGHBOR_VERIFICATION_QUORUM,
    };
    pub use crate::{verify_embedded_accountability_proofs, verify_embedded_accountability_proofs_strict};
}
