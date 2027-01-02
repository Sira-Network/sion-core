use crate::errors::AccountabilityError;
use civic_types::ads_cvm::canonicalize_jcs;
use civic_types::geohash::{decode_geohash_center, haversine_meters, validate_geohash};
use civic_types::issue::{
    BottleneckDeskRecord, DepartmentJurisdictionState, EndorseCausePayload, GroundIssueRecord,
    IssueStage, OfficialResolutionClaim, StatuteUntagProof, VerificationVote,
};
use civic_types::legal::{EscalationLevel, LegalRegister};
use k256::schnorr::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Signed registry mapping department `entity_code` -> authorized BIP-340 x-only officer pubkeys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDepartmentKeyRegistry {
    pub registry_version: u64,
    pub issued_at_utc: i64,
    pub expires_at_utc: i64,
    pub departments: BTreeMap<String, Vec<String>>,
    pub authority_pubkey_hex: String,
    pub schnorr_sig_hex: String,
}

impl SignedDepartmentKeyRegistry {
    pub fn canonical_digest(
        registry_version: u64,
        issued_at_utc: i64,
        expires_at_utc: i64,
        departments: &BTreeMap<String, Vec<String>>,
        authority_pubkey_hex: &str,
    ) -> Result<[u8; 32], AccountabilityError> {
        let mut normalized_depts = BTreeMap::new();
        for (entity, keys) in departments {
            let mut norm_keys: Vec<String> = keys
                .iter()
                .map(|k| k.trim().to_ascii_lowercase())
                .collect();
            norm_keys.sort();
            norm_keys.dedup();
            normalized_depts.insert(entity.trim().to_string(), norm_keys);
        }
        let obj = json!({
            "authority_pubkey_hex": authority_pubkey_hex.trim().to_ascii_lowercase(),
            "departments": normalized_depts,
            "expires_at_utc": expires_at_utc,
            "issued_at_utc": issued_at_utc,
            "registry_version": registry_version,
        });
        let jcs = canonicalize_jcs(&obj)?;
        let mut h = Sha256::new();
        h.update(b"CIVICv2-DEPT-KEY-REGISTRY|");
        h.update(jcs.as_bytes());
        Ok(h.finalize().into())
    }

    pub fn sign(
        authority_sk: &SigningKey,
        registry_version: u64,
        issued_at_utc: i64,
        expires_at_utc: i64,
        departments: BTreeMap<String, Vec<String>>,
    ) -> Result<Self, AccountabilityError> {
        if expires_at_utc < issued_at_utc {
            return Err(AccountabilityError::InvalidSignature(
                "department key registry expires_at_utc < issued_at_utc".to_string(),
            ));
        }
        let pub_bytes: [u8; 32] = authority_sk.verifying_key().to_bytes().into();
        let authority_pubkey_hex = hex::encode(pub_bytes);
        let mut norm_depts = BTreeMap::new();
        for (entity, keys) in departments {
            let mut norm_keys: Vec<String> = keys
                .into_iter()
                .map(|k| k.trim().to_ascii_lowercase())
                .collect();
            norm_keys.sort();
            norm_keys.dedup();
            norm_depts.insert(entity.trim().to_string(), norm_keys);
        }
        let digest = Self::canonical_digest(
            registry_version,
            issued_at_utc,
            expires_at_utc,
            &norm_depts,
            &authority_pubkey_hex,
        )?;
        let sig: Signature = authority_sk.sign(&digest);
        Ok(Self {
            registry_version,
            issued_at_utc,
            expires_at_utc,
            departments: norm_depts,
            authority_pubkey_hex,
            schnorr_sig_hex: hex::encode(sig.to_bytes()),
        })
    }

    pub fn verify_and_into_map(
        &self,
        authority_pubkeys: &HashSet<String>,
        now_utc: i64,
    ) -> Result<HashMap<String, HashSet<String>>, AccountabilityError> {
        if authority_pubkeys.is_empty() {
            return Err(AccountabilityError::InvalidSignature(
                "no department registry authority pubkeys configured".to_string(),
            ));
        }
        let auth_pk = self.authority_pubkey_hex.as_str();
        if auth_pk.len() != 64 || !auth_pk.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(AccountabilityError::InvalidSignature(
                "department registry authority_pubkey_hex must be exact lowercase 64-char hex".to_string(),
            ));
        }
        if !authority_pubkeys.iter().any(|k| k.eq_ignore_ascii_case(auth_pk)) {
            return Err(AccountabilityError::InvalidSignature(
                "department registry authority pubkey not trusted".to_string(),
            ));
        }
        if self.expires_at_utc < self.issued_at_utc
            || now_utc < self.issued_at_utc
            || now_utc > self.expires_at_utc
        {
            return Err(AccountabilityError::InvalidSignature(
                "department key registry outside validity window".to_string(),
            ));
        }
        if self.schnorr_sig_hex.len() != 128
            || !self
                .schnorr_sig_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(AccountabilityError::InvalidSignature(
                "department registry schnorr_sig_hex must be exact lowercase 128-char hex".to_string(),
            ));
        }
        let pk_bytes = hex::decode(auth_pk)
            .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
        let vk = VerifyingKey::from_slice(pk_bytes.as_slice())
            .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
        let sig_bytes = hex::decode(&self.schnorr_sig_hex)
            .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
        let sig = Signature::try_from(sig_bytes.as_slice())
            .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
        let digest = Self::canonical_digest(
            self.registry_version,
            self.issued_at_utc,
            self.expires_at_utc,
            &self.departments,
            auth_pk,
        )?;
        vk.verify(&digest, &sig)
            .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;

        let mut out = HashMap::new();
        for (entity, keys) in &self.departments {
            let entity_trim = entity.trim();
            if entity_trim.is_empty() {
                return Err(AccountabilityError::InvalidSignature(
                    "empty entity_code in department key registry".to_string(),
                ));
            }
            if entity != entity_trim {
                return Err(AccountabilityError::InvalidSignature(format!(
                    "entity_code '{entity}' must not contain leading/trailing whitespace"
                )));
            }
            if out.contains_key(entity_trim) {
                return Err(AccountabilityError::InvalidSignature(format!(
                    "duplicate entity_code '{entity_trim}' in department key registry"
                )));
            }
            let mut set = HashSet::new();
            for k in keys {
                if k.len() != 64 || !k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return Err(AccountabilityError::InvalidSignature(format!(
                        "invalid department officer pubkey hex for {entity_trim} (must be strict lowercase 64-hex)"
                    )));
                }
                let kb = hex::decode(k)
                    .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
                VerifyingKey::from_slice(kb.as_slice()).map_err(|e| {
                    AccountabilityError::InvalidSignature(format!(
                        "invalid secp256k1 x-only pubkey for {entity_trim}: {e}"
                    ))
                })?;
                set.insert(k.clone());
            }
            out.insert(entity_trim.to_string(), set);
        }
        Ok(out)
    }
}

/// Maximum historical `RESOLVED` precedents attached by Trap 3.
pub const MAX_PRECEDENTS_ATTACHED: usize = 5;

/// Maximum radius (`500.0 m`) within which geo-verified neighbors may vote on Trap 4 closure audits.
pub const MAX_VERIFICATION_RADIUS_METERS: f64 = 500.0;

/// Minimum neighbor quorum (`>= 3`) required to confirm `RESOLVED` or veto into `FLAGGED_FRAUDULENT`.
pub const REQUIRED_NEIGHBOR_VERIFICATION_QUORUM: usize = 3;

/// High-pressure voter co-sign threshold (`500`) triggering early Trap 5 political escalation.
pub const HIGH_COSIGN_ESCALATION_THRESHOLD: u32 = 500;

// =============================================================================
// TRAP 1: THE JURISDICTION LOCK (ANTI-BUCK-PASSING)
// =============================================================================

pub(crate) fn trap1_untag_digest(
    issue_id: &str,
    entity_code: &str,
    official_pubkey_hex: &str,
    official_designation: &str,
    cited_statute_clause: &str,
    redirected_to_entity: &str,
    signed_at_utc: i64,
) -> Result<[u8; 32], AccountabilityError> {
    let obj = json!({
        "cited_statute_clause": cited_statute_clause,
        "entity_code": entity_code,
        "issue_id": issue_id,
        "official_designation": official_designation,
        "official_pubkey_hex": official_pubkey_hex,
        "redirected_to_entity": redirected_to_entity,
        "signed_at_utc": signed_at_utc,
    });
    let jcs = canonicalize_jcs(&obj)?;
    let mut h = Sha256::new();
    h.update(b"CIVICv2-TRAP1-UNTAG|");
    h.update(jcs.as_bytes());
    Ok(h.finalize().into())
}

/// Signs a Trap 1 statutory untag proof on behalf of an authorized department official.
pub fn sign_statute_untag_proof(
    official_sk: &SigningKey,
    issue_id: &str,
    entity_code: &str,
    official_designation: String,
    cited_statute_clause: String,
    redirected_to_entity: String,
    signed_at_utc: i64,
) -> Result<StatuteUntagProof, AccountabilityError> {
    if cited_statute_clause.trim().is_empty() || redirected_to_entity.trim().is_empty() {
        return Err(AccountabilityError::ProtocolType(
            civic_types::errors::CivicTypeError::MissingStatuteCitation,
        ));
    }
    if entity_code.eq_ignore_ascii_case(redirected_to_entity.trim()) {
        return Err(AccountabilityError::SelfRedirectForbidden(
            entity_code.to_string(),
        ));
    }

    let pub_bytes: [u8; 32] = official_sk.verifying_key().to_bytes().into();
    let official_pubkey_hex = hex::encode(pub_bytes);

    let digest = trap1_untag_digest(
        issue_id,
        entity_code,
        &official_pubkey_hex,
        &official_designation,
        &cited_statute_clause,
        &redirected_to_entity,
        signed_at_utc,
    )?;
    let sig: Signature = official_sk.sign(&digest);

    Ok(StatuteUntagProof {
        official_pubkey_hex,
        official_designation,
        cited_statute_clause,
        redirected_to_entity,
        signed_at_utc,
        schnorr_sig_hex: hex::encode(sig.to_bytes()),
    })
}

/// Executes **Trap 1 (Multi-Entity Jurisdiction Lock)**:
/// Verifies the official's authorization and statutory citation signature, untags `entity_code`,
/// and atomically binds `redirected_to_entity` with `active_liability = true` so civic tickets
/// can never become orphaned with zero accountable owners.
pub fn apply_statute_untag(
    issue: &mut GroundIssueRecord,
    entity_code: &str,
    proof: StatuteUntagProof,
    authorized_department_keys: &HashMap<String, HashSet<String>>,
) -> Result<(), AccountabilityError> {
    if matches!(
        issue.stage,
        IssueStage::Reported | IssueStage::Corroborated | IssueStage::Resolved
    ) {
        return Err(AccountabilityError::ActionDisallowedInStage {
            current: issue.stage.as_str().to_string(),
            action: "apply_statute_untag",
        });
    }
    if entity_code.eq_ignore_ascii_case(proof.redirected_to_entity.trim()) {
        return Err(AccountabilityError::SelfRedirectForbidden(
            entity_code.to_string(),
        ));
    }

    let allowed_keys = authorized_department_keys.get(entity_code).ok_or_else(|| {
        AccountabilityError::UnauthorizedOfficial(
            proof.official_pubkey_hex.clone(),
            entity_code.to_string(),
        )
    })?;
    if !allowed_keys
        .iter()
        .any(|k| k.eq_ignore_ascii_case(&proof.official_pubkey_hex))
    {
        return Err(AccountabilityError::UnauthorizedOfficial(
            proof.official_pubkey_hex,
            entity_code.to_string(),
        ));
    }

    // Verify BIP-340 Schnorr signature
    let pk_bytes = hex::decode(&proof.official_pubkey_hex)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let vk = VerifyingKey::from_slice(pk_bytes.as_slice())
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let sig_bytes = hex::decode(&proof.schnorr_sig_hex)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let sig = Signature::try_from(sig_bytes.as_slice())
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;

    let digest = trap1_untag_digest(
        &issue.issue_id,
        entity_code,
        &proof.official_pubkey_hex,
        &proof.official_designation,
        &proof.cited_statute_clause,
        &proof.redirected_to_entity,
        proof.signed_at_utc,
    )?;
    vk.verify(&digest, &sig)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;

    let redirected_target = proof.redirected_to_entity.clone();
    let dept_slot = issue
        .jurisdictions
        .iter_mut()
        .find(|d| d.entity_code == entity_code && d.active_liability)
        .ok_or_else(|| AccountabilityError::EntityNotActivelyBound(entity_code.to_string()))?;

    let proof_signed_at = proof.signed_at_utc;
    dept_slot.active_liability = false;
    dept_slot.untag_proof = Some(proof);

    // Ensure `redirected_target` is actively bound ("Hot Potato" invariant)
    if let Some(existing_target) = issue
        .jurisdictions
        .iter_mut()
        .find(|d| d.entity_code == redirected_target)
    {
        existing_target.active_liability = true;
        existing_target.untag_proof = None;
    } else {
        issue.jurisdictions.push(DepartmentJurisdictionState {
            entity_code: redirected_target,
            active_liability: true,
            untag_proof: None,
        });
    }

    // Silence flag is strictly monotonic (`false -> true` only) and cannot be cleared post-deadline.
    if issue.sla_deadline_utc.is_some_and(|dl| proof_signed_at > dl) {
        issue.official_silent_on_breach = true;
    }
    issue.validate()?;
    Ok(())
}

// =============================================================================
// TRAP 2: THE BOTTLENECK DESK TIMER (ANTI-PROCEDURAL DELAY)
// =============================================================================

pub(crate) fn trap2_bottleneck_digest(
    issue_id: &str,
    entity_code: &str,
    tagged_by_pubkey_hex: &str,
    desk_designation: &str,
    file_reference_code: &str,
    tagged_at_utc: i64,
) -> Result<[u8; 32], AccountabilityError> {
    let obj = json!({
        "desk_designation": desk_designation,
        "entity_code": entity_code,
        "file_reference_code": file_reference_code,
        "issue_id": issue_id,
        "tagged_at_utc": tagged_at_utc,
        "tagged_by_pubkey_hex": tagged_by_pubkey_hex.to_ascii_lowercase(),
    });
    let jcs = canonicalize_jcs(&obj)?;
    let mut h = Sha256::new();
    h.update(b"CIVICv2-TRAP2-BOTTLENECK|");
    h.update(jcs.as_bytes());
    Ok(h.finalize().into())
}

/// Executes **Trap 2 (Bottleneck Desk Timer)**:
/// Forces an official claiming procedural delay to name the exact stalling desk/designation
/// and file reference number. Crucially, `issue.sla_deadline_utc` is NEVER extended or paused.
pub fn tag_bottleneck_desk(
    issue: &mut GroundIssueRecord,
    official_sk: &SigningKey,
    entity_code: &str,
    desk_designation: String,
    file_reference_code: String,
    tagged_at_utc: i64,
    authorized_department_keys: &HashMap<String, HashSet<String>>,
) -> Result<(), AccountabilityError> {
    if desk_designation.trim().is_empty() || file_reference_code.trim().is_empty() {
        return Err(AccountabilityError::EmptyBottleneckDesignation);
    }

    let pub_bytes: [u8; 32] = official_sk.verifying_key().to_bytes().into();
    let official_pubkey_hex = hex::encode(pub_bytes);

    let allowed = authorized_department_keys.get(entity_code).ok_or_else(|| {
        AccountabilityError::UnauthorizedOfficial(
            official_pubkey_hex.clone(),
            entity_code.to_string(),
        )
    })?;
    if !allowed
        .iter()
        .any(|k| k.eq_ignore_ascii_case(&official_pubkey_hex))
    {
        return Err(AccountabilityError::UnauthorizedOfficial(
            official_pubkey_hex,
            entity_code.to_string(),
        ));
    }

    if !issue
        .jurisdictions
        .iter()
        .any(|d| d.entity_code == entity_code && d.active_liability)
    {
        return Err(AccountabilityError::EntityNotActivelyBound(
            entity_code.to_string(),
        ));
    }

    let original_deadline = issue.sla_deadline_utc;
    let should_transition = if matches!(issue.stage, IssueStage::LockedSlaActive) {
        true
    } else if matches!(
        issue.stage,
        IssueStage::BottleneckTagged | IssueStage::BreachedEscalated
    ) {
        false
    } else {
        return Err(AccountabilityError::ActionDisallowedInStage {
            current: issue.stage.as_str().to_string(),
            action: "tag_bottleneck_desk",
        });
    };

    let digest = trap2_bottleneck_digest(
        &issue.issue_id,
        entity_code,
        &official_pubkey_hex,
        &desk_designation,
        &file_reference_code,
        tagged_at_utc,
    )?;
    let sig: Signature = official_sk.sign(&digest);

    let prev_bottleneck = issue.current_bottleneck.replace(BottleneckDeskRecord {
        entity_code: entity_code.to_string(),
        desk_designation,
        tagged_by_pubkey_hex: official_pubkey_hex,
        tagged_at_utc,
        file_reference_code,
        schnorr_sig_hex: hex::encode(sig.to_bytes()),
    });
    if should_transition {
        if let Err(e) = issue.transition_stage(IssueStage::BottleneckTagged) {
            issue.current_bottleneck = prev_bottleneck;
            return Err(e.into());
        }
    }
    // Guarantee immutable statutory SLA clock and monotonic breach-silence flag
    issue.sla_deadline_utc = original_deadline;
    if original_deadline.is_some_and(|dl| tagged_at_utc > dl) {
        issue.official_silent_on_breach = true;
    }
    Ok(())
}

// =============================================================================
// TRAP 3: THE PRECEDENT ENGINE (ANTI-"RULES DON'T APPLY")
// =============================================================================

/// Local index of historical `IssueStage::Resolved` civic tickets used by Trap 3 to defeat
/// selective enforcement excuses ("No budget / policy forbids fixing this").
#[derive(Debug, Clone, Default)]
pub struct PrecedentArchive {
    resolved_by_rule: HashMap<String, Vec<GroundIssueRecord>>,
}

impl PrecedentArchive {
    pub fn new() -> Self {
        Self::default()
    }

    /// Indexes a verified `Resolved` ground issue for future precedent queries.
    pub fn record_resolved_issue(&mut self, issue: GroundIssueRecord) {
        if issue.stage == IssueStage::Resolved {
            self.resolved_by_rule
                .entry(issue.statutory_rule_id.clone())
                .or_default()
                .push(issue);
        }
    }

    /// Queries up to `MAX_PRECEDENTS_ATTACHED` (`5`) historical `RESOLVED` issues under the
    /// same `statutory_rule_id`, prioritizing neighboring wards in the same city prefix
    /// (e.g. `IN-KA-BLR-*`), keyword similarity, and highest verified citizen co-sign count.
    pub fn query_precedents(
        &self,
        statutory_rule_id: &str,
        current_ward_id: &str,
        excuse_keywords: &str,
    ) -> Vec<String> {
        let Some(candidates) = self.resolved_by_rule.get(statutory_rule_id) else {
            return Vec::new();
        };

        let city_prefix = current_ward_id
            .rsplit_once('-')
            .map(|(prefix, _)| prefix)
            .unwrap_or(current_ward_id);

        let tokens: HashSet<String> = excuse_keywords
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.len() >= 3)
            .map(|w| w.to_ascii_lowercase())
            .collect();

        let mut scored: Vec<(i64, u32, i64, String)> = candidates
            .iter()
            .map(|item| {
                let same_city_bonus = if item.ward_id.starts_with(city_prefix) {
                    100_i64
                } else {
                    0_i64
                };
                let haystack = format!("{} {}", item.title, item.summary).to_ascii_lowercase();
                let keyword_hits = tokens
                    .iter()
                    .filter(|tok| haystack.contains(tok.as_str()))
                    .count() as i64;
                (
                    same_city_bonus + keyword_hits * 10,
                    item.cosign_count,
                    item.created_at_utc,
                    item.issue_id.clone(),
                )
            })
            .collect();

        scored.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
        });
        scored
            .into_iter()
            .take(MAX_PRECEDENTS_ATTACHED)
            .map(|(_, _, _, id)| id)
            .collect()
    }
}

/// Executes **Trap 3 (Precedent Engine)**: attaches up to 5 matching `RESOLVED` historical
/// precedents to `issue.attached_precedent_ids` when an agency cites a policy/budget rejection.
pub fn attach_policy_precedents(
    issue: &mut GroundIssueRecord,
    archive: &PrecedentArchive,
    official_excuse_text: &str,
) -> Vec<String> {
    let matches = archive.query_precedents(
        &issue.statutory_rule_id,
        &issue.ward_id,
        official_excuse_text,
    );
    for pid in &matches {
        if !issue.attached_precedent_ids.contains(pid)
            && issue.attached_precedent_ids.len() < MAX_PRECEDENTS_ATTACHED
        {
            issue.attached_precedent_ids.push(pid.clone());
        }
    }
    matches
}

// =============================================================================
// TRAP 4: THE VERIFICATION VETO (ANTI-FAKE CLOSURES)
// =============================================================================

pub(crate) fn trap4_resolution_claim_digest(
    issue_id: &str,
    entity_code: &str,
    official_pubkey_hex: &str,
    resolution_media_sha256_hex: &str,
    signed_at_utc: i64,
) -> Result<[u8; 32], AccountabilityError> {
    let obj = json!({
        "entity_code": entity_code,
        "issue_id": issue_id,
        "official_pubkey_hex": official_pubkey_hex.to_ascii_lowercase(),
        "resolution_media_sha256_hex": resolution_media_sha256_hex.to_ascii_lowercase(),
        "signed_at_utc": signed_at_utc,
    });
    let jcs = canonicalize_jcs(&obj)?;
    let mut h = Sha256::new();
    h.update(b"CIVICv2-TRAP4-RESOLUTION-CLAIM|");
    h.update(jcs.as_bytes());
    Ok(h.finalize().into())
}

/// Official uploads photographic proof (`official_resolution_media_sha256_hex`) claiming the
/// hazard is repaired. Enters `PendingVerification`—never `Resolved` without citizen sign-off!
pub fn submit_official_resolution_claim(
    issue: &mut GroundIssueRecord,
    official_sk: &SigningKey,
    entity_code: &str,
    resolution_media_sha256_hex: String,
    signed_at_utc: i64,
    authorized_department_keys: &HashMap<String, HashSet<String>>,
) -> Result<IssueStage, AccountabilityError> {
    if resolution_media_sha256_hex.len() != 64
        || hex::decode(&resolution_media_sha256_hex).is_err()
    {
        return Err(AccountabilityError::InvalidResolutionMediaHash);
    }

    let pub_bytes: [u8; 32] = official_sk.verifying_key().to_bytes().into();
    let official_pubkey_hex = hex::encode(pub_bytes);
    let allowed = authorized_department_keys.get(entity_code).ok_or_else(|| {
        AccountabilityError::UnauthorizedOfficial(
            official_pubkey_hex.clone(),
            entity_code.to_string(),
        )
    })?;
    if !allowed
        .iter()
        .any(|k| k.eq_ignore_ascii_case(&official_pubkey_hex))
    {
        return Err(AccountabilityError::UnauthorizedOfficial(
            official_pubkey_hex,
            entity_code.to_string(),
        ));
    }

    if !issue
        .jurisdictions
        .iter()
        .any(|d| d.entity_code == entity_code && d.active_liability)
    {
        return Err(AccountabilityError::EntityNotActivelyBound(
            entity_code.to_string(),
        ));
    }

    let norm_media = resolution_media_sha256_hex.to_ascii_lowercase();
    let digest = trap4_resolution_claim_digest(
        &issue.issue_id,
        entity_code,
        &official_pubkey_hex,
        &norm_media,
        signed_at_utc,
    )?;
    let sig: Signature = official_sk.sign(&digest);

    // Clear prior verification votes when re-submitting after a `FlaggedFraudulent` veto
    issue.verification_votes.clear();
    issue.official_resolution_media_sha256_hex = Some(norm_media.clone());
    issue.official_resolution_claim = Some(OfficialResolutionClaim {
        entity_code: entity_code.to_string(),
        official_pubkey_hex,
        resolution_media_sha256_hex: norm_media,
        signed_at_utc,
        schnorr_sig_hex: hex::encode(sig.to_bytes()),
    });
    // Monotonic: never erase breach-silence if already recorded or submitted past SLA deadline
    if issue.sla_deadline_utc.is_some_and(|dl| signed_at_utc > dl) {
        issue.official_silent_on_breach = true;
    }
    issue.transition_stage(IssueStage::PendingVerification)?;
    Ok(issue.stage)
}

pub(crate) fn trap4_vote_digest(
    issue_id: &str,
    voter_nullifier_hex: &str,
    voter_xonly_pubkey_hex: &str,
    voter_geohash_7: &str,
    confirms_resolved: bool,
    fresh_evidence_sha256_hex: &str,
    voted_at_utc: i64,
) -> Result<[u8; 32], AccountabilityError> {
    let obj = json!({
        "confirms_resolved": confirms_resolved,
        "fresh_evidence_sha256_hex": fresh_evidence_sha256_hex,
        "issue_id": issue_id,
        "voted_at_utc": voted_at_utc,
        "voter_geohash_7": voter_geohash_7,
        "voter_nullifier_hex": voter_nullifier_hex,
        "voter_xonly_pubkey_hex": voter_xonly_pubkey_hex,
    });
    let jcs = canonicalize_jcs(&obj)?;
    let mut h = Sha256::new();
    h.update(b"CIVICv2-TRAP4-VERIFY|");
    h.update(jcs.as_bytes());
    Ok(h.finalize().into())
}

/// Signs a Trap 4 Neighbor Verification Veto / Confirmation ballot.
pub fn sign_neighbor_verification_vote(
    voter_sk: &SigningKey,
    issue_id: &str,
    voter_nullifier_hex: String,
    voter_geohash_7: impl Into<String>,
    confirms_resolved: bool,
    fresh_evidence_sha256_hex: String,
    voted_at_utc: i64,
) -> Result<VerificationVote, AccountabilityError> {
    let voter_geohash_7 = voter_geohash_7.into();
    if voter_geohash_7.len() != 7 {
        return Err(AccountabilityError::ProtocolType(
            civic_types::errors::CivicTypeError::InvalidGeohash(voter_geohash_7),
        ));
    }
    validate_geohash(&voter_geohash_7)?;
    if fresh_evidence_sha256_hex.len() != 64 || hex::decode(&fresh_evidence_sha256_hex).is_err() {
        return Err(AccountabilityError::InvalidResolutionMediaHash);
    }

    let pub_bytes: [u8; 32] = voter_sk.verifying_key().to_bytes().into();
    let voter_xonly_pubkey_hex = hex::encode(pub_bytes);
    let norm_nullifier = voter_nullifier_hex.to_ascii_lowercase();
    let norm_evidence = fresh_evidence_sha256_hex.to_ascii_lowercase();

    let digest = trap4_vote_digest(
        issue_id,
        &norm_nullifier,
        &voter_xonly_pubkey_hex,
        &voter_geohash_7,
        confirms_resolved,
        &norm_evidence,
        voted_at_utc,
    )?;
    let sig: Signature = voter_sk.sign(&digest);

    Ok(VerificationVote {
        voter_nullifier_hex: norm_nullifier,
        voter_xonly_pubkey_hex,
        voter_geohash_7,
        confirms_resolved,
        fresh_evidence_sha256_hex: norm_evidence,
        voted_at_utc,
        schnorr_sig_hex: hex::encode(sig.to_bytes()),
        residency_proof_hex: None,
    })
}

/// Processes a geo-verified neighbor's Trap 4 audit ballot (`<= 500 m`).
/// - `>= 3` approvals transition `PendingVerification -> Resolved`.
/// - `>= 3` rejections transition `PendingVerification -> FlaggedFraudulent` (`3x` CHI penalty).
pub fn cast_neighbor_verification_vote(
    issue: &mut GroundIssueRecord,
    vote: VerificationVote,
) -> Result<IssueStage, AccountabilityError> {
    if issue.stage != IssueStage::PendingVerification {
        return Err(AccountabilityError::ActionDisallowedInStage {
            current: issue.stage.as_str().to_string(),
            action: "cast_neighbor_verification_vote",
        });
    }
    if vote.fresh_evidence_sha256_hex.len() != 64
        || hex::decode(&vote.fresh_evidence_sha256_hex).is_err()
    {
        return Err(AccountabilityError::InvalidResolutionMediaHash);
    }
    if vote
        .voter_nullifier_hex
        .eq_ignore_ascii_case(&issue.reporter_zk_proof.issue_nullifier_hex)
    {
        return Err(AccountabilityError::SelfWitnessForbidden);
    }
    if issue
        .verification_votes
        .iter()
        .any(|v| v.voter_nullifier_hex.eq_ignore_ascii_case(&vote.voter_nullifier_hex))
    {
        return Err(AccountabilityError::DuplicateActorNullifier(
            vote.voter_nullifier_hex,
        ));
    }
    if issue.verification_votes.iter().any(|v| {
        v.voter_xonly_pubkey_hex
            .eq_ignore_ascii_case(&vote.voter_xonly_pubkey_hex)
    }) {
        return Err(AccountabilityError::DuplicateActorPubkey(
            vote.voter_xonly_pubkey_hex,
        ));
    }

    let issue_center = decode_geohash_center(&issue.geohash_7)?;
    let voter_center = decode_geohash_center(&vote.voter_geohash_7)?;
    let dist_m = haversine_meters(issue_center, voter_center);
    if dist_m > MAX_VERIFICATION_RADIUS_METERS {
        return Err(AccountabilityError::VerifierOutOfRange {
            distance_m: dist_m.round() as u32,
        });
    }

    let pk_bytes = hex::decode(&vote.voter_xonly_pubkey_hex)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let vk = VerifyingKey::from_slice(pk_bytes.as_slice())
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let sig_bytes = hex::decode(&vote.schnorr_sig_hex)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let sig = Signature::try_from(sig_bytes.as_slice())
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;

    let digest = trap4_vote_digest(
        &issue.issue_id,
        &vote.voter_nullifier_hex,
        &vote.voter_xonly_pubkey_hex,
        &vote.voter_geohash_7,
        vote.confirms_resolved,
        &vote.fresh_evidence_sha256_hex,
        vote.voted_at_utc,
    )?;
    vk.verify(&digest, &sig)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;

    issue.verification_votes.push(vote);

    let approvals = issue
        .verification_votes
        .iter()
        .filter(|v| v.confirms_resolved)
        .count();
    let rejections = issue
        .verification_votes
        .iter()
        .filter(|v| !v.confirms_resolved)
        .count();

    if approvals >= REQUIRED_NEIGHBOR_VERIFICATION_QUORUM {
        issue.transition_stage(IssueStage::Resolved)?;
    } else if rejections >= REQUIRED_NEIGHBOR_VERIFICATION_QUORUM {
        issue.transition_stage(IssueStage::FlaggedFraudulent)?;
    }
    Ok(issue.stage)
}

// =============================================================================
// TRAP 5: ESCALATION LADDER & FORCED BIPARTISANSHIP (`ENDORSE_CAUSE`)
// =============================================================================

/// Result of evaluating a ticket against its statutory Right-to-Service SLA clock and
/// high-pressure voter co-sign threshold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationEvaluation {
    pub current_stage: IssueStage,
    pub sla_breached: bool,
    pub hours_past_sla: u32,
    pub official_silent_dilemma_triggered: bool,
    pub high_cosign_triggered: bool,
    pub active_escalation_targets: Vec<EscalationLevel>,
    pub trigger_auto_rti_and_syndication: bool,
}

/// Evaluates **Trap 5 (Statutory Escalation Ladder & Dilemma Action Silence Penalty)** at `now_utc`.
pub fn evaluate_sla_and_escalation(
    issue: &mut GroundIssueRecord,
    legal_register: &LegalRegister,
    now_utc: i64,
) -> Result<EscalationEvaluation, AccountabilityError> {
    let rule = legal_register
        .find_rule(&issue.statutory_rule_id)
        .ok_or_else(|| AccountabilityError::UnknownStatutoryRule(issue.statutory_rule_id.clone()))?;

    let high_cosign_triggered = issue.cosign_count >= HIGH_COSIGN_ESCALATION_THRESHOLD;
    let mut sla_breached = false;
    let mut hours_past_sla = 0_u32;

    if let Some(deadline) = issue.sla_deadline_utc {
        if now_utc > deadline && !matches!(issue.stage, IssueStage::Resolved) {
            sla_breached = true;
            hours_past_sla = ((now_utc - deadline) / 3600).max(0) as u32;

            // Only official responses strictly on or before `deadline` count as timely;
            // once `official_silent_on_breach` is true it never reverts to false.
            let timely_official_response = issue
                .current_bottleneck
                .as_ref()
                .is_some_and(|bn| bn.tagged_at_utc <= deadline)
                || issue
                    .official_resolution_claim
                    .as_ref()
                    .is_some_and(|cl| cl.signed_at_utc <= deadline)
                || issue
                    .jurisdictions
                    .iter()
                    .any(|d| d.untag_proof.as_ref().is_some_and(|p| p.signed_at_utc <= deadline));

            if !timely_official_response {
                issue.official_silent_on_breach = true;
            }

            if matches!(
                issue.stage,
                IssueStage::LockedSlaActive | IssueStage::BottleneckTagged
            ) {
                issue.transition_stage(IssueStage::BreachedEscalated)?;
            }
        }
    }

    let mut active_escalation_targets = Vec::new();
    if sla_breached || high_cosign_triggered {
        for lvl in &rule.escalation_ladder {
            if (sla_breached && hours_past_sla >= lvl.hours_past_sla)
                || (high_cosign_triggered && lvl.level == 1)
            {
                active_escalation_targets.push(lvl.clone());
            }
        }
    }

    let trigger_auto_rti_and_syndication = sla_breached
        || matches!(issue.stage, IssueStage::FlaggedFraudulent)
        || active_escalation_targets
            .iter()
            .any(|l| l.trigger_press_and_opposition_feed);

    Ok(EscalationEvaluation {
        current_stage: issue.stage,
        sla_breached,
        hours_past_sla,
        official_silent_dilemma_triggered: issue.official_silent_on_breach,
        high_cosign_triggered,
        active_escalation_targets,
        trigger_auto_rti_and_syndication,
    })
}

/// Cryptographically signed `kind: 30882` `ENDORSE_CAUSE` commitment by an opposition leader
/// or accredited journalist pledging follow-through on a breached ward ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEndorseCauseEvent {
    pub payload: EndorseCausePayload,
    pub endorser_xonly_pubkey_hex: String,
    pub schnorr_sig_hex: String,
}

fn endorse_cause_digest(
    payload: &EndorseCausePayload,
    endorser_xonly_pubkey_hex: &str,
) -> Result<[u8; 32], AccountabilityError> {
    let obj = json!({
        "endorsed_at_utc": payload.endorsed_at_utc,
        "endorsement_id": payload.endorsement_id,
        "endorser_affiliation": payload.endorser_affiliation,
        "endorser_role": payload.endorser_role,
        "endorser_xonly_pubkey_hex": endorser_xonly_pubkey_hex,
        "public_pledge": payload.public_pledge,
        "target_issue_id": payload.target_issue_id,
        "verified_cosign_count_at_pledge": payload.verified_cosign_count_at_pledge,
        "ward_id": payload.ward_id,
    });
    let jcs = canonicalize_jcs(&obj)?;
    let mut h = Sha256::new();
    h.update(b"CIVICv2-TRAP5-ENDORSE-CAUSE|");
    h.update(jcs.as_bytes());
    Ok(h.finalize().into())
}

/// Signs a `kind: 30882` `ENDORSE_CAUSE` public political/press commitment.
pub fn sign_endorse_cause(
    endorser_sk: &SigningKey,
    payload: EndorseCausePayload,
) -> Result<SignedEndorseCauseEvent, AccountabilityError> {
    let pk_bytes: [u8; 32] = endorser_sk.verifying_key().to_bytes().into();
    let endorser_xonly_pubkey_hex = hex::encode(pk_bytes);
    let digest = endorse_cause_digest(&payload, &endorser_xonly_pubkey_hex)?;
    let sig: Signature = endorser_sk.sign(&digest);

    Ok(SignedEndorseCauseEvent {
        payload,
        endorser_xonly_pubkey_hex,
        schnorr_sig_hex: hex::encode(sig.to_bytes()),
    })
}

/// Verifies a `SignedEndorseCauseEvent` against an issue and optional registry of verified
/// opposition/press public keys.
pub fn verify_signed_endorse_cause(
    event: &SignedEndorseCauseEvent,
    issue: &GroundIssueRecord,
    verified_endorser_pubkeys: Option<&HashSet<String>>,
) -> Result<(), AccountabilityError> {
    if event.payload.target_issue_id != issue.issue_id || event.payload.ward_id != issue.ward_id {
        return Err(AccountabilityError::InvalidSignature(
            "endorsement target_issue_id or ward_id mismatch".to_string(),
        ));
    }
    if let Some(allowlist) = verified_endorser_pubkeys {
        if !allowlist
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&event.endorser_xonly_pubkey_hex))
        {
            return Err(AccountabilityError::InvalidSignature(
                "endorser pubkey not in verified opposition/press directory".to_string(),
            ));
        }
    }

    let pk_bytes = hex::decode(&event.endorser_xonly_pubkey_hex)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let vk = VerifyingKey::from_slice(pk_bytes.as_slice())
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let sig_bytes = hex::decode(&event.schnorr_sig_hex)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;
    let sig = Signature::try_from(sig_bytes.as_slice())
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))?;

    let digest = endorse_cause_digest(&event.payload, &event.endorser_xonly_pubkey_hex)?;
    vk.verify(&digest, &sig)
        .map_err(|e| AccountabilityError::InvalidSignature(e.to_string()))
}
