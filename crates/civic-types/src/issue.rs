use crate::errors::CivicTypeError;
use crate::geohash::{nine_cell_neighborhood, validate_geohash};
use crate::kinds::CivicEventKind;
use crate::CIVIC_BINARY_WIRE_VERSION;
use k256::schnorr::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum wire size for compact Merkle-batched "Me Too" co-signs.
pub const COMPACT_COSIGN_WIRE_BYTES: usize = 128;

/// Maximum wire size for WPC `IN865` (`865-868 MHz`) SX1262 LoRa Village Mesh Node frames.
pub const LORA_VMN_MAX_FRAME_BYTES: usize = 250;

const LORA_MAGIC_BYTE: u8 = 0xC2;

/// 8-Stage Statutory Ground Issue Accountability State Machine (`kind: 30880`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IssueStage {
    /// Geotagged, dHash-checked, ZK-Residency signed initial citizen submission.
    Reported,
    /// `>= 3` physical BLE RSSI Proof-of-Presence (`PoP`) peer signatures attached.
    Corroborated,
    /// Matched against `kind: 30881` Legal Register; Multi-Entity Jurisdiction Lock & SLA active.
    LockedSlaActive,
    /// Official named a specific stalling desk (`Trap 2`); public statutory SLA keeps running.
    BottleneckTagged,
    /// Statutory SLA expired; auto-RTI drafted, CHI penalized (`2x` if silent), press/opposition pinged.
    BreachedEscalated,
    /// Official uploaded resolution proof; awaiting original reporter or `>= 3` neighbor quorum.
    PendingVerification,
    /// Verified fixed on the ground by citizen quorum (`Trap 4` passed).
    Resolved,
    /// Official's closure proof rejected by `>= 3` geo-verified neighbors (`Trap 4` vetoed; `3x` CHI penalty).
    FlaggedFraudulent,
}

impl IssueStage {
    /// Enforces legal & game-theoretic state transitions.
    /// Officials cannot skip `PendingVerification` or self-close tickets unilaterally.
    pub const fn can_transition_to(self, next: Self) -> bool {
        match (self, next) {
            (Self::Reported, Self::Corroborated) => true,
            (Self::Corroborated, Self::LockedSlaActive) => true,
            (Self::LockedSlaActive, Self::BottleneckTagged) => true,
            (Self::LockedSlaActive, Self::BreachedEscalated) => true,
            (Self::LockedSlaActive, Self::PendingVerification) => true,
            (Self::BottleneckTagged, Self::BottleneckTagged) => true,
            (Self::BottleneckTagged, Self::BreachedEscalated) => true,
            (Self::BottleneckTagged, Self::PendingVerification) => true,
            (Self::BreachedEscalated, Self::BottleneckTagged) => true,
            (Self::BreachedEscalated, Self::PendingVerification) => true,
            (Self::PendingVerification, Self::Resolved) => true,
            (Self::PendingVerification, Self::FlaggedFraudulent) => true,
            // A fraudulently closed ticket remains open for real repair and re-verification.
            (Self::FlaggedFraudulent, Self::PendingVerification) => true,
            _ => false,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reported => "REPORTED",
            Self::Corroborated => "CORROBORATED",
            Self::LockedSlaActive => "LOCKED_SLA_ACTIVE",
            Self::BottleneckTagged => "BOTTLENECK_TAGGED",
            Self::BreachedEscalated => "BREACHED_ESCALATED",
            Self::PendingVerification => "PENDING_VERIFICATION",
            Self::Resolved => "RESOLVED",
            Self::FlaggedFraudulent => "FLAGGED_FRAUDULENT",
        }
    }
}

/// Zero-Knowledge Proof of Ward Residency generated offline on-device from a signed
/// electoral roll / Voter QR credential without exposing any citizen PII.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkResidencyProofRef {
    pub circuit_id: String,
    pub ward_merkle_root_hex: String,
    /// Issue-scoped deterministic nullifier `Hash(credential_secret, issue_id)` preventing double-votes.
    pub issue_nullifier_hex: String,
    pub ultraplonk_proof_hex: String,
}

/// BLE RSSI Physical Proximity Proof-of-Presence (`PoP`) witness record (`<= 200 m`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProximityWitnessSig {
    pub witness_nullifier_hex: String,
    pub witness_xonly_pubkey_hex: String,
    pub rssi_dbm: i8,
    pub observed_at_utc: i64,
    pub schnorr_sig_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_geohash_7: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residency_proof_hex: Option<String>,
}

impl ProximityWitnessSig {
    pub fn validate_rssi(&self) -> Result<(), CivicTypeError> {
        if !(-100..=-20).contains(&self.rssi_dbm) {
            return Err(CivicTypeError::ImplausibleBleRssi(self.rssi_dbm));
        }
        Ok(())
    }
}

/// Trap 1 Escape Proof: A tagged department can only untag itself by signing an exact
/// statutory bylaw citation naming the true responsible entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatuteUntagProof {
    pub official_pubkey_hex: String,
    pub official_designation: String,
    pub cited_statute_clause: String,
    pub redirected_to_entity: String,
    pub signed_at_utc: i64,
    pub schnorr_sig_hex: String,
}

/// Trap 1 Multi-Entity Jurisdiction Lock entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepartmentJurisdictionState {
    pub entity_code: String,
    pub active_liability: bool,
    pub untag_proof: Option<StatuteUntagProof>,
}

impl DepartmentJurisdictionState {
    pub fn validate(&self) -> Result<(), CivicTypeError> {
        if !self.active_liability {
            let Some(proof) = &self.untag_proof else {
                return Err(CivicTypeError::MissingStatuteCitation);
            };
            if proof.cited_statute_clause.trim().is_empty()
                || proof.redirected_to_entity.trim().is_empty()
            {
                return Err(CivicTypeError::MissingStatuteCitation);
            }
        }
        Ok(())
    }
}

/// Trap 2 Bottleneck Timer record: shifts individual spotlight onto a specific stalling desk
/// without pausing the public Right-to-Service statutory SLA countdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BottleneckDeskRecord {
    #[serde(default)]
    pub entity_code: String,
    pub desk_designation: String,
    pub tagged_by_pubkey_hex: String,
    pub tagged_at_utc: i64,
    pub file_reference_code: String,
    #[serde(default)]
    pub schnorr_sig_hex: String,
}

/// Trap 4 signed official resolution claim tying the officer, entity, media SHA-256, and timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficialResolutionClaim {
    pub entity_code: String,
    pub official_pubkey_hex: String,
    pub resolution_media_sha256_hex: String,
    pub signed_at_utc: i64,
    pub schnorr_sig_hex: String,
}

/// Trap 4 Neighbor Verification Veto ballot (`<= 500 m` geo-verified ward neighbor).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationVote {
    pub voter_nullifier_hex: String,
    pub voter_xonly_pubkey_hex: String,
    pub voter_geohash_7: String,
    pub confirms_resolved: bool,
    pub fresh_evidence_sha256_hex: String,
    pub voted_at_utc: i64,
    pub schnorr_sig_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residency_proof_hex: Option<String>,
}

/// Canonical `kind: 30880` Ground Issue Accountability Record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundIssueRecord {
    pub issue_id: String,
    pub ward_id: String,
    pub geohash_7: String,
    pub statutory_rule_id: String,
    pub title: String,
    pub summary: String,
    pub stage: IssueStage,
    pub created_at_utc: i64,
    pub sla_locked_at_utc: Option<i64>,
    pub sla_deadline_utc: Option<i64>,
    /// True if zero official response occurred prior to SLA breach (`2x` CHI Dilemma Action penalty).
    pub official_silent_on_breach: bool,
    /// NIP-B7 Blossom SHA-256 hash of `<= 40 KB` AVIF/WebP C2PA-attested photo proof.
    pub primary_media_sha256_hex: String,
    /// 64-bit perceptual difference hash (`dHash`) for local duplicate detection (`d_H <= 8`).
    pub primary_media_dhash_hex: String,
    /// Optional NIP-03 OpenTimestamps event ID anchoring evidence to Bitcoin.
    pub ots_event_id_hex: Option<String>,
    pub reporter_zk_proof: ZkResidencyProofRef,
    pub proximity_witnesses: Vec<ProximityWitnessSig>,
    pub jurisdictions: Vec<DepartmentJurisdictionState>,
    pub current_bottleneck: Option<BottleneckDeskRecord>,
    /// Trap 3 Precedent Engine: historical `RESOLVED` issue IDs attached when an official claims policy restriction.
    pub attached_precedent_ids: Vec<String>,
    pub official_resolution_media_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub official_resolution_claim: Option<OfficialResolutionClaim>,
    pub verification_votes: Vec<VerificationVote>,
    pub cosign_count: u32,
    pub cosign_merkle_root_hex: String,
    /// Optional NIP-75 Cashu community bounty goal ID.
    pub zap_goal_event_id_hex: Option<String>,
}

impl GroundIssueRecord {
    pub const KIND: CivicEventKind = CivicEventKind::GroundIssueLifecycle;

    pub fn validate(&self) -> Result<(), CivicTypeError> {
        if self.issue_id.trim().is_empty() {
            return Err(CivicTypeError::MissingRequiredTag("d"));
        }
        if self.geohash_7.len() != 7 {
            return Err(CivicTypeError::InvalidGeohash(self.geohash_7.clone()));
        }
        validate_geohash(&self.geohash_7)?;

        for w in &self.proximity_witnesses {
            w.validate_rssi()?;
        }
        for dept in &self.jurisdictions {
            dept.validate()?;
        }

        // Enforce quorum invariants on advanced stages
        if !matches!(self.stage, IssueStage::Reported) && self.proximity_witnesses.len() < 3 {
            return Err(CivicTypeError::InvalidStageTransition {
                from: "REPORTED".to_string(),
                to: self.stage.as_str().to_string(),
                reason: "requires >= 3 BLE Proof-of-Presence witnesses".to_string(),
            });
        }
        if matches!(self.stage, IssueStage::BottleneckTagged) && self.current_bottleneck.is_none() {
            return Err(CivicTypeError::InvalidStageTransition {
                from: "LOCKED_SLA_ACTIVE".to_string(),
                to: "BOTTLENECK_TAGGED".to_string(),
                reason: "requires signed current_bottleneck record".to_string(),
            });
        }
        if matches!(
            self.stage,
            IssueStage::PendingVerification
                | IssueStage::Resolved
                | IssueStage::FlaggedFraudulent
        ) && (self.official_resolution_media_sha256_hex.is_none()
            || self.official_resolution_claim.is_none())
        {
            return Err(CivicTypeError::InvalidStageTransition {
                from: "LOCKED_SLA_ACTIVE".to_string(),
                to: self.stage.as_str().to_string(),
                reason: "requires official_resolution_media_sha256_hex and signed official_resolution_claim".to_string(),
            });
        }
        if matches!(self.stage, IssueStage::Resolved) {
            let approvals = self
                .verification_votes
                .iter()
                .filter(|v| v.confirms_resolved)
                .count();
            if approvals < 3 {
                return Err(CivicTypeError::InvalidStageTransition {
                    from: "PENDING_VERIFICATION".to_string(),
                    to: "RESOLVED".to_string(),
                    reason: "requires >= 3 geo-verified neighbor approvals".to_string(),
                });
            }
        }
        if matches!(self.stage, IssueStage::FlaggedFraudulent) {
            let rejections = self
                .verification_votes
                .iter()
                .filter(|v| !v.confirms_resolved)
                .count();
            if rejections < 3 {
                return Err(CivicTypeError::InvalidStageTransition {
                    from: "PENDING_VERIFICATION".to_string(),
                    to: "FLAGGED_FRAUDULENT".to_string(),
                    reason: "requires >= 3 geo-verified neighbor veto rejections".to_string(),
                });
            }
        }
        Ok(())
    }

    /// Validates and applies a state transition if permitted by the accountability state machine.
    pub fn transition_stage(&mut self, next: IssueStage) -> Result<(), CivicTypeError> {
        if !self.stage.can_transition_to(next) {
            return Err(CivicTypeError::InvalidStageTransition {
                from: self.stage.as_str().to_string(),
                to: next.as_str().to_string(),
                reason: "transition disallowed by statutory state machine".to_string(),
            });
        }
        let prev = self.stage;
        self.stage = next;
        if let Err(e) = self.validate() {
            self.stage = prev;
            return Err(e);
        }
        Ok(())
    }

    /// Emits indexable Nostr tags including the 5/6/7-character geohash hierarchy AND
    /// the 9-cell `geohash_7` ring (`g_ring`) for borderless duplicate discovery.
    pub fn to_nostr_tags(&self) -> Result<Vec<Vec<String>>, CivicTypeError> {
        self.validate()?;
        let mut tags = vec![
            vec!["d".to_string(), self.issue_id.clone()],
            vec!["ward".to_string(), self.ward_id.clone()],
            vec!["rule".to_string(), self.statutory_rule_id.clone()],
            vec!["stage".to_string(), self.stage.as_str().to_string()],
            vec!["g".to_string(), self.geohash_7[..5].to_string()],
            vec!["g".to_string(), self.geohash_7[..6].to_string()],
            vec!["g".to_string(), self.geohash_7.clone()],
            vec!["dhash".to_string(), self.primary_media_dhash_hex.clone()],
            vec!["x".to_string(), self.primary_media_sha256_hex.clone()],
        ];

        for neighbor in nine_cell_neighborhood(&self.geohash_7)? {
            tags.push(vec!["g_ring".to_string(), neighbor]);
        }
        for dept in &self.jurisdictions {
            if dept.active_liability {
                tags.push(vec!["dept".to_string(), dept.entity_code.clone()]);
            }
        }
        if let Some(due) = self.sla_deadline_utc {
            tags.push(vec!["sla_due".to_string(), due.to_string()]);
        }
        Ok(tags)
    }
}

/// Trap 5 Forced Bipartisanship commitment (`kind: 30882` `ENDORSE_CAUSE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorseCausePayload {
    pub endorsement_id: String,
    pub target_issue_id: String,
    pub ward_id: String,
    pub endorser_role: String,
    pub endorser_affiliation: String,
    pub public_pledge: String,
    pub verified_cosign_count_at_pledge: u32,
    pub endorsed_at_utc: i64,
}

impl EndorseCausePayload {
    pub const KIND: CivicEventKind = CivicEventKind::EndorseCause;

    pub fn to_nostr_tags(&self) -> Vec<Vec<String>> {
        vec![
            vec!["d".to_string(), self.endorsement_id.clone()],
            vec!["issue".to_string(), self.target_issue_id.clone()],
            vec!["ward".to_string(), self.ward_id.clone()],
            vec!["role".to_string(), self.endorser_role.clone()],
        ]
    }
}

/// Fixed `128-byte` binary "Me Too" co-sign packet (`CompactCosignWire`).
///
/// Exact byte layout (`128 B` total):
/// - `[0..32]`   `xonly_pubkey` (32 B BIP-340 public key)
/// - `[32..52]`  `nullifier_prefix` (20 B 160-bit issue-scoped ZK nullifier digest)
/// - `[52..56]`  `timestamp_utc` (4 B big-endian `u32` Unix seconds)
/// - `[56..63]`  `geohash_7` (7 B lowercase ASCII Base32)
/// - `[63]`      `version_and_flags` (upper 4 bits = wire version `2`, lower 4 bits = flags)
/// - `[64..128]` `schnorr_sig` (64 B BIP-340 signature over `SHA256("COSIGNv2" || issue_id_32 || bytes[0..64])`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactCosignWire {
    pub xonly_pubkey: [u8; 32],
    pub nullifier_prefix: [u8; 20],
    pub timestamp_utc: u32,
    pub geohash_7: [u8; 7],
    pub flags: u8,
    pub schnorr_sig: [u8; 64],
}

impl CompactCosignWire {
    fn signing_digest(issue_digest: &[u8; 32], header_64: &[u8; 64]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"COSIGNv2");
        hasher.update(issue_digest);
        hasher.update(header_64);
        hasher.finalize().into()
    }

    /// Creates and BIP-340 Schnorr-signs a 128-byte co-sign wire packet.
    pub fn sign_new(
        signing_key: &SigningKey,
        issue_digest: &[u8; 32],
        nullifier_prefix: [u8; 20],
        timestamp_utc: u32,
        geohash_7_str: &str,
        flags: u8,
    ) -> Result<Self, CivicTypeError> {
        if geohash_7_str.len() != 7 {
            return Err(CivicTypeError::InvalidGeohash(geohash_7_str.to_string()));
        }
        validate_geohash(geohash_7_str)?;

        let mut geohash_7 = [0_u8; 7];
        geohash_7.copy_from_slice(geohash_7_str.as_bytes());
        let xonly_pubkey: [u8; 32] = signing_key.verifying_key().to_bytes().into();
        let version_and_flags = (CIVIC_BINARY_WIRE_VERSION << 4) | (flags & 0x0F);

        let mut header = [0_u8; 64];
        header[0..32].copy_from_slice(&xonly_pubkey);
        header[32..52].copy_from_slice(&nullifier_prefix);
        header[52..56].copy_from_slice(&timestamp_utc.to_be_bytes());
        header[56..63].copy_from_slice(&geohash_7);
        header[63] = version_and_flags;

        let msg = Self::signing_digest(issue_digest, &header);
        let sig: Signature = signing_key.sign(&msg);

        Ok(Self {
            xonly_pubkey,
            nullifier_prefix,
            timestamp_utc,
            geohash_7,
            flags: flags & 0x0F,
            schnorr_sig: sig.to_bytes(),
        })
    }

    /// Encodes into an exact `[u8; 128]` wire array.
    pub fn to_wire_bytes(&self) -> [u8; COMPACT_COSIGN_WIRE_BYTES] {
        let mut buf = [0_u8; COMPACT_COSIGN_WIRE_BYTES];
        buf[0..32].copy_from_slice(&self.xonly_pubkey);
        buf[32..52].copy_from_slice(&self.nullifier_prefix);
        buf[52..56].copy_from_slice(&self.timestamp_utc.to_be_bytes());
        buf[56..63].copy_from_slice(&self.geohash_7);
        buf[63] = (CIVIC_BINARY_WIRE_VERSION << 4) | (self.flags & 0x0F);
        buf[64..128].copy_from_slice(&self.schnorr_sig);
        buf
    }

    /// Decodes from a 128-byte wire slice.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, CivicTypeError> {
        if bytes.len() != COMPACT_COSIGN_WIRE_BYTES {
            return Err(CivicTypeError::BinaryDecodeError(format!(
                "expected 128 bytes, got {}",
                bytes.len()
            )));
        }
        let ver = bytes[63] >> 4;
        if ver != CIVIC_BINARY_WIRE_VERSION {
            return Err(CivicTypeError::BinaryDecodeError(format!(
                "unsupported wire version {ver}"
            )));
        }
        let gh_str = core::str::from_utf8(&bytes[56..63])
            .map_err(|e| CivicTypeError::BinaryDecodeError(e.to_string()))?;
        validate_geohash(gh_str)?;

        let mut xonly_pubkey = [0_u8; 32];
        xonly_pubkey.copy_from_slice(&bytes[0..32]);
        let mut nullifier_prefix = [0_u8; 20];
        nullifier_prefix.copy_from_slice(&bytes[32..52]);
        let timestamp_utc = u32::from_be_bytes([bytes[52], bytes[53], bytes[54], bytes[55]]);
        let mut geohash_7 = [0_u8; 7];
        geohash_7.copy_from_slice(&bytes[56..63]);
        let mut schnorr_sig = [0_u8; 64];
        schnorr_sig.copy_from_slice(&bytes[64..128]);

        Ok(Self {
            xonly_pubkey,
            nullifier_prefix,
            timestamp_utc,
            geohash_7,
            flags: bytes[63] & 0x0F,
            schnorr_sig,
        })
    }

    /// Independently verifies the BIP-340 Schnorr signature against `issue_digest`.
    pub fn verify_signature(&self, issue_digest: &[u8; 32]) -> Result<(), CivicTypeError> {
        let vk = VerifyingKey::from_slice(&self.xonly_pubkey)
            .map_err(|e| CivicTypeError::CryptoVerificationFailed(e.to_string()))?;
        let sig = Signature::try_from(self.schnorr_sig.as_slice())
            .map_err(|e| CivicTypeError::CryptoVerificationFailed(e.to_string()))?;

        let wire = self.to_wire_bytes();
        let mut header = [0_u8; 64];
        header.copy_from_slice(&wire[0..64]);
        let msg = Self::signing_digest(issue_digest, &header);
        vk.verify(&msg, &sig)
            .map_err(|e| CivicTypeError::CryptoVerificationFailed(e.to_string()))
    }
}

/// Single step in a domain-separated SHA-256 Merkle inclusion proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub sibling_hash: [u8; 32],
    pub sibling_is_right: bool,
}

#[inline]
fn merkle_leaf_hash(raw_leaf_128: &[u8; COMPACT_COSIGN_WIRE_BYTES]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(raw_leaf_128);
    h.finalize().into()
}

#[inline]
fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Computes a domain-separated (`0x00` leaf, `0x01` internal node) SHA-256 Merkle root
/// over a batch of 128-byte co-sign wire packets. Empty slice yields `[0u8; 32]`.
pub fn compute_cosign_merkle_root(leaves: &[[u8; COMPACT_COSIGN_WIRE_BYTES]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0_u8; 32];
    }
    let mut layer: Vec<[u8; 32]> = leaves.iter().map(merkle_leaf_hash).collect();
    while layer.len() > 1 {
        if layer.len() % 2 == 1 {
            if let Some(&last) = layer.last() {
                layer.push(last);
            }
        }
        let mut next = Vec::with_capacity(layer.len() / 2);
        for pair in layer.as_chunks::<2>().0 {
            next.push(merkle_node_hash(&pair[0], &pair[1]));
        }
        layer = next;
    }
    layer[0]
}

/// Builds a Merkle inclusion proof for `target_index` within `leaves`.
pub fn build_merkle_inclusion_proof(
    leaves: &[[u8; COMPACT_COSIGN_WIRE_BYTES]],
    target_index: usize,
) -> Result<Vec<MerkleProofStep>, CivicTypeError> {
    if target_index >= leaves.len() {
        return Err(CivicTypeError::CryptoVerificationFailed(
            "target_index out of bounds".to_string(),
        ));
    }
    let mut layer: Vec<[u8; 32]> = leaves.iter().map(merkle_leaf_hash).collect();
    let mut idx = target_index;
    let mut proof = Vec::new();

    while layer.len() > 1 {
        if layer.len() % 2 == 1 {
            if let Some(&last) = layer.last() {
                layer.push(last);
            }
        }
        let sibling_is_right = idx.is_multiple_of(2);
        let sib_idx = if sibling_is_right { idx + 1 } else { idx - 1 };
        proof.push(MerkleProofStep {
            sibling_hash: layer[sib_idx],
            sibling_is_right,
        });

        let mut next = Vec::with_capacity(layer.len() / 2);
        for pair in layer.as_chunks::<2>().0 {
            next.push(merkle_node_hash(&pair[0], &pair[1]));
        }
        layer = next;
        idx /= 2;
    }
    Ok(proof)
}

/// Verifies a Merkle inclusion proof for a single 128-byte co-sign packet against `expected_root`.
pub fn verify_merkle_inclusion_proof(
    leaf_128: &[u8; COMPACT_COSIGN_WIRE_BYTES],
    proof: &[MerkleProofStep],
    expected_root: &[u8; 32],
) -> bool {
    let mut current = merkle_leaf_hash(leaf_128);
    for step in proof {
        current = if step.sibling_is_right {
            merkle_node_hash(&current, &step.sibling_hash)
        } else {
            merkle_node_hash(&step.sibling_hash, &current)
        };
    }
    &current == expected_root
}

/// Ultra-compact `<= 250-byte` binary ticket frame transmitted over WPC `IN865`
/// (`865-868 MHz`, `<= 10%` gateway duty cycle) SX1262 LoRa Village Mesh Nodes.
///
/// Header (`198 bytes` fixed) + UTF-8 summary (`0..=52 bytes`) = `198..=250 bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoRaVmnTicketFrame {
    pub timestamp_utc: u32,
    pub geohash_7: [u8; 7],
    /// Null-padded ASCII statutory rule code (e.g. `INFRA_SEWAGE_001`, `INFRA_POTHOLE_002`).
    pub rule_id_ascii: [u8; 24],
    pub media_sha256: [u8; 32],
    pub media_dhash: [u8; 8],
    pub nullifier_prefix: [u8; 24],
    pub reporter_xonly_pubkey: [u8; 32],
    pub summary_utf8: String,
    pub schnorr_sig: [u8; 64],
}

impl LoRaVmnTicketFrame {
    const FIXED_OVERHEAD: usize = 1 + 1 + 4 + 7 + 24 + 32 + 8 + 24 + 32 + 1 + 64; // 198 bytes
    pub const MAX_SUMMARY_BYTES: usize = LORA_VMN_MAX_FRAME_BYTES - Self::FIXED_OVERHEAD; // 52 bytes

    fn signing_digest(unsigned_prefix: &[u8], summary: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"LORAVMNv2");
        h.update(unsigned_prefix);
        h.update(summary);
        h.finalize().into()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        signing_key: &SigningKey,
        timestamp_utc: u32,
        geohash_7_str: &str,
        rule_id: &str,
        media_sha256: [u8; 32],
        media_dhash: [u8; 8],
        nullifier_prefix: [u8; 24],
        summary_utf8: String,
    ) -> Result<Self, CivicTypeError> {
        if geohash_7_str.len() != 7 {
            return Err(CivicTypeError::InvalidGeohash(geohash_7_str.to_string()));
        }
        validate_geohash(geohash_7_str)?;
        if summary_utf8.len() > Self::MAX_SUMMARY_BYTES {
            return Err(CivicTypeError::PayloadBudgetExceeded {
                actual: Self::FIXED_OVERHEAD + summary_utf8.len(),
                max: LORA_VMN_MAX_FRAME_BYTES,
            });
        }
        if rule_id.is_empty() || rule_id.len() > 24 || !rule_id.is_ascii() {
            return Err(CivicTypeError::BinaryDecodeError(
                "rule_id must be 1..=24 ASCII characters".to_string(),
            ));
        }

        let mut geohash_7 = [0_u8; 7];
        geohash_7.copy_from_slice(geohash_7_str.as_bytes());
        let mut rule_id_ascii = [0_u8; 24];
        rule_id_ascii[..rule_id.len()].copy_from_slice(rule_id.as_bytes());
        let reporter_xonly_pubkey: [u8; 32] = signing_key.verifying_key().to_bytes().into();

        let mut frame = Self {
            timestamp_utc,
            geohash_7,
            rule_id_ascii,
            media_sha256,
            media_dhash,
            nullifier_prefix,
            reporter_xonly_pubkey,
            summary_utf8,
            schnorr_sig: [0_u8; 64],
        };

        let prefix = frame.encode_unsigned_header();
        let digest = Self::signing_digest(&prefix, frame.summary_utf8.as_bytes());
        let sig: Signature = signing_key.sign(&digest);
        frame.schnorr_sig = sig.to_bytes();
        Ok(frame)
    }

    fn encode_unsigned_header(&self) -> [u8; 134] {
        let mut hdr = [0_u8; 134];
        hdr[0] = LORA_MAGIC_BYTE;
        hdr[1] = CIVIC_BINARY_WIRE_VERSION;
        hdr[2..6].copy_from_slice(&self.timestamp_utc.to_be_bytes());
        hdr[6..13].copy_from_slice(&self.geohash_7);
        hdr[13..37].copy_from_slice(&self.rule_id_ascii);
        hdr[37..69].copy_from_slice(&self.media_sha256);
        hdr[69..77].copy_from_slice(&self.media_dhash);
        hdr[77..101].copy_from_slice(&self.nullifier_prefix);
        hdr[101..133].copy_from_slice(&self.reporter_xonly_pubkey);
        hdr[133] = self.summary_utf8.len() as u8;
        hdr
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CivicTypeError> {
        if self.summary_utf8.len() > Self::MAX_SUMMARY_BYTES {
            return Err(CivicTypeError::PayloadBudgetExceeded {
                actual: Self::FIXED_OVERHEAD + self.summary_utf8.len(),
                max: LORA_VMN_MAX_FRAME_BYTES,
            });
        }
        let mut out = Vec::with_capacity(Self::FIXED_OVERHEAD + self.summary_utf8.len());
        out.extend_from_slice(&self.encode_unsigned_header());
        out.extend_from_slice(&self.schnorr_sig);
        out.extend_from_slice(self.summary_utf8.as_bytes());
        Ok(out)
    }

    pub fn from_bytes_verified(raw: &[u8]) -> Result<Self, CivicTypeError> {
        if raw.len() < Self::FIXED_OVERHEAD {
            return Err(CivicTypeError::BinaryDecodeError(
                "LoRa frame shorter than 198-byte header".to_string(),
            ));
        }
        if raw.len() > LORA_VMN_MAX_FRAME_BYTES {
            return Err(CivicTypeError::PayloadBudgetExceeded {
                actual: raw.len(),
                max: LORA_VMN_MAX_FRAME_BYTES,
            });
        }
        if raw[0] != LORA_MAGIC_BYTE || raw[1] != CIVIC_BINARY_WIRE_VERSION {
            return Err(CivicTypeError::BinaryDecodeError(
                "invalid LoRa frame magic or protocol version".to_string(),
            ));
        }
        let summary_len = raw[133] as usize;
        if Self::FIXED_OVERHEAD + summary_len != raw.len() {
            return Err(CivicTypeError::BinaryDecodeError(
                "LoRa summary length mismatch".to_string(),
            ));
        }
        let gh_str = core::str::from_utf8(&raw[6..13])
            .map_err(|e| CivicTypeError::BinaryDecodeError(e.to_string()))?;
        validate_geohash(gh_str)?;

        let summary_utf8 = core::str::from_utf8(&raw[198..198 + summary_len])
            .map_err(|e| CivicTypeError::BinaryDecodeError(e.to_string()))?
            .to_string();

        let timestamp_utc = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
        let mut geohash_7 = [0_u8; 7];
        geohash_7.copy_from_slice(&raw[6..13]);
        let mut rule_id_ascii = [0_u8; 24];
        rule_id_ascii.copy_from_slice(&raw[13..37]);
        let mut media_sha256 = [0_u8; 32];
        media_sha256.copy_from_slice(&raw[37..69]);
        let mut media_dhash = [0_u8; 8];
        media_dhash.copy_from_slice(&raw[69..77]);
        let mut nullifier_prefix = [0_u8; 24];
        nullifier_prefix.copy_from_slice(&raw[77..101]);
        let mut reporter_xonly_pubkey = [0_u8; 32];
        reporter_xonly_pubkey.copy_from_slice(&raw[101..133]);
        let mut schnorr_sig = [0_u8; 64];
        schnorr_sig.copy_from_slice(&raw[134..198]);

        let vk = VerifyingKey::from_slice(&reporter_xonly_pubkey)
            .map_err(|e| CivicTypeError::CryptoVerificationFailed(e.to_string()))?;
        let sig = Signature::try_from(schnorr_sig.as_slice())
            .map_err(|e| CivicTypeError::CryptoVerificationFailed(e.to_string()))?;
        let digest = Self::signing_digest(&raw[0..134], summary_utf8.as_bytes());
        vk.verify(&digest, &sig)
            .map_err(|e| CivicTypeError::CryptoVerificationFailed(e.to_string()))?;

        Ok(Self {
            timestamp_utc,
            geohash_7,
            rule_id_ascii,
            media_sha256,
            media_dhash,
            nullifier_prefix,
            reporter_xonly_pubkey,
            summary_utf8,
            schnorr_sig,
        })
    }

    pub fn rule_id_str(&self) -> &str {
        let end = self
            .rule_id_ascii
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.rule_id_ascii.len());
        core::str::from_utf8(&self.rule_id_ascii[..end]).unwrap_or("")
    }
}
