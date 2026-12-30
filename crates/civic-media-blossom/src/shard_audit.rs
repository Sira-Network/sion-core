//! Challenge-response shard liveness audits for Sira Vault 1 DR storage (`SION#44`, Audit #2b).
//!
//! Prevents silent backup decay: the coordinator sends a fresh 32-byte random nonce per audit
//! round, and storage nodes must prove possession of the raw shard bytes by returning
//! `SHA256(nonce || shard_bytes)` (constant-time verified).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Health state of an erasure-coded Vault 1 snapshot (e.g. `K=20, N=35`, repair threshold `28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultHealthStatus {
    /// Healthy shard count is at or above `repair_threshold`.
    Healthy,
    /// Healthy shard count fell below `repair_threshold` but is still `>= min_recoverable`.
    NeedsRepair,
    /// Healthy shard count fell below `min_recoverable` (reconstruction at risk/impossible).
    Critical,
}

/// Challenge sent to a node claiming to hold one encrypted Vault 1 shard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardAuditChallenge {
    pub shard_sha256: [u8; 32],
    pub nonce: [u8; 32],
}

/// Compute `SHA256(nonce || shard_bytes)` for a challenge-response possession proof.
pub fn compute_shard_audit_proof(shard_bytes: &[u8], nonce: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(nonce);
    hasher.update(shard_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Constant-time verification of a node's returned shard possession proof.
pub fn verify_shard_audit_proof(
    shard_bytes: &[u8],
    nonce: &[u8; 32],
    claimed_proof: &[u8; 32],
) -> bool {
    let expected = compute_shard_audit_proof(shard_bytes, nonce);
    bool::from(expected.ct_eq(claimed_proof))
}

/// Classify Vault 1 health based on audited healthy shard count.
pub const fn evaluate_vault_health(
    healthy: usize,
    repair_threshold: usize,
    min_recoverable: usize,
) -> VaultHealthStatus {
    if healthy < min_recoverable {
        VaultHealthStatus::Critical
    } else if healthy < repair_threshold {
        VaultHealthStatus::NeedsRepair
    } else {
        VaultHealthStatus::Healthy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_proof_valid_and_tamper_fails() {
        let shard = b"encrypted-vault1-reed-solomon-shard-data";
        let nonce = [0x42u8; 32];
        let proof = compute_shard_audit_proof(shard, &nonce);

        assert!(verify_shard_audit_proof(shard, &nonce, &proof));

        let mut tampered_shard = shard.to_vec();
        tampered_shard[0] ^= 0x01;
        assert!(!verify_shard_audit_proof(&tampered_shard, &nonce, &proof));

        let wrong_nonce = [0x43u8; 32];
        assert!(!verify_shard_audit_proof(shard, &wrong_nonce, &proof));
    }

    #[test]
    fn vault_health_thresholds_match_rs_20_of_35() {
        assert_eq!(evaluate_vault_health(35, 28, 20), VaultHealthStatus::Healthy);
        assert_eq!(evaluate_vault_health(28, 28, 20), VaultHealthStatus::Healthy);
        assert_eq!(evaluate_vault_health(27, 28, 20), VaultHealthStatus::NeedsRepair);
        assert_eq!(evaluate_vault_health(20, 28, 20), VaultHealthStatus::NeedsRepair);
        assert_eq!(evaluate_vault_health(19, 28, 20), VaultHealthStatus::Critical);
    }
}
