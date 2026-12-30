use crate::errors::GovernorError;
use civic_types::ads_cvm::{cep8_invocation_hash, CivicAdCampaign, CurrencyUnit};
use civic_types::manifest::NodeRole;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Incoming `NIP-61` (`kind: 9321`) P2PK-locked Cashu Nutzap payment proof attached to a
/// ContextVM `CEP-8` RPC request (`civic.feed.bundle`, `civic.ai.summarize`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NutzapPaymentProof {
    pub nutzap_event_id_hex: String,
    pub cashu_mint_url: String,
    pub locked_p2pk_pubkey_hex: String,
    /// SHA-256 digest of the blinded Cashu token `secret` preventing local token replay.
    pub proof_secret_sha256_hex: String,
    pub amount: u64,
    pub unit: CurrencyUnit,
}

/// Idempotent execution result for a ContextVM `CEP-8` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cep8ExecutionOutcome {
    /// First time seeing this canonical `CEP-8` invocation hash: payment verified & response cached.
    ExecutedFresh {
        invocation_hash_hex: String,
        credited_amount: u64,
        response_json: Value,
    },
    /// Identical `(tool, caller, nonce, JCS(params))` retried after a WebRTC/network drop:
    /// returns cached result with ZERO additional Nutzap charge!
    ReplayedCached {
        invocation_hash_hex: String,
        cached_response_json: Value,
    },
}

/// 3-way local ad payout breakdown produced when a WoT-verified citizen views a `kind: 30405` ad.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdImpressionSettlement {
    pub campaign_id: String,
    pub viewer_amount: u64,
    pub swarm_node_amount: u64,
    pub ward_bounty_amount: u64,
    pub unit: CurrencyUnit,
}

/// Idempotent `CEP-8` RPC receipt cache and `NIP-61` Cashu Nutzap micro-yield ledger
/// running inside each citizen's mobile node.
#[derive(Debug, Clone)]
pub struct Cep8SettlementLedger {
    expected_mint_url: String,
    expected_p2pk_pubkey_hex: String,
    cached_invocations: HashMap<[u8; 32], Value>,
    spent_proof_secrets: HashSet<String>,
    earnings_by_role_slug: BTreeMap<String, u64>,
    total_earned_units: u64,
}

impl Cep8SettlementLedger {
    pub fn new(expected_mint_url: String, expected_p2pk_pubkey_hex: String) -> Self {
        Self {
            expected_mint_url,
            expected_p2pk_pubkey_hex: expected_p2pk_pubkey_hex.to_ascii_lowercase(),
            cached_invocations: HashMap::new(),
            spent_proof_secrets: HashSet::new(),
            earnings_by_role_slug: BTreeMap::new(),
            total_earned_units: 0,
        }
    }

    #[inline]
    pub fn total_earned_units(&self) -> u64 {
        self.total_earned_units
    }

    pub fn earnings_for_role(&self, role: NodeRole) -> u64 {
        role.to_slug_list()
            .first()
            .and_then(|slug| self.earnings_by_role_slug.get(*slug).copied())
            .unwrap_or(0)
    }

    /// Processes a `CEP-8` paid ContextVM tool call idempotently:
    /// 1. Computes `cep8_invocation_hash` using RFC 8785 JCS canonicalization.
    /// 2. If already executed, immediately returns `ReplayedCached` without consuming a new Nutzap.
    /// 3. Otherwise validates `payment` (`mint_url`, `P2PK` lock key, minimum price, unspent secret),
    ///    executes `worker_fn`, caches the output, and credits the mobile operator's yield ledger.
    #[allow(clippy::too_many_arguments)]
    pub fn settle_or_replay_cep8_call<F>(
        &mut self,
        role: NodeRole,
        tool_name: &str,
        caller_pubkey_hex: &str,
        nonce: &str,
        params: &Value,
        required_price: u64,
        payment: Option<&NutzapPaymentProof>,
        worker_fn: F,
    ) -> Result<Cep8ExecutionOutcome, GovernorError>
    where
        F: FnOnce(&Value) -> Value,
    {
        let inv_hash = cep8_invocation_hash(tool_name, caller_pubkey_hex, nonce, params)?;
        let inv_hex = hex::encode(inv_hash);

        if let Some(cached) = self.cached_invocations.get(&inv_hash) {
            return Ok(Cep8ExecutionOutcome::ReplayedCached {
                invocation_hash_hex: inv_hex,
                cached_response_json: cached.clone(),
            });
        }

        let mut credited_amount = 0_u64;
        if required_price > 0 {
            let proof = payment.ok_or(GovernorError::InsufficientNutzapPayment {
                required: required_price,
                offered: 0,
            })?;
            self.verify_and_consume_nutzap(proof, required_price)?;
            credited_amount = proof.amount;
        }

        let response_json = worker_fn(params);
        self.cached_invocations
            .insert(inv_hash, response_json.clone());

        if credited_amount > 0 {
            self.credit_role(role, credited_amount);
        }

        Ok(Cep8ExecutionOutcome::ExecutedFresh {
            invocation_hash_hex: inv_hex,
            credited_amount,
            response_json,
        })
    }

    /// Settles a verified local `kind: 30405` ad impression into its deterministic 3-way
    /// (`viewer`, `swarm_node`, `ward_bounty` `NIP-75` street repair pool) Cashu split,
    /// crediting `swarm_node_amount` to this phone's `WARD_CACHE` yield balance.
    pub fn settle_local_ad_impression(
        &mut self,
        campaign: &CivicAdCampaign,
        viewer_pubkey_hex: &str,
        impression_day_utc: i64,
    ) -> Result<AdImpressionSettlement, GovernorError> {
        campaign.validate()?;

        // Deterministic per-(campaign, viewer, UTC-day) nullifier preventing ad-farm drain
        let day_bucket = impression_day_utc.div_euclid(86_400);
        let mut h = Sha256::new();
        h.update(b"CIVICv2-AD-VIEW-DEDUP|");
        h.update(campaign.campaign_id.as_bytes());
        h.update(b"|");
        h.update(viewer_pubkey_hex.to_ascii_lowercase().as_bytes());
        h.update(day_bucket.to_be_bytes());
        let view_secret_hex = hex::encode(h.finalize());

        if !self.spent_proof_secrets.insert(view_secret_hex.clone()) {
            return Err(GovernorError::DuplicateCashuProofSpent(view_secret_hex));
        }

        let (viewer_amount, swarm_node_amount, ward_bounty_amount) = campaign
            .split
            .allocate_amount(campaign.payout_per_verified_view);
        self.credit_role(NodeRole::WARD_CACHE, swarm_node_amount);

        Ok(AdImpressionSettlement {
            campaign_id: campaign.campaign_id.clone(),
            viewer_amount,
            swarm_node_amount,
            ward_bounty_amount,
            unit: campaign.currency_unit,
        })
    }

    fn verify_and_consume_nutzap(
        &mut self,
        proof: &NutzapPaymentProof,
        required_price: u64,
    ) -> Result<(), GovernorError> {
        if proof.cashu_mint_url != self.expected_mint_url {
            return Err(GovernorError::UntrustedCashuMint {
                expected: self.expected_mint_url.clone(),
                actual: proof.cashu_mint_url.clone(),
            });
        }
        if !proof
            .locked_p2pk_pubkey_hex
            .eq_ignore_ascii_case(&self.expected_p2pk_pubkey_hex)
        {
            return Err(GovernorError::P2pkLockMismatch {
                expected: self.expected_p2pk_pubkey_hex.clone(),
                actual: proof.locked_p2pk_pubkey_hex.clone(),
            });
        }
        if proof.amount < required_price {
            return Err(GovernorError::InsufficientNutzapPayment {
                required: required_price,
                offered: proof.amount,
            });
        }
        let norm_secret = proof.proof_secret_sha256_hex.to_ascii_lowercase();
        if !self.spent_proof_secrets.insert(norm_secret.clone()) {
            return Err(GovernorError::DuplicateCashuProofSpent(norm_secret));
        }
        Ok(())
    }

    fn credit_role(&mut self, role: NodeRole, amount: u64) {
        let slug = role.to_slug_list().first().copied().unwrap_or("cache");
        let entry = self
            .earnings_by_role_slug
            .entry(slug.to_string())
            .or_insert(0);
        *entry = entry.saturating_add(amount);
        self.total_earned_units = self.total_earned_units.saturating_add(amount);
    }
}
