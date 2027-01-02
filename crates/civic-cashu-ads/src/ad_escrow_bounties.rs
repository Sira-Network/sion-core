use crate::errors::CashuAdsError;
use crate::nip60_wallet::Nip61NutzapEvent;
use crate::nut10_p2pk::{
    sign_nut11_p2pk_proof, verify_nut11_p2pk_proof, CashuProof, Nut10SecretData, Nut11SigFlag,
};
use civic_types::ads_cvm::{CivicAdCampaign, CurrencyUnit};
use civic_types::kinds::CivicEventKind;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// Three `NIP-61` (`kind: 9321`) P2PK Nutzap events emitted when a WoT-verified citizen
/// views a local merchant's `kind: 30405` civic ad:
/// 1. `viewer_nutzap` (default `40%` to verified citizen reader)
/// 2. `swarm_node_nutzap` (default `40%` to local smartphone cache/relay operator)
/// 3. `ward_bounty_nutzap` (default `20%` to neighborhood `NIP-75` `kind: 9041` street-repair Zap Goal)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpressionNutzapBundle {
    pub viewer_nutzap: Nip61NutzapEvent,
    pub swarm_node_nutzap: Nip61NutzapEvent,
    pub ward_bounty_nutzap: Nip61NutzapEvent,
}

/// Non-custodial `kind: 30405` Local Merchant Ad Campaign Escrow Pool.
///
/// Holds merchant-funded budget units with `NUT-10`/`NUT-11` P2PK `locktime` + `refund` protection
/// so any unspent ad impressions after `campaign.expires_at_utc` can be reclaimed directly by
/// the merchant's refund key without platform custody!
#[derive(Debug, Clone)]
pub struct AdEscrowPool {
    pub campaign: CivicAdCampaign,
    pub merchant_refund_p2pk_hex: String,
    pub ward_treasury_p2pk_hex: String,
    pub ward_treasury_nostr_pubkey_hex: String,
    remaining_escrow_units: u64,
    claimed_viewer_day_nullifiers: HashSet<[u8; 32]>,
    next_token_nonce: u64,
}

impl AdEscrowPool {
    pub fn new(
        campaign: CivicAdCampaign,
        initial_escrow_units: u64,
        merchant_refund_p2pk_hex: String,
        ward_treasury_p2pk_hex: String,
        ward_treasury_nostr_pubkey_hex: String,
    ) -> Result<Self, CashuAdsError> {
        campaign.validate()?;
        if initial_escrow_units < campaign.payout_per_verified_view {
            return Err(CashuAdsError::AdEscrowRejected(
                "initial escrow must cover at least 1 verified impression".to_string(),
            ));
        }
        Ok(Self {
            campaign,
            merchant_refund_p2pk_hex,
            ward_treasury_p2pk_hex,
            ward_treasury_nostr_pubkey_hex,
            remaining_escrow_units: initial_escrow_units,
            claimed_viewer_day_nullifiers: HashSet::new(),
            next_token_nonce: 1,
        })
    }

    #[inline]
    pub fn remaining_escrow_units(&self) -> u64 {
        self.remaining_escrow_units
    }

    /// Validates that the local citizen reader meets the campaign's geohash, topic, expiry,
    /// and `NIP-85` Relatr Web-of-Trust score (`reader_wot_score >= min_viewer_wot_score`),
    /// prevents same-day replay, and mints three P2PK-locked `NIP-61` Nutzap bundles.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_3way_impression_nutzaps(
        &mut self,
        keyset_id: &str,
        reader_nostr_pubkey_hex: &str,
        reader_p2pk_sec1_hex: &str,
        reader_geohash_7: &str,
        reader_topics: &[String],
        reader_wot_score: u8,
        swarm_node_nostr_pubkey_hex: &str,
        swarm_node_p2pk_sec1_hex: &str,
        now_utc: i64,
    ) -> Result<ImpressionNutzapBundle, CashuAdsError> {
        if !self.campaign.matches_local_reader(
            reader_geohash_7,
            reader_topics,
            reader_wot_score,
            now_utc,
        ) {
            return Err(CashuAdsError::AdEscrowRejected(
                "reader does not match geohash, topic, expiry, or NIP-85 WoT floor".to_string(),
            ));
        }
        if self.remaining_escrow_units < self.campaign.payout_per_verified_view {
            return Err(CashuAdsError::AdEscrowRejected(
                "campaign escrow budget depleted".to_string(),
            ));
        }

        let day_idx = now_utc.div_euclid(86_400);
        let mut h = Sha256::new();
        h.update(b"CIVICv2-AD-ESCROW-CLAIM|");
        h.update(self.campaign.campaign_id.as_bytes());
        h.update(reader_nostr_pubkey_hex.to_ascii_lowercase().as_bytes());
        h.update(day_idx.to_be_bytes());
        let claim_nullifier: [u8; 32] = h.finalize().into();

        if !self.claimed_viewer_day_nullifiers.insert(claim_nullifier) {
            return Err(CashuAdsError::DuplicateSpendOrImpression(hex::encode(
                claim_nullifier,
            )));
        }

        self.remaining_escrow_units -= self.campaign.payout_per_verified_view;
        let (viewer_amt, swarm_amt, bounty_amt) = self
            .campaign
            .split
            .allocate_amount(self.campaign.payout_per_verified_view);

        let viewer_proof = self.make_p2pk_proof(keyset_id, viewer_amt, reader_p2pk_sec1_hex)?;
        let swarm_proof =
            self.make_p2pk_proof(keyset_id, swarm_amt, swarm_node_p2pk_sec1_hex)?;
        let bounty_proof =
            self.make_p2pk_proof(keyset_id, bounty_amt, &self.ward_treasury_p2pk_hex.clone())?;

        let viewer_nutzap = Nip61NutzapEvent {
            nutzap_event_id_hex: self.derive_event_id("viewer", now_utc),
            mint_url: self.campaign.cashu_mint_url.clone(),
            unit: self.campaign.currency_unit,
            recipient_nostr_pubkey_hex: reader_nostr_pubkey_hex.to_string(),
            target_event_id_hex: None,
            comment: format!("Civic Ad Reward: {}", self.campaign.headline),
            proofs: vec![viewer_proof],
        };

        let swarm_node_nutzap = Nip61NutzapEvent {
            nutzap_event_id_hex: self.derive_event_id("swarm", now_utc),
            mint_url: self.campaign.cashu_mint_url.clone(),
            unit: self.campaign.currency_unit,
            recipient_nostr_pubkey_hex: swarm_node_nostr_pubkey_hex.to_string(),
            target_event_id_hex: None,
            comment: format!("Mobile Swarm Node Ad Yield: {}", self.campaign.campaign_id),
            proofs: vec![swarm_proof],
        };

        let ward_bounty_nutzap = Nip61NutzapEvent {
            nutzap_event_id_hex: self.derive_event_id("bounty", now_utc),
            mint_url: self.campaign.cashu_mint_url.clone(),
            unit: self.campaign.currency_unit,
            recipient_nostr_pubkey_hex: self.ward_treasury_nostr_pubkey_hex.clone(),
            target_event_id_hex: self.campaign.ward_zap_goal_id_hex.clone(),
            comment: format!("20% Ward Street-Repair Contribution: {}", self.campaign.campaign_id),
            proofs: vec![bounty_proof],
        };

        Ok(ImpressionNutzapBundle {
            viewer_nutzap,
            swarm_node_nutzap,
            ward_bounty_nutzap,
        })
    }

    /// Allows the merchant to reclaim any unspent escrow balance once `now_utc >= expires_at_utc`
    /// by signing the `NUT-11` `refund` pathway after `locktime`.
    pub fn claim_expired_merchant_refund(
        &mut self,
        keyset_id: &str,
        merchant_refund_secret_32: &[u8; 32],
        now_utc: i64,
    ) -> Result<CashuProof, CashuAdsError> {
        if now_utc < self.campaign.expires_at_utc {
            return Err(CashuAdsError::RefundTimelockActive {
                locktime_utc: self.campaign.expires_at_utc,
                now_utc,
            });
        }
        if self.remaining_escrow_units == 0 {
            return Err(CashuAdsError::AdEscrowRejected(
                "zero unspent escrow remaining to refund".to_string(),
            ));
        }

        let refund_amount = self.remaining_escrow_units;
        self.remaining_escrow_units = 0;

        let mut proof = self.make_p2pk_proof(
            keyset_id,
            refund_amount,
            &self.ward_treasury_p2pk_hex.clone(),
        )?;
        sign_nut11_p2pk_proof(&mut proof, merchant_refund_secret_32)?;
        verify_nut11_p2pk_proof(&proof, now_utc)?;
        Ok(proof)
    }

    fn make_p2pk_proof(
        &mut self,
        keyset_id: &str,
        amount: u64,
        recipient_p2pk_sec1_hex: &str,
    ) -> Result<CashuProof, CashuAdsError> {
        let nonce_num = self.next_token_nonce;
        self.next_token_nonce += 1;
        let nonce_hex = hex::encode(Sha256::digest(
            format!("{}:{nonce_num}", self.campaign.campaign_id).as_bytes(),
        ));

        let secret_data = Nut10SecretData::new_p2pk(
            nonce_hex,
            recipient_p2pk_sec1_hex.to_string(),
            Nut11SigFlag::SigInputs,
            Some(self.campaign.expires_at_utc),
            Some(self.merchant_refund_p2pk_hex.clone()),
        )?;
        let secret = secret_data.to_unescaped_secret_string()?;

        // Deterministic placeholder compressed curve point (`02` || x-only ofward_treasury_p2pk) for test/mint representation
        let c_point_sec1_hex = recipient_p2pk_sec1_hex.to_ascii_lowercase();
        Ok(CashuProof {
            id: keyset_id.to_string(),
            amount,
            secret,
            c_point_sec1_hex,
            witness: None,
        })
    }

    fn derive_event_id(&mut self, leg: &str, now_utc: i64) -> String {
        let n = self.next_token_nonce;
        self.next_token_nonce += 1;
        let mut h = Sha256::new();
        h.update(self.campaign.campaign_id.as_bytes());
        h.update(leg.as_bytes());
        h.update(now_utc.to_be_bytes());
        h.update(n.to_be_bytes());
        hex::encode(h.finalize())
    }
}

/// `NIP-75` (`kind: 9041`) Neighborhood Street-Repair Zap Goal tracker funded by the 20%
/// civic ad revenue share and direct resident Nutzaps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WardZapGoalPool {
    pub goal_event_id_hex: String,
    pub linked_issue_id: String,
    pub ward_id: String,
    pub summary: String,
    pub target_amount: u64,
    pub funded_amount: u64,
    pub unit: CurrencyUnit,
    pub relays: Vec<String>,
    pub contributor_nutzap_ids: Vec<String>,
}

impl WardZapGoalPool {
    pub const KIND: CivicEventKind = CivicEventKind::ZapGoal;

    pub fn new(
        goal_event_id_hex: String,
        linked_issue_id: String,
        ward_id: String,
        summary: String,
        target_amount: u64,
        unit: CurrencyUnit,
        relays: Vec<String>,
    ) -> Self {
        Self {
            goal_event_id_hex,
            linked_issue_id,
            ward_id,
            summary,
            target_amount,
            funded_amount: 0,
            unit,
            relays,
            contributor_nutzap_ids: Vec::new(),
        }
    }

    pub fn apply_bounty_nutzap(&mut self, nutzap: &Nip61NutzapEvent) -> Result<bool, CashuAdsError> {
        if nutzap.unit != self.unit {
            return Err(CashuAdsError::InvalidNutzap(
                "Nutzap currency unit does not match Zap Goal unit".to_string(),
            ));
        }
        if nutzap.proofs.is_empty() {
            return Err(CashuAdsError::InvalidNutzap(
                "bounty Nutzap contains zero proofs".to_string(),
            ));
        }
        for p in &nutzap.proofs {
            if p.witness.is_some() {
                verify_nut11_p2pk_proof(p, 0)?;
            }
        }
        if self
            .contributor_nutzap_ids
            .contains(&nutzap.nutzap_event_id_hex)
        {
            return Err(CashuAdsError::DuplicateSpendOrImpression(
                nutzap.nutzap_event_id_hex.clone(),
            ));
        }
        self.funded_amount = self.funded_amount.saturating_add(nutzap.total_amount());
        self.contributor_nutzap_ids
            .push(nutzap.nutzap_event_id_hex.clone());
        Ok(self.is_target_reached())
    }

    #[inline]
    pub fn is_target_reached(&self) -> bool {
        self.funded_amount >= self.target_amount
    }

    pub fn to_nostr_tags(&self) -> Vec<Vec<String>> {
        let mut relays_tag = vec!["relays".to_string()];
        relays_tag.extend(self.relays.iter().cloned());
        vec![
            relays_tag,
            vec!["amount".to_string(), self.target_amount.to_string()],
            vec!["issue".to_string(), self.linked_issue_id.clone()],
            vec!["ward".to_string(), self.ward_id.clone()],
        ]
    }
}
