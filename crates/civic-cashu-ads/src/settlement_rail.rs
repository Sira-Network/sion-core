//! `PayoutSettlementRail` & `JurisdictionRailGate` (`UC-39`, `SION-SPEC-01 §2.2`).
//!
//! Enforces strict India-INR separation:
//! - Indian residents (`SettlementRegion::India`) MUST settle strictly via `PayuInrRail`
//!   (integer-paise ledger + PayU Payouts v2). Cashu/Lightning/VDA payouts and `cashu_mint_url`
//!   ad campaigns targeting India are hard-blocked at construction and dispatch.
//! - Non-India jurisdictions (`SettlementRegion::NonIndia`) may use `CashuHttpMintRail`
//!   (NUT-01/04/05/06 HTTP protocol builder/parser; fails closed `Unconfigured` without `CASHU_MINT_URL`).

use crate::errors::CashuAdsError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettlementRegion {
    India,
    NonIndia,
}

impl SettlementRegion {
    pub fn from_country_code(code: &str) -> Self {
        let up = code.trim().to_ascii_uppercase();
        if matches!(up.as_str(), "IN" | "IND" | "INDIA" | "356") || up.starts_with("IN-") {
            Self::India
        } else {
            Self::NonIndia
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutInstruction {
    pub epoch_id: String,
    pub internal_vendor_uuid: String,
    pub region: SettlementRegion,
    pub gross_minor_units: i64,
    pub currency: String,
    #[serde(default)]
    pub cashu_mint_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutReceipt {
    pub rail_name: &'static str,
    pub merchant_ref_id: String,
    pub gross_minor_units: i64,
    pub platform_commission_minor: i64,
    pub creator_share_minor: i64,
    pub delivery_node_share_minor: i64,
    pub ward_fund_share_minor: i64,
    pub currency: String,
    pub external_payload_json: String,
}

/// Compile/runtime gate preventing Cashu/VDA rails from operating in India.
#[derive(Debug, Default)]
pub struct JurisdictionRailGate;

impl JurisdictionRailGate {
    pub fn check_campaign_mint(
        region: SettlementRegion,
        cashu_mint_url: Option<&str>,
    ) -> Result<(), CashuAdsError> {
        if region == SettlementRegion::India
            && cashu_mint_url.is_some_and(|u| !u.trim().is_empty())
        {
            return Err(CashuAdsError::JurisdictionRailBlocked(
                "INDIA_INR_ONLY: cashu_mint_url forbidden for Indian campaigns".to_string(),
            ));
        }
        Ok(())
    }

    pub fn check_rail_allowed(
        region: SettlementRegion,
        rail: &dyn PayoutSettlementRail,
    ) -> Result<(), CashuAdsError> {
        if region == SettlementRegion::India && !rail.is_inr_compliant() {
            return Err(CashuAdsError::JurisdictionRailBlocked(
                "INDIA_INR_ONLY: Cashu/VDA payout rail disabled for Indian residents".to_string(),
            ));
        }
        Ok(())
    }
}

pub trait PayoutSettlementRail: std::fmt::Debug + Send + Sync {
    fn rail_name(&self) -> &'static str;
    fn is_inr_compliant(&self) -> bool;
    fn prepare_payout(&self, req: &PayoutInstruction) -> Result<PayoutReceipt, CashuAdsError>;
}

/// Deterministic integer-paise (`u128` intermediate) 4-way split (`2500 / 5500 / 1500 / 500 bps`).
/// Remainder goes deterministically to creator share.
pub fn split_four_way_bps(gross_minor: i64) -> (i64, i64, i64, i64) {
    let g = u128::from(gross_minor.max(0) as u64);
    let platform = (g * 2500) / 10_000;
    let node = (g * 1500) / 10_000;
    let ward = (g * 500) / 10_000;
    let creator = g.saturating_sub(platform + node + ward);
    (platform as i64, creator as i64, node as i64, ward as i64)
}

#[derive(Debug, Clone, Default)]
pub struct PayuInrRail;

impl PayoutSettlementRail for PayuInrRail {
    fn rail_name(&self) -> &'static str {
        "payu_inr"
    }

    fn is_inr_compliant(&self) -> bool {
        true
    }

    fn prepare_payout(&self, req: &PayoutInstruction) -> Result<PayoutReceipt, CashuAdsError> {
        JurisdictionRailGate::check_campaign_mint(req.region, req.cashu_mint_url.as_deref())?;
        if req.region != SettlementRegion::India || !req.currency.eq_ignore_ascii_case("INR") {
            return Err(CashuAdsError::JurisdictionRailBlocked(
                "PayuInrRail accepts India INR instructions only".to_string(),
            ));
        }
        if req.gross_minor_units <= 0 {
            return Err(CashuAdsError::AdEscrowRejected(
                "payout amount must be positive paise".to_string(),
            ));
        }
        let ref_src = format!("{}|{}", req.epoch_id.trim(), req.internal_vendor_uuid.trim());
        let v_low = req.internal_vendor_uuid.trim().to_ascii_lowercase();
        let is_hex64 = v_low.len() == 64 && v_low.bytes().all(|b| b.is_ascii_hexdigit());
        if req.epoch_id.trim().is_empty()
            || v_low.is_empty()
            || v_low.contains("npub1")
            || v_low.contains("nsec1")
            || is_hex64
        {
            return Err(CashuAdsError::AdEscrowRejected(
                "merchantRefId must use opaque internal vendor UUID (never npub/nsec/pubkey)".to_string(),
            ));
        }
        let ref_hash = hex::encode(Sha256::digest(ref_src.as_bytes()));
        let merchant_ref_id = format!("sion_pay_{}", &ref_hash[..24]);
        let (platform, creator, node, ward) = split_four_way_bps(req.gross_minor_units);
        let payload = serde_json::json!({
            "merchantRefId": merchant_ref_id,
            "purpose": "vendor_ad_delivery",
            "currency": "INR",
            "amountPaise": creator,
        })
        .to_string();
        Ok(PayoutReceipt {
            rail_name: self.rail_name(),
            merchant_ref_id,
            gross_minor_units: req.gross_minor_units,
            platform_commission_minor: platform,
            creator_share_minor: creator,
            delivery_node_share_minor: node,
            ward_fund_share_minor: ward,
            currency: "INR".to_string(),
            external_payload_json: payload,
        })
    }
}

/// Real non-India Cashu HTTP mint protocol adapter (`NUT-01 / NUT-04 / NUT-05 / NUT-06`).
#[derive(Debug, Clone, Default)]
pub struct CashuHttpMintRail {
    pub mint_url: Option<String>,
}

impl CashuHttpMintRail {
    pub fn from_env() -> Self {
        let mint_url = std::env::var("CASHU_MINT_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| s.starts_with("https://"));
        Self { mint_url }
    }

    pub fn nut06_info_url(&self) -> Result<String, CashuAdsError> {
        let base = self.mint_url.as_deref().ok_or_else(|| {
            CashuAdsError::Unconfigured("CASHU_MINT_URL not configured (https required)".to_string())
        })?;
        Ok(format!("{base}/v1/info"))
    }

    pub fn nut01_keys_url(&self) -> Result<String, CashuAdsError> {
        let base = self.mint_url.as_deref().ok_or_else(|| {
            CashuAdsError::Unconfigured("CASHU_MINT_URL not configured (https required)".to_string())
        })?;
        Ok(format!("{base}/v1/keys"))
    }

    pub fn build_nut04_mint_quote_request(
        &self,
        amount_sat: u64,
        unit: &str,
    ) -> Result<(String, serde_json::Value), CashuAdsError> {
        let base = self.mint_url.as_deref().ok_or_else(|| {
            CashuAdsError::Unconfigured("CASHU_MINT_URL not configured (https required)".to_string())
        })?;
        if amount_sat == 0 {
            return Err(CashuAdsError::AdEscrowRejected("zero mint quote".to_string()));
        }
        Ok((
            format!("{base}/v1/mint/quote/bolt11"),
            serde_json::json!({ "amount": amount_sat, "unit": unit }),
        ))
    }

    pub fn build_nut05_melt_quote_request(
        &self,
        bolt11_invoice: &str,
        unit: &str,
    ) -> Result<(String, serde_json::Value), CashuAdsError> {
        let base = self.mint_url.as_deref().ok_or_else(|| {
            CashuAdsError::Unconfigured("CASHU_MINT_URL not configured (https required)".to_string())
        })?;
        if !bolt11_invoice.to_ascii_lowercase().starts_with("ln") {
            return Err(CashuAdsError::AdEscrowRejected("invalid bolt11 invoice".to_string()));
        }
        Ok((
            format!("{base}/v1/melt/quote/bolt11"),
            serde_json::json!({ "request": bolt11_invoice, "unit": unit }),
        ))
    }
}

impl PayoutSettlementRail for CashuHttpMintRail {
    fn rail_name(&self) -> &'static str {
        "cashu_http_mint"
    }

    fn is_inr_compliant(&self) -> bool {
        false
    }

    fn prepare_payout(&self, req: &PayoutInstruction) -> Result<PayoutReceipt, CashuAdsError> {
        JurisdictionRailGate::check_rail_allowed(req.region, self)?;
        if req.currency.trim().eq_ignore_ascii_case("INR") {
            return Err(CashuAdsError::JurisdictionRailBlocked(
                "INDIA_INR_ONLY: CashuHttpMintRail cannot settle INR currency".to_string(),
            ));
        }
        let (url, body) = self.build_nut04_mint_quote_request(
            req.gross_minor_units.max(0) as u64,
            &req.currency,
        )?;
        let ref_hash = hex::encode(Sha256::digest(
            format!("cashu|{}|{}", req.epoch_id, req.internal_vendor_uuid).as_bytes(),
        ));
        let (platform, creator, node, ward) = split_four_way_bps(req.gross_minor_units);
        Ok(PayoutReceipt {
            rail_name: self.rail_name(),
            merchant_ref_id: format!("cashu_{}", &ref_hash[..24]),
            gross_minor_units: req.gross_minor_units,
            platform_commission_minor: platform,
            creator_share_minor: creator,
            delivery_node_share_minor: node,
            ward_fund_share_minor: ward,
            currency: req.currency.clone(),
            external_payload_json: serde_json::json!({ "url": url, "body": body }).to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn india_blocks_cashu_rail_and_mint_url() {
        let cashu = CashuHttpMintRail {
            mint_url: Some("https://mint.example.org".to_string()),
        };
        let req_in = PayoutInstruction {
            epoch_id: "2026-W52".to_string(),
            internal_vendor_uuid: "v-1001".to_string(),
            region: SettlementRegion::India,
            gross_minor_units: 10_000,
            currency: "INR".to_string(),
            cashu_mint_url: Some("https://mint.example.org".to_string()),
        };
        assert!(matches!(
            cashu.prepare_payout(&req_in),
            Err(CashuAdsError::JurisdictionRailBlocked(_))
        ));
        assert!(matches!(
            PayuInrRail.prepare_payout(&req_in),
            Err(CashuAdsError::JurisdictionRailBlocked(_))
        ));

        let mut clean_in = req_in;
        clean_in.cashu_mint_url = None;
        let rec = PayuInrRail.prepare_payout(&clean_in).expect("payu ok");
        assert_eq!(
            rec.platform_commission_minor
                + rec.creator_share_minor
                + rec.delivery_node_share_minor
                + rec.ward_fund_share_minor,
            10_000
        );
        assert!(!rec.merchant_ref_id.contains("npub"));
    }

    #[test]
    fn non_india_cashu_adapter_fails_closed_when_unconfigured() {
        let req_eu = PayoutInstruction {
            epoch_id: "2026-W52".to_string(),
            internal_vendor_uuid: "v-2002".to_string(),
            region: SettlementRegion::NonIndia,
            gross_minor_units: 500,
            currency: "sat".to_string(),
            cashu_mint_url: None,
        };
        assert!(matches!(
            CashuHttpMintRail::default().prepare_payout(&req_eu),
            Err(CashuAdsError::Unconfigured(_))
        ));
        let configured = CashuHttpMintRail {
            mint_url: Some("https://mint.example.org".to_string()),
        };
        assert!(configured.prepare_payout(&req_eu).is_ok());
        assert_eq!(
            configured.nut06_info_url().expect("url"),
            "https://mint.example.org/v1/info"
        );
    }
}
