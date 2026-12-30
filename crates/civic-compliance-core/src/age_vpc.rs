//! DPDP Act 2023 `s.9` Age Gate & Fail-Closed DigiLocker VPC Adapter (`UC-52`).

use crate::{is_hex64, ComplianceError};
use k256::schnorr::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgeTier {
    MinorUnder18,
    Adult18Plus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgePolicyDecision {
    pub age_years: u16,
    pub tier: AgeTier,
    pub external_relays_allowed: bool,
    pub payouts_allowed: bool,
    pub behavioral_tracking_allowed: bool,
    pub vpc_required: bool,
    pub vpc_verified: bool,
}

const MAX_VPC_TTL_SECS: i64 = 7 * 86_400;

fn is_leap(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

pub fn days_in_month_pub(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Validates calendar DOB and computes DPDP `s.9` access rights.
/// Minors (`<18`) are ALWAYS blocked from external unvetted relays, monetised payouts,
/// and behavioural tracking/targeted ads regardless of `vpc_verified`.
pub fn evaluate_dob_policy(
    birth_year: i32,
    birth_month: u8,
    birth_day: u8,
    today_year: i32,
    today_month: u8,
    today_day: u8,
    vpc_verified: bool,
) -> Result<AgePolicyDecision, ComplianceError> {
    if !(1900..=today_year).contains(&birth_year)
        || !(1..=12).contains(&birth_month)
        || birth_day == 0
        || birth_day > days_in_month_pub(birth_year, birth_month)
    {
        return Err(ComplianceError::Invalid("invalid birth date".to_string()));
    }
    if !(1..=12).contains(&today_month)
        || today_day == 0
        || today_day > days_in_month_pub(today_year, today_month)
    {
        return Err(ComplianceError::Invalid("invalid current date".to_string()));
    }
    if (birth_year, birth_month, birth_day) > (today_year, today_month, today_day) {
        return Err(ComplianceError::Invalid("birth date cannot be in the future".to_string()));
    }

    let mut age = today_year - birth_year;
    if (today_month, today_day) < (birth_month, birth_day) {
        age -= 1;
    }
    let age_u16 = age.max(0) as u16;
    let is_adult = age_u16 >= 18;
    Ok(AgePolicyDecision {
        age_years: age_u16,
        tier: if is_adult {
            AgeTier::Adult18Plus
        } else {
            AgeTier::MinorUnder18
        },
        external_relays_allowed: is_adult,
        payouts_allowed: is_adult,
        behavioral_tracking_allowed: false, // Universal SION neutrality invariant
        vpc_required: !is_adult,
        vpc_verified: !is_adult && vpc_verified,
    })
}

#[derive(Debug, Clone, Default)]
pub struct DigiLockerVpcConfig {
    pub issuer_pubkey_hex: Option<String>,
}

impl DigiLockerVpcConfig {
    pub fn from_env() -> Self {
        let issuer_pubkey_hex = std::env::var("DIGILOCKER_ISSUER_PUBKEY_HEX")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        Self { issuer_pubkey_hex }
    }
}

/// Zero-PII Verifiable Parental Consent attestation (stores NO raw Aadhaar/PAN).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigiLockerVpcAttestation {
    pub minor_commitment_hex: String,
    pub guardian_age_years: u16,
    pub nonce_hex: String,
    pub issued_at_utc: i64,
    pub expires_at_utc: i64,
    pub issuer_sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpcClearanceToken {
    pub minor_commitment_hex: String,
    pub verified_at_utc: i64,
    pub expires_at_utc: i64,
}

pub fn vpc_attestation_digest(att: &DigiLockerVpcAttestation) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SION-VPC-DIGILOCKER-V1|");
    h.update(att.minor_commitment_hex.to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(att.guardian_age_years.to_be_bytes());
    h.update(b"|");
    h.update(att.nonce_hex.to_ascii_lowercase().as_bytes());
    h.update(att.issued_at_utc.to_be_bytes());
    h.update(att.expires_at_utc.to_be_bytes());
    h.finalize().into()
}

pub fn verify_digilocker_vpc_attestation(
    cfg: &DigiLockerVpcConfig,
    att: &DigiLockerVpcAttestation,
    now_utc: i64,
) -> Result<VpcClearanceToken, ComplianceError> {
    let issuer_pk = cfg
        .issuer_pubkey_hex
        .as_deref()
        .filter(|s| is_hex64(s))
        .ok_or_else(|| {
            ComplianceError::Unconfigured(
                "DIGILOCKER_ISSUER_PUBKEY_HEX not configured".to_string(),
            )
        })?;
    if !is_hex64(&att.minor_commitment_hex)
        || att.nonce_hex.len() < 16
        || att.nonce_hex.len() > 128
        || !att.nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(ComplianceError::Invalid("invalid VPC commitment or nonce".to_string()));
    }
    if att.guardian_age_years < 18 {
        return Err(ComplianceError::Invalid(
            "VPC guardian must be at least 18 years old".to_string(),
        ));
    }
    if att.expires_at_utc <= att.issued_at_utc
        || att.expires_at_utc.saturating_sub(att.issued_at_utc) > MAX_VPC_TTL_SECS
        || now_utc > att.expires_at_utc
        || att.issued_at_utc > now_utc + 60
    {
        return Err(ComplianceError::Invalid(
            "VPC attestation expired, not yet valid, or exceeds 7-day max TTL".to_string(),
        ));
    }
    let pk_b = hex::decode(issuer_pk).map_err(|e| ComplianceError::Crypto(e.to_string()))?;
    let vk = VerifyingKey::from_slice(&pk_b).map_err(|e| ComplianceError::Crypto(e.to_string()))?;
    let sig_b =
        hex::decode(att.issuer_sig_hex.trim()).map_err(|e| ComplianceError::Crypto(e.to_string()))?;
    let sig = Signature::try_from(sig_b.as_slice())
        .map_err(|e| ComplianceError::Crypto(e.to_string()))?;
    let digest = vpc_attestation_digest(att);
    vk.verify_raw(&digest, &sig)
        .map_err(|e| ComplianceError::Crypto(e.to_string()))?;

    Ok(VpcClearanceToken {
        minor_commitment_hex: att.minor_commitment_hex.to_ascii_lowercase(),
        verified_at_utc: now_utc,
        expires_at_utc: att.expires_at_utc,
    })
}

const MAX_VPC_NONCES: usize = 16_384;

/// Bounded single-use nonce replay cache for DigiLocker VPC attestations.
#[derive(Debug, Default)]
pub struct VpcNonceReplayCache {
    seen: std::collections::BTreeMap<String, i64>,
}

impl VpcNonceReplayCache {
    pub fn verify_and_consume(
        &mut self,
        cfg: &DigiLockerVpcConfig,
        att: &DigiLockerVpcAttestation,
        now_utc: i64,
    ) -> Result<VpcClearanceToken, ComplianceError> {
        let token = verify_digilocker_vpc_attestation(cfg, att, now_utc)?;
        self.seen.retain(|_, exp| *exp >= now_utc);
        let nonce_lc = att.nonce_hex.trim().to_ascii_lowercase();
        if self.seen.contains_key(&nonce_lc) {
            return Err(ComplianceError::Invalid(
                "replayed DigiLocker VPC attestation nonce".to_string(),
            ));
        }
        if self.seen.len() >= MAX_VPC_NONCES {
            return Err(ComplianceError::Invalid(
                "VPC nonce replay cache capacity exhausted".to_string(),
            ));
        }
        self.seen.insert(nonce_lc, att.expires_at_utc);
        Ok(token)
    }
}
