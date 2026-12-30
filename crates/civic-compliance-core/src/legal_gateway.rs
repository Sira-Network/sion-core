//! `SION-LEG` Due-Process Legal Order Gateway, Encrypted WORM Evidence Vault,
//! Strict M-of-N `kind:3883` Verifier, Geo-Aware `451` State Table & Neutral Feed Ranker
//! (`UC-50`, `UC-51`, `SION-SPEC-02 §2–§7`).

use crate::{
    apply_safe_open_flags, fsync_parent_dir, is_hex64, is_hex_range, reject_if_symlink,
    ComplianceError,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use k256::schnorr::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

const MAX_ORDER_TARGETS: usize = 200;
const MAX_WRITTEN_REASONS_BYTES: usize = 4096;
const MAX_PROVISION_BYTES: usize = 256;
const MAX_KIND3883_LIFETIME_SECS: i64 = 365 * 86_400;
const MAX_FEED_FUTURE_SKEW_SECS: i64 = 300;

/// Valid ISO-3166-1 alpha-2 country codes.
const ISO_3166_ALPHA2: &[&str] = &[
    "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX",
    "AZ", "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ",
    "BR", "BS", "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK",
    "CL", "CM", "CN", "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM",
    "DO", "DZ", "EC", "EE", "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR",
    "GA", "GB", "GD", "GE", "GF", "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS",
    "GT", "GU", "GW", "GY", "HK", "HM", "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN",
    "IO", "IQ", "IR", "IS", "IT", "JE", "JM", "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN",
    "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK", "LR", "LS", "LT", "LU", "LV",
    "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK", "ML", "MM", "MN", "MO", "MP", "MQ",
    "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA", "NC", "NE", "NF", "NG", "NI",
    "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM",
    "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW", "SA", "SB", "SC",
    "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS", "ST", "SV",
    "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO", "TR",
    "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
    "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW",
];

pub fn is_valid_iso_country(code: &str) -> bool {
    code.len() == 2 && ISO_3166_ALPHA2.binary_search(&code).is_ok()
}

/// Compile-time confidentiality classification enforcing non-disclosure invariants.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisclosureClass {
    PublishableOwnAccord,
    PublishableLegal,
    Rule16Confidential,
    CsamSilent,
}

impl std::fmt::Debug for DisclosureClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublishableOwnAccord => write!(f, "PublishableOwnAccord"),
            Self::PublishableLegal => write!(f, "PublishableLegal"),
            Self::Rule16Confidential => write!(f, "Rule16Confidential[REDACTED]"),
            Self::CsamSilent => write!(f, "CsamSilent[REDACTED]"),
        }
    }
}

impl DisclosureClass {
    pub const fn is_confidential(self) -> bool {
        matches!(self, Self::Rule16Confidential | Self::CsamSilent)
    }

    /// Prevents lower confidentiality classes from overwriting stricter active rows.
    pub const fn rank(self) -> u8 {
        match self {
            Self::PublishableOwnAccord => 1,
            Self::PublishableLegal => 2,
            Self::Rule16Confidential => 3,
            Self::CsamSilent => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderType {
    IndiaRule31dGovtIntimation,
    IndiaSec69ABlockingOrder,
    CourtOrder,
    IndiaRule32bUrgentIntimate,
    EuDsaArt9Order,
    UsDmca512Notice,
}

impl OrderType {
    /// Statutory compliance SLA in seconds (India Feb 2026 `G.S.R. 120(E)`).
    pub const fn sla_secs(self) -> u64 {
        match self {
            Self::IndiaRule32bUrgentIntimate => 7_200,
            Self::IndiaRule31dGovtIntimation | Self::IndiaSec69ABlockingOrder | Self::CourtOrder => {
                10_800
            }
            Self::EuDsaArt9Order | Self::UsDmca512Notice => 86_400,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuingAuthorityRank {
    JointSecretary,
    DirectorWhereJsAbsent,
    DigPoliceAuthorised,
    MeityDesignatedOfficer,
    CourtJudgeRegistry,
    CompetentEuAuthority,
    SwornCopyrightClaimant,
    Complainant,
    PoliceInspectorOrBelow,
    PrivateParty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sec69AGround {
    SovereigntyAndIntegrity,
    DefenceOfIndia,
    SecurityOfState,
    FriendlyForeignRelations,
    PublicOrder,
    IncitementToCognizableOffence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegalOrderInput {
    pub order_id: String,
    pub order_type: OrderType,
    pub issuing_authority_rank: IssuingAuthorityRank,
    pub jurisdiction: String,
    pub written_reasons: String,
    pub statutory_provision: String,
    pub exact_targets: Vec<String>,
    #[serde(default)]
    pub sec69a_ground: Option<Sec69AGround>,
    #[serde(default)]
    pub is_intimate_or_deepfake: bool,
    #[serde(default)]
    pub confidential: bool,
    #[serde(default)]
    pub csam: bool,
    #[serde(default)]
    pub raw_order_sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeficiencyNoticeDraft {
    pub order_id: String,
    pub cited_rule: String,
    pub missing_elements: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicWithholdingPayload {
    pub action: String,
    pub order_id: String,
    pub jurisdiction: String,
    pub targets: Vec<String>,
    pub reason_code: String,
    pub case_ref: String,
}

/// Type-level split preventing confidential directives from ever touching public relays.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "channel", rename_all = "snake_case")]
pub enum EvictionDirective {
    PublicKind3883(PublicWithholdingPayload),
    PrivateOpaqueEvict {
        opaque_id: String,
        jurisdiction: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatedOrder {
    pub order_id: String,
    pub order_type: OrderType,
    pub disclosure_class: DisclosureClass,
    pub jurisdiction: String,
    pub exact_targets: Vec<String>,
    pub sla_secs: u64,
    pub retention_days: u32,
    pub notify_creator: bool,
    pub publish_lumen_or_3884: bool,
    pub eviction_directives: Vec<EvictionDirective>,
}

/// Keyed HMAC-SHA256 derivation so offline callers cannot dictionary-match target IDs.
pub fn compute_opaque_evict_id(
    opaque_evict_key: &[u8; 32],
    jurisdiction: &str,
    canonical_target: &str,
) -> Result<String, ComplianceError> {
    let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(opaque_evict_key)
        .map_err(|_| ComplianceError::Crypto("invalid HMAC key".to_string()))?;
    mac.update(b"SION-OPAQUE-EVICT-V1|");
    mac.update(jurisdiction.to_ascii_uppercase().as_bytes());
    mac.update(b"|");
    mac.update(canonical_target.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

#[derive(Debug, Default)]
pub struct LegalOrderStateMachine;

impl LegalOrderStateMachine {
    /// Validates a legal order against written statutory rules (`SION-SPEC-02 §3.2`).
    pub fn evaluate_order(
        order: &LegalOrderInput,
        opaque_evict_key: &[u8; 32],
    ) -> Result<ValidatedOrder, DeficiencyNoticeDraft> {
        let mut missing = Vec::new();
        let cited_rule = match order.order_type {
            OrderType::IndiaRule31dGovtIntimation => "IT Rules 2021 Rule 3(1)(d) (G.S.R. 775(E) / 120(E))",
            OrderType::IndiaSec69ABlockingOrder => "IT Act s.69A & Blocking Rules 2009 (G.S.R. 781(E))",
            OrderType::CourtOrder => "IT Rules 2021 Rule 3(1)(d) / Court Order (Rule 10)",
            OrderType::IndiaRule32bUrgentIntimate => "IT Rules 2021 Rule 3(2)(b) (G.S.R. 120(E) 2h SLA)",
            OrderType::EuDsaArt9Order => "EU DSA Reg. 2022/2065 Article 9",
            OrderType::UsDmca512Notice => "US DMCA 17 U.S.C. s.512(c)(3)",
        };

        let trimmed_order_id = order.order_id.trim().to_string();
        if trimmed_order_id.is_empty() || trimmed_order_id.len() > 128 {
            missing.push("valid order_id (1..=128 chars)".to_string());
        }
        let jur = order.jurisdiction.trim().to_ascii_uppercase();
        if !is_valid_iso_country(&jur) {
            missing.push("valid ISO-3166-1 alpha-2 jurisdiction code".to_string());
        }
        let reasons_len = order.written_reasons.trim().len();
        if reasons_len < 12 || order.written_reasons.len() > MAX_WRITTEN_REASONS_BYTES {
            missing.push("written reasons (12..=4096 bytes)".to_string());
        }
        if order.statutory_provision.trim().is_empty()
            || order.statutory_provision.len() > MAX_PROVISION_BYTES
        {
            missing.push("exact statutory provision cited (1..=256 bytes)".to_string());
        }
        if order.exact_targets.is_empty() || order.exact_targets.len() > MAX_ORDER_TARGETS {
            missing.push("exact target identifier(s) (1..=200)".to_string());
        }
        let mut canon_targets = Vec::with_capacity(order.exact_targets.len().min(MAX_ORDER_TARGETS));
        for raw_t in order.exact_targets.iter().take(MAX_ORDER_TARGETS) {
            let t = raw_t.trim().to_ascii_lowercase();
            if t.is_empty()
                || t == "*"
                || t.contains('*')
                || t.contains('%')
                || t.contains('/')
                || t.len() > 256
                || t.bytes().any(|b| b <= 0x20 || b == 0x7F)
            {
                missing.push("non-wildcard exact target identifier(s) (blanket '*' forbidden)".to_string());
                break;
            }
            canon_targets.push(t);
        }

        match order.order_type {
            OrderType::IndiaRule31dGovtIntimation => {
                if !matches!(
                    order.issuing_authority_rank,
                    IssuingAuthorityRank::JointSecretary
                        | IssuingAuthorityRank::DirectorWhereJsAbsent
                        | IssuingAuthorityRank::DigPoliceAuthorised
                ) {
                    missing.push(
                        "authorised rank (>= Joint Secretary, Director where JS absent, or specifically authorised DIG of Police)".to_string(),
                    );
                }
            }
            OrderType::IndiaSec69ABlockingOrder => {
                if order.issuing_authority_rank != IssuingAuthorityRank::MeityDesignatedOfficer {
                    missing.push("MeitY Designated Officer / Secretary authorisation (s.69A)".to_string());
                }
                if order.sec69a_ground.is_none() {
                    missing.push("one of the 6 exhaustive s.69A(1) grounds".to_string());
                }
            }
            OrderType::CourtOrder => {
                if order.issuing_authority_rank != IssuingAuthorityRank::CourtJudgeRegistry {
                    missing.push("certified court registry order (private threats rejected per Shreya Singhal)".to_string());
                }
            }
            OrderType::IndiaRule32bUrgentIntimate => {
                if !order.is_intimate_or_deepfake {
                    missing.push("prima facie non-consensual intimate imagery or deepfake element".to_string());
                }
            }
            OrderType::EuDsaArt9Order => {
                if order.issuing_authority_rank != IssuingAuthorityRank::CompetentEuAuthority {
                    missing.push("competent EU judicial/administrative authority".to_string());
                }
            }
            OrderType::UsDmca512Notice => {
                if order.issuing_authority_rank != IssuingAuthorityRank::SwornCopyrightClaimant {
                    missing.push("sworn copyright claimant signature under penalty of perjury".to_string());
                }
            }
        }

        if !missing.is_empty() {
            return Err(DeficiencyNoticeDraft {
                order_id: trimmed_order_id,
                cited_rule: cited_rule.to_string(),
                message: format!(
                    "Unable to execute demand under {cited_rule} because required statutory elements are missing: {}. Please re-issue a compliant written order.",
                    missing.join("; ")
                ),
                missing_elements: missing,
            });
        }

        let disclosure_class = if order.csam {
            DisclosureClass::CsamSilent
        } else if order.order_type == OrderType::IndiaSec69ABlockingOrder || order.confidential {
            DisclosureClass::Rule16Confidential
        } else {
            DisclosureClass::PublishableLegal
        };
        let is_conf = disclosure_class.is_confidential();
        if !is_conf && contains_confidential_marker(order.statutory_provision.trim()) {
            return Err(DeficiencyNoticeDraft {
                order_id: trimmed_order_id,
                cited_rule: cited_rule.to_string(),
                message: format!(
                    "Unable to execute demand under {cited_rule} because statutory_provision contains confidential markers in a publishable order."
                ),
                missing_elements: vec!["non-confidential statutory_provision".to_string()],
            });
        }
        let eviction_directives = if is_conf {
            let mut dirs = Vec::with_capacity(canon_targets.len());
            for t in &canon_targets {
                let opaque_id = compute_opaque_evict_id(opaque_evict_key, &jur, t).map_err(|_| {
                    DeficiencyNoticeDraft {
                        order_id: trimmed_order_id.clone(),
                        cited_rule: cited_rule.to_string(),
                        message: "Unable to execute confidential order: opaque eviction key error."
                            .to_string(),
                        missing_elements: vec!["valid opaque eviction key".to_string()],
                    }
                })?;
                dirs.push(EvictionDirective::PrivateOpaqueEvict {
                    opaque_id,
                    jurisdiction: jur.clone(),
                });
            }
            dirs
        } else {
            vec![EvictionDirective::PublicKind3883(PublicWithholdingPayload {
                action: "withhold".to_string(),
                order_id: trimmed_order_id.clone(),
                jurisdiction: jur.clone(),
                targets: canon_targets.clone(),
                reason_code: format!("{:?}", order.order_type),
                case_ref: order.statutory_provision.trim().to_string(),
            })]
        };

        Ok(ValidatedOrder {
            order_id: trimmed_order_id,
            order_type: order.order_type,
            disclosure_class,
            jurisdiction: jur,
            exact_targets: canon_targets,
            sla_secs: order.order_type.sla_secs(),
            retention_days: if order.csam { 365 } else { 180 },
            notify_creator: !is_conf,
            publish_lumen_or_3884: !is_conf,
            eviction_directives,
        })
    }
}

/// Encrypted append-only (`create_new`, zero overwrite) WORM Evidence Vault (`ChaCha20-Poly1305`)
/// with metadata-bound AAD (`bundle_id|sha256|sealed_at_utc|retention_days`).
pub struct WormEvidenceVault {
    dir: PathBuf,
    key: [u8; 32],
}

impl std::fmt::Debug for WormEvidenceVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WormEvidenceVault")
            .field("dir", &self.dir)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for WormEvidenceVault {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn worm_aad(bundle_id: &str, bundle_sha: &str, sealed_at_utc: i64, retention_days: u32) -> Vec<u8> {
    format!("SION-LEG-WORM-EVIDENCE-V1|{bundle_id}|{bundle_sha}|{sealed_at_utc}|{retention_days}")
        .into_bytes()
}

impl WormEvidenceVault {
    pub fn open(dir: &Path, key: [u8; 32]) -> Result<Self, ComplianceError> {
        reject_if_symlink(dir)?;
        fs::create_dir_all(dir).map_err(|_| ComplianceError::Io("vault init failed".to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            key,
        })
    }

    pub fn seal_bundle(
        &self,
        bundle_id: &str,
        plaintext: &[u8],
        retention_days: u32,
        now_utc: i64,
    ) -> Result<String, ComplianceError> {
        if bundle_id.is_empty()
            || bundle_id.len() > 128
            || !bundle_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ComplianceError::Invalid("invalid WORM bundle_id".to_string()));
        }
        let ret_days = retention_days.max(180);
        let path = self.dir.join(format!("{bundle_id}.worm"));
        let bundle_sha = hex::encode(Sha256::digest(plaintext));
        let aad = worm_aad(bundle_id, &bundle_sha, now_utc, ret_days);
        let mut nonce = [0_u8; 12];
        getrandom::fill(&mut nonce).map_err(|e| ComplianceError::Crypto(e.to_string()))?;
        let cipher = ChaCha20Poly1305::new(&Key::from(self.key));
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| ComplianceError::Crypto("WORM encrypt failed".to_string()))?;
        let record = serde_json::json!({
            "bundle_id": bundle_id,
            "sha256": bundle_sha,
            "sealed_at_utc": now_utc,
            "retention_days": ret_days,
            "nonce_hex": hex::encode(nonce),
            "ct_hex": hex::encode(ct),
        });
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        apply_safe_open_flags(&mut opts);
        let mut f = match opts.open(&path) {
            Ok(fh) => fh,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(ComplianceError::AlreadyExists(bundle_id.to_string()));
            }
            Err(_) => {
                return Err(ComplianceError::Io("WORM seal open failed".to_string()));
            }
        };
        f.write_all(record.to_string().as_bytes())
            .map_err(|_| ComplianceError::Io("WORM write failed".to_string()))?;
        f.sync_all()
            .map_err(|_| ComplianceError::Io("WORM fsync failed".to_string()))?;
        drop(f);
        fsync_parent_dir(&path)?;
        Ok(bundle_sha)
    }

    /// Reads and authenticates a sealed bundle verifying metadata-bound AEAD AAD & SHA-256.
    pub fn open_and_verify_bundle(&self, bundle_id: &str) -> Result<Vec<u8>, ComplianceError> {
        const MAX_WORM_BUNDLE_BYTES: u64 = 32 * 1024 * 1024;
        if bundle_id.is_empty()
            || bundle_id.len() > 128
            || bundle_id.contains('/')
            || bundle_id.contains('\\')
            || bundle_id.contains("..")
            || !bundle_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(ComplianceError::Invalid("invalid WORM bundle_id".to_string()));
        }
        let path = self.dir.join(format!("{bundle_id}.worm"));
        let mut opts = OpenOptions::new();
        opts.read(true);
        apply_safe_open_flags(&mut opts);
        let f = opts.open(&path).map_err(|_| ComplianceError::NotFound)?;
        if !f
            .metadata()
            .map_err(|_| ComplianceError::Io("WORM stat failed".to_string()))?
            .file_type()
            .is_file()
        {
            return Err(ComplianceError::Io("WORM bundle is not a regular file".to_string()));
        }
        let mut raw = Vec::new();
        let mut limited = std::io::Read::take(f, MAX_WORM_BUNDLE_BYTES + 1);
        std::io::Read::read_to_end(&mut limited, &mut raw)
            .map_err(|_| ComplianceError::Io("WORM read failed".to_string()))?;
        if raw.len() as u64 > MAX_WORM_BUNDLE_BYTES {
            return Err(ComplianceError::Io("WORM bundle exceeds 32 MiB cap".to_string()));
        }
        let v: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|_| ComplianceError::Crypto("corrupt WORM record".to_string()))?;
        let rec_id = v["bundle_id"].as_str().unwrap_or("");
        if rec_id != bundle_id {
            return Err(ComplianceError::Crypto("WORM bundle_id mismatch".to_string()));
        }
        let sha = v["sha256"].as_str().unwrap_or("");
        let ts = v["sealed_at_utc"]
            .as_i64()
            .ok_or_else(|| ComplianceError::Crypto("missing sealed_at_utc".to_string()))?;
        let ret = v["retention_days"]
            .as_u64()
            .ok_or_else(|| ComplianceError::Crypto("missing retention_days".to_string()))? as u32;
        let nonce_b: [u8; 12] = hex::decode(v["nonce_hex"].as_str().unwrap_or(""))
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| ComplianceError::Crypto("invalid WORM nonce".to_string()))?;
        let ct = hex::decode(v["ct_hex"].as_str().unwrap_or(""))
            .map_err(|_| ComplianceError::Crypto("invalid WORM ciphertext".to_string()))?;
        let aad = worm_aad(rec_id, sha, ts, ret);
        let cipher = ChaCha20Poly1305::new(&Key::from(self.key));
        let pt = cipher
            .decrypt(
                &Nonce::from(nonce_b),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| ComplianceError::Crypto("WORM AEAD verification failed".to_string()))?;
        if hex::encode(Sha256::digest(&pt)) != sha {
            return Err(ComplianceError::Crypto("WORM SHA-256 mismatch".to_string()));
        }
        Ok(pt)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicWithholdingAction {
    Withhold,
    Restore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicWithholdingReason {
    CourtOrder,
    Rule31dPublic,
    EuDsaArt9,
    UsDmca512,
    CommunityGuidelines,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kind3883Content {
    pub action: PublicWithholdingAction,
    pub reason_code: PublicWithholdingReason,
}

fn contains_confidential_marker(s: &str) -> bool {
    let alnum: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    ["rule16", "r16", "69a", "csam", "ncmec", "photodna", "stopncii"]
        .iter()
        .any(|pat| alnum.contains(pat))
}

/// Domain-separated, non-circular signing digest for `kind:3883`.
/// Binds `created_at`, canonical sorted non-`mod_sig` tags (incl. `expires_at` & `nonce`), and `content`.
pub fn kind3883_signing_digest(created_at: i64, content: &str, tags: &[Vec<String>]) -> [u8; 32] {
    let mut non_sig_tags: Vec<&[String]> = tags
        .iter()
        .filter(|t| t.first().map(String::as_str) != Some("mod_sig"))
        .map(Vec::as_slice)
        .collect();
    non_sig_tags.sort();
    let canonical = serde_json::json!([3883_u16, created_at, non_sig_tags, content]).to_string();
    let mut h = Sha256::new();
    h.update(b"SION-MOD-3883-V2|");
    h.update(canonical.as_bytes());
    h.finalize().into()
}

/// Strict M-of-N verifier for public `kind:3883` (`ScopedWithholdingNotice`).
/// Enforces exact tag allowlist, 64-hex `e`/`x` targets, valid ISO-3166-1 alpha-2 `jurisdiction`,
/// bounded `expires_at` & `nonce`, structured non-confidential JSON `content`, and ZERO unverified
/// or extra `mod_sig` entries.
pub fn verify_kind3883_multisig(
    event_id_hex: &str,
    created_at: i64,
    content: &str,
    tags: &[Vec<String>],
    authorized_mod_pubkeys: &HashSet<String>,
    min_quorum: usize,
    now_utc: i64,
) -> Result<(), ComplianceError> {
    let norm_auth: HashSet<String> = authorized_mod_pubkeys
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| is_hex64(k))
        .collect();
    if min_quorum < 2 || norm_auth.len() < min_quorum {
        return Err(ComplianceError::Invalid(
            "kind:3883 requires >= 2 authorized moderator pubkeys".to_string(),
        ));
    }
    if !is_hex64(event_id_hex) {
        return Err(ComplianceError::Invalid("invalid event_id hex".to_string()));
    }
    if created_at > now_utc.saturating_add(300) {
        return Err(ComplianceError::Invalid(
            "kind:3883 created_at timestamp too far in the future".to_string(),
        ));
    }
    if contains_confidential_marker(content) {
        return Err(ComplianceError::Invalid(
            "confidential marker forbidden in kind:3883 content".to_string(),
        ));
    }
    let _parsed_content: Kind3883Content = serde_json::from_str(content)
        .map_err(|_| ComplianceError::Invalid("kind:3883 content must match strict public JSON schema".to_string()))?;

    let signing_digest = kind3883_signing_digest(created_at, content, tags);
    let mut has_target = false;
    let mut has_jur = false;
    let mut has_expires = false;
    let mut has_nonce = false;
    let mut valid_signers = HashSet::new();

    for t in tags {
        let Some(key) = t.first().map(String::as_str) else {
            return Err(ComplianceError::Invalid("empty tag forbidden on kind:3883".to_string()));
        };
        match key {
            "e" | "x" => {
                if t.len() != 2 || !is_hex64(&t[1]) {
                    return Err(ComplianceError::Invalid(
                        "kind:3883 'e'/'x' tags must be exact 2-element 64-hex targets".to_string(),
                    ));
                }
                has_target = true;
            }
            "jurisdiction" => {
                if has_jur {
                    return Err(ComplianceError::Invalid(
                        "duplicate 'jurisdiction' tag forbidden on kind:3883".to_string(),
                    ));
                }
                if t.len() != 2 || !is_valid_iso_country(&t[1].trim().to_ascii_uppercase()) {
                    return Err(ComplianceError::Invalid(
                        "kind:3883 'jurisdiction' must be valid ISO-3166-1 alpha-2".to_string(),
                    ));
                }
                has_jur = true;
            }
            "order_ref" => {
                if t.len() != 2 || t[1].is_empty() || t[1].len() > 64 || contains_confidential_marker(&t[1]) {
                    return Err(ComplianceError::Invalid(
                        "invalid kind:3883 'order_ref' tag".to_string(),
                    ));
                }
            }
            "expires_at" => {
                if has_expires {
                    return Err(ComplianceError::Invalid(
                        "duplicate 'expires_at' tag forbidden on kind:3883".to_string(),
                    ));
                }
                if t.len() != 2 {
                    return Err(ComplianceError::Invalid("invalid 'expires_at' tag length".to_string()));
                }
                let exp = t[1]
                    .parse::<i64>()
                    .map_err(|_| ComplianceError::Invalid("invalid 'expires_at' timestamp".to_string()))?;
                if exp < now_utc || exp > now_utc.saturating_add(MAX_KIND3883_LIFETIME_SECS) {
                    return Err(ComplianceError::Invalid(
                        "kind:3883 expired or lifetime exceeds 365 days".to_string(),
                    ));
                }
                has_expires = true;
            }
            "nonce" => {
                if has_nonce {
                    return Err(ComplianceError::Invalid(
                        "duplicate 'nonce' tag forbidden on kind:3883".to_string(),
                    ));
                }
                if t.len() != 2 || !is_hex_range(&t[1], 16, 64) {
                    return Err(ComplianceError::Invalid(
                        "kind:3883 'nonce' must be 16..=64 hex chars".to_string(),
                    ));
                }
                has_nonce = true;
            }
            "mod_sig" => {
                if t.len() != 3 {
                    return Err(ComplianceError::Invalid(
                        "kind:3883 'mod_sig' must have exactly 3 elements".to_string(),
                    ));
                }
                let pk_hex = t[1].trim().to_ascii_lowercase();
                let sig_hex = t[2].trim();
                if !is_hex64(&pk_hex)
                    || sig_hex.len() != 128
                    || !sig_hex.bytes().all(|b| b.is_ascii_hexdigit())
                    || !norm_auth.contains(&pk_hex)
                {
                    return Err(ComplianceError::Crypto(
                        "unauthorized or malformed 'mod_sig' tag".to_string(),
                    ));
                }
                let pk_b = hex::decode(&pk_hex).map_err(|_| ComplianceError::Crypto("bad pk hex".to_string()))?;
                let sig_b = hex::decode(sig_hex).map_err(|_| ComplianceError::Crypto("bad sig hex".to_string()))?;
                let vk = VerifyingKey::from_slice(&pk_b)
                    .map_err(|_| ComplianceError::Crypto("invalid mod pubkey".to_string()))?;
                let sig = Signature::try_from(sig_b.as_slice())
                    .map_err(|_| ComplianceError::Crypto("invalid mod signature".to_string()))?;
                vk.verify_raw(&signing_digest, &sig)
                    .map_err(|_| ComplianceError::Crypto("mod_sig verification failed".to_string()))?;
                valid_signers.insert(pk_hex);
            }
            _ => {
                return Err(ComplianceError::Invalid(
                    "unknown tag key forbidden on kind:3883".to_string(),
                ));
            }
        }
    }

    if !has_target || !has_jur || !has_expires || !has_nonce {
        return Err(ComplianceError::Invalid(
            "kind:3883 missing required 'e'/'x', 'jurisdiction', 'expires_at', or 'nonce' tag".to_string(),
        ));
    }
    if valid_signers.len() < min_quorum {
        return Err(ComplianceError::Crypto(format!(
            "kind:3883 requires {min_quorum} distinct authorized moderator signatures, got {}",
            valid_signers.len()
        )));
    }
    Ok(())
}

/// Extracts canonical `(nonce_lc, jurisdiction_uc, targets_lc, expires_at)` for durable replay tracking.
pub fn extract_kind3883_replay_metadata(
    tags: &[Vec<String>],
) -> Result<(String, String, Vec<String>, i64), ComplianceError> {
    let mut nonce = None;
    let mut jur = None;
    let mut targets = std::collections::BTreeSet::new();
    let mut expires_at = None;
    for t in tags {
        match t.first().map(String::as_str) {
            Some("nonce") if t.len() == 2 => {
                if nonce.replace(t[1].trim().to_ascii_lowercase()).is_some() {
                    return Err(ComplianceError::Invalid("duplicate kind:3883 nonce tag".to_string()));
                }
            }
            Some("jurisdiction") if t.len() == 2 => {
                if jur.replace(t[1].trim().to_ascii_uppercase()).is_some() {
                    return Err(ComplianceError::Invalid("duplicate kind:3883 jurisdiction tag".to_string()));
                }
            }
            Some("e") | Some("x") if t.len() == 2 => {
                targets.insert(t[1].trim().to_ascii_lowercase());
            }
            Some("expires_at") if t.len() == 2 => {
                let parsed = t[1]
                    .parse::<i64>()
                    .map_err(|_| ComplianceError::Invalid("invalid kind:3883 expires_at tag".to_string()))?;
                if expires_at.replace(parsed).is_some() {
                    return Err(ComplianceError::Invalid("duplicate kind:3883 expires_at tag".to_string()));
                }
            }
            _ => {}
        }
    }
    match (nonce, jur, expires_at) {
        (Some(n), Some(j), Some(exp)) if !targets.is_empty() => {
            Ok((n, j, targets.into_iter().collect(), exp))
        }
        _ => Err(ComplianceError::Invalid(
            "kind:3883 missing replay metadata tags".to_string(),
        )),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WithholdingEntry {
    pub target_id: String,
    pub jurisdiction: String,
    pub disclosure_class: DisclosureClass,
    pub active: bool,
    pub public_reason_code: String,
    pub case_ref: String,
    pub updated_at_utc: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ReadDecision {
    Allow,
    Withhold451 { tombstone: String },
}

#[derive(Debug, Default)]
pub struct WithholdingStateTable {
    entries: BTreeMap<(String, String), WithholdingEntry>,
}

impl WithholdingStateTable {
    pub fn withhold(&mut self, mut entry: WithholdingEntry) {
        entry.target_id = entry.target_id.trim().to_ascii_lowercase();
        entry.jurisdiction = entry.jurisdiction.trim().to_ascii_uppercase();
        let key = (entry.target_id.clone(), entry.jurisdiction.clone());
        if let Some(existing) = self.entries.get(&key) {
            if existing.active && existing.disclosure_class.rank() > entry.disclosure_class.rank() {
                entry.disclosure_class = existing.disclosure_class;
            }
        }
        self.entries.insert(key, entry);
    }

    pub fn restore(&mut self, target_id: &str, jurisdiction: &str, now_utc: i64) -> bool {
        let key = (
            target_id.trim().to_ascii_lowercase(),
            jurisdiction.trim().to_ascii_uppercase(),
        );
        if let Some(entry) = self.entries.get_mut(&key) {
            if entry.disclosure_class == DisclosureClass::CsamSilent {
                return false;
            }
            entry.active = false;
            entry.updated_at_utc = now_utc;
            true
        } else {
            false
        }
    }

    pub fn check_read(&self, target_id: &str, country_code: &str) -> ReadDecision {
        let tid = target_id.trim().to_ascii_lowercase();
        let cc = country_code.trim().to_ascii_uppercase();
        if let Some(entry) = self.entries.get(&(tid, cc.clone())) {
            if entry.active {
                let tombstone = match entry.disclosure_class {
                    DisclosureClass::Rule16Confidential | DisclosureClass::CsamSilent => {
                        "This content is not available in your region.".to_string()
                    }
                    DisclosureClass::PublishableLegal => {
                        format!("Withheld in {cc} in response to a legal order ({}).", entry.case_ref)
                    }
                    DisclosureClass::PublishableOwnAccord => {
                        "Removed for violating community guidelines.".to_string()
                    }
                };
                return ReadDecision::Withhold451 { tombstone };
            }
        }
        ReadDecision::Allow
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedSortMode {
    Chronological,
    MostLiked,
    MostShared,
    LocalWard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedEventItem {
    pub event_id: String,
    pub ward_id: String,
    pub created_at_utc: i64,
    pub like_count: u64,
    pub share_count: u64,
}

/// Pure, deterministic, non-profiling public feed ranker (`SION-SPEC-02 §2.1`).
/// Filters future-dated events (`> now_utc + 300s`) and rejects negative `window_secs`.
pub fn rank_public_feed(
    events: &[FeedEventItem],
    sort_mode: FeedSortMode,
    window_secs: Option<i64>,
    explicit_ward: Option<&str>,
    now_utc: i64,
) -> Vec<FeedEventItem> {
    if window_secs.is_some_and(|w| w < 0) {
        return Vec::new();
    }
    let mut out: Vec<FeedEventItem> = events
        .iter()
        .filter(|ev| {
            if ev.created_at_utc > now_utc.saturating_add(MAX_FEED_FUTURE_SKEW_SECS) {
                return false;
            }
            if let Some(w) = window_secs {
                if now_utc.saturating_sub(ev.created_at_utc) > w {
                    return false;
                }
            }
            if sort_mode == FeedSortMode::LocalWard {
                if let Some(ward) = explicit_ward {
                    return ev.ward_id.eq_ignore_ascii_case(ward.trim());
                }
                return false;
            }
            true
        })
        .cloned()
        .collect();

    match sort_mode {
        FeedSortMode::Chronological | FeedSortMode::LocalWard => {
            out.sort_by(|a, b| {
                b.created_at_utc
                    .cmp(&a.created_at_utc)
                    .then_with(|| a.event_id.cmp(&b.event_id))
            });
        }
        FeedSortMode::MostLiked => {
            out.sort_by(|a, b| {
                b.like_count
                    .cmp(&a.like_count)
                    .then_with(|| b.created_at_utc.cmp(&a.created_at_utc))
                    .then_with(|| a.event_id.cmp(&b.event_id))
            });
        }
        FeedSortMode::MostShared => {
            out.sort_by(|a, b| {
                b.share_count
                    .cmp(&a.share_count)
                    .then_with(|| b.created_at_utc.cmp(&a.created_at_utc))
                    .then_with(|| a.event_id.cmp(&b.event_id))
            });
        }
    }
    out
}
