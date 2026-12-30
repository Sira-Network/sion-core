use crate::errors::CivicTypeError;
use crate::issue::IssueStage;
use crate::kinds::CivicEventKind;
use serde::{Deserialize, Serialize};

/// Single statutory escalation step past Right-to-Service SLA expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationLevel {
    pub level: u8,
    pub hours_past_sla: u32,
    pub target_designation: String,
    pub trigger_press_and_opposition_feed: bool,
}

/// Machine-readable statutory rule entry inside `kind: 30881` (`legal_register.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatutoryRule {
    pub rule_id: String,
    pub category_slug: String,
    /// Severity weight (`W_i`, e.g. `5.0` for Article 21 public health hazards, `1.5` for streetlighting).
    pub severity_weight: f64,
    pub constitutional_anchor: String,
    pub statutory_acts: Vec<String>,
    /// All overlapping entities bound simultaneously under Trap 1 (Multi-Entity Jurisdiction Lock).
    pub responsible_entities: Vec<String>,
    pub sla_hours: u32,
    pub escalation_ladder: Vec<EscalationLevel>,
    pub auto_rti_template_id: String,
}

/// Community-maintained, multi-sig verified `kind: 30881` Statutory Legal Register.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LegalRegister {
    pub register_id: String,
    pub schema_version: String,
    pub jurisdiction_scope: String,
    pub maintainer_multisig_pubkeys: Vec<String>,
    pub updated_at_utc: i64,
    pub rules: Vec<StatutoryRule>,
}

impl LegalRegister {
    pub const KIND: CivicEventKind = CivicEventKind::StatutoryLegalRegister;

    pub fn find_rule(&self, rule_id: &str) -> Option<&StatutoryRule> {
        if let Some(exact) = self.rules.iter().find(|r| r.rule_id == rule_id) {
            return Some(exact);
        }
        // Fallback: map state-prefixed IDs (`IN_MH_POTHOLE_002`) onto canonical `INFRA_<SUFFIX>` rules
        if let Some(rest) = rule_id.strip_prefix("IN_") {
            if rest.len() > 3 && rest.as_bytes()[2] == b'_' {
                let canonical = format!("INFRA_{}", &rest[3..]);
                return self.rules.iter().find(|r| r.rule_id == canonical);
            }
        }
        None
    }

    pub fn validate(&self) -> Result<(), CivicTypeError> {
        if self.register_id.trim().is_empty() || self.jurisdiction_scope.trim().is_empty() {
            return Err(CivicTypeError::MissingRequiredTag("d"));
        }
        if self.rules.is_empty() {
            return Err(CivicTypeError::MalformedTag {
                tag: "rules".to_string(),
                reason: "legal register must define at least one statutory rule".to_string(),
            });
        }
        for r in &self.rules {
            if r.sla_hours == 0 || r.responsible_entities.is_empty() || r.severity_weight <= 0.0 {
                return Err(CivicTypeError::MalformedTag {
                    tag: r.rule_id.clone(),
                    reason: "invalid SLA hours, empty responsible_entities, or non-positive weight"
                        .to_string(),
                });
            }
        }
        Ok(())
    }

    pub fn to_nostr_tags(&self) -> Vec<Vec<String>> {
        let mut tags = vec![
            vec!["d".to_string(), self.register_id.clone()],
            vec!["scope".to_string(), self.jurisdiction_scope.clone()],
            vec!["ver".to_string(), self.schema_version.clone()],
        ];
        for r in &self.rules {
            tags.push(vec!["rule".to_string(), r.rule_id.clone()]);
        }
        tags
    }
}

/// Input sample for deterministic local calculation of a Ward / Constituency
/// Civic Health Index (`CHI`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChiTicketSample {
    pub severity_weight: f64,
    pub elapsed_hours: f64,
    pub sla_hours: f64,
    pub stage: IssueStage,
    pub official_silent: bool,
}

/// Deterministic Civic Health Index (`CHI`) output (`0.0 ..= 100.0`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ChiBreakdown {
    pub chi_score: f64,
    pub raw_penalty_points: f64,
    pub breached_ticket_count: usize,
    pub silent_breach_count: usize,
    pub fraudulent_closure_count: usize,
}

impl ChiBreakdown {
    /// Computes the V2 Civic Health Index deterministically from local ticket state:
    /// - Overdue hours past `sla_hours` accrue `W_i * overdue_hours`
    /// - Administrative silence (`official_silent == true`) multiplies penalty by `2.0x` (Dilemma Action)
    /// - Neighbor-vetoed fake closures (`FlaggedFraudulent`) multiply penalty by `3.0x`
    pub fn compute(samples: &[ChiTicketSample], population_factor: f64) -> Self {
        let norm_pop = population_factor.max(1.0);
        let mut total_penalty = 0.0_f64;
        let mut breached = 0_usize;
        let mut silent = 0_usize;
        let mut fraudulent = 0_usize;

        for s in samples {
            if matches!(s.stage, IssueStage::Resolved) {
                continue;
            }
            let overdue = (s.elapsed_hours - s.sla_hours).max(0.0);
            let is_fraudulent = matches!(s.stage, IssueStage::FlaggedFraudulent);
            if overdue > 0.0 || is_fraudulent {
                if overdue > 0.0 {
                    breached += 1;
                }
                let effective_overdue = if is_fraudulent {
                    overdue.max(s.sla_hours * 0.5)
                } else {
                    overdue
                };
                let multiplier = if is_fraudulent {
                    fraudulent += 1;
                    3.0
                } else if s.official_silent {
                    silent += 1;
                    2.0
                } else {
                    1.0
                };
                total_penalty += s.severity_weight * effective_overdue * multiplier;
            }
        }

        let score = (100.0 - (total_penalty / norm_pop)).clamp(0.0, 100.0);
        Self {
            chi_score: (score * 100.0).round() / 100.0,
            raw_penalty_points: (total_penalty * 100.0).round() / 100.0,
            breached_ticket_count: breached,
            silent_breach_count: silent,
            fraudulent_closure_count: fraudulent,
        }
    }
}

/// Resolves a UI category slug (`sewage`, `road`, `pothole`, `water`, `waste`, `power`, `streetlight`)
/// for any Indian state/UT ISO suffix (e.g. `IN-KA`, `IN-MH`, `IN-DL`) into a canonical statutory
/// rule ID so clients never submit raw UI strings as `statutory_rule_id`.
pub fn resolve_statutory_rule_id(state_code: &str, category: &str) -> String {
    let st = state_code
        .trim()
        .to_ascii_uppercase()
        .strip_prefix("IN-")
        .unwrap_or(state_code.trim())
        .to_ascii_uppercase();
    let norm_state = if st.len() == 2 && st.bytes().all(|b| b.is_ascii_uppercase()) {
        st
    } else {
        "IN".to_string()
    };
    let cat = category.trim().to_ascii_lowercase();
    let (suffix, default_blr) = match cat.as_str() {
        "sewage" | "sewage_overflow" | "drain" | "drainage" => ("SEWAGE_001", "INFRA_SEWAGE_001"),
        "road" | "pothole" | "dangerous_road_excavation" => ("POTHOLE_002", "INFRA_POTHOLE_002"),
        "water" | "drinking_water" | "water_supply" => ("WATER_003", "INFRA_WATER_003"),
        "waste" | "garbage" | "sanitation" => ("WASTE_004", "INFRA_WASTE_004"),
        "power" | "electricity" | "outage" => ("POWER_005", "INFRA_POWER_005"),
        "streetlight" | "light" | "lighting" => ("LIGHT_006", "INFRA_LIGHT_006"),
        _ => ("CIVIC_GEN_099", "INFRA_CIVIC_GEN_099"),
    };
    if norm_state == "KA" && (default_blr == "INFRA_SEWAGE_001" || default_blr == "INFRA_POTHOLE_002") {
        default_blr.to_string()
    } else {
        format!("IN_{norm_state}_{suffix}")
    }
}

/// Built-in Bengaluru (`IN-KA-BLR`) bootstrap statutory register used for offline cold start
/// and deterministic unit testing.
pub fn bengaluru_bootstrap_register() -> LegalRegister {
    LegalRegister {
        register_id: "legal-reg-in-ka-blr-v2".to_string(),
        schema_version: "2.0.0".to_string(),
        jurisdiction_scope: "IN-KA-BLR".to_string(),
        maintainer_multisig_pubkeys: vec![],
        updated_at_utc: 1_766_030_400,
        rules: vec![
            StatutoryRule {
                rule_id: "INFRA_SEWAGE_001".to_string(),
                category_slug: "sewage_overflow".to_string(),
                severity_weight: 5.0,
                constitutional_anchor: "Article 21 (Right to Life and Clean Environment)".to_string(),
                statutory_acts: vec![
                    "Karnataka Sakala Services Act, 2011".to_string(),
                    "Water (Prevention and Control of Pollution) Act, 1974".to_string(),
                ],
                responsible_entities: vec![
                    "BWSSB_Executive_Engineer".to_string(),
                    "BBMP_Ward_Health_Officer".to_string(),
                ],
                sla_hours: 72,
                escalation_ladder: vec![
                    EscalationLevel {
                        level: 1,
                        hours_past_sla: 0,
                        target_designation: "Assistant_Executive_Engineer_Ward".to_string(),
                        trigger_press_and_opposition_feed: false,
                    },
                    EscalationLevel {
                        level: 2,
                        hours_past_sla: 48,
                        target_designation: "Chief_Engineer_And_Ward_MLA".to_string(),
                        trigger_press_and_opposition_feed: true,
                    },
                    EscalationLevel {
                        level: 3,
                        hours_past_sla: 120,
                        target_designation: "Karnataka_Lokayukta_And_Urban_DC".to_string(),
                        trigger_press_and_opposition_feed: true,
                    },
                ],
                auto_rti_template_id: "RTI_SEC6_SEC41D_SEWAGE_DELAY".to_string(),
            },
            StatutoryRule {
                rule_id: "INFRA_POTHOLE_002".to_string(),
                category_slug: "dangerous_road_excavation".to_string(),
                severity_weight: 4.0,
                constitutional_anchor: "Article 21 (Public Road Safety Duty of Care)".to_string(),
                statutory_acts: vec![
                    "Bruhat Bengaluru Mahanagara Palike Act, 2020".to_string(),
                    "Karnataka Sakala Services Act, 2011".to_string(),
                ],
                responsible_entities: vec![
                    "BBMP_Road_Infrastructure_AE".to_string(),
                    "BWSSB_Pipeline_Restoration_Cell".to_string(),
                    "BESCOM_Underground_Cable_Division".to_string(),
                ],
                sla_hours: 96,
                escalation_ladder: vec![EscalationLevel {
                    level: 1,
                    hours_past_sla: 24,
                    target_designation: "BBMP_Zonal_Chief_Engineer".to_string(),
                    trigger_press_and_opposition_feed: true,
                }],
                auto_rti_template_id: "RTI_SEC6_ROAD_WORK_ORDER_AUDIT".to_string(),
            },
            StatutoryRule {
                rule_id: "INFRA_WATER_003".to_string(),
                category_slug: "water_supply".to_string(),
                severity_weight: 4.5,
                constitutional_anchor: "Article 21 (Right to Clean Drinking Water)".to_string(),
                statutory_acts: vec!["State Municipal Corporations Act".to_string()],
                responsible_entities: vec!["WATER_BOARD_EXECUTIVE_ENGINEER".to_string()],
                sla_hours: 48,
                escalation_ladder: vec![EscalationLevel {
                    level: 1,
                    hours_past_sla: 24,
                    target_designation: "Water_Supply_Chief_Engineer".to_string(),
                    trigger_press_and_opposition_feed: true,
                }],
                auto_rti_template_id: "RTI_SEC6_WATER_SUPPLY_DELAY".to_string(),
            },
            StatutoryRule {
                rule_id: "INFRA_WASTE_004".to_string(),
                category_slug: "garbage".to_string(),
                severity_weight: 3.0,
                constitutional_anchor: "Article 21 (Clean Public Environment)".to_string(),
                statutory_acts: vec!["Solid Waste Management Rules, 2016".to_string()],
                responsible_entities: vec!["MUNICIPAL_HEALTH_OFFICER".to_string()],
                sla_hours: 48,
                escalation_ladder: vec![EscalationLevel {
                    level: 1,
                    hours_past_sla: 24,
                    target_designation: "Zonal_Sanitation_Commissioner".to_string(),
                    trigger_press_and_opposition_feed: true,
                }],
                auto_rti_template_id: "RTI_SEC6_WASTE_CLEARANCE_DELAY".to_string(),
            },
            StatutoryRule {
                rule_id: "INFRA_POWER_005".to_string(),
                category_slug: "power_outage".to_string(),
                severity_weight: 4.0,
                constitutional_anchor: "Electricity Act, 2003 (Standards of Performance)".to_string(),
                statutory_acts: vec!["Electricity Act, 2003".to_string()],
                responsible_entities: vec!["DISCOM_ASSISTANT_ENGINEER".to_string()],
                sla_hours: 24,
                escalation_ladder: vec![EscalationLevel {
                    level: 1,
                    hours_past_sla: 12,
                    target_designation: "DISCOM_SUPERINTENDING_ENGINEER".to_string(),
                    trigger_press_and_opposition_feed: true,
                }],
                auto_rti_template_id: "RTI_SEC6_POWER_OUTAGE_LOG".to_string(),
            },
            StatutoryRule {
                rule_id: "INFRA_LIGHT_006".to_string(),
                category_slug: "streetlight".to_string(),
                severity_weight: 2.0,
                constitutional_anchor: "Article 21 (Public Safety at Night)".to_string(),
                statutory_acts: vec!["State Municipal Corporations Act".to_string()],
                responsible_entities: vec!["MUNICIPAL_ELECTRICAL_ENGINEER".to_string()],
                sla_hours: 72,
                escalation_ladder: vec![EscalationLevel {
                    level: 1,
                    hours_past_sla: 48,
                    target_designation: "Ward_Executive_Engineer".to_string(),
                    trigger_press_and_opposition_feed: true,
                }],
                auto_rti_template_id: "RTI_SEC6_STREETLIGHT_REPAIR_LOG".to_string(),
            },
            StatutoryRule {
                rule_id: "INFRA_CIVIC_GEN_099".to_string(),
                category_slug: "general_civic".to_string(),
                severity_weight: 2.5,
                constitutional_anchor: "Article 21 (Civic Service Accountability)".to_string(),
                statutory_acts: vec!["Right to Public Services Act".to_string()],
                responsible_entities: vec!["MUNICIPAL_WARD_ENGINEER".to_string()],
                sla_hours: 120,
                escalation_ladder: vec![EscalationLevel {
                    level: 1,
                    hours_past_sla: 48,
                    target_designation: "Municipal_Commissioner_Office".to_string(),
                    trigger_press_and_opposition_feed: true,
                }],
                auto_rti_template_id: "RTI_SEC6_GENERAL_CIVIC_DELAY".to_string(),
            },
        ],
    }
}
