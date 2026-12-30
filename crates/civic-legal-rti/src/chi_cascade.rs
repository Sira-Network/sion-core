use crate::errors::LegalRtiError;
use civic_types::geohash::{decode_geohash_center, spatial_cascade_grid_id};
use civic_types::issue::{GroundIssueRecord, IssueStage};
use civic_types::legal::{ChiBreakdown, ChiTicketSample, LegalRegister};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Minimum unresolved distinct issues of the same statutory rule within a `1 km x 1 km` grid
/// required to trigger a District Magistrate & Chief Secretary Spatial Escalation Cascade.
pub const SPATIAL_CASCADE_THRESHOLD: usize = 5;

/// Per-agency accountability scorecard derived from Trap 1 active liabilities.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntityLiabilityScore {
    pub entity_code: String,
    pub active_open_tickets: usize,
    pub breached_tickets: usize,
    pub fraudulent_closures: usize,
    pub accumulated_penalty_points: f64,
}

/// Deterministic Electoral Ward / Assembly (MLA) / Parliamentary (MP) scorecard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConstituencyScorecard {
    pub scope_id: String,
    pub computed_at_utc: i64,
    pub total_tickets_evaluated: usize,
    pub resolved_tickets: usize,
    pub chi: ChiBreakdown,
    pub entity_liabilities: Vec<EntityLiabilityScore>,
}

/// Systemic Failure Alert triggered when `>= 5` unresolved tickets of the same statutory
/// category cluster inside a `1 km^2` bucket (`GRID1K:<lat>:<lon>`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemicFailureAlert {
    pub alert_id: String,
    pub grid_1km_id: String,
    pub statutory_rule_id: String,
    pub constitutional_anchor: String,
    pub unresolved_issue_ids: Vec<String>,
    pub combined_cosign_count: u32,
    pub auto_escalated_to: Vec<String>,
}

/// Deterministically compiles a `ConstituencyScorecard` (`CHI` + per-department penalties)
/// directly from local `kind: 30880` ground issues and the verified `LegalRegister`.
pub fn compile_constituency_scorecard(
    scope_id: &str,
    issues: &[GroundIssueRecord],
    register: &LegalRegister,
    population_factor: f64,
    now_utc: i64,
) -> Result<ConstituencyScorecard, LegalRtiError> {
    let mut samples = Vec::with_capacity(issues.len());
    let mut resolved_tickets = 0_usize;
    let mut dept_map: BTreeMap<String, EntityLiabilityScore> = BTreeMap::new();

    for issue in issues {
        let rule = register
            .find_rule(&issue.statutory_rule_id)
            .ok_or_else(|| LegalRtiError::RuleNotFound(issue.statutory_rule_id.clone()))?;

        if issue.stage == IssueStage::Resolved {
            resolved_tickets += 1;
            continue;
        }

        let start_ts = issue.sla_locked_at_utc.unwrap_or(issue.created_at_utc);
        let elapsed_hours = ((now_utc - start_ts).max(0) as f64) / 3600.0;
        let sla_hours = f64::from(rule.sla_hours);

        let sample = ChiTicketSample {
            severity_weight: rule.severity_weight,
            elapsed_hours,
            sla_hours,
            stage: issue.stage,
            official_silent: issue.official_silent_on_breach,
        };
        samples.push(sample);

        // Attribute penalty points to every department still carrying Trap 1 active_liability
        let overdue = (elapsed_hours - sla_hours).max(0.0);
        let is_fraud = matches!(issue.stage, IssueStage::FlaggedFraudulent);
        let ticket_penalty = if overdue > 0.0 || is_fraud {
            let eff = overdue.max(sla_hours * 0.5);
            let mult = if is_fraud {
                3.0
            } else if issue.official_silent_on_breach {
                2.0
            } else {
                1.0
            };
            rule.severity_weight * eff * mult
        } else {
            0.0
        };

        for dept in &issue.jurisdictions {
            if !dept.active_liability {
                continue;
            }
            let entry = dept_map
                .entry(dept.entity_code.clone())
                .or_insert_with(|| EntityLiabilityScore {
                    entity_code: dept.entity_code.clone(),
                    active_open_tickets: 0,
                    breached_tickets: 0,
                    fraudulent_closures: 0,
                    accumulated_penalty_points: 0.0,
                });
            entry.active_open_tickets += 1;
            if overdue > 0.0 {
                entry.breached_tickets += 1;
            }
            if is_fraud {
                entry.fraudulent_closures += 1;
            }
            entry.accumulated_penalty_points =
                ((entry.accumulated_penalty_points + ticket_penalty) * 100.0).round() / 100.0;
        }
    }

    let chi = ChiBreakdown::compute(&samples, population_factor);
    let mut entity_liabilities: Vec<EntityLiabilityScore> = dept_map.into_values().collect();
    entity_liabilities.sort_by(|a, b| {
        b.accumulated_penalty_points
            .partial_cmp(&a.accumulated_penalty_points)
            .unwrap_or(core::cmp::Ordering::Equal)
    });

    Ok(ConstituencyScorecard {
        scope_id: scope_id.to_string(),
        computed_at_utc: now_utc,
        total_tickets_evaluated: issues.len(),
        resolved_tickets,
        chi,
        entity_liabilities,
    })
}

/// Scans open issues for `1 km x 1 km` Spatial Escalation Cascades (`>= 5` unresolved issues
/// of the same statutory category inside one `GRID1K` cell).
pub fn detect_spatial_escalation_cascades(
    issues: &[GroundIssueRecord],
    register: &LegalRegister,
) -> Result<Vec<SystemicFailureAlert>, LegalRtiError> {
    let mut buckets: BTreeMap<(String, String), Vec<&GroundIssueRecord>> = BTreeMap::new();

    for issue in issues {
        if matches!(issue.stage, IssueStage::Resolved | IssueStage::Reported) {
            continue;
        }
        let center = decode_geohash_center(&issue.geohash_7)?;
        let grid_id = spatial_cascade_grid_id(center);
        buckets
            .entry((grid_id, issue.statutory_rule_id.clone()))
            .or_default()
            .push(issue);
    }

    let mut alerts = Vec::new();
    for ((grid_1km_id, statutory_rule_id), group) in buckets {
        if group.len() < SPATIAL_CASCADE_THRESHOLD {
            continue;
        }
        let rule = register
            .find_rule(&statutory_rule_id)
            .ok_or_else(|| LegalRtiError::RuleNotFound(statutory_rule_id.clone()))?;

        let unresolved_issue_ids: Vec<String> = group.iter().map(|i| i.issue_id.clone()).collect();
        let combined_cosign_count: u32 = group.iter().map(|i| i.cosign_count).sum();
        let safe_grid = grid_1km_id.replace(':', "_");

        alerts.push(SystemicFailureAlert {
            alert_id: format!("cascade-{safe_grid}-{statutory_rule_id}"),
            grid_1km_id,
            statutory_rule_id,
            constitutional_anchor: rule.constitutional_anchor.clone(),
            unresolved_issue_ids,
            combined_cosign_count,
            auto_escalated_to: vec![
                "District_Magistrate_Urban_Collector".to_string(),
                "State_Chief_Secretary_Grievance_Cell".to_string(),
            ],
        });
    }
    Ok(alerts)
}
