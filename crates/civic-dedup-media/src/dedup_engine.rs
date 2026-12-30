use crate::dhash::{hamming_distance_64, DEFAULT_MAX_HAMMING_DISTANCE};
use crate::errors::DedupMediaError;
use civic_types::geohash::{decode_geohash_center, haversine_meters, nine_cell_neighborhood, GeoCoord};
use civic_types::issue::IssueStage;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Default maximum physical radius (`500.0 m`) within which two perceptually matching
/// reports of the same statutory category prompt a 1-tap `"Me Too"` co-sign.
pub const DEFAULT_MAX_DEDUP_RADIUS_METERS: f64 = 500.0;

/// Maximum tickets persisted in a browser/phone duplicate-detection snapshot.
pub const MAX_DEDUP_INDEX_ENTRIES: usize = 5_000;

/// Maximum byte size of a serialized duplicate-detection index snapshot (2 MiB).
pub const MAX_DEDUP_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;
const DEDUP_SNAPSHOT_VERSION: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DedupIndexSnapshot {
    version: u8,
    entries: Vec<CandidateTicketIndexEntry>,
}

/// Tunable deduplication thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DedupConfig {
    pub max_hamming_distance: u32,
    pub max_radius_meters: f64,
    /// After a ticket is marked `Resolved`, how long (seconds) before a fresh report at the
    /// same spot opens a new ticket rather than matching the closed record (default `7 days`).
    pub resolved_cooldown_secs: i64,
}

impl Default for DedupConfig {
    fn default() -> Self {
        Self {
            max_hamming_distance: DEFAULT_MAX_HAMMING_DISTANCE,
            max_radius_meters: DEFAULT_MAX_DEDUP_RADIUS_METERS,
            resolved_cooldown_secs: 7 * 24 * 3600,
        }
    }
}

/// Compact spatial + perceptual index record for an existing `kind: 30880` ground issue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateTicketIndexEntry {
    pub issue_id: String,
    pub ward_id: String,
    pub geohash_7: String,
    pub exact_coord: Option<GeoCoord>,
    pub statutory_rule_id: String,
    pub stage: IssueStage,
    pub media_dhash: u64,
    pub created_at_utc: i64,
    pub cosign_count: u32,
}

/// Action returned to the citizen client UI before publishing a new `kind: 30880` ticket.
///
/// Note why V2 prompts a 1-tap co-sign (`PromptOneTapCosign`) instead of silently merging:
/// prevents adversarial `dHash` collision attacks while still collapsing genuine duplicate
/// street complaints into a single high-pressure canonical ticket.
#[derive(Debug, Clone, PartialEq)]
pub enum DedupDecision {
    CreateCanonicalIssue,
    PromptOneTapCosign {
        matched_issue_id: String,
        hamming_distance: u32,
        distance_meters: f64,
        existing_cosign_count: u32,
    },
}

/// Borderless 9-cell `geohash_7` spatial + 64-bit `dHash` deduplication index.
#[derive(Debug, Clone)]
pub struct NineCellDedupEngine {
    config: DedupConfig,
    tickets_by_id: HashMap<String, CandidateTicketIndexEntry>,
    cell_index: HashMap<String, HashSet<String>>,
}

impl NineCellDedupEngine {
    pub fn new(config: DedupConfig) -> Self {
        Self {
            config,
            tickets_by_id: HashMap::new(),
            cell_index: HashMap::new(),
        }
    }

    #[inline]
    pub fn indexed_ticket_count(&self) -> usize {
        self.tickets_by_id.len()
    }

    /// Indexes or updates an existing `kind: 30880` ticket in its `geohash_7` bucket.
    pub fn upsert_ticket(&mut self, entry: CandidateTicketIndexEntry) -> Result<(), DedupMediaError> {
        if entry.geohash_7.len() != 7 {
            return Err(DedupMediaError::ProtocolTypeError(
                civic_types::errors::CivicTypeError::InvalidGeohash(entry.geohash_7),
            ));
        }
        let _ = decode_geohash_center(&entry.geohash_7)?;

        if let Some(prev) = self.tickets_by_id.remove(&entry.issue_id) {
            if let Some(set) = self.cell_index.get_mut(&prev.geohash_7) {
                set.remove(&entry.issue_id);
            }
        }

        self.cell_index
            .entry(entry.geohash_7.clone())
            .or_default()
            .insert(entry.issue_id.clone());
        self.tickets_by_id.insert(entry.issue_id.clone(), entry);
        Ok(())
    }

    /// Queries the target `geohash_7` AND all 8 surrounding `geohash_7` neighbors so two
    /// citizens standing 5 meters apart across a cell boundary still match the same ticket.
    pub fn evaluate_new_report(
        &self,
        geohash_7: &str,
        exact_coord: Option<GeoCoord>,
        statutory_rule_id: &str,
        media_dhash: u64,
        now_utc: i64,
    ) -> Result<DedupDecision, DedupMediaError> {
        if geohash_7.len() != 7 {
            return Err(DedupMediaError::ProtocolTypeError(
                civic_types::errors::CivicTypeError::InvalidGeohash(geohash_7.to_string()),
            ));
        }
        let ring = nine_cell_neighborhood(geohash_7)?;
        let report_coord = match exact_coord {
            Some(c) => c,
            None => decode_geohash_center(geohash_7)?,
        };

        // Best tuple: (hamming_distance, Reverse(cosign_count), created_at_utc, distance_m, issue_id, cosign_count)
        let mut best: Option<(u32, i64, i64, f64, String, u32)> = None;

        for cell in &ring {
            let Some(ids) = self.cell_index.get(cell) else {
                continue;
            };
            for id in ids {
                let Some(candidate) = self.tickets_by_id.get(id) else {
                    continue;
                };
                if candidate.statutory_rule_id != statutory_rule_id {
                    continue;
                }
                if matches!(candidate.stage, IssueStage::Resolved)
                    && (now_utc - candidate.created_at_utc) > self.config.resolved_cooldown_secs
                {
                    continue;
                }

                let hd = hamming_distance_64(media_dhash, candidate.media_dhash);
                if hd > self.config.max_hamming_distance {
                    continue;
                }

                let cand_coord = match candidate.exact_coord {
                    Some(c) => c,
                    None => decode_geohash_center(&candidate.geohash_7)?,
                };
                let dist_m = haversine_meters(report_coord, cand_coord);
                if dist_m > self.config.max_radius_meters {
                    continue;
                }

                let rank_key = (
                    hd,
                    -i64::from(candidate.cosign_count),
                    candidate.created_at_utc,
                );
                let replace = match &best {
                    None => true,
                    Some((b_hd, b_neg_cosign, b_created, _, _, _)) => {
                        rank_key < (*b_hd, *b_neg_cosign, *b_created)
                    }
                };
                if replace {
                    best = Some((
                        hd,
                        -i64::from(candidate.cosign_count),
                        candidate.created_at_utc,
                        dist_m,
                        candidate.issue_id.clone(),
                        candidate.cosign_count,
                    ));
                }
            }
        }

        match best {
            Some((hamming_distance, _, _, distance_meters, matched_issue_id, existing_cosign_count)) => {
                Ok(DedupDecision::PromptOneTapCosign {
                    matched_issue_id,
                    hamming_distance,
                    distance_meters,
                    existing_cosign_count,
                })
            }
            None => Ok(DedupDecision::CreateCanonicalIssue),
        }
    }

    /// Exports the spatial + perceptual duplicate index as deterministic bounded JSON.
    pub fn export_index_json(&self) -> Result<String, DedupMediaError> {
        let mut entries: Vec<CandidateTicketIndexEntry> =
            self.tickets_by_id.values().cloned().collect();
        entries.sort_by(|a, b| a.issue_id.cmp(&b.issue_id));
        if entries.len() > MAX_DEDUP_INDEX_ENTRIES {
            entries.truncate(MAX_DEDUP_INDEX_ENTRIES);
        }
        let snap = DedupIndexSnapshot {
            version: DEDUP_SNAPSHOT_VERSION,
            entries,
        };
        let json = serde_json::to_string(&snap)
            .map_err(|e| DedupMediaError::CryptoError(format!("dedup export error: {e}")))?;
        if json.len() > MAX_DEDUP_SNAPSHOT_BYTES {
            return Err(DedupMediaError::MediaBudgetExceeded {
                actual_bytes: json.len(),
                max_bytes: MAX_DEDUP_SNAPSHOT_BYTES,
            });
        }
        Ok(json)
    }

    /// Imports a previously exported index snapshot, validating bounds, version, and every geohash.
    pub fn import_index_json(&mut self, json: &str) -> Result<usize, DedupMediaError> {
        if json.len() > MAX_DEDUP_SNAPSHOT_BYTES {
            return Err(DedupMediaError::MediaBudgetExceeded {
                actual_bytes: json.len(),
                max_bytes: MAX_DEDUP_SNAPSHOT_BYTES,
            });
        }
        let snap: DedupIndexSnapshot = serde_json::from_str(json)
            .map_err(|e| DedupMediaError::CryptoError(format!("bad dedup snapshot: {e}")))?;
        if snap.version != DEDUP_SNAPSHOT_VERSION {
            return Err(DedupMediaError::CryptoError(
                "unsupported dedup snapshot version".to_string(),
            ));
        }
        if snap.entries.len() > MAX_DEDUP_INDEX_ENTRIES {
            return Err(DedupMediaError::MediaBudgetExceeded {
                actual_bytes: snap.entries.len(),
                max_bytes: MAX_DEDUP_INDEX_ENTRIES,
            });
        }
        let mut count = 0usize;
        for entry in snap.entries {
            self.upsert_ticket(entry)?;
            count += 1;
        }
        Ok(count)
    }
}
