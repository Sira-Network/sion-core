use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Threshold of entries at or below which a NIP-77 range exchanges explicit 32-byte event IDs
/// rather than splitting further.
pub const NEGENTROPY_ID_LIST_SPLIT_THRESHOLD: usize = 16;

/// Canonical `(created_at_utc, event_id_32)` tuple ordered lexicographically per **NIP-77**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NegentropyRecord {
    pub timestamp_utc: u64,
    pub event_id: [u8; 32],
    /// True if the event is an immutable accountability record (`kind: 30880`, `30881`, `30882`, `1068`, `1018`).
    pub is_critical_accountability_event: bool,
}

/// Exclusive upper or inclusive lower range boundary in NIP-77 set reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NegentropyBound {
    pub timestamp_utc: u64,
    pub id_prefix: [u8; 32],
}

impl NegentropyBound {
    pub const fn zero_min() -> Self {
        Self {
            timestamp_utc: 0,
            id_prefix: [0x00; 32],
        }
    }

    pub const fn infinity_max() -> Self {
        Self {
            timestamp_utc: u64::MAX,
            id_prefix: [0xFF; 32],
        }
    }

    #[inline]
    pub fn contains_from(&self, rec: &NegentropyRecord) -> bool {
        (rec.timestamp_utc, rec.event_id) >= (self.timestamp_utc, self.id_prefix)
    }

    #[inline]
    pub fn strictly_above(&self, rec: &NegentropyRecord) -> bool {
        if self.timestamp_utc == u64::MAX && self.id_prefix == [0xFF; 32] {
            return true;
        }
        (rec.timestamp_utc, rec.event_id) < (self.timestamp_utc, self.id_prefix)
    }
}

/// NIP-77 range payload exchanged over WebSocket (`NEG-OPEN`/`NEG-MSG`), WebRTC, or BLE sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NegentropyRangePayload {
    Skip,
    Fingerprint16([u8; 16]),
    IdList(Vec<[u8; 32]>),
}

/// Single `[lower, upper)` reconciliation unit inside a NIP-77 message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegentropyRangeUnit {
    pub lower: NegentropyBound,
    pub upper: NegentropyBound,
    pub payload: NegentropyRangePayload,
}

/// Sorted, deduplicated NIP-77 storage vector supporting logarithmic range fingerprinting,
/// binary midpoint range splitting, and sub-2 KB delta discovery.
#[derive(Debug, Clone, Default)]
pub struct NegentropyStorageVector {
    records: Vec<NegentropyRecord>,
}

impl NegentropyStorageVector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, record: NegentropyRecord) {
        self.records.push(record);
    }

    /// Sorts and deduplicates by `(timestamp_utc, event_id)` before running NIP-77 queries.
    pub fn seal(&mut self) {
        self.records
            .sort_by_key(|r| (r.timestamp_utc, r.event_id));
        self.records
            .dedup_by(|a, b| a.event_id == b.event_id && a.timestamp_utc == b.timestamp_utc);
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn records_in_range(
        &self,
        lower: &NegentropyBound,
        upper: &NegentropyBound,
    ) -> &[NegentropyRecord] {
        let start = self.records.partition_point(|r| !lower.contains_from(r));
        let end = self.records.partition_point(|r| upper.strictly_above(r));
        if start >= end {
            &[]
        } else {
            &self.records[start..end]
        }
    }

    /// Computes a deterministic, order-independent 16-byte NIP-77 range fingerprint by summing
    /// per-element SHA-256 digests modulo $2^{256}$ (4 little-endian `u64` limbs with carry)
    /// mixed with the exact element count.
    pub fn range_fingerprint_16(
        &self,
        lower: &NegentropyBound,
        upper: &NegentropyBound,
    ) -> [u8; 16] {
        let slice = self.records_in_range(lower, upper);
        let mut acc = [0_u64; 4];

        for rec in slice {
            let elem_digest: [u8; 32] = Sha256::digest(rec.event_id).into();
            let mut carry = 0_u64;
            for (limb_idx, slot) in acc.iter_mut().enumerate() {
                let off = limb_idx * 8;
                let word = u64::from_le_bytes([
                    elem_digest[off],
                    elem_digest[off + 1],
                    elem_digest[off + 2],
                    elem_digest[off + 3],
                    elem_digest[off + 4],
                    elem_digest[off + 5],
                    elem_digest[off + 6],
                    elem_digest[off + 7],
                ]);
                let (s1, c1) = slot.overflowing_add(word);
                let (s2, c2) = s1.overflowing_add(carry);
                *slot = s2;
                carry = u64::from(c1) + u64::from(c2);
            }
        }

        let mut h = Sha256::new();
        h.update(b"NIP77-CIVICv2-FP16|");
        for limb in acc {
            h.update(limb.to_le_bytes());
        }
        h.update((slice.len() as u64).to_le_bytes());
        let full: [u8; 32] = h.finalize().into();
        let mut fp16 = [0_u8; 16];
        fp16.copy_from_slice(&full[0..16]);
        fp16
    }

    /// Initiates a compact 1-range `NEG-OPEN` message covering `[0, infinity)`.
    pub fn build_initial_message(&self) -> Vec<NegentropyRangeUnit> {
        let lower = NegentropyBound::zero_min();
        let upper = NegentropyBound::infinity_max();
        vec![self.encode_range_unit(lower, upper)]
    }

    fn encode_range_unit(
        &self,
        lower: NegentropyBound,
        upper: NegentropyBound,
    ) -> NegentropyRangeUnit {
        let slice = self.records_in_range(&lower, &upper);
        let payload = if slice.len() <= NEGENTROPY_ID_LIST_SPLIT_THRESHOLD {
            NegentropyRangePayload::IdList(slice.iter().map(|r| r.event_id).collect())
        } else {
            NegentropyRangePayload::Fingerprint16(self.range_fingerprint_16(&lower, &upper))
        };
        NegentropyRangeUnit {
            lower,
            upper,
            payload,
        }
    }

    /// Processes an incoming peer NIP-77 message, recording `(have_locally_need_to_send, missing_locally_need_to_fetch)`
    /// and emitting the next-round narrowed `NegentropyRangeUnit` list (empty when fully converged!).
    pub fn reconcile_step(
        &self,
        incoming: &[NegentropyRangeUnit],
        have_to_send: &mut BTreeSet<[u8; 32]>,
        need_to_fetch: &mut BTreeSet<[u8; 32]>,
    ) -> Vec<NegentropyRangeUnit> {
        let mut response = Vec::new();

        for unit in incoming {
            let local_slice = self.records_in_range(&unit.lower, &unit.upper);
            match &unit.payload {
                NegentropyRangePayload::Skip => {}
                NegentropyRangePayload::IdList(remote_ids) => {
                    let remote_set: BTreeSet<[u8; 32]> = remote_ids.iter().copied().collect();
                    let local_set: BTreeSet<[u8; 32]> =
                        local_slice.iter().map(|r| r.event_id).collect();

                    for &id in local_set.difference(&remote_set) {
                        have_to_send.insert(id);
                    }
                    for &id in remote_set.difference(&local_set) {
                        need_to_fetch.insert(id);
                    }
                }
                NegentropyRangePayload::Fingerprint16(remote_fp) => {
                    let local_fp = self.range_fingerprint_16(&unit.lower, &unit.upper);
                    if &local_fp == remote_fp {
                        response.push(NegentropyRangeUnit {
                            lower: unit.lower,
                            upper: unit.upper,
                            payload: NegentropyRangePayload::Skip,
                        });
                    } else if local_slice.len() <= NEGENTROPY_ID_LIST_SPLIT_THRESHOLD {
                        response.push(NegentropyRangeUnit {
                            lower: unit.lower,
                            upper: unit.upper,
                            payload: NegentropyRangePayload::IdList(
                                local_slice.iter().map(|r| r.event_id).collect(),
                            ),
                        });
                    } else {
                        // Split at median record into [lower, mid) and [mid, upper)
                        let mid_rec = &local_slice[local_slice.len() / 2];
                        let mid_bound = NegentropyBound {
                            timestamp_utc: mid_rec.timestamp_utc,
                            id_prefix: mid_rec.event_id,
                        };
                        response.push(self.encode_range_unit(unit.lower, mid_bound));
                        response.push(self.encode_range_unit(mid_bound, unit.upper));
                    }
                }
            }
        }

        // Strip trailing/all-Skip responses when fully converged
        if response
            .iter()
            .all(|u| matches!(u.payload, NegentropyRangePayload::Skip))
        {
            response.clear();
        }
        response
    }
}

/// Output of auditing a Stage 1 aggregator/cache node against an independent Stage 2/3 witness peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CensorshipAuditReport {
    pub suspect_endpoint_id: String,
    pub omitted_critical_event_ids: Vec<[u8; 32]>,
    pub censorship_confirmed: bool,
}

/// Runs multi-round NIP-77 set reconciliation between `suspect_cache` (e.g., a Stage 1 cache server)
/// and `witness_peer` (an independent Stage 2 `NIP-65` relay or Stage 3 citizen phone).
/// If `suspect_cache` omits `>= min_omitted_threshold` immutable civic accountability records
/// (`kind: 30880`, `30881`, `30882`, `1068`, `1018`) known to `witness_peer`, flags censorship!
pub fn audit_cache_for_censorship(
    suspect_endpoint_id: &str,
    suspect_cache: &NegentropyStorageVector,
    witness_peer: &NegentropyStorageVector,
    min_omitted_threshold: usize,
) -> CensorshipAuditReport {
    let mut suspect_has = BTreeSet::new();
    let mut suspect_missing = BTreeSet::new();
    let mut witness_has = BTreeSet::new();
    let mut witness_missing = BTreeSet::new();

    let mut msg = witness_peer.build_initial_message();
    let mut suspect_turn = true;
    for _round in 0..16 {
        if msg.is_empty() {
            break;
        }
        msg = if suspect_turn {
            suspect_cache.reconcile_step(&msg, &mut suspect_has, &mut suspect_missing)
        } else {
            witness_peer.reconcile_step(&msg, &mut witness_has, &mut witness_missing)
        };
        suspect_turn = !suspect_turn;
    }

    let critical_on_witness: BTreeSet<[u8; 32]> = witness_peer
        .records_in_range(
            &NegentropyBound::zero_min(),
            &NegentropyBound::infinity_max(),
        )
        .iter()
        .filter(|r| r.is_critical_accountability_event)
        .map(|r| r.event_id)
        .collect();

    // Events that witness_peer knows (`suspect_missing` or `witness_has`) that are critical civic records
    let mut omitted_critical: Vec<[u8; 32]> = suspect_missing
        .union(&witness_has)
        .copied()
        .filter(|id| critical_on_witness.contains(id))
        .collect();
    omitted_critical.sort();

    let censorship_confirmed = omitted_critical.len() >= min_omitted_threshold.max(1);
    CensorshipAuditReport {
        suspect_endpoint_id: suspect_endpoint_id.to_string(),
        omitted_critical_event_ids: omitted_critical,
        censorship_confirmed,
    }
}
