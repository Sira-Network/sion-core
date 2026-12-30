//! Bounded monotonic delta-sync cursor for background feed & alert workers (`SION-SPEC-04`, `#84`).

use serde::{Deserialize, Serialize};

pub const MIN_DELTA_BATCH_EVENTS: u16 = 1;
pub const MAX_DELTA_BATCH_EVENTS: u16 = 256;
pub const DEFAULT_DELTA_BATCH_EVENTS: u16 = 64;

/// Metadata extracted from a relay delta batch (never carries raw push payload text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaEventMeta {
    pub event_id_hex: String,
    pub created_at_utc: i64,
    pub epoch: u64,
}

/// Deterministic monotonic cursor preventing duplicate notifications on retry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaSyncCursor {
    pub since_utc: i64,
    pub last_epoch: u64,
    pub max_events: u16,
}

impl Default for DeltaSyncCursor {
    fn default() -> Self {
        Self {
            since_utc: 0,
            last_epoch: 0,
            max_events: DEFAULT_DELTA_BATCH_EVENTS,
        }
    }
}

impl DeltaSyncCursor {
    pub fn new(since_utc: i64, last_epoch: u64, max_events: u16) -> Self {
        Self {
            since_utc: since_utc.max(0),
            last_epoch,
            max_events: max_events.clamp(MIN_DELTA_BATCH_EVENTS, MAX_DELTA_BATCH_EVENTS),
        }
    }

    /// Filters events strictly newer than the cursor, enforces `max_events`, and advances
    /// `(since_utc, last_epoch)` monotonically without dropping equal-timestamp ties by epoch.
    pub fn advance_cursor(&mut self, events: &[DeltaEventMeta]) -> Vec<DeltaEventMeta> {
        let limit = self.max_events.clamp(MIN_DELTA_BATCH_EVENTS, MAX_DELTA_BATCH_EVENTS) as usize;
        let mut fresh: Vec<&DeltaEventMeta> = events
            .iter()
            .filter(|ev| {
                ev.epoch > self.last_epoch
                    || (ev.epoch == self.last_epoch && ev.created_at_utc > self.since_utc)
            })
            .collect();
        fresh.sort_by(|a, b| {
            a.epoch
                .cmp(&b.epoch)
                .then_with(|| a.created_at_utc.cmp(&b.created_at_utc))
                .then_with(|| a.event_id_hex.cmp(&b.event_id_hex))
        });
        let mut taken = Vec::with_capacity(fresh.len().min(limit));
        for ev in fresh.into_iter().take(limit) {
            if ev.epoch > self.last_epoch {
                self.last_epoch = ev.epoch;
            }
            if ev.created_at_utc > self.since_utc {
                self.since_utc = ev.created_at_utc;
            }
            taken.push(ev.clone());
        }
        taken
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_cursor_clamps_batch_and_deduplicates_retries() {
        let mut c = DeltaSyncCursor::new(100, 5, 9_999);
        assert_eq!(c.max_events, MAX_DELTA_BATCH_EVENTS);

        let batch = vec![
            DeltaEventMeta { event_id_hex: "aa".repeat(32), created_at_utc: 100, epoch: 5 },
            DeltaEventMeta { event_id_hex: "bb".repeat(32), created_at_utc: 101, epoch: 6 },
            DeltaEventMeta { event_id_hex: "cc".repeat(32), created_at_utc: 102, epoch: 7 },
        ];
        let out1 = c.advance_cursor(&batch);
        assert_eq!(out1.len(), 2);
        assert_eq!(c.last_epoch, 7);
        assert_eq!(c.since_utc, 102);

        // Retry yields zero duplicates
        let out2 = c.advance_cursor(&batch);
        assert!(out2.is_empty());
    }
}
