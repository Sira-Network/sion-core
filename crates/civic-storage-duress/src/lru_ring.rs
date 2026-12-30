use crate::errors::StorageDuressError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const BYTES_PER_MB: u64 = 1024 * 1024;

/// Retention priority tier inside the mobile micro-relay & Blossom ring-buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PinPriority {
    /// Transient social feed notes, ad creatives, and remote-ward media (evicted first).
    StandardTransient = 0,
    /// Local-ward active civic reports (`REPORTED` .. `LOCKED_SLA_ACTIVE`).
    LocalWardCivic = 1,
    /// Statutory breach or neighbor-vetoed fraud proof (`BREACHED_ESCALATED` / `FLAGGED_FRAUDULENT`).
    /// Never evicted by transient traffic unless the user explicitly shrinks total quota below pinned sum.
    ProtectedStatutoryEvidence = 2,
}

/// Metadata tracked for each cached Nostr event or NIP-B7 Blossom `SHA-256` media blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheItemMeta {
    pub key: String,
    pub size_bytes: u64,
    pub priority: PinPriority,
    pub last_access_tick: u64,
}

#[derive(Debug, Clone)]
struct StoredEntry {
    meta: CacheItemMeta,
    payload: Vec<u8>,
}

/// Byte-accurate, statutory-priority-aware LRU ring-buffer implementing the citizen's
/// `ResourceBudget.storage_quota_mb` slider (`50 MB ..= 15,360 MB`).
#[derive(Debug, Clone)]
pub struct LruStorageRing {
    quota_bytes: u64,
    used_bytes: u64,
    monotonic_tick: u64,
    evicted_total: u64,
    entries: HashMap<String, StoredEntry>,
}

impl LruStorageRing {
    /// Creates a ring-buffer capped at `quota_mb` megabytes.
    pub fn with_quota_mb(quota_mb: u32) -> Self {
        Self::with_quota_bytes(u64::from(quota_mb.max(1)) * BYTES_PER_MB)
    }

    /// Exact byte-granularity constructor (useful for deterministic unit tests and sub-MB LoRa caches).
    pub fn with_quota_bytes(quota_bytes: u64) -> Self {
        Self {
            quota_bytes: quota_bytes.max(1024),
            used_bytes: 0,
            monotonic_tick: 0,
            evicted_total: 0,
            entries: HashMap::new(),
        }
    }

    #[inline]
    pub fn quota_bytes(&self) -> u64 {
        self.quota_bytes
    }

    #[inline]
    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn evicted_total(&self) -> u64 {
        self.evicted_total
    }

    /// Inserts or replaces an item (`SHA-256` Blossom hash or Nostr event ID), evicting
    /// lowest-priority, least-recently-used entries first to honor `quota_bytes`.
    pub fn put(
        &mut self,
        key: impl Into<String>,
        payload: Vec<u8>,
        priority: PinPriority,
    ) -> Result<Vec<String>, StorageDuressError> {
        let key = key.into();
        let item_bytes = payload.len() as u64;
        if item_bytes > self.quota_bytes {
            return Err(StorageDuressError::ItemExceedsTotalQuota {
                item_bytes,
                quota_bytes: self.quota_bytes,
            });
        }

        if let Some(existing) = self.entries.remove(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(existing.meta.size_bytes);
        }

        let evicted_keys = self.evict_until_free(item_bytes, false)?;
        self.monotonic_tick += 1;

        let meta = CacheItemMeta {
            key: key.clone(),
            size_bytes: item_bytes,
            priority,
            last_access_tick: self.monotonic_tick,
        };
        self.used_bytes += item_bytes;
        self.entries.insert(key, StoredEntry { meta, payload });
        Ok(evicted_keys)
    }

    /// Retrieves a cached payload and bumps its monotonic LRU access tick.
    pub fn get(&mut self, key: &str) -> Option<&[u8]> {
        self.monotonic_tick += 1;
        let tick = self.monotonic_tick;
        let entry = self.entries.get_mut(key)?;
        entry.meta.last_access_tick = tick;
        Some(entry.payload.as_slice())
    }

    /// Read-only metadata inspection without mutating LRU order.
    pub fn peek_meta(&self, key: &str) -> Option<&CacheItemMeta> {
        self.entries.get(key).map(|e| &e.meta)
    }

    /// Dynamically updates the citizen's storage quota slider at runtime, immediately
    /// evicting excess items (including protected items only if physically unavoidable).
    pub fn resize_quota_bytes(&mut self, new_quota_bytes: u64) -> Result<Vec<String>, StorageDuressError> {
        self.quota_bytes = new_quota_bytes.max(1024);
        if self.used_bytes <= self.quota_bytes {
            return Ok(Vec::new());
        }
        self.evict_until_free(0, true)
    }

    fn evict_until_free(
        &mut self,
        incoming_bytes: u64,
        allow_protected_eviction_on_shrink: bool,
    ) -> Result<Vec<String>, StorageDuressError> {
        let mut evicted = Vec::new();
        while self.used_bytes + incoming_bytes > self.quota_bytes {
            // Find candidate with lowest (priority, last_access_tick)
            let victim_key = self
                .entries
                .values()
                .filter(|e| {
                    allow_protected_eviction_on_shrink
                        || e.meta.priority != PinPriority::ProtectedStatutoryEvidence
                })
                .min_by_key(|e| (e.meta.priority, e.meta.last_access_tick))
                .map(|e| e.meta.key.clone());

            let Some(k) = victim_key else {
                let needed_bytes = (self.used_bytes + incoming_bytes).saturating_sub(self.quota_bytes);
                return Err(StorageDuressError::ProtectedEvidenceQuotaFull { needed_bytes });
            };

            if let Some(removed) = self.entries.remove(&k) {
                self.used_bytes = self.used_bytes.saturating_sub(removed.meta.size_bytes);
                self.evicted_total += 1;
                evicted.push(k);
            }
        }
        Ok(evicted)
    }
}
