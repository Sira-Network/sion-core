//! # `bootstrap-cache-relay` (`strfry-civic-policy`)
//!
//! Line-buffered `JSONL` `writePolicy` event-sifter plugin for `strfry`:
//! - Fails closed on EVERY database error (never swallows SQLite failures).
//! - Verifies `NIP-01` canonical `event.id` and BIP-340 `event.sig`.
//! - Blocks `PRIVATE_TRANSPORT_ONLY` kinds (`3880`, `3881`, `3882`, `3885`).
//! - Blocks NIP-66 collision (`kind: 30166` carrying SION manifest JSON keys).
//! - Blocks India-targeted `kind: 30405` ads carrying `cashu_mint_url` (strict JSON + tag check).
//! - Blocks `NIP-09` (`kind: 5`) deletions targeting immutable civic records.
//! - Mandates valid 64-hex `nullifier` + `e` tag on `kind: 1018` poll votes.
//! - Keys `kind: 30880` lifecycle state strictly by `issue_id`, enforces `d == issue_id`,
//!   verifies real 196-byte Chaum-Pedersen DLEQ (bound to `scope_nullifier == H(ward|scope|Q)`),
//!   rejects duplicate reporter nullifiers, validates witness/vote public keys & signatures,
//!   and enforces optional `WARD_ADMIN_REGISTER_PUBKEYS` on officer transitions.

pub mod state_db;

use civic_accountability_engine::prelude::SignedDepartmentKeyRegistry;
use civic_accountability_engine::verify_embedded_accountability_proofs_strict;
use civic_compliance_core::legal_gateway::{extract_kind3883_replay_metadata, verify_kind3883_multisig};
use civic_crypto_frostr::zk_sigma_proofs::ResidencyMerkleDleqProof;
use civic_crypto_frostr::zk_unlinkable_v3::{
    verify_residency_proof_for_circuit_hex, verify_residency_proof_hex, ResidencyUnlinkableV3Proof,
};
use civic_ffi_core::nostr_event::{verify_nip01_event, Nip01SignedEvent};
use civic_types::kinds::validate_strfry_bounds;
use civic_types::prelude::{CivicEventKind, GroundIssueRecord, IssueStage};
use serde::{Deserialize, Serialize};
use state_db::{PersistedIssueState, PolicyStateDb};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Maximum forward clock skew (`300 seconds`) relative to `strfry` `receivedAt`.
pub const MAX_FUTURE_SKEW_SECS: i64 = 300;

/// Maximum backward drift (`30 days`) allowed for offline LoRa / BLE store-and-forward mules.
pub const MAX_OFFLINE_MESH_BACKDATE_SECS: i64 = 30 * 86_400;

/// Maximum backward drift (`3 years`, matching `strfry.conf`) for verified `SION_PUBLISHER_PUBKEYS`.
pub const MAX_AUTHORIZED_PUBLISHER_BACKDATE_SECS: i64 = 1_095 * 86_400;

/// Input JSONL line emitted by `strfry` to the `writePolicy` plugin's `stdin`.
#[derive(Debug, Clone, Deserialize)]
pub struct StrfryPluginInput {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub event: Nip01SignedEvent,
    #[serde(rename = "receivedAt")]
    pub received_at: i64,
    #[serde(rename = "sourceType", default)]
    pub source_type: String,
    #[serde(rename = "sourceInfo", default)]
    pub source_info: String,
    #[serde(default)]
    pub authed: Option<String>,
}

/// Output JSONL line printed by the `writePolicy` plugin to `stdout`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrfryPluginOutput {
    pub id: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub msg: String,
}

impl StrfryPluginOutput {
    pub fn accept(id: String) -> Self {
        Self {
            id,
            action: "accept".to_string(),
            msg: String::new(),
        }
    }

    pub fn reject(id: String, reason: impl Into<String>) -> Self {
        Self {
            id,
            action: "reject".to_string(),
            msg: format!("blocked: {}", reason.into()),
        }
    }
}

const MAX_POLICY_CACHE_ENTRIES: usize = 65_536;

/// Stateful `strfry` accountability policy engine (in-memory or SQLite-persistent).
#[derive(Debug, Default)]
pub struct CivicStrfryPolicyEngine {
    /// Event IDs of stored immutable civic accountability events (`30880`, `30881`, `30882`, `1068`, `1018`, `1040`).
    protected_event_ids: HashSet<String>,
    /// Keyed strictly by `issue_id` so a second pubkey cannot bypass monotonicity or transitions.
    issue_state_index: HashMap<String, PersistedIssueState>,
    /// Per-poll / per-issue spent ZK nullifiers `scope_id -> Set<nullifier_hex>`.
    spent_nullifiers: HashMap<String, HashSet<String>>,
    /// Poll event ID (lowercase 64-hex) -> pinned `ward_id` from `kind:1068`.
    poll_wards: HashMap<String, String>,
    /// Authoritative pinned per-ward Merkle roots (`WARD_MERKLE_ROOTS` + SQLite `ward_merkle_roots`).
    ward_merkle_roots: HashMap<String, [u8; 32]>,
    /// True if `WARD_MERKLE_ROOTS` env var was empty/malformed or DB write failed (blocks stale SQLite fallback).
    ward_merkle_roots_env_invalid: bool,
    /// Optional signed per-department registry re-verified on every request against `req.received_at`.
    signed_dept_registry: Option<SignedDepartmentKeyRegistry>,
    dept_registry_authorities: HashSet<String>,
    dept_registry_env_invalid: bool,
    dept_registry_max_version: u64,
    /// Optional static per-department authorized officer keys (used in unit tests).
    authorized_department_keys: Option<HashMap<String, HashSet<String>>>,
    /// Optional allowlist of authorized officer x-only pubkeys (`WARD_ADMIN_REGISTER_PUBKEYS`).
    authorized_officer_pubkeys: HashSet<String>,
    /// Allowlist of authorized moderation policy x-only pubkeys (`MODERATION_POLICY_PUBKEYS`).
    authorized_mod_pubkeys: HashSet<String>,
    /// Allowlist of authorized archival publisher x-only pubkeys (`SION_PUBLISHER_PUBKEYS`).
    authorized_publisher_pubkeys: HashSet<String>,
    /// M-of-N threshold for `kind:3883` (`MODERATION_POLICY_THRESHOLD`, clamped `>= 2`).
    mod_quorum: usize,
    /// In-memory `kind:3883` nonce & monotonic timestamp fallback when `db` is `None`.
    kind3883_nonces: HashMap<String, i64>,
    kind3883_monotonic: HashMap<(String, String), i64>,
    /// Optional SQLite backing store surviving relay restarts (`UC-23`).
    db: Option<PolicyStateDb>,
}

impl CivicStrfryPolicyEngine {
    pub fn new() -> Self {
        let mut s = Self::default();
        s.load_officer_keys_from_env();
        s.load_moderation_policy_from_env();
        s.load_authorized_publishers_from_env();
        s.load_ward_merkle_roots_from_env();
        s.load_dept_key_registry_from_env();
        s
    }

    /// Opens a crash-safe SQLite-backed policy engine so anti-deletion IDs, poll nullifiers,
    /// pinned ward Merkle roots, and `kind: 30880` stages survive `strfry` restarts.
    pub fn open_persistent(db_path: &Path) -> Result<Self, String> {
        let db = PolicyStateDb::open(db_path)?;
        let mut s = Self {
            db: Some(db),
            ..Self::default()
        };
        s.load_officer_keys_from_env();
        s.load_moderation_policy_from_env();
        s.load_authorized_publishers_from_env();
        s.load_ward_merkle_roots_from_env();
        s.load_dept_key_registry_from_env();
        Ok(s)
    }

    pub fn set_ward_merkle_root(&mut self, ward_id: &str, root: [u8; 32], now_utc: i64) -> Result<(), String> {
        let ward = ward_id.trim().to_string();
        if ward.is_empty() {
            return Err("ward_id cannot be empty".to_string());
        }
        if let Some(ref d) = self.db {
            d.put_ward_merkle_root(&ward, &root, now_utc)?;
        }
        self.ward_merkle_roots.insert(ward, root);
        Ok(())
    }

    pub fn set_authorized_department_keys(&mut self, keys: HashMap<String, HashSet<String>>) {
        self.authorized_department_keys = Some(keys);
    }

    pub fn set_signed_dept_key_registry(
        &mut self,
        registry: &SignedDepartmentKeyRegistry,
        authority_pubkeys: &HashSet<String>,
        now_utc: i64,
    ) -> Result<(), String> {
        let map = registry
            .verify_and_into_map(authority_pubkeys, now_utc)
            .map_err(|e| format!("invalid signed dept key registry: {e}"))?;
        if registry.registry_version < self.dept_registry_max_version {
            return Err(format!(
                "dept registry version rollback ({} < {})",
                registry.registry_version, self.dept_registry_max_version
            ));
        }
        if let Some(ref d) = self.db {
            d.check_and_update_dept_registry_version(registry.registry_version)?;
        }
        self.dept_registry_max_version = registry.registry_version;
        self.dept_registry_authorities = authority_pubkeys
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .collect();
        self.signed_dept_registry = Some(registry.clone());
        self.dept_registry_env_invalid = false;
        self.authorized_department_keys = Some(map);
        Ok(())
    }

    fn resolve_live_dept_keys(
        &self,
        now_utc: i64,
    ) -> Result<Option<HashMap<String, HashSet<String>>>, String> {
        if self.dept_registry_env_invalid {
            return Err("department key registry configuration invalid (fail-closed)".to_string());
        }
        if let Some(ref reg) = self.signed_dept_registry {
            let map = reg
                .verify_and_into_map(&self.dept_registry_authorities, now_utc)
                .map_err(|e| format!("signed dept key registry invalid at request time: {e}"))?;
            return Ok(Some(map));
        }
        Ok(self.authorized_department_keys.clone())
    }

    fn load_ward_merkle_roots_from_env(&mut self) {
        self.ward_merkle_roots_env_invalid = false;
        let Ok(raw) = std::env::var("WARD_MERKLE_ROOTS") else {
            return;
        };
        if raw.trim().is_empty() {
            // Explicitly-empty env MUST fail closed and never fall back to stale SQLite roots
            self.ward_merkle_roots.clear();
            self.ward_merkle_roots_env_invalid = true;
            return;
        }
        let mut parsed = HashMap::new();
        for entry in raw.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let Some((ward, root_hex)) = entry.split_once('=') else {
                self.ward_merkle_roots.clear();
                self.ward_merkle_roots_env_invalid = true;
                return;
            };
            let ward_t = ward.trim();
            let root_t = root_hex.trim();
            if ward_t.is_empty() || !is_lower_hex_len(root_t, 64) {
                self.ward_merkle_roots.clear();
                self.ward_merkle_roots_env_invalid = true;
                return;
            }
            let Ok(bytes) = hex::decode(root_t) else {
                self.ward_merkle_roots.clear();
                self.ward_merkle_roots_env_invalid = true;
                return;
            };
            let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                self.ward_merkle_roots.clear();
                self.ward_merkle_roots_env_invalid = true;
                return;
            };
            parsed.insert(ward_t.to_string(), arr);
        }
        if parsed.is_empty() {
            self.ward_merkle_roots.clear();
            self.ward_merkle_roots_env_invalid = true;
            return;
        }
        if let Some(ref d) = self.db {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|dur| dur.as_secs() as i64)
                .unwrap_or(0);
            for (w, r) in &parsed {
                if d.put_ward_merkle_root(w, r, now).is_err() {
                    self.ward_merkle_roots.clear();
                    self.ward_merkle_roots_env_invalid = true;
                    return;
                }
            }
        }
        self.ward_merkle_roots = parsed;
    }

    fn load_dept_key_registry_from_env(&mut self) {
        self.dept_registry_env_invalid = false;
        let raw_auth_opt = std::env::var("DEPT_REGISTRY_AUTHORITY_PUBKEYS").ok();
        let reg_json_opt = std::env::var("SIGNED_DEPT_KEY_REGISTRY_JSON").ok();

        let has_auth = raw_auth_opt.as_deref().is_some_and(|s| !s.trim().is_empty());
        let has_reg = reg_json_opt.as_deref().is_some_and(|s| !s.trim().is_empty());
        if !has_auth && !has_reg {
            return;
        }
        // If either is configured, both must be present and valid (fail closed).
        if !has_auth || !has_reg {
            self.dept_registry_env_invalid = true;
            return;
        }
        let mut authorities = HashSet::new();
        for part in raw_auth_opt.unwrap_or_default().split(',') {
            let k = part.trim().to_ascii_lowercase();
            if k.is_empty() {
                continue;
            }
            if !is_hex_len(&k, 64) {
                self.dept_registry_env_invalid = true;
                return;
            }
            authorities.insert(k);
        }
        if authorities.is_empty() {
            self.dept_registry_env_invalid = true;
            return;
        }
        let Ok(reg) =
            serde_json::from_str::<SignedDepartmentKeyRegistry>(&reg_json_opt.unwrap_or_default())
        else {
            self.dept_registry_env_invalid = true;
            return;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|dur| dur.as_secs() as i64)
            .unwrap_or(0);
        if self.set_signed_dept_key_registry(&reg, &authorities, now).is_err() {
            self.dept_registry_env_invalid = true;
        }
    }

    fn get_poll_ward(&self, poll_id: &str) -> Result<Option<String>, String> {
        if let Some(w) = self.poll_wards.get(poll_id) {
            return Ok(Some(w.clone()));
        }
        match &self.db {
            Some(d) => d.get_poll_ward(poll_id),
            None => Ok(None),
        }
    }

    fn put_poll_ward(&mut self, poll_id: &str, ward_id: &str) -> Result<(), String> {
        let pid = poll_id.to_ascii_lowercase();
        if let Some(ref d) = self.db {
            d.put_poll_ward(&pid, ward_id)?;
        }
        if self.poll_wards.len() >= MAX_POLICY_CACHE_ENTRIES && !self.poll_wards.contains_key(&pid) {
            if self.db.is_some() {
                self.poll_wards.clear();
            } else {
                return Err("in-memory poll_wards cache capacity reached".to_string());
            }
        }
        self.poll_wards.insert(pid, ward_id.to_string());
        Ok(())
    }

    fn get_ward_merkle_root(&self, ward_id: &str) -> Result<Option<[u8; 32]>, String> {
        if self.ward_merkle_roots_env_invalid {
            return Ok(None);
        }
        if let Some(root) = self.ward_merkle_roots.get(ward_id) {
            return Ok(Some(*root));
        }
        match &self.db {
            Some(d) => d.get_ward_merkle_root(ward_id),
            None => Ok(None),
        }
    }

    pub fn set_authorized_officer_pubkeys(&mut self, keys: HashSet<String>) {
        self.authorized_officer_pubkeys = keys
            .into_iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| is_hex_len(k, 64))
            .collect();
    }

    pub fn set_moderation_policy(&mut self, keys: HashSet<String>, quorum: usize) {
        self.authorized_mod_pubkeys = keys
            .into_iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| is_hex_len(k, 64))
            .collect();
        self.mod_quorum = quorum.max(2);
    }

    fn load_officer_keys_from_env(&mut self) {
        let mut parsed = HashSet::new();
        if let Ok(raw) = std::env::var("WARD_ADMIN_REGISTER_PUBKEYS") {
            for part in raw.split(',') {
                let k = part.trim().to_ascii_lowercase();
                if k.is_empty() {
                    continue;
                }
                if !is_hex_len(&k, 64) {
                    // Fail closed on ANY malformed entry
                    self.authorized_officer_pubkeys.clear();
                    return;
                }
                parsed.insert(k);
            }
        }
        self.authorized_officer_pubkeys = parsed;
    }

    fn load_moderation_policy_from_env(&mut self) {
        self.mod_quorum = 2;
        let mut parsed_keys = HashSet::new();
        if let Ok(raw) = std::env::var("MODERATION_POLICY_PUBKEYS") {
            for part in raw.split(',') {
                let k = part.trim().to_ascii_lowercase();
                if k.is_empty() {
                    continue;
                }
                if !is_hex_len(&k, 64) {
                    // Fail closed on ANY malformed entry
                    self.authorized_mod_pubkeys.clear();
                    return;
                }
                parsed_keys.insert(k);
            }
        }
        if let Ok(raw) = std::env::var("MODERATION_POLICY_THRESHOLD") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                match trimmed.parse::<usize>() {
                    Ok(q) if q >= 2 => self.mod_quorum = q,
                    _ => {
                        // Fail closed on invalid or <2 threshold
                        self.authorized_mod_pubkeys.clear();
                        return;
                    }
                }
            }
        }
        self.authorized_mod_pubkeys = parsed_keys;
    }

    pub fn set_authorized_publisher_pubkeys(&mut self, pubkeys: HashSet<String>) {
        self.authorized_publisher_pubkeys = pubkeys
            .into_iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| is_hex_len(k, 64))
            .collect();
    }

    fn load_authorized_publishers_from_env(&mut self) {
        let mut parsed = HashSet::new();
        if let Ok(raw) = std::env::var("SION_PUBLISHER_PUBKEYS") {
            for part in raw.split(',') {
                let k = part.trim().to_ascii_lowercase();
                if k.is_empty() {
                    continue;
                }
                if !is_hex_len(&k, 64) {
                    // Fail closed on ANY malformed entry
                    self.authorized_publisher_pubkeys.clear();
                    return;
                }
                parsed.insert(k);
            }
        }
        self.authorized_publisher_pubkeys = parsed;
    }

    fn is_protected_event(&self, event_id: &str) -> Result<bool, String> {
        if self.protected_event_ids.contains(event_id) {
            return Ok(true);
        }
        match &self.db {
            Some(d) => d.is_protected(event_id),
            None => Ok(false),
        }
    }

    fn mark_protected(&mut self, event_id: &str) -> Result<(), String> {
        if let Some(ref d) = self.db {
            d.insert_protected(event_id)?;
        }
        if self.protected_event_ids.len() >= MAX_POLICY_CACHE_ENTRIES
            && !self.protected_event_ids.contains(event_id)
        {
            if self.db.is_some() {
                self.protected_event_ids.clear();
            } else {
                return Err("in-memory protected_event_ids cache capacity reached".to_string());
            }
        }
        self.protected_event_ids.insert(event_id.to_string());
        Ok(())
    }

    fn get_issue_state(&self, issue_id: &str) -> Result<Option<PersistedIssueState>, String> {
        if let Some(st) = self.issue_state_index.get(issue_id) {
            return Ok(Some(*st));
        }
        match &self.db {
            Some(d) => d.get_issue_state(issue_id),
            None => Ok(None),
        }
    }

    fn put_issue_state(&mut self, state: PersistedIssueState, issue_id: &str) -> Result<(), String> {
        let prev = match self.issue_state_index.get(issue_id).copied() {
            Some(st) => Some(st),
            None => match &self.db {
                Some(d) => d.get_issue_state(issue_id)?,
                None => None,
            },
        };
        let merged = PersistedIssueState {
            last_created_at: state.last_created_at,
            last_stage: state.last_stage,
            silent_on_breach: prev.is_some_and(|p| p.silent_on_breach) || state.silent_on_breach,
            sla_deadline_utc: prev
                .and_then(|p| p.sla_deadline_utc)
                .or(state.sla_deadline_utc),
            timely_official_response_seen: prev.is_some_and(|p| p.timely_official_response_seen)
                || state.timely_official_response_seen,
        };
        if let Some(ref d) = self.db {
            d.put_issue_state(
                issue_id,
                merged.last_created_at,
                merged.last_stage,
                merged.silent_on_breach,
                merged.sla_deadline_utc,
                merged.timely_official_response_seen,
            )?;
        }
        if self.issue_state_index.len() >= MAX_POLICY_CACHE_ENTRIES
            && !self.issue_state_index.contains_key(issue_id)
        {
            if self.db.is_some() {
                self.issue_state_index.clear();
            } else {
                return Err("in-memory issue_state_index cache capacity reached".to_string());
            }
        }
        self.issue_state_index.insert(issue_id.to_string(), merged);
        Ok(())
    }

    fn record_nullifier_once(&mut self, scope_id: &str, nullifier_hex: &str) -> Result<bool, String> {
        let scope = scope_id.to_ascii_lowercase();
        let nul = nullifier_hex.to_ascii_lowercase();
        if let Some(ref d) = self.db {
            let inserted = d.insert_nullifier(&scope, &nul)?;
            if inserted {
                if self.spent_nullifiers.len() >= MAX_POLICY_CACHE_ENTRIES
                    && !self.spent_nullifiers.contains_key(&scope)
                {
                    self.spent_nullifiers.clear();
                }
                let set = self.spent_nullifiers.entry(scope).or_default();
                if set.len() < MAX_POLICY_CACHE_ENTRIES {
                    set.insert(nul);
                }
            }
            Ok(inserted)
        } else {
            if self.spent_nullifiers.len() >= MAX_POLICY_CACHE_ENTRIES
                && !self.spent_nullifiers.contains_key(&scope)
            {
                return Err("in-memory spent_nullifiers cache capacity reached".to_string());
            }
            let set = self.spent_nullifiers.entry(scope).or_default();
            if set.len() >= MAX_POLICY_CACHE_ENTRIES && !set.contains(&nul) {
                return Err("in-memory spent_nullifiers scope capacity reached".to_string());
            }
            Ok(set.insert(nul))
        }
    }

    /// Evaluates one raw JSONL line from `strfry` and returns a minified JSONL response string.
    pub fn evaluate_jsonl_line(&mut self, line: &str) -> Result<String, String> {
        let input: StrfryPluginInput =
            serde_json::from_str(line).map_err(|e| format!("invalid strfry JSONL: {e}"))?;
        let out = self.evaluate_request(&input);
        serde_json::to_string(&out).map_err(|e| e.to_string())
    }

    pub fn evaluate_request(&mut self, req: &StrfryPluginInput) -> StrfryPluginOutput {
        let ev = &req.event;
        if req.msg_type != "new" {
            return StrfryPluginOutput::reject(ev.id.clone(), "unsupported strfry request type");
        }

        // 1. Cryptographic NIP-01 ID & BIP-340 Schnorr signature check
        if let Err(e) = verify_nip01_event(ev) {
            return StrfryPluginOutput::reject(ev.id.clone(), format!("invalid signature: {e}"));
        }

        // 1b. Enforce strfry wire bounds
        if let Err(e) = validate_strfry_bounds(&ev.content, &ev.tags) {
            return StrfryPluginOutput::reject(ev.id.clone(), format!("wire bounds violated: {e}"));
        }

        // 2. Clock-skew & anti-backdating check
        if ev.created_at > req.received_at + MAX_FUTURE_SKEW_SECS {
            return StrfryPluginOutput::reject(
                ev.id.clone(),
                "event timestamp too far in the future (>300s)",
            );
        }
        let max_backdate = if self
            .authorized_publisher_pubkeys
            .contains(&ev.pubkey.to_ascii_lowercase())
        {
            MAX_AUTHORIZED_PUBLISHER_BACKDATE_SECS
        } else {
            MAX_OFFLINE_MESH_BACKDATE_SECS
        };
        if ev.created_at < req.received_at - max_backdate {
            return StrfryPluginOutput::reject(
                ev.id.clone(),
                if max_backdate == MAX_AUTHORIZED_PUBLISHER_BACKDATE_SECS {
                    "event backdated beyond 3-year authorized publisher archive window"
                } else {
                    "event backdated beyond 30-day offline LoRa/BLE store-and-forward window"
                },
            );
        }

        // 2b. Block private-transport-only kinds (`3880`, `3881`, `3882`, `3885`) on public relays
        if CivicEventKind::from_u16(ev.kind).is_some_and(CivicEventKind::is_private_transport_only) {
            return StrfryPluginOutput::reject(
                ev.id.clone(),
                format!(
                    "PRIVATE_TRANSPORT_ONLY: kind:{} is forbidden on public strfry relays",
                    ev.kind
                ),
            );
        }

        // 2b-ii. Fail-closed M-of-N multisig gate on public `kind:3883` ScopedWithholdingNotice
        if ev.kind == CivicEventKind::ScopedWithholdingNotice.as_u16() {
            if let Err(e) = verify_kind3883_multisig(
                &ev.id,
                ev.created_at,
                &ev.content,
                &ev.tags,
                &self.authorized_mod_pubkeys,
                self.mod_quorum.max(2),
                req.received_at,
            ) {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    format!("kind:3883 rejected: {e}"),
                );
            }
            let (nonce, jur, targets, exp) = match extract_kind3883_replay_metadata(&ev.tags) {
                Ok(m) => m,
                Err(e) => {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        format!("kind:3883 replay metadata rejected: {e}"),
                    );
                }
            };
            if let Some(ref db) = self.db {
                if let Err(e) =
                    db.record_kind3883_replay(&nonce, exp, &jur, &targets, ev.created_at, req.received_at)
                {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        format!("kind:3883 rejected: {e}"),
                    );
                }
            } else {
                self.kind3883_nonces.retain(|_, e| *e >= req.received_at);
                if self.kind3883_nonces.contains_key(&nonce) {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "kind:3883 rejected: replayed nonce",
                    );
                }
                for target in &targets {
                    if let Some(prev_ts) = self.kind3883_monotonic.get(&(target.clone(), jur.clone())) {
                        if ev.created_at <= *prev_ts {
                            return StrfryPluginOutput::reject(
                                ev.id.clone(),
                                "kind:3883 rejected: non-monotonic created_at",
                            );
                        }
                    }
                }
                if self.kind3883_nonces.len() >= 16_384 {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "kind:3883 rejected: nonce cache full",
                    );
                }
                self.kind3883_nonces.insert(nonce, exp);
                for target in targets {
                    self.kind3883_monotonic.insert((target, jur.clone()), ev.created_at);
                }
            }
            return StrfryPluginOutput::accept(ev.id.clone());
        }

        // 2c. Prevent NIP-66 collision via strict JSON parsing (catches whitespace/unicode escapes)
        if ev.kind == CivicEventKind::LegacyMobileNodeManifest.as_u16() {
            if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&ev.content) {
                if map.contains_key("geohash_shards")
                    || map.contains_key("max_thermal_celsius_tenths")
                    || map.contains_key("cashu_mint_url")
                    || map.contains_key("budget")
                {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "KIND_COLLISION: SION MobileNodeManifest must use kind:33885 (30166 is reserved for NIP-66)",
                    );
                }
            }
        }

        // 2d. Enforce India INR rail on kind:30405 campaigns (strict JSON + tag check; reject malformed JSON)
        if ev.kind == CivicEventKind::CivicAdCampaign.as_u16() {
            let v = match serde_json::from_str::<serde_json::Value>(&ev.content) {
                Ok(serde_json::Value::Object(m)) => m,
                _ => {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "malformed kind:30405 ad campaign JSON payload",
                    );
                }
            };
            let region_india = v
                .get("region")
                .and_then(|x| x.as_str())
                .is_some_and(is_india_region)
                || ev.tags.iter().any(|t| {
                    t.first().map(String::as_str) == Some("region")
                        && t.get(1).is_some_and(|r| is_india_region(r))
                });
            let geo_india = v
                .get("target_geohash_prefix")
                .and_then(|x| x.as_str())
                .is_some_and(is_india_geohash_prefix)
                || v.get("target_geohash_prefixes")
                    .and_then(|x| x.as_array())
                    .is_some_and(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str())
                            .any(is_india_geohash_prefix)
                    })
                || ev.tags.iter().any(|t| {
                    t.first().map(String::as_str) == Some("g")
                        && t.get(1).is_some_and(|g| is_india_geohash_prefix(g))
                });
            let has_cashu = v
                .get("cashu_mint_url")
                .and_then(|x| x.as_str())
                .is_some_and(|s| !s.trim().is_empty())
                || ev.tags.iter().any(|t| {
                    matches!(
                        t.first().map(String::as_str),
                        Some("cashu_mint_url") | Some("mint")
                    ) && t.get(1).is_some_and(|s| !s.trim().is_empty())
                });
            if (region_india || geo_india) && has_cashu {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    "INDIA_INR_ONLY: kind:30405 campaigns targeting India must not include cashu_mint_url",
                );
            }
        }

        // 3. Anti-Deletion Shield: block NIP-09 (`kind: 5`) targeting immutable civic records
        if ev.kind == CivicEventKind::DeletionRequest.as_u16() {
            for tag in &ev.tags {
                if tag.first().map(String::as_str) == Some("e") {
                    if let Some(target_id) = tag.get(1) {
                        let target_norm = target_id.trim().to_ascii_lowercase();
                        match self.is_protected_event(&target_norm) {
                            Ok(true) => {
                                return StrfryPluginOutput::reject(
                                    ev.id.clone(),
                                    "immutable civic accountability records cannot be deleted via NIP-09",
                                );
                            }
                            Ok(false) => {}
                            Err(_) => {
                                return StrfryPluginOutput::reject(
                                    ev.id.clone(),
                                    "policy state store error during anti-deletion check",
                                );
                            }
                        }
                    }
                }
                if tag.first().map(String::as_str) == Some("a") {
                    if let Some(coord) = tag.get(1) {
                        if let Some((kind_prefix, _)) = coord.split_once(':') {
                            if !kind_prefix.is_empty()
                                && kind_prefix.bytes().all(|b| b.is_ascii_digit())
                                && !kind_prefix.starts_with('0')
                            {
                                if let Ok(k_num) = kind_prefix.parse::<u16>() {
                                    if CivicEventKind::from_u16(k_num)
                                        .is_some_and(CivicEventKind::is_immutable_accountability_record)
                                    {
                                        return StrfryPluginOutput::reject(
                                            ev.id.clone(),
                                            "immutable civic addressable kinds (30880..30882) reject NIP-09 deletion",
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return StrfryPluginOutput::accept(ev.id.clone());
        }

        // 4a. Record `kind: 1068` poll ward binding when present
        if ev.kind == CivicEventKind::PollDefinition.as_u16() {
            if let Some(ward_id) = Self::find_tag_val(&ev.tags, "ward") {
                if !ward_id.trim().is_empty() && self.put_poll_ward(&ev.id, ward_id.trim()).is_err() {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "policy state store error recording poll ward",
                    );
                }
            }
            if self.mark_protected(&ev.id).is_err() {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    "policy state store error protecting poll event",
                );
            }
            return StrfryPluginOutput::accept(ev.id.clone());
        }

        // 4. NIP-88 Poll Response (`kind: 1018`) — REQUIRE strict lowercase e + nullifier + 712B ResidencyMerkleDleqProof
        if ev.kind == CivicEventKind::PollResponse.as_u16() {
            let poll_id = Self::find_tag_val(&ev.tags, "e");
            let nullifier = Self::find_tag_val(&ev.tags, "nullifier");
            let (Some(pid), Some(nul)) = (poll_id, nullifier) else {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    "NIP-88 poll response requires both 'e' and 'nullifier' tags",
                );
            };
            if !is_lower_hex_len(pid, 64) || !is_lower_hex_len(nul, 64) {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    "NIP-88 'e' and 'nullifier' tags must be strict lowercase 64-char hex",
                );
            }
            let allow_unpinned_dev = std::env::var("ALLOW_UNPINNED_WARD_ROOTS_DEV")
                .is_ok_and(|v| v == "1");
            let ward_tag = Self::find_tag_val(&ev.tags, "ward");
            let proof_tag = Self::find_tag_val(&ev.tags, "residency_proof");

            // Bind vote ward to referenced kind:1068 poll's ward when known
            let expected_poll_ward = match self.get_poll_ward(pid) {
                Ok(w) => w,
                Err(_) => {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "policy state store error reading poll ward binding",
                    );
                }
            };
            if let Some(ref exp_ward) = expected_poll_ward {
                if ward_tag != Some(exp_ward.as_str()) {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "NIP-88 vote ward tag does not match referenced poll ward",
                    );
                }
            }

            let effective_ward = ward_tag.or(expected_poll_ward.as_deref());
            let has_any_pinned_roots = !self.ward_merkle_roots.is_empty();
            if let (Some(ward_id), Some(proof_hex)) = (effective_ward, proof_tag) {
                let pinned = match self.get_ward_merkle_root(ward_id) {
                    Ok(r) => r,
                    Err(_) => {
                        return StrfryPluginOutput::reject(
                            ev.id.clone(),
                            "policy state store error reading ward merkle root",
                        );
                    }
                };
                let Some(root_arr) = pinned else {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "WARD_MERKLE_ROOTS not pinned for poll ward (fail-closed)",
                    );
                };
                let nul_bytes = hex::decode(nul).unwrap_or_default();
                let Ok(nul_arr) = <[u8; 32]>::try_from(nul_bytes.as_slice()) else {
                    return StrfryPluginOutput::reject(ev.id.clone(), "malformed poll nullifier");
                };
                if let Err(e) = verify_residency_proof_hex(proof_hex, ward_id, pid, &root_arr, &nul_arr) {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        format!("invalid NIP-88 ZK residency proof: {e}"),
                    );
                }
            } else if !allow_unpinned_dev
                || has_any_pinned_roots
                || expected_poll_ward.is_some()
                || self.ward_merkle_roots_env_invalid
            {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    "NIP-88 poll response requires 'ward' and 'residency_proof' (v3 432B unlinkable or v2 712B Merkle+DLEQ) tags",
                );
            }
            match self.record_nullifier_once(pid, nul) {
                Ok(true) => {}
                Ok(false) => {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "duplicate ZK-Residency nullifier already voted on this NIP-88 poll",
                    );
                }
                Err(_) => {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "policy state store error recording poll nullifier",
                    );
                }
            }
            if self.mark_protected(&ev.id).is_err() {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    "policy state store error protecting poll vote",
                );
            }
            return StrfryPluginOutput::accept(ev.id.clone());
        }

        // 5. `kind: 30880` Ground Issue Accountability State Machine, Real ZK DLEQ & Monotonicity Gate
        if ev.kind == CivicEventKind::GroundIssueLifecycle.as_u16() {
            let record: GroundIssueRecord = match serde_json::from_str(&ev.content) {
                Ok(r) => r,
                Err(e) => {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        format!("malformed kind:30880 JSON payload: {e}"),
                    )
                }
            };
            if let Err(e) = record.validate() {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    format!("statutory quorum/schema violation: {e}"),
                );
            }
            if let Some(d_tag) = Self::find_tag_val(&ev.tags, "d") {
                if d_tag != record.issue_id {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "kind:30880 'd' tag must equal record.issue_id",
                    );
                }
            } else {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    "kind:30880 requires matching 'd' tag",
                );
            }

            // Resolve authoritative pinned ward Merkle root (fail closed unless ALLOW_UNPINNED_WARD_ROOTS_DEV=1)
            let allow_unpinned_dev = std::env::var("ALLOW_UNPINNED_WARD_ROOTS_DEV")
                .is_ok_and(|v| v == "1");
            let pinned_root = match self.get_ward_merkle_root(&record.ward_id) {
                Ok(r) => r,
                Err(_) => {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "policy state store error reading ward merkle root",
                    );
                }
            };
            if !is_lower_hex_len(&record.reporter_zk_proof.ward_merkle_root_hex, 64)
                || !is_lower_hex_len(&record.reporter_zk_proof.issue_nullifier_hex, 64)
            {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    "reporter ZK-Residency root/nullifier must be strict lowercase 64-char hex",
                );
            }
            let root_bytes = hex::decode(&record.reporter_zk_proof.ward_merkle_root_hex).unwrap_or_default();
            let nul_bytes = hex::decode(&record.reporter_zk_proof.issue_nullifier_hex).unwrap_or_default();
            let (Ok(claimed_root_arr), Ok(nul_arr)) = (
                <[u8; 32]>::try_from(root_bytes.as_slice()),
                <[u8; 32]>::try_from(nul_bytes.as_slice()),
            ) else {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    "malformed ZK-Residency root/nullifier hex",
                );
            };
            let effective_root = match pinned_root {
                Some(r) => {
                    if r != claimed_root_arr {
                        return StrfryPluginOutput::reject(
                            ev.id.clone(),
                            "reporter ward_merkle_root_hex does not match relay-pinned WARD_MERKLE_ROOTS",
                        );
                    }
                    r
                }
                None if allow_unpinned_dev && !self.ward_merkle_roots_env_invalid => claimed_root_arr,
                None => {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "WARD_MERKLE_ROOTS not pinned for ward (fail-closed)",
                    );
                }
            };

            // Enforce strict circuit_id binding: v3 -> 864 hex, v2 (or allowed dev) -> 1424 hex
            let p_hex = &record.reporter_zk_proof.ultraplonk_proof_hex;
            if !is_lower_hex_len(p_hex, ResidencyUnlinkableV3Proof::WIRE_BYTES * 2)
                && !is_lower_hex_len(p_hex, ResidencyMerkleDleqProof::WIRE_BYTES * 2)
            {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    "ZK-Residency proof must be strict lowercase 864-hex (v3 unlinkable) or 1424-hex (v2 Merkle+DLEQ)",
                );
            }
            if let Err(e) = verify_residency_proof_for_circuit_hex(
                &record.reporter_zk_proof.circuit_id,
                allow_unpinned_dev,
                p_hex,
                &record.ward_id,
                &record.issue_id,
                &effective_root,
                &nul_arr,
            ) {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    format!("invalid ZK-Residency proof: {e}"),
                );
            }

            let live_dept_keys = match self.resolve_live_dept_keys(req.received_at) {
                Ok(m) => m,
                Err(e) => {
                    return StrfryPluginOutput::reject(ev.id.clone(), e);
                }
            };

            // Verify real BIP-340 signatures, unique nullifiers/pubkeys, radii, Trap 1/2/4 signatures,
            // active-liability & department authorization, AND witness/voter 712B ResidencyMerkleDleqProofs.
            let verify_root = if pinned_root.is_some() {
                Some(&effective_root)
            } else {
                None
            };
            if let Err(e) = verify_embedded_accountability_proofs_strict(
                &record,
                verify_root,
                live_dept_keys.as_ref(),
            ) {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    format!("invalid embedded accountability proof: {e}"),
                );
            }

            // Wave 16/18: Fail-closed officer allowlist check for official transitions
            // AND any embedded Trap 1 / Trap 2 / Trap 4 official pubkey when no signed dept registry is loaded.
            let allow_unauth_dev = std::env::var("ALLOW_UNAUTHENTICATED_OFFICERS_DEV")
                .is_ok_and(|v| v == "1");
            if matches!(
                record.stage,
                IssueStage::PendingVerification | IssueStage::BottleneckTagged
            ) {
                let ev_pk_low = ev.pubkey.to_ascii_lowercase();
                let auth_by_static = self.authorized_officer_pubkeys.contains(&ev_pk_low);
                let auth_by_dept = live_dept_keys
                    .as_ref()
                    .is_some_and(|m| m.values().any(|s| s.contains(&ev_pk_low)));
                let any_configured =
                    !self.authorized_officer_pubkeys.is_empty() || live_dept_keys.is_some();
                if !any_configured {
                    if !allow_unauth_dev {
                        return StrfryPluginOutput::reject(
                            ev.id.clone(),
                            "WARD_ADMIN_REGISTER_PUBKEYS / SIGNED_DEPT_KEY_REGISTRY_JSON not configured (fail-closed)",
                        );
                    }
                } else if !auth_by_static && !auth_by_dept {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "unauthorized officer pubkey for official stage transition",
                    );
                }
            }
            if live_dept_keys.is_none() {
                let mut embedded_official_pks: Vec<&str> = Vec::new();
                for j in &record.jurisdictions {
                    if let Some(p) = &j.untag_proof {
                        embedded_official_pks.push(p.official_pubkey_hex.as_str());
                    }
                }
                if let Some(bn) = &record.current_bottleneck {
                    embedded_official_pks.push(bn.tagged_by_pubkey_hex.as_str());
                }
                if let Some(cl) = &record.official_resolution_claim {
                    embedded_official_pks.push(cl.official_pubkey_hex.as_str());
                }
                if !embedded_official_pks.is_empty() {
                    if self.authorized_officer_pubkeys.is_empty() {
                        if !allow_unauth_dev {
                            return StrfryPluginOutput::reject(
                                ev.id.clone(),
                                "official proof pubkey rejected: WARD_ADMIN_REGISTER_PUBKEYS / SIGNED_DEPT_KEY_REGISTRY_JSON not configured",
                            );
                        }
                    } else if let Some(unauth_pk) = embedded_official_pks
                        .into_iter()
                        .find(|pk| !self.authorized_officer_pubkeys.contains(*pk))
                    {
                        return StrfryPluginOutput::reject(
                            ev.id.clone(),
                            format!("unauthorized embedded official pubkey: {unauth_pk}"),
                        );
                    }
                }
            }

            let prev_state = match self.get_issue_state(&record.issue_id) {
                Ok(s) => s,
                Err(_) => {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "policy state store error reading issue state",
                    );
                }
            };

            // Require sla_deadline_utc on locked/downstream stages and pin it immutably once set.
            if matches!(
                record.stage,
                IssueStage::LockedSlaActive
                    | IssueStage::BottleneckTagged
                    | IssueStage::BreachedEscalated
                    | IssueStage::PendingVerification
                    | IssueStage::FlaggedFraudulent
            ) && record.sla_deadline_utc.is_none()
            {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    "sla_deadline_utc is required for locked or post-lock stages",
                );
            }
            if let Some(prev) = prev_state {
                if let Some(pinned_dl) = prev.sla_deadline_utc {
                    if record.sla_deadline_utc != Some(pinned_dl) {
                        return StrfryPluginOutput::reject(
                            ev.id.clone(),
                            "sla_deadline_utc is immutable once locked and cannot be cleared or altered",
                        );
                    }
                }
            }

            let effective_deadline = prev_state
                .and_then(|p| p.sla_deadline_utc)
                .or(record.sla_deadline_utc);
            let has_official_action = record.current_bottleneck.is_some()
                || record.official_resolution_claim.is_some()
                || record.jurisdictions.iter().any(|j| j.untag_proof.is_some());
            // Timeliness is determined strictly from relay-observed `req.received_at <= deadline`,
            // never self-asserted official timestamps (defeats post-deadline backdating).
            let timely_now =
                has_official_action && effective_deadline.is_some_and(|dl| req.received_at <= dl);
            let timely_seen =
                prev_state.is_some_and(|p| p.timely_official_response_seen) || timely_now;

            if let Some(deadline) = effective_deadline {
                let past_deadline_or_breached = req.received_at > deadline
                    || ev.created_at > deadline
                    || record.stage == IssueStage::BreachedEscalated;
                if past_deadline_or_breached && !timely_seen && !record.official_silent_on_breach {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "official_silent_on_breach must be true when SLA deadline passed with no timely relay-observed official response",
                    );
                }
            }

            let mut next_silent = record.official_silent_on_breach;
            let mut is_initial_create = false;
            if let Some(prev) = prev_state {
                if ev.created_at <= prev.last_created_at {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "backdated or equal-timestamp kind:30880 replacement rejected",
                    );
                }
                if record.stage != prev.last_stage
                    && !prev.last_stage.can_transition_to(record.stage)
                {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        format!(
                            "illegal statutory transition from {} to {}",
                            prev.last_stage.as_str(),
                            record.stage.as_str()
                        ),
                    );
                }
                if prev.silent_on_breach && !record.official_silent_on_breach {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "official_silent_on_breach is monotonic and cannot revert to false",
                    );
                }
                next_silent = prev.silent_on_breach || record.official_silent_on_breach;
            } else {
                if record.stage != IssueStage::Reported {
                    return StrfryPluginOutput::reject(
                        ev.id.clone(),
                        "initial kind:30880 event must enter in REPORTED stage",
                    );
                }
                is_initial_create = true;
            }

            let next_state = PersistedIssueState {
                last_created_at: ev.created_at,
                last_stage: record.stage,
                silent_on_breach: next_silent,
                sla_deadline_utc: effective_deadline,
                timely_official_response_seen: timely_seen,
            };
            if is_initial_create {
                let scope = format!("create:{}", record.issue_id).to_ascii_lowercase();
                let nul = record.reporter_zk_proof.issue_nullifier_hex.to_ascii_lowercase();
                if let Some(ref d) = self.db {
                    match d.commit_initial_issue_atomic(&record.issue_id, &ev.id, &scope, &nul, next_state) {
                        Ok(true) => {
                            if self.issue_state_index.len() >= MAX_POLICY_CACHE_ENTRIES {
                                self.issue_state_index.clear();
                            }
                            self.issue_state_index.insert(record.issue_id.clone(), next_state);
                            if self.protected_event_ids.len() >= MAX_POLICY_CACHE_ENTRIES {
                                self.protected_event_ids.clear();
                            }
                            self.protected_event_ids.insert(ev.id.clone());
                            if self.spent_nullifiers.len() >= MAX_POLICY_CACHE_ENTRIES
                                && !self.spent_nullifiers.contains_key(&scope)
                            {
                                self.spent_nullifiers.clear();
                            }
                            let set = self.spent_nullifiers.entry(scope).or_default();
                            if set.len() < MAX_POLICY_CACHE_ENTRIES {
                                set.insert(nul);
                            }
                        }
                        Ok(false) => {
                            return StrfryPluginOutput::reject(
                                ev.id.clone(),
                                "duplicate reporter ZK nullifier for issue creation",
                            );
                        }
                        Err(_) => {
                            return StrfryPluginOutput::reject(
                                ev.id.clone(),
                                "policy state store error committing initial issue",
                            );
                        }
                    }
                } else {
                    if self.spent_nullifiers.get(&scope).is_some_and(|s| s.contains(&nul)) {
                        return StrfryPluginOutput::reject(
                            ev.id.clone(),
                            "duplicate reporter ZK nullifier for issue creation",
                        );
                    }
                    if self.put_issue_state(next_state, &record.issue_id).is_err()
                        || self.mark_protected(&ev.id).is_err()
                    {
                        return StrfryPluginOutput::reject(
                            ev.id.clone(),
                            "policy state store error persisting issue state",
                        );
                    }
                    if self.record_nullifier_once(&scope, &nul).is_err() {
                        return StrfryPluginOutput::reject(
                            ev.id.clone(),
                            "policy state store error recording issue nullifier",
                        );
                    }
                }
            } else if self.put_issue_state(next_state, &record.issue_id).is_err()
                || self.mark_protected(&ev.id).is_err()
            {
                return StrfryPluginOutput::reject(
                    ev.id.clone(),
                    "policy state store error persisting issue state",
                );
            }
            return StrfryPluginOutput::accept(ev.id.clone());
        }

        // Record any other immutable civic kinds (`30881`, `30882`, `1068`, `1040`) as protected
        if CivicEventKind::from_u16(ev.kind)
            .is_some_and(CivicEventKind::is_immutable_accountability_record)
            && self.mark_protected(&ev.id).is_err()
        {
            return StrfryPluginOutput::reject(
                ev.id.clone(),
                "policy state store error protecting civic event",
            );
        }

        StrfryPluginOutput::accept(ev.id.clone())
    }

    fn find_tag_val<'a>(tags: &'a [Vec<String>], key: &str) -> Option<&'a str> {
        tags.iter()
            .find(|t| t.first().map(String::as_str) == Some(key))
            .and_then(|t| t.get(1))
            .map(String::as_str)
    }
}

fn is_hex_len(s: &str, expected_chars: usize) -> bool {
    s.len() == expected_chars && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_lower_hex_len(s: &str, expected_chars: usize) -> bool {
    s.len() == expected_chars && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_india_region(r: &str) -> bool {
    let up = r.trim().to_ascii_uppercase();
    matches!(up.as_str(), "IN" | "IND" | "INDIA" | "356") || up.starts_with("IN-")
}

fn is_india_geohash_prefix(g: &str) -> bool {
    let low = g.trim().to_ascii_lowercase();
    if low == "t" || low == "w" {
        return true;
    }
    [
        "t4", "t5", "t6", "t7", "t9", "td", "te", "tf", "tg", "ts", "tt", "tu", "tv", "tw", "tx",
        "w4", "w5", "wh",
    ]
    .iter()
    .any(|p| low.starts_with(p))
}

#[cfg(test)]
mod publisher_backdate_tests {
    use super::*;
    use civic_ffi_core::nostr_event::sign_ephemeral_nip01_event;
    use k256::schnorr::SigningKey;

    #[test]
    fn authorized_publisher_backdate_cap_allows_180d_rejects_over_3y_and_untrusted_45d() {
        let now = 1_798_883_227_i64;
        let sk_pub = SigningKey::from_slice(&[0x31_u8; 32]).unwrap();
        let pk_pub = hex::encode(sk_pub.verifying_key().to_bytes());
        let sk_untrusted = SigningKey::from_slice(&[0x32_u8; 32]).unwrap();

        let mut engine = CivicStrfryPolicyEngine::default();
        engine.set_authorized_publisher_pubkeys([pk_pub].into_iter().collect());

        // Untrusted pubkey backdated 45 days -> REJECTED
        let ev_u = sign_ephemeral_nip01_event(&sk_untrusted, now - 45 * 86_400, 1, vec![], "old".into()).unwrap();
        let res_u = engine.evaluate_request(&StrfryPluginInput {
            msg_type: "new".into(),
            event: ev_u,
            received_at: now,
            source_type: "IP4".into(),
            source_info: "127.0.0.1".into(),
            authed: None,
        });
        assert_eq!(res_u.action, "reject");

        // Authorized publisher backdated 180 days -> ACCEPTED
        let ev_a = sign_ephemeral_nip01_event(&sk_pub, now - 180 * 86_400, 1, vec![], "2026 gazette".into()).unwrap();
        let res_a = engine.evaluate_request(&StrfryPluginInput {
            msg_type: "new".into(),
            event: ev_a,
            received_at: now,
            source_type: "IP4".into(),
            source_info: "127.0.0.1".into(),
            authed: None,
        });
        assert_eq!(res_a.action, "accept", "msg: {}", res_a.msg);

        // Authorized publisher backdated > 3 years -> REJECTED
        let ev_old = sign_ephemeral_nip01_event(&sk_pub, now - 1_100 * 86_400, 1, vec![], "too old".into()).unwrap();
        let res_old = engine.evaluate_request(&StrfryPluginInput {
            msg_type: "new".into(),
            event: ev_old,
            received_at: now,
            source_type: "IP4".into(),
            source_info: "127.0.0.1".into(),
            authed: None,
        });
        assert_eq!(res_old.action, "reject");
    }
}
