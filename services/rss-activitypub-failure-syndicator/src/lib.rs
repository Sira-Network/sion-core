//! # `rss-activitypub-failure-syndicator`
//!
//! Bridges verified Nostr `kind: 30880` statutory SLA breaches (`BreachedEscalated`) and
//! neighbor-vetoed fake official closures (`FlaggedFraudulent`) to journalists, watchdogs,
//! and opposition cells via RSS 2.0 XML, W3C ActivityPub (`Actor`, `Outbox`, `WebFinger`,
//! signed `Inbox` POST headers), and downloadable Section 6 / 4(1)(d) RTI `%PDF-1.4` files.

pub mod seo;
pub mod translate;
pub mod ws_client;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use civic_accountability_engine::prelude::SignedDepartmentKeyRegistry;
use civic_accountability_engine::verify_embedded_accountability_proofs_strict;
use civic_crypto_frostr::zk_unlinkable_v3::verify_residency_proof_for_circuit_hex;
use civic_ffi_core::nostr_event::{verify_nip01_event, Nip01SignedEvent};
use civic_legal_rti::prelude::{
    build_civic_failure_brief, compile_constituency_scorecard, draft_statutory_rti_application,
    render_activitypub_create_article_json, render_minimal_pdf_bytes, render_rss20_feed,
    CivicFailureBrief, LegalRtiError, RtiApplicantMode,
};
use civic_types::prelude::{
    bengaluru_bootstrap_register, CivicEventKind, GroundIssueRecord, IssueStage, LegalRegister,
    UtcDateTime,
};
use k256::schnorr::{signature::Signer, Signature, SigningKey};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use thiserror::Error;

const MAX_STORED_BRIEFS: usize = 1_000;
const MAX_RSA_PEM_BYTES: usize = 4_096;

fn is_valid_ward_id(ward_id: &str) -> bool {
    (1..=64).contains(&ward_id.len())
        && ward_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SyndicatorError {
    #[error("Nostr event signature or kind invalid: {0}")]
    InvalidNostrEvent(String),

    #[error("issue stage '{0}' is not eligible for public failure syndication (requires BREACHED_ESCALATED or FLAGGED_FRAUDULENT)")]
    StageNotSyndicatable(String),

    #[error("legal / RTI compilation error: {0}")]
    LegalEngine(#[from] LegalRtiError),
}

/// Signed outbound W3C ActivityPub `POST /inbox` delivery envelope with RFC 3230 `Digest`
/// and Cavage HTTP Signature headers (`(request-target)`, `host`, `date`, `digest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedActivityPubDelivery {
    pub target_inbox_url: String,
    pub host_header: String,
    pub date_header: String,
    pub digest_header: String,
    pub signature_header: String,
    pub body_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyndicatorHttpResponse {
    pub status_code: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

const MAX_BRIEFS_PER_WARD: usize = 100;

/// Stateful Failure Dossier & Syndication Engine.
pub struct FailureSyndicatorService {
    pub public_base_url: String,
    pub nsite_verify_base_url: String,
    pub ngo_proxy_name: String,
    pub ngo_reg_ref: String,
    pub ngo_filing_address: String,
    actor_signing_key: SigningKey,
    legal_register: LegalRegister,
    /// `ward_id -> (issue_id -> GroundIssueRecord)`
    breached_issues_by_ward: BTreeMap<String, BTreeMap<String, GroundIssueRecord>>,
    /// `ward_id -> Vec<CivicFailureBrief>`
    briefs_by_ward: BTreeMap<String, Vec<CivicFailureBrief>>,
    /// `(ward_id, issue_id) -> compiled %PDF-1.4 bytes`
    rti_pdfs: BTreeMap<(String, String), Vec<u8>>,
    /// Global FIFO insertion order `(ward_id, issue_id)` so eviction drops oldest, never alphabetical ward.
    fifo_order: std::collections::VecDeque<(String, String)>,
    /// Optional Mastodon-compatible RSA public key PEM loaded from `SYNDICATOR_RSA_PUB_PEM_PATH`
    actor_rsa_public_pem: Option<String>,
    /// Authoritative pinned per-ward Merkle roots (`WARD_MERKLE_ROOTS`).
    ward_merkle_roots: HashMap<String, [u8; 32]>,
    ward_merkle_roots_env_invalid: bool,
    /// Signed department key registry (`SIGNED_DEPT_KEY_REGISTRY_JSON` + `DEPT_REGISTRY_AUTHORITY_PUBKEYS`).
    signed_dept_registry: Option<SignedDepartmentKeyRegistry>,
    dept_registry_authorities: HashSet<String>,
    dept_registry_env_invalid: bool,
    /// Optional persistent SQLite store so ingested breaches survive restarts (`UC-14`)
    db: Option<Connection>,
    /// Bounded SEO / OpenGraph / JSON-LD index of public kind:0 profiles & kind:1 root posts
    seo_index: seo::SeoIndex,
}

impl std::fmt::Debug for FailureSyndicatorService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FailureSyndicatorService")
            .field("public_base_url", &self.public_base_url)
            .field("nsite_verify_base_url", &self.nsite_verify_base_url)
            .field("ngo_proxy_name", &self.ngo_proxy_name)
            .field("actor_signing_key", &"<redacted>")
            .field("breached_wards_count", &self.breached_issues_by_ward.len())
            .field("rti_pdfs_count", &self.rti_pdfs.len())
            .finish_non_exhaustive()
    }
}

impl FailureSyndicatorService {
    pub fn new(
        public_base_url: String,
        nsite_verify_base_url: String,
        actor_secret_32: &[u8; 32],
    ) -> Result<Self, SyndicatorError> {
        let actor_signing_key = SigningKey::from_slice(actor_secret_32)
            .map_err(|e| SyndicatorError::InvalidNostrEvent(e.to_string()))?;
        let mut svc = Self {
            public_base_url: public_base_url.trim_end_matches('/').to_string(),
            nsite_verify_base_url: nsite_verify_base_url.trim_end_matches('/').to_string(),
            ngo_proxy_name: "Bengaluru Civic Accountability Legal Clinic".to_string(),
            ngo_reg_ref: "KA-TRUST-2024-8812".to_string(),
            ngo_filing_address: "12 MG Road, Bengaluru 560001".to_string(),
            actor_signing_key,
            legal_register: bengaluru_bootstrap_register(),
            breached_issues_by_ward: BTreeMap::new(),
            briefs_by_ward: BTreeMap::new(),
            rti_pdfs: BTreeMap::new(),
            fifo_order: std::collections::VecDeque::new(),
            actor_rsa_public_pem: None,
            ward_merkle_roots: HashMap::new(),
            ward_merkle_roots_env_invalid: false,
            signed_dept_registry: None,
            dept_registry_authorities: HashSet::new(),
            dept_registry_env_invalid: false,
            db: None,
            seo_index: seo::SeoIndex::new("https://sionhub.com"),
        };
        svc.load_ward_merkle_roots_from_env();
        svc.load_dept_key_registry_from_env();
        Ok(svc)
    }

    pub fn set_ward_merkle_root(&mut self, ward_id: &str, root: [u8; 32]) {
        self.ward_merkle_roots_env_invalid = false;
        self.ward_merkle_roots.insert(ward_id.trim().to_string(), root);
    }

    pub fn set_seo_base_url(&mut self, url: String) {
        self.seo_index.set_base_url(url);
    }

    pub fn ingest_seo_event(&mut self, ev: &Nip01SignedEvent) -> bool {
        self.seo_index.ingest_event(ev)
    }

    pub fn set_signed_dept_key_registry(
        &mut self,
        registry: SignedDepartmentKeyRegistry,
        authorities: HashSet<String>,
        now_utc: i64,
    ) -> Result<(), SyndicatorError> {
        registry
            .verify_and_into_map(&authorities, now_utc)
            .map_err(|e| SyndicatorError::InvalidNostrEvent(format!("dept registry invalid: {e}")))?;
        self.dept_registry_authorities = authorities
            .into_iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .collect();
        self.signed_dept_registry = Some(registry);
        self.dept_registry_env_invalid = false;
        Ok(())
    }

    fn load_ward_merkle_roots_from_env(&mut self) {
        self.ward_merkle_roots_env_invalid = false;
        let Ok(raw) = std::env::var("WARD_MERKLE_ROOTS") else {
            return;
        };
        if raw.trim().is_empty() {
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
            let w = ward.trim();
            let r = root_hex.trim();
            if w.is_empty() || r.len() != 64 || !r.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                self.ward_merkle_roots.clear();
                self.ward_merkle_roots_env_invalid = true;
                return;
            }
            let Ok(bytes) = hex::decode(r) else {
                self.ward_merkle_roots.clear();
                self.ward_merkle_roots_env_invalid = true;
                return;
            };
            let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                self.ward_merkle_roots.clear();
                self.ward_merkle_roots_env_invalid = true;
                return;
            };
            parsed.insert(w.to_string(), arr);
        }
        if parsed.is_empty() {
            self.ward_merkle_roots_env_invalid = true;
            return;
        }
        self.ward_merkle_roots = parsed;
    }

    fn load_dept_key_registry_from_env(&mut self) {
        self.dept_registry_env_invalid = false;
        let raw_auth = std::env::var("DEPT_REGISTRY_AUTHORITY_PUBKEYS").ok();
        let raw_reg = std::env::var("SIGNED_DEPT_KEY_REGISTRY_JSON").ok();
        let has_auth = raw_auth.as_deref().is_some_and(|s| !s.trim().is_empty());
        let has_reg = raw_reg.as_deref().is_some_and(|s| !s.trim().is_empty());
        if !has_auth && !has_reg {
            return;
        }
        if !has_auth || !has_reg {
            self.dept_registry_env_invalid = true;
            return;
        }
        let mut auths = HashSet::new();
        for p in raw_auth.unwrap_or_default().split(',') {
            let k = p.trim().to_ascii_lowercase();
            if k.is_empty() {
                continue;
            }
            if k.len() != 64 || !k.bytes().all(|b| b.is_ascii_hexdigit()) {
                self.dept_registry_env_invalid = true;
                return;
            }
            auths.insert(k);
        }
        if auths.is_empty() {
            self.dept_registry_env_invalid = true;
            return;
        }
        let Ok(reg) = serde_json::from_str::<SignedDepartmentKeyRegistry>(&raw_reg.unwrap_or_default()) else {
            self.dept_registry_env_invalid = true;
            return;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if self.set_signed_dept_key_registry(reg, auths, now).is_err() {
            self.dept_registry_env_invalid = true;
        }
    }

    /// Attaches a persistent SQLite database and replays up to `MAX_STORED_BRIEFS` verified events.
    pub fn attach_sqlite_store(&mut self, db_path: &Path) -> Result<usize, SyndicatorError> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    SyndicatorError::InvalidNostrEvent(format!("syndicator db mkdir: {e}"))
                })?;
            }
        }
        for suffix in ["", "-wal", "-shm"] {
            let mut os = db_path.as_os_str().to_os_string();
            os.push(suffix);
            let check = std::path::PathBuf::from(os);
            if std::fs::symlink_metadata(&check).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(SyndicatorError::InvalidNostrEvent("refusing symlink syndicator db".to_string()));
            }
        }
        let conn = Connection::open(db_path)
            .map_err(|e| SyndicatorError::InvalidNostrEvent(format!("syndicator db open: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| SyndicatorError::InvalidNostrEvent(format!("syndicator db chmod: {e}")))?;
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS ingested_events (
                 event_id TEXT PRIMARY KEY,
                 received_at INTEGER NOT NULL,
                 raw_event_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_ingested_events_received
                 ON ingested_events (received_at);",
        )
        .map_err(|e| SyndicatorError::InvalidNostrEvent(format!("syndicator schema: {e}")))?;

        let mut rows_to_replay: Vec<(String, i64)> = Vec::new();
        {
            let mut stmt = conn
                .prepare("SELECT raw_event_json, received_at FROM ingested_events ORDER BY received_at DESC LIMIT ?1")
                .map_err(|e| SyndicatorError::InvalidNostrEvent(e.to_string()))?;
            let iter = stmt
                .query_map(params![MAX_STORED_BRIEFS as i64], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .map_err(|e| SyndicatorError::InvalidNostrEvent(e.to_string()))?;
            for item in iter {
                let row = item.map_err(|e| {
                    SyndicatorError::InvalidNostrEvent(format!("syndicator replay row: {e}"))
                })?;
                rows_to_replay.push(row);
            }
        }
        rows_to_replay.reverse();
        self.db = Some(conn);
        let mut replayed = 0_usize;
        for (raw, ts) in rows_to_replay {
            if let Ok(ev) = serde_json::from_str::<Nip01SignedEvent>(&raw) {
                if self.ingest_signed_nostr_issue_event_inner(&ev, ts, false).is_ok() {
                    replayed += 1;
                }
            }
        }
        Ok(replayed)
    }

    pub fn set_rsa_public_key_pem(&mut self, pem: String) -> bool {
        let trimmed = pem.trim();
        if trimmed.len() > MAX_RSA_PEM_BYTES {
            return false;
        }
        let Some(inner) = trimmed
            .strip_prefix("-----BEGIN PUBLIC KEY-----")
            .and_then(|s| s.strip_suffix("-----END PUBLIC KEY-----"))
        else {
            return false;
        };
        let compact: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.is_empty() || STANDARD.decode(compact.as_bytes()).is_err() {
            return false;
        }
        self.actor_rsa_public_pem = Some(trimmed.to_string());
        true
    }

    pub fn total_ingested_briefs(&self) -> usize {
        self.briefs_by_ward.values().map(Vec::len).sum()
    }

    pub fn actor_pubkey_hex(&self) -> String {
        let b: [u8; 32] = self.actor_signing_key.verifying_key().to_bytes().into();
        hex::encode(b)
    }

    /// Verifies a signed `NIP-01` `kind: 30880` Nostr event, checks that it has reached
    /// `BreachedEscalated` or `FlaggedFraudulent` with `>= 3` BLE proximity witnesses,
    /// and compiles its `CivicFailureBrief` + Section 6 / 4(1)(d) RTI `%PDF-1.4` binary.
    pub fn ingest_signed_nostr_issue_event(
        &mut self,
        event: &Nip01SignedEvent,
        now_utc: i64,
    ) -> Result<CivicFailureBrief, SyndicatorError> {
        self.ingest_signed_nostr_issue_event_inner(event, now_utc, true)
    }

    fn ingest_signed_nostr_issue_event_inner(
        &mut self,
        event: &Nip01SignedEvent,
        now_utc: i64,
        persist: bool,
    ) -> Result<CivicFailureBrief, SyndicatorError> {
        verify_nip01_event(event)
            .map_err(|e| SyndicatorError::InvalidNostrEvent(e.to_string()))?;
        if event.created_at > now_utc.saturating_add(900) {
            return Err(SyndicatorError::InvalidNostrEvent(
                "event created_at exceeds 15-minute future skew cap".to_string(),
            ));
        }
        if event.kind != CivicEventKind::GroundIssueLifecycle.as_u16() {
            return Err(SyndicatorError::InvalidNostrEvent(format!(
                "expected kind 30880, got {}",
                event.kind
            )));
        }

        let issue: GroundIssueRecord = serde_json::from_str(&event.content)
            .map_err(|e| SyndicatorError::InvalidNostrEvent(e.to_string()))?;
        issue
            .validate()
            .map_err(|e| SyndicatorError::InvalidNostrEvent(e.to_string()))?;
        if !is_valid_ward_id(&issue.ward_id) {
            return Err(SyndicatorError::InvalidNostrEvent("invalid ward_id format".to_string()));
        }
        let allow_unpinned_dev = std::env::var("ALLOW_UNPINNED_WARD_ROOTS_DEV")
            .is_ok_and(|v| v == "1");
        if issue.reporter_zk_proof.ward_merkle_root_hex.len() != 64
            || !issue
                .reporter_zk_proof
                .ward_merkle_root_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || issue.reporter_zk_proof.issue_nullifier_hex.len() != 64
            || !issue
                .reporter_zk_proof
                .issue_nullifier_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(SyndicatorError::InvalidNostrEvent(
                "ZK root/nullifier must be strict lowercase 64-char hex".to_string(),
            ));
        }
        let root_bytes = hex::decode(&issue.reporter_zk_proof.ward_merkle_root_hex).unwrap_or_default();
        let nul_bytes = hex::decode(&issue.reporter_zk_proof.issue_nullifier_hex).unwrap_or_default();
        let (Ok(claimed_root_arr), Ok(nul_arr)) = (
            <[u8; 32]>::try_from(root_bytes.as_slice()),
            <[u8; 32]>::try_from(nul_bytes.as_slice()),
        ) else {
            return Err(SyndicatorError::InvalidNostrEvent("malformed ZK root/nullifier hex".to_string()));
        };
        let effective_root = match self.ward_merkle_roots.get(&issue.ward_id).copied() {
            Some(pinned) if !self.ward_merkle_roots_env_invalid => {
                if pinned != claimed_root_arr {
                    return Err(SyndicatorError::InvalidNostrEvent(
                        "ward_merkle_root_hex does not match pinned WARD_MERKLE_ROOTS".to_string(),
                    ));
                }
                pinned
            }
            _ if allow_unpinned_dev && !self.ward_merkle_roots_env_invalid => claimed_root_arr,
            _ => {
                return Err(SyndicatorError::InvalidNostrEvent(
                    "WARD_MERKLE_ROOTS not pinned for ward (fail-closed)".to_string(),
                ));
            }
        };
        verify_residency_proof_for_circuit_hex(
            &issue.reporter_zk_proof.circuit_id,
            allow_unpinned_dev,
            &issue.reporter_zk_proof.ultraplonk_proof_hex,
            &issue.ward_id,
            &issue.issue_id,
            &effective_root,
            &nul_arr,
        )
        .map_err(|e| SyndicatorError::InvalidNostrEvent(format!("invalid ZK proof: {e}")))?;

        let has_official_proof = issue.current_bottleneck.is_some()
            || issue.official_resolution_claim.is_some()
            || issue.jurisdictions.iter().any(|j| j.untag_proof.is_some());
        if self.dept_registry_env_invalid {
            return Err(SyndicatorError::InvalidNostrEvent(
                "department key registry configuration invalid (fail-closed)".to_string(),
            ));
        }
        let dept_map = if let Some(ref reg) = self.signed_dept_registry {
            Some(
                reg.verify_and_into_map(&self.dept_registry_authorities, now_utc)
                    .map_err(|e| SyndicatorError::InvalidNostrEvent(format!("dept registry invalid: {e}")))?,
            )
        } else if has_official_proof && !allow_unpinned_dev {
            return Err(SyndicatorError::InvalidNostrEvent(
                "SIGNED_DEPT_KEY_REGISTRY_JSON required to verify embedded official proofs".to_string(),
            ));
        } else {
            None
        };
        verify_embedded_accountability_proofs_strict(
            &issue,
            Some(&effective_root),
            dept_map.as_ref(),
        )
        .map_err(|e| {
            SyndicatorError::InvalidNostrEvent(format!("invalid embedded accountability proof: {e}"))
        })?;

        if !matches!(
            issue.stage,
            IssueStage::BreachedEscalated | IssueStage::FlaggedFraudulent
        ) {
            return Err(SyndicatorError::StageNotSyndicatable(
                issue.stage.as_str().to_string(),
            ));
        }

        let brief = build_civic_failure_brief(
            &issue,
            &self.legal_register,
            &self.nsite_verify_base_url,
            now_utc,
        )?;
        let rti_draft = draft_statutory_rti_application(
            &issue,
            &self.legal_register,
            &RtiApplicantMode::LegalAidClinicProxy {
                ngo_name: self.ngo_proxy_name.clone(),
                ngo_registration_ref: self.ngo_reg_ref.clone(),
                filing_address: self.ngo_filing_address.clone(),
            },
            now_utc,
        )?;
        let pdf_bytes = render_minimal_pdf_bytes(&rti_draft);

        // Wave 16: refuse overwriting an already-ingested (ward_id, issue_id) brief
        if self
            .breached_issues_by_ward
            .get(&issue.ward_id)
            .is_some_and(|m| m.contains_key(&issue.issue_id))
        {
            return Err(SyndicatorError::InvalidNostrEvent(
                "immutable brief already ingested for this (ward_id, issue_id)".to_string(),
            ));
        }

        // Enforce per-ward quota (evict oldest within this ward only)
        if let Some(wb) = self.briefs_by_ward.get_mut(&issue.ward_id) {
            while wb.len() >= MAX_BRIEFS_PER_WARD {
                if let Some(evicted) = wb.pop() {
                    let key = (issue.ward_id.clone(), evicted.issue_id.clone());
                    self.rti_pdfs.remove(&key);
                    if let Some(m) = self.breached_issues_by_ward.get_mut(&issue.ward_id) {
                        m.remove(&evicted.issue_id);
                    }
                    self.fifo_order.retain(|k| k != &key);
                }
            }
        }

        self.rti_pdfs.insert(
            (issue.ward_id.clone(), issue.issue_id.clone()),
            pdf_bytes,
        );
        self.breached_issues_by_ward
            .entry(issue.ward_id.clone())
            .or_default()
            .insert(issue.issue_id.clone(), issue.clone());

        let ward_briefs = self.briefs_by_ward.entry(issue.ward_id.clone()).or_default();
        ward_briefs.insert(0, brief.clone());
        self.fifo_order.push_back((issue.ward_id.clone(), issue.issue_id.clone()));

        if persist {
            if let Some(ref conn) = self.db {
                let raw_json = serde_json::to_string(event)
                    .map_err(|e| SyndicatorError::InvalidNostrEvent(e.to_string()))?;
                conn.execute(
                    "INSERT OR IGNORE INTO ingested_events (event_id, received_at, raw_event_json) VALUES (?1, ?2, ?3)",
                    params![event.id, now_utc, raw_json],
                )
                .map_err(|e| SyndicatorError::InvalidNostrEvent(format!("syndicator db persist: {e}")))?;
                let keep = (MAX_STORED_BRIEFS * 2) as i64;
                let _ = conn.execute(
                    "DELETE FROM ingested_events WHERE event_id NOT IN (SELECT event_id FROM ingested_events ORDER BY received_at DESC LIMIT ?1)",
                    params![keep],
                );
            }
        }

        while self.total_ingested_briefs() > MAX_STORED_BRIEFS {
            let Some((old_ward, old_issue)) = self.fifo_order.pop_front() else {
                break;
            };
            self.rti_pdfs.remove(&(old_ward.clone(), old_issue.clone()));
            if let Some(m) = self.breached_issues_by_ward.get_mut(&old_ward) {
                m.remove(&old_issue);
            }
            if let Some(list) = self.briefs_by_ward.get_mut(&old_ward) {
                list.retain(|b| b.issue_id != old_issue);
            }
        }

        Ok(brief)
    }

    /// Builds a signed outbound ActivityPub `POST` delivery for a journalist/opposition Mastodon inbox.
    pub fn build_signed_inbox_delivery(
        &self,
        ward_id: &str,
        brief: &CivicFailureBrief,
        target_inbox_host: &str,
        target_inbox_path: &str,
        now_utc: i64,
    ) -> Result<SignedActivityPubDelivery, SyndicatorError> {
        let actor_uri = format!("{}/actors/{ward_id}", self.public_base_url);
        let activity = render_activitypub_create_article_json(&actor_uri, brief);
        let body_json = serde_json::to_string(&activity)
            .map_err(|e| SyndicatorError::InvalidNostrEvent(e.to_string()))?;

        let body_sha256 = STANDARD.encode(Sha256::digest(body_json.as_bytes()));
        let digest_header = format!("SHA-256={body_sha256}");
        let date_header = UtcDateTime::from_unix_timestamp(now_utc)
            .map(UtcDateTime::format_http_gmt)
            .unwrap_or_else(|| "Fri, 18 Dec 2026 09:15:00 GMT".to_string());

        let signing_string = format!(
            "(request-target): post {target_inbox_path}\nhost: {target_inbox_host}\ndate: {date_header}\ndigest: {digest_header}"
        );
        let sig_digest: [u8; 32] = Sha256::digest(signing_string.as_bytes()).into();
        let sig: Signature = self.actor_signing_key.sign(&sig_digest);
        let sig_b64 = STANDARD.encode(sig.to_bytes());

        let key_id = format!("{actor_uri}#main-key");
        let signature_header = format!(
            "keyId=\"{key_id}\",algorithm=\"bip340-schnorr-sha256\",headers=\"(request-target) host date digest\",signature=\"{sig_b64}\""
        );

        Ok(SignedActivityPubDelivery {
            target_inbox_url: format!("https://{target_inbox_host}{target_inbox_path}"),
            host_header: target_inbox_host.to_string(),
            date_header,
            digest_header,
            signature_header,
            body_json,
        })
    }

/// Serves RSS 2.0, WebFinger, ActivityPub Actor/Outbox, Ward CHI JSON, and RTI PDF endpoints.
    pub fn handle_http_get(&self, raw_target: &str, now_utc: i64) -> SyndicatorHttpResponse {
        let (path, query) = raw_target
            .split_once('?')
            .map(|(p, q)| (p, Some(q)))
            .unwrap_or((raw_target, None));

        // 0. Health probe
        if path == "/health" || path == "/" {
            return SyndicatorHttpResponse {
                status_code: 200,
                content_type: "application/json; charset=utf-8",
                body: json!({
                    "ok": true,
                    "wards": self.breached_issues_by_ward.len(),
                    "briefs": self.total_ingested_briefs(),
                    "rti_pdfs": self.rti_pdfs.len(),
                    "mastodon_rsa_pem_configured": self.actor_rsa_public_pem.is_some(),
                })
                .to_string()
                .into_bytes(),
            };
        }

        // 1. RFC 7033 WebFinger (`/.well-known/webfinger?resource=acct:IN-KA-BLR-W148@...`)
        if path == "/.well-known/webfinger" {
            let ward = query
                .and_then(|q| q.strip_prefix("resource=acct:"))
                .and_then(|r| r.split('@').next())
                .unwrap_or("IN-KA-BLR-W148");
            if !is_valid_ward_id(ward) {
                return SyndicatorHttpResponse {
                    status_code: 400,
                    content_type: "application/json",
                    body: b"{\"error\":\"invalid ward_id\"}".to_vec(),
                };
            }
            let host = self
                .public_base_url
                .trim_start_matches("https://")
                .trim_start_matches("http://");
            let wf = json!({
                "subject": format!("acct:{ward}@{host}"),
                "links": [{
                    "rel": "self",
                    "type": "application/activity+json",
                    "href": format!("{}/actors/{ward}", self.public_base_url),
                }]
            });
            return SyndicatorHttpResponse {
                status_code: 200,
                content_type: "application/jrd+json; charset=utf-8",
                body: wf.to_string().into_bytes(),
            };
        }

        let segs: Vec<&str> = path.trim_matches('/').split('/').collect();
        match segs.as_slice() {
            // 2. ActivityPub Actor Profile (`/actors/<ward_id>`)
            ["actors", ward_id] if is_valid_ward_id(ward_id) => {
                let actor_uri = format!("{}/actors/{ward_id}", self.public_base_url);
                let doc = json!({
                    "@context": [
                        "https://www.w3.org/ns/activitystreams",
                        "https://w3id.org/security/v1"
                    ],
                    "id": actor_uri,
                    "type": "Service",
                    "preferredUsername": ward_id,
                    "name": format!("Ward {ward_id} Statutory Accountability Wire"),
                    "inbox": format!("{actor_uri}/inbox"),
                    "outbox": format!("{actor_uri}/outbox"),
                    "publicKey": {
                        "id": format!("{actor_uri}#main-key"),
                        "owner": actor_uri,
                        "publicKeyHex": self.actor_pubkey_hex(),
                        "publicKeyPem": self.actor_rsa_public_pem,
                    }
                });
                SyndicatorHttpResponse {
                    status_code: 200,
                    content_type: "application/activity+json; charset=utf-8",
                    body: doc.to_string().into_bytes(),
                }
            }
            // 3. ActivityPub Outbox OrderedCollection (`/actors/<ward_id>/outbox`)
            ["actors", ward_id, "outbox"] if is_valid_ward_id(ward_id) => {
                let actor_uri = format!("{}/actors/{ward_id}", self.public_base_url);
                let items: Vec<Value> = self
                    .briefs_by_ward
                    .get(*ward_id)
                    .map(|list| {
                        list.iter()
                            .map(|b| render_activitypub_create_article_json(&actor_uri, b))
                            .collect()
                    })
                    .unwrap_or_default();
                let col = json!({
                    "@context": "https://www.w3.org/ns/activitystreams",
                    "id": format!("{actor_uri}/outbox"),
                    "type": "OrderedCollection",
                    "totalItems": items.len(),
                    "orderedItems": items,
                });
                SyndicatorHttpResponse {
                    status_code: 200,
                    content_type: "application/activity+json; charset=utf-8",
                    body: col.to_string().into_bytes(),
                }
            }
            // 4. Ward RSS 2.0 Feed (`/wards/<ward_id>/rss.xml`)
            ["wards", ward_id, "rss.xml"] if is_valid_ward_id(ward_id) => {
                let briefs = self
                    .briefs_by_ward
                    .get(*ward_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let xml = render_rss20_feed(
                    &format!("Ward {ward_id} Statutory SLA Breaches"),
                    &format!("{}/ward/{ward_id}", self.nsite_verify_base_url),
                    briefs,
                );
                SyndicatorHttpResponse {
                    status_code: 200,
                    content_type: "application/rss+xml; charset=utf-8",
                    body: xml.into_bytes(),
                }
            }
            // 5. Ward CHI Scorecard (`/wards/<ward_id>/scorecard.json`)
            ["wards", ward_id, "scorecard.json"] if is_valid_ward_id(ward_id) => {
                let issues: Vec<GroundIssueRecord> = self
                    .breached_issues_by_ward
                    .get(*ward_id)
                    .map(|m| m.values().cloned().collect())
                    .unwrap_or_default();
                match compile_constituency_scorecard(
                    ward_id,
                    &issues,
                    &self.legal_register,
                    100.0,
                    now_utc,
                ) {
                    Ok(sc) => SyndicatorHttpResponse {
                        status_code: 200,
                        content_type: "application/json; charset=utf-8",
                        body: serde_json::to_vec(&sc).unwrap_or_default(),
                    },
                    Err(e) => SyndicatorHttpResponse {
                        status_code: 500,
                        content_type: "application/json",
                        body: json!({ "error": e.to_string() }).to_string().into_bytes(),
                    },
                }
            }
            // 6. Downloadable Section 6 / 4(1)(d) RTI PDF (`/wards/<ward_id>/issues/<issue_id>/rti.pdf`)
            ["wards", ward_id, "issues", issue_id, "rti.pdf"]
                if is_valid_ward_id(ward_id) && is_valid_ward_id(issue_id) =>
            {
                match self
                    .rti_pdfs
                    .get(&(ward_id.to_string(), issue_id.to_string()))
                {
                    Some(pdf) => SyndicatorHttpResponse {
                        status_code: 200,
                        content_type: "application/pdf",
                        body: pdf.clone(),
                    },
                    None => SyndicatorHttpResponse {
                        status_code: 404,
                        content_type: "application/json",
                        body: b"{\"error\":\"RTI PDF not found\"}".to_vec(),
                    },
                }
            }
            ["seo", "robots.txt"] => SyndicatorHttpResponse {
                status_code: 200,
                content_type: "text/plain; charset=utf-8",
                body: self.seo_index.render_robots_txt().into_bytes(),
            },
            ["seo", "sitemap.xml"] => SyndicatorHttpResponse {
                status_code: 200,
                content_type: "application/xml; charset=utf-8",
                body: self.seo_index.render_sitemap_xml().into_bytes(),
            },
            ["seo", "search"] => {
                let mut q_val = String::new();
                let mut limit_val = 20_usize;
                if let Some(qs) = query {
                    for pair in qs.split('&') {
                        if let Some((k, v)) = pair.split_once('=') {
                            match k {
                                "q" => q_val = percent_decode_lossy(v),
                                "limit" => {
                                    if let Ok(n) = v.parse::<usize>() {
                                        limit_val = n.clamp(1, 50);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                let payload = self.seo_index.search_json(&q_val, limit_val);
                SyndicatorHttpResponse {
                    status_code: 200,
                    content_type: "application/json; charset=utf-8",
                    body: payload.to_string().into_bytes(),
                }
            }
            ["seo", "p", id] => {
                if !seo::is_hex64_lower(id) {
                    return SyndicatorHttpResponse {
                        status_code: 400,
                        content_type: "application/json",
                        body: b"{\"error\":\"invalid post id\"}".to_vec(),
                    };
                }
                match self.seo_index.render_post_html(id) {
                    Some(html) => SyndicatorHttpResponse {
                        status_code: 200,
                        content_type: "text/html; charset=utf-8",
                        body: html.into_bytes(),
                    },
                    None => SyndicatorHttpResponse {
                        status_code: 404,
                        content_type: "text/html; charset=utf-8",
                        body: b"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Post Not Found - SiON</title></head><body><h1>Post not found</h1><p><a href=\"/\">Back to SiON</a></p></body></html>".to_vec(),
                    },
                }
            }
            ["actors", _]
            | ["actors", _, "outbox"]
            | ["wards", _, "rss.xml"]
            | ["wards", _, "scorecard.json"]
            | ["wards", _, "issues", _, "rti.pdf"] => SyndicatorHttpResponse {
                status_code: 400,
                content_type: "application/json",
                body: b"{\"error\":\"invalid ward_id or issue_id\"}".to_vec(),
            },
            _ => SyndicatorHttpResponse {
                status_code: 404,
                content_type: "application/json",
                body: b"{\"error\":\"not found\"}".to_vec(),
            },
        }
    }
}

fn percent_decode_lossy(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(256));
    let mut i = 0;
    while i < bytes.len() && out.len() < 256 {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    #[test]
    fn debug_output_redacts_actor_signing_key() {
        let svc = FailureSyndicatorService::new(
            "https://syndicator.example".to_string(),
            "https://nsite.example".to_string(),
            &[0x2A_u8; 32],
        )
        .expect("service init");
        let rendered = format!("{svc:?}");
        assert!(rendered.contains("actor_signing_key: \"<redacted>\""));
        assert!(!rendered.contains("42, 42, 42"));
    }
}
