//! Persistent SQLite state store for `strfry-civic-policy` (`UC-23`).
//! Preserves protected anti-deletion event IDs, spent poll/issue ZK nullifiers,
//! and monotonic `kind: 30880` lifecycle stages keyed strictly by `issue_id`
//! across relay restarts. All read/write errors propagate so the policy fails closed.

use civic_types::prelude::IssueStage;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistedIssueState {
    pub last_created_at: i64,
    pub last_stage: IssueStage,
    pub silent_on_breach: bool,
    pub sla_deadline_utc: Option<i64>,
    pub timely_official_response_seen: bool,
}

#[derive(Debug)]
pub struct PolicyStateDb {
    conn: Connection,
}

impl PolicyStateDb {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("policy db mkdir failed: {e}"))?;
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err("policy db path must not be a symlink".to_string());
            }
        }
        let conn = Connection::open(path).map_err(|e| format!("policy db open failed: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS protected_events (
                 event_id TEXT PRIMARY KEY
             );
             CREATE TABLE IF NOT EXISTS issue_states_v2 (
                 issue_id TEXT PRIMARY KEY,
                 last_created_at INTEGER NOT NULL,
                 last_stage TEXT NOT NULL,
                 silent_on_breach INTEGER NOT NULL DEFAULT 0,
                 sla_deadline_utc INTEGER,
                 timely_official_response_seen INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS ward_merkle_roots (
                 ward_id TEXT PRIMARY KEY,
                 root_hex TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS poll_wards (
                 poll_id TEXT PRIMARY KEY,
                 ward_id TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS dept_registry_meta (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 max_version INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS spent_nullifiers (
                 scope_id TEXT NOT NULL,
                 nullifier_hex TEXT NOT NULL,
                 PRIMARY KEY (scope_id, nullifier_hex)
             );
             CREATE TABLE IF NOT EXISTS kind3883_nonces (
                 nonce TEXT PRIMARY KEY,
                 expires_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_kind3883_nonces_exp ON kind3883_nonces(expires_at);
             CREATE TABLE IF NOT EXISTS kind3883_monotonic (
                 target_id TEXT NOT NULL,
                 jurisdiction TEXT NOT NULL,
                 max_created_at INTEGER NOT NULL,
                 PRIMARY KEY (target_id, jurisdiction)
             );
             CREATE TABLE IF NOT EXISTS post_authors (
                 post_id TEXT PRIMARY KEY,
                 author_pubkey TEXT NOT NULL,
                 mentioned_pubkeys_json TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS post_interaction_gates (
                 post_id TEXT PRIMARY KEY,
                 author_pubkey TEXT NOT NULL,
                 updated_at INTEGER NOT NULL,
                 gate_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS public_follows (
                 follower_pubkey TEXT NOT NULL,
                 followed_pubkey TEXT NOT NULL,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (follower_pubkey, followed_pubkey)
             );
             CREATE INDEX IF NOT EXISTS idx_public_follows_followed ON public_follows(followed_pubkey);
             CREATE TABLE IF NOT EXISTS scoped_follow_attestations (
                 follower_pubkey TEXT NOT NULL,
                 author_pubkey TEXT NOT NULL,
                 event_id TEXT NOT NULL,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (follower_pubkey, author_pubkey)
             );
             CREATE INDEX IF NOT EXISTS idx_scoped_follow_event_id ON scoped_follow_attestations(event_id);
             CREATE TABLE IF NOT EXISTS reply_roots (
                 event_id TEXT PRIMARY KEY,
                 root_id TEXT NOT NULL
             );",
        )
        .map_err(|e| format!("policy db schema failed: {e}"))?;
        // Idempotent migrations for pre-Wave-18 DBs lacking newer `issue_states_v2` columns
        let existing_cols: std::collections::HashSet<String> = conn
            .prepare("PRAGMA table_info(issue_states_v2)")
            .and_then(|mut stmt| {
                let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
                let mut cols = std::collections::HashSet::new();
                for name in rows {
                    cols.insert(name?);
                }
                Ok(cols)
            })
            .map_err(|e| format!("policy db pragma check failed: {e}"))?;
        if !existing_cols.contains("silent_on_breach") {
            conn.execute_batch(
                "ALTER TABLE issue_states_v2 ADD COLUMN silent_on_breach INTEGER NOT NULL DEFAULT 0;",
            )
            .map_err(|e| format!("policy db migration (silent_on_breach) failed: {e}"))?;
        }
        if !existing_cols.contains("sla_deadline_utc") {
            conn.execute_batch("ALTER TABLE issue_states_v2 ADD COLUMN sla_deadline_utc INTEGER;")
                .map_err(|e| format!("policy db migration (sla_deadline_utc) failed: {e}"))?;
        }
        if !existing_cols.contains("timely_official_response_seen") {
            conn.execute_batch(
                "ALTER TABLE issue_states_v2 ADD COLUMN timely_official_response_seen INTEGER NOT NULL DEFAULT 0;",
            )
            .map_err(|e| format!("policy db migration (timely_official_response_seen) failed: {e}"))?;
        }
        Ok(Self { conn })
    }

    pub fn is_protected(&self, event_id: &str) -> Result<bool, String> {
        let hit = self
            .conn
            .query_row(
                "SELECT 1 FROM protected_events WHERE event_id = ?1",
                params![event_id],
                |_| Ok(()),
            )
            .optional()
            .map_err(|e| format!("policy db is_protected error: {e}"))?;
        Ok(hit.is_some())
    }

    pub fn insert_protected(&self, event_id: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO protected_events (event_id) VALUES (?1)",
                params![event_id],
            )
            .map_err(|e| format!("policy db insert_protected error: {e}"))?;
        Ok(())
    }

    pub fn get_issue_state(&self, issue_id: &str) -> Result<Option<PersistedIssueState>, String> {
        let row: Option<(i64, String, i64, Option<i64>, i64)> = self
            .conn
            .query_row(
                "SELECT last_created_at, last_stage, silent_on_breach, sla_deadline_utc, timely_official_response_seen
                 FROM issue_states_v2 WHERE issue_id = ?1",
                params![issue_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| format!("policy db get_issue_state error: {e}"))?;
        match row {
            None => Ok(None),
            Some((ts, stage_s, silent_i, sla_dl, timely_i)) => {
                let stage = parse_stage(&stage_s)
                    .ok_or_else(|| format!("corrupted stage '{stage_s}' in policy db"))?;
                Ok(Some(PersistedIssueState {
                    last_created_at: ts,
                    last_stage: stage,
                    silent_on_breach: silent_i != 0,
                    sla_deadline_utc: sla_dl,
                    timely_official_response_seen: timely_i != 0,
                }))
            }
        }
    }

    pub fn put_issue_state(
        &self,
        issue_id: &str,
        ts: i64,
        stage: IssueStage,
        silent_on_breach: bool,
        sla_deadline_utc: Option<i64>,
        timely_official_response_seen: bool,
    ) -> Result<(), String> {
        let silent_val: i64 = i64::from(silent_on_breach);
        let timely_val: i64 = i64::from(timely_official_response_seen);
        self.conn
            .execute(
                "INSERT INTO issue_states_v2 (issue_id, last_created_at, last_stage, silent_on_breach, sla_deadline_utc, timely_official_response_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(issue_id) DO UPDATE
                 SET last_created_at = excluded.last_created_at,
                     last_stage = excluded.last_stage,
                     silent_on_breach = MAX(issue_states_v2.silent_on_breach, excluded.silent_on_breach),
                     sla_deadline_utc = COALESCE(issue_states_v2.sla_deadline_utc, excluded.sla_deadline_utc),
                     timely_official_response_seen = MAX(issue_states_v2.timely_official_response_seen, excluded.timely_official_response_seen)",
                params![issue_id, ts, stage.as_str(), silent_val, sla_deadline_utc, timely_val],
            )
            .map_err(|e| format!("policy db put_issue_state error: {e}"))?;
        Ok(())
    }

    pub fn get_poll_ward(&self, poll_id: &str) -> Result<Option<String>, String> {
        self.conn
            .query_row(
                "SELECT ward_id FROM poll_wards WHERE poll_id = ?1",
                params![poll_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("policy db get_poll_ward error: {e}"))
    }

    pub fn put_poll_ward(&self, poll_id: &str, ward_id: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO poll_wards (poll_id, ward_id) VALUES (?1, ?2)",
                params![poll_id, ward_id],
            )
            .map_err(|e| format!("policy db put_poll_ward error: {e}"))?;
        Ok(())
    }

    pub fn check_and_update_dept_registry_version(&self, version: u64) -> Result<(), String> {
        let ver_i = i64::try_from(version)
            .map_err(|_| "dept registry version overflows i64".to_string())?;
        let prev: Option<i64> = self
            .conn
            .query_row(
                "SELECT max_version FROM dept_registry_meta WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("policy db dept_registry_meta read error: {e}"))?;
        if let Some(prev_v) = prev {
            if ver_i < prev_v {
                return Err(format!(
                    "dept registry version rollback ({ver_i} < {prev_v})"
                ));
            }
        }
        self.conn
            .execute(
                "INSERT INTO dept_registry_meta (id, max_version) VALUES (1, ?1)
                 ON CONFLICT(id) DO UPDATE SET max_version = MAX(dept_registry_meta.max_version, excluded.max_version)",
                params![ver_i],
            )
            .map_err(|e| format!("policy db dept_registry_meta write error: {e}"))?;
        Ok(())
    }

    pub fn get_ward_merkle_root(&self, ward_id: &str) -> Result<Option<[u8; 32]>, String> {
        let row: Option<String> = self
            .conn
            .query_row(
                "SELECT root_hex FROM ward_merkle_roots WHERE ward_id = ?1",
                params![ward_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("policy db get_ward_merkle_root error: {e}"))?;
        match row {
            None => Ok(None),
            Some(hex_s) => {
                let bytes = hex::decode(hex_s.trim())
                    .map_err(|e| format!("corrupted ward root hex: {e}"))?;
                let arr: [u8; 32] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "corrupted ward root length (expected 32 bytes)".to_string())?;
                Ok(Some(arr))
            }
        }
    }

    pub fn put_ward_merkle_root(
        &self,
        ward_id: &str,
        root: &[u8; 32],
        updated_at: i64,
    ) -> Result<(), String> {
        let root_hex = hex::encode(root);
        self.conn
            .execute(
                "INSERT INTO ward_merkle_roots (ward_id, root_hex, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(ward_id) DO UPDATE
                 SET root_hex = excluded.root_hex, updated_at = excluded.updated_at",
                params![ward_id, root_hex, updated_at],
            )
            .map_err(|e| format!("policy db put_ward_merkle_root error: {e}"))?;
        Ok(())
    }

    /// Returns `Ok(true)` if newly inserted, `Ok(false)` if already spent, `Err` on DB error.
    pub fn insert_nullifier(&self, scope_id: &str, nullifier_hex: &str) -> Result<bool, String> {
        let changed = self
            .conn
            .execute(
                "INSERT OR IGNORE INTO spent_nullifiers (scope_id, nullifier_hex) VALUES (?1, ?2)",
                params![scope_id, nullifier_hex],
            )
            .map_err(|e| format!("policy db insert_nullifier error: {e}"))?;
        Ok(changed > 0)
    }

    /// Atomically checks/inserts the reporter ZK nullifier, persists initial `issue_states_v2`,
    /// and protects `event_id` in a single `BEGIN IMMEDIATE` transaction so duplicate nullifiers
    /// or write errors never leave orphan state or burned nullifiers.
    pub fn commit_initial_issue_atomic(
        &self,
        issue_id: &str,
        event_id: &str,
        scope_id: &str,
        nullifier_hex: &str,
        state: PersistedIssueState,
    ) -> Result<bool, String> {
        self.conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("policy db begin failed: {e}"))?;
        let tx_res: Result<bool, String> = (|| {
            let changed = self
                .conn
                .execute(
                    "INSERT OR IGNORE INTO spent_nullifiers (scope_id, nullifier_hex) VALUES (?1, ?2)",
                    params![scope_id, nullifier_hex],
                )
                .map_err(|e| format!("policy db insert_nullifier error: {e}"))?;
            if changed == 0 {
                return Ok(false);
            }
            self.conn
                .execute(
                    "INSERT INTO issue_states_v2 (issue_id, last_created_at, last_stage, silent_on_breach, sla_deadline_utc, timely_official_response_seen)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(issue_id) DO UPDATE
                     SET last_created_at = excluded.last_created_at,
                         last_stage = excluded.last_stage,
                         silent_on_breach = MAX(issue_states_v2.silent_on_breach, excluded.silent_on_breach),
                         sla_deadline_utc = COALESCE(issue_states_v2.sla_deadline_utc, excluded.sla_deadline_utc),
                         timely_official_response_seen = MAX(issue_states_v2.timely_official_response_seen, excluded.timely_official_response_seen)",
                    params![
                        issue_id,
                        state.last_created_at,
                        state.last_stage.as_str(),
                        i64::from(state.silent_on_breach),
                        state.sla_deadline_utc,
                        i64::from(state.timely_official_response_seen),
                    ],
                )
                .map_err(|e| format!("policy db put_issue_state error: {e}"))?;
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO protected_events (event_id) VALUES (?1)",
                    params![event_id],
                )
                .map_err(|e| format!("policy db insert_protected error: {e}"))?;
            Ok(true)
        })();
        match tx_res {
            Ok(true) => {
                self.conn
                    .execute_batch("COMMIT")
                    .map_err(|e| format!("policy db commit failed: {e}"))?;
                Ok(true)
            }
            Ok(false) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Ok(false)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Atomically prunes expired `kind:3883` nonces, rejects duplicate nonces or non-monotonic
    /// `created_at` per `(target_id, jurisdiction)`, and persists the new watermark.
    pub fn record_kind3883_replay(
        &self,
        nonce: &str,
        expires_at: i64,
        jurisdiction: &str,
        targets: &[String],
        created_at: i64,
        now_utc: i64,
    ) -> Result<(), String> {
        self.conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("policy db tx begin error: {e}"))?;
        let res = (|| -> Result<(), String> {
            self.conn
                .execute(
                    "DELETE FROM kind3883_nonces WHERE expires_at < ?1",
                    params![now_utc],
                )
                .map_err(|e| format!("policy db nonce prune error: {e}"))?;
            let changed = self
                .conn
                .execute(
                    "INSERT OR IGNORE INTO kind3883_nonces (nonce, expires_at) VALUES (?1, ?2)",
                    params![nonce, expires_at],
                )
                .map_err(|e| format!("policy db kind3883 nonce insert error: {e}"))?;
            if changed == 0 {
                return Err("replayed kind:3883 nonce".to_string());
            }
            let unique_targets: std::collections::BTreeSet<&str> =
                targets.iter().map(|s| s.as_str()).collect();
            for target in unique_targets {
                let prev: Option<i64> = self
                    .conn
                    .query_row(
                        "SELECT max_created_at FROM kind3883_monotonic WHERE target_id = ?1 AND jurisdiction = ?2",
                        params![target, jurisdiction],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| format!("policy db kind3883 monotonic read error: {e}"))?;
                if let Some(prev_ts) = prev {
                    if created_at <= prev_ts {
                        return Err(format!(
                            "kind:3883 non-monotonic created_at ({created_at} <= {prev_ts})"
                        ));
                    }
                }
                self.conn
                    .execute(
                        "INSERT INTO kind3883_monotonic (target_id, jurisdiction, max_created_at)
                         VALUES (?1, ?2, ?3)
                         ON CONFLICT(target_id, jurisdiction) DO UPDATE
                         SET max_created_at = excluded.max_created_at",
                        params![target, jurisdiction, created_at],
                    )
                    .map_err(|e| format!("policy db kind3883 monotonic write error: {e}"))?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.conn
                    .execute_batch("COMMIT")
                    .map_err(|e| format!("policy db tx commit error: {e}"))?;
                Ok(())
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn get_post_author(&self, post_id: &str) -> Result<Option<(String, Vec<String>)>, String> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT author_pubkey, mentioned_pubkeys_json FROM post_authors WHERE post_id = ?1",
                params![post_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("policy db get_post_author error: {e}"))?;
        match row {
            None => Ok(None),
            Some((pk, mentions_json)) => {
                let mentions: Vec<String> = serde_json::from_str(&mentions_json).unwrap_or_default();
                Ok(Some((pk, mentions)))
            }
        }
    }

    pub fn put_post_author(
        &self,
        post_id: &str,
        author_pubkey: &str,
        mentioned_pubkeys: &[String],
        created_at: i64,
    ) -> Result<(), String> {
        let mentions_json =
            serde_json::to_string(mentioned_pubkeys).map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "INSERT OR IGNORE INTO post_authors (post_id, author_pubkey, mentioned_pubkeys_json, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![post_id, author_pubkey, mentions_json, created_at],
            )
            .map_err(|e| format!("policy db put_post_author error: {e}"))?;
        Ok(())
    }

    pub fn get_post_gate(&self, post_id: &str) -> Result<Option<(String, i64, String)>, String> {
        self.conn
            .query_row(
                "SELECT author_pubkey, updated_at, gate_json FROM post_interaction_gates WHERE post_id = ?1",
                params![post_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| format!("policy db get_post_gate error: {e}"))
    }

    pub fn put_post_gate(
        &self,
        post_id: &str,
        author_pubkey: &str,
        updated_at: i64,
        gate_json: &str,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO post_interaction_gates (post_id, author_pubkey, updated_at, gate_json)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(post_id) DO UPDATE
                 SET updated_at = excluded.updated_at, gate_json = excluded.gate_json
                 WHERE post_interaction_gates.author_pubkey = excluded.author_pubkey
                   AND excluded.updated_at > post_interaction_gates.updated_at",
                params![post_id, author_pubkey, updated_at, gate_json],
            )
            .map_err(|e| format!("policy db put_post_gate error: {e}"))?;
        Ok(())
    }

    pub fn replace_public_follows(
        &self,
        follower_pubkey: &str,
        followed_pubkeys: &[String],
        updated_at: i64,
    ) -> Result<(), String> {
        self.conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| format!("policy db tx begin error: {e}"))?;
        let res = (|| -> Result<(), String> {
            let prev: Option<i64> = self
                .conn
                .query_row(
                    "SELECT MAX(updated_at) FROM public_follows WHERE follower_pubkey = ?1",
                    params![follower_pubkey],
                    |r| r.get(0),
                )
                .map_err(|e| format!("policy db public_follows max read error: {e}"))?;
            if let Some(prev_ts) = prev {
                if updated_at < prev_ts {
                    return Ok(());
                }
            }
            self.conn
                .execute(
                    "DELETE FROM public_follows WHERE follower_pubkey = ?1",
                    params![follower_pubkey],
                )
                .map_err(|e| format!("policy db public_follows delete error: {e}"))?;
            let mut stmt = self
                .conn
                .prepare(
                    "INSERT OR REPLACE INTO public_follows (follower_pubkey, followed_pubkey, updated_at)
                     VALUES (?1, ?2, ?3)",
                )
                .map_err(|e| format!("policy db public_follows prepare error: {e}"))?;
            for pk in followed_pubkeys {
                stmt.execute(params![follower_pubkey, pk, updated_at])
                    .map_err(|e| format!("policy db public_follows insert error: {e}"))?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.conn
                    .execute_batch("COMMIT")
                    .map_err(|e| format!("policy db tx commit error: {e}"))?;
                Ok(())
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn has_public_or_scoped_follow(
        &self,
        follower_pubkey: &str,
        author_pubkey: &str,
    ) -> Result<bool, String> {
        let pub_hit = self
            .conn
            .query_row(
                "SELECT 1 FROM public_follows WHERE follower_pubkey = ?1 AND followed_pubkey = ?2",
                params![follower_pubkey, author_pubkey],
                |_| Ok(()),
            )
            .optional()
            .map_err(|e| format!("policy db public_follows lookup error: {e}"))?;
        if pub_hit.is_some() {
            return Ok(true);
        }
        let scoped_hit = self
            .conn
            .query_row(
                "SELECT 1 FROM scoped_follow_attestations WHERE follower_pubkey = ?1 AND author_pubkey = ?2",
                params![follower_pubkey, author_pubkey],
                |_| Ok(()),
            )
            .optional()
            .map_err(|e| format!("policy db scoped_follow lookup error: {e}"))?;
        Ok(scoped_hit.is_some())
    }

    pub fn put_scoped_follow_attestation(
        &self,
        follower_pubkey: &str,
        author_pubkey: &str,
        event_id: &str,
        updated_at: i64,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO scoped_follow_attestations (follower_pubkey, author_pubkey, event_id, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(follower_pubkey, author_pubkey) DO UPDATE
                 SET event_id = excluded.event_id, updated_at = excluded.updated_at
                 WHERE excluded.updated_at >= scoped_follow_attestations.updated_at",
                params![follower_pubkey, author_pubkey, event_id, updated_at],
            )
            .map_err(|e| format!("policy db put_scoped_follow_attestation error: {e}"))?;
        Ok(())
    }

    pub fn delete_scoped_follow_by_event(
        &self,
        follower_pubkey: &str,
        event_id: &str,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "DELETE FROM scoped_follow_attestations WHERE follower_pubkey = ?1 AND event_id = ?2",
                params![follower_pubkey, event_id],
            )
            .map_err(|e| format!("policy db delete_scoped_follow_by_event error: {e}"))?;
        Ok(())
    }

    pub fn delete_scoped_follow_by_pair(
        &self,
        follower_pubkey: &str,
        author_pubkey: &str,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "DELETE FROM scoped_follow_attestations WHERE follower_pubkey = ?1 AND author_pubkey = ?2",
                params![follower_pubkey, author_pubkey],
            )
            .map_err(|e| format!("policy db delete_scoped_follow_by_pair error: {e}"))?;
        Ok(())
    }

    pub fn get_reply_root(&self, event_id: &str) -> Result<Option<String>, String> {
        self.conn
            .query_row(
                "SELECT root_id FROM reply_roots WHERE event_id = ?1",
                params![event_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("policy db get_reply_root error: {e}"))
    }

    pub fn put_reply_root(&self, event_id: &str, root_id: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO reply_roots (event_id, root_id) VALUES (?1, ?2)",
                params![event_id, root_id],
            )
            .map_err(|e| format!("policy db put_reply_root error: {e}"))?;
        Ok(())
    }
}

fn parse_stage(s: &str) -> Option<IssueStage> {
    match s {
        "REPORTED" => Some(IssueStage::Reported),
        "CORROBORATED" => Some(IssueStage::Corroborated),
        "LOCKED_SLA_ACTIVE" => Some(IssueStage::LockedSlaActive),
        "BOTTLENECK_TAGGED" => Some(IssueStage::BottleneckTagged),
        "BREACHED_ESCALATED" => Some(IssueStage::BreachedEscalated),
        "PENDING_VERIFICATION" => Some(IssueStage::PendingVerification),
        "RESOLVED" => Some(IssueStage::Resolved),
        "FLAGGED_FRAUDULENT" => Some(IssueStage::FlaggedFraudulent),
        _ => None,
    }
}
