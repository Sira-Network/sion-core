//! Encrypted on-disk SQLCipher persistence store (`UC-23`).
//!
//! Guarantees:
//! - `PRAGMA key = "x'<64-hex>'"` immediately on open; key buffer is zeroized on drop.
//! - Schema integrity check executes on open so a wrong key fails closed before returning `Self`.
//! - `WAL` + `synchronous = FULL` + `secure_delete = ON` + `foreign_keys = ON`.
//! - `shred_and_close()` overwrites the database file (plus `-wal` and `-shm`) with CSPRNG bytes
//!   and zeroes before unlinking.

use crate::errors::StorageDuressError;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

const MAX_KV_NAMESPACE_BYTES: usize = 64;
const MAX_KV_KEY_BYTES: usize = 256;
const MAX_KV_VALUE_BYTES: usize = 4 * 1024 * 1024;
const MAX_EVENT_JSON_BYTES: usize = 65_536;

fn reject_if_symlink(path: &Path) -> Result<(), StorageDuressError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(StorageDuressError::IoError(format!(
            "refusing symlink path: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StorageDuressError::IoError(format!("symlink_metadata: {e}"))),
    }
}

fn append_os_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

struct ImmediateTx<'a> {
    conn: &'a Connection,
    committed: bool,
}

impl<'a> ImmediateTx<'a> {
    fn begin(conn: &'a Connection) -> Result<Self, StorageDuressError> {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("begin immediate: {e}")))?;
        Ok(Self {
            conn,
            committed: false,
        })
    }

    fn commit(mut self) -> Result<(), StorageDuressError> {
        self.conn
            .execute_batch("COMMIT;")
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("commit: {e}")))?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for ImmediateTx<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
    }
}

/// Encrypted SQLCipher database handle storing vault blobs, dedup hashes, and signed events.
pub struct SqlCipherVaultStore {
    conn: Connection,
    db_path: PathBuf,
}

impl std::fmt::Debug for SqlCipherVaultStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlCipherVaultStore")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl SqlCipherVaultStore {
    /// Opens or creates a SQLCipher-encrypted database using a 32-byte key.
    /// Fails closed if the key is wrong or the file is corrupted.
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Self, StorageDuressError> {
        reject_if_symlink(path)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                reject_if_symlink(parent)?;
                fs::create_dir_all(parent)
                    .map_err(|e| StorageDuressError::IoError(format!("mkdir failed: {e}")))?;
            }
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("sqlcipher open: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }

        let mut key_hex = hex::encode(key);
        let pragma_sql = format!("PRAGMA key = \"x'{key_hex}'\";");
        key_hex.zeroize();
        let pragma_res = conn.execute_batch(&pragma_sql);
        // Overwrite pragma string promptly
        let mut pragma_owned = pragma_sql;
        pragma_owned.zeroize();
        pragma_res
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("sqlcipher key: {e}")))?;

        // Fail closed immediately on wrong key by reading sqlite_master
        let _schema_count: i64 = conn
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
            .map_err(|_| StorageDuressError::AuthenticationFailed)?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA cache_size = -16384;
             PRAGMA wal_autocheckpoint = 1000;
             PRAGMA journal_size_limit = 8388608;
             PRAGMA mmap_size = 67108864;
             CREATE TABLE IF NOT EXISTS kv_blobs (
                 namespace TEXT NOT NULL,
                 key TEXT NOT NULL,
                 value BLOB NOT NULL,
                 updated_at_utc INTEGER NOT NULL,
                 PRIMARY KEY (namespace, key)
             );
             CREATE TABLE IF NOT EXISTS nostr_events (
                 event_id TEXT PRIMARY KEY,
                 kind INTEGER NOT NULL,
                 pubkey TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 raw_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_nostr_kind_ts
                 ON nostr_events (kind, created_at DESC);
             CREATE VIRTUAL TABLE IF NOT EXISTS nostr_events_fts
                 USING fts5(event_id UNINDEXED, content, tags_text, tokenize='unicode61');
             CREATE TABLE IF NOT EXISTS dedup_entries (
                 cell_key TEXT NOT NULL,
                 dhash_hex TEXT NOT NULL,
                 issue_id TEXT NOT NULL,
                 PRIMARY KEY (cell_key, dhash_hex)
             );",
        )
        .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("sqlcipher schema: {e}")))?;

        Ok(Self {
            conn,
            db_path: path.to_path_buf(),
        })
    }

    pub fn put_kv(
        &self,
        namespace: &str,
        key: &str,
        value: &[u8],
        now_utc: i64,
    ) -> Result<(), StorageDuressError> {
        if namespace.is_empty()
            || namespace.len() > MAX_KV_NAMESPACE_BYTES
            || key.is_empty()
            || key.len() > MAX_KV_KEY_BYTES
            || value.len() > MAX_KV_VALUE_BYTES
        {
            return Err(StorageDuressError::IoError(
                "put_kv exceeds bounded namespace/key/value limits".to_string(),
            ));
        }
        self.conn
            .execute(
                "INSERT INTO kv_blobs (namespace, key, value, updated_at_utc)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(namespace, key) DO UPDATE
                 SET value = excluded.value, updated_at_utc = excluded.updated_at_utc",
                params![namespace, key, value, now_utc],
            )
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("kv put: {e}")))?;
        Ok(())
    }

    pub fn get_kv(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, StorageDuressError> {
        self.conn
            .query_row(
                "SELECT value FROM kv_blobs WHERE namespace = ?1 AND key = ?2",
                params![namespace, key],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("kv get: {e}")))
    }

    pub fn put_event(
        &self,
        event_id: &str,
        kind: u16,
        pubkey: &str,
        created_at: i64,
        raw_json: &str,
    ) -> Result<(), StorageDuressError> {
        if event_id.is_empty() || event_id.len() > 128 || raw_json.len() > MAX_EVENT_JSON_BYTES {
            return Err(StorageDuressError::IoError(
                "event id or JSON exceeds bounds (<=128B id, <=64 KiB JSON)".to_string(),
            ));
        }
        let (content, tags_text) = extract_searchable_fields(raw_json);
        let tx = ImmediateTx::begin(&self.conn)?;
        let inserted = self
            .conn
            .execute(
                "INSERT INTO nostr_events (event_id, kind, pubkey, created_at, raw_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(event_id) DO NOTHING",
                params![event_id, kind as i64, pubkey, created_at, raw_json],
            )
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("event put: {e}")))?;
        if inserted > 0 {
            self.conn
                .execute(
                    "INSERT INTO nostr_events_fts (event_id, content, tags_text) VALUES (?1, ?2, ?3)",
                    params![event_id, content, tags_text],
                )
                .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("fts put: {e}")))?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Commits a batch of events inside a single atomic `BEGIN IMMEDIATE ... COMMIT` transaction,
    /// slashing flash fsyncs by >95% while keeping `nostr_events` and `nostr_events_fts` in sync.
    pub fn put_events_batch(&self, batch: &[PendingEvent]) -> Result<usize, StorageDuressError> {
        if batch.is_empty() {
            return Ok(0);
        }
        if batch.len() > MAX_COALESCER_BATCH_SIZE {
            return Err(StorageDuressError::IoError(format!(
                "batch size {} exceeds cap {MAX_COALESCER_BATCH_SIZE}",
                batch.len()
            )));
        }
        for ev in batch {
            if ev.event_id.is_empty() || ev.event_id.len() > 128 || ev.raw_json.len() > MAX_EVENT_JSON_BYTES {
                return Err(StorageDuressError::IoError(
                    "batch event exceeds id or 64 KiB JSON cap".to_string(),
                ));
            }
        }
        let tx = ImmediateTx::begin(&self.conn)?;
        let mut count = 0usize;
        {
            let mut stmt_ev = self
                .conn
                .prepare_cached(
                    "INSERT INTO nostr_events (event_id, kind, pubkey, created_at, raw_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(event_id) DO NOTHING",
                )
                .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("batch prep ev: {e}")))?;
            let mut stmt_fts = self
                .conn
                .prepare_cached(
                    "INSERT INTO nostr_events_fts (event_id, content, tags_text) VALUES (?1, ?2, ?3)",
                )
                .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("batch prep fts: {e}")))?;
            for ev in batch {
                let inserted = stmt_ev
                    .execute(params![ev.event_id, ev.kind as i64, ev.pubkey, ev.created_at, ev.raw_json])
                    .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("batch put ev: {e}")))?;
                if inserted > 0 {
                    let (content, tags_text) = extract_searchable_fields(&ev.raw_json);
                    stmt_fts
                        .execute(params![ev.event_id, content, tags_text])
                        .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("batch put fts: {e}")))?;
                    count += 1;
                }
            }
        }
        tx.commit()?;
        Ok(count)
    }

    /// Removes an event from both `nostr_events` and encrypted `nostr_events_fts` atomically.
    pub fn delete_event(&self, event_id: &str) -> Result<bool, StorageDuressError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let deleted = self
            .conn
            .execute("DELETE FROM nostr_events WHERE event_id = ?1", params![event_id])
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("del ev: {e}")))?;
        self.conn
            .execute("DELETE FROM nostr_events_fts WHERE event_id = ?1", params![event_id])
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("del fts: {e}")))?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    /// Searches encrypted `nostr_events_fts` with strict query sanitization (prevents FTS5 injection/DoS).
    pub fn search_events_fts(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<String>, StorageDuressError> {
        let match_expr = sanitize_fts5_query(query)?;
        let cap = limit.clamp(1, 200) as i64;
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT e.raw_json
                 FROM nostr_events_fts f
                 JOIN nostr_events e ON e.event_id = f.event_id
                 WHERE nostr_events_fts MATCH ?1
                 ORDER BY e.created_at DESC, e.event_id ASC
                 LIMIT ?2",
            )
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("fts prep: {e}")))?;
        let rows = stmt
            .query_map(params![match_expr, cap], |row| row.get::<_, String>(0))
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("fts map: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| StorageDuressError::CorruptedEnvelope(format!("fts row: {e}")))?);
        }
        Ok(out)
    }

    pub fn get_events_by_kind(&self, kind: u16, limit: usize) -> Result<Vec<String>, StorageDuressError> {
        let cap = limit.min(500) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT raw_json FROM nostr_events WHERE kind = ?1
                 ORDER BY created_at DESC, event_id ASC LIMIT ?2",
            )
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("event query: {e}")))?;
        let rows = stmt
            .query_map(params![kind as i64, cap], |row| row.get::<_, String>(0))
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("event map: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| StorageDuressError::CorruptedEnvelope(format!("event row: {e}")))?);
        }
        Ok(out)
    }

    /// Force WAL checkpoint so all encrypted pages flush to the main `.db` file.
    pub fn checkpoint(&self) -> Result<(), StorageDuressError> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|e| StorageDuressError::CorruptedEnvelope(format!("checkpoint: {e}")))?;
        Ok(())
    }

    /// Closes the encrypted DB and shreds the DB, `-wal`, and `-shm` files on disk.
    pub fn shred_and_close(self) -> Result<(), StorageDuressError> {
        let db_path = self.db_path.clone();
        drop(self.conn);
        for suffix in ["", "-wal", "-shm"] {
            let p = if suffix.is_empty() {
                db_path.clone()
            } else {
                append_os_suffix(&db_path, suffix)
            };
            shred_file_strict(&p)?;
        }
        Ok(())
    }
}

/// Hard bounds for `EventWriteCoalescer` (protects phone flash & battery).
pub const DEFAULT_COALESCER_BATCH_SIZE: usize = 128;
pub const MAX_COALESCER_BATCH_SIZE: usize = 512;
pub const DEFAULT_COALESCER_FLUSH_SECS: i64 = 30;
pub const MAX_COALESCER_FLUSH_SECS: i64 = 120;
const MAX_FTS_QUERY_BYTES: usize = 256;
const MAX_FTS_TERMS: usize = 8;

/// Queued event awaiting batched atomic commit into SQLCipher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEvent {
    pub event_id: String,
    pub kind: u16,
    pub pubkey: String,
    pub created_at: i64,
    pub raw_json: String,
}

/// Batches high-frequency feed/event writes (default 128 items or 30s) into single SQLCipher
/// transactions to cut flash wear and radio/fsync wakeups. Critical `put_kv` calls stay immediate.
pub struct EventWriteCoalescer {
    store: SqlCipherVaultStore,
    buffer: Vec<PendingEvent>,
    seen_ids: std::collections::HashSet<String>,
    max_batch_size: usize,
    flush_interval_secs: i64,
    last_flush_utc: i64,
}

impl std::fmt::Debug for EventWriteCoalescer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventWriteCoalescer")
            .field("buffered", &self.buffer.len())
            .field("max_batch_size", &self.max_batch_size)
            .field("flush_interval_secs", &self.flush_interval_secs)
            .finish_non_exhaustive()
    }
}

impl EventWriteCoalescer {
    pub fn new(
        store: SqlCipherVaultStore,
        max_batch_size: usize,
        flush_interval_secs: i64,
        now_utc: i64,
    ) -> Self {
        Self {
            store,
            buffer: Vec::new(),
            seen_ids: std::collections::HashSet::new(),
            max_batch_size: max_batch_size.clamp(1, MAX_COALESCER_BATCH_SIZE),
            flush_interval_secs: flush_interval_secs.clamp(1, MAX_COALESCER_FLUSH_SECS),
            last_flush_utc: now_utc,
        }
    }

    pub fn default_mobile(store: SqlCipherVaultStore, now_utc: i64) -> Self {
        Self::new(
            store,
            DEFAULT_COALESCER_BATCH_SIZE,
            DEFAULT_COALESCER_FLUSH_SECS,
            now_utc,
        )
    }

    pub fn pending_len(&self) -> usize {
        self.buffer.len()
    }

    pub fn store(&self) -> &SqlCipherVaultStore {
        &self.store
    }

    /// Enqueues an event (deduped in-buffer) and auto-flushes if batch cap or flush window hit.
    pub fn enqueue(&mut self, ev: PendingEvent, now_utc: i64) -> Result<usize, StorageDuressError> {
        if ev.event_id.is_empty() || ev.event_id.len() > 128 || ev.raw_json.len() > MAX_EVENT_JSON_BYTES {
            return Err(StorageDuressError::IoError(
                "enqueue event exceeds id or 64 KiB JSON cap".to_string(),
            ));
        }
        if self.seen_ids.insert(ev.event_id.clone()) {
            self.buffer.push(ev);
        }
        if self.buffer.len() >= self.max_batch_size
            || now_utc.saturating_sub(self.last_flush_utc) >= self.flush_interval_secs
        {
            return self.flush(now_utc);
        }
        Ok(0)
    }

    pub fn maybe_flush(&mut self, now_utc: i64) -> Result<usize, StorageDuressError> {
        if !self.buffer.is_empty()
            && now_utc.saturating_sub(self.last_flush_utc) >= self.flush_interval_secs
        {
            return self.flush(now_utc);
        }
        Ok(0)
    }

    pub fn flush(&mut self, now_utc: i64) -> Result<usize, StorageDuressError> {
        if self.buffer.is_empty() {
            self.last_flush_utc = now_utc;
            return Ok(0);
        }
        // Commit BEFORE draining so transient SQLITE_BUSY/IO errors never lose buffered events.
        let written = self.store.put_events_batch(&self.buffer)?;
        self.buffer.clear();
        self.seen_ids.clear();
        self.last_flush_utc = now_utc;
        Ok(written)
    }

    /// Immediately clears buffered events and shreds the encrypted DB + WAL + SHM files.
    pub fn discard_and_shred(mut self) -> Result<(), StorageDuressError> {
        for ev in &mut self.buffer {
            ev.raw_json.zeroize();
        }
        self.buffer.clear();
        self.seen_ids.clear();
        self.store.shred_and_close()
    }
}

fn extract_searchable_fields(raw_json: &str) -> (String, String) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return (String::new(), String::new());
    };
    let content = val
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut tags_out = Vec::new();
    if let Some(arr) = val.get("tags").and_then(|v| v.as_array()) {
        for item in arr.iter().take(32) {
            if let Some(t) = item.as_array() {
                if let (Some(k), Some(v)) = (
                    t.first().and_then(|x| x.as_str()),
                    t.get(1).and_then(|x| x.as_str()),
                ) {
                    if matches!(k, "t" | "ward" | "g" | "subject" | "title") {
                        tags_out.push(v);
                    }
                }
            }
        }
    }
    (content, tags_out.join(" "))
}

/// Strictly quotes up to 8 plain search terms with `AND` so hostile FTS5 syntax
/// (`OR`, `NOT`, `NEAR`, `content:`, `*`, `"`, NUL) cannot inject operators or crash queries.
fn sanitize_fts5_query(query: &str) -> Result<String, StorageDuressError> {
    if query.is_empty() || query.len() > MAX_FTS_QUERY_BYTES || query.bytes().any(|b| b == 0) {
        return Err(StorageDuressError::IoError(
            "invalid FTS5 query (empty, NUL, or >256 bytes)".to_string(),
        ));
    }
    let mut terms = Vec::new();
    for raw_tok in query.split_whitespace() {
        let clean: String = raw_tok
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '#'))
            .collect();
        if !clean.is_empty() {
            terms.push(format!("\"{clean}\""));
            if terms.len() >= MAX_FTS_TERMS {
                break;
            }
        }
    }
    if terms.is_empty() {
        return Err(StorageDuressError::IoError(
            "FTS5 query contains no searchable terms".to_string(),
        ));
    }
    Ok(terms.join(" AND "))
}

fn shred_file_strict(path: &Path) -> Result<(), StorageDuressError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(StorageDuressError::IoError(format!("metadata failed: {e}"))),
    };
    if meta.file_type().is_symlink() {
        return Err(StorageDuressError::IoError(format!(
            "refusing to shred symlink: {}",
            path.display()
        )));
    }
    let len = meta.len() as usize;
    if len > 0 {
        let mut f = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| StorageDuressError::IoError(format!("shred open: {e}")))?;
        let mut buf = vec![0_u8; len.min(64 * 1024)];
        for pass in 0..2 {
            f.seek(SeekFrom::Start(0))
                .map_err(|e| StorageDuressError::IoError(format!("seek: {e}")))?;
            let mut rem = len;
            while rem > 0 {
                let n = rem.min(buf.len());
                if pass == 0 {
                    getrandom::fill(&mut buf[..n])
                        .map_err(|e| StorageDuressError::IoError(format!("rng: {e}")))?;
                } else {
                    buf[..n].fill(0);
                }
                f.write_all(&buf[..n])
                    .map_err(|e| StorageDuressError::IoError(format!("overwrite: {e}")))?;
                rem -= n;
            }
            f.sync_all()
                .map_err(|e| StorageDuressError::IoError(format!("sync_all: {e}")))?;
        }
        buf.zeroize();
    }
    fs::remove_file(path)
        .map_err(|e| StorageDuressError::IoError(format!("remove failed: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> PathBuf {
        let mut nonce = [0_u8; 8];
        getrandom::fill(&mut nonce).expect("rng");
        std::env::temp_dir().join(format!("sion-sqlcipher-{name}-{}.db", hex::encode(nonce)))
    }

    #[test]
    fn roundtrip_and_no_plaintext_on_disk() {
        let path = temp_db("enc");
        let key = [0x42_u8; 32];
        let secret_marker = "TOP-SECRET-CITIZEN-WITNESS-PAYLOAD-987654";
        {
            let store = SqlCipherVaultStore::open(&path, &key).expect("open");
            store
                .put_kv("vault", "draft1", secret_marker.as_bytes(), 1_766_000_000)
                .expect("put");
            store.checkpoint().expect("checkpoint");
            assert_eq!(
                store.get_kv("vault", "draft1").expect("get").as_deref(),
                Some(secret_marker.as_bytes())
            );
        }
        let raw_bytes = fs::read(&path).expect("read raw db");
        assert!(
            !raw_bytes
                .windows(secret_marker.len())
                .any(|w| w == secret_marker.as_bytes()),
            "plaintext leaked to disk in SQLCipher DB"
        );
        // Wrong key MUST fail closed
        let bad_key = [0x99_u8; 32];
        assert!(SqlCipherVaultStore::open(&path, &bad_key).is_err());
        let store = SqlCipherVaultStore::open(&path, &key).expect("reopen");
        assert!(store
            .put_kv("vault", "big", &vec![0_u8; MAX_KV_VALUE_BYTES + 1], 1_766_000_000)
            .is_err());
        store.shred_and_close().expect("shred");
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_open_and_shred() {
        let real = temp_db("sym-target");
        let link = temp_db("sym-link");
        fs::write(&real, b"keep-me").expect("write target");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(SqlCipherVaultStore::open(&link, &[0x11_u8; 32]).is_err());
        assert!(shred_file_strict(&link).is_err());
        assert_eq!(fs::read(&real).expect("target intact"), b"keep-me");
        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&real);
    }
}
