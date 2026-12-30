//! Sira Multi-Replica ContextVM Pool, Anti-DoS Gate, and Offline Vault 2 Edge MCP (`SION#45`).
//!
//! Security guarantees baked in:
//! - **Audit #7b (No lying community replicas):** `SiraReplicaPool` rejects any replica pubkey not
//!   in the Sira-controlled `trusted_pubkeys` allowlist.
//! - **`< 2s` failover:** Any call error or latency `>= 2000 ms` marks the replica degraded so
//!   subsequent requests automatically pick the lowest-latency healthy replica.
//! - **Audit #7a (Anti-DoS):** `verify_contextvm_dos_gate` requires either NIP-13 PoW
//!   (`>= min_pow_bits`) OR a valid constant-time-checked SHA-256 API-credit token hash.
//! - **Offline Edge MCP (`Vault2EdgeMcp`):** Runs 100% locally against Vault 2 zero-PII records
//!   (`get_effectiveness`, `search_gazette_lite`, `get_statute_lite`, `verify_provenance`) and
//!   hard-blocks `get_person` fail-closed.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use subtle::{Choice, ConstantTimeEq};

pub const FAILOVER_LATENCY_MS: u32 = 2_000;

/// Metadata and live health for one trusted Sira Deep MCP Query Replica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiraReplicaEndpoint {
    pub pubkey_hex: String,
    pub relay_url: String,
    pub latency_ms: u32,
    pub consecutive_failures: u32,
    pub last_heartbeat_utc: i64,
}

/// Load-balanced pool of Sira-controlled ContextVM replicas (`Audit #7b`).
#[derive(Debug, Clone)]
pub struct SiraReplicaPool {
    trusted_pubkeys: HashSet<String>,
    replicas: HashMap<String, SiraReplicaEndpoint>,
}

impl SiraReplicaPool {
    pub fn new(trusted_pubkeys: impl IntoIterator<Item = String>) -> Self {
        let trusted = trusted_pubkeys
            .into_iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        Self {
            trusted_pubkeys: trusted,
            replicas: HashMap::new(),
        }
    }

    /// Register or refresh a replica heartbeat. Rejects untrusted pubkeys fail-closed (`Audit #7b`).
    pub fn register_replica(
        &mut self,
        pubkey_hex: String,
        relay_url: String,
        latency_ms: u32,
        heartbeat_utc: i64,
    ) -> Result<(), String> {
        let pk = pubkey_hex.trim().to_ascii_lowercase();
        if !self.trusted_pubkeys.contains(&pk) {
            return Err(format!("untrusted replica pubkey rejected: {pk}"));
        }
        self.replicas.insert(
            pk.clone(),
            SiraReplicaEndpoint {
                pubkey_hex: pk,
                relay_url,
                latency_ms,
                consecutive_failures: 0,
                last_heartbeat_utc: heartbeat_utc,
            },
        );
        Ok(())
    }

    /// Pick the lowest-latency healthy, non-stale replica.
    pub fn select_best_replica(
        &self,
        now_utc: i64,
        max_stale_secs: i64,
    ) -> Option<&SiraReplicaEndpoint> {
        self.replicas
            .values()
            .filter(|r| {
                r.consecutive_failures == 0
                    && now_utc.saturating_sub(r.last_heartbeat_utc) <= max_stale_secs
            })
            .min_by_key(|r| (r.latency_ms, r.pubkey_hex.as_str()))
    }

    /// Record call outcome; errors or `elapsed_ms >= 2000` trigger failover off this replica.
    pub fn record_call_outcome(&mut self, pubkey_hex: &str, elapsed_ms: u32, ok: bool) {
        let pk = pubkey_hex.trim().to_ascii_lowercase();
        if let Some(ep) = self.replicas.get_mut(&pk) {
            if ok && elapsed_ms < FAILOVER_LATENCY_MS {
                ep.latency_ms = elapsed_ms;
                ep.consecutive_failures = 0;
            } else {
                ep.consecutive_failures = ep.consecutive_failures.saturating_add(1);
                ep.latency_ms = elapsed_ms.max(ep.latency_ms);
            }
        }
    }
}

/// Count exact leading zero bits in a 64-char hex Nostr event ID (NIP-13).
pub fn count_leading_zero_bits(hex_id: &str) -> Result<u32, String> {
    let s = hex_id.trim().to_ascii_lowercase();
    if s.len() != 64 {
        return Err("event_id_hex must be 64 hex chars".to_string());
    }
    let bytes = hex::decode(&s).map_err(|_| "event_id_hex is not valid hex".to_string())?;
    let mut bits: u32 = 0;
    for b in bytes {
        if b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    Ok(bits)
}

fn ct_eq_choice(a: &str, b: &str) -> Choice {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return Choice::from(0u8);
    }
    ab.ct_eq(bb)
}

/// Anti-DoS gate (`Audit #7a`): requires NIP-13 PoW `>= min_pow_bits` OR a valid credit token.
pub fn verify_contextvm_dos_gate(
    event_id_hex: &str,
    min_pow_bits: u32,
    credit_token: Option<&str>,
    valid_token_hashes_hex: &[String],
) -> Result<(), String> {
    if let Some(tok) = credit_token {
        let mut hasher = Sha256::new();
        hasher.update(tok.as_bytes());
        let tok_hash = hex::encode(hasher.finalize());
        let mut matched = Choice::from(0u8);
        for expected in valid_token_hashes_hex {
            matched |= ct_eq_choice(&tok_hash, &expected.trim().to_ascii_lowercase());
        }
        if bool::from(matched) {
            return Ok(());
        }
    }
    let bits = count_leading_zero_bits(event_id_hex)?;
    if bits >= min_pow_bits {
        Ok(())
    } else {
        Err(format!(
            "insufficient PoW ({bits} < {min_pow_bits} bits) and no valid credit token"
        ))
    }
}

/// Zero-PII public Gazette Effectiveness record cached locally inside a SiON App Node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectivenessRecord {
    pub doc_key: String,
    pub ministry: String,
    pub band: String,
    pub readiness_score: f64,
    pub source_sha256: String,
}

/// Zero-PII public gazette summary cached locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GazetteSummaryRecord {
    pub doc_key: String,
    pub title: String,
    pub ministry: String,
    pub summary: String,
    pub source_sha256: String,
}

/// Zero-PII statute provision cached locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatuteRecord {
    pub act: String,
    pub section: String,
    pub text: String,
    pub source_sha256: String,
}

/// Offline Edge MCP engine running strictly on local Vault 2 public snapshots.
#[derive(Debug, Clone, Default)]
pub struct Vault2EdgeMcp {
    pub index_sha256: String,
    pub effectiveness: Vec<EffectivenessRecord>,
    pub gazettes: Vec<GazetteSummaryRecord>,
    pub statutes: Vec<StatuteRecord>,
}

impl Vault2EdgeMcp {
    pub fn new(
        index_sha256: String,
        effectiveness: Vec<EffectivenessRecord>,
        gazettes: Vec<GazetteSummaryRecord>,
        statutes: Vec<StatuteRecord>,
    ) -> Self {
        Self {
            index_sha256,
            effectiveness,
            gazettes,
            statutes,
        }
    }

    /// Execute one offline public-only Edge MCP tool call. Hard-blocks `get_person`.
    pub fn call_tool(&self, tool_name: &str, params: &Value) -> Result<Value, String> {
        match tool_name {
            "get_effectiveness" => {
                let min_f = params
                    .get("ministry")
                    .and_then(Value::as_str)
                    .map(|s| s.to_ascii_lowercase());
                let band_f = params
                    .get("band")
                    .and_then(Value::as_str)
                    .map(|s| s.to_ascii_lowercase());
                let rows: Vec<&EffectivenessRecord> = self
                    .effectiveness
                    .iter()
                    .filter(|r| {
                        min_f
                            .as_ref()
                            .map(|m| r.ministry.to_ascii_lowercase().contains(m))
                            .unwrap_or(true)
                            && band_f
                                .as_ref()
                                .map(|b| r.band.to_ascii_lowercase() == *b)
                                .unwrap_or(true)
                    })
                    .collect();
                let count = rows.len();
                let avg = if count > 0 {
                    rows.iter().map(|r| r.readiness_score).sum::<f64>() / (count as f64)
                } else {
                    0.0
                };
                Ok(json!({ "count": count, "avg_readiness": avg, "rows": rows }))
            }
            "search_gazette_lite" => {
                let q = params
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if q.is_empty() {
                    return Err("query must be non-empty".to_string());
                }
                let matches: Vec<&GazetteSummaryRecord> = self
                    .gazettes
                    .iter()
                    .filter(|g| {
                        g.title.to_ascii_lowercase().contains(&q)
                            || g.summary.to_ascii_lowercase().contains(&q)
                            || g.ministry.to_ascii_lowercase().contains(&q)
                    })
                    .collect();
                Ok(json!({ "count": matches.len(), "matches": matches }))
            }
            "get_statute_lite" => {
                let act_f = params
                    .get("act")
                    .and_then(Value::as_str)
                    .map(|s| s.to_ascii_lowercase());
                let sec_f = params
                    .get("section")
                    .and_then(Value::as_str)
                    .map(|s| s.to_ascii_lowercase());
                let matches: Vec<&StatuteRecord> = self
                    .statutes
                    .iter()
                    .filter(|st| {
                        act_f
                            .as_ref()
                            .map(|a| st.act.to_ascii_lowercase().contains(a))
                            .unwrap_or(true)
                            && sec_f
                                .as_ref()
                                .map(|s| st.section.to_ascii_lowercase() == *s)
                                .unwrap_or(true)
                    })
                    .collect();
                Ok(json!({ "count": matches.len(), "statutes": matches }))
            }
            "verify_provenance" => {
                let dk = params.get("doc_key").and_then(Value::as_str).unwrap_or("");
                let claimed = params
                    .get("sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let found_sha = self
                    .effectiveness
                    .iter()
                    .find(|r| r.doc_key == dk)
                    .map(|r| r.source_sha256.as_str())
                    .or_else(|| {
                        self.gazettes
                            .iter()
                            .find(|g| g.doc_key == dk)
                            .map(|g| g.source_sha256.as_str())
                    });
                let verified = found_sha
                    .map(|s| bool::from(ct_eq_choice(&s.to_ascii_lowercase(), &claimed)))
                    .unwrap_or(false);
                Ok(json!({
                    "doc_key": dk,
                    "verified": verified,
                    "index_sha256": self.index_sha256
                }))
            }
            "get_person" | "get_comovement" | "get_findings" | "get_forensics" => {
                Err(format!("tool {tool_name} is blocked on public Edge MCP (DPDP/Audit #1)"))
            }
            other => Err(format!("unknown Edge MCP tool: {other}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replica_pool_blocks_untrusted_and_fails_over_under_2s() {
        let mut pool = SiraReplicaPool::new(["pk1".to_string(), "pk2".to_string()]);
        assert!(pool
            .register_replica("rogue".to_string(), "wss://evil".to_string(), 5, 100)
            .is_err());

        pool.register_replica("pk1".to_string(), "wss://r1".to_string(), 40, 100)
            .expect("trusted pk1");
        pool.register_replica("pk2".to_string(), "wss://r2".to_string(), 90, 100)
            .expect("trusted pk2");

        assert_eq!(
            pool.select_best_replica(110, 60).map(|r| r.pubkey_hex.as_str()),
            Some("pk1")
        );

        // Simulate >= 2s slowness/timeout on pk1 -> automatic failover to pk2
        pool.record_call_outcome("pk1", 2100, true);
        assert_eq!(
            pool.select_best_replica(115, 60).map(|r| r.pubkey_hex.as_str()),
            Some("pk2")
        );

        // Fresh heartbeat restores pk1
        pool.register_replica("pk1".to_string(), "wss://r1".to_string(), 35, 120)
            .expect("trusted pk1 recovery");
        assert_eq!(
            pool.select_best_replica(125, 60).map(|r| r.pubkey_hex.as_str()),
            Some("pk1")
        );
    }

    #[test]
    fn dos_gate_checks_pow_and_credit_token() {
        let pow_16 = format!("0000{}", "a".repeat(60));
        let pow_12 = format!("000f{}", "a".repeat(60));
        let token = "valid-credit-tok";
        let mut h = Sha256::new();
        h.update(token.as_bytes());
        let tok_hash = hex::encode(h.finalize());

        assert!(verify_contextvm_dos_gate(&pow_16, 16, None, &[]).is_ok());
        assert!(verify_contextvm_dos_gate(&pow_12, 16, None, &[]).is_err());
        assert!(verify_contextvm_dos_gate(&pow_12, 16, Some(token), &[tok_hash]).is_ok());
    }

    #[test]
    fn offline_edge_mcp_runs_all_4_tools_and_blocks_person() {
        let sha = "a".repeat(64);
        let edge = Vault2EdgeMcp::new(
            "idx123".to_string(),
            vec![EffectivenessRecord {
                doc_key: "egz-1".to_string(),
                ministry: "Ministry of Finance".to_string(),
                band: "strong".to_string(),
                readiness_score: 82.0,
                source_sha256: sha.clone(),
            }],
            vec![GazetteSummaryRecord {
                doc_key: "egz-1".to_string(),
                title: "Customs Duty Revision".to_string(),
                ministry: "Ministry of Finance".to_string(),
                summary: "Revised schedule published.".to_string(),
                source_sha256: sha.clone(),
            }],
            vec![StatuteRecord {
                act: "IT Act 2000".to_string(),
                section: "43".to_string(),
                text: "Penalty for damage to computer system.".to_string(),
                source_sha256: sha.clone(),
            }],
        );

        let eff = edge
            .call_tool("get_effectiveness", &json!({"ministry": "finance"}))
            .expect("eff ok");
        assert_eq!(eff["count"], 1);

        let srch = edge
            .call_tool("search_gazette_lite", &json!({"query": "customs"}))
            .expect("search ok");
        assert_eq!(srch["count"], 1);

        let stat = edge
            .call_tool("get_statute_lite", &json!({"act": "it act", "section": "43"}))
            .expect("stat ok");
        assert_eq!(stat["count"], 1);

        let prov = edge
            .call_tool("verify_provenance", &json!({"doc_key": "egz-1", "sha256": sha}))
            .expect("prov ok");
        assert_eq!(prov["verified"], true);

        let prov_bad = edge
            .call_tool("verify_provenance", &json!({"doc_key": "egz-1", "sha256": "b".repeat(64)}))
            .expect("prov bad ok");
        assert_eq!(prov_bad["verified"], false);

        assert!(edge.call_tool("get_person", &json!({"query": "Zz"})).is_err());
        assert!(edge.call_tool("get_comovement", &json!({})).is_err());
    }
}
