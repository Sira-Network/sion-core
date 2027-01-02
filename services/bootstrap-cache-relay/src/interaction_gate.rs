//! Post-level interaction settings (`kind: 33891`), scoped follow attestations
//! (`kind: 33892`), and shared NIP-10 / quote-tag parsing helpers.
//!
//! Enforces strict bounds and fail-closed validation matching the Web PWA and Android
//! evaluators (`evaluatePostInteractionGate` / `PostInteractionEvaluator.evaluate`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_GATE_JSON_BYTES: usize = 16_384;
pub const MAX_ALLOWED_PUBKEY_HASHES: usize = 500;
pub const MAX_PUBLIC_FOLLOWS_PER_AUTHOR: usize = 2_000;
pub const MAX_MENTIONED_PUBKEYS_PER_POST: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostInteractionGate {
    pub v: u32,
    pub post_id: String,
    pub reply_mode: String,
    #[serde(default)]
    pub allow_followers: bool,
    #[serde(default)]
    pub allow_following: bool,
    #[serde(default)]
    pub allow_mentioned: bool,
    #[serde(default)]
    pub allow_lists: bool,
    #[serde(default)]
    pub gate_salt: String,
    #[serde(default)]
    pub allowed_pubkey_hashes: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_quotes: bool,
    #[serde(default)]
    pub logged_in_only: bool,
}

fn default_true() -> bool {
    true
}

impl PostInteractionGate {
    pub fn parse_and_validate(d_tag: &str, content: &str) -> Result<Self, String> {
        if !is_lower_hex64(d_tag) {
            return Err("kind:33891 'd' tag must be 64-char lowercase hex post_id".to_string());
        }
        if content.len() > MAX_GATE_JSON_BYTES {
            return Err(format!(
                "kind:33891 content {} B exceeds {} B cap",
                content.len(),
                MAX_GATE_JSON_BYTES
            ));
        }
        let gate: Self = serde_json::from_str(content)
            .map_err(|e| format!("malformed kind:33891 JSON: {e}"))?;
        if gate.v != 1 {
            return Err(format!("unsupported kind:33891 schema version {}", gate.v));
        }
        if gate.post_id != d_tag {
            return Err("kind:33891 post_id must match 'd' tag".to_string());
        }
        if !matches!(gate.reply_mode.as_str(), "anyone" | "nobody" | "restricted") {
            return Err("kind:33891 reply_mode must be anyone, nobody, or restricted".to_string());
        }
        if !gate.gate_salt.is_empty()
            && (gate.gate_salt.len() > 64
                || !gate
                    .gate_salt
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        {
            return Err("gate_salt must be empty or <= 64 lowercase hex chars".to_string());
        }
        if gate.allowed_pubkey_hashes.len() > MAX_ALLOWED_PUBKEY_HASHES {
            return Err(format!(
                "allowed_pubkey_hashes exceeds cap {MAX_ALLOWED_PUBKEY_HASHES}"
            ));
        }
        for h in &gate.allowed_pubkey_hashes {
            if !is_lower_hex64(h) {
                return Err(
                    "allowed_pubkey_hashes entries must be 64-char lowercase hex".to_string(),
                );
            }
        }
        Ok(gate)
    }
}

/// Computes per-post salted actor hash:
/// - with `gate_salt`: `SHA-256(salt_lower + ":" + postId_lower + ":" + pubkey_lower)`
/// - without `gate_salt`: `SHA-256(postId_lower + ":" + pubkey_lower)`
pub fn compute_post_actor_hash(gate_salt: &str, post_id: &str, actor_pubkey: &str) -> String {
    let mut hasher = Sha256::new();
    let salt = gate_salt.trim().to_ascii_lowercase();
    if !salt.is_empty() {
        hasher.update(salt.as_bytes());
        hasher.update(b":");
    }
    hasher.update(post_id.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b":");
    hasher.update(actor_pubkey.trim().to_ascii_lowercase().as_bytes());
    hex::encode(hasher.finalize())
}

/// Returns NIP-10 root event ID (lowercase 64-hex) if this `kind: 1` event is a reply.
pub fn extract_nip10_root_id(tags: &[Vec<String>]) -> Option<String> {
    let e_tags: Vec<&Vec<String>> = tags
        .iter()
        .filter(|t| {
            t.first().map(String::as_str) == Some("e") && t.get(1).is_some_and(|v| is_hex64(v))
        })
        .collect();
    if e_tags.is_empty() {
        return None;
    }
    if let Some(root) = e_tags
        .iter()
        .find(|t| t.get(3).map(String::as_str) == Some("root"))
    {
        return root.get(1).map(|s| s.to_ascii_lowercase());
    }
    if let Some(reply) = e_tags
        .iter()
        .find(|t| t.get(3).map(String::as_str) == Some("reply"))
    {
        return reply.get(1).map(|s| s.to_ascii_lowercase());
    }
    e_tags.first()?.get(1).map(|s| s.to_ascii_lowercase())
}

/// Returns all unique lowercase 64-hex event IDs referenced by any `"e"` tag (capped at 32).
pub fn extract_all_e_tag_ids(tags: &[Vec<String>]) -> Vec<String> {
    let mut out = Vec::new();
    for t in tags {
        if t.first().map(String::as_str) == Some("e") {
            if let Some(id) = t.get(1) {
                if is_hex64(id) {
                    let norm = id.to_ascii_lowercase();
                    if !out.contains(&norm) {
                        out.push(norm);
                        if out.len() >= 32 {
                            break;
                        }
                    }
                }
            }
        }
    }
    out
}

/// Returns all unique lowercase 64-hex quoted post IDs referenced via `["q", <id>, ...]`.
pub fn extract_quote_post_ids(tags: &[Vec<String>]) -> Vec<String> {
    let mut out = Vec::new();
    for t in tags {
        if t.first().map(String::as_str) == Some("q") {
            if let Some(id) = t.get(1) {
                if is_hex64(id) {
                    let norm = id.to_ascii_lowercase();
                    if !out.contains(&norm) {
                        out.push(norm);
                        if out.len() >= 16 {
                            break;
                        }
                    }
                }
            }
        }
    }
    out
}

/// Extracts unique lowercase 64-hex `p` tag pubkeys (excluding `"quote"`-marked tags).
pub fn extract_valid_p_tags(tags: &[Vec<String>], cap: usize, skip_quotes: bool) -> Vec<String> {
    let mut out = Vec::new();
    for t in tags {
        if t.first().map(String::as_str) == Some("p") {
            if skip_quotes && t.get(3).map(String::as_str) == Some("quote") {
                continue;
            }
            if let Some(pk) = t.get(1) {
                if is_hex64(pk) {
                    let norm = pk.to_ascii_lowercase();
                    if !out.contains(&norm) {
                        out.push(norm);
                        if out.len() >= cap {
                            break;
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
