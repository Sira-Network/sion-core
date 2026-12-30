use crate::errors::CivicTypeError;
use crate::geohash::validate_geohash;
use crate::kinds::CivicEventKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Multi-unit denomination supported by NIP-60/61 federated Cashu mints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CurrencyUnit {
    Sat,
    Msat,
    UsdCents,
    InrPaise,
}

/// 3-way basis-point revenue split (`10_000 bps == 100.00%`) funding citizens,
/// mobile micro-relay operators, and neighborhood NIP-75 street-repair bounties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdPayoutSplit {
    pub viewer_bps: u16,
    pub swarm_node_bps: u16,
    pub ward_bounty_bps: u16,
}

impl AdPayoutSplit {
    pub const TOTAL_BPS: u32 = 10_000;

    /// Balanced civic default: 40% verified viewer, 40% local phone cache/relay nodes,
    /// 20% neighborhood NIP-75 street-repair bounty goal.
    pub const fn default_civic_split() -> Self {
        Self {
            viewer_bps: 4_000,
            swarm_node_bps: 4_000,
            ward_bounty_bps: 2_000,
        }
    }

    pub fn validate(&self) -> Result<(), CivicTypeError> {
        let sum = u32::from(self.viewer_bps)
            + u32::from(self.swarm_node_bps)
            + u32::from(self.ward_bounty_bps);
        if sum != Self::TOTAL_BPS {
            return Err(CivicTypeError::BasisPointsMismatch(sum));
        }
        Ok(())
    }

    /// Deterministically splits an integer payout amount into `(viewer, swarm, ward_bounty)`,
    /// assigning any rounding remainder unit to the neighborhood `ward_bounty` pool.
    pub const fn allocate_amount(&self, total_units: u64) -> (u64, u64, u64) {
        let viewer = (total_units * (self.viewer_bps as u64)) / 10_000;
        let swarm = (total_units * (self.swarm_node_bps as u64)) / 10_000;
        let bounty = total_units.saturating_sub(viewer + swarm);
        (viewer, swarm, bounty)
    }
}

/// `kind: 30405` Privacy-Preserving Geohash Civic Ad Campaign.
///
/// Matching executes strictly on the reader's phone against local geohash and
/// local `kind: 10015` interests so zero behavioral profile leaves the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CivicAdCampaign {
    pub campaign_id: String,
    pub advertiser_name: String,
    pub headline: String,
    pub body_copy: String,
    pub call_to_action_url: String,
    pub creative_blossom_sha256_hex: Option<String>,
    pub target_geohash_prefixes: Vec<String>,
    pub target_topic_tags: Vec<String>,
    /// Minimum NIP-85 Relatr Web-of-Trust score (`0..=100`) required to claim impression Nutzap.
    pub min_viewer_wot_score: u8,
    pub payout_per_verified_view: u64,
    pub currency_unit: CurrencyUnit,
    pub cashu_mint_url: String,
    pub split: AdPayoutSplit,
    pub ward_zap_goal_id_hex: Option<String>,
    pub expires_at_utc: i64,
}

impl CivicAdCampaign {
    pub const KIND: CivicEventKind = CivicEventKind::CivicAdCampaign;

    pub fn validate(&self) -> Result<(), CivicTypeError> {
        if self.campaign_id.trim().is_empty() {
            return Err(CivicTypeError::MissingRequiredTag("d"));
        }
        self.split.validate()?;
        if self.target_geohash_prefixes.is_empty() {
            return Err(CivicTypeError::MissingRequiredTag("g"));
        }
        for gh in &self.target_geohash_prefixes {
            validate_geohash(gh)?;
        }
        if self.min_viewer_wot_score > 100 {
            return Err(CivicTypeError::MalformedTag {
                tag: "min_wot".to_string(),
                reason: "NIP-85 score must be in 0..=100".to_string(),
            });
        }
        Ok(())
    }

    /// Zero-tracking on-device matcher run locally inside the citizen client.
    pub fn matches_local_reader(
        &self,
        reader_geohash: &str,
        reader_topics: &[String],
        reader_wot_score: u8,
        now_utc: i64,
    ) -> bool {
        if now_utc >= self.expires_at_utc || reader_wot_score < self.min_viewer_wot_score {
            return false;
        }
        let geo_ok = self
            .target_geohash_prefixes
            .iter()
            .any(|prefix| reader_geohash.starts_with(prefix));
        if !geo_ok {
            return false;
        }
        if self.target_topic_tags.is_empty() {
            return true;
        }
        self.target_topic_tags
            .iter()
            .any(|t| reader_topics.iter().any(|rt| rt.eq_ignore_ascii_case(t)))
    }

    pub fn to_nostr_tags(&self) -> Result<Vec<Vec<String>>, CivicTypeError> {
        self.validate()?;
        let mut tags = vec![
            vec!["d".to_string(), self.campaign_id.clone()],
            vec!["exp".to_string(), self.expires_at_utc.to_string()],
            vec!["mint".to_string(), self.cashu_mint_url.clone()],
            vec![
                "rate".to_string(),
                self.payout_per_verified_view.to_string(),
            ],
        ];
        for gh in &self.target_geohash_prefixes {
            tags.push(vec!["g".to_string(), gh.clone()]);
        }
        for topic in &self.target_topic_tags {
            tags.push(vec!["t".to_string(), topic.to_ascii_lowercase()]);
        }
        Ok(tags)
    }
}

/// Serializes a `serde_json::Value` according to **RFC 8785 (JSON Canonicalization Scheme - JCS)**:
/// - Object properties sorted lexicographically by UTF-16 code units
/// - Compact whitespace-free output
/// - Exact integer formatting when a float has zero fractional part or is an integer `Number`
pub fn canonicalize_jcs(value: &Value) -> Result<String, CivicTypeError> {
    let mut out = String::new();
    write_jcs_value(value, &mut out)?;
    Ok(out)
}

fn write_jcs_value(val: &Value, out: &mut String) -> Result<(), CivicTypeError> {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(CivicTypeError::CanonicalJsonError(
                        "RFC 8785 forbids NaN or Infinity numbers".to_string(),
                    ));
                }
                if f == 0.0 {
                    out.push('0');
                } else if f.fract() == 0.0 && f.abs() < (1_i64 << 53) as f64 {
                    out.push_str(&(f as i64).to_string());
                } else {
                    out.push_str(&f.to_string());
                }
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 Section 3.2.3: sort property names by UTF-16 code unit sequence
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000A}' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000D}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Computes the deterministic ContextVM **CEP-8** invocation receipt digest:
/// `SHA256("CEP8|" || tool_name || "|" || caller_pubkey_hex || "|" || nonce || "|" || JCS(params))`
///
/// Ensures mobile micro-relay and on-device NPU workers settle Cashu Nutzaps idempotently
/// without double-charging if a WebRTC connection drops mid-call.
pub fn cep8_invocation_hash(
    tool_name: &str,
    caller_pubkey_hex: &str,
    nonce: &str,
    params: &Value,
) -> Result<[u8; 32], CivicTypeError> {
    let canonical_params = canonicalize_jcs(params)?;
    let envelope = format!("CEP8|{tool_name}|{caller_pubkey_hex}|{nonce}|{canonical_params}");
    let mut hasher = Sha256::new();
    hasher.update(envelope.as_bytes());
    Ok(hasher.finalize().into())
}

/// ContextVM **CEP-41** Open-Ended Stream envelope transported over WebRTC Data Channels
/// to deliver Primal-grade (`< 50 ms`) pre-ranked ward feeds from nearby flagship phones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame_type", rename_all = "snake_case")]
pub enum Cep41StreamFrame {
    StreamOpen {
        stream_id: String,
        geohash_shard: String,
        client_known_negentropy_hex: Option<String>,
    },
    FeedBundleChunk {
        stream_id: String,
        sequence: u32,
        nostr_events_json: Vec<String>,
        chi_score_hundredths: u16,
    },
    TrustAssertionBatch {
        stream_id: String,
        relatr_provider_pubkey: String,
        nip85_events_json: Vec<String>,
    },
    StreamHeartbeat {
        stream_id: String,
        server_unix_ms: i64,
    },
    StreamClose {
        stream_id: String,
        reason: String,
    },
}
