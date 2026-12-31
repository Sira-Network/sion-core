//! Live native-only Iroh P2P node (`Rank #6 / #98`, Grill-Me Q3 Locked).
//!
//! # Strike-0 Design
//! ## Admission map
//! 1. Remote QUIC dials (`iroh::Endpoint` with default `tls-ring-ml-kem` PQ-hybrid transport).
//! 2. Remote blob fetches (`iroh-blobs` `BLAKE3`/`bao` verified streaming + optional Blossom SHA-256 check).
//! 3. Gossip topic broadcasts & inbound messages (`iroh-gossip`, bounded size + topic-bound Ed25519 signature + skew + per-sender replay cap).
//! 4. Android/PWA lifecycle state (`RuntimeFlavourCap` × `IrohSessionMode`).
//! 5. Custom relay URLs (`validate_encrypted_relay_url` + post-DNS public-IP SSRF check).
//!
//! ## Invariant
//! No `CivicPlay` instance may ever bind a persistent background daemon socket; no `PwaBrowserWasm`
//! runtime may bind raw UDP sockets; no unverified, oversized, cross-topic, or replayed payload is
//! accepted; no cleartext or non-public/SSRF relay IP may be configured; `MemStore` resident bytes
//! stay bounded via hash-deduped tag-tracked LRU eviction + GC.
//!
//! ## Enforced by construction
//! `SionIrohNode::start` only accepts a validated `IrohNodeConfig` created via
//! `IrohNodeConfig::new_guarded(flavour, mode, relay_policy, max_blob_bytes)` and performs
//! post-DNS IP verification before binding/connecting to any custom relay.
//! `DualHashRef` binds `blake3_hex` (Iroh) and `sha256_hex` (Blossom) together at ingest and fetch.
//!
//! ## Self-attacks (planted tests in `tests/iroh_live_p2p_tests.rs`)
//! 1. `CivicPlay` + `IrohSessionMode::BackgroundDaemon` -> `FlavourPolicyViolation`.
//! 2. `PwaBrowserWasm` + any mode -> `FlavourPolicyViolation`.
//! 3. SSRF/cleartext/non-public DNS relay (`http://169.254.169.254`, `127.0.0.1.nip.io`, RFC1918, CGNAT, ULA, NAT64, IPv4-mapped) -> `InvalidRelayUrl`.
//! 4. Tampered SHA-256, oversized blob (`> max_blob_bytes`), or repeated blob fetches past `MAX_STORE_BYTES` -> rejected/evicted safely.
//! 5. Oversized (`> 16 KiB`), tampered-sig, `i64::MIN` timestamp-overflow, cross-topic, or replayed gossip envelope -> rejected fail-closed.

use bytes::Bytes;
use civic_router_transport::cgnat_traversal::{validate_encrypted_relay_url, RuntimeFlavourCap};
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, PublicKey, RelayMode, RelayUrl, SecretKey, Signature};
use iroh_blobs::api::Tag;
use iroh_blobs::store::mem::{MemStore, Options as MemStoreOptions};
use iroh_blobs::store::GcConfig;
use iroh_blobs::{BlobsProtocol, Hash as Blake3Hash, HashAndFormat};
use iroh_gossip::{Event as GossipEvent, Gossip, GossipReceiver, GossipSender, TopicId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::time::timeout;

/// Default maximum blob payload accepted into memory or fetched from a peer (16 MiB).
pub const MAX_IROH_BLOB_BYTES: usize = 16 * 1024 * 1024;
/// Maximum cumulative bytes tracked in the in-memory `MemStore` per node (64 MiB).
pub const MAX_STORE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum serialized gossip message bytes admitted over `iroh-gossip` (16 KiB).
pub const MAX_GOSSIP_MSG_BYTES: usize = 16 * 1024;
/// Maximum allowed timestamp skew (seconds) for signed gossip envelopes.
pub const MAX_GOSSIP_CLOCK_SKEW_SECS: i64 = 300;
/// Maximum allowed peer bootstrap IDs per gossip join.
pub const MAX_GOSSIP_BOOTSTRAP_PEERS: usize = 32;
/// Maximum entries kept in the gossip replay deduplication filter.
pub const MAX_GOSSIP_REPLAY_ENTRIES: usize = 4_096;
/// Maximum active replay-filter entries permitted per sender within the skew window.
pub const MAX_GOSSIP_REPLAY_PER_SENDER: usize = 64;
/// Timeout for connect, verified-size probe, and router shutdown operations.
pub const IROH_OP_TIMEOUT: Duration = Duration::from_secs(10);
/// Timeout for remote blob streaming transfer.
pub const IROH_FETCH_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum IrohNodeError {
    #[error("flavour policy violation: {0}")]
    FlavourPolicyViolation(String),
    #[error("invalid relay url: {0}")]
    InvalidRelayUrl(String),
    #[error("blob bound or integrity error: {0}")]
    BlobError(String),
    #[error("gossip error: {0}")]
    GossipError(String),
    #[error("iroh transport error: {0}")]
    TransportError(String),
}

/// Lifecycle execution mode requested by the client runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrohSessionMode {
    /// App is actively visible in the foreground.
    ForegroundInteractive,
    /// Charging + idle maintenance window (Play Store safe via JobScheduler/WorkManager).
    ChargingIdleWindow,
    /// Persistent background micro-relay daemon (`civicFullOpen` / `civicFloss` / Desktop / Server only).
    BackgroundDaemon,
}

/// Enforces locked Grill-Me Q3 policy across all 3 Android flavours + PWA + Desktop.
#[derive(Debug, Clone, Copy)]
pub struct IrohRuntimeGuard;

impl IrohRuntimeGuard {
    pub fn validate(flavour: RuntimeFlavourCap, mode: IrohSessionMode) -> Result<(), IrohNodeError> {
        if !flavour.supports_raw_udp() {
            return Err(IrohNodeError::FlavourPolicyViolation(
                "browser WASM cannot bind raw Iroh QUIC UDP sockets".to_string(),
            ));
        }
        if mode == IrohSessionMode::BackgroundDaemon && !flavour.allows_background_relay() {
            return Err(IrohNodeError::FlavourPolicyViolation(
                "civicPlay is strictly limited to foreground or charging-idle Iroh sessions"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Strict post-DNS public IP check blocking loopback, RFC1918, link-local, CGNAT,
/// multicast, unspecified, documentation, ULA, NAT64, Teredo, 6to4, and IPv4-mapped non-public IPs.
pub fn is_public_relay_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_relay_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_relay_ipv4(mapped);
            }
            let seg = v6.segments();
            // Reject NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
            if seg[0] == 0x0064 && seg[1] == 0xff9b {
                return false;
            }
            // Only global unicast 2000::/3
            if (seg[0] & 0xe000) != 0x2000 {
                return false;
            }
            // Reject documentation (2001:db8::/32, 3fff::/20), Teredo (2001::/32), 6to4 (2002::/16),
            // benchmarking (2001:2::/48), ORCHID (2001:10::/28, 2001:20::/28)
            if seg[0] == 0x2001
                && (seg[1] == 0x0db8
                    || seg[1] == 0x0000
                    || (seg[1] == 0x0002 && seg[2] == 0x0000)
                    || (v6.octets()[2] & 0xf0) == 0x10
                    || (v6.octets()[2] & 0xf0) == 0x20)
            {
                return false;
            }
            if seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000 {
                return false;
            }
            if seg[0] == 0x2002 {
                return false;
            }
            !(v6.is_unspecified() || v6.is_loopback() || v6.is_multicast())
        }
    }
}

fn is_public_relay_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
    {
        return false;
    }
    // Current network 0.0.0.0/8, CGNAT 100.64.0.0/10, benchmarking 198.18.0.0/15, reserved 240.0.0.0/4
    if o[0] == 0 || (o[0] == 100 && (o[1] & 0xc0) == 64) || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) || o[0] >= 240 {
        return false;
    }
    let _: Ipv6Addr = v4.to_ipv6_mapped();
    true
}

fn parse_https_host_port(url: &str) -> Result<(String, u16), IrohNodeError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| IrohNodeError::InvalidRelayUrl("must use https://".to_string()))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| IrohNodeError::InvalidRelayUrl("invalid relay port".to_string()))?;
        Ok((h.to_string(), port))
    } else {
        Ok((authority.to_string(), 443))
    }
}

/// Relay selection policy; never allows cleartext HTTP or SSRF/non-public IP destinations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrohRelayPolicy {
    /// Direct peer-to-peer only (no external relay; used in loopback tests and LAN/Wi-Fi Direct).
    Disabled,
    /// Custom HTTPS relay validated syntactically AND post-DNS before endpoint bind.
    CustomHttps(String),
}

/// Operator-pinned Iroh relay host allowlist (closes TTL=0 DNS-rebinding TOCTOU because
/// `iroh 1.7.0` `DnsResolver` is a concrete struct with no custom IP-pinning trait).
pub const DEFAULT_ALLOWED_IROH_RELAY_HOSTS: &[&str] = &[
    "relay.sira.example",
    "iroh-relay.siranetwork.org",
    "use1-1.relay.n0.iroh-canary.iroh.link",
];

fn extract_https_host(url: &str) -> Result<String, IrohNodeError> {
    let (host, _) = parse_https_host_port(url)?;
    Ok(host.to_ascii_lowercase())
}

impl IrohRelayPolicy {
    pub fn custom_https(url: &str) -> Result<Self, IrohNodeError> {
        let valid = validate_encrypted_relay_url(url)
            .map_err(|e| IrohNodeError::InvalidRelayUrl(e.to_string()))?;
        if !valid.starts_with("https://") {
            return Err(IrohNodeError::InvalidRelayUrl(
                "Iroh relay must use https:// TLS transport".to_string(),
            ));
        }
        Ok(Self::CustomHttps(valid))
    }

    async fn validate_dns_and_to_relay_mode(
        &self,
        allowed_hosts: &[String],
    ) -> Result<RelayMode, IrohNodeError> {
        match self {
            Self::Disabled => Ok(RelayMode::Disabled),
            Self::CustomHttps(url_str) => {
                let (host, port) = parse_https_host_port(url_str)?;
                let host_low = host.to_ascii_lowercase();
                if !allowed_hosts.iter().any(|h| h == &host_low) {
                    return Err(IrohNodeError::InvalidRelayUrl(format!(
                        "relay host '{host_low}' is not in pinned operator allowlist (DNS-rebinding defense)"
                    )));
                }
                let resolved = timeout(IROH_OP_TIMEOUT, tokio::net::lookup_host((host.as_str(), port)))
                    .await
                    .map_err(|_| IrohNodeError::InvalidRelayUrl("relay DNS lookup timed out".to_string()))?
                    .map_err(|e| IrohNodeError::InvalidRelayUrl(format!("relay DNS lookup failed: {e}")))?;
                let mut count = 0usize;
                for sock in resolved {
                    count += 1;
                    if !is_public_relay_ip(sock.ip()) {
                        return Err(IrohNodeError::InvalidRelayUrl(format!(
                            "relay DNS resolved to disallowed non-public IP {}",
                            sock.ip()
                        )));
                    }
                }
                if count == 0 {
                    return Err(IrohNodeError::InvalidRelayUrl(
                        "relay DNS returned zero addresses".to_string(),
                    ));
                }
                let relay_url = RelayUrl::from_str(url_str)
                    .map_err(|e| IrohNodeError::InvalidRelayUrl(e.to_string()))?;
                Ok(RelayMode::Custom(relay_url.into()))
            }
        }
    }
}

/// Validated configuration required to construct a live `SionIrohNode`.
#[derive(Debug, Clone)]
pub struct IrohNodeConfig {
    flavour: RuntimeFlavourCap,
    mode: IrohSessionMode,
    relay_policy: IrohRelayPolicy,
    allowed_relay_hosts: Vec<String>,
    bind_addr: SocketAddr,
    max_blob_bytes: usize,
    secret_key_bytes: Option<[u8; 32]>,
}

impl IrohNodeConfig {
    /// Sole constructor enforcing flavour policy, relay SSRF + allowlist rules, and blob bounds.
    pub fn new_guarded(
        flavour: RuntimeFlavourCap,
        mode: IrohSessionMode,
        relay_policy: IrohRelayPolicy,
        bind_addr: SocketAddr,
        max_blob_bytes: usize,
    ) -> Result<Self, IrohNodeError> {
        IrohRuntimeGuard::validate(flavour, mode)?;
        if max_blob_bytes == 0 || max_blob_bytes > MAX_IROH_BLOB_BYTES {
            return Err(IrohNodeError::BlobError(format!(
                "max_blob_bytes must be in 1..={MAX_IROH_BLOB_BYTES}"
            )));
        }
        let allowed_relay_hosts: Vec<String> = DEFAULT_ALLOWED_IROH_RELAY_HOSTS
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        if let IrohRelayPolicy::CustomHttps(ref url) = relay_policy {
            let valid = IrohRelayPolicy::custom_https(url)?;
            if let IrohRelayPolicy::CustomHttps(u) = valid {
                let host = extract_https_host(&u)?;
                if !allowed_relay_hosts.iter().any(|h| h == &host) {
                    return Err(IrohNodeError::InvalidRelayUrl(format!(
                        "relay host '{host}' is not in pinned operator allowlist"
                    )));
                }
            }
        }
        Ok(Self {
            flavour,
            mode,
            relay_policy,
            allowed_relay_hosts,
            bind_addr,
            max_blob_bytes,
            secret_key_bytes: None,
        })
    }

    pub fn loopback_default(flavour: RuntimeFlavourCap, mode: IrohSessionMode) -> Result<Self, IrohNodeError> {
        Self::new_guarded(
            flavour,
            mode,
            IrohRelayPolicy::Disabled,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            MAX_IROH_BLOB_BYTES,
        )
    }

    pub fn with_secret_key(mut self, key: [u8; 32]) -> Self {
        self.secret_key_bytes = Some(key);
        self
    }

    pub fn flavour(&self) -> RuntimeFlavourCap {
        self.flavour
    }

    pub fn mode(&self) -> IrohSessionMode {
        self.mode
    }
}

/// Dual content-address bridging Blossom (`SHA-256`) and Iroh (`BLAKE3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualHashRef {
    pub blake3_hex: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
}

/// Computes both `BLAKE3` (Iroh streaming root) and `SHA-256` (Blossom object ID).
pub fn compute_dual_hash(bytes: &[u8]) -> DualHashRef {
    let b3 = blake3::hash(bytes);
    let s2 = Sha256::digest(bytes);
    DualHashRef {
        blake3_hex: b3.to_hex().to_string(),
        sha256_hex: hex::encode(s2),
        size_bytes: bytes.len() as u64,
    }
}

/// Signed bounded gossip envelope delivered over `iroh-gossip`, bound to `topic_id_hex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGossipEnvelope {
    pub sender_id_hex: String,
    pub topic_id_hex: String,
    pub created_at_utc: i64,
    pub payload_utf8: String,
    pub signature_hex: String,
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn gossip_signing_bytes(
    sender_id_hex: &str,
    topic_id_hex: &str,
    created_at_utc: i64,
    payload_utf8: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(sender_id_hex.len() + topic_id_hex.len() + payload_utf8.len() + 36);
    out.extend_from_slice(b"SION-IROH-GOSSIP-V2|");
    out.extend_from_slice(sender_id_hex.as_bytes());
    out.push(b'|');
    out.extend_from_slice(topic_id_hex.as_bytes());
    out.push(b'|');
    out.extend_from_slice(&created_at_utc.to_be_bytes());
    out.push(b'|');
    out.extend_from_slice(payload_utf8.as_bytes());
    out
}

impl SignedGossipEnvelope {
    pub fn sign_new(
        secret_key: &SecretKey,
        topic_bytes: &[u8; 32],
        payload_utf8: String,
        now_utc: i64,
    ) -> Result<Vec<u8>, IrohNodeError> {
        if payload_utf8.len() > MAX_GOSSIP_MSG_BYTES - 640 {
            return Err(IrohNodeError::GossipError("gossip payload exceeds cap".to_string()));
        }
        let sender_id_hex = secret_key.public().to_string();
        let topic_id_hex = hex::encode(topic_bytes);
        let msg = gossip_signing_bytes(&sender_id_hex, &topic_id_hex, now_utc, &payload_utf8);
        let sig = secret_key.sign(&msg);
        let env = Self {
            sender_id_hex,
            topic_id_hex,
            created_at_utc: now_utc,
            payload_utf8,
            signature_hex: hex::encode(sig.to_bytes()),
        };
        let encoded = serde_json::to_vec(&env)
            .map_err(|e| IrohNodeError::GossipError(e.to_string()))?;
        if encoded.len() > MAX_GOSSIP_MSG_BYTES {
            return Err(IrohNodeError::GossipError("encoded gossip exceeds 16 KiB cap".to_string()));
        }
        Ok(encoded)
    }

    pub fn verify_bytes(
        raw: &[u8],
        expected_topic: &[u8; 32],
        now_utc: i64,
    ) -> Result<Self, IrohNodeError> {
        if raw.len() > MAX_GOSSIP_MSG_BYTES {
            return Err(IrohNodeError::GossipError("inbound gossip exceeds 16 KiB cap".to_string()));
        }
        let env: Self = serde_json::from_slice(raw)
            .map_err(|_| IrohNodeError::GossipError("malformed gossip envelope".to_string()))?;
        if !is_lower_hex64(&env.sender_id_hex) || !is_lower_hex64(&env.topic_id_hex) {
            return Err(IrohNodeError::GossipError("invalid sender or topic hex".to_string()));
        }
        if env.topic_id_hex != hex::encode(expected_topic) {
            return Err(IrohNodeError::GossipError("cross-topic gossip replay rejected".to_string()));
        }
        // Overflow-safe unsigned difference prevents i64::MIN wrap panic/bypass.
        if now_utc.abs_diff(env.created_at_utc) > MAX_GOSSIP_CLOCK_SKEW_SECS as u64 {
            return Err(IrohNodeError::GossipError("stale or future gossip timestamp".to_string()));
        }
        let pk = PublicKey::from_str(&env.sender_id_hex)
            .map_err(|_| IrohNodeError::GossipError("invalid sender public key".to_string()))?;
        let sig_bytes = hex::decode(&env.signature_hex)
            .map_err(|_| IrohNodeError::GossipError("invalid signature hex".to_string()))?;
        let sig_arr: [u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| IrohNodeError::GossipError("invalid signature length".to_string()))?;
        let sig = Signature::from_bytes(&sig_arr);
        let msg = gossip_signing_bytes(
            &env.sender_id_hex,
            &env.topic_id_hex,
            env.created_at_utc,
            &env.payload_utf8,
        );
        pk.verify(&msg, &sig)
            .map_err(|_| IrohNodeError::GossipError("gossip signature verification failed".to_string()))?;
        Ok(env)
    }
}

type ReplayKey = (String, String, i64, [u8; 32]);

/// Time-pruned, per-sender-capped gossip replay deduplication filter.
#[derive(Debug, Default)]
pub struct GossipReplayFilter {
    seen: HashSet<ReplayKey>,
    order: VecDeque<(i64, ReplayKey)>,
    per_sender_count: HashMap<String, usize>,
}

impl GossipReplayFilter {
    fn prune_expired(&mut self, now_utc: i64) {
        let mut kept = VecDeque::with_capacity(self.order.len());
        while let Some((ts, key)) = self.order.pop_front() {
            if now_utc.abs_diff(ts) > MAX_GOSSIP_CLOCK_SKEW_SECS as u64 {
                if self.seen.remove(&key) {
                    if let Some(cnt) = self.per_sender_count.get_mut(&key.0) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            self.per_sender_count.remove(&key.0);
                        }
                    }
                }
            } else {
                kept.push_back((ts, key));
            }
        }
        self.order = kept;
    }

    /// Rejects malformed sender/topic, replayed envelopes, and per-sender flood bursts.
    pub fn check_and_insert(
        &mut self,
        env: &SignedGossipEnvelope,
        now_utc: i64,
    ) -> Result<(), IrohNodeError> {
        if !is_lower_hex64(&env.sender_id_hex) || !is_lower_hex64(&env.topic_id_hex) {
            return Err(IrohNodeError::GossipError("invalid sender or topic hex".to_string()));
        }
        self.prune_expired(now_utc);
        let digest: [u8; 32] = *blake3::hash(env.payload_utf8.as_bytes()).as_bytes();
        let key: ReplayKey = (
            env.sender_id_hex.clone(),
            env.topic_id_hex.clone(),
            env.created_at_utc,
            digest,
        );
        if self.seen.contains(&key) {
            return Err(IrohNodeError::GossipError("replayed gossip envelope rejected".to_string()));
        }
        let sender_cnt = self.per_sender_count.get(&key.0).copied().unwrap_or(0);
        if sender_cnt >= MAX_GOSSIP_REPLAY_PER_SENDER {
            return Err(IrohNodeError::GossipError(
                "per-sender gossip replay quota exceeded".to_string(),
            ));
        }
        if self.order.len() >= MAX_GOSSIP_REPLAY_ENTRIES {
            if let Some((_, evicted)) = self.order.pop_front() {
                if self.seen.remove(&evicted) {
                    if let Some(cnt) = self.per_sender_count.get_mut(&evicted.0) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            self.per_sender_count.remove(&evicted.0);
                        }
                    }
                }
            }
        }
        *self.per_sender_count.entry(key.0.clone()).or_insert(0) += 1;
        self.order.push_back((env.created_at_utc, key.clone()));
        self.seen.insert(key);
        Ok(())
    }
}

/// Hash-deduped FIFO accounting for `MemStore` tags so GC reclaims evicted/failed blobs.
#[derive(Debug, Default)]
struct StoreAccounting {
    entries: HashMap<Blake3Hash, (usize, Tag)>,
    order: VecDeque<Blake3Hash>,
    total_bytes: usize,
}

impl StoreAccounting {
    /// Plans eviction of oldest resident hashes until `total_bytes + needed <= max_bytes`.
    /// If `hash` is already resident, returns `vec![tag]` so the duplicate tag is deleted immediately
    /// (zero permanent tag leak under concurrent duplicate fetches).
    fn record_and_evict(&mut self, hash: Blake3Hash, size: usize, tag: Tag, max_bytes: usize) -> Vec<Tag> {
        if self.entries.contains_key(&hash) {
            return vec![tag];
        }
        let mut evicted_tags = Vec::new();
        while self.total_bytes.saturating_add(size) > max_bytes {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some((old_sz, old_tag)) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(old_sz);
                evicted_tags.push(old_tag);
            }
        }
        self.entries.insert(hash, (size, tag));
        self.order.push_back(hash);
        self.total_bytes = self.total_bytes.saturating_add(size);
        evicted_tags
    }

    fn contains(&self, hash: &Blake3Hash) -> bool {
        self.entries.contains_key(hash)
    }

    fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

fn now_unix() -> Result<i64, IrohNodeError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|_| IrohNodeError::TransportError("system clock before UNIX_EPOCH".to_string()))
}

/// Live Iroh P2P QUIC node serving both `iroh-blobs` (`BLAKE3`/`bao`) and `iroh-gossip`.
pub struct SionIrohNode {
    endpoint: Endpoint,
    router: Router,
    store: MemStore,
    gossip: Gossip,
    lookup: MemoryLookup,
    max_blob_bytes: usize,
    max_store_bytes: usize,
    accounting: Mutex<StoreAccounting>,
    replay_filter: Mutex<GossipReplayFilter>,
    flavour: RuntimeFlavourCap,
    mode: IrohSessionMode,
}

impl std::fmt::Debug for SionIrohNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SionIrohNode")
            .field("endpoint_id", &self.endpoint.id().to_string())
            .field("flavour", &self.flavour)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl SionIrohNode {
    pub async fn start(cfg: IrohNodeConfig) -> Result<Self, IrohNodeError> {
        IrohRuntimeGuard::validate(cfg.flavour, cfg.mode)?;
        let relay_mode = cfg
            .relay_policy
            .validate_dns_and_to_relay_mode(&cfg.allowed_relay_hosts)
            .await?;
        let lookup = MemoryLookup::new();
        let mut builder = Endpoint::builder(presets::Minimal)
            .address_lookup(lookup.clone())
            .relay_mode(relay_mode)
            .bind_addr(cfg.bind_addr)
            .map_err(|e| IrohNodeError::TransportError(e.to_string()))?;
        if let Some(sk_bytes) = cfg.secret_key_bytes {
            builder = builder.secret_key(SecretKey::from_bytes(&sk_bytes));
        }
        let endpoint = timeout(IROH_OP_TIMEOUT, builder.bind())
            .await
            .map_err(|_| IrohNodeError::TransportError("iroh endpoint bind timed out".to_string()))?
            .map_err(|e| IrohNodeError::TransportError(e.to_string()))?;

        let store = MemStore::new_with_opts(MemStoreOptions {
            gc_config: Some(GcConfig {
                interval: Duration::from_secs(2),
                add_protected: None,
            }),
        });
        let blobs = BlobsProtocol::new(&store, None);
        let gossip = Gossip::builder()
            .max_message_size(MAX_GOSSIP_MSG_BYTES)
            .spawn(endpoint.clone());
        let router = Router::builder(endpoint.clone())
            .accept(iroh_blobs::ALPN, blobs)
            .accept(iroh_gossip::ALPN, gossip.clone())
            .spawn();

        Ok(Self {
            endpoint,
            router,
            store,
            gossip,
            lookup,
            max_blob_bytes: cfg.max_blob_bytes,
            max_store_bytes: MAX_STORE_BYTES,
            accounting: Mutex::new(StoreAccounting::default()),
            replay_filter: Mutex::new(GossipReplayFilter::default()),
            flavour: cfg.flavour,
            mode: cfg.mode,
        })
    }

    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint.id()
    }

    pub fn endpoint_id_hex(&self) -> String {
        self.endpoint.id().to_string()
    }

    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    pub fn add_peer_addr(&self, addr: EndpointAddr) {
        self.lookup.add_endpoint_info(addr);
    }

    pub fn flavour(&self) -> RuntimeFlavourCap {
        self.flavour
    }

    pub fn mode(&self) -> IrohSessionMode {
        self.mode
    }

    pub fn tracked_store_bytes(&self) -> usize {
        self.accounting.lock().map(|a| a.total_bytes()).unwrap_or(0)
    }

    /// Stores bytes in the `iroh-blobs` `MemStore` with hash-deduped LRU tag eviction.
    pub async fn add_verified_blob(&self, data: Vec<u8>) -> Result<DualHashRef, IrohNodeError> {
        if data.is_empty() || data.len() > self.max_blob_bytes {
            return Err(IrohNodeError::BlobError(format!(
                "blob length {} outside 1..={}",
                data.len(),
                self.max_blob_bytes
            )));
        }
        let len = data.len();
        let dual = compute_dual_hash(&data);
        let tag_info = self
            .store
            .blobs()
            .add_bytes(data)
            .await
            .map_err(|e| IrohNodeError::BlobError(e.to_string()))?;
        if tag_info.hash.to_hex().as_str() != dual.blake3_hex {
            let _ = self.store.tags().delete(&tag_info.name).await;
            return Err(IrohNodeError::BlobError(
                "iroh-blobs BLAKE3 hash mismatch".to_string(),
            ));
        }
        let evicted = {
            let mut acc = self
                .accounting
                .lock()
                .map_err(|_| IrohNodeError::BlobError("store accounting lock poisoned".to_string()))?;
            if acc.contains(&tag_info.hash) {
                // Already tracked; delete duplicate auto-tag so only one pin remains.
                vec![tag_info.name]
            } else {
                acc.record_and_evict(tag_info.hash, len, tag_info.name, self.max_store_bytes)
            }
        };
        for old_tag in evicted {
            let _ = self.store.tags().delete(&old_tag).await;
        }
        Ok(dual)
    }

    /// Dials `remote` directly by its QUIC public key with explicit timeouts, verifies remote
    /// size BEFORE downloading, streams with `BLAKE3`/`bao` verification over the same QUIC
    /// connection, cross-checks `expected_sha256_hex`, and returns zero-copy `Bytes`.
    pub async fn fetch_verified_blob(
        &self,
        remote: EndpointAddr,
        blake3_hex: &str,
        expected_sha256_hex: Option<&str>,
        max_bytes: usize,
    ) -> Result<Bytes, IrohNodeError> {
        let cap = max_bytes.min(self.max_blob_bytes);
        if cap == 0 {
            return Err(IrohNodeError::BlobError("max_bytes must be > 0".to_string()));
        }
        let hash = Blake3Hash::from_str(blake3_hex)
            .map_err(|e| IrohNodeError::BlobError(format!("invalid BLAKE3 hash: {e}")))?;
        let peer_id = remote.id;
        self.lookup.add_endpoint_info(remote);

        let conn = timeout(IROH_OP_TIMEOUT, self.endpoint.connect(peer_id, iroh_blobs::ALPN))
            .await
            .map_err(|_| IrohNodeError::TransportError("iroh connect timed out".to_string()))?
            .map_err(|e| IrohNodeError::TransportError(format!("iroh connect failed: {e}")))?;
        let (verified_size, _stats) = timeout(
            IROH_OP_TIMEOUT,
            iroh_blobs::get::request::get_verified_size(&conn, &hash),
        )
        .await
        .map_err(|_| IrohNodeError::BlobError("verified size probe timed out".to_string()))?
        .map_err(|e| IrohNodeError::BlobError(format!("verified size probe failed: {e}")))?;
        if verified_size == 0 || verified_size > cap as u64 {
            return Err(IrohNodeError::BlobError(format!(
                "remote blob size {verified_size} outside allowed 1..={cap}"
            )));
        }
        let vsize = verified_size as usize;

        // Pin via temp_tag during fetch so GC cannot collect the blob before verification completes.
        let temp_tag = self
            .store
            .tags()
            .temp_tag(HashAndFormat::raw(hash))
            .await
            .map_err(|e| IrohNodeError::BlobError(format!("temp tag failed: {e}")))?;

        let get_res = timeout(
            IROH_FETCH_TIMEOUT,
            self.store
                .remote()
                .execute_get(conn, iroh_blobs::protocol::GetRequest::blob(hash))
                .complete(),
        )
        .await
        .map_err(|_| IrohNodeError::BlobError("iroh-blobs download timed out".to_string()))?;
        if let Err(e) = get_res {
            drop(temp_tag);
            return Err(IrohNodeError::BlobError(format!("iroh-blobs download failed: {e}")));
        }

        let bytes = self
            .store
            .blobs()
            .get_bytes(hash)
            .await
            .map_err(|e| IrohNodeError::BlobError(format!("iroh-blobs read failed: {e}")))?;
        if bytes.len() != vsize || bytes.len() > cap {
            drop(temp_tag);
            return Err(IrohNodeError::BlobError(format!(
                "downloaded blob {} mismatch/exceeds verified size {vsize} / cap {cap}",
                bytes.len()
            )));
        }
        if blake3::hash(&bytes).to_hex().as_str() != blake3_hex.to_ascii_lowercase() {
            drop(temp_tag);
            return Err(IrohNodeError::BlobError("BLAKE3 integrity mismatch".to_string()));
        }
        if let Some(expected_sha) = expected_sha256_hex {
            let actual_sha = hex::encode(Sha256::digest(&bytes));
            if actual_sha != expected_sha.trim().to_ascii_lowercase() {
                drop(temp_tag);
                return Err(IrohNodeError::BlobError(
                    "SHA-256 Blossom dual-hash mismatch".to_string(),
                ));
            }
        }

        // Track verified blob with dedup + FIFO eviction; drop temp_tag once permanent tag exists.
        let already_tracked = self
            .accounting
            .lock()
            .map_err(|_| IrohNodeError::BlobError("store accounting lock poisoned".to_string()))?
            .contains(&hash);
        if !already_tracked {
            let tag = self
                .store
                .tags()
                .create(HashAndFormat::raw(hash))
                .await
                .map_err(|e| IrohNodeError::BlobError(format!("tag create failed: {e}")))?;
            let evicted = self
                .accounting
                .lock()
                .map_err(|_| IrohNodeError::BlobError("store accounting lock poisoned".to_string()))?
                .record_and_evict(hash, vsize, tag, self.max_store_bytes);
            for old_tag in evicted {
                let _ = self.store.tags().delete(&old_tag).await;
            }
        }
        drop(temp_tag);
        Ok(bytes)
    }

    /// Joins an `iroh-gossip` topic with bounded bootstrap peer count.
    pub async fn subscribe_topic(
        &self,
        topic_bytes: [u8; 32],
        bootstrap: Vec<EndpointAddr>,
    ) -> Result<(GossipSender, GossipReceiver), IrohNodeError> {
        if bootstrap.len() > MAX_GOSSIP_BOOTSTRAP_PEERS {
            return Err(IrohNodeError::GossipError("too many bootstrap peers".to_string()));
        }
        let mut peer_ids = Vec::with_capacity(bootstrap.len());
        for addr in bootstrap {
            peer_ids.push(addr.id);
            self.lookup.add_endpoint_info(addr);
        }
        let topic = TopicId::from_bytes(topic_bytes);
        let handle = timeout(IROH_OP_TIMEOUT, self.gossip.subscribe(topic, peer_ids))
            .await
            .map_err(|_| IrohNodeError::GossipError("gossip subscribe timed out".to_string()))?
            .map_err(|e| IrohNodeError::GossipError(e.to_string()))?;
        Ok(handle.split())
    }

    /// Signs and broadcasts a topic-bound UTF-8 civic gossip payload using this node's Ed25519 key.
    pub async fn broadcast_signed(
        &self,
        sender: &GossipSender,
        topic_bytes: &[u8; 32],
        payload_utf8: String,
    ) -> Result<(), IrohNodeError> {
        let frame = SignedGossipEnvelope::sign_new(
            self.endpoint.secret_key(),
            topic_bytes,
            payload_utf8,
            now_unix()?,
        )?;
        timeout(IROH_OP_TIMEOUT, sender.broadcast(Bytes::from(frame)))
            .await
            .map_err(|_| IrohNodeError::GossipError("gossip broadcast timed out".to_string()))?
            .map_err(|e| IrohNodeError::GossipError(e.to_string()))
    }

    /// Waits for the next verified, topic-bound, non-replayed signed gossip message.
    pub async fn recv_next_verified_dedup(
        &self,
        receiver: &mut GossipReceiver,
        expected_topic: &[u8; 32],
    ) -> Result<SignedGossipEnvelope, IrohNodeError> {
        loop {
            let env = Self::recv_next_verified(receiver, expected_topic).await?;
            let now = now_unix()?;
            let mut rf = self
                .replay_filter
                .lock()
                .map_err(|_| IrohNodeError::GossipError("replay filter lock poisoned".to_string()))?;
            if rf.check_and_insert(&env, now).is_ok() {
                return Ok(env);
            }
        }
    }

    /// Waits for the next verified, topic-bound signed gossip message from `receiver`.
    pub async fn recv_next_verified(
        receiver: &mut GossipReceiver,
        expected_topic: &[u8; 32],
    ) -> Result<SignedGossipEnvelope, IrohNodeError> {
        loop {
            let next = poll_fn(|cx| {
                use futures_core::Stream;
                Pin::new(&mut *receiver).poll_next(cx)
            })
            .await;
            let Some(item) = next else {
                return Err(IrohNodeError::GossipError("gossip stream closed".to_string()));
            };
            let ev = item.map_err(|e| IrohNodeError::GossipError(e.to_string()))?;
            if let GossipEvent::Received(msg) = ev {
                return SignedGossipEnvelope::verify_bytes(&msg.content, expected_topic, now_unix()?);
            }
        }
    }

    pub async fn shutdown(self) -> Result<(), IrohNodeError> {
        timeout(IROH_OP_TIMEOUT, self.router.shutdown())
            .await
            .map_err(|_| IrohNodeError::TransportError("iroh router shutdown timed out".to_string()))?
            .map_err(|e| IrohNodeError::TransportError(e.to_string()))
    }
}
