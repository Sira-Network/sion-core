//! 3-Tier CGNAT Traversal planner & dual-flavour capability parity (`#79`).
//!
//! Pure-Rust, zero-`unsafe`, `wasm32`-compatible routing planner:
//! - Tier 1: Native Global IPv6 Direct (preferred on dual-stack LTE carriers such as Vi India).
//! - Tier 2: Rust QUIC / `Iroh`-style UDP Hole-Punching (bounded retry budget, non-symmetric NAT).
//! - Tier 3: End-to-End Encrypted DERP / TURN Relay fallback (required for symmetric CGNAT / PWA).

use crate::errors::RouterTransportError;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr};

pub const SION_QUIC_P2P_ALPN: &str = "sion/quic-p2p/1";
pub const MAX_UDP_PUNCH_ATTEMPTS: u8 = 6;
pub const MAX_PUNCH_DEADLINE_MS: u32 = 4_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CgnatTraversalTier {
    Tier1NativeIpv6Direct,
    Tier2QuicIrohUdpHolePunch,
    Tier3EncryptedDerpTurnRelay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatBehavior {
    PublicDirect,
    FullCone,
    RestrictedCone,
    PortRestrictedCone,
    SymmetricCgnat,
    UdpBlocked,
    Unknown,
}

impl NatBehavior {
    pub const fn allows_udp_hole_punch(self) -> bool {
        matches!(
            self,
            Self::PublicDirect | Self::FullCone | Self::RestrictedCone | Self::PortRestrictedCone
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeFlavourCap {
    CivicFullOpen,
    CivicFloss,
    CivicPlay,
    PwaBrowserWasm,
}

impl RuntimeFlavourCap {
    pub const fn supports_raw_udp(self) -> bool {
        !matches!(self, Self::PwaBrowserWasm)
    }

    pub const fn allows_background_relay(self) -> bool {
        matches!(self, Self::CivicFullOpen | Self::CivicFloss)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeReachabilityProfile {
    pub candidates: Vec<IpAddr>,
    pub nat_behavior: NatBehavior,
    pub flavour: RuntimeFlavourCap,
    pub stun_rendezvous_ok: bool,
    pub derp_relay_urls: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgnatRoutePlan {
    pub selected_tier: CgnatTraversalTier,
    pub fallback_ladder: Vec<CgnatTraversalTier>,
    pub selected_ipv6: Option<Ipv6Addr>,
    pub quic_alpn: Option<&'static str>,
    pub max_punch_attempts: u8,
    pub punch_deadline_ms: u32,
    pub selected_relay_url: Option<String>,
    pub e2e_encrypted: bool,
    pub background_relay_allowed: bool,
    pub reason: &'static str,
}

/// Strictly checks whether an IPv6 address is truly globally routable unicast.
/// Rejects unspecified (`::`), loopback (`::1`), link-local (`fe80::/10`), ULA (`fc00::/7`),
/// multicast (`ff00::/8`), IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96` & `64:ff9b:1::/48`),
/// documentation (`2001:db8::/32`), discard (`100::/64`), Teredo (`2001::/32`), and ORCHID (`2001:10::/28`, `2001:20::/28`).
pub fn is_globally_routable_ipv6(addr: Ipv6Addr) -> bool {
    let seg = addr.segments();
    let oct = addr.octets();
    // Only global unicast space 2000::/3 is eligible.
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    // Reject documentation 2001:db8::/32
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    // Reject benchmarking 2001:2::/48 (RFC 5180)
    if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000 {
        return false;
    }
    // Reject documentation 3fff::/20 (RFC 9637)
    if seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000 {
        return false;
    }
    // Reject Teredo 2001::/32
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return false;
    }
    // Reject 6to4 2002::/16 (legacy transition, often non-routable / spoofable)
    if seg[0] == 0x2002 {
        return false;
    }
    // Reject ORCHID / ORCHIDv2 (2001:10::/28, 2001:20::/28)
    if seg[0] == 0x2001 && ((oct[2] & 0xf0) == 0x10 || (oct[2] & 0xf0) == 0x20) {
        return false;
    }
    // Double-check explicit special cases (defensive)
    !(addr.is_unspecified()
        || addr.is_loopback()
        || addr.is_multicast()
        || addr.to_ipv4_mapped().is_some())
}

fn first_global_ipv6(candidates: &[IpAddr]) -> Option<Ipv6Addr> {
    candidates.iter().find_map(|ip| match ip {
        IpAddr::V6(v6) if is_globally_routable_ipv6(*v6) => Some(*v6),
        _ => None,
    })
}

fn is_valid_dns_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    let bytes = label.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn is_disallowed_relay_host(host_raw: &str) -> bool {
    let host_port = host_raw.trim();
    if host_port.is_empty() || host_port.starts_with('[') || !host_port.is_ascii() {
        return true;
    }
    let (host_part, port_opt) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };
    if let Some(p) = port_opt {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
        if p.starts_with('0') {
            return true;
        }
        let Ok(port_num) = p.parse::<u16>() else {
            return true;
        };
        if port_num == 0
            || matches!(
                port_num,
                22 | 23 | 25 | 53 | 110 | 143 | 3306 | 5432 | 6379 | 11211 | 27017
            )
        {
            return true;
        }
    }
    let host = host_part.to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || !host.contains('.')
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
    {
        return true;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|l| !is_valid_dns_label(l)) {
        return true;
    }
    // Covering DNS-TLD rule: final label must be >=2 ASCII letters (structurally blocks all numeric/octal/hex IPv4 literals).
    let tld = labels.last().copied().unwrap_or("");
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return true;
    }
    false
}

/// Validates an encrypted DERP / TURN relay URL (`https://` or `turns://` only, strict SSRF host check).
pub fn validate_encrypted_relay_url(url: &str) -> Result<String, RouterTransportError> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || !trimmed.is_ascii()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || trimmed.contains('\\')
        || trimmed.contains('#')
        || trimmed.contains('%')
    {
        return Err(RouterTransportError::InvalidConfig(
            "invalid encrypted relay URL characters or length".to_string(),
        ));
    }
    let (is_turns, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (false, r)
    } else if let Some(r) = trimmed.strip_prefix("turns://") {
        (true, r)
    } else {
        return Err(RouterTransportError::InvalidConfig(
            "relay URL must use lowercase https:// or turns:// TLS transport".to_string(),
        ));
    };
    let (authority, path_rest) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };
    if is_turns && matches!(path_rest, Some(p) if !p.is_empty()) {
        return Err(RouterTransportError::InvalidConfig(
            "turns:// relay URL must not contain path segments".to_string(),
        ));
    }
    if authority.contains('@') || authority.contains('?') {
        return Err(RouterTransportError::InvalidConfig(
            "relay URL must not contain userinfo or query in authority".to_string(),
        ));
    }
    if is_disallowed_relay_host(authority) {
        return Err(RouterTransportError::InvalidConfig(
            "relay URL host rejected by SSRF guard".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn select_valid_relay(local: &NodeReachabilityProfile, peer: &NodeReachabilityProfile) -> Result<Option<String>, RouterTransportError> {
    let mut first_err: Option<RouterTransportError> = None;
    for raw in local.derp_relay_urls.iter().chain(peer.derp_relay_urls.iter()) {
        match validate_encrypted_relay_url(raw) {
            Ok(valid) => return Ok(Some(valid)),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(None)
}

/// Computes the deterministic 3-tier CGNAT traversal plan between `local` and `peer`.
/// Fails closed if no valid encrypted relay URL is available when direct/hole-punch paths cannot succeed.
pub fn plan_cgnat_traversal(
    local: &NodeReachabilityProfile,
    peer: &NodeReachabilityProfile,
) -> Result<CgnatRoutePlan, RouterTransportError> {
    let bg_allowed = local.flavour.allows_background_relay();
    let raw_udp_ok = local.flavour.supports_raw_udp() && peer.flavour.supports_raw_udp();
    let valid_relay = select_valid_relay(local, peer)?;

    // Browser WASM / PWA cannot open raw UDP sockets -> strictly Tier 3 encrypted relay (or WebRTC signaling over DERP).
    if !raw_udp_ok {
        let Some(relay_url) = valid_relay else {
            return Err(RouterTransportError::InvalidConfig(
                "PWA/browser runtime requires at least one valid https:// or turns:// relay".to_string(),
            ));
        };
        return Ok(CgnatRoutePlan {
            selected_tier: CgnatTraversalTier::Tier3EncryptedDerpTurnRelay,
            fallback_ladder: vec![CgnatTraversalTier::Tier3EncryptedDerpTurnRelay],
            selected_ipv6: None,
            quic_alpn: None,
            max_punch_attempts: 0,
            punch_deadline_ms: 0,
            selected_relay_url: Some(relay_url),
            e2e_encrypted: true,
            background_relay_allowed: bg_allowed,
            reason: "browser wasm runtime forces encrypted relay/webrtc signaling",
        });
    }

    // Tier 1: Native globally routable IPv6 direct path (bypasses IPv4 CGNAT completely).
    if let (Some(_local_v6), Some(peer_v6)) = (
        first_global_ipv6(&local.candidates),
        first_global_ipv6(&peer.candidates),
    ) {
        let mut ladder = vec![CgnatTraversalTier::Tier1NativeIpv6Direct];
        if local.nat_behavior.allows_udp_hole_punch()
            && peer.nat_behavior.allows_udp_hole_punch()
            && local.stun_rendezvous_ok
            && peer.stun_rendezvous_ok
        {
            ladder.push(CgnatTraversalTier::Tier2QuicIrohUdpHolePunch);
        }
        if valid_relay.is_some() {
            ladder.push(CgnatTraversalTier::Tier3EncryptedDerpTurnRelay);
        }
        return Ok(CgnatRoutePlan {
            selected_tier: CgnatTraversalTier::Tier1NativeIpv6Direct,
            fallback_ladder: ladder,
            selected_ipv6: Some(peer_v6),
            quic_alpn: Some(SION_QUIC_P2P_ALPN),
            max_punch_attempts: MAX_UDP_PUNCH_ATTEMPTS,
            punch_deadline_ms: MAX_PUNCH_DEADLINE_MS,
            selected_relay_url: valid_relay,
            e2e_encrypted: true,
            background_relay_allowed: bg_allowed,
            reason: "both peers expose globally routable IPv6",
        });
    }

    // Tier 2: QUIC / Iroh-compatible UDP hole-punching over non-symmetric NAT.
    if local.nat_behavior.allows_udp_hole_punch()
        && peer.nat_behavior.allows_udp_hole_punch()
        && local.stun_rendezvous_ok
        && peer.stun_rendezvous_ok
    {
        let mut ladder = vec![CgnatTraversalTier::Tier2QuicIrohUdpHolePunch];
        if valid_relay.is_some() {
            ladder.push(CgnatTraversalTier::Tier3EncryptedDerpTurnRelay);
        }
        return Ok(CgnatRoutePlan {
            selected_tier: CgnatTraversalTier::Tier2QuicIrohUdpHolePunch,
            fallback_ladder: ladder,
            selected_ipv6: None,
            quic_alpn: Some(SION_QUIC_P2P_ALPN),
            max_punch_attempts: MAX_UDP_PUNCH_ATTEMPTS,
            punch_deadline_ms: MAX_PUNCH_DEADLINE_MS,
            selected_relay_url: valid_relay,
            e2e_encrypted: true,
            background_relay_allowed: bg_allowed,
            reason: "cone NAT with STUN rendezvous enables bounded QUIC/Iroh UDP punch",
        });
    }

    // Tier 3: Mandatory encrypted DERP / TURN relay for symmetric CGNAT or UDP-blocked paths.
    let Some(relay_url) = valid_relay else {
        return Err(RouterTransportError::InvalidConfig(
            "symmetric CGNAT / blocked UDP requires a valid encrypted DERP/TURN relay".to_string(),
        ));
    };
    Ok(CgnatRoutePlan {
        selected_tier: CgnatTraversalTier::Tier3EncryptedDerpTurnRelay,
        fallback_ladder: vec![CgnatTraversalTier::Tier3EncryptedDerpTurnRelay],
        selected_ipv6: None,
        quic_alpn: None,
        max_punch_attempts: 0,
        punch_deadline_ms: 0,
        selected_relay_url: Some(relay_url),
        e2e_encrypted: true,
        background_relay_allowed: bg_allowed,
        reason: "symmetric CGNAT or blocked UDP requires encrypted DERP/TURN relay",
    })
}
