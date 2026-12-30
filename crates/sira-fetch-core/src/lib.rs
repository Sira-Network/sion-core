//! # `sira-fetch-core`
//!
//! Shared Rust fetch-safety engine for Sira × SiON Phase 4 (`Sira/SION#46`, `Sira/Sira#792`).
//! Enforces:
//! - Hardcoded Indian public-record domain suffix allowlist (`.gov.in`, `.nic.in`, `.org.in`)
//! - Post-DNS non-private IP fence (blocks loopback, RFC1918, link-local, CGNAT, IPv6 ULA/mapped)
//! - Compiled per-host rate floor (`>= 3000 ms`)
//! - Offline `2-of-3` Release/Recipe BIP-340 Schnorr multisig verification (`SIRA-RECIPE-V1|`)
//! - Broker-signed short-lived `lease_id` verification (`SIRA-LEASE-V1|`)
//! - 4 independent user opt-in consent toggles (`public_scraper` **OFF** by default w/ IP-logging notice)
//! - Device-class & size caps (`http_light <= 5 MB`, phones blocked from `browser_playwright`)

use k256::schnorr::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use thiserror::Error;

/// Allowed Indian public-record DNS suffixes (Audit #3).
pub const ALLOWED_PUBLIC_SUFFIXES: &[&str] = &[".gov.in", ".nic.in", ".org.in"];

/// Hardcompiled minimum per-host politeness gap in milliseconds (Audit #10).
pub const MIN_HOST_INTERVAL_MS: u64 = 3_000;

/// Maximum payload size allowed on phone-class `http_light` nodes (`5 MiB`).
pub const HTTP_LIGHT_MAX_BYTES: usize = 5 * 1024 * 1024;

/// Maximum payload size allowed on desktop/Pi `browser_playwright` relays (`50 MiB`).
pub const PLAYWRIGHT_MAX_BYTES: usize = 50 * 1024 * 1024;

/// Domain-separation prefix shared byte-for-byte with Sira `src/adapters/lease_broker.py`.
pub const RECIPE_SIG_DOMAIN: &[u8] = b"SIRA-RECIPE-V1|";

/// Domain-separation prefix shared byte-for-byte with Sira `src/adapters/lease_broker.py`.
pub const LEASE_SIG_DOMAIN: &[u8] = b"SIRA-LEASE-V1|";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FetchFenceError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("host '{0}' is outside allowed public suffixes (.gov.in, .nic.in, .org.in)")]
    DisallowedHost(String),
    #[error("post-DNS IP fence blocked non-public address: {0}")]
    BlockedPrivateIp(String),
    #[error("recipe multisig rejected: {0}")]
    InvalidRecipeMultisig(String),
    #[error("lease rejected: {0}")]
    InvalidLease(String),
    #[error("user consent required: {0}")]
    ConsentRequired(String),
    #[error("device class restriction: {0}")]
    DeviceClassForbidden(String),
    #[error("payload size {got} B exceeds limit {limit} B")]
    PayloadTooLarge { got: usize, limit: usize },
    #[error("per-host rate floor active for '{host}' (retry in {retry_after_ms} ms)")]
    RateLimited { host: String, retry_after_ms: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeClass {
    HttpLight,
    BrowserPlaywright,
    CloudOnly,
}

impl NodeClass {
    pub const fn max_bytes(self) -> usize {
        match self {
            Self::HttpLight => HTTP_LIGHT_MAX_BYTES,
            Self::BrowserPlaywright => PLAYWRIGHT_MAX_BYTES,
            Self::CloudOnly => PLAYWRIGHT_MAX_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceProfile {
    Phone,
    DesktopRelay,
    Cloud,
}

/// Four independent user opt-in toggles (Audit #9).
/// `public_scraper` MUST default to `false` and requires explicit IP-logging consent acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConsentConfig {
    pub storage: bool,
    pub compute_npu: bool,
    pub public_scraper: bool,
    pub scraper_ip_consent_acknowledged: bool,
    pub field_capture: bool,
}

impl Default for NodeConsentConfig {
    fn default() -> Self {
        Self {
            storage: true,
            compute_npu: true,
            public_scraper: false,
            scraper_ip_consent_acknowledged: false,
            field_capture: true,
        }
    }
}

impl NodeConsentConfig {
    /// True only when the user explicitly opted into BOTH public scraping AND the IP-logging notice.
    pub const fn can_run_public_scraper(&self) -> bool {
        self.public_scraper && self.scraper_ip_consent_acknowledged
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeSignature {
    pub pubkey: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLeaseToken {
    pub lease_id: String,
    pub source_id: String,
    pub host: String,
    pub url: String,
    pub node_pubkey: String,
    pub node_asn: String,
    pub node_class: NodeClass,
    pub max_bytes: usize,
    pub issued_at: i64,
    pub expires_at: i64,
    pub broker_sig: String,
}

/// Validates an http(s) URL against the hardcoded Indian public-record suffix allowlist.
/// Returns the normalized lowercase hostname on success.
pub fn validate_allowed_public_url(url: &str) -> Result<String, FetchFenceError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(FetchFenceError::InvalidUrl("empty URL".to_string()));
    }
    let rest = if let Some(s) = trimmed.strip_prefix("https://") {
        s
    } else if let Some(s) = trimmed.strip_prefix("http://") {
        s
    } else {
        return Err(FetchFenceError::InvalidUrl(
            "only http:// and https:// schemes are allowed".to_string(),
        ));
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(FetchFenceError::InvalidUrl("missing authority".to_string()));
    }
    if authority.contains('@') {
        return Err(FetchFenceError::InvalidUrl(
            "userinfo/credentials in URL are forbidden".to_string(),
        ));
    }
    if authority.starts_with('[') {
        return Err(FetchFenceError::DisallowedHost(authority.to_string()));
    }

    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if host.is_empty()
        || host.chars().any(|c| c.is_whitespace() || c == '\\')
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
    {
        return Err(FetchFenceError::DisallowedHost(host));
    }
    // Reject raw IPv4/IPv6 literals even without brackets.
    if host.parse::<IpAddr>().is_ok() {
        return Err(FetchFenceError::DisallowedHost(host));
    }

    let allowed = ALLOWED_PUBLIC_SUFFIXES
        .iter()
        .any(|sfx| host.ends_with(sfx) && host.len() > sfx.len());
    if !allowed {
        return Err(FetchFenceError::DisallowedHost(host));
    }
    Ok(host)
}

/// Post-DNS IP fence blocking loopback, RFC1918, link-local, CGNAT, multicast, unspecified,
/// IPv6 ULA/link-local/loopback, and IPv4-mapped IPv6 addresses (Audit #3).
pub fn validate_resolved_ip(ip: IpAddr) -> Result<(), FetchFenceError> {
    let normalized = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };

    match normalized {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || is_cgnat_v4(v4)
                || v4.octets()[0] == 0
                || v4.octets()[0] >= 240
            {
                return Err(FetchFenceError::BlockedPrivateIp(ip.to_string()));
            }
            Ok(())
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_nat64_well_known = segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
            let is_v4_compat = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
            let is_6to4 = segs[0] == 0x2002;
            let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8;
            let is_v4_translated = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0xffff
                && segs[5] == 0;
            let is_discard = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            let is_doc_9637 = segs[0] == 0x3fff && (segs[1] & 0xf000) == 0;
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_nat64_well_known
                || is_nat64_local
                || is_v4_compat
                || is_teredo
                || is_6to4
                || is_documentation
                || is_v4_translated
                || is_discard
                || is_doc_9637
                || is_site_local
            {
                return Err(FetchFenceError::BlockedPrivateIp(ip.to_string()));
            }
            Ok(())
        }
    }
}

const fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xc0) == 64
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("invalid hex pubkey: {e}"))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| "pubkey must be exactly 32 bytes".to_string())?;
    Ok(arr)
}

fn decode_hex_64(s: &str) -> Result<[u8; 64], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("invalid hex signature: {e}"))?;
    let arr: [u8; 64] = raw
        .try_into()
        .map_err(|_| "signature must be exactly 64 bytes".to_string())?;
    Ok(arr)
}

fn verify_bip340(digest32: &[u8; 32], pubkey_hex: &str, sig_hex: &str) -> Result<(), String> {
    let pk_bytes = decode_hex_32(pubkey_hex)?;
    let sig_bytes = decode_hex_64(sig_hex)?;
    let vk = VerifyingKey::from_bytes((&pk_bytes).into())
        .map_err(|e| format!("invalid x-only pubkey: {e}"))?;
    let sig = Signature::try_from(sig_bytes.as_slice())
        .map_err(|e| format!("invalid BIP-340 signature: {e}"))?;
    vk.verify_raw(digest32, &sig)
        .map_err(|_| "BIP-340 signature verification failed".to_string())
}

/// Computes `SHA256(b"SIRA-RECIPE-V1|" || canonical_recipe_json_bytes)`.
pub fn recipe_digest(canonical_json: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(RECIPE_SIG_DOMAIN);
    h.update(canonical_json);
    h.finalize().into()
}

/// Computes `SHA256(b"SIRA-LEASE-V1|" || canonical_lease_json_bytes)`.
pub fn lease_digest(canonical_json: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(LEASE_SIG_DOMAIN);
    h.update(canonical_json);
    h.finalize().into()
}

/// Verifies `>= min_quorum` (at least 2) distinct offline Release BIP-340 signatures on a recipe.
/// Rejects immediately if any signature belongs to `forbidden_online_pubkeys` (Audit #3).
pub fn verify_recipe_multisig(
    canonical_json: &[u8],
    signatures: &[RecipeSignature],
    authorized_release_pubkeys: &HashSet<String>,
    forbidden_online_pubkeys: &HashSet<String>,
    min_quorum: usize,
) -> Result<usize, FetchFenceError> {
    if min_quorum < 2 {
        return Err(FetchFenceError::InvalidRecipeMultisig(
            "min_quorum must be >= 2".to_string(),
        ));
    }
    if signatures.is_empty() {
        return Err(FetchFenceError::InvalidRecipeMultisig(
            "recipe has no signatures".to_string(),
        ));
    }
    let auth_norm: HashSet<String> = authorized_release_pubkeys
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let forbid_norm: HashSet<String> = forbidden_online_pubkeys
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();

    let digest = recipe_digest(canonical_json);
    let mut valid_signers: HashSet<String> = HashSet::new();

    for entry in signatures {
        let pub_norm = entry.pubkey.trim().to_ascii_lowercase();
        if forbid_norm.contains(&pub_norm) {
            return Err(FetchFenceError::InvalidRecipeMultisig(format!(
                "forbidden online key used to sign recipe: {}",
                &pub_norm[..pub_norm.len().min(12)]
            )));
        }
        if !auth_norm.contains(&pub_norm) {
            continue;
        }
        verify_bip340(&digest, &pub_norm, &entry.sig)
            .map_err(FetchFenceError::InvalidRecipeMultisig)?;
        valid_signers.insert(pub_norm);
    }

    if valid_signers.len() < min_quorum {
        return Err(FetchFenceError::InvalidRecipeMultisig(format!(
            "insufficient valid release signatures: {}/{}",
            valid_signers.len(),
            min_quorum
        )));
    }
    Ok(valid_signers.len())
}

/// Verifies a broker-signed short-lived lease token (`kind:3885` gate, Audit #10).
pub fn verify_lease_token(
    lease: &SignedLeaseToken,
    canonical_lease_json: &[u8],
    broker_pubkey_hex: &str,
    now_secs: i64,
) -> Result<(), FetchFenceError> {
    if lease.lease_id.trim().is_empty() {
        return Err(FetchFenceError::InvalidLease("empty lease_id".to_string()));
    }
    if lease.node_class == NodeClass::CloudOnly {
        return Err(FetchFenceError::InvalidLease(
            "cloud_only lease is forbidden on crowd nodes".to_string(),
        ));
    }
    if lease.max_bytes == 0 {
        return Err(FetchFenceError::InvalidLease(
            "max_bytes must be > 0".to_string(),
        ));
    }
    if lease.max_bytes > lease.node_class.max_bytes() {
        return Err(FetchFenceError::PayloadTooLarge {
            got: lease.max_bytes,
            limit: lease.node_class.max_bytes(),
        });
    }
    // Ensure parsed struct fields match the exact canonical JSON that is BIP-340 signed.
    #[derive(Deserialize)]
    struct UnsignedLeasePayload {
        lease_id: String,
        source_id: String,
        host: String,
        url: String,
        node_pubkey: String,
        node_asn: String,
        node_class: NodeClass,
        max_bytes: usize,
        issued_at: i64,
        expires_at: i64,
    }
    let parsed_json: UnsignedLeasePayload = serde_json::from_slice(canonical_lease_json)
        .map_err(|e| FetchFenceError::InvalidLease(format!("invalid canonical lease JSON: {e}")))?;
    if parsed_json.lease_id != lease.lease_id
        || parsed_json.source_id != lease.source_id
        || parsed_json.host != lease.host
        || parsed_json.url != lease.url
        || parsed_json.node_pubkey != lease.node_pubkey
        || parsed_json.node_asn != lease.node_asn
        || parsed_json.node_class != lease.node_class
        || parsed_json.max_bytes != lease.max_bytes
        || parsed_json.issued_at != lease.issued_at
        || parsed_json.expires_at != lease.expires_at
    {
        return Err(FetchFenceError::InvalidLease(
            "lease struct fields do not match canonical signed JSON".to_string(),
        ));
    }
    if now_secs > lease.expires_at {
        return Err(FetchFenceError::InvalidLease("lease expired".to_string()));
    }
    if lease.issued_at > now_secs + 60 {
        return Err(FetchFenceError::InvalidLease(
            "lease issued_at is in the future".to_string(),
        ));
    }
    let url_host = validate_allowed_public_url(&lease.url)?;
    if url_host != lease.host.trim().to_ascii_lowercase() {
        return Err(FetchFenceError::InvalidLease(
            "lease host does not match URL host".to_string(),
        ));
    }
    let digest = lease_digest(canonical_lease_json);
    verify_bip340(&digest, broker_pubkey_hex, &lease.broker_sig)
        .map_err(FetchFenceError::InvalidLease)
}

/// Stateful per-device guard enforcing consent, device class, size caps, host/IP fences,
/// and the compiled `>= 3000 ms` per-host rate floor.
#[derive(Debug)]
pub struct FetchGuard {
    device_profile: DeviceProfile,
    consent: NodeConsentConfig,
    last_host_fetch_ms: HashMap<String, u64>,
}

impl FetchGuard {
    pub fn new(device_profile: DeviceProfile, consent: NodeConsentConfig) -> Self {
        Self {
            device_profile,
            consent,
            last_host_fetch_ms: HashMap::new(),
        }
    }

    pub fn authorize_fetch(
        &mut self,
        url: &str,
        resolved_ips: &[IpAddr],
        node_class: NodeClass,
        expected_bytes: usize,
        lease_id: &str,
        now_ms: u64,
    ) -> Result<String, FetchFenceError> {
        if !self.consent.can_run_public_scraper() {
            return Err(FetchFenceError::ConsentRequired(
                "public_scraper toggle and IP-logging notice must both be enabled".to_string(),
            ));
        }
        if lease_id.trim().is_empty() {
            return Err(FetchFenceError::InvalidLease(
                "missing signed lease_id".to_string(),
            ));
        }
        if node_class == NodeClass::CloudOnly && self.device_profile != DeviceProfile::Cloud {
            return Err(FetchFenceError::DeviceClassForbidden(
                "cloud_only job cannot run on crowd devices".to_string(),
            ));
        }
        if self.device_profile == DeviceProfile::Phone
            && node_class == NodeClass::BrowserPlaywright
        {
            return Err(FetchFenceError::DeviceClassForbidden(
                "phones cannot run browser_playwright jobs".to_string(),
            ));
        }
        let max_bytes = if self.device_profile == DeviceProfile::Phone {
            HTTP_LIGHT_MAX_BYTES
        } else {
            node_class.max_bytes()
        };
        if expected_bytes > max_bytes {
            return Err(FetchFenceError::PayloadTooLarge {
                got: expected_bytes,
                limit: max_bytes,
            });
        }

        let host = validate_allowed_public_url(url)?;
        if resolved_ips.is_empty() {
            return Err(FetchFenceError::BlockedPrivateIp(
                "DNS returned no IP addresses".to_string(),
            ));
        }
        for ip in resolved_ips {
            validate_resolved_ip(*ip)?;
        }

        if let Some(&prev_ms) = self.last_host_fetch_ms.get(&host) {
            let elapsed = now_ms.saturating_sub(prev_ms);
            if elapsed < MIN_HOST_INTERVAL_MS {
                return Err(FetchFenceError::RateLimited {
                    host,
                    retry_after_ms: MIN_HOST_INTERVAL_MS - elapsed,
                });
            }
        }
        self.last_host_fetch_ms.insert(host.clone(), now_ms);
        Ok(host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::schnorr::SigningKey;

    fn keypair(fill: u8) -> (SigningKey, String) {
        let sk = SigningKey::from_slice(&[fill; 32]).expect("valid test sk");
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        (sk, pk_hex)
    }

    fn sign_digest(sk: &SigningKey, digest: &[u8; 32]) -> String {
        let sig = sk.sign_raw(digest, &[0u8; 32]).expect("sign");
        hex::encode(sig.to_bytes())
    }

    #[test]
    fn public_url_and_post_dns_ip_fences_block_ssrf() {
        assert_eq!(
            validate_allowed_public_url("https://egazette.gov.in/2026.pdf").ok(),
            Some("egazette.gov.in".to_string())
        );
        assert_eq!(
            validate_allowed_public_url("https://indiacode.nic.in/act").ok(),
            Some("indiacode.nic.in".to_string())
        );
        for bad in [
            "https://evil.com/a.pdf",
            "http://127.0.0.1/admin",
            "http://192.168.1.1/router",
            "http://169.254.169.254/latest/meta-data",
            "https://user:pass@egazette.gov.in/a.pdf",
            "https://[::1]/a.pdf",
            "ftp://egazette.gov.in/a.pdf",
        ] {
            assert!(validate_allowed_public_url(bad).is_err(), "must block {bad}");
        }

        for bad_ip in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.4.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.10",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "::127.0.0.1",
            "2001::1",
            "2002:c0a8:0101::1",
            "2001:db8::1",
            "::ffff:0:127.0.0.1",
            "100::1",
            "3fff::1",
            "fec0::1",
        ] {
            let ip: IpAddr = bad_ip.parse().expect("parse ip");
            assert!(validate_resolved_ip(ip).is_err(), "must block IP {bad_ip}");
        }

        let public_ip: IpAddr = "164.100.47.1".parse().expect("parse public ip");
        assert!(validate_resolved_ip(public_ip).is_ok());
        for pub_v6 in ["2001:4860:4860::8888", "2401:4900::1"] {
            let ip: IpAddr = pub_v6.parse().expect("parse public v6");
            assert!(validate_resolved_ip(ip).is_ok(), "must allow public IPv6 {pub_v6}");
        }
    }

    #[test]
    fn recipe_multisig_enforces_2_of_3_and_blocks_online_key() {
        let (sk1, pk1) = keypair(0x11);
        let (sk2, pk2) = keypair(0x22);
        let (sk_online, pk_online) = keypair(0x99);
        let canonical = br#"{"auth_mode":"none","host_allowlist":["egazette.gov.in"],"max_bytes":5242880,"node_class":"http_light","parser_version":"1.0.0","rate_limit_s":3.0,"source_id":"egazette_in"}"#;
        let digest = recipe_digest(canonical);

        let auth: HashSet<String> = [pk1.clone(), pk2.clone()].into_iter().collect();
        let forbid: HashSet<String> = [pk_online.clone()].into_iter().collect();

        // 1 signature rejected
        let one = vec![RecipeSignature {
            pubkey: pk1.clone(),
            sig: sign_digest(&sk1, &digest),
        }];
        assert!(verify_recipe_multisig(canonical, &one, &auth, &forbid, 2).is_err());

        // Forbidden online key rejected
        let with_online = vec![
            RecipeSignature {
                pubkey: pk1.clone(),
                sig: sign_digest(&sk1, &digest),
            },
            RecipeSignature {
                pubkey: pk2.clone(),
                sig: sign_digest(&sk2, &digest),
            },
            RecipeSignature {
                pubkey: pk_online,
                sig: sign_digest(&sk_online, &digest),
            },
        ];
        assert!(verify_recipe_multisig(canonical, &with_online, &auth, &forbid, 2).is_err());

        // Valid 2-of-3 accepted
        let two = vec![
            RecipeSignature {
                pubkey: pk1,
                sig: sign_digest(&sk1, &digest),
            },
            RecipeSignature {
                pubkey: pk2,
                sig: sign_digest(&sk2, &digest),
            },
        ];
        assert_eq!(verify_recipe_multisig(canonical, &two, &auth, &forbid, 2).ok(), Some(2));
    }

    #[test]
    fn consent_default_off_phone_caps_and_rate_floor() {
        let public_ip: IpAddr = "164.100.47.1".parse().expect("ip");
        let default_consent = NodeConsentConfig::default();
        assert!(!default_consent.public_scraper);
        assert!(!default_consent.can_run_public_scraper());

        // Default consent blocks fetching.
        let mut g_off = FetchGuard::new(DeviceProfile::Phone, default_consent);
        assert!(matches!(
            g_off.authorize_fetch(
                "https://egazette.gov.in/1.pdf",
                &[public_ip],
                NodeClass::HttpLight,
                1024,
                "lease_1",
                10_000,
            ),
            Err(FetchFenceError::ConsentRequired(_))
        ));

        // Enabling scraper without IP-logging consent still blocks fetching.
        let partial = NodeConsentConfig {
            public_scraper: true,
            scraper_ip_consent_acknowledged: false,
            ..NodeConsentConfig::default()
        };
        assert!(!partial.can_run_public_scraper());

        // Full opt-in works on phone for http_light <= 5 MB, blocks playwright & > 5 MB, enforces 3s floor.
        let full = NodeConsentConfig {
            public_scraper: true,
            scraper_ip_consent_acknowledged: true,
            ..NodeConsentConfig::default()
        };
        let mut g = FetchGuard::new(DeviceProfile::Phone, full);
        assert!(matches!(
            g.authorize_fetch(
                "https://egazette.gov.in/pw.pdf",
                &[public_ip],
                NodeClass::BrowserPlaywright,
                1024,
                "lease_1",
                10_000,
            ),
            Err(FetchFenceError::DeviceClassForbidden(_))
        ));
        assert!(matches!(
            g.authorize_fetch(
                "https://egazette.gov.in/big.pdf",
                &[public_ip],
                NodeClass::HttpLight,
                HTTP_LIGHT_MAX_BYTES + 1,
                "lease_1",
                10_000,
            ),
            Err(FetchFenceError::PayloadTooLarge { .. })
        ));
        assert!(g
            .authorize_fetch(
                "https://egazette.gov.in/1.pdf",
                &[public_ip],
                NodeClass::HttpLight,
                2048,
                "lease_1",
                10_000,
            )
            .is_ok());
        assert!(matches!(
            g.authorize_fetch(
                "https://egazette.gov.in/2.pdf",
                &[public_ip],
                NodeClass::HttpLight,
                2048,
                "lease_2",
                11_500,
            ),
            Err(FetchFenceError::RateLimited { .. })
        ));
        assert!(g
            .authorize_fetch(
                "https://egazette.gov.in/2.pdf",
                &[public_ip],
                NodeClass::HttpLight,
                2048,
                "lease_2",
                13_000,
            )
            .is_ok());
    }

    #[test]
    fn cross_language_python_recipe_multisig_vector_verifies_in_rust() {
        let canonical = br#"{"auth_mode":"none","host_allowlist":["egazette.gov.in"],"max_bytes":5242880,"node_class":"http_light","parser_version":"1.0.0","rate_limit_s":3.0,"source_id":"egazette_in"}"#;
        let expected_digest = "cf4d21ca3c0c819687e0ba6e83977561c0e0c01259d9072c7d3ad4df0bdf4d8e";
        assert_eq!(hex::encode(recipe_digest(canonical)), expected_digest);

        let pk1 = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa".to_string();
        let pk2 = "466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27".to_string();
        let sigs = vec![
            RecipeSignature {
                pubkey: pk1.clone(),
                sig: "2fae98828bc840f4fad3b8b7962ab1b80358028bad08c99020f0b0b7c9183693952c7da99c258e568a1b213c08abeab7687e896274b5aeb96b972ee1fe89fc3d".to_string(),
            },
            RecipeSignature {
                pubkey: pk2.clone(),
                sig: "64605b461f71bd8cf5b9b1011a81ebf5f1a517a9b015f7cbf88528f8a8d5730f6fb4a6a0a8a66e076ecaa71cf774b4180a7d40a43ab83e11d75aaef1e086a05c".to_string(),
            },
        ];
        let auth: HashSet<String> = [pk1, pk2].into_iter().collect();
        assert_eq!(
            verify_recipe_multisig(canonical, &sigs, &auth, &HashSet::new(), 2).ok(),
            Some(2)
        );
    }

    #[test]
    fn verify_lease_token_rejects_oversize_max_bytes() {
        let (_sk, pk) = keypair(0x55);
        let lease = SignedLeaseToken {
            lease_id: "lease_oversize".to_string(),
            source_id: "egazette_in".to_string(),
            host: "egazette.gov.in".to_string(),
            url: "https://egazette.gov.in/big.pdf".to_string(),
            node_pubkey: pk.clone(),
            node_asn: "AS1234".to_string(),
            node_class: NodeClass::HttpLight,
            max_bytes: HTTP_LIGHT_MAX_BYTES + 1,
            issued_at: 100,
            expires_at: 500,
            broker_sig: "00".repeat(64),
        };
        assert!(matches!(
            verify_lease_token(&lease, b"{}", &pk, 200),
            Err(FetchFenceError::PayloadTooLarge { .. })
        ));

        let mut zero_lease = lease.clone();
        zero_lease.max_bytes = 0;
        let zero_err = verify_lease_token(&zero_lease, b"{}", &pk, 200).expect_err("zero max_bytes");
        assert!(
            zero_err.to_string().contains("max_bytes must be > 0"),
            "unexpected zero_err: {zero_err}"
        );

        let (bsk, bpk) = keypair(0x66);
        let mut valid_lease = lease.clone();
        valid_lease.max_bytes = 1024;
        let matching_json = format!(
            r#"{{"lease_id":"{}","source_id":"{}","host":"{}","url":"{}","node_pubkey":"{}","node_asn":"{}","node_class":"http_light","max_bytes":{},"issued_at":{},"expires_at":{}}}"#,
            valid_lease.lease_id, valid_lease.source_id, valid_lease.host, valid_lease.url,
            valid_lease.node_pubkey, valid_lease.node_asn, valid_lease.max_bytes,
            valid_lease.issued_at, valid_lease.expires_at
        );
        let l_digest = lease_digest(matching_json.as_bytes());
        valid_lease.broker_sig = sign_digest(&bsk, &l_digest);
        assert!(
            verify_lease_token(&valid_lease, matching_json.as_bytes(), &bpk, 200).is_ok(),
            "matching signed lease JSON must pass"
        );

        let mismatched_json = br#"{"lease_id":"lease_other","source_id":"egazette_in","host":"egazette.gov.in","url":"https://egazette.gov.in/big.pdf","node_pubkey":"aa","node_asn":"AS1234","node_class":"http_light","max_bytes":1024,"issued_at":100,"expires_at":500}"#;
        let mis_err = verify_lease_token(&valid_lease, mismatched_json, &bpk, 200).expect_err("mismatch");
        assert!(
            mis_err.to_string().contains("do not match canonical signed JSON"),
            "unexpected mis_err: {mis_err}"
        );
    }
}
