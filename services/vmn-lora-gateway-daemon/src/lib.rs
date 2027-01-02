//! # `vmn-lora-gateway-daemon`
//!
//! Off-grid Solar Village Mesh Node (`VMN`) bridge for rural Panchayats and urban wards:
//! - Enforces WPC G.S.R. 853(E) **`IN865` (`865-868 MHz`, `<= 10.0%` gateway duty cycle)** on
//!   `<= 250 B` `LoRaVmnTicketFrame` packets framed over KISS/SLIP UART (`CRC-16-CCITT`).
//! - Serves RFC 8908 (`/.well-known/captive-portal`) + Android/Apple/JioBharat HTTP 302 probes
//!   and the `< 15 KB` feature-phone captive web API (`/api/v1/lora-ticket`, `/api/v1/cosign`,
//!   `/api/v1/sms-webhook`).
//! - Spools signed Nostr `kind: 30880` events and `128 B` `CompactCosignWire` co-signs into a
//!   `NegentropyStorageVector` (`NIP-77`) for opportunistic 4G/Wi-Fi backhaul sync.

pub mod ws_push;

use civic_ffi_core::nostr_event::{sign_ephemeral_nip01_event, Nip01SignedEvent};
use civic_router_transport::prelude::{
    In865DutyRole, In865LoRaModemConfig, In865LoRaScheduler, LoRaRegionProfile, LoRaTxPriority,
    NegentropyRangeUnit, NegentropyRecord, NegentropyStorageVector, QueuedLoRaPacket,
    RouterTransportError,
};
use civic_types::geohash::validate_geohash;
use civic_types::prelude::{
    bengaluru_bootstrap_register, CivicEventKind, CivicTypeError, CompactCosignWire,
    DepartmentJurisdictionState, GroundIssueRecord, IssueStage, LegalRegister, LoRaVmnTicketFrame,
    ZkResidencyProofRef,
};
use hmac::{Hmac, KeyInit, Mac};
use k256::schnorr::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;
pub const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
const MAX_SMS_REPLAY_ENTRIES: usize = 4_096;
const SMS_MAX_CLOCK_SKEW_SECS: i64 = 300;
const MAX_STORED_EVENTS: usize = 500;
const MAX_COSIGNS_PER_ISSUE: usize = 256;
const MAX_ID_LEN: usize = 128;

const KISS_FEND: u8 = 0xC0;
const KISS_FESC: u8 = 0xDB;
const KISS_TFEND: u8 = 0xDC;
const KISS_TFESC: u8 = 0xDD;
const KISS_CMD_DATA: u8 = 0x00;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VmnGatewayError {
    #[error("KISS/SLIP UART frame decode error: {0}")]
    KissFrameError(String),

    #[error("structured SMS/RCS payload malformed: {0}")]
    MalformedSmsPayload(String),

    #[error("HTTP captive portal request error: {0}")]
    HttpRequestError(String),

    #[error("router/LoRa IN865 error: {0}")]
    LoRaTransport(#[from] RouterTransportError),

    #[error("civic protocol error: {0}")]
    Protocol(#[from] CivicTypeError),
}

/// Computes big-endian `CRC-16-CCITT` (`poly = 0x1021`, `init = 0xFFFF`) over a raw LoRa UART payload.
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Wraps a `<= 250 B` `LoRaVmnTicketFrame` in KISS/SLIP serial framing (`FEND || CMD || escaped(payload || crc16) || FEND`)
/// for UART/USB transmission between the Raspberry Pi Zero 2 W and an ESP32-S3 / SX1262 radio module.
pub fn encode_kiss_uart_frame(payload: &[u8]) -> Vec<u8> {
    let crc = crc16_ccitt(payload);
    let mut raw_with_crc = Vec::with_capacity(payload.len() + 2);
    raw_with_crc.extend_from_slice(payload);
    raw_with_crc.extend_from_slice(&crc.to_be_bytes());

    let mut out = Vec::with_capacity(raw_with_crc.len() + 8);
    out.push(KISS_FEND);
    out.push(KISS_CMD_DATA);
    for b in raw_with_crc {
        match b {
            KISS_FEND => {
                out.push(KISS_FESC);
                out.push(KISS_TFEND);
            }
            KISS_FESC => {
                out.push(KISS_FESC);
                out.push(KISS_TFESC);
            }
            other => out.push(other),
        }
    }
    out.push(KISS_FEND);
    out
}

/// Unwraps a KISS/SLIP serial frame and verifies the trailing `CRC-16-CCITT` checksum.
pub fn decode_kiss_uart_frame(kiss_bytes: &[u8]) -> Result<Vec<u8>, VmnGatewayError> {
    let trimmed: &[u8] = kiss_bytes
        .strip_prefix(&[KISS_FEND])
        .unwrap_or(kiss_bytes);
    let trimmed = trimmed.strip_suffix(&[KISS_FEND]).unwrap_or(trimmed);
    if trimmed.len() < 3 || trimmed[0] != KISS_CMD_DATA {
        return Err(VmnGatewayError::KissFrameError(
            "missing KISS data command header".to_string(),
        ));
    }

    let mut unescaped = Vec::with_capacity(trimmed.len());
    let mut idx = 1_usize;
    while idx < trimmed.len() {
        if trimmed[idx] == KISS_FESC {
            idx += 1;
            if idx >= trimmed.len() {
                return Err(VmnGatewayError::KissFrameError(
                    "dangling KISS FESC escape byte".to_string(),
                ));
            }
            match trimmed[idx] {
                KISS_TFEND => unescaped.push(KISS_FEND),
                KISS_TFESC => unescaped.push(KISS_FESC),
                other => {
                    return Err(VmnGatewayError::KissFrameError(format!(
                        "invalid KISS escape 0x{other:02x}"
                    )))
                }
            }
        } else {
            unescaped.push(trimmed[idx]);
        }
        idx += 1;
    }

    if unescaped.len() < 3 {
        return Err(VmnGatewayError::KissFrameError(
            "frame shorter than CRC-16".to_string(),
        ));
    }
    let split_at = unescaped.len() - 2;
    let expected_crc = u16::from_be_bytes([unescaped[split_at], unescaped[split_at + 1]]);
    let payload = &unescaped[..split_at];
    let actual_crc = crc16_ccitt(payload);
    if actual_crc != expected_crc {
        return Err(VmnGatewayError::KissFrameError(format!(
            "CRC-16 mismatch: expected 0x{expected_crc:04x}, got 0x{actual_crc:04x}"
        )));
    }
    Ok(payload.to_vec())
}

/// Structured offline SMS/RCS bridge packet emitted by `JioBharat`/keypad phones (`[*] SMS Bridge`):
/// `CIVIC2|<ward_id>|<statutory_rule_id>|<geohash_7>|<summary_utf8>`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSmsCivicReport {
    pub ward_id: String,
    pub statutory_rule_id: String,
    pub geohash_7: String,
    pub summary_utf8: String,
}

pub fn parse_structured_sms_payload(sms_body: &str) -> Result<ParsedSmsCivicReport, VmnGatewayError> {
    let parts: Vec<&str> = sms_body.trim().splitn(5, '|').collect();
    if parts.len() != 5 || parts[0] != "CIVIC2" {
        return Err(VmnGatewayError::MalformedSmsPayload(
            "expected 'CIVIC2|<ward_id>|<rule_id>|<geohash_7>|<summary>'".to_string(),
        ));
    }
    let ward_id = parts[1].trim();
    let rule_id = parts[2].trim();
    let gh = parts[3].trim().to_ascii_lowercase();
    let summary = parts[4].trim();

    if ward_id.is_empty()
        || rule_id.is_empty()
        || summary.is_empty()
        || ward_id.len() > 64
        || rule_id.len() > 64
        || !ward_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || !rule_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(VmnGatewayError::MalformedSmsPayload(
            "invalid ward_id, rule_id, or empty summary".to_string(),
        ));
    }
    if gh.len() != 7 {
        return Err(VmnGatewayError::MalformedSmsPayload(
            "geohash_7 must be 7 characters".to_string(),
        ));
    }
    validate_geohash(&gh)?;
    let mut truncated = summary.to_string();
    while truncated.len() > LoRaVmnTicketFrame::MAX_SUMMARY_BYTES {
        truncated.pop();
    }

    Ok(ParsedSmsCivicReport {
        ward_id: ward_id.to_string(),
        statutory_rule_id: rule_id.to_string(),
        geohash_7: gh,
        summary_utf8: truncated,
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct CaptiveTicketRequest {
    pub statutory_rule_id: String,
    pub geohash_7: String,
    pub summary_utf8: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CaptiveCosignRequest {
    pub issue_id: String,
    pub geohash_7: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SmsWebhookRequest {
    pub sender_hash_salt: String,
    pub sms_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleHttpResponse {
    pub status_code: u16,
    pub status_text: &'static str,
    pub content_type: &'static str,
    pub location_header: Option<String>,
    pub body: Vec<u8>,
}

/// Parses `VMN_LORA_REGION` into one of 6 LoRa Alliance RP002 regional ISM profiles.
/// Fails closed on unrecognized region strings to prevent illegal RF band transmission.
pub fn parse_lora_region(raw: &str) -> Result<LoRaRegionProfile, String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "IN865" => Ok(LoRaRegionProfile::In865),
        "EU868" => Ok(LoRaRegionProfile::Eu868),
        "US915" => Ok(LoRaRegionProfile::Us915),
        "AS923" => Ok(LoRaRegionProfile::As923),
        "AU915" => Ok(LoRaRegionProfile::Au915),
        "KR920" => Ok(LoRaRegionProfile::Kr920),
        other => Err(format!(
            "unsupported VMN_LORA_REGION '{other}' (expected IN865, EU868, US915, AS923, AU915, or KR920)"
        )),
    }
}

/// Computes `sha256=<hex(HMAC-SHA256(secret, "<ts>." || body))>` for SMS webhook authentication.
pub fn compute_sms_webhook_signature(secret: &[u8], timestamp_utc: i64, body: &[u8]) -> String {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret)
        .unwrap_or_else(|_| match <HmacSha256 as KeyInit>::new_from_slice(&[0u8; 32]) {
            Ok(m) => m,
            Err(_) => unreachable!(),
        });
    mac.update(timestamp_utc.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(tag))
}

#[derive(Debug, Clone, Serialize)]
pub struct TicketSummaryDto {
    pub id: String,
    pub area: String,
    pub role: String,
    pub summary: String,
    pub cosigns: usize,
}

/// Core Stateful Village Mesh Node (`VMN`) Gateway Runtime.
pub struct VmnGatewayRuntime {
    pub ward_id: String,
    pub portal_url: String,
    pub lora_region: LoRaRegionProfile,
    pub uart_path: Option<String>,
    gateway_sk: SigningKey,
    legal_register: LegalRegister,
    lora_scheduler: In865LoRaScheduler,
    spooled_events: BTreeMap<String, Nip01SignedEvent>,
    spooled_tickets: Vec<TicketSummaryDto>,
    backhauled_ids: BTreeSet<String>,
    spooled_cosigns: BTreeMap<String, Vec<[u8; 128]>>,
    negentropy_vec: NegentropyStorageVector,
    sms_hmac_secret: Option<Vec<u8>>,
    seen_sms_sigs: BTreeMap<String, i64>,
    write_token: Option<String>,
    write_window: (i64, u32),
    enrolled_residency: Option<(civic_crypto_frostr::voter_qr_residency::ResidencyPrivateWitness, [u8; 32])>,
    enrolled_residency_v3: Option<(
        civic_crypto_frostr::zk_unlinkable_v3::ResidentCredentialV3,
        civic_crypto_frostr::zk_unlinkable_v3::WardIssuerPublicKeyV3,
        [u8; 32],
    )>,
}

impl std::fmt::Debug for VmnGatewayRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmnGatewayRuntime")
            .field("ward_id", &self.ward_id)
            .field("portal_url", &self.portal_url)
            .field("lora_region", &self.lora_region)
            .field("uart_configured", &self.uart_path.is_some())
            .field("sms_webhook_configured", &self.sms_hmac_secret.is_some())
            .field("gateway_sk", &"<redacted>")
            .field("spooled_events_count", &self.spooled_events.len())
            .field("spooled_cosigns_count", &self.spooled_cosigns.len())
            .finish_non_exhaustive()
    }
}

impl VmnGatewayRuntime {
    pub fn new(
        ward_id: String,
        portal_url: String,
        gateway_secret_32: &[u8; 32],
    ) -> Result<Self, VmnGatewayError> {
        let gateway_sk = SigningKey::from_slice(gateway_secret_32)
            .map_err(|e| VmnGatewayError::HttpRequestError(e.to_string()))?;
        let lora_scheduler = In865LoRaScheduler::new(
            In865DutyRole::SolarVmnGateway, // 10.0% WPC IN865 gateway duty-cycle cap (360,000 ms/hr)
            In865LoRaModemConfig::default_in865_vmn(),
        )?;
        Ok(Self {
            ward_id,
            portal_url,
            lora_region: LoRaRegionProfile::In865,
            uart_path: None,
            gateway_sk,
            legal_register: bengaluru_bootstrap_register(),
            lora_scheduler,
            spooled_events: BTreeMap::new(),
            spooled_tickets: Vec::new(),
            backhauled_ids: BTreeSet::new(),
            spooled_cosigns: BTreeMap::new(),
            negentropy_vec: NegentropyStorageVector::new(),
            sms_hmac_secret: None,
            seen_sms_sigs: BTreeMap::new(),
            write_token: None,
            write_window: (0, 0),
            enrolled_residency: None,
            enrolled_residency_v3: None,
        })
    }

    pub fn enroll_gateway_residency_witness(
        &mut self,
        witness: civic_crypto_frostr::voter_qr_residency::ResidencyPrivateWitness,
        authoritative_ward_root: [u8; 32],
    ) {
        self.enrolled_residency = Some((witness, authoritative_ward_root));
    }

    /// Attaches a blind-issued `zk_residency_nullifier_v3` PS16 credential so off-grid VMN
    /// tickets verify against fail-closed production relays without dev bypasses.
    pub fn enroll_gateway_residency_v3(
        &mut self,
        cred: civic_crypto_frostr::zk_unlinkable_v3::ResidentCredentialV3,
        issuer_pk: civic_crypto_frostr::zk_unlinkable_v3::WardIssuerPublicKeyV3,
        authoritative_ward_root: [u8; 32],
    ) {
        self.enrolled_residency_v3 = Some((cred, issuer_pk, authoritative_ward_root));
    }

    pub fn set_lora_region(&mut self, region: LoRaRegionProfile) {
        self.lora_region = region;
    }

    pub fn set_uart_path(&mut self, path: Option<String>) {
        self.uart_path = path.filter(|p| !p.trim().is_empty());
    }

    pub fn set_sms_hmac_secret(&mut self, secret: Option<Vec<u8>>) {
        self.sms_hmac_secret = secret.filter(|s| !s.is_empty());
    }

    pub fn set_write_token(&mut self, token: Option<String>) {
        self.write_token = token.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }

    fn check_write_auth_and_rate(
        &mut self,
        headers: &BTreeMap<String, String>,
        now_utc: i64,
    ) -> Result<(), SimpleHttpResponse> {
        if let Some(ref expected) = self.write_token {
            let supplied = headers
                .get("x-vmn-write-token")
                .map(|s| s.trim())
                .unwrap_or("");
            let eh = Sha256::digest(expected.as_bytes());
            let sh = Sha256::digest(supplied.as_bytes());
            if !bool::from(sh.as_slice().ct_eq(eh.as_slice())) {
                return Err(Self::json_err(
                    401,
                    "Unauthorized",
                    "missing or invalid X-Vmn-Write-Token",
                ));
            }
        }
        let win = now_utc.div_euclid(60);
        if self.write_window.0 != win {
            self.write_window = (win, 1);
            return Ok(());
        }
        if self.write_window.1 >= 20 {
            return Err(Self::json_err(
                429,
                "Too Many Requests",
                "gateway write rate limit exceeded (20/min)",
            ));
        }
        self.write_window.1 += 1;
        Ok(())
    }

    pub fn pending_backhaul_events(&self) -> Vec<Nip01SignedEvent> {
        self.spooled_events
            .iter()
            .filter(|(id, _)| !self.backhauled_ids.contains(*id))
            .take(20)
            .map(|(_, ev)| ev.clone())
            .collect()
    }

    pub fn mark_event_backhauled(&mut self, event_id: &str) {
        self.backhauled_ids.insert(event_id.to_string());
    }

    #[inline]
    pub fn spooled_event_count(&self) -> usize {
        self.spooled_events.len()
    }

    #[inline]
    pub fn queued_lora_count(&self) -> usize {
        self.lora_scheduler.queued_len()
    }

    /// Ingests an inbound `<= 250 B` KISS-framed `LoRaVmnTicketFrame` received over the air from
    /// a neighboring village/ward node, verifies its BIP-340 Schnorr signature, and spools a
    /// canonical Nostr `kind: 30880` event for backhaul sync.
    pub fn ingest_inbound_kiss_lora_frame(
        &mut self,
        kiss_bytes: &[u8],
    ) -> Result<Nip01SignedEvent, VmnGatewayError> {
        let raw_lora = decode_kiss_uart_frame(kiss_bytes)?;
        let frame = LoRaVmnTicketFrame::from_bytes_verified(&raw_lora)?;
        let gh_str = core::str::from_utf8(&frame.geohash_7)
            .map_err(|e| VmnGatewayError::KissFrameError(e.to_string()))?
            .to_string();
        let rule_id = frame.rule_id_str().to_string();
        self.spool_ticket_internal(
            &self.ward_id.clone(),
            &rule_id,
            &gh_str,
            &frame.summary_utf8,
            i64::from(frame.timestamp_utc),
            false,
        )
    }

    /// Pops the next WPC `IN865` duty-cycle authorized LoRa packet and returns `(QueuedLoRaPacket, kiss_uart_bytes)`.
    pub fn pop_next_kiss_lora_tx(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<Option<(QueuedLoRaPacket, Vec<u8>)>, VmnGatewayError> {
        let Some(pkt) = self.lora_scheduler.pop_next_authorized_tx(now_unix_ms)? else {
            return Ok(None);
        };
        let kiss = encode_kiss_uart_frame(&pkt.raw_frame_bytes);
        Ok(Some((pkt, kiss)))
    }

    /// Generates a compact `NIP-77` `NEG-OPEN` reconciliation state message covering all locally
    /// spooled civic tickets whenever opportunistic 4G/Wi-Fi backhaul returns.
    pub fn build_backhaul_negentropy_open(&mut self) -> Vec<NegentropyRangeUnit> {
        self.negentropy_vec.seal();
        self.negentropy_vec.build_initial_message()
    }

    /// Routes captive-portal HTTP requests from `JioBharat`, KaiOS, Android Go, and iOS devices.
    pub fn handle_http_request(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        now_utc: i64,
    ) -> SimpleHttpResponse {
        self.handle_http_request_with_headers(method, path, body, &BTreeMap::new(), now_utc)
    }

    fn verify_sms_webhook_auth(
        &mut self,
        headers: &BTreeMap<String, String>,
        body: &[u8],
        now_utc: i64,
    ) -> Result<(), SimpleHttpResponse> {
        let Some(secret) = self.sms_hmac_secret.clone() else {
            return Err(Self::json_err(
                503,
                "Service Unavailable",
                "sms webhook disabled: SMS_WEBHOOK_HMAC_SECRET not configured",
            ));
        };
        let ts_raw = headers
            .get("x-sion-sms-timestamp")
            .map(|s| s.trim())
            .unwrap_or("");
        let sig_raw = headers
            .get("x-sion-sms-signature")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let Ok(ts) = ts_raw.parse::<i64>() else {
            return Err(Self::json_err(
                401,
                "Unauthorized",
                "missing or invalid X-Sion-Sms-Timestamp",
            ));
        };
        if now_utc.saturating_sub(ts).abs() > SMS_MAX_CLOCK_SKEW_SECS {
            return Err(Self::json_err(
                401,
                "Unauthorized",
                "X-Sion-Sms-Timestamp outside 300s replay window",
            ));
        }
        let expected = compute_sms_webhook_signature(&secret, ts, body);
        if expected.len() != sig_raw.len()
            || !bool::from(expected.as_bytes().ct_eq(sig_raw.as_bytes()))
        {
            return Err(Self::json_err(
                401,
                "Unauthorized",
                "invalid X-Sion-Sms-Signature",
            ));
        }
        self.seen_sms_sigs
            .retain(|_, seen_ts| now_utc.saturating_sub(*seen_ts).abs() <= SMS_MAX_CLOCK_SKEW_SECS);
        let replay_key = format!("{ts}:{sig_raw}");
        if self.seen_sms_sigs.contains_key(&replay_key) {
            return Err(Self::json_err(
                401,
                "Unauthorized",
                "replayed SMS webhook signature rejected",
            ));
        }
        if self.seen_sms_sigs.len() >= MAX_SMS_REPLAY_ENTRIES {
            return Err(Self::json_err(
                429,
                "Too Many Requests",
                "SMS webhook replay cache full",
            ));
        }
        self.seen_sms_sigs.insert(replay_key, ts);
        Ok(())
    }

    /// Header-aware HTTP router enforcing constant-time HMAC-SHA256 + anti-replay on `/api/v1/sms-webhook`.
    pub fn handle_http_request_with_headers(
        &mut self,
        method: &str,
        raw_path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
        now_utc: i64,
    ) -> SimpleHttpResponse {
        if body.len() > MAX_HTTP_BODY_BYTES {
            return Self::json_err(413, "Payload Too Large", "request exceeds 64 KiB cap");
        }
        let path = raw_path.split('?').next().unwrap_or(raw_path);
        match (method, path) {
            // 1. RFC 8908 Captive Portal JSON API (DHCP Option 114 target)
            ("GET", "/.well-known/captive-portal") | ("GET", "/api/captive-portal") => {
                let payload = json!({
                    "captive": true,
                    "user-portal-url": format!("{}/index.html", self.portal_url.trim_end_matches('/')),
                    "venue-info-url": format!("{}/api/v1/status", self.portal_url.trim_end_matches('/')),
                });
                SimpleHttpResponse {
                    status_code: 200,
                    status_text: "OK",
                    content_type: "application/captive+json",
                    location_header: None,
                    body: payload.to_string().into_bytes(),
                }
            }
            // 2. Classic OS Captive Probe Redirects (Android/JioBharat, Apple, Windows)
            ("GET", "/generate_204")
            | ("GET", "/gen_204")
            | ("GET", "/hotspot-detect.html")
            | ("GET", "/ncsi.txt")
            | ("GET", "/connecttest.txt") => SimpleHttpResponse {
                status_code: 302,
                status_text: "Found",
                content_type: "text/plain; charset=utf-8",
                location_header: Some(format!(
                    "{}/index.html",
                    self.portal_url.trim_end_matches('/')
                )),
                body: b"Redirecting to Civic Village Mesh Node Portal".to_vec(),
            },
            // 3. Gateway Health & Spool Telemetry
            ("GET", "/api/v1/status") | ("GET", "/health") => {
                let (min_hz, max_hz) = self.lora_region.freq_range_hz();
                let status = json!({
                    "ok": true,
                    "ward_id": self.ward_id,
                    "lora_region": format!("{:?}", self.lora_region).to_ascii_uppercase(),
                    "freq_range_hz": [min_hz, max_hz],
                    "max_eirp_dbm": self.lora_region.max_eirp_dbm(),
                    "uart_configured": self.uart_path.is_some(),
                    "sms_webhook_enabled": self.sms_hmac_secret.is_some(),
                    "spooled_nostr_events": self.spooled_events.len(),
                    "pending_backhaul_events": self.spooled_events.len().saturating_sub(self.backhauled_ids.len()),
                    "queued_in865_lora_frames": self.lora_scheduler.queued_len(),
                });
                SimpleHttpResponse {
                    status_code: 200,
                    status_text: "OK",
                    content_type: "application/json",
                    location_header: None,
                    body: status.to_string().into_bytes(),
                }
            }
            ("GET", "/api/v1/tickets") => {
                let latest: Vec<&TicketSummaryDto> =
                    self.spooled_tickets.iter().rev().take(50).collect();
                SimpleHttpResponse {
                    status_code: 200,
                    status_text: "OK",
                    content_type: "application/json",
                    location_header: None,
                    body: json!({ "tickets": latest }).to_string().into_bytes(),
                }
            }
            // 4. Feature-Phone Captive Ticket Submission (`POST /api/v1/lora-ticket`)
            ("POST", "/api/v1/lora-ticket") => {
                if let Err(resp) = self.check_write_auth_and_rate(headers, now_utc) {
                    return resp;
                }
                let parsed: Result<CaptiveTicketRequest, _> = serde_json::from_slice(body);
                let enqueue_lora = self.lora_region == LoRaRegionProfile::In865;
                match parsed {
                    Ok(req) => match self.spool_ticket_internal(
                        &self.ward_id.clone(),
                        &req.statutory_rule_id,
                        &req.geohash_7,
                        &req.summary_utf8,
                        now_utc,
                        enqueue_lora,
                    ) {
                        Ok(ev) => SimpleHttpResponse {
                            status_code: 201,
                            status_text: "Created",
                            content_type: "application/json",
                            location_header: None,
                            body: json!({
                                "status": "queued_lora_and_nostr",
                                "nostr_event_id": ev.id,
                                "queued_lora_frames": self.lora_scheduler.queued_len(),
                            })
                            .to_string()
                            .into_bytes(),
                        },
                        Err(e) => Self::json_err(400, "Bad Request", &e.to_string()),
                    },
                    Err(e) => Self::json_err(400, "Bad Request", &e.to_string()),
                }
            }
            // 5. Feature-Phone `[#]` 1-Key Co-Sign (`POST /api/v1/cosign`)
            ("POST", "/api/v1/cosign") => {
                if let Err(resp) = self.check_write_auth_and_rate(headers, now_utc) {
                    return resp;
                }
                let parsed: Result<CaptiveCosignRequest, _> = serde_json::from_slice(body);
                match parsed {
                    Ok(req) => {
                        if req.issue_id.trim().is_empty() || req.issue_id.len() > MAX_ID_LEN {
                            return Self::json_err(400, "Bad Request", "issue_id must be 1..=128 chars");
                        }
                        if !self.spooled_cosigns.contains_key(&req.issue_id)
                            && self.spooled_cosigns.len() >= MAX_STORED_EVENTS
                        {
                            return Self::json_err(429, "Too Many Requests", "co-sign issue table full");
                        }
                        if self
                            .spooled_cosigns
                            .get(&req.issue_id)
                            .is_some_and(|v| v.len() >= MAX_COSIGNS_PER_ISSUE)
                        {
                            return Self::json_err(429, "Too Many Requests", "per-issue co-sign cap reached");
                        }
                        let issue_digest: [u8; 32] = Sha256::digest(req.issue_id.as_bytes()).into();
                        // Deterministic per-(issue, geohash_7, day) nullifier prevents 1/sec spam amplification.
                        let day_bucket = now_utc.div_euclid(86_400);
                        let nul_hash: [u8; 32] = Sha256::digest(
                            format!("vmn-cosign:{}:{}:{day_bucket}", req.issue_id, req.geohash_7.trim().to_ascii_lowercase()).as_bytes(),
                        )
                        .into();
                        let mut nul_20 = [0_u8; 20];
                        nul_20.copy_from_slice(&nul_hash[..20]);
                        if self.spooled_cosigns.get(&req.issue_id).is_some_and(|list| {
                            list.iter().any(|w| w.len() >= 52 && w[32..52] == nul_20)
                        }) {
                            return Self::json_err(409, "Conflict", "duplicate co-sign for this issue and cell today");
                        }

                        match CompactCosignWire::sign_new(
                            &self.gateway_sk,
                            &issue_digest,
                            nul_20,
                            now_utc as u32,
                            &req.geohash_7,
                            1,
                        ) {
                            Ok(pkt) => {
                                let wire = pkt.to_wire_bytes();
                                let lora_res = self.lora_scheduler.enqueue_frame(
                                    format!("cosign-{}-{now_utc}", req.issue_id),
                                    LoRaTxPriority::CompactCosignBatch,
                                    wire.to_vec(),
                                );
                                let lora_queued = lora_res.is_ok();
                                let list = self
                                    .spooled_cosigns
                                    .entry(req.issue_id.clone())
                                    .or_default();
                                list.push(wire);
                                if let Some(t) =
                                    self.spooled_tickets.iter_mut().find(|t| t.id == req.issue_id)
                                {
                                    t.cosigns = t.cosigns.saturating_add(1);
                                }
                                SimpleHttpResponse {
                                    status_code: 200,
                                    status_text: "OK",
                                    content_type: "application/json",
                                    location_header: None,
                                    body: json!({
                                        "status": "cosigned_128b",
                                        "issue_id": req.issue_id,
                                        "spooled_cosigns_for_issue": list.len(),
                                        "lora_queued": lora_queued,
                                    })
                                    .to_string()
                                    .into_bytes(),
                                }
                            }
                            Err(e) => Self::json_err(400, "Bad Request", &e.to_string()),
                        }
                    }
                    Err(e) => Self::json_err(400, "Bad Request", &e.to_string()),
                }
            }
            // 6. Offline SMS / RCS Gateway Webhook (`POST /api/v1/sms-webhook` — fail-closed HMAC-SHA256)
            ("POST", "/api/v1/sms-webhook") => {
                if let Err(auth_err) = self.verify_sms_webhook_auth(headers, body, now_utc) {
                    return auth_err;
                }
                let parsed: Result<SmsWebhookRequest, _> = serde_json::from_slice(body);
                match parsed {
                    Ok(sms_req) => match parse_structured_sms_payload(&sms_req.sms_text) {
                        Ok(report) => match self.spool_ticket_internal(
                            &report.ward_id,
                            &report.statutory_rule_id,
                            &report.geohash_7,
                            &report.summary_utf8,
                            now_utc,
                            true,
                        ) {
                            Ok(ev) => SimpleHttpResponse {
                                status_code: 201,
                                status_text: "Created",
                                content_type: "application/json",
                                location_header: None,
                                body: json!({
                                    "status": "sms_bridged_to_lora_and_nostr",
                                    "nostr_event_id": ev.id,
                                })
                                .to_string()
                                .into_bytes(),
                            },
                            Err(e) => Self::json_err(400, "Bad Request", &e.to_string()),
                        },
                        Err(e) => Self::json_err(400, "Bad Request", &e.to_string()),
                    },
                    Err(e) => Self::json_err(400, "Bad Request", &e.to_string()),
                }
            }
            _ => Self::json_err(404, "Not Found", "route not found"),
        }
    }

    fn spool_ticket_internal(
        &mut self,
        ward_id: &str,
        rule_id: &str,
        geohash_7: &str,
        summary_utf8: &str,
        now_utc: i64,
        enqueue_lora_tx: bool,
    ) -> Result<Nip01SignedEvent, VmnGatewayError> {
        let mut trimmed_sum = summary_utf8.to_string();
        while trimmed_sum.len() > LoRaVmnTicketFrame::MAX_SUMMARY_BYTES {
            trimmed_sum.pop();
        }
        let sum_hash: [u8; 32] = Sha256::digest(trimmed_sum.as_bytes()).into();

        if enqueue_lora_tx {
            let lora_frame = LoRaVmnTicketFrame::sign_new(
                &self.gateway_sk,
                now_utc as u32,
                geohash_7,
                rule_id,
                sum_hash,
                [0_u8; 8],
                [0x5A; 24],
                trimmed_sum.clone(),
            )?;
            let raw_bytes = lora_frame.to_bytes()?;
            let _ = self.lora_scheduler.enqueue_frame(
                format!("lora-{geohash_7}-{now_utc}"),
                LoRaTxPriority::StandardCivicTicket,
                raw_bytes,
            )?;
        }

        let jurisdictions: Vec<DepartmentJurisdictionState> = self
            .legal_register
            .find_rule(rule_id)
            .map(|r| {
                r.responsible_entities
                    .iter()
                    .map(|code| DepartmentJurisdictionState {
                        entity_code: code.clone(),
                        active_liability: true,
                        untag_proof: None,
                    })
                    .collect()
            })
            .unwrap_or_else(|| {
                vec![DepartmentJurisdictionState {
                    entity_code: "MUNICIPAL_WARD_ENGINEER".to_string(),
                    active_liability: true,
                    untag_proof: None,
                }]
            });

        let title = format!("[VMN/Off-Grid] {trimmed_sum}");
        let summary_copy = trimmed_sum.clone();
        let issue_id = format!("vmn-{ward_id}-{geohash_7}-{}", &hex::encode(sum_hash)[..8]);
        let record = GroundIssueRecord {
            issue_id: issue_id.clone(),
            ward_id: ward_id.to_string(),
            geohash_7: geohash_7.to_string(),
            statutory_rule_id: rule_id.to_string(),
            title,
            summary: trimmed_sum,
            stage: IssueStage::Reported,
            created_at_utc: now_utc,
            sla_locked_at_utc: None,
            sla_deadline_utc: None,
            official_silent_on_breach: false,
            primary_media_sha256_hex: hex::encode(sum_hash),
            primary_media_dhash_hex: "0000000000000000".to_string(),
            ots_event_id_hex: None,
            reporter_zk_proof: if let Some((ref cred, ref issuer_pk, auth_root)) =
                self.enrolled_residency_v3
            {
                let nul_arr = cred
                    .compute_scope_nullifier(ward_id, &issue_id)
                    .map_err(|e| VmnGatewayError::HttpRequestError(e.to_string()))?;
                let v3 = civic_crypto_frostr::zk_unlinkable_v3::ResidencyUnlinkableV3Proof::prove(
                    cred,
                    issuer_pk,
                    ward_id,
                    &issue_id,
                    &auth_root,
                    &nul_arr,
                )
                .map_err(|e| VmnGatewayError::HttpRequestError(e.to_string()))?;
                ZkResidencyProofRef {
                    circuit_id: civic_crypto_frostr::zk_unlinkable_v3::CIRCUIT_ID_V3.to_string(),
                    ward_merkle_root_hex: hex::encode(auth_root),
                    issue_nullifier_hex: hex::encode(nul_arr),
                    ultraplonk_proof_hex: hex::encode(v3.to_bytes()),
                }
            } else {
                let sk_bytes = self.gateway_sk.to_bytes();
                let (secret_seed, blind_seed, leaf_idx, siblings, root_arr, circuit_id) =
                    if let Some((ref witness, auth_root)) = self.enrolled_residency {
                        let mut b = Vec::with_capacity(ward_id.len() + 1 + 32);
                        b.extend_from_slice(ward_id.as_bytes());
                        b.push(b'|');
                        b.extend_from_slice(&witness.citizen_trapdoor);
                        (
                            witness.citizen_trapdoor.to_vec(),
                            b,
                            witness.merkle_proof.leaf_index,
                            witness.merkle_proof.siblings,
                            auth_root,
                            civic_crypto_frostr::zk_unlinkable_v3::CIRCUIT_ID_V2,
                        )
                    } else {
                        // Domain-separated key derivation: never pass raw gateway_sk or public geohash_7.
                        let mut th = Sha256::new();
                        th.update(b"SION-VMN-RESIDENCY-TRAPDOOR-V1|");
                        th.update(sk_bytes.as_slice());
                        let trapdoor: [u8; 32] = th.finalize().into();
                        let mut bh = Sha256::new();
                        bh.update(b"SION-VMN-RESIDENCY-BLIND-V1|");
                        bh.update(ward_id.as_bytes());
                        bh.update(b"|");
                        bh.update(trapdoor);
                        let blind: [u8; 32] = bh.finalize().into();
                        let c_sec1 = civic_crypto_frostr::zk_sigma_proofs::residency_commitment_sec1(
                            trapdoor.as_slice(),
                            blind.as_slice(),
                        )
                        .map_err(|e| VmnGatewayError::HttpRequestError(e.to_string()))?;
                        let mut tree =
                            civic_crypto_frostr::voter_qr_residency::WardResidencyMerkleTree::new(
                                ward_id,
                            );
                        let idx = tree
                            .append_leaf(
                                civic_crypto_frostr::zk_sigma_proofs::residency_merkle_leaf_from_c(
                                    ward_id, &c_sec1,
                                ),
                            )
                            .map_err(|e| VmnGatewayError::HttpRequestError(e.to_string()))?;
                        let mp = tree
                            .prove(idx)
                            .map_err(|e| VmnGatewayError::HttpRequestError(e.to_string()))?;
                        (
                            trapdoor.to_vec(),
                            blind.to_vec(),
                            mp.leaf_index,
                            mp.siblings,
                            tree.root(),
                            "vmn_physical_presence_v2_dev",
                        )
                    };
                let nul_arr = civic_crypto_frostr::zk_sigma_proofs::compute_dleq_nullifier(
                    secret_seed.as_slice(),
                    ward_id,
                    &issue_id,
                )
                .map_err(|e| VmnGatewayError::HttpRequestError(e.to_string()))?;
                let dleq_hex = civic_crypto_frostr::zk_sigma_proofs::ResidencyMerkleDleqProof::prove(
                    secret_seed.as_slice(),
                    blind_seed.as_slice(),
                    ward_id,
                    &issue_id,
                    &root_arr,
                    &nul_arr,
                    leaf_idx,
                    siblings,
                )
                .map(|p| hex::encode(p.to_bytes()))
                .map_err(|e| VmnGatewayError::HttpRequestError(e.to_string()))?;
                ZkResidencyProofRef {
                    circuit_id: circuit_id.to_string(),
                    ward_merkle_root_hex: hex::encode(root_arr),
                    issue_nullifier_hex: hex::encode(nul_arr),
                    ultraplonk_proof_hex: dleq_hex,
                }
            },
            proximity_witnesses: Vec::new(),
            jurisdictions,
            current_bottleneck: None,
            attached_precedent_ids: Vec::new(),
            official_resolution_media_sha256_hex: None,
            official_resolution_claim: None,
            verification_votes: Vec::new(),
            cosign_count: 1,
            cosign_merkle_root_hex: "00".repeat(32),
            zap_goal_event_id_hex: None,
        };

        let tags = record.to_nostr_tags()?;
        let content = serde_json::to_string(&record)
            .map_err(|e| VmnGatewayError::HttpRequestError(e.to_string()))?;
        let signed = sign_ephemeral_nip01_event(
            &self.gateway_sk,
            now_utc,
            CivicEventKind::GroundIssueLifecycle.as_u16(),
            tags,
            content,
        )
        .map_err(|e| VmnGatewayError::HttpRequestError(e.to_string()))?;

        if let Ok(id_vec) = hex::decode(&signed.id) {
            if id_vec.len() == 32 {
                let mut id_32 = [0_u8; 32];
                id_32.copy_from_slice(&id_vec);
                self.negentropy_vec.insert(NegentropyRecord {
                    timestamp_utc: now_utc.max(1) as u64,
                    event_id: id_32,
                    is_critical_accountability_event: true,
                });
            }
        }
        if self.spooled_events.len() >= MAX_STORED_EVENTS {
            if let Some(oldest_key) = self.spooled_events.keys().next().cloned() {
                self.spooled_events.remove(&oldest_key);
                self.backhauled_ids.remove(&oldest_key);
            }
        }
        self.spooled_events.insert(signed.id.clone(), signed.clone());
        if self.spooled_tickets.len() >= MAX_STORED_EVENTS {
            self.spooled_tickets.remove(0);
        }
        self.spooled_tickets.push(TicketSummaryDto {
            id: issue_id,
            area: ward_id.to_string(),
            role: "Resident".to_string(),
            summary: summary_copy,
            cosigns: 1,
        });
        Ok(signed)
    }

    fn json_err(status_code: u16, status_text: &'static str, msg: &str) -> SimpleHttpResponse {
        SimpleHttpResponse {
            status_code,
            status_text,
            content_type: "application/json",
            location_header: None,
            body: json!({ "error": msg }).to_string().into_bytes(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use civic_crypto_frostr::zk_unlinkable_v3::{
        verify_residency_proof_for_circuit_hex, BlindIssuanceStateV3, WardIssuerKeypairV3,
        CIRCUIT_ID_V3,
    };

    #[test]
    fn enrolled_v3_gateway_spools_valid_unlinkable_v3_kind_30880() {
        let ward_id = "IN-KA-BLR-W148";
        let mut gw = VmnGatewayRuntime::new(
            ward_id.to_string(),
            "http://192.168.4.1".to_string(),
            &[0x42; 32],
        )
        .expect("gw");
        let issuer = WardIssuerKeypairV3::from_seed(b"vmn-test-issuer").expect("issuer");
        let root = issuer.ward_root_hash(ward_id);
        let params = issuer.blind_issuance_params().expect("params");
        let (st, req) = BlindIssuanceStateV3::begin(ward_id, b"vmn-gw-seed", &params).expect("begin");
        let sig = issuer.issue_blind_credential(ward_id, &req).expect("issue");
        let cred = st.unblind_and_verify(&sig).expect("unblind");
        gw.enroll_gateway_residency_v3(cred, issuer.public_key().clone(), root);

        let body = br#"{"statutory_rule_id":"INFRA_SEWAGE_001","geohash_7":"tdr1v9q","summary_utf8":"Blind v3 test"}"#;
        let resp = gw.handle_http_request("POST", "/api/v1/lora-ticket", body, 1_766_100_000);
        assert_eq!(resp.status_code, 201);
        let pending = gw.pending_backhaul_events();
        assert_eq!(pending.len(), 1);
        let rec: GroundIssueRecord = serde_json::from_str(&pending[0].content).expect("record");
        assert_eq!(rec.reporter_zk_proof.circuit_id, CIRCUIT_ID_V3);
        let nul_vec = hex::decode(&rec.reporter_zk_proof.issue_nullifier_hex).expect("nul");
        let nul_arr: [u8; 32] = nul_vec.as_slice().try_into().expect("32B");
        assert!(verify_residency_proof_for_circuit_hex(
            &rec.reporter_zk_proof.circuit_id,
            false,
            &rec.reporter_zk_proof.ultraplonk_proof_hex,
            ward_id,
            &rec.issue_id,
            &root,
            &nul_arr,
        )
        .is_ok());
    }

    #[test]
    fn enrolled_v2_gateway_emits_canonical_circuit_id_v2() {
        use civic_crypto_frostr::voter_qr_residency::{ResidencyPrivateWitness, WardResidencyMerkleTree};
        use civic_crypto_frostr::zk_sigma_proofs::{residency_commitment_sec1, residency_merkle_leaf_from_c};
        use civic_crypto_frostr::zk_unlinkable_v3::CIRCUIT_ID_V2;

        let ward_id = "IN-KA-BLR-W148";
        let mut gw = VmnGatewayRuntime::new(
            ward_id.to_string(),
            "http://192.168.4.1".to_string(),
            &[0x43; 32],
        )
        .expect("gw");
        let trapdoor = [0x77_u8; 32];
        let mut blind = Vec::with_capacity(ward_id.len() + 1 + 32);
        blind.extend_from_slice(ward_id.as_bytes());
        blind.push(b'|');
        blind.extend_from_slice(&trapdoor);
        let c_sec1 = residency_commitment_sec1(&trapdoor, &blind).expect("c");
        let mut tree = WardResidencyMerkleTree::new(ward_id);
        let idx = tree
            .append_leaf(residency_merkle_leaf_from_c(ward_id, &c_sec1))
            .expect("append");
        let root = tree.root();
        let mp = tree.prove(idx).expect("mp");
        gw.enroll_gateway_residency_witness(
            ResidencyPrivateWitness {
                citizen_trapdoor: trapdoor,
                merkle_proof: mp,
            },
            root,
        );
        let body = br#"{"statutory_rule_id":"INFRA_SEWAGE_001","geohash_7":"tdr1v9q","summary_utf8":"Enrolled v2 test"}"#;
        let resp = gw.handle_http_request("POST", "/api/v1/lora-ticket", body, 1_766_100_000);
        assert_eq!(resp.status_code, 201);
        let rec: GroundIssueRecord =
            serde_json::from_str(&gw.pending_backhaul_events()[0].content).expect("record");
        assert_eq!(rec.reporter_zk_proof.circuit_id, CIRCUIT_ID_V2);
        let nul_arr: [u8; 32] = hex::decode(&rec.reporter_zk_proof.issue_nullifier_hex)
            .expect("nul")
            .as_slice()
            .try_into()
            .expect("32B");
        assert!(verify_residency_proof_for_circuit_hex(
            &rec.reporter_zk_proof.circuit_id,
            false,
            &rec.reporter_zk_proof.ultraplonk_proof_hex,
            ward_id,
            &rec.issue_id,
            &root,
            &nul_arr,
        )
        .is_ok());
    }
}
