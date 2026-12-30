//! 3-Tier Offline Local Mesh Ladder (`Rank #7 / #99`, zero Google Play Services dep).
//!
//! # Strike-0 Design
//! ## Admission map
//! 1. Untrusted peer-announced device capabilities and Android SDK/permission flags.
//! 2. Untrusted photo/video/text payloads chunked over Wi-Fi Aware / Wi-Fi Direct / BLE / LoRa.
//! 3. Untrusted inbound encrypted mesh chunks (transfer-ID bound, ordered, length-capped, anti-replay).
//! 4. OEM P2P Group-Owner kill events (Xiaomi/Vivo/Oppo aggressive background task killers).
//!
//! ## Invariant
//! Every offline transfer selects the highest *permitted* hardware tier (`Wi-Fi Aware NAN` ->
//! `Wi-Fi Direct P2P + BLE discovery` -> `BLE/LoRa micro`), never silently truncates oversized
//! payloads, never bypasses Android runtime permissions (`NEARBY_WIFI_DEVICES` API 33+ or
//! `ACCESS_FINE_LOCATION` API <= 32), binds all chunks of one transfer to a single `transfer_id`,
//! checks wire frame length BEFORE decryption, and encrypts every chunk via Schnorr-bound
//! `BleNoiseSession`.
//!
//! ## Enforced by construction
//! `select_offline_mesh_tier` requires explicit `DeviceMeshCapabilities` and `OemMeshWatchdog`,
//! returning `Err` when permissions are missing or payload exceeds tier MTU.
//! `open_and_reassemble_mesh_payload` enforces pre-decrypt wire frame cap, uniform `transfer_id`,
//! exact sequential chunk index/count, `max_total_bytes`, and AEAD authentication.

use crate::ble_noise_mesh::BleNoiseSession;
use crate::errors::RouterTransportError;
use serde::{Deserialize, Serialize};

/// Tier 1 Wi-Fi Aware (NAN) max payload (2 MiB).
pub const TIER1_WIFI_AWARE_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Tier 2 Wi-Fi Direct (P2P) + BLE discovery max payload (4 MiB, Android 4.0+ budget phones).
pub const TIER2_WIFI_DIRECT_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Tier 3 BLE / LoRa micro-alert max payload (200 B).
pub const TIER3_BLE_LORA_MAX_BYTES: usize = 200;
/// Maximum plaintext bytes per encrypted frame on Tier 1 / Tier 2 (64 KiB).
pub const WIFI_CHUNK_PLAINTEXT_BYTES: usize = 64 * 1024;
/// Maximum plaintext bytes per encrypted frame on Tier 3 (160 B).
pub const MICRO_CHUNK_PLAINTEXT_BYTES: usize = 160;
/// Number of consecutive OEM group-owner kills before tripping fallback to Tier 3.
pub const OEM_WATCHDOG_TRIP_THRESHOLD: u8 = 5;
/// Maximum exponential backoff ceiling (seconds) after OEM Wi-Fi Direct kills.
pub const OEM_WATCHDOG_MAX_BACKOFF_SECS: u32 = 60;

const CHUNK_HEADER_LEN: usize = 16; // [transfer_id: u64 BE][seq: u32 BE][total_chunks: u32 BE]
const AEAD_OVERHEAD_BYTES: usize = 8 + 16; // 8-byte monotonic counter + 16-byte Poly1305 tag

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfflineMeshTier {
    /// Modern phones supporting Wi-Fi Aware (NAN) direct discovery & data paths.
    Tier1WifiAwareNan,
    /// Universal Android 4.0+ fallback: Wi-Fi Direct (P2P) with BLE discovery (zero Play dep).
    Tier2WifiDirectP2pBle,
    /// Ultra-resilient text/alert fallback over BLE GATT / WPC IN865 LoRa.
    Tier3BleLoraMicro,
}

impl OfflineMeshTier {
    pub const fn max_payload_bytes(self) -> usize {
        match self {
            Self::Tier1WifiAwareNan => TIER1_WIFI_AWARE_MAX_BYTES,
            Self::Tier2WifiDirectP2pBle => TIER2_WIFI_DIRECT_MAX_BYTES,
            Self::Tier3BleLoraMicro => TIER3_BLE_LORA_MAX_BYTES,
        }
    }

    pub const fn chunk_plaintext_bytes(self) -> usize {
        match self {
            Self::Tier1WifiAwareNan | Self::Tier2WifiDirectP2pBle => WIFI_CHUNK_PLAINTEXT_BYTES,
            Self::Tier3BleLoraMicro => MICRO_CHUNK_PLAINTEXT_BYTES,
        }
    }

    pub const fn max_wire_frame_bytes(self) -> usize {
        AEAD_OVERHEAD_BYTES + CHUNK_HEADER_LEN + self.chunk_plaintext_bytes()
    }

    /// Nominal effective throughput (bytes/sec) used for ETA & speedup estimation.
    pub const fn nominal_bytes_per_sec(self) -> u64 {
        match self {
            Self::Tier1WifiAwareNan => 2_500_000,    // ~20 Mbps
            Self::Tier2WifiDirectP2pBle => 1_875_000, // ~15 Mbps
            Self::Tier3BleLoraMicro => 500,          // ~4 kbps BLE/LoRa micro effective
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMeshCapabilities {
    pub wifi_aware_supported: bool,
    pub wifi_direct_supported: bool,
    pub ble_supported: bool,
    pub lora_attached: bool,
    pub android_api_level: u32,
    pub has_nearby_wifi_permission: bool,
    pub has_legacy_location_permission: bool,
}

impl DeviceMeshCapabilities {
    pub const fn has_wifi_discovery_permission(self) -> bool {
        if self.android_api_level >= 33 {
            self.has_nearby_wifi_permission
        } else {
            self.has_legacy_location_permission
        }
    }
}

/// Bounded exponential backoff watchdog handling aggressive OEM Wi-Fi Direct group-owner kills.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OemMeshWatchdog {
    pub consecutive_go_kills: u8,
}

impl OemMeshWatchdog {
    pub fn record_go_kill(&mut self) {
        self.consecutive_go_kills = self.consecutive_go_kills.saturating_add(1);
    }

    pub fn record_healthy_transfer(&mut self) {
        self.consecutive_go_kills = 0;
    }

    pub const fn is_wifi_direct_tripped(&self) -> bool {
        self.consecutive_go_kills >= OEM_WATCHDOG_TRIP_THRESHOLD
    }

    /// Exponential backoff: 0s (healthy), 2s, 4s, 8s, 16s, 32s, 60s (capped).
    pub const fn backoff_secs(&self) -> u32 {
        if self.consecutive_go_kills == 0 {
            return 0;
        }
        let shift = if self.consecutive_go_kills >= 6 {
            6
        } else {
            self.consecutive_go_kills
        };
        let raw = 1_u32 << shift;
        if raw > OEM_WATCHDOG_MAX_BACKOFF_SECS {
            OEM_WATCHDOG_MAX_BACKOFF_SECS
        } else {
            raw
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshTransferPlan {
    pub selected_tier: OfflineMeshTier,
    pub fallback_ladder: Vec<OfflineMeshTier>,
    pub chunk_size_bytes: usize,
    pub expected_chunks: usize,
    pub estimated_transfer_ms: u64,
    pub retry_backoff_secs: u32,
    pub reason: &'static str,
}

/// Selects the highest safe, permission-authorized offline mesh tier for `payload_bytes`.
pub fn select_offline_mesh_tier(
    caps: DeviceMeshCapabilities,
    payload_bytes: usize,
    watchdog: &OemMeshWatchdog,
) -> Result<MeshTransferPlan, RouterTransportError> {
    if payload_bytes == 0 {
        return Err(RouterTransportError::InvalidConfig(
            "offline mesh payload must be non-empty".to_string(),
        ));
    }

    let wifi_perm_ok = caps.has_wifi_discovery_permission();
    let wifi_aware_ok = caps.wifi_aware_supported && wifi_perm_ok;
    let micro_ok = caps.ble_supported || caps.lora_attached;

    let mut ladder = Vec::with_capacity(3);
    if wifi_aware_ok {
        ladder.push(OfflineMeshTier::Tier1WifiAwareNan);
    }
    if caps.wifi_direct_supported && wifi_perm_ok && !watchdog.is_wifi_direct_tripped() {
        ladder.push(OfflineMeshTier::Tier2WifiDirectP2pBle);
    }
    if micro_ok {
        ladder.push(OfflineMeshTier::Tier3BleLoraMicro);
    }

    if ladder.is_empty() {
        return Err(RouterTransportError::InvalidConfig(
            "no permitted offline mesh radio available (check NEARBY_WIFI_DEVICES/Location permission)".to_string(),
        ));
    }

    // Only force micro-alerts onto Tier 3 when NO healthy Wi-Fi tier (incl. Wi-Fi Aware) is available.
    let no_healthy_wifi = !wifi_perm_ok || (!wifi_aware_ok && watchdog.is_wifi_direct_tripped());
    let (selected, reason) = if payload_bytes <= TIER3_BLE_LORA_MAX_BYTES && no_healthy_wifi && micro_ok {
        (
            OfflineMeshTier::Tier3BleLoraMicro,
            "micro-alert routed to BLE/LoRa while Wi-Fi tiers unavailable or backed off",
        )
    } else if let Some(&tier) = ladder.iter().find(|t| payload_bytes <= t.max_payload_bytes()) {
        let r = match tier {
            OfflineMeshTier::Tier1WifiAwareNan => "Wi-Fi Aware NAN active (highest blackout speed)",
            OfflineMeshTier::Tier2WifiDirectP2pBle => {
                "Wi-Fi Direct P2P + BLE discovery active (universal Android 4.0+ fallback)"
            }
            OfflineMeshTier::Tier3BleLoraMicro => "BLE/LoRa micro-alert tier active",
        };
        (tier, r)
    } else {
        return Err(RouterTransportError::InvalidConfig(format!(
            "payload {payload_bytes} B exceeds maximum permitted offline mesh tier MTU"
        )));
    };

    let chunk_size = selected.chunk_plaintext_bytes();
    let expected_chunks = payload_bytes.div_ceil(chunk_size);
    let bps = selected.nominal_bytes_per_sec();
    let est_ms = ((payload_bytes as u64).saturating_mul(1_000)).div_ceil(bps);

    Ok(MeshTransferPlan {
        selected_tier: selected,
        fallback_ladder: ladder,
        chunk_size_bytes: chunk_size,
        expected_chunks,
        estimated_transfer_ms: est_ms,
        retry_backoff_secs: watchdog.backoff_secs(),
        reason,
    })
}

/// Chunks `payload` bound to `transfer_id` and seals every chunk with `BleNoiseSession`.
pub fn chunk_and_seal_mesh_payload(
    session: &mut BleNoiseSession,
    tier: OfflineMeshTier,
    transfer_id: u64,
    payload: &[u8],
) -> Result<Vec<Vec<u8>>, RouterTransportError> {
    if payload.is_empty() || payload.len() > tier.max_payload_bytes() {
        return Err(RouterTransportError::InvalidConfig(format!(
            "payload length {} outside 1..={} for {:?}",
            payload.len(),
            tier.max_payload_bytes(),
            tier
        )));
    }
    let chunk_cap = tier.chunk_plaintext_bytes();
    let total_chunks = payload.len().div_ceil(chunk_cap);
    let total_u32 = u32::try_from(total_chunks)
        .map_err(|_| RouterTransportError::InvalidConfig("too many mesh chunks".to_string()))?;

    let mut frames = Vec::with_capacity(total_chunks);
    for (idx, slice) in payload.chunks(chunk_cap).enumerate() {
        let seq_u32 = u32::try_from(idx)
            .map_err(|_| RouterTransportError::InvalidConfig("chunk index overflow".to_string()))?;
        let mut plain = Vec::with_capacity(CHUNK_HEADER_LEN + slice.len());
        plain.extend_from_slice(&transfer_id.to_be_bytes());
        plain.extend_from_slice(&seq_u32.to_be_bytes());
        plain.extend_from_slice(&total_u32.to_be_bytes());
        plain.extend_from_slice(slice);
        frames.push(session.encrypt_frame(&plain)?);
    }
    Ok(frames)
}

/// Decrypts and strictly reassembles ordered chunks from `BleNoiseSession`, checking wire frame
/// bounds BEFORE decryption and rejecting replays, reordering, cross-message splicing, and caps.
pub fn open_and_reassemble_mesh_payload(
    session: &mut BleNoiseSession,
    tier: OfflineMeshTier,
    wire_frames: &[Vec<u8>],
) -> Result<(u64, Vec<u8>), RouterTransportError> {
    let max_bytes = tier.max_payload_bytes();
    let max_chunks = max_bytes.div_ceil(tier.chunk_plaintext_bytes());
    if wire_frames.is_empty() || wire_frames.len() > max_chunks {
        return Err(RouterTransportError::InvalidConfig(format!(
            "frame count {} outside 1..={max_chunks}",
            wire_frames.len()
        )));
    }
    let max_frame_len = tier.max_wire_frame_bytes();
    let expected_total = u32::try_from(wire_frames.len())
        .map_err(|_| RouterTransportError::InvalidConfig("frame count overflow".to_string()))?;
    let mut locked_transfer_id: Option<u64> = None;
    let mut out = Vec::new();
    for (expected_seq, frame) in wire_frames.iter().enumerate() {
        // Bound wire length BEFORE invoking AEAD decrypt.
        if frame.len() > max_frame_len || frame.len() <= AEAD_OVERHEAD_BYTES + CHUNK_HEADER_LEN {
            return Err(RouterTransportError::InvalidConfig(
                "wire mesh frame outside allowed size bounds".to_string(),
            ));
        }
        let plain = session.decrypt_frame(frame)?;
        if plain.len() <= CHUNK_HEADER_LEN {
            return Err(RouterTransportError::BleSessionCryptoError);
        }
        let tid = u64::from_be_bytes([
            plain[0], plain[1], plain[2], plain[3], plain[4], plain[5], plain[6], plain[7],
        ]);
        let seq = u32::from_be_bytes([plain[8], plain[9], plain[10], plain[11]]);
        let total = u32::from_be_bytes([plain[12], plain[13], plain[14], plain[15]]);
        if let Some(expected_tid) = locked_transfer_id {
            if tid != expected_tid {
                return Err(RouterTransportError::InvalidConfig(
                    "cross-message mesh chunk splice rejected".to_string(),
                ));
            }
        } else {
            locked_transfer_id = Some(tid);
        }
        if seq != expected_seq as u32 || total != expected_total {
            return Err(RouterTransportError::InvalidConfig(
                "mesh chunk sequence or total mismatch".to_string(),
            ));
        }
        let body = &plain[CHUNK_HEADER_LEN..];
        if body.len() > tier.chunk_plaintext_bytes()
            || out.len().saturating_add(body.len()) > max_bytes
        {
            return Err(RouterTransportError::InvalidConfig(
                "reassembled mesh payload exceeds tier MTU cap".to_string(),
            ));
        }
        out.extend_from_slice(body);
    }
    Ok((locked_transfer_id.unwrap_or(0), out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble_noise_mesh::{establish_bitchat_ble_session, BitChatHandshakeAnnouncement};
    use k256::schnorr::SigningKey;
    use k256::SecretKey;
    use std::time::Instant;

    fn make_session_pair() -> (BleNoiseSession, BleNoiseSession) {
        let sk_a = SigningKey::from_slice(&[0x11_u8; 32]).expect("sk_a");
        let sk_b = SigningKey::from_slice(&[0x22_u8; 32]).expect("sk_b");
        let eph_a = SecretKey::from_slice(&[0x33_u8; 32]).expect("eph_a");
        let eph_b = SecretKey::from_slice(&[0x44_u8; 32]).expect("eph_b");
        let now = 1_766_200_000_i64;
        let ann_a =
            BitChatHandshakeAnnouncement::sign_new(&sk_a, &eph_a, "tdr1v9q".to_string(), now)
                .expect("ann_a");
        let ann_b =
            BitChatHandshakeAnnouncement::sign_new(&sk_b, &eph_b, "tdr1v9q".to_string(), now)
                .expect("ann_b");
        let s_a = establish_bitchat_ble_session(&eph_a, &ann_a, &ann_b, -55, now).expect("s_a");
        let s_b = establish_bitchat_ble_session(&eph_b, &ann_b, &ann_a, -55, now).expect("s_b");
        (s_a, s_b)
    }

    #[test]
    fn offline_mesh_ladder_permissions_budget_fallback_and_watchdog() {
        let mut wd = OemMeshWatchdog::default();
        let flagship = DeviceMeshCapabilities {
            wifi_aware_supported: true,
            wifi_direct_supported: true,
            ble_supported: true,
            lora_attached: false,
            android_api_level: 34,
            has_nearby_wifi_permission: true,
            has_legacy_location_permission: false,
        };
        let p1 = select_offline_mesh_tier(flagship, 1024 * 1024, &wd).expect("p1");
        assert_eq!(p1.selected_tier, OfflineMeshTier::Tier1WifiAwareNan);

        let budget = DeviceMeshCapabilities {
            wifi_aware_supported: false,
            ..flagship
        };
        let p2 = select_offline_mesh_tier(budget, 1024 * 1024, &wd).expect("p2");
        assert_eq!(p2.selected_tier, OfflineMeshTier::Tier2WifiDirectP2pBle);

        let ratio = OfflineMeshTier::Tier2WifiDirectP2pBle.nominal_bytes_per_sec()
            / OfflineMeshTier::Tier3BleLoraMicro.nominal_bytes_per_sec();
        assert!(ratio >= 50);

        // Missing NEARBY_WIFI_DEVICES on API 33+ blocks Wi-Fi tiers
        let no_perm = DeviceMeshCapabilities {
            has_nearby_wifi_permission: false,
            ..budget
        };
        assert!(select_offline_mesh_tier(no_perm, 1024 * 1024, &wd).is_err());
        assert_eq!(
            select_offline_mesh_tier(no_perm, 120, &wd).expect("micro").selected_tier,
            OfflineMeshTier::Tier3BleLoraMicro
        );

        // API <= 32 requires legacy location permission
        let api30_no_loc = DeviceMeshCapabilities {
            android_api_level: 30,
            has_nearby_wifi_permission: true,
            has_legacy_location_permission: false,
            ..budget
        };
        assert!(select_offline_mesh_tier(api30_no_loc, 1024 * 1024, &wd).is_err());
        let api30_ok = DeviceMeshCapabilities {
            has_legacy_location_permission: true,
            ..api30_no_loc
        };
        assert_eq!(
            select_offline_mesh_tier(api30_ok, 1024 * 1024, &wd).expect("api30 ok").selected_tier,
            OfflineMeshTier::Tier2WifiDirectP2pBle
        );

        // Payload > max tier MTU fails closed
        assert!(select_offline_mesh_tier(budget, TIER2_WIFI_DIRECT_MAX_BYTES + 1, &wd).is_err());

        // OEM watchdog backoff: 2, 4, 8, 16, 32, 60 (capped)
        for expected in [2, 4, 8, 16, 32, 60, 60] {
            wd.record_go_kill();
            assert_eq!(wd.backoff_secs(), expected);
        }
        assert!(wd.is_wifi_direct_tripped());
        // Healthy Tier 1 Wi-Fi Aware MUST NOT be downgraded when only Wi-Fi Direct tripped
        assert_eq!(
            select_offline_mesh_tier(flagship, 120, &wd).expect("nan stays").selected_tier,
            OfflineMeshTier::Tier1WifiAwareNan
        );
        // Budget phone without NAN downgrades to Tier 3
        assert!(select_offline_mesh_tier(budget, 1024 * 1024, &wd).is_err());
        assert_eq!(
            select_offline_mesh_tier(budget, 120, &wd).expect("fallback").selected_tier,
            OfflineMeshTier::Tier3BleLoraMicro
        );
        wd.record_healthy_transfer();
        assert_eq!(wd.backoff_secs(), 0);
    }

    #[test]
    fn offline_mesh_chunks_encrypt_reassemble_and_reject_splice_oversize_replay_reorder() {
        let (mut tx, mut rx) = make_session_pair();
        let photo: Vec<u8> = (0_usize..(1024 * 1024))
            .map(|i| (i.wrapping_mul(19) & 0xff) as u8)
            .collect();
        let t0 = Instant::now();
        let frames =
            chunk_and_seal_mesh_payload(&mut tx, OfflineMeshTier::Tier2WifiDirectP2pBle, 101, &photo)
                .expect("seal");
        assert_eq!(frames.len(), 16);
        let (tid, recovered) =
            open_and_reassemble_mesh_payload(&mut rx, OfflineMeshTier::Tier2WifiDirectP2pBle, &frames)
                .expect("open");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(tid, 101);
        assert_eq!(recovered, photo);
        println!("BENCH_OFFLINE_MESH_1MIB_CHUNKS: frames={} elapsed={ms:.2}ms", frames.len());

        // Replay fails closed
        assert!(open_and_reassemble_mesh_payload(
            &mut rx,
            OfflineMeshTier::Tier2WifiDirectP2pBle,
            &frames
        )
        .is_err());

        // Oversized wire frame rejected BEFORE decrypt
        let huge_frame = vec![0xaa_u8; OfflineMeshTier::Tier3BleLoraMicro.max_wire_frame_bytes() + 1];
        assert!(open_and_reassemble_mesh_payload(
            &mut rx,
            OfflineMeshTier::Tier3BleLoraMicro,
            &[huge_frame]
        )
        .is_err());

        // Oversized Tier 3 payload rejected at seal
        assert!(chunk_and_seal_mesh_payload(
            &mut tx,
            OfflineMeshTier::Tier3BleLoraMicro,
            202,
            &[0xaa_u8; TIER3_BLE_LORA_MAX_BYTES + 1]
        )
        .is_err());

        // Cross-message splicing A[0] + B[1] MUST fail closed!
        let (mut tx_s, mut rx_s) = make_session_pair();
        let msg_a = chunk_and_seal_mesh_payload(
            &mut tx_s,
            OfflineMeshTier::Tier2WifiDirectP2pBle,
            1001,
            &vec![0x11_u8; WIFI_CHUNK_PLAINTEXT_BYTES + 8],
        )
        .expect("msg_a");
        let msg_b = chunk_and_seal_mesh_payload(
            &mut tx_s,
            OfflineMeshTier::Tier2WifiDirectP2pBle,
            2002,
            &vec![0x22_u8; WIFI_CHUNK_PLAINTEXT_BYTES + 8],
        )
        .expect("msg_b");
        let spliced = vec![msg_a[0].clone(), msg_b[1].clone()];
        assert!(open_and_reassemble_mesh_payload(
            &mut rx_s,
            OfflineMeshTier::Tier2WifiDirectP2pBle,
            &spliced
        )
        .is_err());

        // Reordered frames fail closed
        let (mut tx2, mut rx2) = make_session_pair();
        let mut small = chunk_and_seal_mesh_payload(
            &mut tx2,
            OfflineMeshTier::Tier2WifiDirectP2pBle,
            3003,
            &vec![0x5a_u8; WIFI_CHUNK_PLAINTEXT_BYTES + 10],
        )
        .expect("seal small");
        small.swap(0, 1);
        assert!(open_and_reassemble_mesh_payload(
            &mut rx2,
            OfflineMeshTier::Tier2WifiDirectP2pBle,
            &small
        )
        .is_err());
    }
}
