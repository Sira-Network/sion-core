//! # `civic-router-transport`
//!
//! Censorship-proof, CGNAT-resilient, and blackout-survivable multi-transport router for Nostr Civic V2:
//! 1. **Stage 1**: Fast Bootstrap Aggregator OR `ContextVM CEP-41` WebRTC Citizen Mobile Cache Swarm.
//! 2. **Stage 2**: Direct `NIP-65` Outbox/Inbox Public Relays + `NIP-77` Negentropy censorship audit.
//! 3. **Stage 3**: Direct WebRTC Peer-to-Peer Citizen Smartphone Mesh (`kind: 30166` `#g` shards).
//! 4. **Stage 4**: Hardened BitChat BLE/Wi-Fi Direct Encrypted Mesh + WPC `IN865` (`865-868 MHz`,
//!    `<= 10%` gateway / `<= 2.5%` node duty-cycle) Solar LoRa Village Mesh Node (`VMN`) radio frames.

pub mod ble_noise_mesh;
pub mod cgnat_traversal;
pub mod delta_sync;
pub mod errors;
pub mod failover_router;
pub mod global_lora_profile;
pub mod in865_lora_scheduler;
pub mod negentropy_censorship;
pub mod offline_mesh_ladder;

pub mod prelude {
    pub use crate::ble_noise_mesh::{
        establish_bitchat_ble_session, verify_bitchat_handshake_announcement,
        BitChatHandshakeAnnouncement, BleEventBloomFilter, BleNoiseSession,
    };
    pub use crate::cgnat_traversal::{
        is_globally_routable_ipv6, plan_cgnat_traversal, validate_encrypted_relay_url,
        CgnatRoutePlan, CgnatTraversalTier, NatBehavior, NodeReachabilityProfile,
        RuntimeFlavourCap, MAX_PUNCH_DEADLINE_MS, MAX_UDP_PUNCH_ATTEMPTS, SION_QUIC_P2P_ALPN,
    };
    pub use crate::delta_sync::{
        DeltaEventMeta, DeltaSyncCursor, DEFAULT_DELTA_BATCH_EVENTS, MAX_DELTA_BATCH_EVENTS,
        MIN_DELTA_BATCH_EVENTS,
    };
    pub use crate::errors::RouterTransportError;
    pub use crate::failover_router::{
        EndpointHealthState, FailoverRouter, RouteSelection, TransportEndpoint, TransportStage,
    };
    pub use crate::global_lora_profile::{
        LoRaRegionProfile, SiraLoRaMicroAlert, SIRA_LORA_MAX_FRAME_BYTES,
        SIRA_LORA_MAX_SUMMARY_BYTES,
    };
    pub use crate::in865_lora_scheduler::{
        compute_sx1262_airtime_ms, In865ChannelHz, In865DutyRole, In865LoRaModemConfig,
        In865LoRaScheduler, QueuedLoRaPacket, LoRaTxPriority,
    };
    pub use crate::negentropy_censorship::{
        audit_cache_for_censorship, CensorshipAuditReport, NegentropyBound, NegentropyRangePayload,
        NegentropyRangeUnit, NegentropyRecord, NegentropyStorageVector,
    };
    pub use crate::offline_mesh_ladder::{
        chunk_and_seal_mesh_payload, open_and_reassemble_mesh_payload, select_offline_mesh_tier,
        DeviceMeshCapabilities, MeshTransferPlan, OemMeshWatchdog, OfflineMeshTier,
        OEM_WATCHDOG_MAX_BACKOFF_SECS, OEM_WATCHDOG_TRIP_THRESHOLD, TIER1_WIFI_AWARE_MAX_BYTES,
        TIER2_WIFI_DIRECT_MAX_BYTES, TIER3_BLE_LORA_MAX_BYTES,
    };
}
