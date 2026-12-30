use crate::errors::RouterTransportError;
use crate::negentropy_censorship::CensorshipAuditReport;
use civic_swarm_governor::telemetry::RadioLinkType;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Default consecutive failure threshold before tripping an endpoint's circuit breaker.
pub const CIRCUIT_BREAKER_FAILURE_THRESHOLD: u32 = 3;

/// Cooldown window (`60 seconds`) for transient network timeouts.
pub const TRANSIENT_COOLDOWN_SECS: i64 = 60;

/// Extended quarantine (`24 hours`) when NIP-77 set reconciliation proves an endpoint
/// selectively censored `kind: 30880` civic accountability records.
pub const CENSORSHIP_QUARANTINE_SECS: i64 = 24 * 3600;

/// Ordered 4-Stage resilience hierarchy from `< 50 ms` daily UX down to zero-ISP radio mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TransportStage {
    /// Stage 1: Primal-style bootstrap cache WebSocket OR ContextVM `CEP-41` WebRTC citizen cache phone.
    Stage1FastCacheSwarm = 1,
    /// Stage 2: Direct `NIP-65` (`kind: 10002`) Outbox/Inbox public Nostr relays + Blossom mirrors.
    Stage2Nip65OutboxRelays = 2,
    /// Stage 3: Direct WebRTC peer-to-peer citizen phone mesh (`kind: 30166` `#g` ward peers).
    Stage3WebRtcCitizenMesh = 3,
    /// Stage 4: Hardened BitChat Noise BLE + Wi-Fi Direct + WPC `IN865` Solar LoRa `VMN` blackout mesh.
    Stage4OfflineBlackoutRadio = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndpointHealthState {
    Healthy,
    CircuitOpenTransient { retry_after_utc: i64 },
    QuarantinedForCensorship { quarantine_until_utc: i64 },
}

/// Registered transport endpoint managed by `FailoverRouter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportEndpoint {
    pub endpoint_id: String,
    pub stage: TransportStage,
    pub uri_or_peer_id: String,
    pub geohash_prefix: Option<String>,
    /// Exponentially Weighted Moving Average round-trip latency in milliseconds.
    pub ewma_latency_ms: u32,
    pub consecutive_failures: u32,
    pub health: EndpointHealthState,
}

impl TransportEndpoint {
    pub fn new(
        endpoint_id: impl Into<String>,
        stage: TransportStage,
        uri_or_peer_id: impl Into<String>,
        geohash_prefix: Option<String>,
        initial_latency_ms: u32,
    ) -> Self {
        Self {
            endpoint_id: endpoint_id.into(),
            stage,
            uri_or_peer_id: uri_or_peer_id.into(),
            geohash_prefix,
            ewma_latency_ms: initial_latency_ms,
            consecutive_failures: 0,
            health: EndpointHealthState::Healthy,
        }
    }

    pub fn is_available_at(&self, link_type: RadioLinkType, now_utc: i64) -> bool {
        if link_type == RadioLinkType::OfflineRadioOnly
            && self.stage != TransportStage::Stage4OfflineBlackoutRadio
        {
            return false;
        }
        match self.health {
            EndpointHealthState::Healthy => true,
            EndpointHealthState::CircuitOpenTransient { retry_after_utc } => {
                now_utc >= retry_after_utc
            }
            EndpointHealthState::QuarantinedForCensorship {
                quarantine_until_utc,
            } => now_utc >= quarantine_until_utc,
        }
    }
}

/// Concrete routing decision returned for a ward feed query or civic event publish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSelection {
    pub active_stage: TransportStage,
    pub primary_endpoint_id: String,
    pub uri_or_peer_id: String,
    /// Secondary endpoints in the same or next stage used for redundant accountability fan-out.
    pub backup_endpoint_ids: Vec<String>,
}

/// Deterministic 4-Stage Failover Router ensuring the app survives server outages,
/// ISP domain blocks, selective cache censorship, and complete cellular shutdowns.
#[derive(Debug, Clone, Default)]
pub struct FailoverRouter {
    endpoints: HashMap<String, TransportEndpoint>,
}

impl FailoverRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_endpoint(&mut self, endpoint: TransportEndpoint) {
        self.endpoints
            .insert(endpoint.endpoint_id.clone(), endpoint);
    }

    pub fn endpoint(&self, endpoint_id: &str) -> Option<&TransportEndpoint> {
        self.endpoints.get(endpoint_id)
    }

    /// Records a successful round-trip (`rtt_ms`), resetting consecutive failure counters and
    /// updating EWMA latency (`75%` history + `25%` latest sample).
    pub fn record_success(
        &mut self,
        endpoint_id: &str,
        rtt_ms: u32,
    ) -> Result<(), RouterTransportError> {
        let ep = self
            .endpoints
            .get_mut(endpoint_id)
            .ok_or_else(|| RouterTransportError::UnknownEndpoint(endpoint_id.to_string()))?;

        // Do not auto-clear an active censorship quarantine on incidental ping responses
        if !matches!(
            ep.health,
            EndpointHealthState::QuarantinedForCensorship { .. }
        ) {
            ep.health = EndpointHealthState::Healthy;
        }
        ep.consecutive_failures = 0;
        ep.ewma_latency_ms = (ep.ewma_latency_ms * 3 + rtt_ms) / 4;
        Ok(())
    }

    /// Records a timeout/connection reset; opens the transient circuit breaker once
    /// `CIRCUIT_BREAKER_FAILURE_THRESHOLD` (`3`) consecutive failures occur.
    pub fn record_failure(
        &mut self,
        endpoint_id: &str,
        now_utc: i64,
    ) -> Result<EndpointHealthState, RouterTransportError> {
        let ep = self
            .endpoints
            .get_mut(endpoint_id)
            .ok_or_else(|| RouterTransportError::UnknownEndpoint(endpoint_id.to_string()))?;

        ep.consecutive_failures = ep.consecutive_failures.saturating_add(1);
        if ep.consecutive_failures >= CIRCUIT_BREAKER_FAILURE_THRESHOLD
            && !matches!(
                ep.health,
                EndpointHealthState::QuarantinedForCensorship { .. }
            )
        {
            ep.health = EndpointHealthState::CircuitOpenTransient {
                retry_after_utc: now_utc + TRANSIENT_COOLDOWN_SECS,
            };
        }
        Ok(ep.health)
    }

    /// Ingests a `CensorshipAuditReport` from `NIP-77` set reconciliation; if censorship is
    /// confirmed, quarantines the offending cache/relay for 24 hours so traffic immediately
    /// fails over to uncensored `NIP-65` relays and citizen mobile peers!
    pub fn apply_censorship_audit(
        &mut self,
        report: &CensorshipAuditReport,
        now_utc: i64,
    ) -> Result<bool, RouterTransportError> {
        let ep = self
            .endpoints
            .get_mut(&report.suspect_endpoint_id)
            .ok_or_else(|| {
                RouterTransportError::UnknownEndpoint(report.suspect_endpoint_id.clone())
            })?;

        if report.censorship_confirmed {
            ep.health = EndpointHealthState::QuarantinedForCensorship {
                quarantine_until_utc: now_utc + CENSORSHIP_QUARANTINE_SECS,
            };
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Selects the lowest-stage, lowest-latency available route for `target_geohash` given
    /// the phone's current `RadioLinkType`.
    pub fn select_route(
        &self,
        target_geohash: &str,
        link_type: RadioLinkType,
        now_utc: i64,
    ) -> Result<RouteSelection, RouterTransportError> {
        let mut eligible: Vec<&TransportEndpoint> = self
            .endpoints
            .values()
            .filter(|ep| ep.is_available_at(link_type, now_utc))
            .collect();

        if eligible.is_empty() {
            return Err(RouterTransportError::AllTransportsExhausted);
        }

        // Sort strictly by:
        // 1. Lowest TransportStage (Stage 1 -> Stage 2 -> Stage 3 -> Stage 4)
        // 2. Geohash affinity bonus (matching neighborhood mobile cache shard preferred)
        // 3. Lowest EWMA latency
        // 4. Deterministic endpoint_id tie-breaker
        eligible.sort_by(|a, b| {
            let a_geo_match = a
                .geohash_prefix
                .as_ref()
                .is_some_and(|p| target_geohash.starts_with(p));
            let b_geo_match = b
                .geohash_prefix
                .as_ref()
                .is_some_and(|p| target_geohash.starts_with(p));

            a.stage
                .cmp(&b.stage)
                .then_with(|| b_geo_match.cmp(&a_geo_match))
                .then_with(|| a.ewma_latency_ms.cmp(&b.ewma_latency_ms))
                .then_with(|| a.endpoint_id.cmp(&b.endpoint_id))
        });

        let primary = eligible[0];
        let backup_endpoint_ids = eligible
            .iter()
            .skip(1)
            .take(3)
            .map(|ep| ep.endpoint_id.clone())
            .collect();

        Ok(RouteSelection {
            active_stage: primary.stage,
            primary_endpoint_id: primary.endpoint_id.clone(),
            uri_or_peer_id: primary.uri_or_peer_id.clone(),
            backup_endpoint_ids,
        })
    }
}
