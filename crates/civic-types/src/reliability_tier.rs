//! Broker-verified node background reliability tiers and non-nagging kill recovery gate (`SION-SPEC-06`, `#86`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Sliding observation window for broker-side `Tier2` promotion (hours).
pub const RELIABILITY_WINDOW_HOURS: i64 = 24;

/// Minimum uptime in basis points (`90.00%`) required to promote a node to `Tier2`.
pub const RELIABILITY_MIN_UPTIME_BPS: u32 = 9_000;

/// Minimum distinct hourly heartbeats inside a 24h window (`ceil(24 * 0.90) = 22`).
pub const RELIABILITY_MIN_HEARTBEAT_HOURS_24H: usize = 22;

/// Minimum elapsed span (hours) between earliest observation and promotion check (`>= 23h`).
pub const RELIABILITY_MIN_SPAN_HOURS: i64 = 23;

/// Cooldown for the `ApplicationExitInfo` kill-recovery banner (48 hours in seconds).
pub const KILL_RECOVERY_COOLDOWN_SECS: i64 = 48 * 3_600;

/// Canonical background execution reliability tier advertised by a node and verified by the broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundReliabilityTier {
    /// PWA or unconfigured mobile client (foreground only).
    #[default]
    Tier0ForegroundOnly = 0,
    /// Play Store (`civicPlay`) charging-idle `WorkManager` / `JobScheduler` tier.
    Tier1PlayChargingIdle = 1,
    /// `civicFloss`/`civicFullOpen` OEM Autostart + Unrestricted Battery, **broker-verified** `>= 90%` over 24h.
    Tier2OemAutostartUnrestricted = 2,
    /// Operator/admin-verified plugged desktop or GPU box.
    Tier3PluggedDesktopGpu = 3,
}

impl BackgroundReliabilityTier {
    /// Returns true only for broker-verified always-on tiers allowed to receive `< 800 ms` PoR CDN
    /// or BLE/LoRa bridge assignments.
    #[inline]
    pub const fn eligible_for_strict_cdn_por(self) -> bool {
        matches!(
            self,
            Self::Tier2OemAutostartUnrestricted | Self::Tier3PluggedDesktopGpu
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier0ForegroundOnly => "tier0_foreground_only",
            Self::Tier1PlayChargingIdle => "tier1_play_charging_idle",
            Self::Tier2OemAutostartUnrestricted => "tier2_oem_autostart_unrestricted",
            Self::Tier3PluggedDesktopGpu => "tier3_plugged_desktop_gpu",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "tier1_play_charging_idle" => Self::Tier1PlayChargingIdle,
            "tier2_oem_autostart_unrestricted" => Self::Tier2OemAutostartUnrestricted,
            "tier3_plugged_desktop_gpu" => Self::Tier3PluggedDesktopGpu,
            _ => Self::Tier0ForegroundOnly,
        }
    }
}

/// Deterministic, broker-side 24h heartbeat tracker ensuring nodes can NEVER self-promote to `Tier2`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReliabilityHeartbeatTracker {
    first_seen_hour_utc: Option<i64>,
    observed_hours: BTreeSet<i64>,
}

impl ReliabilityHeartbeatTracker {
    pub fn record_heartbeat(&mut self, now_utc: i64) {
        let hour = now_utc.div_euclid(3_600);
        if let Some(max_h) = self.observed_hours.iter().next_back().copied() {
            // Strictly monotonic by hour: backdated heartbeats cannot backfill missed hours or shift first_seen.
            if hour < max_h {
                return;
            }
        }
        if self.first_seen_hour_utc.is_none() {
            self.first_seen_hour_utc = Some(hour);
        }
        self.observed_hours.insert(hour);
        self.prune(hour);
    }

    fn prune(&mut self, current_hour: i64) {
        let cutoff = current_hour.saturating_sub(RELIABILITY_WINDOW_HOURS - 1);
        self.observed_hours.retain(|&h| h >= cutoff && h <= current_hour);
    }

    pub fn observed_hours_24h(&self, now_utc: i64) -> usize {
        let current_hour = now_utc.div_euclid(3_600);
        let cutoff = current_hour.saturating_sub(RELIABILITY_WINDOW_HOURS - 1);
        self.observed_hours
            .iter()
            .filter(|&&h| h >= cutoff && h <= current_hour)
            .count()
    }

    pub fn uptime_bps_24h(&self, now_utc: i64) -> u32 {
        let count = self.observed_hours_24h(now_utc) as u32;
        (count.saturating_mul(10_000)) / (RELIABILITY_WINDOW_HOURS as u32)
    }

    pub fn meets_tier2_promotion(&self, now_utc: i64) -> bool {
        let Some(first) = self.first_seen_hour_utc else {
            return false;
        };
        let current_hour = now_utc.div_euclid(3_600);
        let span_hours = current_hour.saturating_sub(first);
        span_hours >= RELIABILITY_MIN_SPAN_HOURS
            && self.observed_hours_24h(now_utc) >= RELIABILITY_MIN_HEARTBEAT_HOURS_24H
            && self.uptime_bps_24h(now_utc) >= RELIABILITY_MIN_UPTIME_BPS
    }

    /// Computes broker-enforced effective tier.
    /// Never trusts self-reported `Tier2` or `Tier3` without broker proof or admin verification.
    pub fn effective_tier(
        &self,
        self_reported: BackgroundReliabilityTier,
        admin_desktop_verified: bool,
        now_utc: i64,
    ) -> BackgroundReliabilityTier {
        if admin_desktop_verified && self_reported == BackgroundReliabilityTier::Tier3PluggedDesktopGpu
        {
            return BackgroundReliabilityTier::Tier3PluggedDesktopGpu;
        }
        if self.meets_tier2_promotion(now_utc) {
            return BackgroundReliabilityTier::Tier2OemAutostartUnrestricted;
        }
        if self_reported >= BackgroundReliabilityTier::Tier1PlayChargingIdle {
            BackgroundReliabilityTier::Tier1PlayChargingIdle
        } else {
            BackgroundReliabilityTier::Tier0ForegroundOnly
        }
    }
}

/// Evaluates whether a broker with raw `(first_seen_hour_utc, distinct_hours_in_24h, current_hour)`
/// promotes a node to `Tier2OemAutostartUnrestricted`.
pub fn evaluate_broker_tier(
    self_reported: BackgroundReliabilityTier,
    admin_desktop_verified: bool,
    first_seen_hour_utc: Option<i64>,
    distinct_hours_in_24h: usize,
    current_hour_utc: i64,
) -> BackgroundReliabilityTier {
    if admin_desktop_verified && self_reported == BackgroundReliabilityTier::Tier3PluggedDesktopGpu {
        return BackgroundReliabilityTier::Tier3PluggedDesktopGpu;
    }
    let span_ok = first_seen_hour_utc
        .map(|f| current_hour_utc.saturating_sub(f) >= RELIABILITY_MIN_SPAN_HOURS)
        .unwrap_or(false);
    let capped_hours = distinct_hours_in_24h.min(RELIABILITY_WINDOW_HOURS as usize);
    let uptime_bps = ((capped_hours as u32) * 10_000) / (RELIABILITY_WINDOW_HOURS as u32);
    if span_ok
        && capped_hours >= RELIABILITY_MIN_HEARTBEAT_HOURS_24H
        && uptime_bps >= RELIABILITY_MIN_UPTIME_BPS
    {
        return BackgroundReliabilityTier::Tier2OemAutostartUnrestricted;
    }
    if self_reported >= BackgroundReliabilityTier::Tier1PlayChargingIdle {
        BackgroundReliabilityTier::Tier1PlayChargingIdle
    } else {
        BackgroundReliabilityTier::Tier0ForegroundOnly
    }
}

/// Exit reasons considered OS/OEM background kills worth surfacing once per 48h.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundKillReason {
    UserRequested,
    LowMemory,
    ExcessiveResourceUsage,
    VendorForceStop,
    Other,
}

/// Enforces the non-nagging 48-hour cooldown for the recovery banner (`SION-SPEC-06 §2`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KillRecoveryBannerGate {
    last_shown_utc: Option<i64>,
}

impl KillRecoveryBannerGate {
    pub fn should_show(
        &self,
        app_node_enabled: bool,
        reason: BackgroundKillReason,
        now_utc: i64,
    ) -> bool {
        if !app_node_enabled {
            return false;
        }
        let actionable = matches!(
            reason,
            BackgroundKillReason::LowMemory
                | BackgroundKillReason::ExcessiveResourceUsage
                | BackgroundKillReason::VendorForceStop
        );
        if !actionable {
            return false;
        }
        match self.last_shown_utc {
            None => true,
            Some(prev) => now_utc.saturating_sub(prev) >= KILL_RECOVERY_COOLDOWN_SECS,
        }
    }

    pub fn mark_shown(&mut self, now_utc: i64) {
        self.last_shown_utc = Some(now_utc);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_reported_tier2_and_tier3_are_rejected_without_proof() {
        let tracker = ReliabilityHeartbeatTracker::default();
        let now = 1_800_000_000_i64;
        assert_eq!(
            tracker.effective_tier(BackgroundReliabilityTier::Tier2OemAutostartUnrestricted, false, now),
            BackgroundReliabilityTier::Tier1PlayChargingIdle
        );
        assert_eq!(
            tracker.effective_tier(BackgroundReliabilityTier::Tier3PluggedDesktopGpu, false, now),
            BackgroundReliabilityTier::Tier1PlayChargingIdle
        );
        assert!(
            !tracker
                .effective_tier(BackgroundReliabilityTier::Tier2OemAutostartUnrestricted, false, now)
                .eligible_for_strict_cdn_por()
        );
        assert_eq!(
            tracker.effective_tier(BackgroundReliabilityTier::Tier3PluggedDesktopGpu, true, now),
            BackgroundReliabilityTier::Tier3PluggedDesktopGpu
        );
    }

    #[test]
    fn tier2_promotion_requires_22_of_24_hours_and_23h_span() {
        let mut tracker = ReliabilityHeartbeatTracker::default();
        let base_hour = 500_000_i64;
        // 21 hours observed -> stays capped at Tier1
        for h in 0..21 {
            tracker.record_heartbeat((base_hour + h) * 3_600 + 10);
        }
        let check_24h = (base_hour + 23) * 3_600 + 100;
        assert_eq!(tracker.observed_hours_24h(check_24h), 21);
        assert_eq!(
            tracker.effective_tier(BackgroundReliabilityTier::Tier2OemAutostartUnrestricted, false, check_24h),
            BackgroundReliabilityTier::Tier1PlayChargingIdle
        );

        // 22nd distinct hour across >=23h span -> promoted to Tier2!
        tracker.record_heartbeat((base_hour + 23) * 3_600 + 10);
        assert_eq!(tracker.observed_hours_24h(check_24h), 22);
        assert_eq!(
            tracker.effective_tier(BackgroundReliabilityTier::Tier0ForegroundOnly, false, check_24h),
            BackgroundReliabilityTier::Tier2OemAutostartUnrestricted
        );
        assert!(BackgroundReliabilityTier::Tier2OemAutostartUnrestricted.eligible_for_strict_cdn_por());
    }

    #[test]
    fn backdated_heartbeat_cannot_shift_first_seen_or_wipe_window() {
        let mut tracker = ReliabilityHeartbeatTracker::default();
        let base_hour = 500_000_i64;
        tracker.record_heartbeat(base_hour * 3_600 + 10);
        tracker.record_heartbeat((base_hour + 1) * 3_600 + 10);
        // Attempt backdating 30 hours earlier to spoof 24h span & wipe newer entries
        tracker.record_heartbeat((base_hour - 30) * 3_600 + 10);
        assert_eq!(tracker.observed_hours_24h((base_hour + 1) * 3_600 + 100), 2);
        // Attempt backdating inside the 23h window to backfill a skipped hour
        tracker.record_heartbeat((base_hour + 5) * 3_600 + 10);
        tracker.record_heartbeat((base_hour + 3) * 3_600 + 10);
        assert_eq!(tracker.observed_hours_24h((base_hour + 5) * 3_600 + 100), 3);
        assert!(!tracker.meets_tier2_promotion((base_hour + 5) * 3_600 + 100));
    }

    #[test]
    fn kill_recovery_banner_enforces_48h_cooldown() {
        let mut gate = KillRecoveryBannerGate::default();
        let now = 1_800_000_000_i64;
        assert!(!gate.should_show(false, BackgroundKillReason::LowMemory, now));
        assert!(!gate.should_show(true, BackgroundKillReason::UserRequested, now));
        assert!(gate.should_show(true, BackgroundKillReason::VendorForceStop, now));
        gate.mark_shown(now);
        assert!(!gate.should_show(true, BackgroundKillReason::LowMemory, now + KILL_RECOVERY_COOLDOWN_SECS - 1));
        assert!(gate.should_show(true, BackgroundKillReason::LowMemory, now + KILL_RECOVERY_COOLDOWN_SECS));
    }
}
