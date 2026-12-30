use crate::errors::GovernorError;
use crate::telemetry::{DeviceTelemetrySnapshot, RadioLinkType};
use civic_types::manifest::{MobileNodeManifest, NetworkMode, NodeRole};
use serde::{Deserialize, Serialize};

/// `1.5 C` (`15` tenths-Celsius) thermal cooldown hysteresis preventing rapid start/stop
/// oscillation when a phone sits right at its `max_thermal_celsius_tenths` threshold (e.g. `38.0 C`).
pub const THERMAL_HYSTERESIS_TENTHS_C: u16 = 15;
/// Android 15 `dataSync`/`mediaProcessing` Foreground Service safe 24h ceiling (`5h 45m`,
/// leaving a 15-minute margin before OS `Service.onTimeout()` at `6h 00m`).
pub const ANDROID15_FGS_MAX_SAFE_SECS_24H: u32 = 20_700;

const BYTES_PER_MB: u64 = 1024 * 1024;
const SECONDS_PER_UTC_DAY: i64 = 86_400;

/// Minimum free storage percentage required to host Blossom/Ward cache chunks (`15%`).
pub const MIN_FREE_DISK_PCT: u64 = 15;
/// Minimum absolute free storage required to host cache chunks (`10 GiB` in MiB).
pub const MIN_FREE_DISK_MB: u64 = 10 * 1024;
/// Minimum free storage required to be classified as a full `StorageNode` (`32 GiB` in MiB).
pub const STORAGE_TIER_MIN_FREE_MB: u64 = 32 * 1024;

/// Storage capability classification preventing older/nearly-full phones from filling up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStorageTier {
    StorageNode,
    RelayMicroTask,
}

/// Classifies a device strictly using integer arithmetic (`free >= 32 GiB` AND `free >= 15%`).
pub fn classify_storage_tier(disk_total_mb: u64, disk_free_mb: u64) -> NodeStorageTier {
    if disk_total_mb > 0
        && disk_free_mb >= STORAGE_TIER_MIN_FREE_MB
        && u128::from(disk_free_mb) * 100 >= u128::from(disk_total_mb) * u128::from(MIN_FREE_DISK_PCT)
    {
        NodeStorageTier::StorageNode
    } else {
        NodeStorageTier::RelayMicroTask
    }
}

/// Combined hardware + disk evaluation result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskGovernorDecision {
    pub decision: GovernorDecision,
    pub storage_tier: NodeStorageTier,
    pub free_pct: u8,
}

/// Explicit reason why the `CitizenGovernor` paused background swarm work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PauseReason {
    ManualCitizenPause,
    OutsideAvailabilityWindow,
    ThermalCutoffExceeded {
        current_tenths_c: u16,
        resume_below_tenths_c: u16,
    },
    BatteryBelowFloor {
        current_pct: u8,
        min_required_pct: u8,
    },
    RamBudgetExceeded {
        used_mb: u32,
        max_mb: u32,
    },
    UnmeteredWifiRequired,
    DailyCellularCapExhausted {
        used_bytes: u64,
        cap_bytes: u64,
    },
    OfflineIpRequiredForRole,
    Android15FgsQuotaReached {
        uptime_secs_24h: u32,
        max_safe_secs: u32,
    },
    DiskHeadroomLow {
        free_mb: u64,
        total_mb: u64,
        min_free_mb: u64,
        min_free_pct: u8,
    },
}

/// Result of evaluating a hardware telemetry snapshot against the citizen's `MobileNodeManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernorDecision {
    /// Bitmask of `NodeRole` services currently safe to run at this exact instant.
    pub admitted_roles: NodeRole,
    /// Non-empty when one or more configured roles are throttled or paused.
    pub pause_reasons: Vec<PauseReason>,
    /// True if `manifest.paused_by_governor` flipped state and a fresh `kind: 30166` beacon should be broadcast.
    pub manifest_beacon_dirty: bool,
}

/// Stateful sub-millisecond hardware policy governor enforcing a citizen's `kind: 30166` sliders.
#[derive(Debug, Clone)]
pub struct CitizenGovernor {
    manifest: MobileNodeManifest,
    manual_override_pause: bool,
    thermal_throttled_latch: bool,
    current_utc_day_index: i64,
    metered_bytes_today: u64,
}

impl CitizenGovernor {
    pub fn new(manifest: MobileNodeManifest) -> Result<Self, GovernorError> {
        manifest.validate()?;
        let day_idx = manifest.updated_at_utc.div_euclid(SECONDS_PER_UTC_DAY);
        Ok(Self {
            manifest,
            manual_override_pause: false,
            thermal_throttled_latch: false,
            current_utc_day_index: day_idx,
            metered_bytes_today: 0,
        })
    }

    #[inline]
    pub fn manifest(&self) -> &MobileNodeManifest {
        &self.manifest
    }

    #[inline]
    pub fn metered_bytes_today(&self) -> u64 {
        self.metered_bytes_today
    }

    #[inline]
    pub fn is_thermally_latched(&self) -> bool {
        self.thermal_throttled_latch
    }

    /// Citizen 1-tap master pause/resume toggle in the mobile UI.
    pub fn set_manual_pause(&mut self, paused: bool, now_utc: i64) -> bool {
        self.manual_override_pause = paused;
        self.sync_manifest_pause_flag(paused, now_utc)
    }

    /// Hot-reloads updated user slider settings (`ResourceBudget`, `AvailabilityWindow`, `NodeRole`).
    pub fn update_citizen_manifest(
        &mut self,
        mut updated: MobileNodeManifest,
    ) -> Result<(), GovernorError> {
        updated.validate()?;
        updated.paused_by_governor = self.manifest.paused_by_governor;
        self.manifest = updated;
        Ok(())
    }

    /// Evaluates `snap` in `< 100 us` (well below the `< 100 ms` V2 SLA) and returns the exact
    /// subset of `NodeRole` capabilities permitted to execute right now.
    pub fn evaluate_telemetry(&mut self, snap: &DeviceTelemetrySnapshot) -> GovernorDecision {
        self.rollover_utc_day_if_needed(snap.sampled_at_utc);

        let budget = &self.manifest.budget;
        let mut reasons = Vec::new();

        if self.manual_override_pause {
            reasons.push(PauseReason::ManualCitizenPause);
            let dirty = self.sync_manifest_pause_flag(true, snap.sampled_at_utc);
            return GovernorDecision {
                admitted_roles: NodeRole::empty(),
                pause_reasons: reasons,
                manifest_beacon_dirty: dirty,
            };
        }

        // 1. Thermal cutoff with 1.5 C cooldown hysteresis
        let max_t = budget.max_thermal_celsius_tenths;
        let resume_t = max_t.saturating_sub(THERMAL_HYSTERESIS_TENTHS_C);
        if snap.thermal_celsius_tenths >= max_t {
            self.thermal_throttled_latch = true;
        } else if self.thermal_throttled_latch && snap.thermal_celsius_tenths <= resume_t {
            self.thermal_throttled_latch = false;
        }

        if self.thermal_throttled_latch {
            reasons.push(PauseReason::ThermalCutoffExceeded {
                current_tenths_c: snap.thermal_celsius_tenths,
                resume_below_tenths_c: resume_t,
            });
        }

        // 2. Battery floor (bypassed only if plugged in AND citizen enabled `run_when_charging`)
        let battery_ok = snap.battery_pct >= budget.min_battery_pct
            || (snap.is_charging && budget.run_when_charging);
        if !battery_ok {
            reasons.push(PauseReason::BatteryBelowFloor {
                current_pct: snap.battery_pct,
                min_required_pct: budget.min_battery_pct,
            });
        }

        // 3. RAM ceiling
        if snap.swarm_ram_used_mb >= budget.max_ram_mb {
            reasons.push(PauseReason::RamBudgetExceeded {
                used_mb: snap.swarm_ram_used_mb,
                max_mb: budget.max_ram_mb,
            });
        }

        // 4. Availability schedule window
        if !self.manifest.schedule.is_open_at(snap.sampled_at_utc) {
            reasons.push(PauseReason::OutsideAvailabilityWindow);
        }

        // If any core device-health gate tripped, pause all roles immediately
        if !reasons.is_empty() {
            let dirty = self.sync_manifest_pause_flag(true, snap.sampled_at_utc);
            return GovernorDecision {
                admitted_roles: NodeRole::empty(),
                pause_reasons: reasons,
                manifest_beacon_dirty: dirty,
            };
        }

        // 5. Network link & metering gate (offline BLE/LoRa roles survive ISP blackouts!)
        let configured = self.manifest.roles;
        let offline_capable = NodeRole::BLE_MESH_MULE | NodeRole::LORA_VMN_BRIDGE;
        let mut admitted = match snap.link_type {
            RadioLinkType::WifiUnmetered => configured,
            RadioLinkType::OfflineRadioOnly => {
                let kept = configured & offline_capable;
                if configured != kept {
                    reasons.push(PauseReason::OfflineIpRequiredForRole);
                }
                kept
            }
            RadioLinkType::CellularMetered => match budget.network_mode {
                NetworkMode::UnmeteredWifiOnly => {
                    reasons.push(PauseReason::UnmeteredWifiRequired);
                    configured & offline_capable
                }
                NetworkMode::AlwaysAllowed => configured,
                NetworkMode::MeteredWithDailyCapMb(cap_mb) => {
                    let cap_bytes = u64::from(cap_mb) * BYTES_PER_MB;
                    if self.metered_bytes_today + snap.estimated_task_network_bytes <= cap_bytes {
                        configured
                    } else {
                        reasons.push(PauseReason::DailyCellularCapExhausted {
                            used_bytes: self.metered_bytes_today,
                            cap_bytes,
                        });
                        configured & offline_capable
                    }
                }
            },
        };

        // 6. Extra NPU headroom guard: pause heavy `CVM_AI_WORKER` inference when within 0.8 C of thermal ceiling
        if admitted.contains(NodeRole::CVM_AI_WORKER)
            && snap.thermal_celsius_tenths + 8 >= budget.max_thermal_celsius_tenths
        {
            admitted.remove(NodeRole::CVM_AI_WORKER);
        }

        let all_paused = admitted.is_empty();
        let dirty = self.sync_manifest_pause_flag(all_paused, snap.sampled_at_utc);
        GovernorDecision {
            admitted_roles: admitted,
            pause_reasons: reasons,
            manifest_beacon_dirty: dirty,
        }
    }

    /// Evaluates telemetry together with Android 15 cumulative 24h Foreground Service uptime.
    /// Pauses background CDN/AI cleanly at `5h 45m` (`20_700s`) before the OS `6h 00m` timeout.
    pub fn evaluate_telemetry_with_fgs(
        &mut self,
        snap: &DeviceTelemetrySnapshot,
        fgs_uptime_secs_24h: u32,
    ) -> GovernorDecision {
        if fgs_uptime_secs_24h >= ANDROID15_FGS_MAX_SAFE_SECS_24H {
            let dirty = self.sync_manifest_pause_flag(true, snap.sampled_at_utc);
            return GovernorDecision {
                admitted_roles: NodeRole::empty(),
                pause_reasons: vec![PauseReason::Android15FgsQuotaReached {
                    uptime_secs_24h: fgs_uptime_secs_24h,
                    max_safe_secs: ANDROID15_FGS_MAX_SAFE_SECS_24H,
                }],
                manifest_beacon_dirty: dirty,
            };
        }
        self.evaluate_telemetry(snap)
    }

    /// Evaluates telemetry together with real device disk capacity/free space.
    /// Strips `BLOSSOM_MIRROR | WARD_CACHE` whenever free space is below `10 GiB` OR `15%`
    /// (or total disk is unknown/0), protecting nearly-full budget phones fail-closed.
    pub fn evaluate_telemetry_with_disk(
        &mut self,
        snap: &DeviceTelemetrySnapshot,
        disk_total_mb: u64,
        disk_free_mb: u64,
    ) -> DiskGovernorDecision {
        let mut decision = self.evaluate_telemetry(snap);
        let free_pct = if disk_total_mb > 0 {
            ((u128::from(disk_free_mb.min(disk_total_mb)) * 100) / u128::from(disk_total_mb)) as u8
        } else {
            0
        };
        let storage_tier = classify_storage_tier(disk_total_mb, disk_free_mb);
        let disk_ok = disk_total_mb > 0
            && disk_free_mb >= MIN_FREE_DISK_MB
            && u128::from(disk_free_mb) * 100 >= u128::from(disk_total_mb) * u128::from(MIN_FREE_DISK_PCT);
        if !disk_ok {
            decision.admitted_roles.remove(NodeRole::BLOSSOM_MIRROR | NodeRole::WARD_CACHE);
            decision.pause_reasons.push(PauseReason::DiskHeadroomLow {
                free_mb: disk_free_mb,
                total_mb: disk_total_mb,
                min_free_mb: MIN_FREE_DISK_MB,
                min_free_pct: MIN_FREE_DISK_PCT as u8,
            });
            decision.manifest_beacon_dirty |=
                self.sync_manifest_pause_flag(decision.admitted_roles.is_empty(), snap.sampled_at_utc);
        }
        DiskGovernorDecision {
            decision,
            storage_tier,
            free_pct,
        }
    }

    /// Checks whether a specific `NodeRole` may execute under `snap` and records metered
    /// cellular bytes if admitted over 4G/5G.
    pub fn admit_and_account_task(
        &mut self,
        role: NodeRole,
        role_label: &'static str,
        snap: &DeviceTelemetrySnapshot,
    ) -> Result<(), GovernorError> {
        let decision = self.evaluate_telemetry(snap);
        if !decision.admitted_roles.contains(role) {
            let reason = if decision.pause_reasons.is_empty() {
                "role not enabled in citizen manifest or NPU thermal headroom guard active"
                    .to_string()
            } else {
                format!("{:?}", decision.pause_reasons)
            };
            return Err(GovernorError::RolePausedByGovernor {
                role: role_label,
                reason,
            });
        }

        if snap.link_type == RadioLinkType::CellularMetered {
            self.metered_bytes_today = self
                .metered_bytes_today
                .saturating_add(snap.estimated_task_network_bytes);
        }
        Ok(())
    }

    fn rollover_utc_day_if_needed(&mut self, now_utc: i64) {
        let day_idx = now_utc.div_euclid(SECONDS_PER_UTC_DAY);
        if day_idx != self.current_utc_day_index {
            self.current_utc_day_index = day_idx;
            self.metered_bytes_today = 0;
        }
    }

    fn sync_manifest_pause_flag(&mut self, paused: bool, now_utc: i64) -> bool {
        if self.manifest.paused_by_governor != paused {
            self.manifest.paused_by_governor = paused;
            self.manifest.updated_at_utc = now_utc;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod disk_tier_tests {
    use super::*;
    use civic_types::manifest::{AvailabilityWindow, ResourceBudget};

    fn test_gov() -> CitizenGovernor {
        let m = MobileNodeManifest {
            device_id: "test-phone-1".to_string(),
            protocol_version: civic_types::CIVIC_PROTOCOL_VERSION.to_string(),
            roles: NodeRole::BLOSSOM_MIRROR | NodeRole::WARD_CACHE | NodeRole::BLE_MESH_MULE,
            budget: ResourceBudget::default_flagship(),
            schedule: AvailabilityWindow::always_open(),
            geohash_shards: vec!["tdr1v".to_string()],
            webrtc_signal_relays: vec!["wss://relay.example".to_string()],
            cashu_mint_url: String::new(),
            nutzap_p2pk_pubkey: String::new(),
            paused_by_governor: false,
            updated_at_utc: 1_766_041_200,
        };
        CitizenGovernor::new(m).expect("gov")
    }

    fn ok_snap() -> DeviceTelemetrySnapshot {
        DeviceTelemetrySnapshot {
            sampled_at_utc: 1_766_041_200,
            battery_pct: 90,
            is_charging: true,
            thermal_celsius_tenths: 330,
            swarm_ram_used_mb: 64,
            storage_used_mb: 128,
            link_type: RadioLinkType::WifiUnmetered,
            estimated_task_network_bytes: 16_384,
        }
    }

    #[test]
    fn disk_percentage_and_absolute_floors_protect_full_phones() {
        let mut g = test_gov();
        // Redmi Note 10 Pro profile: 15 GiB / 110 GiB (13%) -> storage stripped, RelayMicroTask
        let note10 = g.evaluate_telemetry_with_disk(&ok_snap(), 110 * 1024, 15 * 1024);
        assert_eq!(note10.storage_tier, NodeStorageTier::RelayMicroTask);
        assert!(!note10.decision.admitted_roles.contains(NodeRole::BLOSSOM_MIRROR));
        assert!(!note10.decision.admitted_roles.contains(NodeRole::WARD_CACHE));
        assert!(note10.decision.admitted_roles.contains(NodeRole::BLE_MESH_MULE));

        // Small disk (9 GiB / 20 GiB = 45%) -> fails 10 GiB absolute floor
        let small = g.evaluate_telemetry_with_disk(&ok_snap(), 20 * 1024, 9 * 1024);
        assert_eq!(small.storage_tier, NodeStorageTier::RelayMicroTask);
        assert!(!small.decision.admitted_roles.contains(NodeRole::BLOSSOM_MIRROR));

        // Android 16 flagship profile: 399 GiB / 512 GiB (77%) -> full StorageNode
        let blu = g.evaluate_telemetry_with_disk(&ok_snap(), 512 * 1024, 399 * 1024);
        assert_eq!(blu.storage_tier, NodeStorageTier::StorageNode);
        assert!(blu.decision.admitted_roles.contains(NodeRole::BLOSSOM_MIRROR));
        assert!(blu.decision.admitted_roles.contains(NodeRole::WARD_CACHE));
        assert_eq!(blu.free_pct, 77);
    }
}
