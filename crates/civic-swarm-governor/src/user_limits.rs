//! User-configurable App Node limits, presets, hard safety ceilings, and local
//! "Your Phone Pays for You" INR earnings advisor (`#77`).

use crate::errors::GovernorError;
use crate::policy_gate::{MIN_FREE_DISK_MB, MIN_FREE_DISK_PCT};
use serde::{Deserialize, Serialize};

/// Unbreakable hard thermal ceiling (`39.0 C`) — user presets may never exceed this.
pub const HARD_MAX_THERMAL_TENTHS_C: u16 = 390;
/// Lowest configurable thermal cutoff (`34.0 C`).
pub const HARD_MIN_THERMAL_TENTHS_C: u16 = 340;
/// Unbreakable hard battery floor (`20%`) — background sharing pauses below this.
pub const HARD_MIN_BATTERY_PCT: u8 = 20;
/// Highest configurable battery floor (`80%`).
pub const HARD_MAX_BATTERY_PCT: u8 = 80;
/// Hard ceiling on user-allocated daily sharing cap (`50,000 MB`).
pub const HARD_MAX_DAILY_DATA_MB: u32 = 50_000;
/// Hard ceiling on user-allocated local cache share (`128 GiB`).
pub const HARD_MAX_STORAGE_SHARE_GB: u16 = 128;
/// Maximum rate accepted by the local estimator (`₹100/GiB` = `10_000` paise/GiB).
pub const MAX_ESTIMATOR_RATE_PAISE_PER_GIB: u64 = 10_000;

/// One-tap App Node profiles balancing comfort, battery health, and earnings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserNodePreset {
    Optimal,
    HighEarning,
    Custom,
}

/// User's declared mobile/broadband data plan (protects capped 4G users from data bill loss).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserDataPlan {
    Unlimited5g,
    FiberWifi,
    Capped4g,
}

/// User-controlled App Node limits, always bounded by hard hardware-safety ceilings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserNodeLimitsConfig {
    pub preset: UserNodePreset,
    pub plan: UserDataPlan,
    pub daily_data_cap_mb: u32,
    pub active_hours_per_day: u8,
    pub active_start_hour_ist: u8,
    pub storage_share_gb: u16,
    pub max_thermal_tenths_c: u16,
    pub min_battery_pct: u8,
}

impl UserNodeLimitsConfig {
    /// Builds safe defaults for a chosen preset & data plan.
    pub const fn from_preset(preset: UserNodePreset, plan: UserDataPlan) -> Self {
        match preset {
            UserNodePreset::Optimal | UserNodePreset::Custom => Self {
                preset,
                plan,
                daily_data_cap_mb: 5_120, // 5 GiB/day
                active_hours_per_day: 6,
                active_start_hour_ist: 9,
                storage_share_gb: 10,
                max_thermal_tenths_c: 370, // 37.0 C
                min_battery_pct: 30,
            },
            UserNodePreset::HighEarning => Self {
                preset,
                plan,
                daily_data_cap_mb: 15_360, // 15 GiB/day
                active_hours_per_day: 10,
                active_start_hour_ist: 8,
                storage_share_gb: 25,
                max_thermal_tenths_c: 385, // 38.5 C (still below 39.0 C hard ceiling)
                min_battery_pct: HARD_MIN_BATTERY_PCT,
            },
        }
    }

    /// Validates all configurable fields fail-closed against hard safety ceilings.
    pub fn validate(&self) -> Result<(), GovernorError> {
        if !(HARD_MIN_THERMAL_TENTHS_C..=HARD_MAX_THERMAL_TENTHS_C)
            .contains(&self.max_thermal_tenths_c)
        {
            return Err(GovernorError::InvalidUserLimits(format!(
                "max_thermal_tenths_c {} outside safe range {}..={}",
                self.max_thermal_tenths_c, HARD_MIN_THERMAL_TENTHS_C, HARD_MAX_THERMAL_TENTHS_C
            )));
        }
        if !(HARD_MIN_BATTERY_PCT..=HARD_MAX_BATTERY_PCT).contains(&self.min_battery_pct) {
            return Err(GovernorError::InvalidUserLimits(format!(
                "min_battery_pct {} outside safe range {}..={}",
                self.min_battery_pct, HARD_MIN_BATTERY_PCT, HARD_MAX_BATTERY_PCT
            )));
        }
        if self.daily_data_cap_mb == 0 || self.daily_data_cap_mb > HARD_MAX_DAILY_DATA_MB {
            return Err(GovernorError::InvalidUserLimits(format!(
                "daily_data_cap_mb {} outside 1..={HARD_MAX_DAILY_DATA_MB}",
                self.daily_data_cap_mb
            )));
        }
        if self.active_hours_per_day == 0 || self.active_hours_per_day > 24 {
            return Err(GovernorError::InvalidUserLimits(format!(
                "active_hours_per_day {} outside 1..=24",
                self.active_hours_per_day
            )));
        }
        if self.active_start_hour_ist >= 24 {
            return Err(GovernorError::InvalidUserLimits(format!(
                "active_start_hour_ist {} outside 0..=23",
                self.active_start_hour_ist
            )));
        }
        if self.storage_share_gb == 0 || self.storage_share_gb > HARD_MAX_STORAGE_SHARE_GB {
            return Err(GovernorError::InvalidUserLimits(format!(
                "storage_share_gb {} outside 1..={HARD_MAX_STORAGE_SHARE_GB}",
                self.storage_share_gb
            )));
        }
        Ok(())
    }

    /// Also validates that allocating `storage_share_gb` leaves the device's free-space safety floors intact.
    pub fn validate_with_disk(
        &self,
        disk_total_mb: u64,
        disk_free_mb: u64,
    ) -> Result<(), GovernorError> {
        self.validate()?;
        let requested_mb = u64::from(self.storage_share_gb) * 1024;
        let remaining_mb = disk_free_mb.saturating_sub(requested_mb);
        if disk_total_mb == 0
            || remaining_mb < MIN_FREE_DISK_MB
            || u128::from(remaining_mb) * 100
                < u128::from(disk_total_mb) * u128::from(MIN_FREE_DISK_PCT)
        {
            return Err(GovernorError::InvalidUserLimits(format!(
                "storage_share_gb {} leaves insufficient free headroom ({remaining_mb} MiB)",
                self.storage_share_gb
            )));
        }
        Ok(())
    }

    /// Hard guardrail: bulk cellular CDN sharing is strictly blocked on capped 4G plans.
    #[inline]
    pub const fn allows_cellular_cdn(&self) -> bool {
        !matches!(self.plan, UserDataPlan::Capped4g)
    }
}

/// Deterministic, integer-only output from the local "Your Phone Pays for You" advisor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarningsAdvisorEstimate {
    pub cellular_cdn_allowed: bool,
    pub est_daily_paise_low: u64,
    pub est_daily_paise_high: u64,
    pub est_monthly_paise_low: u64,
    pub est_monthly_paise_high: u64,
    pub recharge_coverage_pct: u32,
    pub advisory_message: String,
}

/// Computes an honest, conservative daily/monthly INR earnings band using integer math (`u128`).
pub fn estimate_monthly_earnings(
    cfg: &UserNodeLimitsConfig,
    rate_paise_per_gib: u64,
    monthly_recharge_rupees: u32,
) -> Result<EarningsAdvisorEstimate, GovernorError> {
    cfg.validate()?;
    if rate_paise_per_gib == 0 || rate_paise_per_gib > MAX_ESTIMATOR_RATE_PAISE_PER_GIB {
        return Err(GovernorError::InvalidUserLimits(format!(
            "rate_paise_per_gib {rate_paise_per_gib} outside 1..={MAX_ESTIMATOR_RATE_PAISE_PER_GIB}"
        )));
    }

    if !cfg.allows_cellular_cdn() {
        return Ok(EarningsAdvisorEstimate {
            cellular_cdn_allowed: false,
            est_daily_paise_low: 0,
            est_daily_paise_high: 0,
            est_monthly_paise_low: 0,
            est_monthly_paise_high: 0,
            recharge_coverage_pct: 0,
            advisory_message: "Cellular CDN paused on capped 4G plan to protect your data pack — switch to Wi-Fi or Unlimited 5G to earn.".to_string(),
        });
    }

    // Effective availability scaling: >= 8 idle hours unlocks full daily cap factor (100%);
    // fewer hours scale linearly (hours * 100 / 8, capped at 100%).
    let hour_factor_pct = u128::from((cfg.active_hours_per_day.min(8)) as u32) * 100 / 8;
    let cap_mb = u128::from(cfg.daily_data_cap_mb);
    let rate = u128::from(rate_paise_per_gib);

    // Conservative utilization band: 65% (low) to 95% (high) of available daily cap.
    // Convert MiB -> GiB accurately via integer division by 1024.
    let daily_low = (cap_mb * hour_factor_pct * 65 * rate) / (100 * 100 * 1024);
    let daily_high = (cap_mb * hour_factor_pct * 95 * rate) / (100 * 100 * 1024);
    let monthly_low = daily_low * 30;
    let monthly_high = daily_high * 30;

    let recharge_paise = u128::from(monthly_recharge_rupees) * 100;
    let coverage_pct = if recharge_paise > 0 {
        ((monthly_high * 100) / recharge_paise).min(u128::from(u32::MAX)) as u32
    } else {
        0
    };

    let advisory_message = if coverage_pct >= 100 {
        format!("Estimated earnings can cover ~{coverage_pct}% of your ₹{monthly_recharge_rupees} monthly plan.")
    } else if monthly_recharge_rupees > 0 {
        format!("Estimated earnings offset ~{coverage_pct}% of your ₹{monthly_recharge_rupees} monthly plan — connect idle Wi-Fi or more hours to earn more.")
    } else {
        "Active and ready to earn verified payouts on Wi-Fi / Unlimited 5G.".to_string()
    };

    Ok(EarningsAdvisorEstimate {
        cellular_cdn_allowed: true,
        est_daily_paise_low: daily_low.min(u128::from(u64::MAX)) as u64,
        est_daily_paise_high: daily_high.min(u128::from(u64::MAX)) as u64,
        est_monthly_paise_low: monthly_low.min(u128::from(u64::MAX)) as u64,
        est_monthly_paise_high: monthly_high.min(u128::from(u64::MAX)) as u64,
        recharge_coverage_pct: coverage_pct,
        advisory_message,
    })
}
