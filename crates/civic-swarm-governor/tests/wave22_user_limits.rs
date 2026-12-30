use civic_swarm_governor::prelude::*;

#[test]
fn hard_ceilings_reject_unsafe_thermal_and_battery() {
    let mut hot = UserNodeLimitsConfig::from_preset(UserNodePreset::HighEarning, UserDataPlan::Unlimited5g);
    hot.max_thermal_tenths_c = 450; // 45.0 C must fail closed
    assert!(matches!(hot.validate(), Err(GovernorError::InvalidUserLimits(_))));

    let mut drain = UserNodeLimitsConfig::from_preset(UserNodePreset::Optimal, UserDataPlan::FiberWifi);
    drain.min_battery_pct = 5; // 5% battery floor must fail closed
    assert!(matches!(drain.validate(), Err(GovernorError::InvalidUserLimits(_))));

    // Disk headroom safety check: 128 GiB total, 20 GiB free, requesting 10 GiB leaves 10 GiB (<15% of 128 = 19.2 GiB)
    let ok = UserNodeLimitsConfig::from_preset(UserNodePreset::Optimal, UserDataPlan::FiberWifi);
    assert!(ok.validate_with_disk(128 * 1024, 20 * 1024).is_err());
    assert!(ok.validate_with_disk(128 * 1024, 40 * 1024).is_ok());
}

#[test]
fn capped_4g_blocks_cellular_cdn_and_warns_user() {
    let cfg = UserNodeLimitsConfig::from_preset(UserNodePreset::HighEarning, UserDataPlan::Capped4g);
    assert!(!cfg.allows_cellular_cdn());
    let est = estimate_monthly_earnings(&cfg, 200, 349).expect("estimate ok");
    assert!(!est.cellular_cdn_allowed);
    assert_eq!(est.est_daily_paise_low, 0);
    assert_eq!(est.est_daily_paise_high, 0);
    assert_eq!(est.est_monthly_paise_high, 0);
    assert_eq!(est.recharge_coverage_pct, 0);
    assert!(est.advisory_message.contains("capped 4G"));
}

#[test]
fn auto_rickshaw_unlimited_5g_covers_349_recharge() {
    // 10 GiB/day, 10 idle hrs/day, ₹2/GiB (200 paise/GiB), ₹349 monthly recharge
    let cfg = UserNodeLimitsConfig {
        preset: UserNodePreset::HighEarning,
        plan: UserDataPlan::Unlimited5g,
        daily_data_cap_mb: 10 * 1024,
        active_hours_per_day: 10,
        active_start_hour_ist: 8,
        storage_share_gb: 20,
        max_thermal_tenths_c: 385,
        min_battery_pct: 20,
    };
    let est = estimate_monthly_earnings(&cfg, 200, 349).expect("estimate ok");
    assert!(est.cellular_cdn_allowed);
    assert!(est.est_monthly_paise_low > 34_900, "low band should exceed ₹349");
    assert!(est.est_monthly_paise_high > est.est_monthly_paise_low);
    assert!(est.recharge_coverage_pct >= 150, "expected >=150% coverage, got {}", est.recharge_coverage_pct);
}
