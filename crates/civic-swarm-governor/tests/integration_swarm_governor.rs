use civic_swarm_governor::policy_gate::ANDROID15_FGS_MAX_SAFE_SECS_24H;
use civic_swarm_governor::prelude::*;
use civic_types::prelude::*;
use serde_json::json;

fn sample_manifest() -> MobileNodeManifest {
    MobileNodeManifest {
        device_id: "oneplus13-blr-w148".to_string(),
        protocol_version: "2.0.0".to_string(),
        roles: NodeRole::WARD_CACHE
            | NodeRole::FROSTR_GUARDIAN
            | NodeRole::CVM_AI_WORKER
            | NodeRole::BLE_MESH_MULE,
        budget: ResourceBudget {
            storage_quota_mb: 2048,
            min_battery_pct: 35,
            run_when_charging: true,
            max_thermal_celsius_tenths: 380, // 38.0 C
            max_ram_mb: 256,
            network_mode: NetworkMode::MeteredWithDailyCapMb(50),
        },
        schedule: AvailabilityWindow::always_open(),
        geohash_shards: vec!["tdr1v".to_string()],
        webrtc_signal_relays: vec!["wss://relay.civic.example".to_string()],
        cashu_mint_url: "https://mint.civic.example".to_string(),
        nutzap_p2pk_pubkey: "02".to_string() + &"ab".repeat(32),
        paused_by_governor: false,
        updated_at_utc: 1_766_041_200,
    }
}

#[test]
fn test_thermal_hysteresis_charging_override_and_blackout_ble_survival() {
    let mut gov = CitizenGovernor::new(sample_manifest()).expect("init governor");

    // 1. Cool phone (35.0 C), 25% battery BUT actively charging -> admitted!
    let mut snap = DeviceTelemetrySnapshot {
        sampled_at_utc: 1_766_041_260,
        battery_pct: 25,
        is_charging: true,
        thermal_celsius_tenths: 350,
        swarm_ram_used_mb: 96,
        storage_used_mb: 400,
        link_type: RadioLinkType::WifiUnmetered,
        estimated_task_network_bytes: 64 * 1024,
    };
    let d1 = gov.evaluate_telemetry(&snap);
    assert!(d1.admitted_roles.contains(NodeRole::WARD_CACHE));
    assert!(d1.admitted_roles.contains(NodeRole::CVM_AI_WORKER));
    assert!(!gov.manifest().paused_by_governor);

    // 2. Temperature hits 38.2 C (>= 38.0 C ceiling) -> latches thermal pause & marks manifest dirty
    snap.thermal_celsius_tenths = 382;
    let d2 = gov.evaluate_telemetry(&snap);
    assert!(d2.admitted_roles.is_empty());
    assert!(d2.manifest_beacon_dirty);
    assert!(gov.manifest().paused_by_governor);

    // 3. Cooldown to 37.2 C (above 36.5 C hysteresis floor) -> stays latched so phone doesn't flap!
    snap.thermal_celsius_tenths = 372;
    let d3 = gov.evaluate_telemetry(&snap);
    assert!(d3.admitted_roles.is_empty());
    assert!(gov.is_thermally_latched());

    // 4. Cooldown reaches 36.5 C (38.0 - 1.5 C hysteresis) -> automatically resumes!
    snap.thermal_celsius_tenths = 365;
    let d4 = gov.evaluate_telemetry(&snap);
    assert!(d4.admitted_roles.contains(NodeRole::WARD_CACHE));
    assert!(d4.manifest_beacon_dirty);
    assert!(!gov.manifest().paused_by_governor);

    // 5. ISP Blackout (`OfflineRadioOnly`): IP roles pause, but `BLE_MESH_MULE` keeps running!
    snap.link_type = RadioLinkType::OfflineRadioOnly;
    let d5 = gov.evaluate_telemetry(&snap);
    assert_eq!(d5.admitted_roles, NodeRole::BLE_MESH_MULE);
}

#[test]
fn test_idempotent_cep8_nutzap_settlement_and_3way_ad_split() {
    let manifest = sample_manifest();
    let mut ledger = Cep8SettlementLedger::new(
        manifest.cashu_mint_url.clone(),
        manifest.nutzap_p2pk_pubkey.clone(),
    );

    let caller_pk = "cc".repeat(32);
    let params_a = json!({ "geohash": "tdr1v9q", "limit": 15 });
    // Same JSON fields in different key order -> identical RFC 8785 JCS & CEP-8 hash!
    let params_reordered = json!({ "limit": 15, "geohash": "tdr1v9q" });

    let nutzap = NutzapPaymentProof {
        nutzap_event_id_hex: "dd".repeat(32),
        cashu_mint_url: manifest.cashu_mint_url.clone(),
        locked_p2pk_pubkey_hex: manifest.nutzap_p2pk_pubkey.clone(),
        proof_secret_sha256_hex: "ee".repeat(32),
        amount: 12,
        unit: CurrencyUnit::Sat,
    };

    let fresh = ledger
        .settle_or_replay_cep8_call(
            NodeRole::WARD_CACHE,
            "civic.feed.bundle",
            &caller_pk,
            "inv-nonce-42",
            &params_a,
            10,
            Some(&nutzap),
            |_| json!({ "bundle_events": 15, "status": "ok" }),
        )
        .expect("fresh CEP-8 call succeeds");
    assert!(matches!(
        fresh,
        Cep8ExecutionOutcome::ExecutedFresh {
            credited_amount: 12,
            ..
        }
    ));
    assert_eq!(ledger.total_earned_units(), 12);

    // Simulated WebRTC drop: caller retries with `params_reordered` and `payment: None` -> free idempotent replay!
    let replay = ledger
        .settle_or_replay_cep8_call(
            NodeRole::WARD_CACHE,
            "civic.feed.bundle",
            &caller_pk,
            "inv-nonce-42",
            &params_reordered,
            10,
            None,
            |_| panic!("worker_fn must not re-run on idempotent CEP-8 replay"),
        )
        .expect("idempotent CEP-8 replay succeeds without double-charging");
    assert!(matches!(replay, Cep8ExecutionOutcome::ReplayedCached { .. }));
    assert_eq!(ledger.total_earned_units(), 12);

    // Local 3-way Ad Impression Split (40% viewer / 40% swarm phone / 20% Ward NIP-75 street bounty)
    let campaign = CivicAdCampaign {
        campaign_id: "ad-blr-solar-01".to_string(),
        advertiser_name: "Namma Rooftop Solar".to_string(),
        headline: "Cut apartment BESCOM bills".to_string(),
        body_copy: "20% funds Ward 148 drain repairs.".to_string(),
        call_to_action_url: "https://solar.example".to_string(),
        creative_blossom_sha256_hex: None,
        target_geohash_prefixes: vec!["tdr1v".to_string()],
        target_topic_tags: vec![],
        min_viewer_wot_score: 30,
        payout_per_verified_view: 50,
        currency_unit: CurrencyUnit::Sat,
        cashu_mint_url: manifest.cashu_mint_url,
        split: AdPayoutSplit::default_civic_split(),
        ward_zap_goal_id_hex: None,
        expires_at_utc: 1_800_000_000,
    };

    let ad_split = ledger
        .settle_local_ad_impression(&campaign, &"11".repeat(32), 1_766_041_200)
        .expect("settle ad impression");
    assert_eq!(
        (
            ad_split.viewer_amount,
            ad_split.swarm_node_amount,
            ad_split.ward_bounty_amount
        ),
        (20, 20, 10)
    );
    assert_eq!(ledger.earnings_for_role(NodeRole::WARD_CACHE), 32); // 12 CEP-8 + 20 Ad share
}

#[test]
fn test_android15_fgs_quota_ceiling() {
    let mut gov = CitizenGovernor::new(sample_manifest()).expect("init governor");
    let snap = DeviceTelemetrySnapshot {
        sampled_at_utc: 1_766_041_260,
        battery_pct: 80,
        is_charging: false,
        thermal_celsius_tenths: 340,
        swarm_ram_used_mb: 64,
        storage_used_mb: 256,
        link_type: RadioLinkType::WifiUnmetered,
        estimated_task_network_bytes: 16 * 1024,
    };

    // 1s below safe ceiling (5h 44m 59s) -> roles remain admitted
    let ok = gov.evaluate_telemetry_with_fgs(&snap, ANDROID15_FGS_MAX_SAFE_SECS_24H - 1);
    assert!(ok.admitted_roles.contains(NodeRole::WARD_CACHE));

    // At 5h 45m (20_700s) -> paused cleanly before OS 6h timeout
    let paused = gov.evaluate_telemetry_with_fgs(&snap, ANDROID15_FGS_MAX_SAFE_SECS_24H);
    assert_eq!(paused.admitted_roles, NodeRole::empty());
    assert_eq!(
        paused.pause_reasons,
        vec![PauseReason::Android15FgsQuotaReached {
            uptime_secs_24h: ANDROID15_FGS_MAX_SAFE_SECS_24H,
            max_safe_secs: ANDROID15_FGS_MAX_SAFE_SECS_24H,
        }]
    );
}
