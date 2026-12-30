use civic_types::prelude::*;
use k256::schnorr::SigningKey;
use serde_json::json;

#[test]
fn test_bengaluru_geohash_and_nine_cell_ring_vector() {
    let gh = encode_geohash(12.9716, 77.5946, 7).expect("valid Bengaluru coordinates");
    assert_eq!(gh, "tdr1v9q");

    let ring = nine_cell_neighborhood(&gh).expect("valid 9-cell ring");
    assert_eq!(
        ring,
        [
            "tdr1v9q", "tdr1v9w", "tdr1v9x", "tdr1v9r", "tdr1v9p", "tdr1v9n", "tdr1v9j",
            "tdr1v9m", "tdr1v9t"
        ]
    );

    // Distance between center cell and northern neighbor is ~153 meters (< 200m BLE PoP threshold)
    let c0 = decode_geohash_center(ring[0].as_str()).expect("center");
    let c_north = decode_geohash_center(ring[1].as_str()).expect("north");
    let dist_m = haversine_meters(c0, c_north);
    assert!(dist_m > 140.0 && dist_m < 165.0, "unexpected distance {dist_m}");
}

#[test]
fn test_rfc8785_jcs_and_cep8_invocation_vector() {
    let params = json!({
        "ward": "IN-KA-BLR-W148",
        "limit": 20,
        "geohash": "tdr1v9q",
        "include_ads": true
    });
    let canonical = canonicalize_jcs(&params).expect("JCS canonicalization");
    assert_eq!(
        canonical,
        r#"{"geohash":"tdr1v9q","include_ads":true,"limit":20,"ward":"IN-KA-BLR-W148"}"#
    );

    let caller = "aa".repeat(32);
    let digest = cep8_invocation_hash("civic.feed.bundle", &caller, "nonce-001", &params)
        .expect("CEP-8 hash");
    assert_eq!(
        hex::encode(digest),
        "f11d3671cdb9817c2a5e96cb7030ac251544a8d59f9c8a431f9686fe09cdbc1f"
    );
}

#[test]
fn test_128_byte_compact_cosign_and_merkle_proofs() {
    let p0 = [0x11_u8; 128];
    let p1 = [0x22_u8; 128];
    let p2 = [0x33_u8; 128];
    let leaves = [p0, p1, p2];

    let root = compute_cosign_merkle_root(&leaves);
    assert_eq!(
        hex::encode(root),
        "aae41c5177aca032e7d4a09235935ef2a0ade99d8a8c342fb3e4f12d6e5b1d86"
    );

    for idx in 0..leaves.len() {
        let proof = build_merkle_inclusion_proof(&leaves, idx).expect("build proof");
        assert!(verify_merkle_inclusion_proof(&leaves[idx], &proof, &root));
    }

    // Real BIP-340 Schnorr signing & wire roundtrip in exact 128 bytes
    let sk = SigningKey::from_slice(&[0x42_u8; 32]).expect("valid secret key");
    let issue_digest = [0x99_u8; 32];
    let pkt = CompactCosignWire::sign_new(
        &sk,
        &issue_digest,
        [0xAB_u8; 20],
        1_766_041_200,
        "tdr1v9q",
        0x01,
    )
    .expect("sign compact cosign");

    let wire = pkt.to_wire_bytes();
    assert_eq!(wire.len(), 128);
    let decoded = CompactCosignWire::from_wire_bytes(&wire).expect("decode 128B wire");
    decoded
        .verify_signature(&issue_digest)
        .expect("valid BIP-340 Schnorr signature");
}

#[test]
fn test_250_byte_in865_lora_vmn_frame_codec() {
    let sk = SigningKey::from_slice(&[0x55_u8; 32]).expect("valid secret key");
    let frame = LoRaVmnTicketFrame::sign_new(
        &sk,
        1_766_041_200,
        "tdr1v9q",
        "INFRA_SEWAGE_001",
        [0xAA_u8; 32],
        [0xBB_u8; 8],
        [0xCC_u8; 24],
        "Main drain overflow outside Ward 148 school gate".to_string(),
    )
    .expect("sign LoRa frame");

    let encoded = frame.to_bytes().expect("encode LoRa bytes");
    assert!(
        encoded.len() <= 250,
        "LoRa frame exceeded 250B: {}",
        encoded.len()
    );

    let verified = LoRaVmnTicketFrame::from_bytes_verified(&encoded).expect("verify LoRa frame");
    assert_eq!(verified.rule_id_str(), "INFRA_SEWAGE_001");
    assert_eq!(
        verified.summary_utf8,
        "Main drain overflow outside Ward 148 school gate"
    );

    // Every statutory rule in bengaluru_bootstrap_register must fit & round-trip in <= 250B
    for rule in bengaluru_bootstrap_register().rules {
        let f = LoRaVmnTicketFrame::sign_new(
            &sk,
            1_766_041_201,
            "tdr1v9w",
            &rule.rule_id,
            [0x11_u8; 32],
            [0x22_u8; 8],
            [0x33_u8; 24],
            "Street drain test".to_string(),
        )
        .expect("sign bootstrap rule LoRa frame");
        let wire = f.to_bytes().expect("encode bootstrap rule frame");
        assert!(wire.len() <= 250);
        let decoded = LoRaVmnTicketFrame::from_bytes_verified(&wire).expect("decode rule frame");
        assert_eq!(decoded.rule_id_str(), rule.rule_id);
    }
}

#[test]
fn test_mobile_manifest_overnight_window_and_roundtrip() {
    let manifest = MobileNodeManifest {
        device_id: "pixel9-ward148-node".to_string(),
        protocol_version: "2.0.0".to_string(),
        roles: NodeRole::WARD_CACHE | NodeRole::FROSTR_GUARDIAN | NodeRole::BLOSSOM_MIRROR,
        budget: ResourceBudget::default_flagship(),
        schedule: AvailabilityWindow {
            start_minute_utc: 22 * 60, // 22:00 UTC
            end_minute_utc: 6 * 60,    // 06:00 UTC overnight wrap
            active_weekdays_mask: 0x7F,
        },
        geohash_shards: vec!["tdr1v".to_string()],
        webrtc_signal_relays: vec!["wss://relay.civic.example".to_string()],
        cashu_mint_url: "https://mint.civic.example".to_string(),
        nutzap_p2pk_pubkey: "02".to_string() + &"ab".repeat(32),
        paused_by_governor: false,
        updated_at_utc: 1_766_041_200,
    };

    // 2026-12-18 23:30:00 UTC -> inside 22:00..06:00 window
    assert!(manifest.schedule.is_open_at(1_766_100_600));
    // 2026-12-18 12:00:00 UTC -> outside 22:00..06:00 window
    assert!(!manifest.schedule.is_open_at(1_766_059_200));

    let json_payload = manifest.to_event_content_json().expect("serialize 33885");
    let parsed = MobileNodeManifest::from_event_content_json(33885, &json_payload)
        .expect("deserialize 33885");
    assert_eq!(parsed, manifest);
    assert!(MobileNodeManifest::from_event_content_json(30166, &json_payload).is_err());
}

#[test]
fn test_accountability_traps_and_chi_silence_and_fraud_penalties() {
    let reg = bengaluru_bootstrap_register();
    reg.validate().expect("bootstrap legal register valid");

    let samples = [
        // Silent SLA breach (24h overdue on weight 5.0 -> 5 * 24 * 2.0 = 240 penalty)
        ChiTicketSample {
            severity_weight: 5.0,
            elapsed_hours: 96.0,
            sla_hours: 72.0,
            stage: IssueStage::BreachedEscalated,
            official_silent: true,
        },
        // Fraudulent closure vetoed by neighbors (weight 4.0, 96h SLA -> floor 48h * 4 * 3.0 = 576 penalty)
        ChiTicketSample {
            severity_weight: 4.0,
            elapsed_hours: 80.0,
            sla_hours: 96.0,
            stage: IssueStage::FlaggedFraudulent,
            official_silent: false,
        },
    ];

    let chi = ChiBreakdown::compute(&samples, 100.0);
    assert_eq!(chi.raw_penalty_points, 816.0);
    assert_eq!(chi.chi_score, 91.84);
    assert_eq!(chi.silent_breach_count, 1);
    assert_eq!(chi.fraudulent_closure_count, 1);
}

#[test]
fn test_ad_campaign_payout_split_and_local_matching() {
    let split = AdPayoutSplit::default_civic_split();
    split.validate().expect("10_000 bps");
    assert_eq!(split.allocate_amount(101), (40, 40, 21));

    let ad = CivicAdCampaign {
        campaign_id: "ad-indiranagar-bakery-01".to_string(),
        advertiser_name: "Corner Filter Coffee".to_string(),
        headline: "Fresh morning filter coffee".to_string(),
        body_copy: "20% of ad spend funds Ward 148 pothole repairs.".to_string(),
        call_to_action_url: "https://coffee.example".to_string(),
        creative_blossom_sha256_hex: None,
        target_geohash_prefixes: vec!["tdr1v".to_string()],
        target_topic_tags: vec!["civic".to_string(), "coffee".to_string()],
        min_viewer_wot_score: 40,
        payout_per_verified_view: 25,
        currency_unit: CurrencyUnit::Sat,
        cashu_mint_url: "https://mint.civic.example".to_string(),
        split,
        ward_zap_goal_id_hex: None,
        expires_at_utc: 1_800_000_000,
    };

    assert!(ad.matches_local_reader(
        "tdr1v9q",
        &["Coffee".to_string()],
        65,
        1_766_041_200
    ));
    // Low WoT bot rejected locally
    assert!(!ad.matches_local_reader(
        "tdr1v9q",
        &["Coffee".to_string()],
        15,
        1_766_041_200
    ));
}
