use civic_router_transport::prelude::*;
use civic_swarm_governor::telemetry::RadioLinkType;
use civic_types::issue::LoRaVmnTicketFrame;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::elliptic_curve::Generate;
use k256::schnorr::SigningKey as SchnorrSigningKey;
use k256::SecretKey;

#[test]
fn test_nip77_negentropy_reconciliation_and_active_cache_censorship_quarantine() {
    let mut honest_witness = NegentropyStorageVector::new();
    let mut censoring_stage1_cache = NegentropyStorageVector::new();

    // Populate 40 identical standard notes on both nodes
    for i in 0..40_u8 {
        let rec = NegentropyRecord {
            timestamp_utc: 1_766_000_000 + u64::from(i) * 10,
            event_id: [i + 1; 32],
            is_critical_accountability_event: false,
        };
        honest_witness.insert(rec);
        censoring_stage1_cache.insert(rec);
    }

    // Add 2 breached Ward 148 `kind: 30880` civic accountability records ONLY to `honest_witness`
    // (simulating a Stage 1 cache server silently censoring embarrassing municipal tickets!)
    let censored_ticket_1 = NegentropyRecord {
        timestamp_utc: 1_766_000_205,
        event_id: [0xEE; 32],
        is_critical_accountability_event: true,
    };
    let censored_ticket_2 = NegentropyRecord {
        timestamp_utc: 1_766_000_355,
        event_id: [0xFF; 32],
        is_critical_accountability_event: true,
    };
    honest_witness.insert(censored_ticket_1);
    honest_witness.insert(censored_ticket_2);

    honest_witness.seal();
    censoring_stage1_cache.seal();

    let audit = audit_cache_for_censorship(
        "stage1-bootstrap-cache",
        &censoring_stage1_cache,
        &honest_witness,
        1,
    );
    assert!(audit.censorship_confirmed);
    assert_eq!(
        audit.omitted_critical_event_ids,
        vec![[0xEE; 32], [0xFF; 32]]
    );

    // Wire all 4 transport stages into `FailoverRouter`
    let mut router = FailoverRouter::new();
    router.register_endpoint(TransportEndpoint::new(
        "stage1-bootstrap-cache",
        TransportStage::Stage1FastCacheSwarm,
        "wss://cache.civic.example",
        Some("tdr1v".to_string()),
        28,
    ));
    router.register_endpoint(TransportEndpoint::new(
        "stage2-nip65-relay",
        TransportStage::Stage2Nip65OutboxRelays,
        "wss://strfry.independent.example",
        None,
        65,
    ));
    router.register_endpoint(TransportEndpoint::new(
        "stage3-citizen-phone-peer",
        TransportStage::Stage3WebRtcCitizenMesh,
        "webrtc://peer-ward148-nodeA",
        Some("tdr1v".to_string()),
        42,
    ));
    router.register_endpoint(TransportEndpoint::new(
        "stage4-bitchat-ble-lora",
        TransportStage::Stage4OfflineBlackoutRadio,
        "ble+in865://local-ward-mesh",
        Some("tdr1v".to_string()),
        180,
    ));

    let now_utc = 1_766_041_200_i64;
    // Initially Stage 1 wins (<50ms fast path)
    let r1 = router
        .select_route("tdr1v9q", RadioLinkType::WifiUnmetered, now_utc)
        .expect("route 1");
    assert_eq!(r1.active_stage, TransportStage::Stage1FastCacheSwarm);

    // Apply NIP-77 censorship audit -> Stage 1 quarantined for 24h; auto-fails over to Stage 2!
    router
        .apply_censorship_audit(&audit, now_utc)
        .expect("quarantine censoring cache");
    let r2 = router
        .select_route("tdr1v9q", RadioLinkType::WifiUnmetered, now_utc)
        .expect("route 2");
    assert_eq!(r2.active_stage, TransportStage::Stage2Nip65OutboxRelays);
    assert_eq!(r2.primary_endpoint_id, "stage2-nip65-relay");

    // Stage 2 suffers 3 consecutive ISP block timeouts -> circuit opens; auto-fails over to Stage 3 Citizen WebRTC Mesh!
    for _ in 0..3 {
        router
            .record_failure("stage2-nip65-relay", now_utc)
            .expect("record timeout");
    }
    let r3 = router
        .select_route("tdr1v9q", RadioLinkType::WifiUnmetered, now_utc)
        .expect("route 3");
    assert_eq!(r3.active_stage, TransportStage::Stage3WebRtcCitizenMesh);

    // Full ISP / cellular blackout (`OfflineRadioOnly`) -> auto-fails over to Stage 4 BLE + IN865 LoRa!
    let r4 = router
        .select_route("tdr1v9q", RadioLinkType::OfflineRadioOnly, now_utc)
        .expect("route 4 blackout");
    assert_eq!(r4.active_stage, TransportStage::Stage4OfflineBlackoutRadio);
}

#[test]
fn test_hardened_bitchat_schnorr_bound_ble_session_and_bloom_gossip() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let alice_id_sk = SchnorrSigningKey::from_slice(&[0x21; 32]).expect("alice id");
    let bob_id_sk = SchnorrSigningKey::from_slice(&[0x54; 32]).expect("bob id");
    let alice_eph_sk = SecretKey::generate_from_rng(&mut rng);
    let bob_eph_sk = SecretKey::generate_from_rng(&mut rng);

    let now_utc = 1_766_041_200_i64;
    let alice_ann = BitChatHandshakeAnnouncement::sign_new(
        &alice_id_sk,
        &alice_eph_sk,
        "tdr1v9q".to_string(),
        now_utc,
    )
    .expect("alice BLE announcement");
    let bob_ann = BitChatHandshakeAnnouncement::sign_new(
        &bob_id_sk,
        &bob_eph_sk,
        "tdr1v9w".to_string(),
        now_utc,
    )
    .expect("bob BLE announcement");

    // MitM tampering with Bob's ephemeral ECDH key is caught immediately by BIP-340 key binding!
    let mut mitm_ann = bob_ann.clone();
    let attacker_sk = SecretKey::generate_from_rng(&mut rng);
    mitm_ann.ephemeral_ecdh_sec1_hex = hex::encode(
        attacker_sk.public_key().to_sec1_point(true).as_bytes(),
    );
    assert!(
        establish_bitchat_ble_session(&alice_eph_sk, &alice_ann, &mitm_ann, -62, now_utc).is_err()
    );

    // Honest directional Noise-style BLE session
    let mut alice_sess =
        establish_bitchat_ble_session(&alice_eph_sk, &alice_ann, &bob_ann, -62, now_utc)
            .expect("alice session");
    let mut bob_sess =
        establish_bitchat_ble_session(&bob_eph_sk, &bob_ann, &alice_ann, -64, now_utc)
            .expect("bob session");

    let mut bloom = BleEventBloomFilter::new();
    let ev_id = [0x7B_u8; 32];
    bloom.insert_event_id(&ev_id);
    assert!(bloom.might_contain(&ev_id));

    let wire = alice_sess
        .encrypt_frame(&bloom.bits)
        .expect("encrypt BLE frame");
    let plain = bob_sess
        .decrypt_frame(&wire)
        .expect("decrypt BLE frame on Bob");
    assert_eq!(plain, bloom.bits);

    // Replay of the exact same BLE frame is rejected by monotonic counter enforcement!
    assert!(bob_sess.decrypt_frame(&wire).is_err());
}

#[test]
fn test_wpc_in865_lora_airtime_vectors_band_enforcement_and_duty_cycle_cap() {
    // 1. Reject non-Indian EU868 / US915 frequencies outside 865.000-868.000 MHz
    let mut bad_freq = In865LoRaModemConfig::default_in865_vmn();
    bad_freq.freq_hz = 915_000_000;
    assert_eq!(
        compute_sx1262_airtime_ms(&bad_freq, 190),
        Err(RouterTransportError::FrequencyOutsideIn865Band {
            freq_hz: 915_000_000
        })
    );

    // 2. Verify Semtech SX1262 SF9/BW125 CR4/5 Time-on-Air vectors
    let modem = In865LoRaModemConfig::default_in865_vmn();
    assert_eq!(compute_sx1262_airtime_ms(&modem, 128).expect("128B"), 677);
    assert_eq!(compute_sx1262_airtime_ms(&modem, 190).expect("190B"), 964);
    assert_eq!(compute_sx1262_airtime_ms(&modem, 250).expect("250B"), 1230);

    // 3. Priority queue + 2.5% CitizenEndNode (90,000 ms/hr) rolling duty-cycle enforcement
    let mut sched =
        In865LoRaScheduler::new(In865DutyRole::CitizenEndNode, modem).expect("init IN865 scheduler");

    let sk = SchnorrSigningKey::from_slice(&[0x39; 32]).expect("sk");
    let frame = LoRaVmnTicketFrame::sign_new(
        &sk,
        1_766_041_200,
        "tdr1v9q",
        "INFRA_SEWAGE_001",
        [0xAA; 32],
        [0xBB; 8],
        [0xCC; 24],
        "Panchayat drinking water pipe burst".to_string(),
    )
    .expect("sign LoRa ticket");
    let frame_bytes = frame.to_bytes().expect("encode <=250B");

    sched
        .enqueue_frame(
            "low-cosign-batch",
            LoRaTxPriority::CompactCosignBatch,
            vec![0x11; 128],
        )
        .expect("enqueue low");
    sched
        .enqueue_frame(
            "urgent-breach-ticket",
            LoRaTxPriority::StatutoryBreachOrEmergency,
            frame_bytes.clone(),
        )
        .expect("enqueue urgent");

    // Urgent statutory breach pops ahead of co-sign batch
    let first = sched
        .pop_next_authorized_tx(1_000_000)
        .expect("authorized")
        .expect("packet");
    assert_eq!(first.packet_id, "urgent-breach-ticket");

    // Fill the remaining 90,000 ms/hr end-node budget with 250-byte frames (1,230 ms each -> 73 frames = 89,790 ms)
    let mut t_ms = 1_002_000_u64;
    while sched.airtime_used_in_rolling_hour(t_ms) + 1230 <= 90_000 {
        sched
            .enqueue_frame(
                format!("fill-{t_ms}"),
                LoRaTxPriority::StandardCivicTicket,
                vec![0x22; 250],
            )
            .expect("enqueue fill");
        let _ = sched.pop_next_authorized_tx(t_ms).expect("tx within 2.5% cap");
        t_ms += 2_000;
    }

    // Next 250B frame (1,230 ms) exceeds 90,000 ms/hr WPC limit -> throttled!
    sched
        .enqueue_frame(
            "over-cap-frame",
            LoRaTxPriority::StandardCivicTicket,
            vec![0x33; 250],
        )
        .expect("enqueue over-cap");
    assert!(matches!(
        sched.pop_next_authorized_tx(t_ms),
        Err(RouterTransportError::DutyCycleBudgetExhausted { .. })
    ));

    // Advance clock > 1 hour (`3,600,001 ms`) -> sliding window expires old airtime and resumes!
    let resumed = sched
        .pop_next_authorized_tx(t_ms + 3_600_001)
        .expect("window rolled over")
        .expect("packet transmitted");
    assert_eq!(resumed.packet_id, "over-cap-frame");
}
