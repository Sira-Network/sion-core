use civic_cvm_npu::prelude::*;
use civic_swarm_governor::prelude::*;
use civic_types::prelude::*;
use serde_json::json;
use sha2::{Digest, Sha256};

#[test]
fn test_22_scheduled_indian_languages_and_kannada_hindi_tamil_voice_to_ticket() {
    assert_eq!(IndicLanguage::ALL_SCHEDULED_22.len(), 22);

    let reg = bengaluru_bootstrap_register();
    let asr = DeterministicRuleBasedAsrMock;

    // 1. Kannada citizen holds-to-speak a 7-second sewage overflow complaint in Ward 148!
    let kannada_audio = "ನಮ್ಮ ಶಾಲೆಯ ಮುಂದೆ ಒಳಚರಂಡಿ ನೀರು ತುಂಬಿ ಹರಿಯುತ್ತಿದೆ".as_bytes();
    let audio_sha = hex::encode(Sha256::digest(kannada_audio));

    let voice = NipA0VoiceComplaint {
        voice_event_id_hex: "f1".repeat(32),
        ward_id: "IN-KA-BLR-W148".to_string(),
        geohash_7: "tdr1v9q".to_string(),
        language_hint: IndicLanguage::Kannada,
        duration_ms: 7_200,
        audio_mime_type: "audio/opus".to_string(),
        audio_blossom_sha256_hex: audio_sha,
        waveform_bars: vec![15, 48, 92, 65, 30],
        companion_photo_sha256_hex: None,
        companion_photo_dhash_hex: None,
        recorded_at_utc: 1_766_041_200,
    };

    let zk_ref = ZkResidencyProofRef {
        circuit_id: "zk_residency_nullifier_v2".to_string(),
        ward_merkle_root_hex: "11".repeat(32),
        issue_nullifier_hex: "22".repeat(32),
        ultraplonk_proof_hex: "33".repeat(64),
    };

    let (tx, ticket) =
        draft_issue_from_voice_complaint(&voice, kannada_audio, &asr, &reg, zk_ref.clone())
            .expect("Kannada voice note converts to statutory sewage ticket");
    assert_eq!(tx.detected_language, IndicLanguage::Kannada);
    assert_eq!(ticket.statutory_rule_id, "INFRA_SEWAGE_001");
    assert_eq!(ticket.jurisdictions.len(), 2); // BWSSB + BBMP Health auto-bound!

    // 2. Hindi pothole voice complaint (`सड़क पर बड़ा गड्ढा है`) -> maps to `INFRA_POTHOLE_002`
    let hindi_audio = "मुख्य सड़क पर बहुत बड़ा गड्ढा खुला पड़ा है".as_bytes();
    let hindi_voice = NipA0VoiceComplaint {
        language_hint: IndicLanguage::Hindi,
        audio_blossom_sha256_hex: hex::encode(Sha256::digest(hindi_audio)),
        ..voice.clone()
    };
    let (_, hindi_ticket) =
        draft_issue_from_voice_complaint(&hindi_voice, hindi_audio, &asr, &reg, zk_ref)
            .expect("Hindi pothole voice note converts to road ticket");
    assert_eq!(hindi_ticket.statutory_rule_id, "INFRA_POTHOLE_002");

    // 3. Reject > 15,000 ms voice notes
    let mut too_long = voice;
    too_long.duration_ms = 16_500;
    assert_eq!(
        too_long.validate(),
        Err(CvmNpuError::VoiceNoteTooLong {
            duration_ms: 16_500
        })
    );
}

#[test]
fn test_contextvm_cep8_paid_mcp_tools_governor_thermal_gate_and_cep41_backpressure() {
    let manifest = MobileNodeManifest {
        device_id: "galaxy-s26-blr-npu".to_string(),
        protocol_version: "2.0.0".to_string(),
        roles: NodeRole::WARD_CACHE | NodeRole::CVM_AI_WORKER,
        budget: ResourceBudget::default_flagship(), // max_thermal = 38.0 C (380 tenths)
        schedule: AvailabilityWindow::always_open(),
        geohash_shards: vec!["tdr1v".to_string()],
        webrtc_signal_relays: vec!["wss://relay.civic.example".to_string()],
        cashu_mint_url: "https://mint.civic.example".to_string(),
        nutzap_p2pk_pubkey: "02".to_string() + &"ab".repeat(32),
        paused_by_governor: false,
        updated_at_utc: 1_766_041_200,
    };

    let gov = CitizenGovernor::new(manifest.clone()).expect("governor");
    let mut server = ContextVmEdgeServer::new(
        "ee".repeat(32),
        gov,
        bengaluru_bootstrap_register(),
    );
    server.seed_ward_feed_cache(
        "tdr1v".to_string(),
        vec![r#"{"kind":30880,"id":"01"}"#.to_string()],
    );

    let cool_telemetry = DeviceTelemetrySnapshot {
        sampled_at_utc: 1_766_041_260,
        battery_pct: 80,
        is_charging: true,
        thermal_celsius_tenths: 345, // 34.5 C -> cool enough for NPU
        swarm_ram_used_mb: 110,
        storage_used_mb: 300,
        link_type: RadioLinkType::WifiUnmetered,
        estimated_task_network_bytes: 16 * 1024,
    };

    // Paid MCP call to `civic.voice.transcribe_to_ticket` (Tamil sewage complaint `சாக்கடை`)
    let mcp_req = McpJsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        id: "rpc-101".to_string(),
        caller_pubkey_hex: "99".repeat(32),
        cep8_nonce: "nonce-tamil-01".to_string(),
        tool_name: "civic.voice.transcribe_to_ticket".to_string(),
        params: json!({
            "lang": "ta-IN",
            "utterance_text": "தெருவில் சாக்கடை நீர் வழிகிறது"
        }),
        payment: Some(NutzapPaymentProof {
            nutzap_event_id_hex: "77".repeat(32),
            cashu_mint_url: manifest.cashu_mint_url.clone(),
            locked_p2pk_pubkey_hex: manifest.nutzap_p2pk_pubkey.clone(),
            proof_secret_sha256_hex: "88".repeat(32),
            amount: 5,
            unit: CurrencyUnit::Sat,
        }),
    };

    let resp1 = server
        .handle_mcp_request(&mcp_req, &cool_telemetry)
        .expect("NPU MCP call succeeds");
    assert!(!resp1.replayed_from_idempotent_cache);
    assert_eq!(resp1.result["statutory_rule_id"], "INFRA_SEWAGE_001");
    assert_eq!(server.settlement_ledger().total_earned_units(), 5);

    // Retry exact same CEP-8 call without payment -> free idempotent replay!
    let mut retry_req = mcp_req.clone();
    retry_req.payment = None;
    let resp2 = server
        .handle_mcp_request(&retry_req, &cool_telemetry)
        .expect("idempotent CEP-8 replay");
    assert!(resp2.replayed_from_idempotent_cache);
    assert_eq!(server.settlement_ledger().total_earned_units(), 5);

    // Heat phone to 37.5 C (within 0.8 C NPU headroom guard of 38.0 C) -> NPU rejected while cache still runs!
    let warm_telemetry = DeviceTelemetrySnapshot {
        thermal_celsius_tenths: 375,
        ..cool_telemetry
    };
    let mut new_npu_req = mcp_req;
    new_npu_req.cep8_nonce = "nonce-tamil-02".to_string();
    assert!(server.handle_mcp_request(&new_npu_req, &warm_telemetry).is_err());

    // CEP-41 Bounded Open-Ended Stream backpressure & stale eviction test
    let streams = server.streams_mut();
    streams.open_stream("st-ward148".to_string(), "tdr1v".to_string(), 1_000);
    // StreamOpen takes 1 slot out of 16; enqueue 15 FeedBundleChunks -> fills 16-frame cap
    for _ in 0..15 {
        let _ = streams
            .enqueue_feed_chunk("st-ward148", vec!["{}".to_string()], 9450, 1_010)
            .expect("enqueue within bound");
    }
    assert!(matches!(
        streams.enqueue_feed_chunk("st-ward148", vec!["{}".to_string()], 9450, 1_010),
        Err(CvmNpuError::StreamOutboundBufferFull { .. })
    ));

    // Prune stale stream after > 120s inactivity
    let evicted = streams.prune_stale_streams(1_200);
    assert_eq!(evicted, vec!["st-ward148".to_string()]);
    assert_eq!(streams.active_stream_count(), 0);
}

#[test]
fn test_binary_opus_audio_with_transcript_hint_creates_ticket_and_fails_closed_on_tamper() {
    let reg = bengaluru_bootstrap_register();
    // Non-UTF-8 bytes standing in for a real Opus/WebM recording.
    let audio: Vec<u8> = (0..2048_u32).map(|i| (i.wrapping_mul(131) % 251) as u8 | 0x80).collect();
    assert!(std::str::from_utf8(&audio).is_err());
    let sha = hex::encode(Sha256::digest(&audio));

    let voice = NipA0VoiceComplaint {
        voice_event_id_hex: sha.clone(),
        ward_id: "IN-KA-BLR-W148".to_string(),
        geohash_7: "tdr1v9q".to_string(),
        language_hint: IndicLanguage::Kannada,
        duration_ms: 6_200,
        audio_mime_type: "audio/webm".to_string(),
        audio_blossom_sha256_hex: sha,
        waveform_bars: vec![25, 60, 85, 45, 20],
        companion_photo_sha256_hex: None,
        companion_photo_dhash_hex: None,
        recorded_at_utc: 1_766_041_200,
    };
    let zk_ref = ZkResidencyProofRef {
        circuit_id: "zk_residency_nullifier_v2".to_string(),
        ward_merkle_root_hex: "11".repeat(32),
        issue_nullifier_hex: "22".repeat(32),
        ultraplonk_proof_hex: "33".repeat(64),
    };

    let engine = TranscriptHintAsrEngine {
        transcript_hint: Some("ನಮ್ಮ ಶಾಲೆಯ ಮುಂದೆ ಒಳಚರಂಡಿ ನೀರು ತುಂಬಿ ಹರಿಯುತ್ತಿದೆ"),
    };
    let (_, ticket) =
        draft_issue_from_voice_complaint(&voice, &audio, &engine, &reg, zk_ref.clone())
            .expect("binary audio + hint -> sewage ticket");
    assert_eq!(ticket.statutory_rule_id, "INFRA_SEWAGE_001");

    // No hint + opaque audio still yields a valid (neutral) ticket instead of crashing.
    let no_hint = TranscriptHintAsrEngine::default();
    assert!(draft_issue_from_voice_complaint(&voice, &audio, &no_hint, &reg, zk_ref.clone()).is_ok());

    // Tamper one byte -> SHA-256 mismatch -> fail closed.
    let mut tampered = audio.clone();
    tampered[10] ^= 0x01;
    let err = draft_issue_from_voice_complaint(&voice, &tampered, &engine, &reg, zk_ref.clone())
        .expect_err("tampered audio must be rejected");
    assert!(matches!(err, CvmNpuError::AsrInferenceFailure(_)));

    // Oversized audio is rejected before hashing work.
    let big = vec![0x80_u8; MAX_VOICE_AUDIO_BYTES + 1];
    let big_voice = NipA0VoiceComplaint {
        audio_blossom_sha256_hex: hex::encode(Sha256::digest(&big)),
        ..voice.clone()
    };
    assert!(draft_issue_from_voice_complaint(&big_voice, &big, &engine, &reg, zk_ref).is_err());

    // Over-long hint is truncated, never unbounded.
    let long_hint = "ಒಳಚರಂಡಿ ".repeat(500);
    let long_engine = TranscriptHintAsrEngine {
        transcript_hint: Some(&long_hint),
    };
    let tx = long_engine
        .transcribe_and_translate(&voice, &audio)
        .expect("long hint ok");
    assert!(tx.vernacular_transcript.chars().count() <= MAX_TRANSCRIPT_CHARS);
}
