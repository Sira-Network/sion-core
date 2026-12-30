use base64::{engine::general_purpose::STANDARD, Engine as _};
use civic_accountability_engine::prelude::{
    sign_endorse_cause, sign_neighbor_verification_vote, sign_proximity_witness,
    sign_statute_untag_proof,
};
use civic_cashu_ads::nut10_p2pk::secret_to_compressed_sec1_hex;
use civic_cashu_ads::prelude::*;
use civic_ffi_core::prelude::*;
use civic_swarm_governor::prelude::{DeviceTelemetrySnapshot, RadioLinkType};
use civic_types::prelude::*;
use k256::schnorr::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn build_minimal_valid_webp() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(b"WEBP");
    body.extend_from_slice(b"VP8 ");
    body.extend_from_slice(&(4_u32).to_le_bytes());
    body.extend_from_slice(&[0x9D, 0x01, 0x2A, 0x00]);
    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_pothole_rgb(w: usize, h: usize, shift_x: isize) -> Vec<u8> {
    let mut buf = vec![0_u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let dx = (x as isize) - (18 + shift_x);
            let dy = (y as isize) - 16;
            let d2 = dx * dx + dy * dy;
            let v = if d2 < 81 {
                (35 + d2) as u8
            } else {
                (180 + ((x * 5 + y * 9) % 30)) as u8
            };
            let off = (y * w + x) * 3;
            buf[off] = v;
            buf[off + 1] = v;
            buf[off + 2] = v;
        }
    }
    buf
}

#[test]
fn test_end_to_end_13_crate_civic_platform_all_subsystems_and_18_rpc_ops() {
    let now_utc = 1_766_041_200_i64;
    let mut rt = CivicClientRuntime::new_cold_start(
        "IN-KA-BLR-W148".to_string(),
        "tdr1v9q".to_string(),
        512,
    )
    .expect("cold-start runtime");
    rt.configure_endpoints(None, Some("https://mint.civic.example".to_string()))
        .expect("trusted test mint");

    // 1. BJ Fogg < 2s Cold-Start 1-Tap NIP-88 Poll Vote
    let cold_vote = rt
        .cast_instant_coldstart_poll_vote(&"aa".repeat(32), "opt-fix-school-drain", now_utc)
        .expect("instant cold-start vote");
    verify_nip01_event(&cold_vote).expect("valid NIP-01 BIP-340 cold-start vote");

    // 2. Provision 2-of-3 + 3-of-5 FROSTR Threshold Identity + Dual-PIN Duress Vault + NIP-60 Wallet
    let citizen_npub_hex = rt
        .provision_citizen_vault_and_frostr("492817", "911000", 2)
        .expect("provision FROSTR + DualVaultStore");
    assert_eq!(citizen_npub_hex.len(), 64);

    // 3. Submit WebP Street Hazard Photo -> Scrubbed, Blossom-pinned, FROSTR-signed `kind: 30880`
    let webp = build_minimal_valid_webp();
    let rgb1 = build_pothole_rgb(36, 32, 0);
    let outcome1 = rt
        .submit_photo_civic_report(
            "INFRA_SEWAGE_001",
            "School gate sanitary manhole overflow".to_string(),
            "Raw sewage blocking school entrance for 4 days.".to_string(),
            "tdr1v9q",
            &webp,
            36,
            32,
            &rgb1,
            now_utc,
        )
        .expect("submit canonical photo report");
    assert_eq!(outcome1.action, "CREATED_CANONICAL_ISSUE");
    let issue_id = outcome1.created_issue_id.expect("created issue_id");
    let signed_issue_ev: Nip01SignedEvent = serde_json::from_str(
        &outcome1
            .signed_nostr_event_json
            .expect("signed NIP-01 JSON"),
    )
    .expect("parse Nip01SignedEvent");
    verify_nip01_event(&signed_issue_ev).expect("FROSTR 2-of-3 NIP-01 signature valid");

    // 4. Cross-border 9-cell deduplication (`tdr1v9w` -> prompts 1-tap 128B Merkle co-sign)
    let rgb2 = build_pothole_rgb(36, 32, 1);
    let outcome2 = rt
        .submit_photo_civic_report(
            "INFRA_SEWAGE_001",
            "Duplicate drain post".to_string(),
            "Same school gate drain.".to_string(),
            "tdr1v9w",
            &webp,
            36,
            32,
            &rgb2,
            now_utc + 15,
        )
        .expect("cross-border duplicate check");
    assert_eq!(outcome2.action, "PROMPT_ONE_TAP_COSIGN");

    let cosigner_sk = SigningKey::from_slice(&[0x33; 32]).expect("cosigner sk");
    let issue_digest: [u8; 32] = Sha256::digest(issue_id.as_bytes()).into();
    let cosign_pkt = CompactCosignWire::sign_new(
        &cosigner_sk,
        &issue_digest,
        [0x77; 20],
        (now_utc + 20) as u32,
        "tdr1v9w",
        1,
    )
    .expect("sign 128B cosign");
    let (new_count, _) = rt
        .ingest_compact_cosign_128b(&issue_id, &cosign_pkt.to_wire_bytes())
        .expect("ingest 128B cosign");
    assert_eq!(new_count, 2);

    // 5. Kannada Vernacular 15s Voice Report (`NIP-A0` -> IndicASR -> `INFRA_POTHOLE_002`)
    let kn_audio = "ಮುಖ್ಯ ರಸ್ತೆ ದೊಡ್ಡ ಗುಂಡಿ ಬಿದ್ದಿದೆ".as_bytes();
    let (voice_issue, voice_ev) = rt
        .submit_vernacular_voice_report(
            "kn-IN",
            "tdr1v9q",
            5_400,
            "audio/opus",
            kn_audio,
            now_utc + 30,
        )
        .expect("Kannada voice intake");
    assert_eq!(voice_issue.statutory_rule_id, "INFRA_POTHOLE_002");
    verify_nip01_event(&voice_ev).expect("FROSTR-signed voice issue valid");

    // 6. Attach 3 BLE RSSI Proximity Witnesses -> locks 72h Sakala Statutory SLA
    for w_i in 1..=3_u8 {
        let w_sk = SigningKey::from_slice(&[0x50 + w_i; 32]).expect("witness sk");
        let w_sig = sign_proximity_witness(
            &w_sk,
            &issue_id,
            hex::encode([0x90 + w_i; 32]),
            "tdr1v9q",
            -61,
            now_utc + 40,
        )
        .expect("sign BLE PoP");
        let st = rt
            .attach_ble_proximity_witness(&issue_id, w_sig, "tdr1v9q", now_utc + 60)
            .expect("attach BLE PoP");
        if w_i == 3 {
            assert_eq!(st, IssueStage::LockedSlaActive);
        }
    }

    // 7. Execute Traps 1, 2, 4, 5 + Statutory Breach RTI PDF + NIP-77 Censorship Quarantine
    let bbmp_sk = SigningKey::from_slice(&[0x61; 32]).expect("bbmp sk");
    let bwssb_sk = SigningKey::from_slice(&[0x62; 32]).expect("bwssb sk");
    rt.register_authorized_department_key(
        "BBMP_Ward_Health_Officer".to_string(),
        hex::encode(bbmp_sk.verifying_key().to_bytes()),
    );
    rt.register_authorized_department_key(
        "BWSSB_Executive_Engineer".to_string(),
        hex::encode(bwssb_sk.verifying_key().to_bytes()),
    );

    let untag = sign_statute_untag_proof(
        &bbmp_sk,
        &issue_id,
        "BBMP_Ward_Health_Officer",
        "Ward Health Officer".to_string(),
        "BWSSB Act Sec 62".to_string(),
        "BWSSB_Executive_Engineer".to_string(),
        now_utc + 120,
    )
    .expect("sign trap 1");
    rt.apply_trap1_statute_untag(&issue_id, "BBMP_Ward_Health_Officer", untag)
        .expect("apply trap 1");

    let st_t2 = rt
        .apply_trap2_bottleneck_desk(
            &issue_id,
            &hex::encode([0x62; 32]),
            "BWSSB_Executive_Engineer",
            "Chief_Accounts_Desk_East".to_string(),
            "BWSSB/2026/991".to_string(),
            now_utc + 240,
        )
        .expect("apply trap 2");
    assert_eq!(st_t2, IssueStage::BottleneckTagged);

    let breach_time = now_utc + 60 + 80 * 3600;
    let (scorecard, _) = rt
        .evaluate_ward_scorecard_and_cascades(100.0, breach_time)
        .expect("compile CHI scorecard");
    assert_eq!(scorecard.chi.breached_ticket_count, 1);

    let rti_export = rt
        .export_rti_pdf_and_syndication(
            &issue_id,
            "Bengaluru Civic Legal Clinic",
            "KA-LEGAL-901",
            "MG Road, Bengaluru",
            "https://civic.nsite.example",
            breach_time,
        )
        .expect("export RTI PDF");
    assert!(STANDARD
        .decode(&rti_export.pdf_base64)
        .expect("pdf")
        .starts_with(b"%PDF-1.4\n"));

    let opp_sk = SigningKey::from_slice(&[0x65; 32]).expect("opp sk");
    let endorse = sign_endorse_cause(
        &opp_sk,
        EndorseCausePayload {
            endorsement_id: "end-01".to_string(),
            target_issue_id: issue_id.clone(),
            ward_id: "IN-KA-BLR-W148".to_string(),
            endorser_role: "Opposition_Leader".to_string(),
            endorser_affiliation: "Civic Alliance".to_string(),
            public_pledge: "Site audit tomorrow morning".to_string(),
            verified_cosign_count_at_pledge: 2,
            endorsed_at_utc: breach_time + 10,
        },
    )
    .expect("sign endorse");
    rt.verify_trap5_endorse_cause(&issue_id, &endorse)
        .expect("verify trap 5");

    // NIP-77 Censorship Audit: Stage 1 cache omits `issue_id` -> quarantined to Stage 2!
    let audit = rt
        .audit_and_quarantine_censoring_cache("stage1-swarm-cache", &[], breach_time)
        .expect("audit censoring Stage 1");
    assert!(audit.censorship_confirmed);
    let post_audit_tick = rt
        .tick_hardware_and_router(&DeviceTelemetrySnapshot {
            sampled_at_utc: breach_time + 5,
            battery_pct: 80,
            is_charging: true,
            thermal_celsius_tenths: 345,
            swarm_ram_used_mb: 90,
            storage_used_mb: 120,
            link_type: RadioLinkType::WifiUnmetered,
            estimated_task_network_bytes: 1024,
        })
        .expect("tick post-audit");
    assert_eq!(post_audit_tick.active_transport_stage, 2);

    // 8. Local Merchant Ad Escrow (`kind: 30405`) -> 3-way NIP-61 Nutzap Split + NIP-75 Goal!
    let merch_sec1 = secret_to_compressed_sec1_hex(&[0x71; 32]).expect("merch p2pk");
    let swarm_sec1 = secret_to_compressed_sec1_hex(&[0x72; 32]).expect("swarm p2pk");
    let ward_sec1 = secret_to_compressed_sec1_hex(&[0x73; 32]).expect("ward p2pk");
    let goal_id = "dd".repeat(32);

    rt.register_local_ad_escrow(
        CivicAdCampaign {
            campaign_id: "ad-w148-solar".to_string(),
            advertiser_name: "Ward 148 Rooftop Solar".to_string(),
            headline: "Zero BESCOM Outage Backup".to_string(),
            body_copy: "20% repairs school gate drain.".to_string(),
            call_to_action_url: "https://solar.example".to_string(),
            creative_blossom_sha256_hex: None,
            target_geohash_prefixes: vec!["tdr1v".to_string()],
            target_topic_tags: vec!["civic".to_string()],
            min_viewer_wot_score: 40,
            payout_per_verified_view: 100,
            currency_unit: CurrencyUnit::Sat,
            cashu_mint_url: "https://mint.civic.example".to_string(),
            split: AdPayoutSplit::default_civic_split(),
            ward_zap_goal_id_hex: Some(goal_id.clone()),
            expires_at_utc: breach_time + 86_400,
        },
        500,
        merch_sec1,
        ward_sec1,
        "ee".repeat(32),
        Some(WardZapGoalPool::new(
            goal_id,
            issue_id.clone(),
            "IN-KA-BLR-W148".to_string(),
            "Emergency jetting machine rental".to_string(),
            20,
            CurrencyUnit::Sat,
            vec!["wss://relay.civic.example".to_string()],
        )),
    )
    .expect("register ad escrow");

    let _bundle = rt
        .match_and_settle_local_ad_view(
            "ad-w148-solar",
            &["civic".to_string()],
            75,
            &"ff".repeat(32),
            &swarm_sec1,
            breach_time + 20,
        )
        .expect("settle 3-way local ad impression");
    let w_sum = rt.wallet_summary();
    assert_eq!(w_sum.wallet_balance_sats, 40);
    assert_eq!(w_sum.active_ward_bounty_funded_sats, 20);

    // 9. Marmot MLS Whistleblower Room encrypt/decrypt roundtrip
    let _h_tag = rt
        .create_whistleblower_room("rwa-audit-room".to_string(), breach_time)
        .expect("create Marmot room");
    let mls_frame = rt
        .encrypt_marmot_room_message("rwa-audit-room", "Contractor invoice copy attached")
        .expect("encrypt Marmot frame");
    assert_eq!(mls_frame.to_nostr_tags()[0][0], "h");

    // 10. Trap 4 Official Repair + 3 Neighbor Approvals -> `Resolved` & archived in PrecedentArchive!
    rt.submit_official_resolution(
        &issue_id,
        &hex::encode([0x62; 32]),
        "BWSSB_Executive_Engineer",
        "ab".repeat(32),
        breach_time + 50,
    )
    .expect("submit repair");
    for v_i in 1..=3_u8 {
        let v_sk = SigningKey::from_slice(&[0x80 + v_i; 32]).expect("voter sk");
        let vote = sign_neighbor_verification_vote(
            &v_sk,
            &issue_id,
            hex::encode([0xC0 + v_i; 32]),
            "tdr1v9q",
            true,
            "cd".repeat(32),
            breach_time + 100,
        )
        .expect("sign approval");
        let st = rt
            .cast_trap4_neighbor_vote(&issue_id, vote)
            .expect("cast approval");
        if v_i == 3 {
            assert_eq!(st, IssueStage::Resolved);
        }
    }

    // 11. Stateful Governor Thermal Latch Hysteresis + UniFFI Handle JSON-RPC Dispatcher
    let hot_tick = rt
        .tick_hardware_and_router(&DeviceTelemetrySnapshot {
            sampled_at_utc: breach_time + 200,
            battery_pct: 70,
            is_charging: false,
            thermal_celsius_tenths: 385, // 38.5 C >= 38.0 C ceiling -> latches pause & signs kind:30166 beacon!
            swarm_ram_used_mb: 90,
            storage_used_mb: 120,
            link_type: RadioLinkType::WifiUnmetered,
            estimated_task_network_bytes: 1024,
        })
        .expect("hot tick");
    assert!(hot_tick.paused_by_governor);
    assert!(hot_tick.manifest_beacon_dirty);
    assert!(hot_tick.signed_manifest_event_json.is_some());

    // Persistent hysteresis: 37.2 C (> 36.5 C resume floor) MUST remain paused across ticks!
    let warm_tick = rt
        .tick_hardware_and_router(&DeviceTelemetrySnapshot {
            sampled_at_utc: breach_time + 230,
            battery_pct: 70,
            is_charging: false,
            thermal_celsius_tenths: 372,
            swarm_ram_used_mb: 90,
            storage_used_mb: 120,
            link_type: RadioLinkType::WifiUnmetered,
            estimated_task_network_bytes: 1024,
        })
        .expect("hysteresis hold tick");
    assert!(warm_tick.paused_by_governor);

    let ffi = CivicFfiHandle::new("IN-KA-BLR-W148".to_string(), "tdr1v9q".to_string(), 256)
        .expect("UniFFI handle");
    let rpc_out = ffi
        .dispatch_json_rpc(json!({ "op": "get_protocol_info" }).to_string())
        .expect("JSON-RPC dispatch");
    let parsed_rpc: Value = serde_json::from_str(&rpc_out).expect("parse RPC JSON");
    assert_eq!(parsed_rpc["protocol_version"], "2.0.0");
}

#[test]
fn test_self_diagnostics_all_13_engines_pass() {
    let report = CivicClientRuntime::run_self_diagnostics(1_766_041_200).expect("diagnostics run");
    let failing: Vec<_> = report
        .engines
        .iter()
        .filter(|e| !e.passed)
        .map(|e| format!("{}: {}", e.crate_name, e.detail))
        .collect();
    assert!(failing.is_empty(), "failing engines: {failing:?}");
    assert_eq!(report.total_engines, 14);
    assert_eq!(report.passed_engines, 14);
    assert!(report.all_passed);

    // Same thing through the JSON-RPC (WASM / UniFFI) path.
    let mut rt = CivicClientRuntime::new_cold_start("IN-KA-BLR-W148".to_string(), "tdr1v9q".to_string(), 64)
        .expect("rt");
    let out = dispatch_runtime_json_command(
        &mut rt,
        &json!({ "op": "run_self_diagnostics", "now_utc": 1_766_041_200_i64 }).to_string(),
    )
    .expect("rpc diagnostics");
    let v: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["passed_engines"], 14);
}

#[test]
fn test_coldstart_wallet_key_is_unique_and_not_the_curve_generator() {
    let a = CivicClientRuntime::new_cold_start("W".to_string(), "tdr1v9q".to_string(), 64).expect("a");
    let b = CivicClientRuntime::new_cold_start("W".to_string(), "tdr1v9q".to_string(), 64).expect("b");
    let ka = a.wallet_summary().nutzap_p2pk_pubkey_hex;
    let kb = b.wallet_summary().nutzap_p2pk_pubkey_hex;
    let generator = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    assert_eq!(ka.len(), 66);
    assert_ne!(ka, generator);
    assert_ne!(kb, generator);
    assert_ne!(ka, kb, "every device must get its own wallet key");
}

#[test]
fn test_endpoint_configuration_rejects_hostile_urls_all_or_nothing() {
    let mut rt = CivicClientRuntime::new_cold_start("W".to_string(), "tdr1v9q".to_string(), 64).expect("rt");
    let before_relay = rt.relay_url().to_string();
    let before_mint = rt.mint_url().to_string();

    for bad in [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://user:pw@evil.example/",
        "wss://exa mple.com/relay",
        "wss://",
        "",
        "ftp://example.com/",
    ] {
        assert!(
            rt.configure_endpoints(Some(bad.to_string()), None).is_err(),
            "relay must reject {bad:?}"
        );
    }
    // Valid relay + hostile mint => nothing changes.
    assert!(rt
        .configure_endpoints(
            Some("wss://relay.example.org/relay".to_string()),
            Some("javascript:alert(1)".to_string())
        )
        .is_err());
    assert_eq!(rt.relay_url(), before_relay);
    assert_eq!(rt.mint_url(), before_mint);

    let long = format!("wss://{}.example.org/", "a".repeat(300));
    assert!(rt.configure_endpoints(Some(long), None).is_err());

    rt.configure_endpoints(
        Some("wss://relay.example.org/relay".to_string()),
        Some("https://mint.example.org".to_string()),
    )
    .expect("valid endpoints accepted");
    assert_eq!(rt.relay_url(), "wss://relay.example.org/relay");
    assert_eq!(rt.mint_url(), "https://mint.example.org");
}

#[test]
fn test_vault_snapshot_survives_restart_and_duress_wipe_is_permanent() {
    let mut rt = CivicClientRuntime::new_cold_start("W".to_string(), "tdr1v9q".to_string(), 64).expect("rt");
    let npub = rt
        .provision_citizen_vault_and_frostr("492817", "911000", 2)
        .expect("provision");
    let snap = rt.export_vault_snapshot_json().expect("export");
    assert!(!snap.contains("492817") && !snap.contains("911000"));

    // "Restart": brand-new runtime restores the locked vault, primary PIN restores the SAME identity.
    let mut rt2 = CivicClientRuntime::new_cold_start("W".to_string(), "tdr1v9q".to_string(), 64).expect("rt2");
    rt2.import_vault_snapshot_json(&snap).expect("import");
    let st = rt2.unlock_vault_with_pin("492817", None).expect("unlock primary");
    assert_eq!(st.mode, "PRIMARY_CITIZEN");
    assert_eq!(st.active_npub_xonly_hex.as_deref(), Some(npub.as_str()));
    let ev = rt2
        .cast_instant_coldstart_poll_vote(&"bb".repeat(32), "opt", 1_766_041_200)
        .expect("vote signed by restored FROSTR identity");
    verify_nip01_event(&ev).expect("valid");
    assert_eq!(ev.pubkey, npub);

    // Duress PIN on a restored copy -> decoy, then the re-exported snapshot can never open primary again.
    let mut rt3 = CivicClientRuntime::new_cold_start("W".to_string(), "tdr1v9q".to_string(), 64).expect("rt3");
    rt3.import_vault_snapshot_json(&snap).expect("import");
    let d = rt3.unlock_vault_with_pin("911000", None).expect("duress");
    assert_eq!(d.mode, "DECOY_READ_ONLY");
    let after = rt3.export_vault_snapshot_json().expect("export after duress");

    let mut rt4 = CivicClientRuntime::new_cold_start("W".to_string(), "tdr1v9q".to_string(), 64).expect("rt4");
    rt4.import_vault_snapshot_json(&after).expect("import post-duress");
    assert!(rt4.unlock_vault_with_pin("492817", None).is_err(), "primary PIN must be dead forever");

    // Garbage / oversized snapshots are rejected.
    assert!(rt4.import_vault_snapshot_json("{}").is_err());
    assert!(rt4.import_vault_snapshot_json(&"x".repeat(5 * 1024 * 1024)).is_err());
}

#[test]
fn test_binary_voice_with_transcript_hint_via_rpc_and_tamper_fails() {
    let mut rt = CivicClientRuntime::new_cold_start("W".to_string(), "tdr1v9q".to_string(), 64).expect("rt");
    let audio: Vec<u8> = (0..900_u32).map(|i| (i.wrapping_mul(97) % 251) as u8 | 0x80).collect();
    let b64 = STANDARD.encode(&audio);
    let out = dispatch_runtime_json_command(
        &mut rt,
        &json!({
            "op": "submit_voice_report",
            "bcp47_lang": "hi-IN",
            "geohash_7": "tdr1v9q",
            "duration_ms": 5000,
            "audio_mime_type": "audio/webm",
            "audio_base64": b64,
            "transcript_hint": "मुख्य सड़क पर बड़ा गड्ढा है",
            "now_utc": 1_766_041_200_i64
        })
        .to_string(),
    )
    .expect("binary voice report");
    let v: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["issue"]["statutory_rule_id"], "INFRA_POTHOLE_002");
    // Legacy payload without transcript_hint still parses (serde default).
    let legacy = dispatch_runtime_json_command(
        &mut rt,
        &json!({
            "op": "submit_voice_report",
            "bcp47_lang": "kn-IN",
            "geohash_7": "tdr1v9q",
            "duration_ms": 5000,
            "audio_mime_type": "audio/opus",
            "audio_base64": STANDARD.encode("ಒಳಚರಂಡಿ ಒಡೆದಿದೆ".as_bytes()),
            "now_utc": 1_766_041_300_i64
        })
        .to_string(),
    )
    .expect("legacy voice payload");
    assert!(legacy.contains("INFRA_SEWAGE_001"));
}

#[test]
fn test_two_phone_marmot_mls_invite_join_encrypt_decrypt_and_replay_reject() {
    let now = 1_766_041_200_i64;
    let mut phone_a = CivicClientRuntime::new_cold_start("IN-KA-BLR-W148".into(), "tdr1v9q".into(), 64)
        .expect("phone A");
    let mut phone_b = CivicClientRuntime::new_cold_start("IN-KA-BLR-W148".into(), "tdr1v9q".into(), 64)
        .expect("phone B");

    let (_kp_id, kp_pub_json) = phone_b.create_marmot_key_package(now).expect("B key package");
    phone_a
        .create_whistleblower_room("rwa-chat-1".into(), now)
        .expect("A create room");
    let (epoch, _h_tag, _commit, welcome) = phone_a
        .invite_marmot_member("rwa-chat-1", &kp_pub_json, now + 1)
        .expect("A invite B");
    assert_eq!(epoch, 1);

    let (joined_room, joined_epoch, _, members) = phone_b
        .join_marmot_room_from_welcome(&welcome)
        .expect("B join from welcome");
    assert_eq!(joined_room, "rwa-chat-1");
    assert_eq!(joined_epoch, 1);
    assert_eq!(members, 2);

    let msg_ab = phone_a
        .encrypt_marmot_room_message("rwa-chat-1", "Hello from Phone A")
        .expect("A->B encrypt");
    let (_, plain_b) = phone_b
        .decrypt_marmot_room_message("rwa-chat-1", &msg_ab)
        .expect("B decrypt");
    assert_eq!(plain_b, "Hello from Phone A");
    assert!(phone_b.decrypt_marmot_room_message("rwa-chat-1", &msg_ab).is_err());

    let msg_ba = phone_b
        .encrypt_marmot_room_message("rwa-chat-1", "Reply from Phone B")
        .expect("B->A encrypt");
    let (_, plain_a) = phone_a
        .decrypt_marmot_room_message("rwa-chat-1", &msg_ba)
        .expect("A decrypt");
    assert_eq!(plain_a, "Reply from Phone B");
    assert!(phone_a.decrypt_marmot_room_message("rwa-chat-1", &msg_ba).is_err());
}

#[test]
fn test_remote_guardian_zero_share2_in_snapshot_split_sign_and_duress_revoke() {
    let mut rt = CivicClientRuntime::new_cold_start("IN-KA-BLR-W148".into(), "tdr1v9q".into(), 64)
        .expect("rt");
    let (npub, cloud_share, auth_hash, enroll_sig_hex) = rt
        .provision_vault_remote_guardian("Strong-Primary-Pass-2026!", "Quiet-Decoy-Pass-2026!", 2)
        .expect("remote provision");
    assert_eq!(enroll_sig_hex.len(), 128, "enroll_sig_hex must be 64-byte BIP-340 sig");
    let share2_hex = hex::encode(cloud_share.secret_share_bytes);

    let snap = rt.export_vault_snapshot_json().expect("export snapshot");
    assert!(!snap.contains(&share2_hex), "Share #2 must NEVER appear in phone snapshot");
    let parsed_snap: Value = serde_json::from_str(&snap).expect("parse snap");
    assert!(parsed_snap["frostr_cloud_share"].is_null(), "frostr_cloud_share must be null");

    let (got_npub, auth_tok) = rt.get_guardian_auth_token().expect("read auth token");
    assert_eq!(got_npub, npub);
    assert_eq!(hex::encode(Sha256::digest(auth_tok.as_bytes())), auth_hash);

    // Split signing using Guardian commitment + partial sig (no Share #2 on phone!)
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let (n_cloud, c_cloud) = civic_crypto_frostr::prelude::frost_round1_commit(&mut rng, &cloud_share)
        .expect("cloud r1");
    let (local_sid, pkg) = rt
        .frostr_remote_sign_begin(1_766_041_200, 1, vec![], "split signed post".into(), c_cloud)
        .expect("remote sign begin");
    let p_cloud = civic_crypto_frostr::prelude::frost_round2_sign(&cloud_share, n_cloud, &pkg)
        .expect("cloud r2");
    let ev = rt
        .frostr_remote_sign_finish(&local_sid, p_cloud)
        .expect("remote sign finish");
    assert_eq!(ev.pubkey, npub);
    verify_nip01_event(&ev).expect("2-of-2 remote BIP-340 sig valid");

    // Reusing local_session_id fails closed
    assert!(rt
        .frostr_remote_sign_finish(
            &local_sid,
            civic_crypto_frostr::prelude::PartialSignatureShare {
                participant: cloud_share.participant,
                z_scalar_bytes: [0; 32],
            }
        )
        .is_err());

    // Duress on active session returns auth token once so browser can revoke Guardian Share #2
    let duress = rt.unlock_vault_with_pin("Quiet-Decoy-Pass-2026!", None).expect("duress");
    assert_eq!(duress.mode, "DECOY_READ_ONLY");
    assert_eq!(duress.guardian_auth_token_for_revoke.as_deref(), Some(auth_tok.as_str()));
    assert!(rt.get_guardian_auth_token().is_err());
}

#[test]
fn test_dedup_index_persists_across_runtime_restart() {
    let webp = build_minimal_valid_webp();
    let rgb = build_pothole_rgb(36, 32, 0);
    let mut rt1 = CivicClientRuntime::new_cold_start("IN-KA-BLR-W148".into(), "tdr1v9q".into(), 64)
        .expect("rt1");
    let first = rt1
        .submit_photo_civic_report("INFRA_SEWAGE_001", "Drain".into(), "S".into(), "tdr1v9q", &webp, 36, 32, &rgb, 1_766_041_200)
        .expect("first report");
    assert_eq!(first.action, "CREATED_CANONICAL_ISSUE");
    let idx_json = rt1.export_dedup_index_json().expect("export dedup");

    let mut rt2 = CivicClientRuntime::new_cold_start("IN-KA-BLR-W148".into(), "tdr1v9q".into(), 64)
        .expect("rt2");
    assert_eq!(rt2.import_dedup_index_json(&idx_json).expect("import dedup"), 1);
    let dup = rt2
        .submit_photo_civic_report("INFRA_SEWAGE_001", "Same drain".into(), "S2".into(), "tdr1v9w", &webp, 36, 32, &rgb, 1_766_041_215)
        .expect("dup check after reload");
    assert_eq!(dup.action, "PROMPT_ONE_TAP_COSIGN");
}
