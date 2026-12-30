use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use civic_ffi_core::errors::CivicFfiError;
use civic_ffi_core::prelude::CivicClientRuntime;
use civic_ffi_core::wasm_bridge::dispatch_runtime_json_command;
use civic_router_transport::prelude::BitChatHandshakeAnnouncement;
use k256::schnorr::SigningKey;
use k256::SecretKey;
use serde_json::json;
use sira_fetch_core::{DeviceProfile, NodeClass, NodeConsentConfig};

#[test]
fn wave2_sira_consent_and_private_kind_guards_fail_closed() {
    let mut rt = CivicClientRuntime::new_cold_start(
        "IN-KA-BLR-W148".to_string(),
        "tdr1v9q".to_string(),
        256,
    )
    .expect("cold start");

    // Default consent has public_scraper OFF
    assert!(!rt.get_sira_consent().can_run_public_scraper());
    assert!(rt
        .validate_sira_fetch_request(
            "https://egazette.gov.in/test.pdf",
            &["164.100.1.2".to_string()],
            DeviceProfile::Phone,
            NodeClass::HttpLight,
            1024,
            "lease-1",
            10_000,
        )
        .is_err());

    // Self-attack #3: public_scraper = true WITHOUT IP consent acknowledgement -> MUST reject
    rt.set_sira_consent(NodeConsentConfig {
        storage: true,
        compute_npu: true,
        public_scraper: true,
        scraper_ip_consent_acknowledged: false,
        field_capture: true,
    })
    .expect("set consent");
    assert!(rt
        .validate_sira_fetch_request(
            "https://egazette.gov.in/test.pdf",
            &["164.100.1.2".to_string()],
            DeviceProfile::Phone,
            NodeClass::HttpLight,
            1024,
            "lease-1",
            10_000,
        )
        .is_err());

    // Enable both -> allowed for valid public .gov.in + public IP, still blocked for private IP & evil host
    rt.set_sira_consent(NodeConsentConfig {
        storage: true,
        compute_npu: true,
        public_scraper: true,
        scraper_ip_consent_acknowledged: true,
        field_capture: true,
    })
    .expect("set consent");
    assert!(rt
        .validate_sira_fetch_request(
            "https://egazette.gov.in/test.pdf",
            &["164.100.1.2".to_string()],
            DeviceProfile::Phone,
            NodeClass::HttpLight,
            1024,
            "lease-1",
            10_000,
        )
        .is_ok());
    assert!(rt
        .validate_sira_fetch_request(
            "https://egazette.gov.in/test.pdf",
            &["127.0.0.1".to_string()],
            DeviceProfile::Phone,
            NodeClass::HttpLight,
            1024,
            "lease-1",
            10_000,
        )
        .is_err());
    assert!(rt
        .validate_sira_fetch_request(
            "https://evil.example/data",
            &["1.1.1.1".to_string()],
            DeviceProfile::Phone,
            NodeClass::HttpLight,
            1024,
            "lease-1",
            10_000,
        )
        .is_err());

    // Private transport kinds MUST be rejected on public relay helper
    for priv_kind in [3880_u16, 3881, 3882, 3885] {
        assert!(CivicClientRuntime::assert_kind_allowed_on_public_relay(priv_kind).is_err());
    }
    assert!(CivicClientRuntime::assert_kind_allowed_on_public_relay(30880).is_ok());
}

#[test]
fn wave2_mcp_replica_pool_shard_audit_manifest_and_ble() {
    let mut rt = CivicClientRuntime::new_cold_start(
        "IN-KA-BLR-W148".to_string(),
        "tdr1v9q".to_string(),
        256,
    )
    .expect("cold start");

    // Self-attack #5: Edge MCP blocks PII tools fail-closed
    for blocked in ["get_person", "get_comovement", "get_findings", "get_forensics"] {
        assert!(rt.sira_call_edge_mcp(blocked, &json!({})).is_err());
    }
    let gaz = rt
        .sira_call_edge_mcp("search_gazette_lite", &json!({ "query": "DPDP" }))
        .expect("gazette search");
    assert!(gaz["count"].as_u64().expect("count") >= 1);

    // Replica pool rejects untrusted pubkey, fails over on error
    let pk1 = "11".repeat(32);
    let pk2 = "22".repeat(32);
    rt.sira_configure_trusted_replicas(vec![pk1.clone(), pk2.clone()])
        .expect("configure");
    assert!(rt
        .sira_register_replica("33".repeat(32), "wss://evil.example".to_string(), 10, 1000)
        .is_err());
    rt.sira_register_replica(pk1.clone(), "wss://r1.example".to_string(), 20, 1000)
        .expect("r1");
    rt.sira_register_replica(pk2.clone(), "wss://r2.example".to_string(), 80, 1000)
        .expect("r2");
    assert_eq!(rt.sira_select_replica(1005, 60).expect("best").pubkey_hex, pk1);
    rt.sira_record_replica_outcome(&pk1, 2500, false);
    assert_eq!(rt.sira_select_replica(1005, 60).expect("failover").pubkey_hex, pk2);

    // Shard audit round-trip & tamper rejection
    let shard_b64 = BASE64.encode(b"rs-shard-20-of-35-bytes");
    let nonce_hex = "42".repeat(32);
    let proof_hex = rt
        .compute_shard_audit_proof_hex(&shard_b64, &nonce_hex)
        .expect("proof");
    assert!(rt
        .verify_shard_audit_proof_hex(&shard_b64, &nonce_hex, &proof_hex)
        .expect("verify"));
    assert!(!rt
        .verify_shard_audit_proof_hex(&shard_b64, &"43".repeat(32), &proof_hex)
        .expect("wrong nonce"));

    // Day-0 vault manifests (33886 / 33887 only)
    let ev = rt
        .publish_sira_vault_manifest(33886, "sira-v2-root", &"ab".repeat(32), 35, 1_766_041_200)
        .expect("manifest");
    assert_eq!(ev.kind, 33886);
    assert!(rt
        .publish_sira_vault_manifest(1, "bad", &"ab".repeat(32), 35, 1_766_041_200)
        .is_err());

    // BLE Noise Mesh session via JSON-RPC
    let peer_sk = SigningKey::from_slice(&[0x55; 32]).expect("peer sk");
    let peer_eph = SecretKey::from_slice(&[0x66; 32]).expect("peer eph");
    let peer_ann = BitChatHandshakeAnnouncement::sign_new(
        &peer_sk,
        &peer_eph,
        "tdr1v9q".to_string(),
        1_766_041_200,
    )
    .expect("peer ann");
    let init_resp = dispatch_runtime_json_command(
        &mut rt,
        &json!({
            "op": "ble_mesh_init_session",
            "peer_id": "peer-a",
            "remote_announcement": peer_ann,
            "observed_rssi_dbm": -55,
            "now_utc": 1_766_041_200
        })
        .to_string(),
    )
    .expect("ble init");
    assert!(init_resp.contains("local_announcement"));
    let enc_resp: serde_json::Value = serde_json::from_str(
        &dispatch_runtime_json_command(
            &mut rt,
            &json!({
                "op": "ble_mesh_encrypt_packet",
                "peer_id": "peer-a",
                "payload_base64": BASE64.encode(b"offline mesh hello")
            })
            .to_string(),
        )
        .expect("ble enc"),
    )
    .expect("json");
    assert!(enc_resp["ciphertext_base64"].as_str().is_some());

    // Router health & Negentropy diff
    assert!(rt.record_router_health("stage1-swarm-cache", true, 30, 1000).is_ok());
    let (missing, ranges) = rt.export_negentropy_diff(&[]).expect("diff");
    assert_eq!(missing.len(), 0);
    assert!(ranges >= 1);

    // Real BIP-340 signed kind:1 social note RPC
    let note_resp: serde_json::Value = serde_json::from_str(
        &dispatch_runtime_json_command(
            &mut rt,
            &json!({
                "op": "sign_social_note",
                "content": "Morning park update from Bengaluru",
                "ward_id": "IN-KA-BLR-W148",
                "reporter_role": "resident",
                "ai_edited": true,
                "now_utc": 1766041200
            })
            .to_string(),
        )
        .expect("sign_social_note"),
    )
    .expect("json");
    let signed_ev: civic_ffi_core::nostr_event::Nip01SignedEvent =
        serde_json::from_value(note_resp["signed_event"].clone()).expect("event");
    assert_eq!(signed_ev.kind, 1);
    assert!(signed_ev.tags.iter().any(|t| t == &vec!["ward".to_string(), "IN-KA-BLR-W148".to_string()]));
    assert!(signed_ev.tags.iter().any(|t| t == &vec!["ai".to_string(), "true".to_string()]));
    civic_ffi_core::nostr_event::verify_nip01_event(&signed_ev).expect("valid BIP-340 sig");
    // Reject invalid ward_id and unknown reporter_role
    assert!(rt.sign_social_note("hi", "bad ward!", "resident", false, 1766041200).is_err());
    assert!(rt.sign_social_note("hi", "IN-KA-BLR-W148", "admin", false, 1766041200).is_err());

    // verify_nip01_event RPC accepts valid signed event and rejects tampered sig
    let verify_ok = dispatch_runtime_json_command(
        &mut rt,
        &json!({ "op": "verify_nip01_event", "event": &signed_ev }).to_string(),
    )
    .expect("verify ok");
    assert!(verify_ok.contains("\"valid\":true"));
    let mut bad_ev = signed_ev.clone();
    bad_ev.content = "tampered!".to_string();
    assert!(dispatch_runtime_json_command(
        &mut rt,
        &json!({ "op": "verify_nip01_event", "event": bad_ev }).to_string(),
    )
    .is_err());

    // Real vault-backed NIP-17 DM self-wrap works while unlocked, fails closed in decoy mode
    let dm_ok = dispatch_runtime_json_command(
        &mut rt,
        &json!({
            "op": "nip17_wrap_dm_self",
            "recipient_xonly_pk_hex": signed_ev.pubkey,
            "plaintext": "hello privately",
            "now_utc": 1766041200
        })
        .to_string(),
    )
    .expect("nip17_wrap_dm_self");
    assert!(dm_ok.contains("\"gift_wrap\""));

    // Provisioned vault in locked state must fail closed across all signing/crypto/ZK ops
    rt.provision_citizen_vault_and_frostr("482913", "917304", 2).expect("provision");
    let ct_sample = rt.nip44_encrypt_dm(&signed_ev.pubkey, "secret").expect("nip44_encrypt_dm");
    let snap = rt.export_vault_snapshot_json().expect("export");
    let mut locked_rt = CivicClientRuntime::new_cold_start(
        "IN-KA-BLR-W148".to_string(),
        "tdr1v9q".to_string(),
        250,
    )
    .expect("rt2");
    locked_rt.import_vault_snapshot_json(&snap).expect("import locked");
    assert!(
        matches!(
            locked_rt.nip17_wrap_dm_self(&signed_ev.pubkey, "locked?", 1766041200),
            Err(CivicFfiError::StorageDuress { .. })
        ),
        "locked vault must fail closed on nip17_wrap_dm_self"
    );
    assert!(
        matches!(
            locked_rt.nip44_encrypt_dm(&signed_ev.pubkey, "locked?"),
            Err(CivicFfiError::StorageDuress { .. })
        ),
        "locked vault must fail closed on nip44_encrypt_dm"
    );
    assert!(
        matches!(
            locked_rt.nip44_decrypt_dm(&signed_ev.pubkey, &ct_sample),
            Err(CivicFfiError::StorageDuress { .. })
        ),
        "locked vault must fail closed on nip44_decrypt_dm"
    );
    assert!(
        matches!(
            locked_rt.generate_residency_dleq_proof("IN-KA-BLR-W148", "scope-locked"),
            Err(CivicFfiError::StorageDuress { .. })
        ),
        "locked vault must fail closed on generate_residency_dleq_proof"
    );
    assert!(
        matches!(
            locked_rt.sign_social_note("locked?", "IN-KA-BLR-W148", "resident", false, 1766041200),
            Err(CivicFfiError::StorageDuress { .. })
        ),
        "locked vault must fail closed on sign_social_note"
    );

    // All signing/crypto/ZK ops fail closed with VaultReadOnlyDecoy in VaultMode::DecoyReadOnly
    let unlock = rt.unlock_vault_with_pin("917304", None).expect("duress unlock");
    assert_eq!(unlock.mode, "DECOY_READ_ONLY");
    assert!(matches!(
        rt.sign_social_note("leak?", "IN-KA-BLR-W148", "resident", false, 1766041200),
        Err(CivicFfiError::VaultReadOnlyDecoy)
    ));
    assert!(matches!(
        rt.nip17_wrap_dm_self(&signed_ev.pubkey, "leak?", 1766041200),
        Err(CivicFfiError::VaultReadOnlyDecoy)
    ));
    assert!(matches!(
        rt.nip44_encrypt_dm(&signed_ev.pubkey, "leak?"),
        Err(CivicFfiError::VaultReadOnlyDecoy)
    ));
    assert!(matches!(
        rt.nip44_decrypt_dm(&signed_ev.pubkey, &ct_sample),
        Err(CivicFfiError::VaultReadOnlyDecoy)
    ));
    assert!(matches!(
        rt.generate_residency_dleq_proof("IN-KA-BLR-W148", "scope-decoy"),
        Err(CivicFfiError::VaultReadOnlyDecoy)
    ));
}
