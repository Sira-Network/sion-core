use civic_storage_duress::prelude::*;
use civic_types::prelude::*;
use std::fs;

fn sample_secrets() -> PrimarySecretsBundle {
    PrimarySecretsBundle {
        frostr_share_1: [0xA1; 32],
        marmot_mls_seed: [0xB2; 32],
        cashu_wallet_seed: [0xC3; 32],
        zk_residency_trapdoor: [0xD4; 32],
    }
}

fn sample_decoy_feed() -> Vec<DecoyNewsItem> {
    vec![
        DecoyNewsItem {
            item_id: "decoy-park-01".to_string(),
            ward_id: "IN-KA-BLR-W148".to_string(),
            headline: "Cubbon Park Weekend Horticulture Walk".to_string(),
            summary: "Free guided tree-identification walk Sunday at 7:30 AM.".to_string(),
            published_at_utc: 1_766_030_400,
        },
        DecoyNewsItem {
            item_id: "decoy-led-02".to_string(),
            ward_id: "IN-KA-BLR-W148".to_string(),
            headline: "LED Streetlight Maintenance Schedule".to_string(),
            summary: "Routine feeder inspection scheduled for 4th Cross.".to_string(),
            published_at_utc: 1_766_035_000,
        },
    ]
}

fn sample_draft_issue() -> GroundIssueRecord {
    GroundIssueRecord {
        issue_id: "issue-sewage-w148-001".to_string(),
        ward_id: "IN-KA-BLR-W148".to_string(),
        geohash_7: "tdr1v9q".to_string(),
        statutory_rule_id: "INFRA_SEWAGE_001".to_string(),
        title: "Raw sewage overflow near primary school".to_string(),
        summary: "Continuous overflow for 4 days blocking pedestrian entry.".to_string(),
        stage: IssueStage::Reported,
        created_at_utc: 1_766_041_200,
        sla_locked_at_utc: None,
        sla_deadline_utc: None,
        official_silent_on_breach: false,
        primary_media_sha256_hex: "ab".repeat(32),
        primary_media_dhash_hex: "528d0e8f0e8f2994".to_string(),
        ots_event_id_hex: None,
        reporter_zk_proof: ZkResidencyProofRef {
            circuit_id: "zk_residency_v2".to_string(),
            ward_merkle_root_hex: "11".repeat(32),
            issue_nullifier_hex: "22".repeat(32),
            ultraplonk_proof_hex: "33".repeat(64),
        },
        proximity_witnesses: vec![],
        jurisdictions: vec![DepartmentJurisdictionState {
            entity_code: "BWSSB_Executive_Engineer".to_string(),
            active_liability: true,
            untag_proof: None,
        }],
        current_bottleneck: None,
        attached_precedent_ids: vec![],
        official_resolution_media_sha256_hex: None,
        official_resolution_claim: None,
        verification_votes: vec![],
        cosign_count: 1,
        cosign_merkle_root_hex: "00".repeat(32),
        zap_goal_event_id_hex: None,
    }
}

#[test]
fn test_pin_collision_rejected_and_wrong_pin_fails() {
    let err = DualVaultStore::create_with_iterations(
        "482910",
        "482910",
        2,
        sample_secrets(),
        sample_decoy_feed(),
    )
    .expect_err("identical primary and duress PINs must be rejected");
    assert_eq!(err, StorageDuressError::PinCollision);

    let mut store = DualVaultStore::create_with_iterations(
        "482910",
        "991122",
        2,
        sample_secrets(),
        sample_decoy_feed(),
    )
    .expect("create vault");
    store.lock_session();

    let bad = store
        .unlock_with_pin("000000", None)
        .expect_err("wrong PIN must fail");
    assert_eq!(bad, StorageDuressError::AuthenticationFailed);
}

#[test]
fn test_duress_pin_destroys_primary_keys_on_disk_and_serves_decoy_feed() {
    let tmp_dir = std::env::temp_dir().join("nostr_civic_duress_test_v2");
    let _ = fs::remove_dir_all(&tmp_dir);

    let mut store = DualVaultStore::create_with_iterations(
        "738291",
        "109283",
        2,
        sample_secrets(),
        sample_decoy_feed(),
    )
    .expect("create dual vault");

    store
        .upsert_issue_draft(sample_draft_issue())
        .expect("save sensitive whistleblower draft");
    store.persist_to_dir(&tmp_dir).expect("persist to disk");

    // Verify normal primary reload works before coercion
    let mut reloaded = DualVaultStore::load_locked_from_dir(&tmp_dir).expect("load locked");
    let mode = reloaded
        .unlock_with_pin("738291", Some(&tmp_dir))
        .expect("unlock primary");
    assert_eq!(mode, VaultMode::PrimaryCitizen);
    assert_eq!(
        reloaded.primary_secrets().expect("secrets").frostr_share_1,
        [0xA1; 32]
    );
    assert_eq!(reloaded.list_primary_drafts().expect("drafts").len(), 1);
    reloaded.lock_session();

    // Simulate physical coercion: citizen enters Duress PIN "109283"
    let coerced_mode = reloaded
        .unlock_with_pin("109283", Some(&tmp_dir))
        .expect("duress unlock succeeds seamlessly");

    assert_eq!(coerced_mode, VaultMode::DecoyReadOnly);
    assert!(reloaded.is_primary_wiped());
    assert_eq!(reloaded.decoy_feed().len(), 2);
    // Structural (not wall-clock) proof that the shred happened: the key files are gone from disk.
    assert!(!tmp_dir.join("primary_keyslot.bin").exists());
    assert!(!tmp_dir.join("primary_citizen.enc").exists());

    // State-mutating writes and primary secret reads are blocked in DecoyReadOnly mode
    assert_eq!(
        reloaded.primary_secrets().expect_err("blocked"),
        StorageDuressError::ReadOnlyDecoyActive
    );

    // Even if attacker later obtains Primary PIN "738291" and reloads from disk, keyslot is gone and verifier randomized!
    let mut after_raid = DualVaultStore::load_locked_from_dir(&tmp_dir).expect("reload post-wipe");
    let post_wipe_err = after_raid
        .unlock_with_pin("738291", Some(&tmp_dir))
        .expect_err("primary keyslot permanently shredded");
    assert_eq!(post_wipe_err, StorageDuressError::AuthenticationFailed);

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_lru_ring_protects_statutory_breach_evidence_over_transient_media() {
    let mut ring = LruStorageRing::with_quota_bytes(3_000);

    ring.put("ad-blob-1", vec![1_u8; 1_000], PinPriority::StandardTransient)
        .expect("insert transient 1");
    ring.put(
        "breached-sewage-proof",
        vec![9_u8; 1_200],
        PinPriority::ProtectedStatutoryEvidence,
    )
    .expect("insert statutory proof");
    ring.put("ad-blob-2", vec![2_u8; 700], PinPriority::StandardTransient)
        .expect("insert transient 2");

    // Touch ad-blob-1 so ad-blob-2 becomes older or vice-versa; let's touch ad-blob-2 so ad-blob-1 is oldest transient
    assert!(ring.get("ad-blob-2").is_some());

    // Inserting 900B local ward report requires evicting `ad-blob-1` (oldest transient), keeping statutory proof
    let evicted = ring
        .put("ward-report-3", vec![3_u8; 900], PinPriority::LocalWardCivic)
        .expect("evict transient");
    assert_eq!(evicted, vec!["ad-blob-1".to_string()]);
    assert!(ring.get("breached-sewage-proof").is_some());

    // Attempting to fill entire 3,000B ring with protected evidence leaves no room for extra protected items
    ring.put(
        "fraud-closure-proof-2",
        vec![8_u8; 1_700],
        PinPriority::ProtectedStatutoryEvidence,
    )
    .expect("evicts ad-blob-2 and ward-report-3");
    assert_eq!(ring.used_bytes(), 2_900);

    let full_err = ring
        .put("another-item", vec![4_u8; 500], PinPriority::StandardTransient)
        .expect_err("cannot evict protected statutory evidence for transient item");
    assert!(matches!(
        full_err,
        StorageDuressError::ProtectedEvidenceQuotaFull { .. }
    ));
}

#[test]
fn test_snapshot_roundtrip_has_no_plaintext_secrets_and_rejects_tamper_and_oversize() {
    let mut store = DualVaultStore::create_with_iterations(
        "738291",
        "109283",
        2,
        sample_secrets(),
        sample_decoy_feed(),
    )
    .expect("create dual vault");
    store
        .upsert_issue_draft(sample_draft_issue())
        .expect("save draft");

    let json = store.export_encrypted_snapshot_json().expect("export");
    // Secrets are 0xA1/0xB2/0xC3/0xD4 repeated: hex and base64-ish plaintext must never appear.
    for needle in [
        "a1".repeat(32),
        "b2".repeat(32),
        "c3".repeat(32),
        "d4".repeat(32),
    ] {
        assert!(!json.to_ascii_lowercase().contains(&needle));
    }
    assert!(!json.contains("Cubbon Park"), "decoy headlines must stay sealed");

    // Round trip: locked until PIN, primary secrets intact.
    let mut fresh = DualVaultStore::import_locked_snapshot_json(&json).expect("import");
    assert_eq!(fresh.active_mode(), None);
    assert_eq!(
        fresh.primary_secrets().expect_err("locked"),
        StorageDuressError::VaultLocked
    );
    assert_eq!(
        fresh.unlock_with_pin("738291", None).expect("unlock"),
        VaultMode::PrimaryCitizen
    );
    assert_eq!(
        fresh.primary_secrets().expect("secrets").frostr_share_1,
        [0xA1; 32]
    );

    // Flip a byte inside the primary ciphertext -> fail closed.
    let mut v: serde_json::Value = serde_json::from_str(&json).expect("json");
    let ct = v["primary_envelope"]["ciphertext_and_tag"]
        .as_array_mut()
        .expect("ct array");
    let first = ct[0].as_u64().expect("byte");
    ct[0] = serde_json::json!((first ^ 0x01) as u8);
    let tampered = serde_json::to_string(&v).expect("ser");
    let mut bad = DualVaultStore::import_locked_snapshot_json(&tampered).expect("import tampered");
    assert!(bad.unlock_with_pin("738291", None).is_err());

    // Version + size gates.
    let mut v2: serde_json::Value = serde_json::from_str(&json).expect("json");
    v2["version"] = serde_json::json!(99);
    assert!(DualVaultStore::import_locked_snapshot_json(&v2.to_string()).is_err());
    let huge = " ".repeat(MAX_VAULT_SNAPSHOT_BYTES + 1);
    assert!(DualVaultStore::import_locked_snapshot_json(&huge).is_err());
    assert!(DualVaultStore::import_locked_snapshot_json("not json").is_err());
}

#[test]
fn test_duress_wipe_is_permanent_across_snapshot_reimport() {
    let store = DualVaultStore::create_with_iterations(
        "738291",
        "109283",
        2,
        sample_secrets(),
        sample_decoy_feed(),
    )
    .expect("create");
    let pre = store.export_encrypted_snapshot_json().expect("export pre");

    let mut locked = DualVaultStore::import_locked_snapshot_json(&pre).expect("import pre");
    assert_eq!(
        locked.unlock_with_pin("109283", None).expect("duress"),
        VaultMode::DecoyReadOnly
    );
    let post = locked.export_encrypted_snapshot_json().expect("export post");

    let mut after = DualVaultStore::import_locked_snapshot_json(&post).expect("import post");
    assert!(after.is_primary_wiped());
    assert_eq!(
        after.unlock_with_pin("738291", None).expect_err("wiped"),
        StorageDuressError::AuthenticationFailed
    );
    assert_eq!(
        after.unlock_with_pin("109283", None).expect("decoy again"),
        VaultMode::DecoyReadOnly
    );
    assert_eq!(after.decoy_feed().len(), 2);
}

#[test]
fn test_persist_is_atomic_and_rejects_oversized_files() {
    let tmp_dir = std::env::temp_dir().join("sion_duress_atomic_test_v1");
    let _ = fs::remove_dir_all(&tmp_dir);
    let store = DualVaultStore::create_with_iterations(
        "738291",
        "109283",
        2,
        sample_secrets(),
        sample_decoy_feed(),
    )
    .expect("create");
    store.persist_to_dir(&tmp_dir).expect("persist");
    let leftovers: Vec<_> = fs::read_dir(&tmp_dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "no temp files may remain");

    fs::write(
        tmp_dir.join("vault_router.json"),
        vec![b' '; MAX_VAULT_SNAPSHOT_BYTES + 10],
    )
    .expect("plant oversized");
    assert!(DualVaultStore::load_locked_from_dir(&tmp_dir).is_err());
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_strong_passphrase_unicode_collision_control_chars_and_guardian_token_duress_shred() {
    let p_strong = "Morning-Chai-Park-2026-Bengaluru-🛡️-9876543210-alpha-beta-gamma";
    let d_strong = "Routine-Grocery-List-2026-Safe-Fallback-Passphrase-9999";
    assert!(p_strong.len() > 60 && p_strong.len() <= MAX_PASSPHRASE_BYTES);

    // Collision check works above 32 bytes
    assert_eq!(
        DualVaultStore::create_with_iterations(p_strong, p_strong, 2, sample_secrets(), sample_decoy_feed())
            .expect_err("identical long passphrases must collide"),
        StorageDuressError::PinCollision
    );
    // Control chars and >128 bytes rejected
    assert_eq!(
        DualVaultStore::create_with_iterations("good\npass", d_strong, 2, sample_secrets(), sample_decoy_feed())
            .expect_err("newline must be rejected"),
        StorageDuressError::InvalidPinFormat
    );
    assert_eq!(
        DualVaultStore::create_with_iterations("good\0pass", d_strong, 2, sample_secrets(), sample_decoy_feed())
            .expect_err("NUL must be rejected"),
        StorageDuressError::InvalidPinFormat
    );
    let too_long = "a".repeat(MAX_PASSPHRASE_BYTES + 1);
    assert_eq!(
        DualVaultStore::create_with_iterations(&too_long, d_strong, 2, sample_secrets(), sample_decoy_feed())
            .expect_err(">128 bytes must be rejected"),
        StorageDuressError::InvalidPinFormat
    );

    let mut store = DualVaultStore::create_with_iterations(
        p_strong,
        d_strong,
        2,
        sample_secrets(),
        sample_decoy_feed(),
    )
    .expect("create strong passphrase vault");
    let tok = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567";
    store
        .set_guardian_auth_token(Some(tok.to_string()))
        .expect("store guardian token");
    let snap = store.export_encrypted_snapshot_json().expect("export");
    assert!(!snap.contains(tok), "guardian auth token must stay sealed in snapshot");

    let mut reloaded = DualVaultStore::import_locked_snapshot_json(&snap).expect("import");
    assert_eq!(
        reloaded.unlock_with_pin(p_strong, None).expect("unlock primary"),
        VaultMode::PrimaryCitizen
    );
    assert_eq!(
        reloaded.guardian_auth_token().expect("read token"),
        Some(tok)
    );

    // Duress wipes guardian token alongside primary secrets
    assert_eq!(
        reloaded.unlock_with_pin(d_strong, None).expect("duress"),
        VaultMode::DecoyReadOnly
    );
    assert_eq!(
        reloaded.guardian_auth_token().expect_err("blocked in decoy"),
        StorageDuressError::ReadOnlyDecoyActive
    );
}

#[test]
fn test_duress_wave17_self_attacks() {
    // 1. Snapshot with hostile Argon2id parameters MUST be rejected before derivation
    let mut store = DualVaultStore::create_with_iterations(
        "738291",
        "109283",
        2,
        sample_secrets(),
        sample_decoy_feed(),
    )
    .expect("create vault");
    let snap = store.export_encrypted_snapshot_json().expect("export");
    let mut huge_mem: serde_json::Value = serde_json::from_str(&snap).expect("json");
    huge_mem["router"]["argon2_m_kib"] = serde_json::json!(500_000);
    assert!(DualVaultStore::import_locked_snapshot_json(&huge_mem.to_string()).is_err());

    let mut huge_t: serde_json::Value = serde_json::from_str(&snap).expect("json");
    huge_t["router"]["iterations"] = serde_json::json!(99);
    assert!(DualVaultStore::import_locked_snapshot_json(&huge_t.to_string()).is_err());

    let mut bad_ver: serde_json::Value = serde_json::from_str(&snap).expect("json");
    bad_ver["router"]["kdf_version"] = serde_json::json!(1);
    assert!(DualVaultStore::import_locked_snapshot_json(&bad_ver.to_string()).is_err());

    // 2. Duress wipe followed by persist_to_dir unlinks primary files and randomizes verifier
    let tmp_dir = std::env::temp_dir().join("sion_duress_wave17_wipe_persist");
    let _ = fs::remove_dir_all(&tmp_dir);
    store.persist_to_dir(&tmp_dir).expect("initial persist");
    assert!(tmp_dir.join("primary_keyslot.bin").exists());
    assert!(tmp_dir.join("primary_citizen.enc").exists());

    assert_eq!(
        store.unlock_with_pin("109283", None).expect("in-mem duress"),
        VaultMode::DecoyReadOnly
    );
    store.persist_to_dir(&tmp_dir).expect("post-wipe persist");
    assert!(!tmp_dir.join("primary_keyslot.bin").exists());
    assert!(!tmp_dir.join("primary_citizen.enc").exists());

    let mut reloaded = DualVaultStore::load_locked_from_dir(&tmp_dir).expect("reload");
    assert_eq!(
        reloaded.unlock_with_pin("738291", Some(&tmp_dir)).expect_err("old primary rejected"),
        StorageDuressError::AuthenticationFailed
    );
    assert_eq!(
        reloaded.unlock_with_pin("109283", Some(&tmp_dir)).expect("decoy still works"),
        VaultMode::DecoyReadOnly
    );

    // 3. Symlink at vault file path MUST be refused
    #[cfg(unix)]
    {
        let sym_dir = std::env::temp_dir().join("sion_duress_wave17_symlink");
        let _ = fs::remove_dir_all(&sym_dir);
        fs::create_dir_all(&sym_dir).expect("mkdir");
        let target = sym_dir.join("real_target.json");
        fs::write(&target, b"{}").expect("write target");
        std::os::unix::fs::symlink(&target, sym_dir.join("vault_router.json")).expect("symlink");
        assert!(DualVaultStore::load_locked_from_dir(&sym_dir).is_err());
        assert!(store.persist_to_dir(&sym_dir).is_err());
        let _ = fs::remove_dir_all(&sym_dir);
    }

    let _ = fs::remove_dir_all(&tmp_dir);
}
