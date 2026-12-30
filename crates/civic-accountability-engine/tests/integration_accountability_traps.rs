use civic_accountability_engine::prelude::*;
use civic_types::prelude::*;
use k256::schnorr::SigningKey;
use std::collections::{HashMap, HashSet};

fn base_reported_issue() -> GroundIssueRecord {
    GroundIssueRecord {
        issue_id: "issue-blr-w148-sewage-01".to_string(),
        ward_id: "IN-KA-BLR-W148".to_string(),
        geohash_7: "tdr1v9q".to_string(),
        statutory_rule_id: "INFRA_SEWAGE_001".to_string(),
        title: "Open sewage overflow outside Ward 148 Govt Primary School".to_string(),
        summary: "Manhole chamber overflowing onto school footpath for 3 days.".to_string(),
        stage: IssueStage::Reported,
        created_at_utc: 1_766_000_000,
        sla_locked_at_utc: None,
        sla_deadline_utc: None,
        official_silent_on_breach: false,
        primary_media_sha256_hex: "aa".repeat(32),
        primary_media_dhash_hex: "528d0e8f0e8f2994".to_string(),
        ots_event_id_hex: Some("bb".repeat(32)),
        reporter_zk_proof: ZkResidencyProofRef {
            circuit_id: "zk_residency_nullifier_v2".to_string(),
            ward_merkle_root_hex: "11".repeat(32),
            issue_nullifier_hex: "99".repeat(32),
            ultraplonk_proof_hex: "22".repeat(64),
        },
        proximity_witnesses: vec![],
        jurisdictions: vec![],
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
fn test_full_lifecycle_all_five_traps_veto_and_eventual_resolution() {
    let reg = bengaluru_bootstrap_register();
    let mut issue = base_reported_issue();
    let lock_time = 1_766_001_000_i64;

    // 1. BLE RSSI Proximity Proof-of-Presence (`>= 3` nearby witnesses within <= 200m)
    for idx in 1..=3_u8 {
        let w_sk = SigningKey::from_slice(&[0x10 + idx; 32]).expect("witness sk");
        let w_nullifier = hex::encode([0xA0 + idx; 32]);
        let witness = sign_proximity_witness(
            &w_sk,
            &issue.issue_id,
            w_nullifier,
            "tdr1v9w", // ~153m northern cell (< 200m)
            -64,
            lock_time - 10,
        )
        .expect("sign BLE PoP witness");

        let stage = verify_and_attach_proximity_witness(
            &mut issue,
            witness,
            "tdr1v9w",
            &reg,
            lock_time,
        )
        .expect("attach BLE PoP witness");

        if idx < 3 {
            assert_eq!(stage, IssueStage::Reported);
        } else {
            assert_eq!(stage, IssueStage::LockedSlaActive);
        }
    }

    // Both BWSSB and BBMP Health are bound simultaneously (72h Sakala SLA)
    assert_eq!(issue.jurisdictions.len(), 2);
    let initial_deadline = issue.sla_deadline_utc.expect("72h SLA deadline set");
    assert_eq!(initial_deadline, lock_time + 72 * 3600);

    // 2. Merkle "Me Too" Co-Signing (128-byte compact wire packets)
    let mut ledger = CosignLedger::for_issue_id(&issue.issue_id);
    for c_idx in 1..=4_u8 {
        let c_sk = SigningKey::from_slice(&[0x20 + c_idx; 32]).expect("cosign sk");
        let pkt = CompactCosignWire::sign_new(
            &c_sk,
            ledger.issue_digest(),
            [0xB0 + c_idx; 20],
            (lock_time + 60) as u32,
            "tdr1v9q",
            1,
        )
        .expect("sign 128B cosign");
        ledger
            .ingest_cosign(&mut issue, &pkt)
            .expect("ingest cosign into Merkle root");
    }
    assert_eq!(issue.cosign_count, 5); // 1 reporter + 4 cosigners
    let proof_2 = ledger.inclusion_proof(2).expect("Merkle proof leaf 2");
    let root_bytes: [u8; 32] = hex::decode(&issue.cosign_merkle_root_hex)
        .expect("hex root")
        .try_into()
        .expect("32B");
    assert!(verify_merkle_inclusion_proof(
        ledger.raw_leaf(2).expect("leaf 2"),
        &proof_2,
        &root_bytes
    ));

    // Setup authorized official pubkeys for BBMP and BWSSB
    let bbmp_sk = SigningKey::from_slice(&[0x41; 32]).expect("bbmp sk");
    let bwssb_sk = SigningKey::from_slice(&[0x42; 32]).expect("bwssb sk");
    let mut dept_keys: HashMap<String, HashSet<String>> = HashMap::new();
    dept_keys.insert(
        "BBMP_Ward_Health_Officer".to_string(),
        HashSet::from([hex::encode(bbmp_sk.verifying_key().to_bytes())]),
    );
    dept_keys.insert(
        "BWSSB_Executive_Engineer".to_string(),
        HashSet::from([hex::encode(bwssb_sk.verifying_key().to_bytes())]),
    );

    // 3. Trap 1: BBMP Health untags itself by signing exact BWSSB Act statutory clause
    let untag_proof = sign_statute_untag_proof(
        &bbmp_sk,
        &issue.issue_id,
        "BBMP_Ward_Health_Officer",
        "Ward Health Officer W148".to_string(),
        "Bangalore Water Supply and Sewerage Act, 1964 Sec. 62 (Underground Sanitary Mains)"
            .to_string(),
        "BWSSB_Executive_Engineer".to_string(),
        lock_time + 3600,
    )
    .expect("sign statutory untag");
    apply_statute_untag(
        &mut issue,
        "BBMP_Ward_Health_Officer",
        untag_proof,
        &dept_keys,
    )
    .expect("apply Trap 1 untag");
    assert!(
        issue
            .jurisdictions
            .iter()
            .any(|d| d.entity_code == "BWSSB_Executive_Engineer" && d.active_liability)
    );

    // 4. Trap 2: BWSSB tags a specific stalling Accounts desk; SLA deadline MUST NOT move!
    tag_bottleneck_desk(
        &mut issue,
        &bwssb_sk,
        "BWSSB_Executive_Engineer",
        "Chief_Accounts_Officer_BWSSB_East".to_string(),
        "FILE/BWSSB/E4/2026/8891".to_string(),
        lock_time + 7200,
        &dept_keys,
    )
    .expect("apply Trap 2 bottleneck tag");
    assert_eq!(issue.stage, IssueStage::BottleneckTagged);
    assert_eq!(issue.sla_deadline_utc, Some(initial_deadline));

    // 5. Trap 3: Precedent Engine attaches historical RESOLVED sewage repairs in Bengaluru
    let mut archive = PrecedentArchive::new();
    let mut resolved_hist = base_reported_issue();
    resolved_hist.issue_id = "issue-blr-w147-sewage-resolved-99".to_string();
    resolved_hist.ward_id = "IN-KA-BLR-W147".to_string();
    resolved_hist.stage = IssueStage::Resolved;
    resolved_hist.cosign_count = 310;
    archive.record_resolved_issue(resolved_hist);

    let attached = attach_policy_precedents(
        &mut issue,
        &archive,
        "No emergency budget for school footpath manhole chamber",
    );
    assert_eq!(
        attached,
        vec!["issue-blr-w147-sewage-resolved-99".to_string()]
    );

    // 6. Trap 5: Advance clock 80 hours past SLA (total 152h) -> BreachedEscalated + EndorseCause
    let eval = evaluate_sla_and_escalation(&mut issue, &reg, initial_deadline + 50 * 3600)
        .expect("evaluate SLA breach");
    assert_eq!(eval.current_stage, IssueStage::BreachedEscalated);
    assert!(eval.sla_breached);
    assert!(eval.trigger_auto_rti_and_syndication);
    assert_eq!(eval.active_escalation_targets.len(), 2); // Level 1 (0h) and Level 2 (48h)

    let opp_sk = SigningKey::from_slice(&[0x77; 32]).expect("opposition sk");
    let opp_endorsement = sign_endorse_cause(
        &opp_sk,
        EndorseCausePayload {
            endorsement_id: "endorse-w148-opp-01".to_string(),
            target_issue_id: issue.issue_id.clone(),
            ward_id: issue.ward_id.clone(),
            endorser_role: "Ward_Opposition_Councillor_Candidate".to_string(),
            endorser_affiliation: "Civic Reform Front".to_string(),
            public_pledge: "Will inspect site with press at 9 AM tomorrow if jetting truck not deployed.".to_string(),
            verified_cosign_count_at_pledge: issue.cosign_count,
            endorsed_at_utc: initial_deadline + 51 * 3600,
        },
    )
    .expect("sign ENDORSE_CAUSE");
    verify_signed_endorse_cause(&opp_endorsement, &issue, None).expect("verify ENDORSE_CAUSE");

    // 7. Trap 4 Part A: Official uploads a FAKE resolution photo -> 3 neighbors VETO into FLAGGED_FRAUDULENT!
    submit_official_resolution_claim(
        &mut issue,
        &bwssb_sk,
        "BWSSB_Executive_Engineer",
        "cc".repeat(32),
        initial_deadline + 51 * 3600,
        &dept_keys,
    )
    .expect("official claims resolved");
    assert_eq!(issue.stage, IssueStage::PendingVerification);

    for v_idx in 1..=3_u8 {
        let v_sk = SigningKey::from_slice(&[0x80 + v_idx; 32]).expect("voter sk");
        let vote = sign_neighbor_verification_vote(
            &v_sk,
            &issue.issue_id,
            hex::encode([0xD0 + v_idx; 32]),
            "tdr1v9r", // eastern adjacent cell (~150m <= 500m)
            false,     // VETO: still overflowing!
            "dd".repeat(32),
            initial_deadline + 52 * 3600,
        )
        .expect("sign veto vote");
        cast_neighbor_verification_vote(&mut issue, vote).expect("cast veto vote");
    }
    assert_eq!(issue.stage, IssueStage::FlaggedFraudulent);

    // 8. Trap 4 Part B: Under intense fraud penalty, agency actually repairs drain; 3 neighbors CONFIRM!
    submit_official_resolution_claim(
        &mut issue,
        &bwssb_sk,
        "BWSSB_Executive_Engineer",
        "ee".repeat(32),
        initial_deadline + 59 * 3600,
        &dept_keys,
    )
    .expect("official re-submits genuine repair proof");
    assert_eq!(issue.stage, IssueStage::PendingVerification);

    for v_idx in 1..=3_u8 {
        let v_sk = SigningKey::from_slice(&[0x90 + v_idx; 32]).expect("confirm voter sk");
        let vote = sign_neighbor_verification_vote(
            &v_sk,
            &issue.issue_id,
            hex::encode([0xE0 + v_idx; 32]),
            "tdr1v9q",
            true,
            "ff".repeat(32),
            initial_deadline + 60 * 3600,
        )
        .expect("sign approval vote");
        cast_neighbor_verification_vote(&mut issue, vote).expect("cast approval vote");
    }
    assert_eq!(issue.stage, IssueStage::Resolved);
}

#[test]
fn wave18_self_attacks_merkle_proof_dept_registry_trap2_trap4_and_monotonic_silence() {
    use civic_crypto_frostr::prelude::{
        compute_dleq_nullifier, residency_commitment_sec1, residency_merkle_leaf_from_c,
        ResidencyMerkleDleqProof, WardResidencyMerkleTree,
    };
    use std::collections::BTreeMap;

    let reg = bengaluru_bootstrap_register();
    let ward_id = "IN-KA-BLR-W148".to_string();
    let issue_id = "issue-w18-attack-01".to_string();
    let lock_time = 1_766_100_000_i64;

    // Build real ward Merkle tree enrolling reporter + 3 witnesses
    let mut tree = WardResidencyMerkleTree::new(&ward_id);
    let make_proof = |tree: &mut WardResidencyMerkleTree, sec: &[u8], blind: &[u8]| {
        let c = residency_commitment_sec1(sec, blind).expect("c");
        let idx = tree
            .append_leaf(residency_merkle_leaf_from_c(&ward_id, &c))
            .expect("append");
        (idx, c)
    };
    let (rep_idx, _) = make_proof(&mut tree, b"rep-sec", b"rep-blind");
    let root = tree.root();
    let rep_mp = tree.prove(rep_idx).expect("mp");
    let rep_nul = compute_dleq_nullifier(b"rep-sec", &ward_id, &issue_id).expect("nul");
    let rep_proof = ResidencyMerkleDleqProof::prove(
        b"rep-sec",
        b"rep-blind",
        &ward_id,
        &issue_id,
        &root,
        &rep_nul,
        rep_mp.leaf_index,
        rep_mp.siblings,
    )
    .expect("rep merkle dleq");

    let mut issue = base_reported_issue();
    issue.issue_id = issue_id.clone();
    issue.ward_id = ward_id.clone();
    issue.reporter_zk_proof = ZkResidencyProofRef {
        circuit_id: "zk_residency_nullifier_v2".to_string(),
        ward_merkle_root_hex: hex::encode(root),
        issue_nullifier_hex: hex::encode(rep_nul),
        ultraplonk_proof_hex: hex::encode(rep_proof.to_bytes()),
    };

    // 1. Unregistered Merkle proof fails strict verification
    let mut rogue_tree = WardResidencyMerkleTree::new(&ward_id);
    let (rogue_idx, _) = make_proof(&mut rogue_tree, b"rogue-sec", b"rogue-blind");
    let rogue_mp = rogue_tree.prove(rogue_idx).expect("rogue mp");
    let rogue_nul = compute_dleq_nullifier(b"rogue-sec", &ward_id, &issue_id).expect("rogue nul");
    let rogue_proof = ResidencyMerkleDleqProof::prove(
        b"rogue-sec",
        b"rogue-blind",
        &ward_id,
        &issue_id,
        &rogue_tree.root(),
        &rogue_nul,
        rogue_mp.leaf_index,
        rogue_mp.siblings,
    )
    .expect("rogue prove");
    let mut bad_issue = issue.clone();
    bad_issue.reporter_zk_proof.issue_nullifier_hex = hex::encode(rogue_nul);
    bad_issue.reporter_zk_proof.ultraplonk_proof_hex = hex::encode(rogue_proof.to_bytes());
    assert!(verify_embedded_accountability_proofs_strict(&bad_issue, Some(&root), None).is_err());

    // Valid reporter proof passes strict verification
    assert!(verify_embedded_accountability_proofs_strict(&issue, Some(&root), None).is_ok());

    // Mislabeling a valid v2 proof as zk_residency_nullifier_v3 must fail
    let mut mislabeled = issue.clone();
    mislabeled.reporter_zk_proof.circuit_id = "zk_residency_nullifier_v3".to_string();
    assert!(verify_embedded_accountability_proofs_strict(&mislabeled, Some(&root), None).is_err());

    // Attach 3 real witnesses to lock SLA
    for idx in 1..=3_u8 {
        let w_sk = SigningKey::from_slice(&[0x30 + idx; 32]).expect("wsk");
        let w = sign_proximity_witness(
            &w_sk,
            &issue.issue_id,
            hex::encode([0xB0 + idx; 32]),
            "tdr1v9q",
            -60,
            lock_time - 5,
        )
        .expect("w");
        verify_and_attach_proximity_witness(&mut issue, w, "tdr1v9q", &reg, lock_time)
            .expect("attach");
    }
    let deadline = issue.sla_deadline_utc.expect("deadline");

    // 2. SignedDepartmentKeyRegistry rejects forged/unauthorized/expired registries
    let auth_sk = SigningKey::from_slice(&[0x91; 32]).expect("auth sk");
    let auth_pk = hex::encode(auth_sk.verifying_key().to_bytes());
    let rogue_sk = SigningKey::from_slice(&[0x92; 32]).expect("rogue sk");
    let bwssb_sk = SigningKey::from_slice(&[0x42; 32]).expect("bwssb sk");
    let bwssb_pk = hex::encode(bwssb_sk.verifying_key().to_bytes());
    let mut depts = BTreeMap::new();
    depts.insert("BWSSB_Executive_Engineer".to_string(), vec![bwssb_pk.clone()]);

    let signed_reg = SignedDepartmentKeyRegistry::sign(
        &auth_sk,
        1,
        lock_time - 100,
        lock_time + 100_000,
        depts.clone(),
    )
    .expect("sign reg");
    let trusted_auth = HashSet::from([auth_pk.clone()]);
    let dept_map = signed_reg
        .verify_and_into_map(&trusted_auth, lock_time)
        .expect("verify reg");
    // Expired fails
    assert!(signed_reg.verify_and_into_map(&trusted_auth, lock_time + 200_000).is_err());
    // Wrong authority fails
    let forged_reg = SignedDepartmentKeyRegistry::sign(&rogue_sk, 1, lock_time - 100, lock_time + 100_000, depts)
        .expect("forged");
    assert!(forged_reg.verify_and_into_map(&trusted_auth, lock_time).is_err());

    // 3. Monotonic silence: SLA breach with no timely response sets official_silent_on_breach=true,
    // and post-deadline Trap 2 / Trap 4 MUST NOT clear it!
    let eval = evaluate_sla_and_escalation(&mut issue, &reg, deadline + 3600).expect("eval");
    assert!(eval.official_silent_dilemma_triggered);
    assert!(issue.official_silent_on_breach);

    tag_bottleneck_desk(
        &mut issue,
        &bwssb_sk,
        "BWSSB_Executive_Engineer",
        "Delayed Desk".to_string(),
        "FILE/DELAY/1".to_string(),
        deadline + 4000,
        &dept_map,
    )
    .expect("post-deadline trap2");
    assert!(issue.official_silent_on_breach, "Trap 2 must NOT clear silence");

    // 4. Forged Trap 2 signature rejected
    let mut forged_t2 = issue.clone();
    forged_t2.current_bottleneck.as_mut().unwrap().file_reference_code = "FILE/TAMPERED".to_string();
    assert!(verify_embedded_accountability_proofs_strict(&forged_t2, None, Some(&dept_map)).is_err());

    // 5. Unauthorized dept key on Trap 4 rejected
    submit_official_resolution_claim(
        &mut issue,
        &bwssb_sk,
        "BWSSB_Executive_Engineer",
        "ab".repeat(32),
        deadline + 5000,
        &dept_map,
    )
    .expect("post-deadline trap4");
    assert!(issue.official_silent_on_breach, "Trap 4 must NOT clear silence");
    assert!(verify_embedded_accountability_proofs_strict(&issue, None, Some(&dept_map)).is_ok());
    let mut missing_claim = issue.clone();
    missing_claim.official_resolution_claim = None;
    assert!(verify_embedded_accountability_proofs_strict(&missing_claim, None, Some(&dept_map)).is_err());
    let mut mismatched_hash = issue.clone();
    mismatched_hash.official_resolution_media_sha256_hex = Some("cd".repeat(32));
    assert!(verify_embedded_accountability_proofs_strict(&mismatched_hash, None, Some(&dept_map)).is_err());
    let wrong_dept = HashMap::new();
    assert!(verify_embedded_accountability_proofs_strict(&issue, None, Some(&wrong_dept)).is_err());

    // 6. R373 Round 2: Whitespace-padded witness nullifier/pubkey MUST be rejected (prevents self-witness/quorum bypass)
    let mut ws_pad_issue = issue.clone();
    ws_pad_issue.proximity_witnesses[0].witness_nullifier_hex =
        format!(" {}", ws_pad_issue.proximity_witnesses[0].witness_nullifier_hex);
    assert!(verify_embedded_accountability_proofs_strict(&ws_pad_issue, None, None).is_err());
    let mut ws_pk_issue = issue;
    ws_pk_issue.proximity_witnesses[0].witness_xonly_pubkey_hex =
        format!("{} ", ws_pk_issue.proximity_witnesses[0].witness_xonly_pubkey_hex);
    assert!(verify_embedded_accountability_proofs_strict(&ws_pk_issue, None, None).is_err());

    // 7. R373 Round 2: Untrimmed colliding entity_code in SignedDepartmentKeyRegistry rejected
    let mut padded_depts = BTreeMap::new();
    padded_depts.insert("BWSSB_Executive_Engineer ".to_string(), vec![bwssb_pk]);
    let padded_reg = SignedDepartmentKeyRegistry::sign(
        &auth_sk,
        2,
        lock_time - 100,
        lock_time + 100_000,
        padded_depts,
    );
    // sign() trims, so tamper directly via struct field to verify verifier rejects untrimmed map keys
    if let Ok(mut reg_obj) = padded_reg {
        let keys = reg_obj
            .departments
            .remove("BWSSB_Executive_Engineer")
            .expect("entry");
        reg_obj
            .departments
            .insert("BWSSB_Executive_Engineer ".to_string(), keys);
        assert!(reg_obj.verify_and_into_map(&trusted_auth, lock_time).is_err());
    }

    // 8. Wave 19 Minor: whitespace-padded authority_pubkey_hex / schnorr_sig_hex MUST be rejected
    let mut padded_auth = signed_reg.clone();
    padded_auth.authority_pubkey_hex = format!(" {}", padded_auth.authority_pubkey_hex);
    assert!(padded_auth.verify_and_into_map(&trusted_auth, lock_time).is_err());
    let mut padded_sig = signed_reg;
    padded_sig.schnorr_sig_hex = format!("{} ", padded_sig.schnorr_sig_hex);
    assert!(padded_sig.verify_and_into_map(&trusted_auth, lock_time).is_err());
}
