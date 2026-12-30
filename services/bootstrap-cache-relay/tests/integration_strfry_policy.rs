use bootstrap_cache_relay::{CivicStrfryPolicyEngine, StrfryPluginOutput};
use civic_crypto_frostr::prelude::{
    compute_dleq_nullifier, residency_commitment_sec1, residency_merkle_leaf_from_c,
    ResidencyMerkleDleqProof, WardResidencyMerkleTree,
};
use civic_ffi_core::nostr_event::sign_ephemeral_nip01_event;
use civic_types::prelude::*;
use k256::schnorr::SigningKey;
use serde_json::json;

fn build_ward_proof(
    ward_id: &str,
    scope_id: &str,
    secret: &[u8],
    blind: &[u8],
) -> ([u8; 32], [u8; 32], String) {
    let c = residency_commitment_sec1(secret, blind).expect("c");
    let mut tree = WardResidencyMerkleTree::new(ward_id);
    let idx = tree
        .append_leaf(residency_merkle_leaf_from_c(ward_id, &c))
        .expect("append");
    let mp = tree.prove(idx).expect("mp");
    let root = tree.root();
    let nul = compute_dleq_nullifier(secret, ward_id, scope_id).expect("nul");
    let proof = ResidencyMerkleDleqProof::prove(
        secret,
        blind,
        ward_id,
        scope_id,
        &root,
        &nul,
        mp.leaf_index,
        mp.siblings,
    )
    .expect("merkle dleq prove");
    (root, nul, hex::encode(proof.to_bytes()))
}

fn build_shared_ward_tree_and_proofs(
    ward_id: &str,
    scope_id: &str,
    actors: &[(&[u8], &[u8])],
) -> ([u8; 32], Vec<([u8; 32], String)>) {
    let mut tree = WardResidencyMerkleTree::new(ward_id);
    let mut idxs = Vec::with_capacity(actors.len());
    for (sec, blind) in actors {
        let c = residency_commitment_sec1(sec, blind).expect("c");
        idxs.push(
            tree.append_leaf(residency_merkle_leaf_from_c(ward_id, &c))
                .expect("append"),
        );
    }
    let root = tree.root();
    let mut proofs = Vec::with_capacity(actors.len());
    for ((sec, blind), idx) in actors.iter().zip(idxs.into_iter()) {
        let mp = tree.prove(idx).expect("mp");
        let nul = compute_dleq_nullifier(sec, ward_id, scope_id).expect("nul");
        let p = ResidencyMerkleDleqProof::prove(
            sec,
            blind,
            ward_id,
            scope_id,
            &root,
            &nul,
            mp.leaf_index,
            mp.siblings,
        )
        .expect("prove");
        proofs.push((nul, hex::encode(p.to_bytes())));
    }
    (root, proofs)
}

fn make_reported_record_with_proof(
    stage: IssueStage,
    issue_id: &str,
    root: [u8; 32],
    nul: [u8; 32],
    proof_hex: String,
) -> GroundIssueRecord {
    GroundIssueRecord {
        issue_id: issue_id.to_string(),
        ward_id: "IN-KA-BLR-W148".to_string(),
        geohash_7: "tdr1v9q".to_string(),
        statutory_rule_id: "INFRA_POTHOLE_002".to_string(),
        title: "Dangerous trench left unbarricaded".to_string(),
        summary: "Cable trench open for 6 days.".to_string(),
        stage,
        created_at_utc: 1_766_040_000,
        sla_locked_at_utc: None,
        sla_deadline_utc: None,
        official_silent_on_breach: false,
        primary_media_sha256_hex: "ab".repeat(32),
        primary_media_dhash_hex: "528d0e8f0e8f2994".to_string(),
        ots_event_id_hex: None,
        reporter_zk_proof: ZkResidencyProofRef {
            circuit_id: "zk_residency_nullifier_v2".to_string(),
            ward_merkle_root_hex: hex::encode(root),
            issue_nullifier_hex: hex::encode(nul),
            ultraplonk_proof_hex: proof_hex,
        },
        proximity_witnesses: vec![],
        jurisdictions: vec![DepartmentJurisdictionState {
            entity_code: "BBMP_Road_Infrastructure_AE".to_string(),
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

fn make_reported_record_with_secret(stage: IssueStage, secret: &[u8]) -> (GroundIssueRecord, [u8; 32]) {
    let issue_id = "issue-w148-road-01";
    let (root, nul, proof_hex) = build_ward_proof("IN-KA-BLR-W148", issue_id, secret, b"test-blind");
    (make_reported_record_with_proof(stage, issue_id, root, nul, proof_hex), root)
}

fn make_reported_record(stage: IssueStage) -> (GroundIssueRecord, [u8; 32]) {
    make_reported_record_with_secret(stage, b"test-voter-secret")
}

#[test]
fn test_strfry_write_policy_blocks_nip09_deletions_illegal_resolved_jumps_and_double_votes() {
    let mut policy = CivicStrfryPolicyEngine::new();
    let sk = SigningKey::from_slice(&[0x52; 32]).expect("sk");
    let now_utc = 1_766_041_200_i64;

    // 1. Valid initial `kind: 30880` (`Reported`) is ACCEPTED when ward Merkle root is pinned
    let (rec, root) = make_reported_record(IssueStage::Reported);
    policy
        .set_ward_merkle_root(&rec.ward_id, root, now_utc)
        .expect("pin ward root");
    let ev1 = sign_ephemeral_nip01_event(
        &sk,
        now_utc,
        30880,
        rec.to_nostr_tags().expect("tags"),
        serde_json::to_string(&rec).expect("json"),
    )
    .expect("sign 30880");

    let out1: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev1, "receivedAt": now_utc + 2 }).to_string(),
            )
            .expect("eval 1"),
    )
    .expect("parse");
    assert_eq!(out1.action, "accept");

    // 2. NIP-09 (`kind: 5`) attempting to delete `ev1.id` is REJECTED
    let del_ev = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 10,
        5,
        vec![vec!["e".to_string(), ev1.id.clone()]],
        "trying to scrub civic record".to_string(),
    )
    .expect("sign kind:5");
    let del_out: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": del_ev, "receivedAt": now_utc + 11 }).to_string(),
            )
            .expect("eval del"),
    )
    .expect("parse");
    assert_eq!(del_out.action, "reject");
    assert!(del_out.msg.contains("immutable civic accountability"));

    // 3. Second pubkey attempting to jump `Reported -> Resolved` on same `issue_id` is REJECTED
    let other_sk = SigningKey::from_slice(&[0x77; 32]).expect("other sk");
    let (mut fake_resolved, _) = make_reported_record_with_secret(IssueStage::Reported, b"other-secret");
    fake_resolved.stage = IssueStage::Resolved;
    let fake_ev = sign_ephemeral_nip01_event(
        &other_sk,
        now_utc + 20,
        30880,
        vec![vec!["d".to_string(), fake_resolved.issue_id.clone()]],
        serde_json::to_string(&fake_resolved).expect("json"),
    )
    .expect("sign fake resolved");
    let fake_out: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": fake_ev, "receivedAt": now_utc + 21 }).to_string(),
            )
            .expect("eval fake"),
    )
    .expect("parse");
    assert_eq!(fake_out.action, "reject");

    // 4. NIP-88 Poll Vote (`kind: 1018`) rejects missing nullifier, accepts first, rejects duplicate
    let poll_id = "bb".repeat(32);
    let (poll_root, poll_nul, poll_proof_hex) =
        build_ward_proof("IN-KA-BLR-W148", &poll_id, b"poll-voter-1", b"poll-blind");
    policy
        .set_ward_merkle_root("IN-KA-BLR-W148", poll_root, now_utc)
        .expect("pin poll ward root");
    let vote_no_nul = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 25,
        1018,
        vec![vec!["e".to_string(), poll_id.clone()]],
        String::new(),
    )
    .expect("vote no nul");
    let vn_out: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": vote_no_nul, "receivedAt": now_utc + 26 })
                    .to_string(),
            )
            .expect("vn"),
    )
    .expect("parse vn");
    assert_eq!(vn_out.action, "reject");

    let nul_hex = hex::encode(poll_nul);
    let vote1 = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 30,
        1018,
        vec![
            vec!["e".to_string(), poll_id.clone()],
            vec!["response".to_string(), "opt1".to_string()],
            vec!["nullifier".to_string(), nul_hex.clone()],
            vec!["ward".to_string(), "IN-KA-BLR-W148".to_string()],
            vec!["residency_proof".to_string(), poll_proof_hex.clone()],
        ],
        String::new(),
    )
    .expect("vote 1");
    let v1_out: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": vote1, "receivedAt": now_utc + 31 }).to_string(),
            )
            .expect("v1"),
    )
    .expect("parse v1");
    assert_eq!(v1_out.action, "accept");

    let vote2_replay = sign_ephemeral_nip01_event(
        &other_sk,
        now_utc + 35,
        1018,
        vec![
            vec!["e".to_string(), poll_id],
            vec!["response".to_string(), "opt1".to_string()],
            vec!["nullifier".to_string(), nul_hex],
            vec!["ward".to_string(), "IN-KA-BLR-W148".to_string()],
            vec!["residency_proof".to_string(), poll_proof_hex],
        ],
        String::new(),
    )
    .expect("vote 2");
    let v2_out: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": vote2_replay, "receivedAt": now_utc + 36 })
                    .to_string(),
            )
            .expect("v2"),
    )
    .expect("parse v2");
    assert_eq!(v2_out.action, "reject");
    assert!(v2_out.msg.contains("duplicate ZK-Residency nullifier"));
}

#[test]
fn test_strfry_policy_enforces_real_zk_collision_private_kinds_india_inr_and_sqlite_persistence() {
    let db_path = std::env::temp_dir().join(format!("sion-policy-test-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let sk = SigningKey::from_slice(&[0x65; 32]).expect("sk");
    let now_utc = 1_766_043_000_i64;

    {
        let mut policy = CivicStrfryPolicyEngine::open_persistent(&db_path).expect("open db");

        // 1. Rejects placeholder "aa".repeat(64) ZK proof
        let (mut bad_rec, bad_root) = make_reported_record(IssueStage::Reported);
        policy
            .set_ward_merkle_root(&bad_rec.ward_id, bad_root, now_utc)
            .expect("pin root");
        bad_rec.reporter_zk_proof.ultraplonk_proof_hex = "aa".repeat(64);
        let bad_ev = sign_ephemeral_nip01_event(
            &sk,
            now_utc,
            30880,
            bad_rec.to_nostr_tags().expect("tags"),
            serde_json::to_string(&bad_rec).expect("json"),
        )
        .expect("sign bad_ev");
        let out: StrfryPluginOutput = serde_json::from_str(
            &policy
                .evaluate_jsonl_line(
                    &json!({ "type": "new", "event": bad_ev, "receivedAt": now_utc + 1 }).to_string(),
                )
                .expect("eval bad_ev"),
        )
        .expect("parse bad_ev out");
        assert_eq!(out.action, "reject");

        // 2. Rejects colliding legacy kind:30166 even with Unicode-escaped key
        let col_ev = sign_ephemeral_nip01_event(
            &sk,
            now_utc,
            30166,
            vec![vec!["d".to_string(), "dev-1".to_string()]],
            r#"{"\u0067eohash_shards":["tdr1v"]}"#.to_string(),
        )
        .expect("sign col_ev");
        let out_col: StrfryPluginOutput = serde_json::from_str(
            &policy
                .evaluate_jsonl_line(
                    &json!({ "type": "new", "event": col_ev, "receivedAt": now_utc + 1 }).to_string(),
                )
                .expect("eval col_ev"),
        )
        .expect("parse col_ev out");
        assert_eq!(out_col.action, "reject");
        assert!(out_col.msg.contains("KIND_COLLISION"));

        // 3. Rejects ALL private-transport-only kinds (3880, 3881, 3882, 3885)
        for k in [3880_u16, 3881_u16, 3882_u16, 3885_u16] {
            let priv_ev = sign_ephemeral_nip01_event(&sk, now_utc, k, vec![], "{}".to_string())
                .expect("sign priv_ev");
            let out_p: StrfryPluginOutput = serde_json::from_str(
                &policy
                    .evaluate_jsonl_line(
                        &json!({ "type": "new", "event": priv_ev, "receivedAt": now_utc + 1 })
                            .to_string(),
                    )
                    .expect("eval priv_ev"),
            )
            .expect("parse priv_ev out");
            assert_eq!(out_p.action, "reject");
            assert!(out_p.msg.contains("PRIVATE_TRANSPORT_ONLY"));
        }

        // 4. Rejects kind:30405 targeting India ("IN-KA") or malformed JSON or tag cashu_mint_url
        for (tags, content) in [
            (
                vec![vec!["region".to_string(), "IN-KA".to_string()]],
                r#"{"region":"IN-KA","cashu_mint_url":"https://mint.example"}"#,
            ),
            (
                vec![
                    vec!["region".to_string(), "IN".to_string()],
                    vec!["cashu_mint_url".to_string(), "https://mint.example".to_string()],
                ],
                r#"{"region":"IN"}"#,
            ),
            (vec![], "not-json"),
        ] {
            let ad_ev = sign_ephemeral_nip01_event(&sk, now_utc, 30405, tags, content.to_string())
                .expect("sign ad_ev");
            let out_ad: StrfryPluginOutput = serde_json::from_str(
                &policy
                    .evaluate_jsonl_line(
                        &json!({ "type": "new", "event": ad_ev, "receivedAt": now_utc + 1 })
                            .to_string(),
                    )
                    .expect("eval ad_ev"),
            )
            .expect("parse ad_ev out");
            assert_eq!(out_ad.action, "reject");
        }

        // 5. Persist a poll vote before simulating restart
        let poll_id = "cc".repeat(32);
        let (p_root, p_nul, p_proof) =
            build_ward_proof("IN-KA-BLR-W148", &poll_id, b"persist-voter", b"persist-blind");
        policy
            .set_ward_merkle_root("IN-KA-BLR-W148", p_root, now_utc)
            .expect("pin poll root");
        let vote = sign_ephemeral_nip01_event(
            &sk,
            now_utc,
            1018,
            vec![
                vec!["e".to_string(), poll_id.clone()],
                vec!["nullifier".to_string(), hex::encode(p_nul)],
                vec!["ward".to_string(), "IN-KA-BLR-W148".to_string()],
                vec!["residency_proof".to_string(), p_proof.clone()],
            ],
            String::new(),
        )
        .expect("sign vote");
        let v_out: StrfryPluginOutput = serde_json::from_str(
            &policy
                .evaluate_jsonl_line(
                    &json!({ "type": "new", "event": vote, "receivedAt": now_utc + 1 }).to_string(),
                )
                .expect("eval vote"),
        )
        .expect("parse vote out");
        assert_eq!(v_out.action, "accept");
    }

    // Reopen fresh engine from disk -> duplicate poll vote MUST STILL be rejected!
    let mut restarted = CivicStrfryPolicyEngine::open_persistent(&db_path).expect("reopen db");
    let (_, p_nul_r, p_proof_r) = build_ward_proof(
        "IN-KA-BLR-W148",
        &"cc".repeat(32),
        b"persist-voter",
        b"persist-blind",
    );
    let vote_dup = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 10,
        1018,
        vec![
            vec!["e".to_string(), "cc".repeat(32)],
            vec!["nullifier".to_string(), hex::encode(p_nul_r)],
            vec!["ward".to_string(), "IN-KA-BLR-W148".to_string()],
            vec!["residency_proof".to_string(), p_proof_r],
        ],
        String::new(),
    )
    .expect("sign vote_dup");
    let d_out: StrfryPluginOutput = serde_json::from_str(
        &restarted
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": vote_dup, "receivedAt": now_utc + 11 })
                    .to_string(),
            )
            .expect("eval vote_dup"),
    )
    .expect("parse vote_dup out");
    assert_eq!(d_out.action, "reject");
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn test_strfry_policy_verifies_real_witness_and_vote_sigs_and_rejects_duplicates() {
    use civic_accountability_engine::prelude::sign_proximity_witness;
    use k256::schnorr::{signature::Signer, Signature};

    let mut policy = CivicStrfryPolicyEngine::new();
    let sk = SigningKey::from_slice(&[0x59; 32]).expect("sk");
    let now_utc = 1_766_044_000_i64;

    // 1. Valid distinct signed witnesses with real 712B Merkle+DLEQ residency proofs accepted
    let issue_ok_id = "issue-w148-road-01";
    let (ok_root, ok_proofs) = build_shared_ward_tree_and_proofs(
        "IN-KA-BLR-W148",
        issue_ok_id,
        &[
            (b"witness-test-ok", b"b0"),
            (b"w1-sec", b"b1"),
            (b"w2-sec", b"b2"),
            (b"w3-sec", b"b3"),
        ],
    );
    policy
        .set_ward_merkle_root("IN-KA-BLR-W148", ok_root, now_utc)
        .expect("pin ok root");
    let mut rec_ok = make_reported_record_with_proof(
        IssueStage::Reported,
        issue_ok_id,
        ok_root,
        ok_proofs[0].0,
        ok_proofs[0].1.clone(),
    );
    let ev_rep = sign_ephemeral_nip01_event(
        &sk,
        now_utc - 2,
        30880,
        rec_ok.to_nostr_tags().expect("tags"),
        serde_json::to_string(&rec_ok).expect("json"),
    )
    .expect("sign rep");
    let out_rep: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_rep, "receivedAt": now_utc - 1 }).to_string(),
            )
            .expect("eval rep"),
    )
    .expect("parse rep");
    assert_eq!(out_rep.action, "accept");

    let w1_sk = SigningKey::from_slice(&[0x81; 32]).expect("w1");
    let w2_sk = SigningKey::from_slice(&[0x82; 32]).expect("w2");
    let w3_sk = SigningKey::from_slice(&[0x83; 32]).expect("w3");
    let mut w1 = sign_proximity_witness(&w1_sk, &rec_ok.issue_id, hex::encode(ok_proofs[1].0), "tdr1v9q", -60, now_utc)
        .expect("w1 sig");
    w1.residency_proof_hex = Some(ok_proofs[1].1.clone());
    let mut w2 = sign_proximity_witness(&w2_sk, &rec_ok.issue_id, hex::encode(ok_proofs[2].0), "tdr1v9q", -62, now_utc)
        .expect("w2 sig");
    w2.residency_proof_hex = Some(ok_proofs[2].1.clone());
    let mut w3 = sign_proximity_witness(&w3_sk, &rec_ok.issue_id, hex::encode(ok_proofs[3].0), "tdr1v9q", -64, now_utc)
        .expect("w3 sig");
    w3.residency_proof_hex = Some(ok_proofs[3].1.clone());
    rec_ok.proximity_witnesses = vec![w1.clone(), w2, w3];

    let mut rec_corr = rec_ok.clone();
    rec_corr.stage = IssueStage::Corroborated;
    let ev_corr = sign_ephemeral_nip01_event(
        &sk,
        now_utc - 1,
        30880,
        rec_corr.to_nostr_tags().expect("tags"),
        serde_json::to_string(&rec_corr).expect("json"),
    )
    .expect("sign corr");
    let out_corr: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_corr, "receivedAt": now_utc }).to_string(),
            )
            .expect("eval corr"),
    )
    .expect("parse corr");
    assert_eq!(out_corr.action, "accept");

    rec_ok.stage = IssueStage::LockedSlaActive;
    rec_ok.sla_locked_at_utc = Some(now_utc);
    rec_ok.sla_deadline_utc = Some(now_utc + 96 * 3600);
    let ev_ok = sign_ephemeral_nip01_event(
        &sk,
        now_utc,
        30880,
        rec_ok.to_nostr_tags().expect("tags"),
        serde_json::to_string(&rec_ok).expect("json"),
    )
    .expect("sign ok");
    let out_ok: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_ok, "receivedAt": now_utc + 1 }).to_string(),
            )
            .expect("eval ok"),
    )
    .expect("parse ok");
    assert_eq!(out_ok.action, "accept");

    // 2. Three duplicate copies of a single valid witness MUST be rejected
    let (dup_root, dup_nul, dup_proof_hex) = build_ward_proof(
        "IN-KA-BLR-W148",
        "issue-w148-dup-01",
        b"witness-test-dup",
        b"test-blind",
    );
    policy
        .set_ward_merkle_root("IN-KA-BLR-W148", dup_root, now_utc)
        .expect("pin dup root");
    let mut rec_dup = make_reported_record_with_proof(
        IssueStage::Reported,
        "issue-w148-dup-01",
        dup_root,
        dup_nul,
        dup_proof_hex,
    );
    let w_dup = sign_proximity_witness(&w1_sk, &rec_dup.issue_id, "04".repeat(32), "tdr1v9q", -60, now_utc)
        .expect("w_dup");
    rec_dup.proximity_witnesses = vec![w_dup.clone(), w_dup.clone(), w_dup];
    rec_dup.stage = IssueStage::LockedSlaActive;
    rec_dup.sla_locked_at_utc = Some(now_utc);
    rec_dup.sla_deadline_utc = Some(now_utc + 96 * 3600);
    let ev_dup = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 2,
        30880,
        rec_dup.to_nostr_tags().expect("tags"),
        serde_json::to_string(&rec_dup).expect("json"),
    )
    .expect("sign dup");
    let out_dup: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_dup, "receivedAt": now_utc + 3 }).to_string(),
            )
            .expect("eval dup"),
    )
    .expect("parse dup");
    assert_eq!(out_dup.action, "reject");

    // 3. Forged signature (valid 64B Schnorr sig over WRONG message) MUST be rejected
    let (bad_root, bad_nul, bad_proof_hex) = build_ward_proof(
        "IN-KA-BLR-W148",
        "issue-w148-bad-01",
        b"witness-test-bad",
        b"test-blind",
    );
    policy
        .set_ward_merkle_root("IN-KA-BLR-W148", bad_root, now_utc)
        .expect("pin bad root");
    let mut rec_bad = make_reported_record_with_proof(
        IssueStage::Reported,
        "issue-w148-bad-01",
        bad_root,
        bad_nul,
        bad_proof_hex,
    );
    let wrong_sig: Signature = w1_sk.sign(b"unrelated-message");
    let mut w_bad = w1;
    w_bad.schnorr_sig_hex = hex::encode(wrong_sig.to_bytes());
    rec_bad.proximity_witnesses = vec![w_bad];
    rec_bad.stage = IssueStage::Reported;
    rec_bad.sla_locked_at_utc = None;
    rec_bad.sla_deadline_utc = None;
    let ev_bad = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 4,
        30880,
        rec_bad.to_nostr_tags().expect("tags"),
        serde_json::to_string(&rec_bad).expect("json"),
    )
    .expect("sign bad");
    let out_bad: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_bad, "receivedAt": now_utc + 5 }).to_string(),
            )
            .expect("eval bad"),
    )
    .expect("parse bad");
    assert_eq!(out_bad.action, "reject");
}

#[test]
fn kind_3883_multisig_gate_fails_closed() {
    use civic_compliance_core::legal_gateway::kind3883_signing_digest;
    use std::collections::HashSet;

    let now_utc = 1_766_041_200_i64;
    let expires_s = (now_utc + 3600).to_string();
    let nonce_s = "0123456789abcdef0123456789abcdef".to_string();
    let content_ok = r#"{"action":"withhold","reason_code":"court_order"}"#.to_string();
    let pub_sk = SigningKey::from_slice(&[0x41; 32]).expect("pub sk");
    let m1_sk = SigningKey::from_slice(&[0x51; 32]).expect("m1");
    let m2_sk = SigningKey::from_slice(&[0x52; 32]).expect("m2");
    let m3_sk = SigningKey::from_slice(&[0x53; 32]).expect("m3");
    let m1_pk = hex::encode(m1_sk.verifying_key().to_bytes());
    let m2_pk = hex::encode(m2_sk.verifying_key().to_bytes());
    let m3_pk = hex::encode(m3_sk.verifying_key().to_bytes());

    let target = "ab".repeat(32);
    let base_tags = vec![
        vec!["e".to_string(), target.clone()],
        vec!["jurisdiction".to_string(), "IN".to_string()],
        vec!["expires_at".to_string(), expires_s.clone()],
        vec!["nonce".to_string(), nonce_s.clone()],
    ];
    let digest = kind3883_signing_digest(now_utc, &content_ok, &base_tags);
    let sig1 = hex::encode(m1_sk.sign_raw(&digest, &[0; 32]).expect("s1").to_bytes());
    let sig2 = hex::encode(m2_sk.sign_raw(&digest, &[0; 32]).expect("s2").to_bytes());

    let mut two_tags = base_tags.clone();
    two_tags.push(vec!["mod_sig".to_string(), m1_pk.clone(), sig1.clone()]);
    two_tags.push(vec!["mod_sig".to_string(), m2_pk.clone(), sig2.clone()]);
    let ev_valid = sign_ephemeral_nip01_event(&pub_sk, now_utc, 3883, two_tags.clone(), content_ok.clone())
        .expect("sign valid 3883");

    // 1. Unconfigured policy engine MUST reject kind:3883
    let mut uncfg = CivicStrfryPolicyEngine::new();
    uncfg.set_moderation_policy(HashSet::new(), 2);
    let out_uncfg: StrfryPluginOutput = serde_json::from_str(
        &uncfg
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_valid, "receivedAt": now_utc + 1 }).to_string(),
            )
            .expect("eval uncfg"),
    )
    .expect("parse uncfg");
    assert_eq!(out_uncfg.action, "reject");

    // 2. Configure 2-of-3 quorum -> 2-sig event ACCEPTED
    let mut policy = CivicStrfryPolicyEngine::new();
    policy.set_moderation_policy([m1_pk.clone(), m2_pk.clone(), m3_pk].into_iter().collect(), 2);
    let out_ok: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_valid, "receivedAt": now_utc + 1 }).to_string(),
            )
            .expect("eval ok"),
    )
    .expect("parse ok");
    assert_eq!(out_ok.action, "accept");

    // 3. 1-sig event MUST be rejected
    let mut one_tags = base_tags.clone();
    one_tags.push(vec!["mod_sig".to_string(), m1_pk.clone(), sig1.clone()]);
    let ev_one = sign_ephemeral_nip01_event(&pub_sk, now_utc, 3883, one_tags, content_ok.clone())
        .expect("sign one");
    let out_one: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_one, "receivedAt": now_utc + 2 }).to_string(),
            )
            .expect("eval one"),
    )
    .expect("parse one");
    assert_eq!(out_one.action, "reject");

    // 4. Extra element on mod_sig[3] MUST be rejected (prevents post-signing tag injection)
    let mut inj_tags = two_tags;
    inj_tags.push(vec!["mod_sig".to_string(), "junk".to_string(), "bad".to_string(), "extra".to_string()]);
    let ev_inj = sign_ephemeral_nip01_event(&pub_sk, now_utc, 3883, inj_tags, content_ok.clone())
        .expect("sign inj");
    let out_inj: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_inj, "receivedAt": now_utc + 2 }).to_string(),
            )
            .expect("eval inj"),
    )
    .expect("parse inj");
    assert_eq!(out_inj.action, "reject");

    // 5. Wildcard "*" target MUST be rejected even with 2 valid sigs
    let wc_base = vec![
        vec!["e".to_string(), "*".to_string()],
        vec!["jurisdiction".to_string(), "IN".to_string()],
        vec!["expires_at".to_string(), expires_s.clone()],
        vec!["nonce".to_string(), nonce_s.clone()],
    ];
    let wc_d = kind3883_signing_digest(now_utc, &content_ok, &wc_base);
    let mut wc_tags = wc_base;
    wc_tags.push(vec!["mod_sig".to_string(), m1_pk.clone(), hex::encode(m1_sk.sign_raw(&wc_d, &[0; 32]).expect("ws1").to_bytes())]);
    wc_tags.push(vec!["mod_sig".to_string(), m2_pk.clone(), hex::encode(m2_sk.sign_raw(&wc_d, &[0; 32]).expect("ws2").to_bytes())]);
    let ev_wc = sign_ephemeral_nip01_event(&pub_sk, now_utc, 3883, wc_tags, content_ok.clone()).expect("sign wc");
    let out_wc: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_wc, "receivedAt": now_utc + 3 }).to_string(),
            )
            .expect("eval wc"),
    )
    .expect("parse wc");
    assert_eq!(out_wc.action, "reject");

    // 6. Unknown confidential tag & "rule 16" content MUST be rejected
    let r16_base = vec![
        vec!["e".to_string(), target],
        vec!["jurisdiction".to_string(), "IN".to_string()],
        vec!["expires_at".to_string(), expires_s],
        vec!["nonce".to_string(), nonce_s],
        vec!["rule16_ref".to_string(), "secret".to_string()],
    ];
    let r16_d = kind3883_signing_digest(now_utc, &content_ok, &r16_base);
    let mut r16_tags = r16_base;
    r16_tags.push(vec!["mod_sig".to_string(), m1_pk, hex::encode(m1_sk.sign_raw(&r16_d, &[0; 32]).expect("rs1").to_bytes())]);
    r16_tags.push(vec!["mod_sig".to_string(), m2_pk, hex::encode(m2_sk.sign_raw(&r16_d, &[0; 32]).expect("rs2").to_bytes())]);
    let ev_r16 = sign_ephemeral_nip01_event(&pub_sk, now_utc, 3883, r16_tags, content_ok).expect("sign r16");
    let out_r16: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_r16, "receivedAt": now_utc + 4 }).to_string(),
            )
            .expect("eval r16"),
    )
    .expect("parse r16");
    assert_eq!(out_r16.action, "reject");
    let _ = (sig1, sig2);
}

#[test]
fn wave17_kind3883_persistent_nonce_replay_and_monotonic_ts() {
    use civic_compliance_core::legal_gateway::kind3883_signing_digest;
    use k256::schnorr::SigningKey;

    let tmp_db = std::env::temp_dir().join(format!(
        "sion-w17-k3883-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_db);
    let _ = std::fs::remove_file(tmp_db.with_extension("db-wal"));
    let _ = std::fs::remove_file(tmp_db.with_extension("db-shm"));

    let now_utc = 1_766_041_200_i64;
    let m1_sk = SigningKey::from_slice(&[0x61; 32]).expect("m1");
    let m2_sk = SigningKey::from_slice(&[0x62; 32]).expect("m2");
    let m1_pk = hex::encode(m1_sk.verifying_key().to_bytes());
    let m2_pk = hex::encode(m2_sk.verifying_key().to_bytes());
    let pub_sk = SigningKey::from_slice(&[0x63; 32]).expect("pub");

    let mk_3883 = |ts: i64, nonce: &str| {
        let content_ok = r#"{"action":"withhold","reason_code":"court_order"}"#.to_string();
        let mut tags = vec![
            vec!["e".to_string(), "aa".repeat(32)],
            vec!["jurisdiction".to_string(), "IN".to_string()],
            vec!["expires_at".to_string(), (now_utc + 86_400).to_string()],
            vec!["nonce".to_string(), nonce.to_string()],
        ];
        let d = kind3883_signing_digest(ts, &content_ok, &tags);
        tags.push(vec!["mod_sig".to_string(), m1_pk.clone(), hex::encode(m1_sk.sign_raw(&d, &[0; 32]).expect("s1").to_bytes())]);
        tags.push(vec!["mod_sig".to_string(), m2_pk.clone(), hex::encode(m2_sk.sign_raw(&d, &[0; 32]).expect("s2").to_bytes())]);
        sign_ephemeral_nip01_event(&pub_sk, ts, 3883, tags, content_ok).expect("sign")
    };

    let mut policy = CivicStrfryPolicyEngine::open_persistent(&tmp_db).expect("open db");
    policy.set_moderation_policy([m1_pk.clone(), m2_pk.clone()].into_iter().collect(), 2);

    let ev1 = mk_3883(now_utc, "0123456789abcdef01");
    let out1: StrfryPluginOutput = serde_json::from_str(
        &policy.evaluate_jsonl_line(&json!({ "type": "new", "event": ev1, "receivedAt": now_utc + 1 }).to_string()).expect("eval1")
    ).expect("parse1");
    assert_eq!(out1.action, "accept");

    // Reopen persistent DB to prove durability across restarts
    drop(policy);
    let mut policy2 = CivicStrfryPolicyEngine::open_persistent(&tmp_db).expect("reopen db");
    policy2.set_moderation_policy([m1_pk.clone(), m2_pk.clone()].into_iter().collect(), 2);

    // 1. Replayed exact nonce MUST be rejected
    let ev_replay = mk_3883(now_utc + 10, "0123456789abcdef01");
    let out_replay: StrfryPluginOutput = serde_json::from_str(
        &policy2.evaluate_jsonl_line(&json!({ "type": "new", "event": ev_replay, "receivedAt": now_utc + 11 }).to_string()).expect("eval replay")
    ).expect("parse replay");
    assert_eq!(out_replay.action, "reject");

    // 2. Fresh nonce with older/equal created_at for same (target, jurisdiction) MUST be rejected
    let ev_old = mk_3883(now_utc, "fedcba987654321002");
    let out_old: StrfryPluginOutput = serde_json::from_str(
        &policy2.evaluate_jsonl_line(&json!({ "type": "new", "event": ev_old, "receivedAt": now_utc + 12 }).to_string()).expect("eval old")
    ).expect("parse old");
    assert_eq!(out_old.action, "reject");

    // 3. Fresh nonce with strictly newer created_at AND duplicate same target ('e' + 'x') MUST be accepted
    let ev_new = mk_3883(now_utc + 5, "fedcba987654321003");
    let out_new: StrfryPluginOutput = serde_json::from_str(
        &policy2.evaluate_jsonl_line(&json!({ "type": "new", "event": ev_new, "receivedAt": now_utc + 13 }).to_string()).expect("eval new")
    ).expect("parse new");
    assert_eq!(out_new.action, "accept");

    let dup_target_content = r#"{"action":"withhold","reason_code":"court_order"}"#.to_string();
    let mut dup_target_tags = vec![
        vec!["e".to_string(), "bb".repeat(32)],
        vec!["x".to_string(), "bb".repeat(32)],
        vec!["jurisdiction".to_string(), "IN".to_string()],
        vec!["expires_at".to_string(), (now_utc + 86_400).to_string()],
        vec!["nonce".to_string(), "fedcba987654321004".to_string()],
    ];
    let dt_d = kind3883_signing_digest(now_utc + 6, &dup_target_content, &dup_target_tags);
    dup_target_tags.push(vec!["mod_sig".to_string(), m1_pk.clone(), hex::encode(m1_sk.sign_raw(&dt_d, &[0; 32]).expect("s1").to_bytes())]);
    dup_target_tags.push(vec!["mod_sig".to_string(), m2_pk.clone(), hex::encode(m2_sk.sign_raw(&dt_d, &[0; 32]).expect("s2").to_bytes())]);
    let ev_dt = sign_ephemeral_nip01_event(&pub_sk, now_utc + 6, 3883, dup_target_tags, dup_target_content.clone()).expect("sign dt");
    let out_dt: StrfryPluginOutput = serde_json::from_str(
        &policy2.evaluate_jsonl_line(&json!({ "type": "new", "event": ev_dt, "receivedAt": now_utc + 14 }).to_string()).expect("eval dt")
    ).expect("parse dt");
    assert_eq!(out_dt.action, "accept");

    // 4. Duplicate single-value 'nonce' tag MUST be rejected
    let mut dup_nonce_tags = vec![
        vec!["e".to_string(), "cc".repeat(32)],
        vec!["jurisdiction".to_string(), "IN".to_string()],
        vec!["expires_at".to_string(), (now_utc + 86_400).to_string()],
        vec!["nonce".to_string(), "fedcba987654321005".to_string()],
        vec!["nonce".to_string(), "fedcba987654321006".to_string()],
    ];
    let dn_d = kind3883_signing_digest(now_utc + 7, &dup_target_content, &dup_nonce_tags);
    dup_nonce_tags.push(vec!["mod_sig".to_string(), m1_pk, hex::encode(m1_sk.sign_raw(&dn_d, &[0; 32]).expect("s1").to_bytes())]);
    dup_nonce_tags.push(vec!["mod_sig".to_string(), m2_pk, hex::encode(m2_sk.sign_raw(&dn_d, &[0; 32]).expect("s2").to_bytes())]);
    let ev_dn = sign_ephemeral_nip01_event(&pub_sk, now_utc + 7, 3883, dup_nonce_tags, dup_target_content).expect("sign dn");
    let out_dn: StrfryPluginOutput = serde_json::from_str(
        &policy2.evaluate_jsonl_line(&json!({ "type": "new", "event": ev_dn, "receivedAt": now_utc + 15 }).to_string()).expect("eval dn")
    ).expect("parse dn");
    assert_eq!(out_dn.action, "reject");

    let _ = std::fs::remove_file(&tmp_db);
    let _ = std::fs::remove_file(tmp_db.with_extension("db-wal"));
    let _ = std::fs::remove_file(tmp_db.with_extension("db-shm"));
}

#[test]
fn wave18_relay_rejects_unpinned_cross_ward_unsigned_trap2_and_silence_erasure() {
    use civic_accountability_engine::prelude::sign_proximity_witness;

    let tmp_db = std::env::temp_dir().join(format!("sion-w18-relay-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&tmp_db);
    let _ = std::fs::remove_file(tmp_db.with_extension("db-wal"));
    let _ = std::fs::remove_file(tmp_db.with_extension("db-shm"));

    let now_utc = 1_766_050_000_i64;
    let sk = SigningKey::from_slice(&[0x71; 32]).expect("sk");
    let eval_ev = |p: &mut CivicStrfryPolicyEngine, ev: &civic_ffi_core::nostr_event::Nip01SignedEvent, rx: i64| {
        let out: StrfryPluginOutput = serde_json::from_str(
            &p.evaluate_jsonl_line(&json!({ "type": "new", "event": ev, "receivedAt": rx }).to_string())
                .expect("eval"),
        )
        .expect("parse");
        out
    };

    let mut policy = CivicStrfryPolicyEngine::open_persistent(&tmp_db).expect("open db");

    // 1. Unpinned ward MUST fail closed on kind:30880 and kind:1018
    let issue_id = "issue-w18-relay-01";
    let (root, proofs) = build_shared_ward_tree_and_proofs(
        "IN-KA-BLR-W148",
        issue_id,
        &[
            (b"rep", b"br"),
            (b"w1", b"b1"),
            (b"w2", b"b2"),
            (b"w3", b"b3"),
        ],
    );
    let mut rec = make_reported_record_with_proof(
        IssueStage::Reported,
        issue_id,
        root,
        proofs[0].0,
        proofs[0].1.clone(),
    );
    let ev_unpinned = sign_ephemeral_nip01_event(
        &sk,
        now_utc,
        30880,
        rec.to_nostr_tags().expect("tags"),
        serde_json::to_string(&rec).expect("json"),
    )
    .expect("sign");
    assert_eq!(eval_ev(&mut policy, &ev_unpinned, now_utc + 1).action, "reject");

    // 2. Pin DIFFERENT root (cross-ward swap) -> rejected
    let (other_root, _, _) = build_ward_proof("IN-KA-BLR-W149", issue_id, b"other", b"bo");
    policy
        .set_ward_merkle_root("IN-KA-BLR-W148", other_root, now_utc)
        .expect("pin wrong root");
    assert_eq!(eval_ev(&mut policy, &ev_unpinned, now_utc + 1).action, "reject");

    // 3. Pin true root -> Reported accepted
    policy
        .set_ward_merkle_root("IN-KA-BLR-W148", root, now_utc)
        .expect("pin true root");
    assert_eq!(eval_ev(&mut policy, &ev_unpinned, now_utc + 1).action, "accept");

    // 4. Advance to Corroborated -> LockedSlaActive with real 712B witness proofs
    let mk_w = |idx: usize, key: u8| {
        let wsk = SigningKey::from_slice(&[key; 32]).expect("wsk");
        let mut w = sign_proximity_witness(&wsk, issue_id, hex::encode(proofs[idx].0), "tdr1v9q", -60, now_utc + 2)
            .expect("w");
        w.residency_proof_hex = Some(proofs[idx].1.clone());
        w
    };
    rec.proximity_witnesses = vec![mk_w(1, 0x81), mk_w(2, 0x82), mk_w(3, 0x83)];
    rec.stage = IssueStage::Corroborated;
    let ev_corr = sign_ephemeral_nip01_event(&sk, now_utc + 2, 30880, rec.to_nostr_tags().expect("tags"), serde_json::to_string(&rec).expect("json")).expect("corr");
    assert_eq!(eval_ev(&mut policy, &ev_corr, now_utc + 3).action, "accept");

    rec.stage = IssueStage::LockedSlaActive;
    rec.sla_locked_at_utc = Some(now_utc + 3);
    rec.sla_deadline_utc = Some(now_utc + 3 + 72 * 3600);
    let ev_lock = sign_ephemeral_nip01_event(&sk, now_utc + 3, 30880, rec.to_nostr_tags().expect("tags"), serde_json::to_string(&rec).expect("json")).expect("lock");
    assert_eq!(eval_ev(&mut policy, &ev_lock, now_utc + 4).action, "accept");

    // 5. BreachedEscalated with official_silent_on_breach = true accepted
    rec.stage = IssueStage::BreachedEscalated;
    rec.official_silent_on_breach = true;
    let ev_breach = sign_ephemeral_nip01_event(&sk, now_utc + 5, 30880, rec.to_nostr_tags().expect("tags"), serde_json::to_string(&rec).expect("json")).expect("breach");
    assert_eq!(eval_ev(&mut policy, &ev_breach, now_utc + 6).action, "accept");

    // 6. Restart relay from SQLite and try to ERASE official_silent_on_breach -> MUST REJECT!
    drop(policy);
    let mut policy2 = CivicStrfryPolicyEngine::open_persistent(&tmp_db).expect("reopen db");
    let mut erase_rec = rec.clone();
    erase_rec.official_silent_on_breach = false;
    let ev_erase = sign_ephemeral_nip01_event(&sk, now_utc + 10, 30880, erase_rec.to_nostr_tags().expect("tags"), serde_json::to_string(&erase_rec).expect("json")).expect("erase");
    let out_erase = eval_ev(&mut policy2, &ev_erase, now_utc + 11);
    assert_eq!(out_erase.action, "reject");
    assert!(
        out_erase.msg.contains("monotonic")
            || out_erase.msg.contains("official_silent_on_breach"),
        "unexpected reject msg: {}",
        out_erase.msg
    );

    // 7. Unsigned Trap 2 bottleneck MUST be rejected even with officer key configured
    policy2.set_authorized_officer_pubkeys([hex::encode(sk.verifying_key().to_bytes())].into_iter().collect());
    let mut unsigned_t2 = rec;
    unsigned_t2.current_bottleneck = Some(BottleneckDeskRecord {
        entity_code: String::new(),
        desk_designation: "Fake Desk".to_string(),
        tagged_by_pubkey_hex: hex::encode(sk.verifying_key().to_bytes()),
        tagged_at_utc: now_utc + 12,
        file_reference_code: "FILE/FAKE".to_string(),
        schnorr_sig_hex: String::new(),
    });
    let ev_t2 = sign_ephemeral_nip01_event(&sk, now_utc + 12, 30880, unsigned_t2.to_nostr_tags().expect("tags"), serde_json::to_string(&unsigned_t2).expect("json")).expect("t2");
    assert_eq!(eval_ev(&mut policy2, &ev_t2, now_utc + 13).action, "reject");

    // 8. kind:1018 missing residency_proof MUST be rejected
    let poll_vote = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 14,
        1018,
        vec![
            vec!["e".to_string(), "dd".repeat(32)],
            vec!["nullifier".to_string(), "ee".repeat(32)],
        ],
        String::new(),
    )
    .expect("poll vote");
    assert_eq!(eval_ev(&mut policy2, &poll_vote, now_utc + 15).action, "reject");

    // 9. Self-signed Trap 2 / Trap 4 from unauthorized officer key MUST be rejected,
    //    AND late post-deadline Trap 4 with official_silent_on_breach=false MUST be rejected
    //    even if BreachedEscalated was never seen before.
    use civic_accountability_engine::prelude::{submit_official_resolution_claim, tag_bottleneck_desk};
    use std::collections::{HashMap, HashSet};
    let issue_late_id = "issue-w18-late-trap4";
    let (late_root, late_proofs) = build_shared_ward_tree_and_proofs(
        "IN-KA-BLR-W148",
        issue_late_id,
        &[
            (b"late-rep", b"lr"),
            (b"late-w1", b"l1"),
            (b"late-w2", b"l2"),
            (b"late-w3", b"l3"),
        ],
    );
    policy2
        .set_ward_merkle_root("IN-KA-BLR-W148", late_root, now_utc + 20)
        .expect("pin late root");
    let mut late_rec = make_reported_record_with_proof(
        IssueStage::Reported,
        issue_late_id,
        late_root,
        late_proofs[0].0,
        late_proofs[0].1.clone(),
    );
    let ev_l0 = sign_ephemeral_nip01_event(&sk, now_utc + 20, 30880, late_rec.to_nostr_tags().expect("tags"), serde_json::to_string(&late_rec).expect("json")).expect("l0");
    assert_eq!(eval_ev(&mut policy2, &ev_l0, now_utc + 21).action, "accept");

    let mk_late_w = |idx: usize, key: u8| {
        let wsk = SigningKey::from_slice(&[key; 32]).expect("wsk");
        let mut w = sign_proximity_witness(&wsk, issue_late_id, hex::encode(late_proofs[idx].0), "tdr1v9q", -60, now_utc + 21)
            .expect("w");
        w.residency_proof_hex = Some(late_proofs[idx].1.clone());
        w
    };
    late_rec.proximity_witnesses = vec![mk_late_w(1, 0x91), mk_late_w(2, 0x92), mk_late_w(3, 0x93)];
    late_rec.stage = IssueStage::Corroborated;
    let ev_l1 = sign_ephemeral_nip01_event(&sk, now_utc + 21, 30880, late_rec.to_nostr_tags().expect("tags"), serde_json::to_string(&late_rec).expect("json")).expect("l1");
    assert_eq!(eval_ev(&mut policy2, &ev_l1, now_utc + 22).action, "accept");

    let late_deadline = now_utc + 100;
    late_rec.stage = IssueStage::LockedSlaActive;
    late_rec.sla_locked_at_utc = Some(now_utc + 22);
    late_rec.sla_deadline_utc = Some(late_deadline);
    let ev_l2 = sign_ephemeral_nip01_event(&sk, now_utc + 22, 30880, late_rec.to_nostr_tags().expect("tags"), serde_json::to_string(&late_rec).expect("json")).expect("l2");
    assert_eq!(eval_ev(&mut policy2, &ev_l2, now_utc + 23).action, "accept");

    // 9a. Rogue officer key self-signs valid Trap 2 bottleneck -> rejected by officer allowlist
    let rogue_off_sk = SigningKey::from_slice(&[0x55; 32]).expect("rogue off");
    let rogue_off_pk = hex::encode(rogue_off_sk.verifying_key().to_bytes());
    let mut rogue_map = HashMap::new();
    rogue_map.insert("BBMP_Road_Infrastructure_AE".to_string(), HashSet::from([rogue_off_pk]));
    let mut rogue_t2 = late_rec.clone();
    tag_bottleneck_desk(&mut rogue_t2, &rogue_off_sk, "BBMP_Road_Infrastructure_AE", "Rogue Desk".to_string(), "F/1".to_string(), now_utc + 30, &rogue_map).expect("sign rogue t2");
    let ev_rogue_t2 = sign_ephemeral_nip01_event(&sk, now_utc + 30, 30880, rogue_t2.to_nostr_tags().expect("tags"), serde_json::to_string(&rogue_t2).expect("json")).expect("rogue t2");
    assert_eq!(eval_ev(&mut policy2, &ev_rogue_t2, now_utc + 31).action, "reject");

    // 9b. Authorized officer submits Trap 4 AFTER deadline with official_silent_on_breach=false -> rejected!
    let auth_off_sk = sk.clone();
    let auth_off_pk = hex::encode(auth_off_sk.verifying_key().to_bytes());
    let mut auth_map = HashMap::new();
    auth_map.insert("BBMP_Road_Infrastructure_AE".to_string(), HashSet::from([auth_off_pk]));
    let mut late_t4 = late_rec.clone();
    submit_official_resolution_claim(&mut late_t4, &auth_off_sk, "BBMP_Road_Infrastructure_AE", "ab".repeat(32), late_deadline + 50, &auth_map).expect("sign late t4");
    assert!(late_t4.official_silent_on_breach);
    late_t4.official_silent_on_breach = false; // attacker strips silence flag!
    let ev_late_t4_bad = sign_ephemeral_nip01_event(&auth_off_sk, late_deadline + 50, 30880, late_t4.to_nostr_tags().expect("tags"), serde_json::to_string(&late_t4).expect("json")).expect("late t4 bad");
    let out_late_bad = eval_ev(&mut policy2, &ev_late_t4_bad, late_deadline + 51);
    assert_eq!(out_late_bad.action, "reject");
    assert!(out_late_bad.msg.contains("official_silent_on_breach"));

    // 10. R373 Round 2: Backdated Trap 4 (signed_at_utc <= deadline) received AFTER deadline MUST be rejected!
    let mut backdated_t4 = late_rec.clone();
    submit_official_resolution_claim(
        &mut backdated_t4,
        &auth_off_sk,
        "BBMP_Road_Infrastructure_AE",
        "ef".repeat(32),
        late_deadline - 10,
        &auth_map,
    )
    .expect("sign backdated t4");
    assert!(!backdated_t4.official_silent_on_breach);
    let ev_backdated_t4 = sign_ephemeral_nip01_event(
        &auth_off_sk,
        late_deadline - 5,
        30880,
        backdated_t4.to_nostr_tags().expect("tags"),
        serde_json::to_string(&backdated_t4).expect("json"),
    )
    .expect("ev backdated t4");
    let out_bd = eval_ev(&mut policy2, &ev_backdated_t4, late_deadline + 5);
    assert_eq!(out_bd.action, "reject");
    assert!(out_bd.msg.contains("official_silent_on_breach"));

    // 11. R373 Round 2: Extending or clearing pinned sla_deadline_utc MUST be rejected!
    let mut ext_rec = late_rec;
    ext_rec.sla_deadline_utc = Some(late_deadline + 3600);
    let ev_ext = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 25,
        30880,
        ext_rec.to_nostr_tags().expect("tags"),
        serde_json::to_string(&ext_rec).expect("json"),
    )
    .expect("ev ext");
    let out_ext = eval_ev(&mut policy2, &ev_ext, now_utc + 26);
    assert_eq!(out_ext.action, "reject");
    assert!(out_ext.msg.contains("sla_deadline_utc"));

    // 12. R373 Round 2: kind:1018 mixed-case 'e' tag rejected & cross-ward vote on kind:1068 poll rejected
    let poll_create = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 30,
        1068,
        vec![vec!["ward".to_string(), "IN-KA-BLR-W148".to_string()]],
        "Drain repair poll".to_string(),
    )
    .expect("poll create");
    assert_eq!(eval_ev(&mut policy2, &poll_create, now_utc + 31).action, "accept");

    let mixed_pid = format!("A{}", &poll_create.id[1..]);
    let vote_mixed = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 32,
        1018,
        vec![
            vec!["e".to_string(), mixed_pid],
            vec!["nullifier".to_string(), "12".repeat(32)],
            vec!["ward".to_string(), "IN-KA-BLR-W148".to_string()],
            vec!["residency_proof".to_string(), late_proofs[0].1.clone()],
        ],
        String::new(),
    )
    .expect("vote mixed");
    assert_eq!(eval_ev(&mut policy2, &vote_mixed, now_utc + 33).action, "reject");

    let (w149_root, w149_nul, w149_proof) =
        build_ward_proof("IN-KA-BLR-W149", &poll_create.id, b"w149-voter", b"w149-b");
    policy2
        .set_ward_merkle_root("IN-KA-BLR-W149", w149_root, now_utc + 34)
        .expect("pin w149");
    let vote_cross = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 35,
        1018,
        vec![
            vec!["e".to_string(), poll_create.id.clone()],
            vec!["nullifier".to_string(), hex::encode(w149_nul)],
            vec!["ward".to_string(), "IN-KA-BLR-W149".to_string()],
            vec!["residency_proof".to_string(), w149_proof],
        ],
        String::new(),
    )
    .expect("vote cross");
    let out_cross = eval_ev(&mut policy2, &vote_cross, now_utc + 36);
    assert_eq!(out_cross.action, "reject");
    assert!(out_cross.msg.contains("poll ward"));

    let _ = std::fs::remove_file(&tmp_db);
    let _ = std::fs::remove_file(tmp_db.with_extension("db-wal"));
    let _ = std::fs::remove_file(tmp_db.with_extension("db-shm"));
}

#[test]
fn wave19_relay_accepts_unlinkable_v3_ps_proofs_on_30880_and_1018() {
    use civic_crypto_frostr::zk_unlinkable_v3::{
        BlindIssuanceStateV3, ResidencyUnlinkableV3Proof, WardIssuerKeypairV3,
    };

    let mut policy = CivicStrfryPolicyEngine::new();
    let now_utc = 1_766_060_000_i64;
    let ward_id = "IN-KA-BLR-W148";
    let issuer = WardIssuerKeypairV3::from_seed(b"w19-relay-issuer").expect("issuer");
    let root = issuer.ward_root_hash(ward_id);
    policy
        .set_ward_merkle_root(ward_id, root, now_utc)
        .expect("pin v3 root");

    let params = issuer.blind_issuance_params().expect("blind params");
    let (blind_state, blind_req) =
        BlindIssuanceStateV3::begin(ward_id, b"citizen-w19-secret", &params).expect("blind begin");
    let blind_sig = issuer
        .issue_blind_credential(ward_id, &blind_req)
        .expect("blind issue");
    let cred = blind_state.unblind_and_verify(&blind_sig).expect("unblind");
    let issue_id = "issue-w19-v3-01";
    let nul_issue = cred.compute_scope_nullifier(ward_id, issue_id).expect("nul");
    let proof_issue = ResidencyUnlinkableV3Proof::prove(
        &cred,
        issuer.public_key(),
        ward_id,
        issue_id,
        &root,
        &nul_issue,
    )
    .expect("prove v3 issue");
    let hex_issue = hex::encode(proof_issue.to_bytes());
    assert_eq!(hex_issue.len(), 864);

    let mut rec = make_reported_record_with_proof(
        IssueStage::Reported,
        issue_id,
        root,
        nul_issue,
        hex_issue.clone(),
    );
    rec.reporter_zk_proof.circuit_id = "zk_residency_nullifier_v3".to_string();
    let sk = SigningKey::from_slice(&[0x33; 32]).expect("sk");
    let ev_issue = sign_ephemeral_nip01_event(
        &sk,
        now_utc,
        30880,
        rec.to_nostr_tags().expect("tags"),
        serde_json::to_string(&rec).expect("json"),
    )
    .expect("sign 30880 v3");
    let out_i: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_issue, "receivedAt": now_utc + 1 }).to_string(),
            )
            .expect("eval"),
    )
    .expect("parse");
    assert_eq!(out_i.action, "accept", "msg={}", out_i.msg);

    // Same resident votes on kind:1018 poll with fresh unlinkable v3 proof
    let poll_id = "ab".repeat(32);
    let nul_poll = cred.compute_scope_nullifier(ward_id, &poll_id).expect("nul_poll");
    let proof_poll = ResidencyUnlinkableV3Proof::prove(
        &cred,
        issuer.public_key(),
        ward_id,
        &poll_id,
        &root,
        &nul_poll,
    )
    .expect("prove v3 poll");
    let hex_poll = hex::encode(proof_poll.to_bytes());
    assert_ne!(&hex_issue[384..480], &hex_poll[384..480], "v3 randomized signature must differ across scopes");

    let vote1 = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 2,
        1018,
        vec![
            vec!["e".to_string(), poll_id.clone()],
            vec!["nullifier".to_string(), hex::encode(nul_poll)],
            vec!["ward".to_string(), ward_id.to_string()],
            vec!["residency_proof".to_string(), hex_poll.clone()],
        ],
        String::new(),
    )
    .expect("vote1");
    let out_v1: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": vote1, "receivedAt": now_utc + 3 }).to_string(),
            )
            .expect("eval v1"),
    )
    .expect("parse v1");
    assert_eq!(out_v1.action, "accept", "msg={}", out_v1.msg);

    // Second vote on same poll with fresh randomization still shares nullifier -> REJECTED!
    let proof_poll2 = ResidencyUnlinkableV3Proof::prove(
        &cred,
        issuer.public_key(),
        ward_id,
        &poll_id,
        &root,
        &nul_poll,
    )
    .expect("prove v3 poll2");
    let vote2 = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 4,
        1018,
        vec![
            vec!["e".to_string(), poll_id],
            vec!["nullifier".to_string(), hex::encode(nul_poll)],
            vec!["ward".to_string(), ward_id.to_string()],
            vec!["residency_proof".to_string(), hex::encode(proof_poll2.to_bytes())],
        ],
        String::new(),
    )
    .expect("vote2");
    let out_v2: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": vote2, "receivedAt": now_utc + 5 }).to_string(),
            )
            .expect("eval v2"),
    )
    .expect("parse v2");
    assert_eq!(out_v2.action, "reject");

    // Mislabeling a valid v3 864-hex proof as zk_residency_nullifier_v2 must be rejected
    let mut bad_rec = make_reported_record_with_proof(
        IssueStage::Reported,
        "issue-w19-v3-mislabel",
        root,
        nul_issue,
        hex_issue,
    );
    bad_rec.reporter_zk_proof.circuit_id = "zk_residency_nullifier_v2".to_string();
    let ev_bad = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 6,
        30880,
        bad_rec.to_nostr_tags().expect("tags"),
        serde_json::to_string(&bad_rec).expect("json"),
    )
    .expect("sign bad mislabel");
    let out_bad: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_bad, "receivedAt": now_utc + 7 }).to_string(),
            )
            .expect("eval bad"),
    )
    .expect("parse bad");
    assert_eq!(out_bad.action, "reject");

    // Mislabeling a valid v2 1424-hex proof as zk_residency_nullifier_v3 must be rejected
    let (v2_root, v2_proofs) = build_shared_ward_tree_and_proofs(
        ward_id,
        "issue-w19-v2-mislabel",
        &[(b"w19-v2-rep", b"b1")],
    );
    policy.set_ward_merkle_root(ward_id, v2_root, now_utc + 8).expect("pin v2");
    let mut bad_v2 = make_reported_record_with_proof(
        IssueStage::Reported,
        "issue-w19-v2-mislabel",
        v2_root,
        v2_proofs[0].0,
        v2_proofs[0].1.clone(),
    );
    bad_v2.reporter_zk_proof.circuit_id = "zk_residency_nullifier_v3".to_string();
    let ev_bad_v2 = sign_ephemeral_nip01_event(
        &sk,
        now_utc + 8,
        30880,
        bad_v2.to_nostr_tags().expect("tags"),
        serde_json::to_string(&bad_v2).expect("json"),
    )
    .expect("sign bad v2");
    let out_bad_v2: StrfryPluginOutput = serde_json::from_str(
        &policy
            .evaluate_jsonl_line(
                &json!({ "type": "new", "event": ev_bad_v2, "receivedAt": now_utc + 9 }).to_string(),
            )
            .expect("eval bad v2"),
    )
    .expect("parse bad v2");
    assert_eq!(out_bad_v2.action, "reject");
}
