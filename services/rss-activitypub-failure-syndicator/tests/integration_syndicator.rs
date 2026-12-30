use civic_accountability_engine::prelude::sign_proximity_witness;
use civic_crypto_frostr::prelude::{
    compute_dleq_nullifier, residency_commitment_sec1, residency_merkle_leaf_from_c,
    ResidencyMerkleDleqProof, WardResidencyMerkleTree,
};
use civic_ffi_core::nostr_event::sign_ephemeral_nip01_event;
use civic_types::prelude::*;
use k256::schnorr::{signature::Signer, Signature, SigningKey};
use rss_activitypub_failure_syndicator::FailureSyndicatorService;
use serde_json::Value;

fn build_signed_breached_30880(
    sk: &SigningKey,
    stage: IssueStage,
    forge_witness_sig: bool,
) -> (civic_ffi_core::nostr_event::Nip01SignedEvent, [u8; 32]) {
    let issue_id = "issue-blr-w148-sewage-breach".to_string();
    let ward_id = "IN-KA-BLR-W148".to_string();
    let mut tree = WardResidencyMerkleTree::new(&ward_id);
    let actors: [(&[u8], &[u8]); 4] = [
        (b"synd-test-secret", b"synd-test-blind"),
        (b"synd-w1", b"b1"),
        (b"synd-w2", b"b2"),
        (b"synd-w3", b"b3"),
    ];
    let mut idxs = Vec::new();
    for (sec, bl) in actors {
        let c = residency_commitment_sec1(sec, bl).expect("c");
        idxs.push(
            tree.append_leaf(residency_merkle_leaf_from_c(&ward_id, &c))
                .expect("append"),
        );
    }
    let root = tree.root();
    let make_proof = |i: usize| {
        let mp = tree.prove(idxs[i]).expect("mp");
        let nul = compute_dleq_nullifier(actors[i].0, &ward_id, &issue_id).expect("nul");
        let p = ResidencyMerkleDleqProof::prove(
            actors[i].0,
            actors[i].1,
            &ward_id,
            &issue_id,
            &root,
            &nul,
            mp.leaf_index,
            mp.siblings,
        )
        .expect("merkle dleq");
        (nul, hex::encode(p.to_bytes()))
    };
    let (rep_nul, rep_proof_hex) = make_proof(0);
    let witness = |b: u8| {
        let wsk = SigningKey::from_slice(&[0x40 + b; 32]).expect("wsk");
        let (wnul, wproof) = make_proof(usize::from(b));
        let mut w = sign_proximity_witness(
            &wsk,
            &issue_id,
            hex::encode(wnul),
            "tdr1v9q",
            -62,
            1_766_000_010,
        )
        .expect("sign witness");
        w.residency_proof_hex = Some(wproof);
        if forge_witness_sig && b == 1 {
            let bad_sig: Signature = wsk.sign(b"wrong-message");
            w.schnorr_sig_hex = hex::encode(bad_sig.to_bytes());
        }
        w
    };
    let witnesses = vec![witness(1), witness(2), witness(3)];

    let issue = GroundIssueRecord {
        issue_id,
        ward_id,
        geohash_7: "tdr1v9q".to_string(),
        statutory_rule_id: "INFRA_SEWAGE_001".to_string(),
        title: "Raw sewage flooding Ward 148 primary school road".to_string(),
        summary: "72h Sakala statutory SLA expired with total administrative silence.".to_string(),
        stage,
        created_at_utc: 1_766_000_000,
        sla_locked_at_utc: Some(1_766_000_020),
        sla_deadline_utc: Some(1_766_000_020 + 72 * 3600),
        official_silent_on_breach: true,
        primary_media_sha256_hex: "ab".repeat(32),
        primary_media_dhash_hex: "528d0e8f0e8f2994".to_string(),
        ots_event_id_hex: None,
        reporter_zk_proof: ZkResidencyProofRef {
            circuit_id: "zk_residency_nullifier_v2".to_string(),
            ward_merkle_root_hex: hex::encode(root),
            issue_nullifier_hex: hex::encode(rep_nul),
            ultraplonk_proof_hex: rep_proof_hex,
        },
        proximity_witnesses: witnesses,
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
        cosign_count: 164,
        cosign_merkle_root_hex: "cd".repeat(32),
        zap_goal_event_id_hex: None,
    };

    let tags = issue.to_nostr_tags().expect("tags");
    let content = serde_json::to_string(&issue).expect("json");
    let ev = sign_ephemeral_nip01_event(
        sk,
        1_766_400_000,
        CivicEventKind::GroundIssueLifecycle.as_u16(),
        tags,
        content,
    )
    .expect("sign 30880");
    (ev, root)
}

#[test]
fn test_syndicator_rss20_activitypub_webfinger_signed_inbox_and_rti_pdf_endpoints() {
    let mut svc = FailureSyndicatorService::new(
        "https://syndicator.civic-ward.example".to_string(),
        "https://civic.nsite.example".to_string(),
        &[0x66; 32],
    )
    .expect("init syndicator");

    let citizen_sk = SigningKey::from_slice(&[0x31; 32]).expect("sk");
    let now_utc = 1_766_400_100_i64;

    // Unpinned ward MUST fail closed (blocks attacker self-rooted Merkle trees)
    let (breached_ev, ward_root) =
        build_signed_breached_30880(&citizen_sk, IssueStage::BreachedEscalated, false);
    assert!(svc
        .ingest_signed_nostr_issue_event(&breached_ev, now_utc)
        .is_err());

    // Pin authoritative ward root
    svc.set_ward_merkle_root("IN-KA-BLR-W148", ward_root);

    // Non-breached ticket (`LockedSlaActive`) is rejected from public failure wire
    let (active_ev, _) =
        build_signed_breached_30880(&citizen_sk, IssueStage::LockedSlaActive, false);
    assert!(svc.ingest_signed_nostr_issue_event(&active_ev, now_utc).is_err());

    // Forged proximity witness signature MUST be rejected even on BreachedEscalated
    let (forged_ev, _) =
        build_signed_breached_30880(&citizen_sk, IssueStage::BreachedEscalated, true);
    assert!(svc.ingest_signed_nostr_issue_event(&forged_ev, now_utc).is_err());

    // Valid breached ticket (`BreachedEscalated`) with pinned root ingests & compiles RSS + ActivityPub + RTI PDF!
    let brief = svc
        .ingest_signed_nostr_issue_event(&breached_ev, now_utc)
        .expect("ingest breached 30880");

    // Invalid ward_id rejected (400)
    assert_eq!(svc.handle_http_get("/actors/bad%2Fward", now_utc).status_code, 400);
    assert_eq!(
        svc.handle_http_get("/.well-known/webfinger?resource=acct:../etc@x", now_utc)
            .status_code,
        400
    );

    // 1. RSS 2.0 XML endpoint
    let rss = svc.handle_http_get("/wards/IN-KA-BLR-W148/rss.xml", now_utc);
    assert_eq!(rss.status_code, 200);
    let rss_str = String::from_utf8(rss.body).expect("utf8");
    assert!(rss_str.contains("<rss version=\"2.0\">"));
    assert!(rss_str.contains("164 Verified Residents Co-Signed"));

    // 2. ActivityPub Actor, Outbox & WebFinger
    let wf = svc.handle_http_get(
        "/.well-known/webfinger?resource=acct:IN-KA-BLR-W148@syndicator.civic-ward.example",
        now_utc,
    );
    assert_eq!(wf.status_code, 200);
    let outbox = svc.handle_http_get("/actors/IN-KA-BLR-W148/outbox", now_utc);
    let outbox_json: Value = serde_json::from_slice(&outbox.body).expect("outbox json");
    assert_eq!(outbox_json["totalItems"], 1);

    // 3. HTTP-Signature signed ActivityPub Inbox Delivery
    let delivery = svc
        .build_signed_inbox_delivery(
            "IN-KA-BLR-W148",
            &brief,
            "newsroom.mastodon.example",
            "/users/citydesk/inbox",
            now_utc,
        )
        .expect("signed inbox delivery");
    assert!(delivery.digest_header.starts_with("SHA-256="));
    assert!(delivery.signature_header.contains("headers=\"(request-target) host date digest\""));

    // 4. Binary Section 6 / 4(1)(d) RTI `%PDF-1.4` download endpoint
    let pdf_resp = svc.handle_http_get(
        "/wards/IN-KA-BLR-W148/issues/issue-blr-w148-sewage-breach/rti.pdf",
        now_utc,
    );
    assert_eq!(pdf_resp.status_code, 200);
    assert_eq!(pdf_resp.content_type, "application/pdf");
    assert!(pdf_resp.body.starts_with(b"%PDF-1.4\n"));
}
