use civic_legal_rti::prelude::*;
use civic_types::prelude::*;
use k256::schnorr::SigningKey;
use std::collections::HashSet;

fn make_breached_issue(idx: usize, geohash_7: &str, silent: bool, stage: IssueStage) -> GroundIssueRecord {
    GroundIssueRecord {
        issue_id: format!("issue-w148-sewage-{idx:02}"),
        ward_id: "IN-KA-BLR-W148".to_string(),
        geohash_7: geohash_7.to_string(),
        statutory_rule_id: "INFRA_SEWAGE_001".to_string(),
        title: format!("Unresolved raw sewage overflow point #{idx}"),
        summary: "Contaminating drinking water sump line & footpath.".to_string(),
        stage,
        created_at_utc: 1_766_000_000,
        sla_locked_at_utc: Some(1_766_000_000),
        sla_deadline_utc: Some(1_766_000_000 + 72 * 3600),
        official_silent_on_breach: silent,
        primary_media_sha256_hex: "ab".repeat(32),
        primary_media_dhash_hex: "528d0e8f0e8f2994".to_string(),
        ots_event_id_hex: Some("cd".repeat(32)),
        reporter_zk_proof: ZkResidencyProofRef {
            circuit_id: "zk_residency_nullifier_v2".to_string(),
            ward_merkle_root_hex: "11".repeat(32),
            issue_nullifier_hex: format!("{:064x}", idx + 1),
            ultraplonk_proof_hex: "22".repeat(64),
        },
        proximity_witnesses: vec![
            ProximityWitnessSig {
                witness_nullifier_hex: "a1".repeat(32),
                witness_xonly_pubkey_hex: "b1".repeat(32),
                rssi_dbm: -60,
                observed_at_utc: 1_766_000_010,
                schnorr_sig_hex: "c1".repeat(64),
                witness_geohash_7: None,
                residency_proof_hex: None,
            },
            ProximityWitnessSig {
                witness_nullifier_hex: "a2".repeat(32),
                witness_xonly_pubkey_hex: "b2".repeat(32),
                rssi_dbm: -63,
                observed_at_utc: 1_766_000_012,
                schnorr_sig_hex: "c2".repeat(64),
                witness_geohash_7: None,
                residency_proof_hex: None,
            },
            ProximityWitnessSig {
                witness_nullifier_hex: "a3".repeat(32),
                witness_xonly_pubkey_hex: "b3".repeat(32),
                rssi_dbm: -68,
                observed_at_utc: 1_766_000_015,
                schnorr_sig_hex: "c3".repeat(64),
                witness_geohash_7: None,
                residency_proof_hex: None,
            },
        ],
        jurisdictions: vec![
            DepartmentJurisdictionState {
                entity_code: "BWSSB_Executive_Engineer".to_string(),
                active_liability: true,
                untag_proof: None,
            },
            DepartmentJurisdictionState {
                entity_code: "BBMP_Ward_Health_Officer".to_string(),
                active_liability: true,
                untag_proof: None,
            },
        ],
        current_bottleneck: None,
        attached_precedent_ids: vec![],
        official_resolution_media_sha256_hex: None,
        official_resolution_claim: None,
        verification_votes: vec![],
        cosign_count: 85,
        cosign_merkle_root_hex: "ef".repeat(32),
        zap_goal_event_id_hex: None,
    }
}

#[test]
fn test_multisig_legal_register_verification() {
    let mut reg = bengaluru_bootstrap_register();
    let ngo_sk1 = SigningKey::from_slice(&[0x31; 32]).expect("sk1");
    let ngo_sk2 = SigningKey::from_slice(&[0x32; 32]).expect("sk2");
    let ngo_sk3 = SigningKey::from_slice(&[0x33; 32]).expect("sk3");

    let pk1 = hex::encode(ngo_sk1.verifying_key().to_bytes());
    let pk2 = hex::encode(ngo_sk2.verifying_key().to_bytes());
    let pk3 = hex::encode(ngo_sk3.verifying_key().to_bytes());
    reg.maintainer_multisig_pubkeys = vec![pk1.clone(), pk2.clone(), pk3.clone()];

    let s1 = sign_legal_register_approval(&ngo_sk1, &reg).expect("sig1");
    let s2 = sign_legal_register_approval(&ngo_sk2, &reg).expect("sig2");

    let trusted = HashSet::from([pk1, pk2, pk3]);
    let envelope = SignedLegalRegisterEnvelope {
        register: reg,
        signatures: vec![s1.clone(), s2],
    };

    verify_multisig_legal_register(&envelope, &trusted, 2)
        .expect("2-of-3 legal-aid NGO multi-sig verified");

    // 1 signature fails a 2-of-3 quorum requirement
    let under_quorum = SignedLegalRegisterEnvelope {
        register: envelope.register.clone(),
        signatures: vec![s1],
    };
    assert!(matches!(
        verify_multisig_legal_register(&under_quorum, &trusted, 2),
        Err(LegalRtiError::InsufficientMaintainerQuorum {
            required: 2,
            valid: 1
        })
    ));
}

#[test]
fn test_constituency_chi_scorecard_1km_spatial_cascade_rti_pdf_and_syndication() {
    let reg = bengaluru_bootstrap_register();
    // Create 5 distinct unresolved sewage issues inside the SAME 1km^2 grid cell (`tdr1v9q`)
    let issues: Vec<GroundIssueRecord> = (0..5)
        .map(|i| make_breached_issue(i, "tdr1v9q", true, IssueStage::BreachedEscalated))
        .collect();

    let now_utc = 1_766_000_000 + 96 * 3600; // 24h past 72h Sakala SLA

    // 1. Deterministic Constituency Scorecard
    let scorecard =
        compile_constituency_scorecard("IN-KA-BLR-W148", &issues, &reg, 100.0, now_utc)
            .expect("compile CHI scorecard");
    assert_eq!(scorecard.chi.breached_ticket_count, 5);
    assert_eq!(scorecard.chi.silent_breach_count, 5);
    // Each silent ticket: weight 5.0 * 24h overdue * 2.0x silence = 240.0 -> 5 tickets = 1200.0
    assert_eq!(scorecard.chi.raw_penalty_points, 1200.0);
    assert_eq!(scorecard.entity_liabilities.len(), 2);

    // 2. 1 km^2 Spatial Escalation Cascade (>= 5 unresolved issues -> DM & Chief Secretary alert)
    let cascades =
        detect_spatial_escalation_cascades(&issues, &reg).expect("detect spatial cascades");
    assert_eq!(cascades.len(), 1);
    assert_eq!(cascades[0].unresolved_issue_ids.len(), 5);
    assert_eq!(cascades[0].combined_cosign_count, 5 * 85);

    // 3. Automated Section 6(1) & Section 4(1)(d) RTI Draft + ISO 32000-1 PDF 1.4 binary export
    let rti_draft = draft_statutory_rti_application(
        &issues[0],
        &reg,
        &RtiApplicantMode::LegalAidClinicProxy {
            ngo_name: "Bengaluru Civic Accountability Clinic".to_string(),
            ngo_registration_ref: "KA-TRUST-2024-8812".to_string(),
            filing_address: "12 MG Road, Bengaluru 560001".to_string(),
        },
        now_utc,
    )
    .expect("draft statutory RTI");
    assert!(rti_draft.body_text.contains("Section 6(1)"));
    assert!(rti_draft.body_text.contains("Section 4(1)(d)"));
    assert!(rti_draft.body_text.contains("Article 21"));

    let pdf_bytes = render_minimal_pdf_bytes(&rti_draft);
    assert!(pdf_bytes.starts_with(b"%PDF-1.4\n"));
    assert!(pdf_bytes.ends_with(b"%%EOF\n"));
    assert!(pdf_bytes.windows(5).any(|w| w == b"xref\n"));

    // 4. Press & Opposition RSS 2.0 + W3C ActivityPub JSON-LD Syndication
    let brief = build_civic_failure_brief(
        &issues[0],
        &reg,
        "https://civic.nsite.example",
        now_utc,
    )
    .expect("build failure brief");

    let rss_xml = render_rss20_feed(
        "Bengaluru Ward 148 Accountability Wire",
        "https://civic.nsite.example/ward/IN-KA-BLR-W148",
        std::slice::from_ref(&brief),
    );
    assert!(rss_xml.contains("<rss version=\"2.0\">"));
    assert!(rss_xml.contains("TOTAL ADMINISTRATIVE SILENCE"));

    let ap_json = render_activitypub_create_article_json(
        "https://civic.nsite.example/actors/ward-148",
        &brief,
    );
    assert_eq!(ap_json["type"], "Create");
    assert_eq!(ap_json["object"]["type"], "Article");
}
