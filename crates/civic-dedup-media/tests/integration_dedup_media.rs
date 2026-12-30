use civic_dedup_media::prelude::*;
use civic_types::geohash::{encode_geohash, nine_cell_neighborhood};
use civic_types::issue::IssueStage;
use k256::schnorr::SigningKey;

fn synthetic_pothole_rgb(width: usize, height: usize, cx: isize, cy: isize, radius: isize) -> Vec<u8> {
    let mut buf = vec![0_u8; width * height * 3];
    let r_sq = (radius * radius).max(1);
    for y in 0..height {
        for x in 0..width {
            let dx = (x as isize) - cx;
            let dy = (y as isize) - cy;
            let dist_sq = dx * dx + dy * dy;
            let luma = if dist_sq < r_sq {
                (30 + (dist_sq * 90) / r_sq) as u8
            } else {
                (175 + ((x * 7 + y * 13) % 35)) as u8
            };
            let off = (y * width + x) * 3;
            buf[off] = luma;
            buf[off + 1] = luma;
            buf[off + 2] = luma;
        }
    }
    buf
}

#[test]
fn test_deterministic_dhash_and_cross_border_nine_cell_dedup() {
    let img_a = synthetic_pothole_rgb(36, 32, 18, 16, 9);
    let img_b = synthetic_pothole_rgb(36, 32, 19, 16, 9); // Shifted camera stance

    let dhash_a = compute_dhash_from_rgb(&img_a, 36, 32).expect("dHash A");
    let dhash_b = compute_dhash_from_rgb(&img_b, 36, 32).expect("dHash B");

    assert_eq!(dhash_to_hex16(dhash_a), "528d0e8f0e8f2994");
    assert_eq!(dhash_to_hex16(dhash_b), "528d0e8f0e8d2994");
    assert_eq!(hamming_distance_64(dhash_a, dhash_b), 1);

    // Citizen 1 reports in center Bengaluru cell `tdr1v9q`; Citizen 2 stands across the
    // northern 153m geohash boundary in `tdr1v9w` photographing the exact same pothole!
    let center_gh = encode_geohash(12.9716, 77.5946, 7).expect("center gh");
    let ring = nine_cell_neighborhood(&center_gh).expect("9-cell ring");
    let north_neighbor_gh = ring[1].clone();
    assert_ne!(center_gh, north_neighbor_gh);

    let mut engine = NineCellDedupEngine::new(DedupConfig::default());
    engine
        .upsert_ticket(CandidateTicketIndexEntry {
            issue_id: "issue-mgroad-pothole-001".to_string(),
            ward_id: "IN-KA-BLR-W148".to_string(),
            geohash_7: center_gh,
            exact_coord: None,
            statutory_rule_id: "INFRA_POTHOLE_002".to_string(),
            stage: IssueStage::LockedSlaActive,
            media_dhash: dhash_a,
            created_at_utc: 1_766_040_000,
            cosign_count: 37,
        })
        .expect("index existing ticket");

    let decision = engine
        .evaluate_new_report(
            &north_neighbor_gh,
            None,
            "INFRA_POTHOLE_002",
            dhash_b,
            1_766_041_200,
        )
        .expect("evaluate cross-border report");

    match decision {
        DedupDecision::PromptOneTapCosign {
            matched_issue_id,
            hamming_distance,
            distance_meters,
            existing_cosign_count,
        } => {
            assert_eq!(matched_issue_id, "issue-mgroad-pothole-001");
            assert_eq!(hamming_distance, 1);
            assert!(distance_meters < 200.0);
            assert_eq!(existing_cosign_count, 37);
        }
        DedupDecision::CreateCanonicalIssue => {
            panic!("expected cross-border 9-cell duplicate detection to match");
        }
    }

    // Different statutory category at the same spot must NOT collide
    let diff_cat = engine
        .evaluate_new_report(
            &north_neighbor_gh,
            None,
            "INFRA_SEWAGE_001",
            dhash_b,
            1_766_041_200,
        )
        .expect("different rule_id");
    assert_eq!(diff_cat, DedupDecision::CreateCanonicalIssue);
}

#[test]
fn test_webp_and_jpeg_exif_gps_scrubbing_and_40kb_budget_gate() {
    // 1. Construct a valid RIFF WEBP with VP8X EXIF/XMP flags + EXIF GPS chunk + XMP chunk
    let mut vp8x = vec![0_u8; 10];
    vp8x[0] = 0x08 | 0x04; // EXIF and XMP flags set
    let mut riff_body = Vec::new();
    riff_body.extend_from_slice(b"WEBP");
    riff_body.extend_from_slice(b"VP8X");
    riff_body.extend_from_slice(&(10_u32).to_le_bytes());
    riff_body.extend_from_slice(&vp8x);
    riff_body.extend_from_slice(b"VP8 ");
    riff_body.extend_from_slice(&(4_u32).to_le_bytes());
    riff_body.extend_from_slice(&[0x9D, 0x01, 0x2A, 0x00]);
    riff_body.extend_from_slice(b"EXIF");
    riff_body.extend_from_slice(&(14_u32).to_le_bytes());
    riff_body.extend_from_slice(b"Exif\0\0GPS12.97");
    riff_body.extend_from_slice(b"XMP ");
    riff_body.extend_from_slice(&(8_u32).to_le_bytes());
    riff_body.extend_from_slice(b"<xmp>id!");

    let mut webp_raw = Vec::new();
    webp_raw.extend_from_slice(b"RIFF");
    webp_raw.extend_from_slice(&(riff_body.len() as u32).to_le_bytes());
    webp_raw.extend_from_slice(&riff_body);

    let report = scrub_container_metadata(&webp_raw, DEFAULT_PROOF_BUDGET_BYTES)
        .expect("scrub WebP EXIF & XMP");
    assert_eq!(report.format, MediaFormat::Webp);
    assert_eq!(report.stripped_segments_count, 2);
    assert!(report.scrubbed_bytes.len() < webp_raw.len());
    // VP8X byte 0 (at offset 20 in RIFF WEBP) must have EXIF & XMP flags cleared
    assert_eq!(report.scrubbed_bytes[20] & (0x08 | 0x04), 0);

    // 2. Construct a valid JPEG with APP1 EXIF GPS & COM marker + SOS scan + EOI
    let mut jpeg_raw = Vec::new();
    jpeg_raw.extend_from_slice(&[0xFF, 0xD8]); // SOI
    jpeg_raw.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x12]); // APP1 len=18 (2 + 16 bytes payload)
    jpeg_raw.extend_from_slice(b"Exif\0\0GPS-SECRET"); // 16 bytes payload
    jpeg_raw.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x08]); // COM len=8
    jpeg_raw.extend_from_slice(b"Author");
    jpeg_raw.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00]); // SOS
    jpeg_raw.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xFF, 0xD9]); // scan data + EOI

    let jpeg_report = scrub_container_metadata(&jpeg_raw, DEFAULT_PROOF_BUDGET_BYTES)
        .expect("scrub JPEG APP1 & COM");
    assert_eq!(jpeg_report.format, MediaFormat::Jpeg);
    assert_eq!(jpeg_report.stripped_segments_count, 2);

    // 3. Enforce <= 40 KB proof budget gate
    let over_budget_err = scrub_container_metadata(&jpeg_raw, 10)
        .expect_err("must reject proofs exceeding configured byte budget");
    assert!(matches!(
        over_budget_err,
        DedupMediaError::MediaBudgetExceeded { .. }
    ));

    // 4. Sign and verify Camera-to-Chain C2PA capture claim against scrubbed WebP
    let sk = SigningKey::from_slice(&[0x37_u8; 32]).expect("signing key");
    let claim = CivicCaptureClaim::sign_new(
        &sk,
        report.blossom_sha256_hex.clone(),
        "528d0e8f0e8f2994".to_string(),
        report.format.mime_type().to_string(),
        "tdr1v9q".to_string(),
        1_766_041_200,
        Some("ee".repeat(32)),
    )
    .expect("sign C2PA capture claim");

    claim
        .verify_against_media(&report.scrubbed_bytes)
        .expect("verify C2PA capture claim against scrubbed WebP");

    // Tampering with 1 byte of the media invalidates verification
    let mut tampered = report.scrubbed_bytes.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xFF;
    }
    assert!(claim.verify_against_media(&tampered).is_err());
}

#[test]
fn test_dedup_index_export_import_deterministic_and_bounded() {
    let img = synthetic_pothole_rgb(36, 32, 18, 16, 9);
    let dhash = compute_dhash_from_rgb(&img, 36, 32).expect("dhash");
    let gh = encode_geohash(12.9716, 77.5946, 7).expect("gh");
    let ring = nine_cell_neighborhood(&gh).expect("ring");

    let mut eng1 = NineCellDedupEngine::new(DedupConfig::default());
    eng1.upsert_ticket(CandidateTicketIndexEntry {
        issue_id: "b-issue".to_string(),
        ward_id: "IN-KA-BLR-W148".to_string(),
        geohash_7: gh.clone(),
        exact_coord: None,
        statutory_rule_id: "INFRA_SEWAGE_001".to_string(),
        stage: IssueStage::Reported,
        media_dhash: dhash,
        created_at_utc: 1_766_040_000,
        cosign_count: 1,
    })
    .expect("b");
    eng1.upsert_ticket(CandidateTicketIndexEntry {
        issue_id: "a-issue".to_string(),
        ward_id: "IN-KA-BLR-W148".to_string(),
        geohash_7: gh,
        exact_coord: None,
        statutory_rule_id: "INFRA_POTHOLE_002".to_string(),
        stage: IssueStage::Reported,
        media_dhash: dhash,
        created_at_utc: 1_766_040_010,
        cosign_count: 2,
    })
    .expect("a");

    let exported = eng1.export_index_json().expect("export");
    assert!(
        exported.find("\"a-issue\"").expect("a-issue present")
            < exported.find("\"b-issue\"").expect("b-issue present")
    );

    let mut eng2 = NineCellDedupEngine::new(DedupConfig::default());
    assert_eq!(eng2.import_index_json(&exported).expect("import"), 2);
    let decision = eng2
        .evaluate_new_report(&ring[1], None, "INFRA_SEWAGE_001", dhash, 1_766_041_000)
        .expect("eval after reload");
    assert!(matches!(decision, DedupDecision::PromptOneTapCosign { .. }));

    // Bounds enforced
    assert!(eng2.import_index_json(&" ".repeat(MAX_DEDUP_SNAPSHOT_BYTES + 1)).is_err());
    let bad_ver = exported.replace("\"version\":1", "\"version\":99");
    assert!(eng2.import_index_json(&bad_ver).is_err());

    let mut huge_entries = Vec::with_capacity(MAX_DEDUP_INDEX_ENTRIES + 1);
    for i in 0..=MAX_DEDUP_INDEX_ENTRIES {
        huge_entries.push(format!(
            r#"{{"issue_id":"x{i}","ward_id":"W","geohash_7":"tdr1v9q","exact_coord":null,"statutory_rule_id":"INFRA_SEWAGE_001","stage":"Reported","media_dhash":0,"created_at_utc":1,"cosign_count":1}}"#
        ));
    }
    let too_many = format!(r#"{{"version":1,"entries":[{}]}}"#, huge_entries.join(","));
    assert!(eng2.import_index_json(&too_many).is_err());
}
