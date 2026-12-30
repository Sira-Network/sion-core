use civic_compliance_core::prelude::*;
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::{ExtendedColorType, ImageEncoder};
use k256::schnorr::SigningKey;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

fn gradient_rgb(w: u32, h: u32, seed: u8) -> Vec<u8> {
    let mut raw = vec![0_u8; (w * h * 3) as usize];
    for y in 0..h {
        for x in 0..w {
            let i = ((y * w + x) * 3) as usize;
            let lum = ((x.wrapping_mul(5) + y.wrapping_mul(11) + u32::from(seed)) & 0xFF) as u8;
            raw[i] = lum;
            raw[i + 1] = lum.wrapping_add(13);
            raw[i + 2] = 255 - lum;
        }
    }
    raw
}

fn encode_png(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    PngEncoder::new(&mut out)
        .write_image(rgb, w, h, ExtendedColorType::Rgb8)
        .expect("encode png");
    out
}

fn encode_jpeg(w: u32, h: u32, rgb: &[u8], q: u8) -> Vec<u8> {
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, q)
        .encode(rgb, w, h, ExtendedColorType::Rgb8)
        .expect("encode jpeg");
    out
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let mut rnd = [0_u8; 6];
    getrandom::fill(&mut rnd).expect("rnd");
    let p = std::env::temp_dir().join(format!("sion-w3-{tag}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

#[test]
fn r373_pixel_reencode_strips_polyglots_exif_spoofed_c2pa_and_survives_jpeg_reencode() {
    let rgb = gradient_rgb(64, 64, 21);
    let png = encode_png(64, 64, &rgb);
    let jpg = encode_jpeg(64, 64, &rgb, 80);

    // Real pixel-domain dHash must match across PNG vs JPEG re-encode!
    let h_png = compute_perceptual_hash_256(&png).expect("h png");
    let h_jpg = compute_perceptual_hash_256(&jpg).expect("h jpg");
    assert!(
        hamming_distance_256(&h_png, &h_jpg) <= 8,
        "pixel dHash drifted too far across PNG/JPEG re-encode: {}",
        hamming_distance_256(&h_png, &h_jpg)
    );

    // Appending polyglot + fake "c2pa" + second FFD9 MUST be stripped and NOT set c2pa_present!
    let mut poly_png = png.clone();
    poly_png.extend_from_slice(b"c2pa<script>alert(1)</script>");
    let canon_p = canonicalize_media_bytes(&poly_png).expect("canon png");
    assert!(!canon_p.c2pa_present);
    assert!(!canon_p.bytes.windows(8).any(|w| w == b"<script>"));

    let mut poly_jpg = jpg;
    poly_jpg.extend_from_slice(b"<script>x</script>\xFF\xD9");
    let canon_j = canonicalize_media_bytes(&poly_jpg).expect("canon jpg");
    assert_eq!(canon_j.mime_type, "image/png");
    assert!(!canon_j.bytes.windows(8).any(|w| w == b"<script>"));
    assert!(hamming_distance_256(&canon_p.perceptual_hash_256, &canon_j.perceptual_hash_256) <= 8);

    // Oversized image header (>4096) rejected fail-closed
    let mut fake_bomb = vec![0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n'];
    fake_bomb.extend_from_slice(&13_u32.to_be_bytes());
    fake_bomb.extend_from_slice(b"IHDR");
    fake_bomb.extend_from_slice(&20_000_u32.to_be_bytes());
    fake_bomb.extend_from_slice(&20_000_u32.to_be_bytes());
    fake_bomb.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
    assert!(canonicalize_media_bytes(&fake_bomb).is_err());

    // Partner gate fails closed when unconfigured
    let dir = temp_dir("gate");
    let sk = SigningKey::from_slice(&[0x11; 32]).expect("sk");
    let store = QuarantineMediaStore::open(&dir, sk).expect("store");
    let bl = BlocklistRegistry::default();
    let canon = store.put_quarantine(&png, true).expect("put");
    assert!(store.get_verified(&canon.sha256_hex, 1_766_041_200).is_err());
    assert!(matches!(
        store.evaluate_and_promote(
            &canon.sha256_hex,
            &bl,
            &PartnerGateConfig::default(),
            Some(0.05),
            false,
            1_766_041_200,
        ),
        Err(ComplianceError::Unconfigured(_))
    ));
    let dev_gate = PartnerGateConfig {
        allow_local_only_review: true,
        ..Default::default()
    };
    let ok = store
        .evaluate_and_promote(&canon.sha256_hex, &bl, &dev_gate, Some(0.05), false, 1_766_041_200)
        .expect("dev promote");
    assert_eq!(ok.verdict, ScanVerdict::Cleared);
    assert!(ok.sgi_labeled, "stored ai_declared must persist from .meta");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn r373_hmac_opaque_id_worm_aad_tamper_and_confidential_non_downgrade() {
    let dir = temp_dir("worm");
    let key1 = [0x44; 32];
    let key2 = [0x99; 32];
    let s69a = LegalOrderInput {
        order_id: "ord-69a-01".to_string(),
        order_type: OrderType::IndiaSec69ABlockingOrder,
        issuing_authority_rank: IssuingAuthorityRank::MeityDesignatedOfficer,
        jurisdiction: "IN".to_string(),
        written_reasons: "Order issued under statutory security ground.".to_string(),
        statutory_provision: "IT Act s.69A(1)".to_string(),
        exact_targets: vec!["AA".repeat(32)],
        sec69a_ground: Some(Sec69AGround::SecurityOfState),
        is_intimate_or_deepfake: false,
        confidential: false,
        csam: false,
        raw_order_sha256_hex: "bb".repeat(32),
    };
    let v1 = LegalOrderStateMachine::evaluate_order(&s69a, &key1).expect("v1");
    let v2 = LegalOrderStateMachine::evaluate_order(&s69a, &key2).expect("v2");
    let (EvictionDirective::PrivateOpaqueEvict { opaque_id: id1, .. },
         EvictionDirective::PrivateOpaqueEvict { opaque_id: id2, .. }) =
        (&v1.eviction_directives[0], &v2.eviction_directives[0]) else {
        panic!("expected opaque evict");
    };
    assert_ne!(id1, id2, "opaque_id must be keyed HMAC");

    // WORM AEAD AAD detects metadata tampering on disk
    let vault = WormEvidenceVault::open(&dir, [0x55; 32]).expect("vault");
    vault.seal_bundle("b1", b"sealed-evidence", 180, 1_766_041_200).expect("seal");
    assert!(matches!(
        vault.seal_bundle("b1", b"tampered", 180, 1_766_041_201),
        Err(ComplianceError::AlreadyExists(_))
    ));
    let raw_p = dir.join("b1.worm");
    let mut rec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&raw_p).expect("read")).expect("json");
    rec["retention_days"] = serde_json::json!(999);
    std::fs::write(&raw_p, rec.to_string()).expect("tamper");
    assert!(vault.open_and_verify_bundle("b1").is_err(), "AAD tamper must fail");

    // Non-downgrade & uppercase 451 check
    let mut tbl = WithholdingStateTable::default();
    let t = "cc".repeat(32);
    tbl.withhold(WithholdingEntry {
        target_id: t.to_ascii_uppercase(),
        jurisdiction: "in".to_string(),
        disclosure_class: DisclosureClass::Rule16Confidential,
        active: true,
        public_reason_code: "Sec69A".to_string(),
        case_ref: "SECRET".to_string(),
        updated_at_utc: 1000,
    });
    tbl.withhold(WithholdingEntry {
        target_id: t.clone(),
        jurisdiction: "IN".to_string(),
        disclosure_class: DisclosureClass::PublishableLegal,
        active: true,
        public_reason_code: "CourtOrder".to_string(),
        case_ref: "WP-123".to_string(),
        updated_at_utc: 1001,
    });
    let ReadDecision::Withhold451 { tombstone } = tbl.check_read(&t, "IN") else {
        panic!("must withhold");
    };
    assert!(!tombstone.contains("WP-123") && !tombstone.contains("SECRET"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn r373_kind3883_strict_schema_expiry_and_vpc_max_ttl() {
    let sk1 = SigningKey::from_slice(&[0x31; 32]).expect("sk1");
    let sk2 = SigningKey::from_slice(&[0x32; 32]).expect("sk2");
    let pk1 = hex::encode(sk1.verifying_key().to_bytes());
    let pk2 = hex::encode(sk2.verifying_key().to_bytes());
    let auth: HashSet<String> = [pk1.to_ascii_uppercase(), pk2.clone()].into_iter().collect();
    let now = 1_766_041_200_i64;
    let ev_id_hex = hex::encode(Sha256::digest(b"kind-3883-v2"));
    let content = r#"{"action":"withhold","reason_code":"court_order"}"#;
    let base = vec![
        vec!["e".to_string(), "aa".repeat(32)],
        vec!["jurisdiction".to_string(), "IN".to_string()],
        vec!["expires_at".to_string(), (now + 3600).to_string()],
        vec!["nonce".to_string(), "0123456789abcdef".to_string()],
    ];
    let d = kind3883_signing_digest(now, content, &base);
    let mut tags = base.clone();
    tags.push(vec!["mod_sig".to_string(), pk1, hex::encode(sk1.sign_raw(&d, &[0; 32]).expect("s1").to_bytes())]);
    tags.push(vec!["mod_sig".to_string(), pk2, hex::encode(sk2.sign_raw(&d, &[0; 32]).expect("s2").to_bytes())]);
    assert!(verify_kind3883_multisig(&ev_id_hex, now, content, &tags, &auth, 2, now).is_ok());
    // Expired
    assert!(verify_kind3883_multisig(&ev_id_hex, now, content, &tags, &auth, 2, now + 7200).is_err());
    // Replay with shifted created_at
    assert!(verify_kind3883_multisig(&ev_id_hex, now + 1, content, &tags, &auth, 2, now).is_err());
    // Confidential keyword variant
    assert!(verify_kind3883_multisig(&ev_id_hex, now, r#"{"action":"withhold","reason_code":"rule 16"}"#, &tags, &auth, 2, now).is_err());
    // Fake ISO country "ZZ"
    assert!(!is_valid_iso_country("ZZ"));
    assert!(is_valid_iso_country("IN"));

    // Future-dated feed item filtered & negative window empty
    let evs = vec![
        FeedEventItem { event_id: "future".to_string(), ward_id: "W1".to_string(), created_at_utc: now + 9999, like_count: 99, share_count: 99 },
        FeedEventItem { event_id: "ok".to_string(), ward_id: "W1".to_string(), created_at_utc: now, like_count: 1, share_count: 1 },
    ];
    assert_eq!(rank_public_feed(&evs, FeedSortMode::MostLiked, None, None, now).len(), 1);
    assert!(rank_public_feed(&evs, FeedSortMode::MostLiked, Some(-5), None, now).is_empty());

    // DigiLocker VPC rejects >7d TTL
    let vpc_sk = SigningKey::from_slice(&[0x77; 32]).expect("sk");
    let pk = hex::encode(vpc_sk.verifying_key().to_bytes());
    let mut att = DigiLockerVpcAttestation {
        minor_commitment_hex: "dd".repeat(32),
        guardian_age_years: 38,
        nonce_hex: "0123456789abcdef0123".to_string(),
        issued_at_utc: now,
        expires_at_utc: now + 30 * 86_400,
        issuer_sig_hex: String::new(),
    };
    let digest = civic_compliance_core::age_vpc::vpc_attestation_digest(&att);
    att.issuer_sig_hex = hex::encode(vpc_sk.sign_raw(&digest, &[0; 32]).expect("sig").to_bytes());
    assert!(verify_digilocker_vpc_attestation(&DigiLockerVpcConfig { issuer_pubkey_hex: Some(pk) }, &att, now).is_err());
}

#[test]
fn wave17_compliance_confidential_provision_and_vpc_replay() {
    let now = 1_766_041_200_i64;
    let key = [0x42; 32];

    // 1. Non-confidential order containing "Rule 16" in statutory_provision MUST be rejected
    let order = LegalOrderInput {
        order_id: "ORD-W17-1".to_string(),
        order_type: OrderType::CourtOrder,
        issuing_authority_rank: IssuingAuthorityRank::CourtJudgeRegistry,
        jurisdiction: "IN".to_string(),
        written_reasons: "Civil court order regarding defamation claim.".to_string(),
        statutory_provision: "IT Rules Rule 16 confidential".to_string(),
        exact_targets: vec!["aa".repeat(32)],
        sec69a_ground: None,
        is_intimate_or_deepfake: false,
        confidential: false,
        csam: false,
        raw_order_sha256_hex: "cc".repeat(32),
    };
    assert!(LegalOrderStateMachine::evaluate_order(&order, &key).is_err());

    // 2. VPC nonce replay cache rejects duplicate attestation nonce
    let vpc_sk = SigningKey::from_slice(&[0x55; 32]).expect("sk");
    let pk = hex::encode(vpc_sk.verifying_key().to_bytes());
    let mut att = DigiLockerVpcAttestation {
        minor_commitment_hex: "bb".repeat(32),
        guardian_age_years: 35,
        nonce_hex: "0123456789abcdef0123".to_string(),
        issued_at_utc: now,
        expires_at_utc: now + 3600,
        issuer_sig_hex: String::new(),
    };
    let digest = civic_compliance_core::age_vpc::vpc_attestation_digest(&att);
    att.issuer_sig_hex = hex::encode(vpc_sk.sign_raw(&digest, &[0; 32]).expect("sig").to_bytes());
    let cfg = DigiLockerVpcConfig { issuer_pubkey_hex: Some(pk) };
    let mut cache = civic_compliance_core::age_vpc::VpcNonceReplayCache::default();
    assert!(cache.verify_and_consume(&cfg, &att, now).is_ok());
    assert!(cache.verify_and_consume(&cfg, &att, now).is_err());
}
