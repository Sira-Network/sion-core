use base64::{engine::general_purpose::STANDARD, Engine as _};
use civic_dedup_media::c2pa_claim::OpenTimestampsAnchorDraft;
use civic_media_blossom::prelude::*;
use civic_storage_duress::lru_ring::PinPriority;
use k256::schnorr::SigningKey;
use sha2::{Digest, Sha256};

#[test]
fn test_blossom_bud01_auth_out_of_order_webrtc_chunk_swarm_and_poison_rejection() {
    let citizen_sk = SigningKey::from_slice(&[0x44; 32]).expect("citizen sk");
    let now_utc = 1_766_041_200_i64;

    // 38 KB civic evidence WebP payload (split into 3 x 16 KB WebRTC chunks)
    let evidence_blob: Vec<u8> = (0..38_912_usize).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let expected_hash = hex::encode(Sha256::digest(&evidence_blob));

    let auth = BlossomAuthToken::sign_new(
        &citizen_sk,
        BlossomActionVerb::Upload,
        expected_hash.clone(),
        now_utc,
        now_utc + 600,
    )
    .expect("sign BUD-01 auth");

    let mut seeder_phone = BlossomChunkedSwarmStore::with_quota_mb(10);
    let stored_hash = seeder_phone
        .put_verified_blob(
            Some(&expected_hash),
            evidence_blob.clone(),
            PinPriority::ProtectedStatutoryEvidence,
            Some((&auth, now_utc)),
        )
        .expect("store verified Blossom blob");
    assert_eq!(stored_hash, expected_hash);

    let mut chunks = seeder_phone
        .export_webrtc_chunks(&stored_hash, DEFAULT_WEBRTC_CHUNK_BYTES)
        .expect("export 16KB WebRTC chunks");
    assert_eq!(chunks.len(), 3);

    // Reverse chunk order to simulate out-of-order multi-peer WebRTC DataChannel arrival
    chunks.reverse();

    let mut reader_phone = BlossomChunkedSwarmStore::with_quota_mb(10);
    let total_len = reader_phone
        .ingest_webrtc_chunks(
            &expected_hash,
            chunks.clone(),
            PinPriority::ProtectedStatutoryEvidence,
        )
        .expect("reassemble out-of-order chunks");
    assert_eq!(total_len, evidence_blob.len());
    assert_eq!(
        reader_phone
            .get_verified_blob(&expected_hash)
            .expect("read back"),
        evidence_blob
    );

    // Rogue peer corrupts 1 byte of chunk #1 -> caught immediately by SHA-256 verification!
    let mut poisoned = chunks;
    poisoned[0].data[0] ^= 0xFF;
    assert!(matches!(
        reader_phone.ingest_webrtc_chunks(
            &expected_hash,
            poisoned,
            PinPriority::StandardTransient
        ),
        Err(MediaBlossomError::Sha256Mismatch { .. })
    ));
}

#[test]
fn test_nip5a_nsite_signed_pwa_resolution_and_spa_fallback() {
    let release_sk = SigningKey::from_slice(&[0x71; 32]).expect("release sk");
    let release_pk_hex = hex::encode(release_sk.verifying_key().to_bytes());

    let mut store = BlossomChunkedSwarmStore::with_quota_mb(10);
    let html_bytes = b"<!doctype html><html><body>Nostr Civic V2 PWA</body></html>".to_vec();
    let wasm_bytes = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

    let html_hash = store
        .put_verified_blob(None, html_bytes.clone(), PinPriority::LocalWardCivic, None)
        .expect("store index.html");
    let wasm_hash = store
        .put_verified_blob(None, wasm_bytes.clone(), PinPriority::LocalWardCivic, None)
        .expect("store app.wasm");

    let manifest = SignedNsiteManifest::sign_release(
        &release_sk,
        NsiteRootIndex {
            app_version: "2.0.0".to_string(),
            entrypoint_path: "/index.html".to_string(),
            spa_fallback_path: "/index.html".to_string(),
            routes: vec![
                NsiteAssetRoute {
                    path: "/index.html".to_string(),
                    blossom_sha256_hex: html_hash,
                    mime_type: "text/html; charset=utf-8".to_string(),
                    size_bytes: html_bytes.len() as u64,
                },
                NsiteAssetRoute {
                    path: "/app.wasm".to_string(),
                    blossom_sha256_hex: wasm_hash,
                    mime_type: "application/wasm".to_string(),
                    size_bytes: wasm_bytes.len() as u64,
                },
            ],
            published_at_utc: 1_766_041_200,
        },
    )
    .expect("sign NIP-5A release");

    manifest
        .verify_release(&[release_pk_hex])
        .expect("verify NIP-5A publisher key");

    // Deep-linked ward QR URL (`/ward/IN-KA-BLR-W148/issue/01`) falls back cleanly to SPA `/index.html`
    let (mime, loaded) = manifest
        .resolve_and_load_asset("/ward/IN-KA-BLR-W148/issue/01", &mut store)
        .expect("load SPA fallback from Blossom");
    assert_eq!(mime, "text/html; charset=utf-8");
    assert_eq!(loaded, html_bytes);

    let (wasm_mime, loaded_wasm) = manifest
        .resolve_and_load_asset("/app.wasm", &mut store)
        .expect("load WASM binary from Blossom");
    assert_eq!(wasm_mime, "application/wasm");
    assert_eq!(loaded_wasm, wasm_bytes);
}

#[test]
fn test_nip03_opentimestamps_binary_proof_and_bitcoin_block_anchor() {
    let event_id = [0x5A_u8; 32];
    let media_sha256 = [0x8C_u8; 32];

    let mut h = Sha256::new();
    h.update(event_id);
    h.update(media_sha256);
    let initial_digest: [u8; 32] = h.finalize().into();

    let steps = vec![
        OtsStepOp::Append(vec![0x11; 32]),
        OtsStepOp::Sha256,
        OtsStepOp::Prepend(vec![0x22; 32]),
        OtsStepOp::Sha256,
    ];
    let (ots_bytes, btc_merkle_root) =
        build_ots_binary_proof(&initial_digest, &steps, 875_420).expect("build .ots proof");

    let draft = OpenTimestampsAnchorDraft {
        target_event_id_hex: hex::encode(event_id),
        relay_hint: "wss://relay.civic.example".to_string(),
        media_blossom_sha256_hex: hex::encode(media_sha256),
        ots_proof_base64: STANDARD.encode(&ots_bytes),
    };

    let verified_height =
        verify_nip03_ots_anchor(&draft, &btc_merkle_root).expect("verify NIP-03 Bitcoin anchor");
    assert_eq!(verified_height, 875_420);

    // Wrong Bitcoin block header Merkle root must fail verification
    let wrong_root = [0x00_u8; 32];
    assert!(verify_nip03_ots_anchor(&draft, &wrong_root).is_err());
}
