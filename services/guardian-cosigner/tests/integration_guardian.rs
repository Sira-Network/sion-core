use civic_crypto_frostr::prelude::{
    aggregate_bip340_signature, compute_oidc_identity_commitment, deal_hierarchical_frostr_keys,
    frost_round1_commit, frost_round2_sign, produce_deterministic_zklogin_proof, verify_bip340_raw,
    KeySharePackage, NonceCommitment, OidcProviderConfig, OidcPublicJwkRecord,
    PartialSignatureShare, SigningPackage, ZkLoginWitness,
};
use guardian_cosigner::{
    enroll_pop_digest, recovery_enroll_pop_digest, GuardianCosignerService, MAX_HTTP_BODY_BYTES,
};
use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{FieldBytes, ProjectivePoint, Scalar};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;

fn sign_2of2(
    rng: &mut rand_core::UnwrapErr<getrandom::SysRng>,
    deal: &civic_crypto_frostr::prelude::HierarchicalKeyDeal,
    msg: &[u8; 32],
) -> String {
    let (n1, c1) = frost_round1_commit(rng, &deal.device_share).expect("r1 dev");
    let (n2, c2) = frost_round1_commit(rng, &deal.cloud_share).expect("r1 cloud");
    let mut comms = BTreeMap::new();
    comms.insert(c1.participant, c1);
    comms.insert(c2.participant, c2);
    let pkg = SigningPackage {
        group_xonly_pubkey: deal.public_package.group_xonly_pubkey,
        message: msg.to_vec(),
        commitments: comms,
    };
    let p1 = frost_round2_sign(&deal.device_share, n1, &pkg).expect("r2 dev");
    let p2 = frost_round2_sign(&deal.cloud_share, n2, &pkg).expect("r2 cloud");
    hex::encode(aggregate_bip340_signature(&pkg, &deal.public_package, &[p1, p2]).expect("agg"))
}

#[test]
fn test_guardian_2of2_sign_nonce_replay_auth_spoof_persistence_and_revoke() {
    let dir = std::env::temp_dir().join("sion_guardian_cosigner_test_v2");
    let _ = fs::remove_dir_all(&dir);

    let mut svc = GuardianCosignerService::open(&dir).expect("open guardian");
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let deal = deal_hierarchical_frostr_keys(&mut rng).expect("deal");
    let npub = hex::encode(deal.public_package.group_xonly_pubkey);
    let share_secret_hex = hex::encode(deal.cloud_share.secret_share_bytes);
    let auth_token = "tok-random-0123456789abcdef0123456789abcdef";
    let auth_hash = hex::encode(Sha256::digest(auth_token.as_bytes()));
    let enroll_sig = sign_2of2(&mut rng, &deal, &enroll_pop_digest(&npub, &auth_hash));

    // Unauthenticated / forged /enroll MUST fail closed (401)
    let bad_enroll = serde_json::to_vec(&serde_json::json!({
        "npub_hex": npub,
        "cloud_share": deal.cloud_share,
        "auth_token_sha256": auth_hash,
        "enroll_sig_hex": "00".repeat(64),
    }))
    .expect("bad enroll body");
    assert_eq!(svc.handle_http_request("POST", "/enroll", &bad_enroll, 1000).status_code, 401);

    let enroll = serde_json::to_vec(&serde_json::json!({
        "npub_hex": npub,
        "cloud_share": deal.cloud_share,
        "auth_token_sha256": auth_hash,
        "enroll_sig_hex": enroll_sig,
    }))
    .expect("enroll body");
    assert_eq!(svc.handle_http_request("POST", "/enroll", &enroll, 1000).status_code, 200);
    // Duplicate enrollment fails
    assert_eq!(svc.handle_http_request("POST", "/enroll", &enroll, 1001).status_code, 409);

    // Encrypted shares file on disk never holds raw Share #2 bytes or auth token
    let on_disk = fs::read_to_string(dir.join("shares.enc")).expect("shares.enc");
    assert!(!on_disk.contains(&share_secret_hex));
    assert!(!on_disk.contains(auth_token));

    // Reload across restart
    drop(svc);
    let mut svc = GuardianCosignerService::open(&dir).expect("reopen guardian");
    svc.set_role(guardian_cosigner::GuardianRole::CombinedDev);
    assert_eq!(svc.enrolled_count(), 1);

    // Wrong auth token rejected
    let bad_auth = serde_json::to_vec(&serde_json::json!({
        "npub_hex": npub,
        "auth_token": "wrong-token",
    }))
    .expect("bad auth");
    assert_eq!(svc.handle_http_request("POST", "/round1", &bad_auth, 1010).status_code, 401);

    // Oversized body rejected
    let huge = vec![b'a'; MAX_HTTP_BODY_BYTES + 1];
    assert_eq!(svc.handle_http_request("POST", "/round1", &huge, 1011).status_code, 413);

    // Coordinated refresh rejects mismatched verifying share and accepts valid zero-constant polynomial refresh
    let d1 = Scalar::from(5_u64);
    let d2 = Scalar::from(10_u64);
    let cur_dev = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(
        deal.device_share.secret_share_bytes,
    )))
    .expect("dev sc");
    let cur_cloud = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(
        deal.cloud_share.secret_share_bytes,
    )))
    .expect("cloud sc");
    let new_dev = cur_dev + d1;
    let new_cloud = cur_cloud + d2;
    let mut d2_bytes = [0_u8; 32];
    d2_bytes.copy_from_slice(d2.to_repr().as_slice());
    let mut new_dev_bytes = [0_u8; 32];
    new_dev_bytes.copy_from_slice(new_dev.to_repr().as_slice());
    let new_dev_sec1 = (ProjectivePoint::GENERATOR * new_dev).to_affine().to_sec1_point(true);
    let new_cloud_sec1 = (ProjectivePoint::GENERATOR * new_cloud).to_affine().to_sec1_point(true);

    let bad_refresh = serde_json::to_vec(&serde_json::json!({
        "npub_hex": npub,
        "auth_token": token_ref(auth_token),
        "delta_scalar_hex": hex::encode(d2_bytes),
        "expected_new_verifying_share_sec1_hex": hex::encode([0x02_u8; 33]),
    }))
    .expect("bad refresh");
    assert_eq!(svc.handle_http_request("POST", "/refresh", &bad_refresh, 1015).status_code, 400);

    let ok_refresh = serde_json::to_vec(&serde_json::json!({
        "npub_hex": npub,
        "auth_token": token_ref(auth_token),
        "delta_scalar_hex": hex::encode(d2_bytes),
        "expected_new_verifying_share_sec1_hex": hex::encode(new_cloud_sec1.as_bytes()),
    }))
    .expect("ok refresh");
    assert_eq!(svc.handle_http_request("POST", "/refresh", &ok_refresh, 1016).status_code, 200);

    // Full 2-of-2 BIP-340 threshold signature round-trip with REFRESHED shares!
    let auth_body = serde_json::to_vec(&serde_json::json!({
        "npub_hex": npub,
        "auth_token": auth_token,
    }))
    .expect("auth body");
    let r1 = svc.handle_http_request("POST", "/round1", &auth_body, 1020);
    assert_eq!(r1.status_code, 200);
    let r1_json: Value = serde_json::from_slice(&r1.body).expect("r1 json");
    let session_id = r1_json["session_id"].as_str().expect("sid").to_string();
    let c_cloud: NonceCommitment =
        serde_json::from_value(r1_json["commitment"].clone()).expect("c_cloud");

    let dev_refreshed = KeySharePackage {
        participant: deal.device_share.participant,
        secret_share_bytes: new_dev_bytes,
        group_xonly_pubkey: deal.device_share.group_xonly_pubkey,
    };
    let (n_dev, c_dev) = frost_round1_commit(&mut rng, &dev_refreshed).expect("dev r1");
    let mut commitments = BTreeMap::new();
    commitments.insert(c_dev.participant, c_dev);
    commitments.insert(c_cloud.participant, c_cloud);
    let msg: [u8; 32] = Sha256::digest(b"hello guardian").into();
    let pkg = SigningPackage {
        group_xonly_pubkey: deal.public_package.group_xonly_pubkey,
        message: msg.to_vec(),
        commitments,
    };
    let p_dev = frost_round2_sign(&dev_refreshed, n_dev, &pkg).expect("dev r2");

    let r2_body = serde_json::to_vec(&serde_json::json!({
        "npub_hex": npub,
        "auth_token": auth_token,
        "session_id": session_id,
        "signing_package": pkg,
    }))
    .expect("r2 body");
    let r2 = svc.handle_http_request("POST", "/round2", &r2_body, 1021);
    assert_eq!(r2.status_code, 200);
    let r2_json: Value = serde_json::from_slice(&r2.body).expect("r2 json");
    let p_cloud: PartialSignatureShare =
        serde_json::from_value(r2_json["partial_signature"].clone()).expect("p_cloud");

    let mut refreshed_pub = deal.public_package.clone();
    refreshed_pub
        .verifying_shares_sec1
        .insert(deal.device_share.participant, new_dev_sec1.as_bytes().to_vec());
    refreshed_pub
        .verifying_shares_sec1
        .insert(deal.cloud_share.participant, new_cloud_sec1.as_bytes().to_vec());
    let sig64 = aggregate_bip340_signature(&pkg, &refreshed_pub, &[p_dev, p_cloud])
        .expect("aggregate");
    verify_bip340_raw(&deal.public_package.group_xonly_pubkey, &msg, &sig64)
        .expect("verify bip340");

    // Replaying exact same Round-1 session_id fails closed (nonce consumed!)
    assert_eq!(svc.handle_http_request("POST", "/round2", &r2_body, 1022).status_code, 400);

    // Recovery enroll + zkLogin verification gate on /recovery-sign
    let provider = OidcProviderConfig {
        issuer: "https://accounts.google.com".to_string(),
        client_audience: "sion-client".to_string(),
    };
    let jwk = OidcPublicJwkRecord {
        issuer: "https://accounts.google.com".to_string(),
        kid: "k1".to_string(),
        jwk_modulus_sha256: [0x22; 32],
        expires_at_utc: 2_000_000_000,
    };
    let id_commit = compute_oidc_identity_commitment(
        &provider.issuer,
        &provider.client_audience,
        "citizen-sub-1",
        &[0x33; 32],
    );
    let id_commit_hex = hex::encode(id_commit);
    let rec_sig = sign_2of2(
        &mut rng,
        &deal,
        &recovery_enroll_pop_digest(
            &npub,
            &deal.guardian_shares[0].participant.canonical_label(),
            &id_commit_hex,
        ),
    );
    let rec_enroll = serde_json::to_vec(&serde_json::json!({
        "npub_hex": npub,
        "guardian_share": deal.guardian_shares[0],
        "zk_identity_commitment_hex": id_commit_hex,
        "trusted_provider": provider,
        "pinned_jwk": jwk,
        "enroll_sig_hex": rec_sig,
    }))
    .expect("rec enroll");
    assert_eq!(svc.handle_http_request("POST", "/recovery-enroll", &rec_enroll, 1025).status_code, 200);

    let witness = ZkLoginWitness {
        issuer: provider.issuer.clone(),
        audience: provider.client_audience.clone(),
        subject_sub: "citizen-sub-1".to_string(),
        user_privacy_salt: [0x33; 32],
        jwt_nonce_randomness: [0x44; 16],
        jwk_modulus_sha256: [0x22; 32],
        kid: "k1".to_string(),
    };
    let eph_sk = k256::schnorr::SigningKey::from_slice(&[0x55; 32]).expect("eph sk");
    let eph_pk: [u8; 32] = eph_sk.verifying_key().to_bytes().into();
    let zk_proof = produce_deterministic_zklogin_proof(&witness, eph_pk, 2_000).expect("zklogin");
    let eph_pop_msg = guardian_cosigner::recovery_sign_pop_digest(
        &npub,
        1,
        "round1",
        None,
        &zk_proof.public_inputs.expected_oidc_nonce_hash,
        None,
    );
    let eph_sig_hex = hex::encode(
        eph_sk
            .sign_raw(&eph_pop_msg, &[0x77; 32])
            .expect("eph sign")
            .to_bytes(),
    );
    let rec_r1 = serde_json::to_vec(&serde_json::json!({
        "step": "round1",
        "npub_hex": npub,
        "guardian_index": 1,
        "zk_login_proof": zk_proof,
        "expected_ephemeral_pubkey_hex": hex::encode(eph_pk),
        "ephemeral_sig_hex": eph_sig_hex,
    }))
    .expect("rec r1");
    assert_eq!(svc.handle_http_request("POST", "/recovery-sign", &rec_r1, 1026).status_code, 200);

    // Replaying exact same zkLogin proof on /recovery-sign MUST fail (409 Conflict) — even across restart!
    assert_eq!(svc.handle_http_request("POST", "/recovery-sign", &rec_r1, 1026).status_code, 409);
    drop(svc);
    let mut svc = GuardianCosignerService::open(&dir).expect("reopen after r1");
    svc.set_role(guardian_cosigner::GuardianRole::CombinedDev);
    assert_eq!(svc.handle_http_request("POST", "/recovery-sign", &rec_r1, 1026).status_code, 409);

    // Bad ephemeral signature rejected (401)
    let bad_sig_r1 = serde_json::to_vec(&serde_json::json!({
        "step": "round1",
        "npub_hex": npub,
        "guardian_index": 1,
        "zk_login_proof": zk_proof,
        "expected_ephemeral_pubkey_hex": hex::encode(eph_pk),
        "ephemeral_sig_hex": "11".repeat(64),
    }))
    .expect("bad sig r1");
    assert_eq!(svc.handle_http_request("POST", "/recovery-sign", &bad_sig_r1, 1027).status_code, 401);

    // Wrong ephemeral pubkey rejected (401)
    let bad_rec_r1 = serde_json::to_vec(&serde_json::json!({
        "step": "round1",
        "npub_hex": npub,
        "guardian_index": 1,
        "zk_login_proof": zk_proof,
        "expected_ephemeral_pubkey_hex": hex::encode([0x99; 32]),
        "ephemeral_sig_hex": eph_sig_hex,
    }))
    .expect("bad rec r1");
    assert_eq!(svc.handle_http_request("POST", "/recovery-sign", &bad_rec_r1, 1027).status_code, 401);

    // Revoke permanently shreds Share #2 AND Share #3 recovery slots and tombstones npub
    assert_eq!(svc.handle_http_request("POST", "/revoke", &auth_body, 1030).status_code, 200);
    assert_eq!(svc.enrolled_count(), 0);
    assert_eq!(svc.recovery_enrolled_count(), 0);
    assert_eq!(svc.handle_http_request("POST", "/round1", &auth_body, 1031).status_code, 404);
    assert_eq!(svc.handle_http_request("POST", "/enroll", &enroll, 1032).status_code, 403);
    assert_eq!(svc.handle_http_request("POST", "/recovery-enroll", &rec_enroll, 1032).status_code, 403);

    // Role separation check
    svc.set_role(guardian_cosigner::GuardianRole::PersonalCloudOnly);
    assert_eq!(svc.handle_http_request("POST", "/recovery-enroll", &rec_enroll, 1033).status_code, 403);
    svc.set_role(guardian_cosigner::GuardianRole::RecoveryGuardianOnly);
    assert_eq!(svc.handle_http_request("POST", "/enroll", &enroll, 1033).status_code, 403);

    let _ = fs::remove_dir_all(&dir);
}

fn token_ref(s: &str) -> &str {
    s
}

#[test]
fn test_guardian_migrates_legacy_v1_shares_enc_and_rejects_corrupted_aad() {
    use chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        ChaCha20Poly1305, Key, Nonce,
    };

    let dir = std::env::temp_dir().join("sion_guardian_v1_migrate_test");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let master_key = [0x42_u8; 32];
    fs::write(dir.join("master.key"), master_key).expect("write master.key");

    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let deal = deal_hierarchical_frostr_keys(&mut rng).expect("deal");
    let npub = hex::encode(deal.public_package.group_xonly_pubkey);
    let auth_hash: [u8; 32] = Sha256::digest(b"legacy-tok").into();

    let legacy_map = serde_json::json!({
        npub.clone(): {
            "npub_hex": npub,
            "cloud_share": deal.cloud_share,
            "auth_token_sha256": auth_hash.to_vec(),
        }
    });
    let pt = serde_json::to_vec(&legacy_map).expect("legacy pt");
    let nonce = [0x13_u8; 12];
    let cipher = ChaCha20Poly1305::new(&Key::from(master_key));
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &pt,
                aad: b"SION-GUARDIAN-SHARE2-v1",
            },
        )
        .expect("encrypt v1");
    let env_json = serde_json::to_vec(&serde_json::json!({ "nonce": nonce, "ct": ct }))
        .expect("env json");
    fs::write(dir.join("shares.enc"), env_json).expect("write v1 shares.enc");

    // Open migrates v1 -> v2 seamlessly and preserves enrolled count
    let svc = GuardianCosignerService::open(&dir).expect("open & migrate");
    assert_eq!(svc.enrolled_count(), 1);
    drop(svc);

    // Reopen reads v2 cleanly
    let svc2 = GuardianCosignerService::open(&dir).expect("reopen v2");
    assert_eq!(svc2.enrolled_count(), 1);
    drop(svc2);

    // Corrupted ciphertext MUST fail closed
    fs::write(dir.join("shares.enc"), br#"{"nonce":[0,0,0,0,0,0,0,0,0,0,0,0],"ct":[1,2,3]}"#)
        .expect("corrupt");
    assert!(GuardianCosignerService::open(&dir).is_err());

    let _ = fs::remove_dir_all(&dir);
}
