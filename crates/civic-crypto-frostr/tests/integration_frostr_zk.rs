use civic_crypto_frostr::prelude::*;
use civic_crypto_frostr::voter_qr_residency::ResidencyPrivateWitness;
use civic_storage_duress::prelude::*;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::elliptic_curve::Generate;
use k256::schnorr::SigningKey as SchnorrSigningKey;
use k256::SecretKey;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

#[test]
fn test_fast_local_2_of_2_device_plus_cloud_signing_and_duress_vault_bridge() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let deal = deal_hierarchical_frostr_keys(&mut rng).expect("deal 2-of-3 + 3-of-5 FROSTR keys");

    // Persist Share #1 inside Module 2's DualVaultStore
    let mut secrets = PrimarySecretsBundle {
        frostr_share_1: [0; 32],
        marmot_mls_seed: [0x11; 32],
        cashu_wallet_seed: [0x22; 32],
        zk_residency_trapdoor: [0x33; 32],
    };
    deal.device_share
        .write_into_duress_bundle(&mut secrets)
        .expect("store Share #1 in bundle");

    let vault = DualVaultStore::create_with_iterations("847291", "112233", 2, secrets, vec![])
        .expect("create DualVaultStore");
    let restored_device_share = KeySharePackage::from_duress_bundle(
        vault.primary_secrets().expect("unlocked primary secrets"),
        deal.public_package.group_xonly_pubkey,
    );
    assert_eq!(restored_device_share, deal.device_share);

    // Daily fast path: sign a 32-byte Nostr NIP-01 event.id locally using Share #1 + Share #2
    let nostr_event_id: [u8; 32] = Sha256::digest(b"kind-30880-ward148-road-collapse").into();

    let (n1, c1) = frost_round1_commit(&mut rng, &restored_device_share).expect("round1 device");
    let (n2, c2) = frost_round1_commit(&mut rng, &deal.cloud_share).expect("round1 cloud");

    let mut commitments = BTreeMap::new();
    commitments.insert(c1.participant, c1);
    commitments.insert(c2.participant, c2);

    let pkg = SigningPackage {
        group_xonly_pubkey: deal.public_package.group_xonly_pubkey,
        message: nostr_event_id.to_vec(),
        commitments,
    };

    let p1 = frost_round2_sign(&restored_device_share, n1, &pkg).expect("round2 device");
    let p2 = frost_round2_sign(&deal.cloud_share, n2, &pkg).expect("round2 cloud");

    let sig_64 = aggregate_bip340_signature(&pkg, &deal.public_package, &[p1, p2])
        .expect("aggregate standard BIP-340 signature");

    // Verify with standard k256::schnorr::VerifyingKey::verify_raw
    verify_bip340_raw(
        &deal.public_package.group_xonly_pubkey,
        &nostr_event_id,
        &sig_64,
    )
    .expect("valid NIP-01 BIP-340 Schnorr signature");
}

#[test]
fn test_serverless_zklogin_over_nip46_with_3_of_5_citizen_guardians_and_byzantine_detection() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let mut deal = deal_hierarchical_frostr_keys(&mut rng).expect("deal FROSTR keys");

    // Proactively refresh Guardian shares once and confirm npub remains unchanged
    let orig_npub = deal.public_package.group_xonly_pubkey;
    let refreshed_guardians = proactive_refresh_guardian_shares(
        &mut rng,
        &deal.guardian_shares,
        &mut deal.public_package,
    )
    .expect("proactive refresh");
    assert_eq!(deal.public_package.group_xonly_pubkey, orig_npub);

    // Setup OIDC trust anchor (e.g. Google OIDC JWK)
    let jwk_hash: [u8; 32] = Sha256::digest(b"google-oauth2-rsa2048-modulus-2026-dec").into();
    let mut providers = HashMap::new();
    providers.insert(
        "https://accounts.google.com".to_string(),
        OidcProviderConfig {
            issuer: "https://accounts.google.com".to_string(),
            client_audience: "nostr-civic-v2.app".to_string(),
        },
    );
    let pinned_jwks = vec![OidcPublicJwkRecord {
        issuer: "https://accounts.google.com".to_string(),
        kid: "goog-2026-k1".to_string(),
        jwk_modulus_sha256: jwk_hash,
        expires_at_utc: 1_800_000_000,
    }];

    // Citizen's private OIDC witness (stays strictly on citizen's phone)
    let witness = ZkLoginWitness {
        issuer: "https://accounts.google.com".to_string(),
        audience: "nostr-civic-v2.app".to_string(),
        subject_sub: "oidc-subject-handle-alpha99".to_string(),
        user_privacy_salt: [0x7A; 32],
        jwt_nonce_randomness: [0x4B; 16],
        jwk_modulus_sha256: jwk_hash,
        kid: "goog-2026-k1".to_string(),
    };
    let id_commit = compute_oidc_identity_commitment(
        &witness.issuer,
        &witness.audience,
        &witness.subject_sub,
        &witness.user_privacy_salt,
    );

    // Spin up 5 independent Citizen Guardian RPC Nodes holding blinded shares 1..=5
    let mut guardian_nodes: Vec<GuardianRpcNode> = refreshed_guardians
        .iter()
        .map(|g_share| {
            let g_sk = SecretKey::generate_from_rng(&mut rng);
            let mut node = GuardianRpcNode::new(g_sk, providers.clone(), pinned_jwks.clone());
            node.enroll_blinded_share(id_commit, g_share.clone())
                .expect("enroll blinded share");
            node
        })
        .collect();

    // Citizen loses phone (Share #1 wiped!), recovers on new device using Cloud Share #2
    // + 1-Click zkLogin co-signed by Guardians #1, #3, and #5 over encrypted NIP-46!
    let client_ephemeral_sk = SecretKey::generate_from_rng(&mut rng);
    let client_ep_sec1 = client_ephemeral_sk.public_key().to_sec1_point(true);
    let mut client_ep_xonly = [0_u8; 32];
    client_ep_xonly.copy_from_slice(&client_ep_sec1.as_bytes()[1..33]);

    let now_utc = 1_766_041_200_i64;
    let zk_proof =
        produce_deterministic_zklogin_proof(&witness, client_ep_xonly, now_utc + 600)
            .expect("generate local zkLogin proof");

    let selected_indices = [0_usize, 2_usize, 4_usize]; // Guardians 1, 3, 5
    let mut commitments = BTreeMap::new();
    let mut guardian_tokens = Vec::new();

    // Cloud Share #2 commits locally
    let (cloud_nonce, cloud_comm) =
        frost_round1_commit(&mut rng, &deal.cloud_share).expect("cloud round1");
    commitments.insert(cloud_comm.participant, cloud_comm);

    // Round 1 over encrypted NIP-46 (`kind: 24133`) with Guardians 1, 3, 5
    for &idx in &selected_indices {
        let g_pub = guardian_nodes[idx]
            .transport_pubkey_sec1()
            .expect("guardian transport pubkey");
        let req = GuardianRpcRequest::RequestRound1Commitment {
            request_id: format!("r1-req-{idx}"),
            sent_at_utc: now_utc,
            zk_login_proof: zk_proof.clone(),
        };
        let enc_req = GuardianEncryptedEnvelope::seal_json(&client_ephemeral_sk, &g_pub, &req)
            .expect("seal NIP-46 round1");
        let enc_resp = guardian_nodes[idx]
            .handle_encrypted_rpc(&mut rng, &enc_req, now_utc)
            .expect("guardian processes round1");
        let (_, resp): ([u8; 33], GuardianRpcResponse) = enc_resp
            .open_json(&client_ephemeral_sk)
            .expect("decrypt NIP-46 round1 response");

        match resp {
            GuardianRpcResponse::Round1Ready {
                session_token,
                commitment,
                ..
            } => {
                commitments.insert(commitment.participant, commitment);
                guardian_tokens.push((idx, session_token));
            }
            other => panic!("unexpected Round 1 response: {other:?}"),
        }
    }

    let recovery_event_id: [u8; 32] =
        Sha256::digest(b"nostr-recovery-post-same-npub-ward148").into();
    let signing_pkg = SigningPackage {
        group_xonly_pubkey: orig_npub,
        message: recovery_event_id.to_vec(),
        commitments,
    };

    // Round 2: Cloud Share #2 + Guardians 1, 3, 5 produce partial signatures
    let mut partials = vec![frost_round2_sign(&deal.cloud_share, cloud_nonce, &signing_pkg)
        .expect("cloud round2")];

    for (idx, token) in guardian_tokens {
        let g_pub = guardian_nodes[idx]
            .transport_pubkey_sec1()
            .expect("guardian pubkey");
        let req2 = GuardianRpcRequest::RequestRound2PartialSig {
            request_id: format!("r2-req-{idx}"),
            sent_at_utc: now_utc,
            session_token: token,
            zk_login_proof: zk_proof.clone(),
            signing_package: signing_pkg.clone(),
        };
        let enc_req2 = GuardianEncryptedEnvelope::seal_json(&client_ephemeral_sk, &g_pub, &req2)
            .expect("seal NIP-46 round2");
        let enc_resp2 = guardian_nodes[idx]
            .handle_encrypted_rpc(&mut rng, &enc_req2, now_utc)
            .expect("guardian processes round2");
        let (_, resp2): ([u8; 33], GuardianRpcResponse) = enc_resp2
            .open_json(&client_ephemeral_sk)
            .expect("decrypt NIP-46 round2 response");

        match resp2 {
            GuardianRpcResponse::Round2Signed {
                partial_signature, ..
            } => partials.push(partial_signature),
            other => panic!("unexpected Round 2 response: {other:?}"),
        }
    }

    // First test Byzantine detection: corrupt Guardian #5's partial scalar and confirm exact attribution
    let mut corrupted = partials.clone();
    corrupted[3].z_scalar_bytes[31] ^= 0x01;
    let byz_err = aggregate_bip340_signature(&signing_pkg, &deal.public_package, &corrupted)
        .expect_err("must detect Byzantine guardian share");
    assert_eq!(
        byz_err,
        FrostrCryptoError::ByzantinePartialSignature {
            participant: "top_3_guardian_5".to_string()
        }
    );

    // Aggregate honest partial signatures -> valid BIP-340 Schnorr signature for the exact original npub!
    let recovered_sig = aggregate_bip340_signature(&signing_pkg, &deal.public_package, &partials)
        .expect("aggregate hierarchical signature");
    verify_bip340_raw(&orig_npub, &recovery_event_id, &recovered_sig)
        .expect("verified under original citizen npub");
}

#[test]
fn test_offline_electoral_qr_zk_residency_and_nullifier_double_vote_prevention() {
    let registrar_sk = SchnorrSigningKey::from_slice(&[0x61; 32]).expect("registrar key");
    let registrar_pub_hex = hex::encode(registrar_sk.verifying_key().to_bytes());
    let trusted_anchors = vec![registrar_pub_hex];

    let cred = SignedElectoralQrCredential::issue_signed(
        &registrar_sk,
        "IN-KA-BLR-W148".to_string(),
        "KBLR148X9Q".to_string(),
        1_760_000_000,
        1_820_000_000,
    )
    .expect("issue offline electoral QR");

    let citizen_trapdoor = [0x9E_u8; 32];
    let leaf = cred.compute_leaf_commitment(&citizen_trapdoor);

    let mut ward_tree = WardResidencyMerkleTree::new("IN-KA-BLR-W148");
    let _other_neighbor = ward_tree
        .append_leaf([0x12; 32])
        .expect("enroll neighbor 0");
    let citizen_idx = ward_tree.append_leaf(leaf).expect("enroll citizen leaf");
    let _other_neighbor_2 = ward_tree
        .append_leaf([0x34; 32])
        .expect("enroll neighbor 2");

    let merkle_proof = ward_tree.prove(citizen_idx).expect("generate depth-16 proof");
    let active_root = ward_tree.root();

    let witness = ResidencyPrivateWitness {
        citizen_trapdoor,
        merkle_proof,
    };

    // 1. Citizen proves Ward 148 residency for NIP-88 Poll `poll-ward148-budget-2026`
    let poll_proof = generate_zk_residency_proof(
        &cred,
        &trusted_anchors,
        &witness,
        active_root,
        "poll-ward148-budget-2026",
        1_766_041_200,
    )
    .expect("generate ZK-Residency proof");

    let mut registry = NullifierRegistry::new();
    registry
        .verify_and_record(
            &poll_proof,
            &active_root,
            "IN-KA-BLR-W148",
            "poll-ward148-budget-2026",
        )
        .expect("first vote accepted");
    assert_eq!(
        registry.unique_voters_in_scope("poll-ward148-budget-2026"),
        1
    );

    // 2. Attempting to vote a second time on the SAME poll triggers DuplicateNullifierSpent!
    let dup_err = registry
        .verify_and_record(
            &poll_proof,
            &active_root,
            "IN-KA-BLR-W148",
            "poll-ward148-budget-2026",
        )
        .expect_err("second vote on same poll must be blocked");
    assert!(matches!(
        dup_err,
        FrostrCryptoError::DuplicateNullifierSpent { .. }
    ));

    // 3. Voting/co-signing on a DIFFERENT civic issue derives an unlinkable distinct nullifier and succeeds!
    let issue_proof = generate_zk_residency_proof(
        &cred,
        &trusted_anchors,
        &witness,
        active_root,
        "issue-sewage-w148-001",
        1_766_041_200,
    )
    .expect("generate distinct issue residency proof");
    assert_ne!(poll_proof.scope_nullifier, issue_proof.scope_nullifier);

    registry
        .verify_and_record(
            &issue_proof,
            &active_root,
            "IN-KA-BLR-W148",
            "issue-sewage-w148-001",
        )
        .expect("distinct issue co-sign accepted");

    let issue_ref = issue_proof.to_issue_proof_ref();
    assert_eq!(issue_ref.circuit_id, "zk_residency_nullifier_v2");
    assert_eq!(issue_ref.ward_merkle_root_hex.len(), 64);
}

#[test]
fn test_frostr_wave17_self_attacks() {
    use k256::elliptic_curve::Generate;
    use k256::SecretKey;

    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let now_utc = 1_766_041_200_i64;
    let sender_sk = SecretKey::generate_from_rng(&mut rng);
    let rec_sk = SecretKey::generate_from_rng(&mut rng);
    let rec_pub: [u8; 33] = rec_sk
        .public_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .expect("33 bytes");

    // 1. Swapping recipient header on NIP-46 envelope MUST fail open_json
    let mut env = GuardianEncryptedEnvelope::seal_json(
        &sender_sk,
        &rec_pub,
        &serde_json::json!({ "ping": true }),
    )
    .expect("seal");
    let other_sk = SecretKey::generate_from_rng(&mut rng);
    let other_pub = hex::encode(other_sk.public_key().to_sec1_point(true).as_bytes());
    env.recipient_compressed_pubkey_hex = other_pub;
    assert!(env.open_json::<serde_json::Value>(&rec_sk).is_err());

    // 2. zkLogin max_epoch_utc > now_utc + 86_400 MUST fail
    let mut providers = HashMap::new();
    providers.insert(
        "https://accounts.google.com".to_string(),
        OidcProviderConfig {
            issuer: "https://accounts.google.com".to_string(),
            client_audience: "sion-w17".to_string(),
        },
    );
    let jwks = vec![OidcPublicJwkRecord {
        issuer: "https://accounts.google.com".to_string(),
        kid: "k1".to_string(),
        jwk_modulus_sha256: [0x11; 32],
        expires_at_utc: now_utc + 200_000,
    }];
    let witness = ZkLoginWitness {
        issuer: "https://accounts.google.com".to_string(),
        audience: "sion-w17".to_string(),
        subject_sub: "sub-w17".to_string(),
        user_privacy_salt: [0x22; 32],
        jwt_nonce_randomness: [0x33; 16],
        jwk_modulus_sha256: [0x11; 32],
        kid: "k1".to_string(),
    };
    let id_commit = compute_oidc_identity_commitment(
        &witness.issuer,
        &witness.audience,
        &witness.subject_sub,
        &witness.user_privacy_salt,
    );
    let eph = [0x44; 32];
    let long_ttl_proof =
        produce_deterministic_zklogin_proof(&witness, eph, now_utc + civic_crypto_frostr::zk_login_verifier::MAX_ZKLOGIN_TTL_SECS + 1)
            .expect("produce");
    assert!(verify_zklogin_proof(&long_ttl_proof, &id_commit, &eph, &providers, &jwks, now_utc).is_err());

    // 3. GuardianRpcNode refuses silent overwrite on enroll_blinded_share
    let deal = deal_hierarchical_frostr_keys(&mut rng).expect("deal");
    let mut node = GuardianRpcNode::new(rec_sk, providers, jwks);
    assert!(node.enroll_blinded_share(id_commit, deal.guardian_shares[0].clone()).is_ok());
    assert!(node.enroll_blinded_share(id_commit, deal.guardian_shares[1].clone()).is_err());
}
