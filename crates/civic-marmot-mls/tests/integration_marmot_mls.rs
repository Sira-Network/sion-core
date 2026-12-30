use civic_marmot_mls::prelude::*;
use civic_storage_duress::vault::PrimarySecretsBundle;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::schnorr::SigningKey;
use k256::SecretKey;

fn dummy_bundle(seed_byte: u8) -> PrimarySecretsBundle {
    PrimarySecretsBundle {
        frostr_share_1: [0x11; 32],
        marmot_mls_seed: [seed_byte; 32],
        cashu_wallet_seed: [0x22; 32],
        zk_residency_trapdoor: [0x33; 32],
    }
}

#[test]
fn test_marmot_mls_welcome_forward_secrecy_post_compromise_heal_and_eviction() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let now_utc = 1_766_041_200_i64;

    let alice_id = SigningKey::from_slice(&[0x11; 32]).expect("alice id");
    let bob_id = SigningKey::from_slice(&[0x22; 32]).expect("bob id");
    let charlie_id = SigningKey::from_slice(&[0x33; 32]).expect("charlie id");

    let (alice_kp_pub, alice_kp_priv) = MarmotKeyPackagePublic::derive_from_duress_seed(
        &dummy_bundle(0xA1),
        &alice_id,
        0,
        now_utc,
        now_utc + 86_400,
    )
    .expect("alice kp");
    let (bob_kp_pub, bob_kp_priv) = MarmotKeyPackagePublic::derive_from_duress_seed(
        &dummy_bundle(0xB2),
        &bob_id,
        0,
        now_utc,
        now_utc + 86_400,
    )
    .expect("bob kp");
    let (charlie_kp_pub, charlie_kp_priv) = MarmotKeyPackagePublic::derive_from_duress_seed(
        &dummy_bundle(0xC3),
        &charlie_id,
        0,
        now_utc,
        now_utc + 86_400,
    )
    .expect("charlie kp");

    // 1. Alice creates Ward 148 Whistleblower Room (Epoch 0)
    let mut alice_room = MarmotWhistleblowerRoom::create_room(
        &mut rng,
        "ward148-road-tender-audit".to_string(),
        "IN-KA-BLR-W148".to_string(),
        &alice_kp_pub,
        &alice_kp_priv,
        now_utc,
    )
    .expect("create room");
    let h_tag_epoch0 = alice_room.current_blinded_h_tag().expect("h0");

    // 2. Alice invites Bob & Charlie in one atomic Commit -> Epoch 1
    let (_commit_e1, welcomes) = alice_room
        .commit_operations(
            &mut rng,
            vec![
                MarmotCommitOperation::AddMember {
                    key_package: bob_kp_pub,
                },
                MarmotCommitOperation::AddMember {
                    key_package: charlie_kp_pub,
                },
            ],
            None,
            now_utc,
        )
        .expect("commit add Bob & Charlie");
    assert_eq!(alice_room.epoch(), 1);
    assert_eq!(welcomes.len(), 2);

    // Blinded Nostr `h` tag rotated on epoch transition!
    let h_tag_epoch1 = alice_room.current_blinded_h_tag().expect("h1");
    assert_ne!(h_tag_epoch0, h_tag_epoch1);

    let mut bob_room =
        MarmotWhistleblowerRoom::join_from_welcome(&welcomes[0], &bob_kp_priv).expect("bob join");
    let mut charlie_room = MarmotWhistleblowerRoom::join_from_welcome(&welcomes[1], &charlie_kp_priv)
        .expect("charlie join");
    assert_eq!(bob_room.epoch(), 1);
    assert_eq!(charlie_room.epoch(), 1);

    // 3. Bob sends encrypted contractor invoice leak; Alice & Charlie decrypt, replay fails (Forward Secrecy!)
    let msg1 = bob_room
        .encrypt_application_message(b"Leaked tender BOQ shows 340% bitumen overbilling")
        .expect("bob encrypt");
    let (sender_a, pt_a) = alice_room
        .decrypt_application_message(&msg1)
        .expect("alice decrypt");
    assert_eq!(
        sender_a,
        hex::encode(bob_id.verifying_key().to_bytes())
    );
    assert_eq!(pt_a, b"Leaked tender BOQ shows 340% bitumen overbilling");

    // Consuming generation 0 erased its key -> re-decrypting exact same frame fails!
    assert!(matches!(
        alice_room.decrypt_application_message(&msg1),
        Err(MarmotMlsError::ReplayOrConsumedGeneration(0))
    ));
    let _ = charlie_room
        .decrypt_application_message(&msg1)
        .expect("charlie decrypt");

    // 4. Post-Compromise Security (Self-Heal): Bob rotates his leaf HPKE key -> Epoch 2
    let new_bob_leaf_secret = [0x99_u8; 32];
    let new_bob_sk = SecretKey::from_slice(&new_bob_leaf_secret).expect("new bob sk");
    let new_bob_pub_hex = hex::encode(new_bob_sk.public_key().to_sec1_point(true).as_bytes());
    let (commit_e2, _) = bob_room
        .commit_operations(
            &mut rng,
            vec![MarmotCommitOperation::UpdateSelfLeafKey {
                leaf_index: bob_room.local_leaf_index(),
                new_leaf_pubkey_sec1_hex: new_bob_pub_hex,
            }],
            Some(new_bob_leaf_secret),
            now_utc,
        )
        .expect("bob self-heal update");
    assert_eq!(
        alice_room
            .apply_incoming_commit(&commit_e2, now_utc)
            .expect("alice apply e2"),
        2
    );
    assert_eq!(
        charlie_room
            .apply_incoming_commit(&commit_e2, now_utc)
            .expect("charlie apply e2"),
        2
    );

    // 5. Charlie's phone is suspected compromised -> Alice evicts Charlie (leaf 2) -> Epoch 3!
    let (commit_e3, _) = alice_room
        .commit_operations(
            &mut rng,
            vec![MarmotCommitOperation::RemoveMember {
                leaf_index: charlie_room.local_leaf_index(),
            }],
            None,
            now_utc,
        )
        .expect("alice evicts charlie");
    assert_eq!(
        bob_room
            .apply_incoming_commit(&commit_e3, now_utc)
            .expect("bob advances to e3"),
        3
    );
    // Evicted Charlie receives no encrypted commit_secret and CANNOT advance to Epoch 3 or read Epoch 3 messages!
    assert!(charlie_room
        .apply_incoming_commit(&commit_e3, now_utc)
        .is_err());

    let post_evict_msg = alice_room
        .encrypt_application_message(b"Filing Lokayukta complaint at 10 AM")
        .expect("alice e3 msg");
    let (_, bob_pt) = bob_room
        .decrypt_application_message(&post_evict_msg)
        .expect("bob reads e3");
    assert_eq!(bob_pt, b"Filing Lokayukta complaint at 10 AM");
    assert!(charlie_room
        .decrypt_application_message(&post_evict_msg)
        .is_err());
}

#[test]
fn test_marmot_wave17_self_attacks() {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let now_utc = 1_766_041_200_i64;

    let alice_id = SigningKey::from_slice(&[0x41; 32]).expect("alice id");
    let bob_id = SigningKey::from_slice(&[0x42; 32]).expect("bob id");
    let (alice_kp_pub, alice_kp_priv) = MarmotKeyPackagePublic::derive_from_duress_seed(
        &dummy_bundle(0xD1),
        &alice_id,
        0,
        now_utc,
        now_utc + 86_400,
    )
    .expect("alice kp");
    let (bob_kp_pub, bob_kp_priv) = MarmotKeyPackagePublic::derive_from_duress_seed(
        &dummy_bundle(0xD2),
        &bob_id,
        0,
        now_utc,
        now_utc + 86_400,
    )
    .expect("bob kp");

    // 1. Length-prefixed group_context_hash resists delimiter ambiguity
    let t1 = RatchetTreeState::new_with_founder(
        "a|b".to_string(),
        "c".to_string(),
        alice_kp_pub.identity_xonly_pubkey_hex.clone(),
        alice_kp_pub.hpke_leaf_pubkey_sec1_hex.clone(),
    )
    .expect("t1");
    let t2 = RatchetTreeState::new_with_founder(
        "a".to_string(),
        "b|c".to_string(),
        alice_kp_pub.identity_xonly_pubkey_hex.clone(),
        alice_kp_pub.hpke_leaf_pubkey_sec1_hex.clone(),
    )
    .expect("t2");
    assert_ne!(t1.group_context_hash(), t2.group_context_hash());

    let mut alice_room = MarmotWhistleblowerRoom::create_room(
        &mut rng,
        "w17-room".to_string(),
        "IN-KA-BLR-W1".to_string(),
        &alice_kp_pub,
        &alice_kp_priv,
        now_utc,
    )
    .expect("create room");
    let (_, welcomes) = alice_room
        .commit_operations(
            &mut rng,
            vec![MarmotCommitOperation::AddMember { key_package: bob_kp_pub }],
            None,
            now_utc,
        )
        .expect("add bob");
    let mut bob_room =
        MarmotWhistleblowerRoom::join_from_welcome(&welcomes[0], &bob_kp_priv).expect("bob join");

    // 2. Forged ApplicationMessage at generation = 50 fails BEFORE ratchet step,
    //    so real generation = 0 message still decrypts cleanly!
    let real_msg0 = bob_room
        .encrypt_application_message(b"legitimate gen 0 report")
        .expect("bob msg0");
    let mut forged = real_msg0.clone();
    if let MarmotGroupFrame::ApplicationMessage { ref mut app, .. } = forged {
        app.generation = 50;
        app.sender_sig_hex = "00".repeat(64);
    }
    assert!(alice_room.decrypt_application_message(&forged).is_err());
    let (_, pt0) = alice_room
        .decrypt_application_message(&real_msg0)
        .expect("real gen 0 still decrypts after forged gen 50");
    assert_eq!(pt0, b"legitimate gen 0 report");

    // 3. Forged EpochCommit (bad BIP-340 signature) is rejected without advancing epoch
    let new_bob_sk = SecretKey::from_slice(&[0x55; 32]).expect("sk");
    let new_bob_pub = hex::encode(new_bob_sk.public_key().to_sec1_point(true).as_bytes());
    let (mut commit_frame, _) = bob_room
        .commit_operations(
            &mut rng,
            vec![MarmotCommitOperation::UpdateSelfLeafKey {
                leaf_index: bob_room.local_leaf_index(),
                new_leaf_pubkey_sec1_hex: new_bob_pub.clone(),
            }],
            Some([0x55; 32]),
            now_utc,
        )
        .expect("bob commit");
    let mut bad_sig_commit = commit_frame.clone();
    if let MarmotGroupFrame::EpochCommit { ref mut commit, .. } = bad_sig_commit {
        commit.committer_sig_hex = "11".repeat(64);
    }
    assert!(alice_room.apply_incoming_commit(&bad_sig_commit, now_utc).is_err());
    assert_eq!(alice_room.epoch(), 1);

    // 4. Cross-leaf UpdateSelfLeafKey hijack is rejected even if committer_leaf_index is swapped
    if let MarmotGroupFrame::EpochCommit { ref mut commit, .. } = commit_frame {
        commit.operations = vec![MarmotCommitOperation::UpdateSelfLeafKey {
            leaf_index: 0,
            new_leaf_pubkey_sec1_hex: new_bob_pub,
        }];
    }
    assert!(alice_room.apply_incoming_commit(&commit_frame, now_utc).is_err());
    assert_eq!(alice_room.epoch(), 1);
}
