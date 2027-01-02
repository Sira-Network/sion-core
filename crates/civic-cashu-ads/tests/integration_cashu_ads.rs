use civic_cashu_ads::nut10_p2pk::secret_to_compressed_sec1_hex;
use civic_cashu_ads::prelude::*;
use civic_storage_duress::vault::PrimarySecretsBundle;
use civic_types::prelude::*;

fn wallet_bundle(seed_byte: u8) -> PrimarySecretsBundle {
    PrimarySecretsBundle {
        frostr_share_1: [0x11; 32],
        marmot_mls_seed: [0x22; 32],
        cashu_wallet_seed: [seed_byte; 32],
        zk_residency_trapdoor: [0x33; 32],
    }
}

#[test]
fn test_nut10_nut11_p2pk_sig_inputs_sig_all_and_key_only_tag_rejection() {
    let user_sk = [0x42_u8; 32];
    let user_sec1 = secret_to_compressed_sec1_hex(&user_sk).expect("sec1");

    // 1. Reject malformed NUT-11 key-only tag `["pubkeys"]` (per 2026 Cashu NUT-10/11 rule)
    let bad_secret = r#"["P2PK",{"nonce":"abcd","data":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","tags":[["pubkeys"]]}]"#;
    assert!(Nut10SecretData::from_unescaped_secret_string(bad_secret).is_err());

    // 2. Valid SIG_INPUTS P2PK sign & verify
    let secret_data = Nut10SecretData::new_p2pk(
        "nonce-001".to_string(),
        user_sec1.clone(),
        Nut11SigFlag::SigInputs,
        None,
        None,
    )
    .expect("build NUT-10 secret");
    let mut proof = CashuProof {
        id: "00ad268c4d1f5826".to_string(),
        amount: 64,
        secret: secret_data.to_unescaped_secret_string().expect("secret json"),
        c_point_sec1_hex: user_sec1.clone(),
        witness: None,
    };
    sign_nut11_p2pk_proof(&mut proof, &user_sk).expect("sign NUT-11 P2PK");
    verify_nut11_p2pk_proof(&proof, 1_766_041_200).expect("verify NUT-11 P2PK");

    // 3. Valid SIG_ALL multi-input swap signature & verification
    let sa1 = Nut10SecretData::new_p2pk(
        "nonce-sa-1".to_string(),
        user_sec1.clone(),
        Nut11SigFlag::SigAll,
        None,
        None,
    )
    .expect("sa1");
    let sa2 = Nut10SecretData::new_p2pk(
        "nonce-sa-2".to_string(),
        user_sec1.clone(),
        Nut11SigFlag::SigAll,
        None,
        None,
    )
    .expect("sa2");
    let mut swap_inputs = vec![
        CashuProof {
            id: "00ad268c4d1f5826".to_string(),
            amount: 16,
            secret: sa1.to_unescaped_secret_string().expect("s1"),
            c_point_sec1_hex: user_sec1.clone(),
            witness: None,
        },
        CashuProof {
            id: "00ad268c4d1f5826".to_string(),
            amount: 32,
            secret: sa2.to_unescaped_secret_string().expect("s2"),
            c_point_sec1_hex: user_sec1.clone(),
            witness: None,
        },
    ];
    let outputs = vec![(48_u64, user_sec1)];
    sign_nut11_sig_all_swap(&mut swap_inputs, &outputs, &user_sk).expect("sign SIG_ALL");
    verify_nut11_sig_all_swap(&swap_inputs, &outputs).expect("verify SIG_ALL");
}

#[test]
fn test_nip60_wallet_rollover_3way_ad_escrow_nip61_redemption_and_merchant_refund() {
    let mint_url = "https://mint.civic.example".to_string();
    let mut viewer_wallet =
        Nip60WalletState::from_duress_bundle(&wallet_bundle(0x71), vec![mint_url.clone()])
            .expect("viewer wallet");
    let mut swarm_wallet =
        Nip60WalletState::from_duress_bundle(&wallet_bundle(0x82), vec![mint_url.clone()])
            .expect("swarm phone wallet");
    let mut ward_treasury_wallet =
        Nip60WalletState::from_duress_bundle(&wallet_bundle(0x93), vec![mint_url.clone()])
            .expect("ward treasury wallet");

    let merchant_refund_sk = [0x55_u8; 32];
    let merchant_refund_sec1 =
        secret_to_compressed_sec1_hex(&merchant_refund_sk).expect("merchant sec1");

    let goal_id = "aa".repeat(32);
    let mut street_bounty_goal = WardZapGoalPool::new(
        goal_id.clone(),
        "issue-w148-pothole-01".to_string(),
        "IN-KA-BLR-W148".to_string(),
        "Cold-mix asphalt patch outside Indiranagar Metro".to_string(),
        20,
        CurrencyUnit::Sat,
        vec!["wss://relay.civic.example".to_string()],
    );

    let now_utc = 1_766_041_200_i64;
    let campaign = CivicAdCampaign {
        campaign_id: "ad-blr-filtercoffee-01".to_string(),
        advertiser_name: "Indiranagar Filter Coffee House".to_string(),
        headline: "Morning South Indian Breakfast".to_string(),
        body_copy: "20% of ad value repairs Ward 148 potholes.".to_string(),
        call_to_action_url: "https://coffee.example".to_string(),
        creative_blossom_sha256_hex: None,
        target_geohash_prefixes: vec!["tdr1v".to_string()],
        target_topic_tags: vec!["coffee".to_string(), "civic".to_string()],
        min_viewer_wot_score: 40,
        payout_per_verified_view: 100, // 40 viewer / 40 swarm / 20 ward street bounty
        currency_unit: CurrencyUnit::Sat,
        cashu_mint_url: mint_url.clone(),
        split: AdPayoutSplit::default_civic_split(),
        ward_zap_goal_id_hex: Some(goal_id),
        expires_at_utc: now_utc + 3_600,
    };

    // Fund escrow with 150 sats (100 sat impression + 50 sat leftover for post-expiry refund test)
    let mut escrow = AdEscrowPool::new(
        campaign,
        150,
        merchant_refund_sec1,
        ward_treasury_wallet.nutzap_p2pk_pubkey_hex().to_string(),
        "cc".repeat(32),
    )
    .expect("create ad escrow");

    // Merchant cannot refund BEFORE campaign expires!
    assert!(matches!(
        escrow.claim_expired_merchant_refund("00ad268c", &merchant_refund_sk, now_utc + 100),
        Err(CashuAdsError::RefundTimelockActive { .. })
    ));

    // WoT-verified citizen views ad -> 3 NIP-61 P2PK Nutzaps issued
    let bundle = escrow
        .issue_3way_impression_nutzaps(
            "00ad268c",
            &"11".repeat(32),
            viewer_wallet.nutzap_p2pk_pubkey_hex(),
            "tdr1v9q",
            &["coffee".to_string()],
            75,
            &"22".repeat(32),
            swarm_wallet.nutzap_p2pk_pubkey_hex(),
            now_utc,
        )
        .expect("issue 3-way impression Nutzaps");

    // Redeem NIP-61 Nutzaps into all three non-custodial NIP-60 wallets!
    let (_, viewer_tok_ev, _) = viewer_wallet
        .redeem_incoming_nutzap(&bundle.viewer_nutzap, "tok-v-1".to_string(), now_utc)
        .expect("viewer redeems 40 sats");
    let _ = swarm_wallet
        .redeem_incoming_nutzap(&bundle.swarm_node_nutzap, "tok-s-1".to_string(), now_utc)
        .expect("swarm phone redeems 40 sats");
    let _ = ward_treasury_wallet
        .redeem_incoming_nutzap(&bundle.ward_bounty_nutzap, "tok-b-1".to_string(), now_utc)
        .expect("ward treasury redeems 20 sats");

    assert_eq!(viewer_wallet.balance(&mint_url, CurrencyUnit::Sat), 40);
    assert_eq!(swarm_wallet.balance(&mint_url, CurrencyUnit::Sat), 40);
    assert_eq!(
        ward_treasury_wallet.balance(&mint_url, CurrencyUnit::Sat),
        20
    );

    // Credit NIP-75 street-repair Zap Goal -> hits 20 sat target!
    let reached = street_bounty_goal
        .apply_bounty_nutzap(&bundle.ward_bounty_nutzap)
        .expect("credit NIP-75 goal");
    assert!(reached);

    // Test NIP-60 encrypted relay backup import & spend rollover on viewer wallet
    let mut restored_viewer =
        Nip60WalletState::from_duress_bundle(&wallet_bundle(0x71), vec![mint_url.clone()])
            .expect("restored viewer");
    let imported = restored_viewer
        .import_encrypted_token_event(&viewer_tok_ev)
        .expect("decrypt kind:7375 backup");
    assert_eq!(imported, 40);

    let (spent, rollover_opt, hist) = restored_viewer
        .spend_with_rollover(&mint_url, CurrencyUnit::Sat, 40, "tok-v-2".to_string())
        .expect("spend 40 sats");
    assert_eq!(spent[0].amount, 40);
    assert!(rollover_opt.is_none());
    assert_eq!(hist.kind, NIP60_HISTORY_KIND);
    assert_eq!(restored_viewer.balance(&mint_url, CurrencyUnit::Sat), 0);

    // Advance clock past `expires_at_utc` -> merchant reclaims unspent 50 sats via NUT-11 refund key!
    let refund_proof = escrow
        .claim_expired_merchant_refund("00ad268c", &merchant_refund_sk, now_utc + 4_000)
        .expect("merchant reclaims expired 50-sat leftover");
    assert_eq!(refund_proof.amount, 50);
    assert_eq!(escrow.remaining_escrow_units(), 0);
}

#[test]
fn wave_b_nut11_distinct_nsigs_rollover_atomic_and_nutzap_replay() {
    let sk1 = [0x41_u8; 32];
    let sk2 = [0x42_u8; 32];
    let pk1 = secret_to_compressed_sec1_hex(&sk1).expect("pk1");
    let pk2 = secret_to_compressed_sec1_hex(&sk2).expect("pk2");
    let now = 1_767_240_000_i64;

    // 1. n_sigs=2 MUST reject duplicate signature from same pubkey
    let secret = Nut10SecretData::from_unescaped_secret_string(&format!(
        r#"["P2PK",{{"nonce":"ns2","data":"{pk1}","tags":[["pubkeys","{pk2}"],["n_sigs","2"]]}}]"#
    ))
    .expect("nut10 n_sigs=2");
    let mut proof = CashuProof {
        id: "00ad268c4d1f5826".to_string(),
        amount: 32,
        secret: secret.to_unescaped_secret_string().expect("ser"),
        c_point_sec1_hex: pk1.clone(),
        witness: None,
    };
    sign_nut11_p2pk_proof(&mut proof, &sk1).expect("sign1");
    let sig1 = serde_json::from_str::<serde_json::Value>(proof.witness.as_ref().unwrap())
        .unwrap()["signatures"][0]
        .as_str()
        .unwrap()
        .to_string();
    proof.witness = Some(serde_json::json!({ "signatures": [sig1, sig1] }).to_string());
    assert!(
        verify_nut11_p2pk_proof(&proof, now).is_err(),
        "duplicate signature from same key must NOT satisfy n_sigs=2"
    );

    // 2. Failed exact-split spend MUST preserve unspent buckets (no token loss)
    let mint = "https://mint.example".to_string();
    let mut w = Nip60WalletState::from_duress_bundle(&wallet_bundle(0x88), vec![mint.clone()]).expect("w");
    w.record_minted_proofs(
        "tok-keep".to_string(),
        mint.clone(),
        CurrencyUnit::Sat,
        vec![CashuProof {
            id: "00ad268c4d1f5826".to_string(),
            amount: 100,
            secret: "sec-keep-100".to_string(),
            c_point_sec1_hex: pk1.clone(),
            witness: None,
        }],
        vec![],
    )
    .expect("record minted");
    assert!(w.spend_with_rollover(&mint, CurrencyUnit::Sat, 40, "roll".to_string()).is_err());
    assert_eq!(w.balance(&mint, CurrencyUnit::Sat), 100, "bucket must remain intact after split error");

    // 3. Replaying same Nutzap secret MUST fail closed
    let nz_secret = Nut10SecretData::new_p2pk(
        "nz-replay-1".to_string(),
        w.nutzap_p2pk_pubkey_hex().to_string(),
        Nut11SigFlag::SigInputs,
        None,
        None,
    )
    .expect("nz secret");
    let nz_proof = CashuProof {
        id: "00ad268c4d1f5826".to_string(),
        amount: 10,
        secret: nz_secret.to_unescaped_secret_string().expect("ser"),
        c_point_sec1_hex: pk1,
        witness: None,
    };
    let ev = Nip61NutzapEvent {
        nutzap_event_id_hex: "cc".repeat(32),
        mint_url: mint.clone(),
        unit: CurrencyUnit::Sat,
        recipient_nostr_pubkey_hex: "aa".repeat(32),
        target_event_id_hex: None,
        comment: "hi".to_string(),
        proofs: vec![nz_proof],
    };
    w.redeem_incoming_nutzap(&ev, "nz-tok-1".to_string(), now).expect("first redeem");
    assert!(w.redeem_incoming_nutzap(&ev, "nz-tok-2".to_string(), now + 1).is_err(), "replay must reject");
}
