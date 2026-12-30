use civic_iroh_node::{
    compute_dual_hash, is_public_relay_ip, GossipReplayFilter, IrohNodeConfig, IrohRelayPolicy,
    IrohRuntimeGuard, IrohSessionMode, SignedGossipEnvelope, SionIrohNode, MAX_GOSSIP_MSG_BYTES,
    MAX_GOSSIP_REPLAY_PER_SENDER, MAX_IROH_BLOB_BYTES,
};
use civic_router_transport::cgnat_traversal::RuntimeFlavourCap;
use iroh::SecretKey;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::time::timeout;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[test]
fn self_attacks_flavour_policy_relay_ssrf_and_gossip_bounds() {
    // 1. CivicPlay MUST refuse BackgroundDaemon (Grill-Me Q3 locked)
    assert!(IrohNodeConfig::loopback_default(
        RuntimeFlavourCap::CivicPlay,
        IrohSessionMode::BackgroundDaemon,
    )
    .is_err());
    assert!(IrohRuntimeGuard::validate(
        RuntimeFlavourCap::CivicPlay,
        IrohSessionMode::ForegroundInteractive,
    )
    .is_ok());
    assert!(IrohRuntimeGuard::validate(
        RuntimeFlavourCap::CivicPlay,
        IrohSessionMode::ChargingIdleWindow,
    )
    .is_ok());
    assert!(IrohRuntimeGuard::validate(
        RuntimeFlavourCap::CivicFullOpen,
        IrohSessionMode::BackgroundDaemon,
    )
    .is_ok());
    assert!(IrohRuntimeGuard::validate(
        RuntimeFlavourCap::CivicFloss,
        IrohSessionMode::BackgroundDaemon,
    )
    .is_ok());

    // 2. PwaBrowserWasm MUST refuse all raw UDP sessions
    assert!(IrohNodeConfig::loopback_default(
        RuntimeFlavourCap::PwaBrowserWasm,
        IrohSessionMode::ForegroundInteractive,
    )
    .is_err());

    // 3. SSRF & cleartext relay URLs + post-DNS non-public IPs rejected
    assert!(IrohRelayPolicy::custom_https("http://169.254.169.254/latest").is_err());
    assert!(IrohRelayPolicy::custom_https("https://127.0.0.1:8443").is_err());
    assert!(IrohRelayPolicy::custom_https("http://relay.example.org").is_err());
    assert!(IrohRelayPolicy::custom_https("https://relay.sira.example").is_ok());

    for bad_ip in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "198.18.0.1",
        "0.0.0.0",
        "240.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "64:ff9b::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "2001:db8::1",
    ] {
        let ip: IpAddr = bad_ip.parse().expect("ip");
        assert!(!is_public_relay_ip(ip), "non-public IP should be blocked: {bad_ip}");
    }
    assert!(is_public_relay_ip("1.1.1.1".parse().expect("ip")));
    assert!(is_public_relay_ip("2606:4700:4700::1111".parse().expect("ip")));

    // Arbitrary unpinned DNS-rebinding domain rejected at config construction
    assert!(IrohNodeConfig::new_guarded(
        RuntimeFlavourCap::CivicFullOpen,
        IrohSessionMode::ForegroundInteractive,
        IrohRelayPolicy::custom_https("https://127.0.0.1.nip.io").expect("syntax ok"),
        "127.0.0.1:0".parse().expect("addr"),
        1024 * 1024,
    )
    .is_err());
    // Pinned operator relay host accepted at config construction
    assert!(IrohNodeConfig::new_guarded(
        RuntimeFlavourCap::CivicFullOpen,
        IrohSessionMode::ForegroundInteractive,
        IrohRelayPolicy::custom_https("https://relay.sira.example").expect("syntax ok"),
        "127.0.0.1:0".parse().expect("addr"),
        1024 * 1024,
    )
    .is_ok());

    // 4. Oversized max_blob_bytes rejected
    assert!(IrohNodeConfig::new_guarded(
        RuntimeFlavourCap::CivicFullOpen,
        IrohSessionMode::ForegroundInteractive,
        IrohRelayPolicy::Disabled,
        "127.0.0.1:0".parse().expect("addr"),
        MAX_IROH_BLOB_BYTES + 1,
    )
    .is_err());

    // 5. Oversized, tampered, i64::MIN overflow, cross-topic, and per-sender-flood gossip rejected
    let sk = SecretKey::from_bytes(&[0x42_u8; 32]);
    let topic_a = [0xaa_u8; 32];
    let topic_b = [0xbb_u8; 32];
    let now = now_unix();
    let huge = "x".repeat(MAX_GOSSIP_MSG_BYTES);
    assert!(SignedGossipEnvelope::sign_new(&sk, &topic_a, huge, now).is_err());

    let valid =
        SignedGossipEnvelope::sign_new(&sk, &topic_a, "ward-148-alert".to_string(), now).expect("sign");
    let verified = SignedGossipEnvelope::verify_bytes(&valid, &topic_a, now).expect("verify");
    // Cross-topic replay rejected
    assert!(SignedGossipEnvelope::verify_bytes(&valid, &topic_b, now).is_err());

    // i64::MIN timestamp overflow MUST fail cleanly without panic or skew bypass
    let mut overflow_env = verified.clone();
    overflow_env.created_at_utc = now.wrapping_sub(i64::MIN);
    let overflow_raw = serde_json::to_vec(&overflow_env).expect("ser overflow");
    assert!(SignedGossipEnvelope::verify_bytes(&overflow_raw, &topic_a, now).is_err());

    // Replay filter accepts first sight, rejects exact replay, caps per-sender quota
    let mut rf = GossipReplayFilter::default();
    assert!(rf.check_and_insert(&verified, now).is_ok());
    assert!(rf.check_and_insert(&verified, now).is_err());
    for i in 1..MAX_GOSSIP_REPLAY_PER_SENDER {
        let mut e = verified.clone();
        e.payload_utf8 = format!("msg-{i}");
        assert!(rf.check_and_insert(&e, now).is_ok());
    }
    let mut over_quota = verified.clone();
    over_quota.payload_utf8 = "msg-over-quota".to_string();
    assert!(rf.check_and_insert(&over_quota, now).is_err());

    // Malformed sender hex rejected in replay filter
    let mut bad_sender = verified.clone();
    bad_sender.sender_id_hex = "not-hex".to_string();
    assert!(rf.check_and_insert(&bad_sender, now).is_err());

    // Stale (>300s skew) rejected
    assert!(SignedGossipEnvelope::verify_bytes(&valid, &topic_a, now + 400).is_err());
    // Tampered signature/payload rejected
    let mut tampered = valid.clone();
    if let Some(pos) = tampered.windows(5).position(|w| w == b"alert") {
        tampered[pos] = b'x';
    }
    assert!(SignedGossipEnvelope::verify_bytes(&tampered, &topic_a, now).is_err());
}

#[tokio::test]
async fn live_two_node_iroh_quic_blobs_gossip_and_benchmarks() {
    // Benchmark: 4 MiB BLAKE3 vs SHA-256
    let bench_buf: Vec<u8> =
        (0_usize..(4 * 1024 * 1024)).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
    let t_sha = Instant::now();
    let _sha = Sha256::digest(&bench_buf);
    let sha_ms = t_sha.elapsed().as_secs_f64() * 1000.0;
    let t_b3 = Instant::now();
    let _b3 = blake3::hash(&bench_buf);
    let b3_ms = t_b3.elapsed().as_secs_f64() * 1000.0;
    let speedup = sha_ms / b3_ms.max(0.001);
    println!("BENCH_IROH_BLAKE3_VS_SHA256: blake3={b3_ms:.2}ms sha256={sha_ms:.2}ms speedup={speedup:.2}x");

    let cfg_a = IrohNodeConfig::loopback_default(
        RuntimeFlavourCap::CivicFullOpen,
        IrohSessionMode::BackgroundDaemon,
    )
    .expect("cfg_a");
    let cfg_b = IrohNodeConfig::loopback_default(
        RuntimeFlavourCap::CivicPlay,
        IrohSessionMode::ForegroundInteractive,
    )
    .expect("cfg_b");

    let node_a = SionIrohNode::start(cfg_a).await.expect("start node_a");
    let node_b = SionIrohNode::start(cfg_b).await.expect("start node_b");
    assert_ne!(node_a.endpoint_id(), node_b.endpoint_id());

    // 1. Add 1 MiB civic media payload on Node A & verify dual-hash transfer to Node B over QUIC
    let payload: Vec<u8> = (0..(1024 * 1024)).map(|i| ((i * 17 + 5) & 0xff) as u8).collect();
    let expected = compute_dual_hash(&payload);
    let stored = node_a.add_verified_blob(payload.clone()).await.expect("add_blob");
    assert_eq!(stored, expected);

    let t_xfer = Instant::now();
    // Concurrent duplicate fetch of same uncached hash MUST NOT leak or double-count store bytes
    let (r1, r2) = tokio::join!(
        node_b.fetch_verified_blob(
            node_a.endpoint_addr(),
            &stored.blake3_hex,
            Some(&stored.sha256_hex),
            2 * 1024 * 1024,
        ),
        node_b.fetch_verified_blob(
            node_a.endpoint_addr(),
            &stored.blake3_hex,
            Some(&stored.sha256_hex),
            2 * 1024 * 1024,
        ),
    );
    let fetched = r1.expect("fetch_blob_1");
    let _fetched2 = r2.expect("fetch_blob_2");
    let xfer_ms = t_xfer.elapsed().as_secs_f64() * 1000.0;
    let mbps = (payload.len() as f64 / (1024.0 * 1024.0)) / (xfer_ms / 1000.0).max(0.0001);
    assert_eq!(fetched.as_ref(), payload.as_slice());
    assert_eq!(node_b.tracked_store_bytes(), payload.len());

    // 2. Tampered SHA-256 dual-hash cross-check MUST fail closed
    assert!(node_b
        .fetch_verified_blob(
            node_a.endpoint_addr(),
            &stored.blake3_hex,
            Some(&"00".repeat(32)),
            2 * 1024 * 1024,
        )
        .await
        .is_err());

    // 3. Cap enforcement: max_bytes < blob size MUST fail closed pre-download
    assert!(node_b
        .fetch_verified_blob(node_a.endpoint_addr(), &stored.blake3_hex, None, 1024)
        .await
        .is_err());

    // 4. Live signed topic-bound iroh-gossip message propagation Node A -> Node B
    let topic = [0x98_u8; 32];
    let (tx_a, _rx_a) = node_a
        .subscribe_topic(topic, vec![node_b.endpoint_addr()])
        .await
        .expect("sub_a");
    let (_tx_b, mut rx_b) = node_b
        .subscribe_topic(topic, vec![node_a.endpoint_addr()])
        .await
        .expect("sub_b");

    tokio::time::sleep(Duration::from_millis(250)).await;
    let t_gossip = Instant::now();
    node_a
        .broadcast_signed(&tx_a, &topic, "civic:ward-148:water-alert".to_string())
        .await
        .expect("broadcast");
    let received = timeout(
        Duration::from_secs(10),
        node_b.recv_next_verified_dedup(&mut rx_b, &topic),
    )
    .await
    .expect("gossip timeout")
    .expect("gossip recv");
    let gossip_ms = t_gossip.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(received.sender_id_hex, node_a.endpoint_id_hex());
    assert_eq!(received.payload_utf8, "civic:ward-148:water-alert");

    println!(
        "BENCH_IROH_P2P_1MIB_TRANSFER: quic_1mib={xfer_ms:.2}ms throughput={mbps:.2}MiB/s gossip={gossip_ms:.2}ms"
    );

    node_b.shutdown().await.expect("shutdown_b");
    node_a.shutdown().await.expect("shutdown_a");
}
