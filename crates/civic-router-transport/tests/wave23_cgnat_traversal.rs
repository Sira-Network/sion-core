use civic_router_transport::prelude::*;
use std::net::{IpAddr, Ipv6Addr};

fn prof(
    candidates: Vec<&str>,
    nat: NatBehavior,
    flavour: RuntimeFlavourCap,
    stun_ok: bool,
    relays: Vec<&str>,
) -> NodeReachabilityProfile {
    NodeReachabilityProfile {
        candidates: candidates
            .into_iter()
            .map(|s| s.parse::<IpAddr>().expect("ip"))
            .collect(),
        nat_behavior: nat,
        flavour,
        stun_rendezvous_ok: stun_ok,
        derp_relay_urls: relays.into_iter().map(str::to_string).collect(),
    }
}

#[test]
fn vi_india_dual_stack_lte_selects_tier1_native_ipv6() {
    let local = prof(
        vec!["10.1.42.9", "2402:8100:24d:1234::10"],
        NatBehavior::SymmetricCgnat,
        RuntimeFlavourCap::CivicFullOpen,
        true,
        vec!["https://derp.sira.example/relay"],
    );
    let peer = prof(
        vec!["10.1.88.21", "2402:8100:24d:5678::20"],
        NatBehavior::SymmetricCgnat,
        RuntimeFlavourCap::CivicFloss,
        true,
        vec!["turns://turn.sira.example:5349"],
    );
    let plan = plan_cgnat_traversal(&local, &peer).expect("tier1 plan");
    assert_eq!(plan.selected_tier, CgnatTraversalTier::Tier1NativeIpv6Direct);
    assert_eq!(
        plan.selected_ipv6,
        Some("2402:8100:24d:5678::20".parse::<Ipv6Addr>().unwrap())
    );
    assert!(plan.e2e_encrypted);
    assert!(plan.background_relay_allowed);
}

#[test]
fn rejects_non_global_ipv6_addresses() {
    for bad in [
        "::",
        "::1",
        "fe80::1",
        "fd00::1",
        "fc00::1234",
        "ff02::1",
        "::ffff:10.1.2.3",
        "64:ff9b::10.1.2.3",
        "2001:db8::1",
        "2001:2::1",
        "3fff::1",
        "2001::1234",
        "2002:c000:0204::1",
    ] {
        let addr = bad.parse::<Ipv6Addr>().expect("parse v6");
        assert!(!is_globally_routable_ipv6(addr), "{bad} must not be treated as global IPv6");
    }
    assert!(is_globally_routable_ipv6("2402:8100:24d:1234::1".parse().unwrap()));
}

#[test]
fn ipv4_cone_nat_uses_tier2_and_symmetric_cgnat_uses_tier3() {
    let a = prof(
        vec!["10.1.1.1"],
        NatBehavior::PortRestrictedCone,
        RuntimeFlavourCap::CivicPlay,
        true,
        vec!["https://derp.sira.example/relay"],
    );
    let b = prof(
        vec!["10.1.1.2"],
        NatBehavior::RestrictedCone,
        RuntimeFlavourCap::CivicFullOpen,
        true,
        vec![],
    );
    let t2 = plan_cgnat_traversal(&a, &b).expect("tier2");
    assert_eq!(t2.selected_tier, CgnatTraversalTier::Tier2QuicIrohUdpHolePunch);
    assert_eq!(t2.quic_alpn, Some(SION_QUIC_P2P_ALPN));
    assert!(t2.max_punch_attempts <= MAX_UDP_PUNCH_ATTEMPTS);
    assert!(!t2.background_relay_allowed, "civicPlay must not enable background relay");

    let sym = prof(
        vec!["10.1.1.3"],
        NatBehavior::SymmetricCgnat,
        RuntimeFlavourCap::CivicFullOpen,
        true,
        vec!["turns://turn.sira.example:5349"],
    );
    let t3 = plan_cgnat_traversal(&sym, &b).expect("tier3");
    assert_eq!(t3.selected_tier, CgnatTraversalTier::Tier3EncryptedDerpTurnRelay);
    assert!(t3.e2e_encrypted);
    assert!(t3.background_relay_allowed);
}

#[test]
fn pwa_wasm_forces_tier3_and_rejects_plaintext_or_ssrf_relay_urls() {
    let pwa = prof(
        vec!["2402:8100:24d:1234::10"],
        NatBehavior::PublicDirect,
        RuntimeFlavourCap::PwaBrowserWasm,
        true,
        vec!["https://derp.sira.example/relay"],
    );
    let peer = prof(
        vec!["2402:8100:24d:5678::20"],
        NatBehavior::PublicDirect,
        RuntimeFlavourCap::CivicFullOpen,
        true,
        vec![],
    );
    let plan = plan_cgnat_traversal(&pwa, &peer).expect("pwa tier3");
    assert_eq!(plan.selected_tier, CgnatTraversalTier::Tier3EncryptedDerpTurnRelay);
    assert!(!plan.background_relay_allowed);

    for bad_url in [
        "http://derp.sira.example/relay",
        "turn://turn.sira.example:3478",
        "https://127.0.0.1/relay",
        "https://localhost/relay",
        "https://user:pass@derp.sira.example/relay",
        "https://derp.sira.example/relay#frag",
        "https://10.0.0.5/relay",
        "https://127.0\u{3002}0.1/relay",
        "https://derp.sira.example%40evil.example/relay",
        "https://derp.sira.example:/relay",
        "https://derp.sira.example:99999/relay",
        "https://derp.sira.example:abc/relay",
        "https://derp.sira.example:6379/relay",
        "https://derp..sira.example/relay",
        "turns://turn.sira.example:5349/extra",
        "HTTPS://derp.sira.example/relay",
    ] {
        assert!(validate_encrypted_relay_url(bad_url).is_err(), "{bad_url} must fail closed");
    }
}
