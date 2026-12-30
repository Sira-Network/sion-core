use civic_ffi_core::nostr_event::verify_nip01_event;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use vmn_lora_gateway_daemon::{
    compute_sms_webhook_signature, decode_kiss_uart_frame, encode_kiss_uart_frame,
    parse_structured_sms_payload, VmnGatewayRuntime,
};

#[test]
fn test_rfc8908_captive_probes_sms_bridge_kiss_uart_crc16_and_nip77_spool() {
    let mut gw = VmnGatewayRuntime::new(
        "IN-KA-BLR-W148".to_string(),
        "http://192.168.4.1".to_string(),
        &[0x47; 32],
    )
    .expect("init VMN gateway");
    let now_utc = 1_766_041_200_i64;

    // 1. RFC 8908 Captive Portal JSON API + Android/JioBharat /generate_204 302 redirect
    let cap = gw.handle_http_request("GET", "/.well-known/captive-portal", &[], now_utc);
    assert_eq!(cap.status_code, 200);
    assert_eq!(cap.content_type, "application/captive+json");
    let cap_json: Value = serde_json::from_slice(&cap.body).expect("RFC 8908 JSON");
    assert_eq!(cap_json["captive"], true);

    let probe = gw.handle_http_request("GET", "/generate_204", &[], now_utc);
    assert_eq!(probe.status_code, 302);
    assert_eq!(
        probe.location_header.as_deref(),
        Some("http://192.168.4.1/index.html")
    );

    // 2. Feature-phone submits captive LoRa ticket -> queued in WPC IN865 10% gateway scheduler!
    let ticket_body = json!({
        "statutory_rule_id": "INFRA_SEWAGE_001",
        "geohash_7": "tdr1v9q",
        "summary_utf8": "Panchayat handpump sewage leak"
    })
    .to_string();
    let t_resp = gw.handle_http_request(
        "POST",
        "/api/v1/lora-ticket",
        ticket_body.as_bytes(),
        now_utc,
    );
    assert_eq!(t_resp.status_code, 201);
    assert_eq!(gw.spooled_event_count(), 1);
    assert_eq!(gw.queued_lora_count(), 1);

    // 3. Pop authorized IN865 LoRa frame -> KISS/SLIP UART encode + CRC-16 verify + remote VMN decode!
    let (tx_pkt, kiss_wire) = gw
        .pop_next_kiss_lora_tx(1_000_000)
        .expect("duty cycle ok")
        .expect("queued frame");
    assert!(tx_pkt.raw_frame_bytes.len() <= 250);
    let unwrapped = decode_kiss_uart_frame(&kiss_wire).expect("valid KISS + CRC-16");
    assert_eq!(unwrapped, tx_pkt.raw_frame_bytes);

    // Corrupt 1 byte inside KISS frame -> CRC-16-CCITT rejects!
    let mut bad_kiss = encode_kiss_uart_frame(&[0xC0, 0xDB, 0x11, 0x22]);
    bad_kiss[3] ^= 0xFF;
    assert!(decode_kiss_uart_frame(&bad_kiss).is_err());

    // Neighboring VMN ingests the over-the-air KISS frame into a verified NIP-01 `kind: 30880` event!
    let mut peer_vmn = VmnGatewayRuntime::new(
        "IN-KA-BLR-W149".to_string(),
        "http://192.168.4.1".to_string(),
        &[0x58; 32],
    )
    .expect("peer VMN");
    let relayed_nostr_ev = peer_vmn
        .ingest_inbound_kiss_lora_frame(&kiss_wire)
        .expect("decode LoRa frame to Nostr 30880");
    verify_nip01_event(&relayed_nostr_ev).expect("valid NIP-01 signature");

    // 4. Structured offline SMS/RCS bridge (`CIVIC2|...`)
    let sms_str = "CIVIC2|IN-KA-BLR-W148|INFRA_POTHOLE_002|tdr1v9w|Open culvert crater";
    let parsed_sms = parse_structured_sms_payload(sms_str).expect("parse SMS");
    assert_eq!(parsed_sms.statutory_rule_id, "INFRA_POTHOLE_002");

    let sms_body = json!({
        "sender_hash_salt": "salt01",
        "sms_text": sms_str
    })
    .to_string();
    // Unconfigured secret fails closed with 503
    let uncfg_resp = gw.handle_http_request(
        "POST",
        "/api/v1/sms-webhook",
        sms_body.as_bytes(),
        now_utc + 30,
    );
    assert_eq!(uncfg_resp.status_code, 503);

    // Configured secret rejects unsigned (401), accepts valid HMAC (201), rejects replay (401)
    let sms_secret = b"test-sms-webhook-hmac-secret".to_vec();
    gw.set_sms_hmac_secret(Some(sms_secret.clone()));
    assert_eq!(
        gw.handle_http_request(
            "POST",
            "/api/v1/sms-webhook",
            sms_body.as_bytes(),
            now_utc + 30,
        )
        .status_code,
        401
    );
    let ts = now_utc + 30;
    let sig = compute_sms_webhook_signature(&sms_secret, ts, sms_body.as_bytes());
    let mut hdrs = BTreeMap::new();
    hdrs.insert("x-sion-sms-timestamp".to_string(), ts.to_string());
    hdrs.insert("x-sion-sms-signature".to_string(), sig);
    let sms_resp = gw.handle_http_request_with_headers(
        "POST",
        "/api/v1/sms-webhook",
        sms_body.as_bytes(),
        &hdrs,
        ts,
    );
    assert_eq!(sms_resp.status_code, 201);
    assert_eq!(gw.spooled_event_count(), 2);
    assert_eq!(
        gw.handle_http_request_with_headers(
            "POST",
            "/api/v1/sms-webhook",
            sms_body.as_bytes(),
            &hdrs,
            ts,
        )
        .status_code,
        401
    );

    // 5. Opportunistic 4G backhaul NIP-77 Negentropy reconciliation init
    let neg_open = gw.build_backhaul_negentropy_open();
    assert_eq!(neg_open.len(), 1);
}
