use civic_async_http::{
    serve_async_http_gated, AsyncHttpResponse, AsyncHttpServerConfig, ParsedRequest,
};
use std::collections::{BTreeMap, HashMap};
use std::env;
use std::io::Read;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use vmn_lora_gateway_daemon::ws_push::push_nostr_event_ws;
use vmn_lora_gateway_daemon::{
    compute_sms_webhook_signature, decode_kiss_uart_frame, encode_kiss_uart_frame,
    parse_lora_region, SimpleHttpResponse, VmnGatewayRuntime, MAX_HTTP_BODY_BYTES,
};
use zeroize::Zeroizing;

const MAX_RESIDENCY_FILE_BYTES: u64 = 8_192;

fn decode_lower_hex_arr<const N: usize>(s: &str, field: &str) -> Result<[u8; N], String> {
    if s.len() != N * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!("{field} must be exact lowercase {}-char hex", N * 2));
    }
    let raw = Zeroizing::new(hex::decode(s).map_err(|_| format!("{field} invalid hex"))?);
    raw.as_slice()
        .try_into()
        .map_err(|_| format!("{field} wrong length"))
}

fn load_vmn_residency_v3_file(
    gateway: &mut VmnGatewayRuntime,
    expected_ward_id: &str,
    path: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use civic_crypto_frostr::zk_unlinkable_v3::{ResidentCredentialV3, WardIssuerPublicKeyV3};
    use std::fs::{self, OpenOptions};

    let pre = fs::symlink_metadata(path)?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err("VMN_RESIDENCY_V3_FILE must be a regular non-symlink file".into());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NONBLOCK: i32 = 0o4000;
        #[cfg(target_arch = "aarch64")]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(not(target_arch = "aarch64"))]
        const O_NOFOLLOW: i32 = 0o400000;
        opts.custom_flags(O_NONBLOCK | O_NOFOLLOW);
    }
    let f = opts.open(path)?;
    // Re-verify metadata on the opened fd to prevent TOCTOU swaps.
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err("VMN_RESIDENCY_V3_FILE fd is not a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err("VMN_RESIDENCY_V3_FILE hard-link count must be 1".into());
        }
        if meta.mode() & 0o077 != 0 {
            return Err("VMN_RESIDENCY_V3_FILE must not be group/world accessible (expected 0600)".into());
        }
    }
    if meta.len() > MAX_RESIDENCY_FILE_BYTES {
        return Err("VMN_RESIDENCY_V3_FILE exceeds 8 KiB cap".into());
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    f.take(MAX_RESIDENCY_FILE_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_RESIDENCY_FILE_BYTES {
        return Err("VMN_RESIDENCY_V3_FILE grew beyond 8 KiB cap".into());
    }
    let v: serde_json::Value = serde_json::from_slice(&raw)?;
    let get_str = |k: &str| -> Result<&str, String> {
        v.get(k)
            .and_then(|x| x.as_str())
            .ok_or_else(|| format!("VMN_RESIDENCY_V3_FILE missing string field '{k}'"))
    };
    let file_ward_id = get_str("ward_id")?;
    if file_ward_id != expected_ward_id {
        return Err(format!(
            "VMN_RESIDENCY_V3_FILE ward_id '{file_ward_id}' does not match VMN_WARD_ID '{expected_ward_id}'"
        )
        .into());
    }
    let ward_root = decode_lower_hex_arr::<32>(get_str("ward_root_hex")?, "ward_root_hex")?;
    let x_tilde_96 = decode_lower_hex_arr::<96>(get_str("x_tilde_hex")?, "x_tilde_hex")?;
    let y_tilde_96 = decode_lower_hex_arr::<96>(get_str("y_tilde_hex")?, "y_tilde_hex")?;
    let secret_m_bytes =
        Zeroizing::new(decode_lower_hex_arr::<32>(get_str("secret_m_hex")?, "secret_m_hex")?);
    let sigma_1_48 = decode_lower_hex_arr::<48>(get_str("sigma_1_hex")?, "sigma_1_hex")?;
    let sigma_2_48 = decode_lower_hex_arr::<48>(get_str("sigma_2_hex")?, "sigma_2_hex")?;
    let issuer_pk = WardIssuerPublicKeyV3 {
        x_tilde_96,
        y_tilde_96,
    };
    if issuer_pk.ward_root_hash(file_ward_id) != ward_root {
        return Err("VMN_RESIDENCY_V3_FILE issuer key does not match ward_root_hex".into());
    }
    let cred = ResidentCredentialV3::from_parts(*secret_m_bytes, sigma_1_48, sigma_2_48)?;
    cred.verify_against_issuer(&issuer_pk)?;
    gateway.enroll_gateway_residency_v3(cred, issuer_pk, ward_root);
    Ok(())
}

const MAX_CONCURRENT_CONNS: usize = 128;
const MAX_LIMITER_ENTRIES: usize = 4_096;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_MAX_REQS: usize = 60;
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Default)]
struct PerIpRateLimiter {
    buckets: HashMap<IpAddr, (Instant, usize)>,
}

impl PerIpRateLimiter {
    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.buckets.len() >= MAX_LIMITER_ENTRIES {
            self.buckets
                .retain(|_, (t, _)| now.duration_since(*t) < RATE_LIMIT_WINDOW);
            if self.buckets.len() >= MAX_LIMITER_ENTRIES && !self.buckets.contains_key(&ip) {
                return false;
            }
        }
        let entry = self.buckets.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= RATE_LIMIT_WINDOW {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= RATE_LIMIT_MAX_REQS {
            return false;
        }
        entry.1 += 1;
        true
    }
}

fn to_async_resp(r: SimpleHttpResponse) -> AsyncHttpResponse {
    let mut extra_headers = Vec::new();
    if let Some(loc) = r.location_header {
        extra_headers.push(("Location", loc));
    }
    AsyncHttpResponse {
        status_code: r.status_code,
        content_type: r.content_type,
        extra_headers,
        body: r.body,
    }
}

fn self_check(gateway: &mut VmnGatewayRuntime) -> Result<(), Box<dyn std::error::Error>> {
    let now = 1_766_041_200_i64;
    assert_eq!(
        gateway
            .handle_http_request("GET", "/.well-known/captive-portal", &[], now)
            .status_code,
        200
    );
    assert_eq!(
        gateway
            .handle_http_request("GET", "/api/v1/status", &[], now)
            .status_code,
        200
    );

    let t_body = br#"{"statutory_rule_id":"INFRA_SEWAGE_001","geohash_7":"tdr1v9q","summary_utf8":"Drain overflow"}"#;
    assert_eq!(
        gateway
            .handle_http_request("POST", "/api/v1/lora-ticket", t_body, now)
            .status_code,
        201
    );
    let c_body = br#"{"issue_id":"issue-self-check","geohash_7":"tdr1v9q"}"#;
    assert_eq!(
        gateway
            .handle_http_request("POST", "/api/v1/cosign", c_body, now)
            .status_code,
        200
    );

    let sms_body = br#"{"sender_hash_salt":"s1","sms_text":"CIVIC2|IN-KA-BLR-W148|INFRA_SEWAGE_001|tdr1v9q|Blocked drain"}"#;
    gateway.set_sms_hmac_secret(None);
    assert_eq!(
        gateway
            .handle_http_request("POST", "/api/v1/sms-webhook", sms_body, now)
            .status_code,
        503
    );
    let secret = b"self-check-sms-hmac-secret-32byt".to_vec();
    gateway.set_sms_hmac_secret(Some(secret.clone()));
    assert_eq!(
        gateway
            .handle_http_request("POST", "/api/v1/sms-webhook", sms_body, now)
            .status_code,
        401
    );
    let valid_sig = compute_sms_webhook_signature(&secret, now, sms_body);
    let mut hdrs = BTreeMap::new();
    hdrs.insert("x-sion-sms-timestamp".to_string(), now.to_string());
    hdrs.insert("x-sion-sms-signature".to_string(), valid_sig);
    assert_eq!(
        gateway
            .handle_http_request_with_headers("POST", "/api/v1/sms-webhook", sms_body, &hdrs, now + 400)
            .status_code,
        401
    );
    assert_eq!(
        gateway
            .handle_http_request_with_headers("POST", "/api/v1/sms-webhook", sms_body, &hdrs, now)
            .status_code,
        201
    );
    assert_eq!(
        gateway
            .handle_http_request_with_headers("POST", "/api/v1/sms-webhook", sms_body, &hdrs, now)
            .status_code,
        401
    );

    let sample = b"SION-KISS-ROUNDTRIP-01";
    let encoded = encode_kiss_uart_frame(sample);
    assert_eq!(decode_kiss_uart_frame(&encoded)?, sample);

    println!("vmn-lora-gateway-daemon self-check OK");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ward_id = env::var("VMN_WARD_ID").unwrap_or_else(|_| "IN-KA-BLR-W148".to_string());
    let bind_addr = env::var("VMN_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8092".to_string());
    let portal_url =
        env::var("VMN_PORTAL_URL").unwrap_or_else(|_| "http://192.168.4.1".to_string());
    let region = parse_lora_region(&env::var("VMN_LORA_REGION").unwrap_or_else(|_| "IN865".to_string()))?;
    let uart_path = env::var("VMN_LORA_UART_PATH").ok().filter(|s| !s.trim().is_empty());
    let sms_secret = env::var("SMS_WEBHOOK_HMAC_SECRET")
        .ok()
        .map(|s| s.trim().as_bytes().to_vec())
        .filter(|s| !s.is_empty());
    let write_token = env::var("VMN_WRITE_TOKEN").ok().filter(|s| !s.trim().is_empty());
    let relay_url = env::var("VMN_RELAY_URL").ok().filter(|s| !s.trim().is_empty());

    let mut sk_bytes = [0_u8; 32];
    getrandom::fill(&mut sk_bytes).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let mut gateway = VmnGatewayRuntime::new(ward_id.clone(), portal_url, &sk_bytes)?;
    gateway.set_lora_region(region);
    gateway.set_uart_path(uart_path.clone());
    gateway.set_sms_hmac_secret(sms_secret);
    gateway.set_write_token(write_token);

    if let Some(v3_path) = env::var("VMN_RESIDENCY_V3_FILE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        load_vmn_residency_v3_file(&mut gateway, &ward_id, &v3_path)?;
        eprintln!("vmn-lora-gateway-daemon: enrolled blind-issued v3 residency credential");
    }

    if env::args().any(|a| a == "--self-check") {
        return self_check(&mut gateway);
    }

    let gw = Arc::new(Mutex::new(gateway));

    // Keep blocking relay backhaul loop on a dedicated OS thread.
    if let Some(ws_url) = relay_url {
        let gw_bh = Arc::clone(&gw);
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(5));
            let pending = match gw_bh.lock() {
                Ok(g) => g.pending_backhaul_events(),
                Err(_) => continue,
            };
            for ev in pending {
                let Ok(ev_json) = serde_json::to_string(&ev) else {
                    continue;
                };
                if push_nostr_event_ws(&ws_url, &ev_json, &ev.id).is_ok() {
                    if let Ok(mut g) = gw_bh.lock() {
                        g.mark_event_backhauled(&ev.id);
                    }
                }
            }
        });
    }

    if let Some(path) = uart_path {
        let is_safe = std::fs::symlink_metadata(&path)
            .map(|m| !m.file_type().is_symlink())
            .unwrap_or(false);
        if !is_safe {
            eprintln!("vmn-lora-gateway-daemon: VMN_LORA_UART_PATH missing or symlink refused ({path}); running HTTP-only");
        } else {
            eprintln!("vmn-lora-gateway-daemon: KISS/SLIP UART path validated ({path})");
        }
    }

    let limiter = Arc::new(Mutex::new(PerIpRateLimiter::default()));
    let listener = TcpListener::bind(&bind_addr).await?;
    eprintln!(
        "vmn-lora-gateway-daemon (async HTTP/1.1+HTTP/2, region={:?}) listening on http://{bind_addr}",
        region
    );

    let server_cfg = AsyncHttpServerConfig {
        max_concurrent_conns: MAX_CONCURRENT_CONNS,
        max_h1_buf_size: 8_192,
        header_timeout: REQUEST_DEADLINE,
        body_timeout: REQUEST_DEADLINE,
        ..Default::default()
    };
    let lim_gate = Arc::clone(&limiter);
    let gw_h = Arc::clone(&gw);
    serve_async_http_gated(
        listener,
        server_cfg,
        move |peer_ip, _method, _route, _headers, _now_utc| {
            let allowed = lim_gate
                .lock()
                .map(|mut l| l.allow(peer_ip, Instant::now()))
                .unwrap_or(false);
            if !allowed {
                Some(AsyncHttpResponse::err(429, "rate limit exceeded"))
            } else {
                None
            }
        },
        |_m, _p| MAX_HTTP_BODY_BYTES,
        move |req: ParsedRequest| {
            let btree_headers: BTreeMap<String, String> = req.headers.into_iter().collect();
            match gw_h.lock() {
                Ok(mut g) => to_async_resp(g.handle_http_request_with_headers(
                    &req.method,
                    &req.path,
                    &req.body,
                    &btree_headers,
                    req.now_utc,
                )),
                Err(_) => AsyncHttpResponse::err(500, "lock poisoned"),
            }
        },
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use civic_crypto_frostr::zk_unlinkable_v3::{BlindIssuanceStateV3, WardIssuerKeypairV3};
    use std::fs;

    fn mk_gw() -> VmnGatewayRuntime {
        VmnGatewayRuntime::new("IN-KA-BLR-W148".to_string(), "http://192.168.4.1".to_string(), &[0x11; 32])
            .expect("gw")
    }

    #[test]
    fn load_vmn_residency_v3_rejects_symlink_loose_mode_and_bad_pairing() {
        let mut rnd = [0_u8; 6];
        getrandom::fill(&mut rnd).expect("rnd");
        let dir = env::temp_dir().join(format!("sion-vmn-main-{}", hex::encode(rnd)));
        fs::create_dir_all(&dir).expect("mkdir");

        let ward = "IN-KA-BLR-W148";
        let issuer = WardIssuerKeypairV3::from_seed(b"vmn-load-issuer").expect("issuer");
        let root = issuer.ward_root_hash(ward);
        let params = issuer.blind_issuance_params().expect("params");
        let (st, req) = BlindIssuanceStateV3::begin(ward, b"vmn-load-seed", &params).expect("begin");
        let sig = issuer.issue_blind_credential(ward, &req).expect("issue");
        let cred = st.unblind_and_verify(&sig).expect("unblind");

        let good_json = serde_json::json!({
            "ward_id": ward,
            "ward_root_hex": hex::encode(root),
            "x_tilde_hex": hex::encode(issuer.public_key().x_tilde_96),
            "y_tilde_hex": hex::encode(issuer.public_key().y_tilde_96),
            "secret_m_hex": hex::encode(cred.export_secret_m_bytes()),
            "sigma_1_hex": hex::encode(cred.sigma_1_48),
            "sigma_2_hex": hex::encode(cred.sigma_2_48),
        });
        let good_path = dir.join("good.json");
        fs::write(&good_path, good_json.to_string()).expect("write good");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&good_path, fs::Permissions::from_mode(0o644)).expect("chmod 644");
            assert!(load_vmn_residency_v3_file(&mut mk_gw(), ward, good_path.to_str().expect("p")).is_err());

            fs::set_permissions(&good_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
            assert!(load_vmn_residency_v3_file(&mut mk_gw(), ward, good_path.to_str().expect("p")).is_ok());

            let sym_path = dir.join("sym.json");
            std::os::unix::fs::symlink(&good_path, &sym_path).expect("symlink");
            assert!(load_vmn_residency_v3_file(&mut mk_gw(), ward, sym_path.to_str().expect("p")).is_err());
        }

        let mut bad_s2 = cred.sigma_2_48;
        bad_s2[0] ^= 0x01;
        let mut bad_json = good_json;
        bad_json["sigma_2_hex"] = serde_json::json!(hex::encode(bad_s2));
        let bad_path = dir.join("bad.json");
        fs::write(&bad_path, bad_json.to_string()).expect("write bad");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bad_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }
        assert!(load_vmn_residency_v3_file(&mut mk_gw(), ward, bad_path.to_str().expect("p")).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
