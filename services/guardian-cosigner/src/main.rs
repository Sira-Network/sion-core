use civic_async_http::{
    serve_async_http_gated, AsyncHttpResponse, AsyncHttpServerConfig, ParsedRequest,
};
use civic_crypto_frostr::prelude::{
    aggregate_bip340_signature, deal_hierarchical_frostr_keys, frost_round1_commit,
    frost_round2_sign, verify_bip340_raw, KeySharePackage, NonceCommitment, PartialSignatureShare,
    SigningPackage,
};
use guardian_cosigner::{
    enroll_pop_digest, hmac_sha1, ice_config_pop_digest, GuardianCosignerService, HttpResponse,
    TurnConfig, MAX_HTTP_BODY_BYTES,
};
use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{FieldBytes, ProjectivePoint, Scalar};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

const MAX_CONCURRENT_CONNS: usize = 128;
const MAX_LIMITER_ENTRIES: usize = 4096;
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

fn to_async_resp(r: HttpResponse) -> AsyncHttpResponse {
    AsyncHttpResponse {
        status_code: r.status_code,
        content_type: "application/json",
        extra_headers: r.extra_headers,
        body: r.body,
    }
}

fn load_trusted_proxy_ips() -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    if let Ok(raw) = env::var("GUARDIAN_TRUSTED_PROXY_IPS") {
        for part in raw.split(',') {
            if let Ok(allowed) = part.trim().parse::<IpAddr>() {
                set.insert(allowed);
            }
        }
    }
    set
}

fn is_trusted_proxy_ip(ip: IpAddr, trusted: &HashSet<IpAddr>) -> bool {
    ip.is_loopback() || trusted.contains(&ip)
}

fn self_check() -> Result<(), Box<dyn std::error::Error>> {
    let mut svc = GuardianCosignerService::new_in_memory()?;
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let deal = deal_hierarchical_frostr_keys(&mut rng)?;
    let npub = hex::encode(deal.public_package.group_xonly_pubkey);
    let token = "self-check-token-0123456789";
    let tok_hash = hex::encode(Sha256::digest(token.as_bytes()));

    let pop_msg = enroll_pop_digest(&npub, &tok_hash);
    let (n1, c1) = frost_round1_commit(&mut rng, &deal.device_share)?;
    let (n2, c2) = frost_round1_commit(&mut rng, &deal.cloud_share)?;
    let mut pop_comms = BTreeMap::new();
    pop_comms.insert(c1.participant, c1);
    pop_comms.insert(c2.participant, c2);
    let pop_pkg = SigningPackage {
        group_xonly_pubkey: deal.public_package.group_xonly_pubkey,
        message: pop_msg.to_vec(),
        commitments: pop_comms,
    };
    let p1 = frost_round2_sign(&deal.device_share, n1, &pop_pkg)?;
    let p2 = frost_round2_sign(&deal.cloud_share, n2, &pop_pkg)?;
    let pop_sig = aggregate_bip340_signature(&pop_pkg, &deal.public_package, &[p1, p2])?;

    let enroll = serde_json::to_vec(&serde_json::json!({
        "npub_hex": npub,
        "cloud_share": deal.cloud_share,
        "auth_token_sha256": tok_hash,
        "enroll_sig_hex": hex::encode(pop_sig),
    }))?;
    assert_eq!(svc.handle_http_request("POST", "/enroll", &enroll, 100).status_code, 200);

    let d1 = Scalar::from(7_u64);
    let d2 = Scalar::from(14_u64);
    let cur_dev = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(
        deal.device_share.secret_share_bytes,
    )))
    .ok_or("bad dev scalar")?;
    let cur_cloud = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(
        deal.cloud_share.secret_share_bytes,
    )))
    .ok_or("bad cloud scalar")?;
    let new_dev = cur_dev + d1;
    let new_cloud = cur_cloud + d2;
    let mut d2_bytes = [0_u8; 32];
    d2_bytes.copy_from_slice(d2.to_repr().as_slice());
    let mut new_dev_bytes = [0_u8; 32];
    new_dev_bytes.copy_from_slice(new_dev.to_repr().as_slice());
    let new_dev_sec1 = (ProjectivePoint::GENERATOR * new_dev).to_affine().to_sec1_point(true);
    let new_cloud_sec1 = (ProjectivePoint::GENERATOR * new_cloud).to_affine().to_sec1_point(true);

    let refresh_body = serde_json::to_vec(&serde_json::json!({
        "npub_hex": npub,
        "auth_token": token,
        "delta_scalar_hex": hex::encode(d2_bytes),
        "expected_new_verifying_share_sec1_hex": hex::encode(new_cloud_sec1.as_bytes()),
    }))?;
    assert_eq!(svc.handle_http_request("POST", "/refresh", &refresh_body, 101).status_code, 200);

    let r1_body = serde_json::to_vec(&serde_json::json!({ "npub_hex": npub, "auth_token": token }))?;
    let r1_resp = svc.handle_http_request("POST", "/round1", &r1_body, 102);
    assert_eq!(r1_resp.status_code, 200);
    let r1_json: serde_json::Value = serde_json::from_slice(&r1_resp.body)?;
    let sid = r1_json["session_id"].as_str().ok_or("missing sid")?.to_string();
    let c_cloud: NonceCommitment = serde_json::from_value(r1_json["commitment"].clone())?;

    let refreshed_dev = KeySharePackage {
        participant: deal.device_share.participant,
        secret_share_bytes: new_dev_bytes,
        group_xonly_pubkey: deal.device_share.group_xonly_pubkey,
    };
    let (nd, cd) = frost_round1_commit(&mut rng, &refreshed_dev)?;
    let mut comms = BTreeMap::new();
    comms.insert(cd.participant, cd);
    comms.insert(c_cloud.participant, c_cloud);
    let msg: [u8; 32] = Sha256::digest(b"post-refresh sign").into();
    let pkg = SigningPackage {
        group_xonly_pubkey: deal.public_package.group_xonly_pubkey,
        message: msg.to_vec(),
        commitments: comms,
    };
    let pd = frost_round2_sign(&refreshed_dev, nd, &pkg)?;
    let r2_body = serde_json::to_vec(&serde_json::json!({
        "npub_hex": npub,
        "auth_token": token,
        "session_id": sid,
        "signing_package": pkg,
    }))?;
    let r2_resp = svc.handle_http_request("POST", "/round2", &r2_body, 103);
    assert_eq!(r2_resp.status_code, 200);
    let r2_json: serde_json::Value = serde_json::from_slice(&r2_resp.body)?;
    let pc: PartialSignatureShare = serde_json::from_value(r2_json["partial_signature"].clone())?;

    let mut refreshed_pub = deal.public_package.clone();
    refreshed_pub
        .verifying_shares_sec1
        .insert(deal.device_share.participant, new_dev_sec1.as_bytes().to_vec());
    refreshed_pub
        .verifying_shares_sec1
        .insert(deal.cloud_share.participant, new_cloud_sec1.as_bytes().to_vec());
    let sig64 = aggregate_bip340_signature(&pkg, &refreshed_pub, &[pd, pc])?;
    verify_bip340_raw(&deal.public_package.group_xonly_pubkey, &msg, &sig64)?;

    let lan = svc.handle_http_request("GET", "/ice-config", &[], 1_766_041_200);
    assert_eq!(lan.status_code, 200);
    let lan_json: serde_json::Value = serde_json::from_slice(&lan.body)?;
    assert_eq!(lan_json["mode"], "lan_only");
    assert_eq!(
        hex::encode(hmac_sha1(&[0x0b_u8; 20], b"Hi There")),
        "b617318655057264e28bc0b6fb378c8ef146be00"
    );
    svc.set_turn_config(TurnConfig {
        secret: Some("unit-test-turn-secret".to_string()),
        urls: vec!["turn:turn.example.org:3478".to_string()],
    });
    assert_eq!(
        svc.handle_http_request("GET", "/ice-config", &[], 1_766_041_200)
            .status_code,
        401
    );
    let rogue_sk = k256::schnorr::SigningKey::from_slice(&[0x42_u8; 32])?;
    let rogue_pk = hex::encode(rogue_sk.verifying_key().to_bytes());
    let ice_ts = 1_766_041_200_i64;
    let rogue_msg = ice_config_pop_digest(&rogue_pk, ice_ts);
    let rogue_sig = hex::encode(rogue_sk.sign_raw(&rogue_msg, &[0_u8; 32])?.to_bytes());
    let mut rogue_hdrs = BTreeMap::new();
    rogue_hdrs.insert("x-sion-pubkey".to_string(), rogue_pk);
    rogue_hdrs.insert("x-sion-timestamp".to_string(), ice_ts.to_string());
    rogue_hdrs.insert("x-sion-sig".to_string(), rogue_sig);
    assert_eq!(
        svc.handle_http_request_with_headers("GET", "/ice-config", &[], &rogue_hdrs, ice_ts)
            .status_code,
        403
    );

    let ice_msg = ice_config_pop_digest(&npub, ice_ts);
    let (nd_i, cd_i) = frost_round1_commit(&mut rng, &refreshed_dev)?;
    let r1_i = svc.handle_http_request("POST", "/round1", &r1_body, ice_ts);
    let r1_i_json: serde_json::Value = serde_json::from_slice(&r1_i.body)?;
    let sid_i = r1_i_json["session_id"].as_str().ok_or("missing sid_i")?.to_string();
    let cc_i: NonceCommitment = serde_json::from_value(r1_i_json["commitment"].clone())?;
    let mut ic_comms = BTreeMap::new();
    ic_comms.insert(cd_i.participant, cd_i);
    ic_comms.insert(cc_i.participant, cc_i);
    let ic_pkg = SigningPackage {
        group_xonly_pubkey: deal.public_package.group_xonly_pubkey,
        message: ice_msg.to_vec(),
        commitments: ic_comms,
    };
    let pd_i = frost_round2_sign(&refreshed_dev, nd_i, &ic_pkg)?;
    let r2_i_body = serde_json::to_vec(&serde_json::json!({
        "npub_hex": npub,
        "auth_token": token,
        "session_id": sid_i,
        "signing_package": ic_pkg,
    }))?;
    let r2_i = svc.handle_http_request("POST", "/round2", &r2_i_body, ice_ts);
    let r2_i_json: serde_json::Value = serde_json::from_slice(&r2_i.body)?;
    let pc_i: PartialSignatureShare = serde_json::from_value(r2_i_json["partial_signature"].clone())?;
    let ic_sig = hex::encode(aggregate_bip340_signature(&ic_pkg, &refreshed_pub, &[pd_i, pc_i])?);
    let mut ice_hdrs = BTreeMap::new();
    ice_hdrs.insert("x-sion-pubkey".to_string(), npub.clone());
    ice_hdrs.insert("x-sion-timestamp".to_string(), ice_ts.to_string());
    ice_hdrs.insert("x-sion-sig".to_string(), ic_sig);
    let ice_ok = svc.handle_http_request_with_headers("GET", "/ice-config", &[], &ice_hdrs, ice_ts);
    assert_eq!(ice_ok.status_code, 200);
    let ice_json: serde_json::Value = serde_json::from_slice(&ice_ok.body)?;
    assert_eq!(ice_json["mode"], "turn_enabled");
    assert_eq!(ice_json["iceServers"][0]["urls"][0], "turn:turn.example.org:3478");
    assert_eq!(
        svc.handle_http_request_with_headers("GET", "/ice-config", &[], &ice_hdrs, ice_ts)
            .status_code,
        401
    );
    assert_eq!(
        svc.handle_http_request_with_headers("GET", "/ice-config", &[], &ice_hdrs, ice_ts + 400)
            .status_code,
        401
    );

    assert_eq!(svc.handle_http_request("POST", "/revoke", &r1_body, ice_ts + 1).status_code, 200);
    assert_eq!(svc.handle_http_request("POST", "/round1", &r1_body, ice_ts + 2).status_code, 404);

    println!("guardian-cosigner self-check OK");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if env::args().any(|a| a == "--self-check") {
        return self_check();
    }

    let bind_addr = env::var("GUARDIAN_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8091".to_string());
    let data_dir = env::var("GUARDIAN_DATA_DIR").unwrap_or_else(|_| "/var/lib/sion-guardian".to_string());
    let trusted_proxies = Arc::new(load_trusted_proxy_ips());
    let svc = Arc::new(RwLock::new(GuardianCosignerService::open(Path::new(&data_dir))?));
    let limiter = Arc::new(Mutex::new(PerIpRateLimiter::default()));

    let listener = TcpListener::bind(&bind_addr).await?;
    eprintln!("guardian-cosigner (async HTTP/1.1+HTTP/2, rate-limited) listening on http://{bind_addr}");

    let server_cfg = AsyncHttpServerConfig {
        max_concurrent_conns: MAX_CONCURRENT_CONNS,
        max_h1_buf_size: 8_192,
        header_timeout: REQUEST_DEADLINE,
        body_timeout: REQUEST_DEADLINE,
        ..Default::default()
    };
    let tp_gate = Arc::clone(&trusted_proxies);
    let lim_gate = Arc::clone(&limiter);
    let svc_h = Arc::clone(&svc);
    serve_async_http_gated(
        listener,
        server_cfg,
        move |peer_ip, _method, _route, headers, _now_utc| {
            let client_ip = if is_trusted_proxy_ip(peer_ip, &tp_gate) {
                headers
                    .get("x-real-ip")
                    .and_then(|v| v.parse::<IpAddr>().ok())
                    .unwrap_or(peer_ip)
            } else {
                peer_ip
            };
            let allowed = lim_gate
                .lock()
                .map(|mut l| l.allow(client_ip, Instant::now()))
                .unwrap_or(false);
            if !allowed {
                Some(AsyncHttpResponse::err(429, "rate limit exceeded (60 req/min)"))
            } else {
                None
            }
        },
        |_m, _p| MAX_HTTP_BODY_BYTES,
        move |req: ParsedRequest| {
            let mut btree_headers: BTreeMap<String, String> = req.headers.into_iter().collect();
            if !is_trusted_proxy_ip(req.peer_ip, &trusted_proxies) {
                btree_headers.insert("x-real-ip".to_string(), req.peer_ip.to_string());
            }
            if req.method == "POST" && req.path.split('?').next() == Some("/auth/email-otp/request") {
                let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&req.body);
                let (email_raw, purpose_raw, altcha_raw) = match parsed {
                    Ok(v) => (
                        v.get("email").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        v.get("purpose").and_then(|x| x.as_str()).unwrap_or("signup").to_string(),
                        v.get("altcha").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    ),
                    Err(_) => return to_async_resp(HttpResponse::err(400, "Bad Request", "invalid email-otp JSON")),
                };
                let is_signup = purpose_raw.trim().eq_ignore_ascii_case("signup");
                let issued = match svc_h.write() {
                    Ok(mut guard) => {
                        if is_signup {
                            if let Err(resp) = guard.verify_altcha(&altcha_raw, req.now_utc) {
                                return to_async_resp(resp);
                            }
                        }
                        let cfg = guard.smtp_config().clone();
                        if is_signup && !cfg.is_configured() {
                            return match guard.issue_signup_altcha_fallback(&email_raw, req.now_utc) {
                                Ok((token, prefix)) => to_async_resp(HttpResponse::json(
                                    200,
                                    "OK",
                                    &serde_json::json!({
                                        "ok": true,
                                        "sent": false,
                                        "verified": true,
                                        "fallback_mode": "altcha_passkey",
                                        "signup_proof_token": token,
                                        "email_hash_prefix": prefix,
                                        "message": "Device verified! Continue setting up your Passkey or PIN.",
                                    }),
                                )),
                                Err(resp) => to_async_resp(resp),
                            };
                        }
                        guard.issue_email_otp(&email_raw, &purpose_raw, req.now_utc).map(|x| (x, cfg))
                    }
                    Err(_) => return to_async_resp(HttpResponse::err(500, "Internal Server Error", "lock poisoned")),
                };
                let ((to_email, code, purpose), smtp_cfg) = match issued {
                    Ok(v) => v,
                    Err(resp) => return to_async_resp(resp),
                };
                // civic-async-http already executes handlers inside spawn_blocking.
                let send_res = tokio::runtime::Handle::current().block_on(
                    guardian_cosigner::smtp_otp::send_smtp_otp_email(&smtp_cfg, &to_email, &code, purpose),
                );
                return match send_res {
                    Ok(()) => to_async_resp(HttpResponse::json(
                        200,
                        "OK",
                        &serde_json::json!({
                            "ok": true,
                            "sent": true,
                            "purpose": purpose.as_str(),
                            "expires_in_secs": guardian_cosigner::smtp_otp::OTP_TTL_SECS,
                        }),
                    )),
                    Err(err) if purpose == guardian_cosigner::smtp_otp::OtpPurpose::Signup => {
                        let code = err.split(':').next().unwrap_or("smtp_error");
                        eprintln!("guardian smtp otp error (purpose={}): {code}", purpose.as_str());
                        match svc_h.read() {
                            Ok(guard) => match guard.issue_signup_altcha_fallback(&to_email, req.now_utc) {
                                Ok((token, prefix)) => to_async_resp(HttpResponse::json(
                                    200,
                                    "OK",
                                    &serde_json::json!({
                                        "ok": true,
                                        "sent": false,
                                        "verified": true,
                                        "fallback_mode": "altcha_passkey",
                                        "signup_proof_token": token,
                                        "email_hash_prefix": prefix,
                                        "message": "Device verified! Continue setting up your Passkey or PIN.",
                                    }),
                                )),
                                Err(resp) => to_async_resp(resp),
                            },
                            Err(_) => to_async_resp(HttpResponse::err(500, "Internal Server Error", "lock poisoned")),
                        }
                    }
                    Err(err) => {
                        let code = err.split(':').next().unwrap_or("smtp_error");
                        eprintln!("guardian smtp otp error (purpose={}): {code}", purpose.as_str());
                        to_async_resp(HttpResponse::err(
                            502,
                            "Bad Gateway",
                            "Verification email could not be sent right now. Use your Owner Pass to sign in.",
                        ))
                    }
                };
            }
            if req.method == "POST" && req.path.split('?').next() == Some("/zklogin/verify") {
                let kid_hint = serde_json::from_slice::<serde_json::Value>(&req.body)
                    .ok()
                    .and_then(|v| v.get("id_token").and_then(|t| t.as_str()).map(str::to_string))
                    .and_then(|t| guardian_cosigner::oidc_google::peek_jwt_kid(&t));
                let should_refresh = svc_h
                    .write()
                    .ok()
                    .is_some_and(|mut g| g.begin_google_jwks_refresh(req.now_utc, kid_hint.as_deref()));
                if should_refresh {
                    // civic-async-http already executes handlers inside spawn_blocking.
                    match tokio::runtime::Handle::current().block_on(
                        guardian_cosigner::oidc_google::fetch_google_jwks_https(),
                    ) {
                        Ok(keys) => {
                            if let Ok(mut guard) = svc_h.write() {
                                guard.update_google_jwks(keys, req.now_utc);
                            }
                        }
                        Err(e) => {
                            let safe_reason: String = e
                                .chars()
                                .filter(|c| c.is_ascii() && !c.is_ascii_control())
                                .take(120)
                                .collect();
                            eprintln!("guardian oidc jwks refresh failed: {safe_reason}");
                        }
                    }
                }
            }
            if req.method == "GET" {
                if let Ok(guard) = svc_h.read() {
                    if let Some(resp) = guard.handle_read_only_http_request(&req.method, &req.path, &btree_headers, req.now_utc) {
                        return to_async_resp(resp);
                    }
                }
            }
            let resp = match svc_h.write() {
                Ok(mut guard) => guard.handle_http_request_with_headers(
                    &req.method,
                    &req.path,
                    &req.body,
                    &btree_headers,
                    req.now_utc,
                ),
                Err(_) => HttpResponse::err(500, "Internal Server Error", "lock poisoned"),
            };
            to_async_resp(resp)
        },
    )
    .await?;
    Ok(())
}
