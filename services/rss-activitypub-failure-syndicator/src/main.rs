use civic_async_http::{
    serve_async_http_gated, AsyncHttpResponse, AsyncHttpServerConfig, ParsedRequest,
};
use civic_ffi_core::nostr_event::Nip01SignedEvent;
use rss_activitypub_failure_syndicator::translate::{post_libretranslate_internal, TranslateService};
use rss_activitypub_failure_syndicator::ws_client::subscribe_nostr_relay;
use rss_activitypub_failure_syndicator::FailureSyndicatorService;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

const MAX_BODY_BYTES: usize = 65_536;
const MAX_ACTIVE_CONNS: usize = 128;
const MAX_RATE_BUCKETS: usize = 4_096;
const MAX_REQS_PER_MIN: u32 = 60;

#[derive(Default)]
struct PerIpRateLimiter {
    buckets: HashMap<(IpAddr, &'static str), (Instant, u32)>,
}

impl PerIpRateLimiter {
    fn allow(&mut self, ip: IpAddr, route_bucket: &'static str, now: Instant) -> bool {
        let key = (ip, route_bucket);
        if self.buckets.len() >= MAX_RATE_BUCKETS && !self.buckets.contains_key(&key) {
            self.buckets
                .retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
            if self.buckets.len() >= MAX_RATE_BUCKETS {
                return false;
            }
        }
        let entry = self.buckets.entry(key).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(60) {
            *entry = (now, 1);
            return true;
        }
        let cap = match route_bucket {
            "translate" => 20,
            _ => MAX_REQS_PER_MIN,
        };
        if entry.1 >= cap {
            return false;
        }
        entry.1 += 1;
        true
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_766_041_200)
}

fn handle_ingest_post(
    svc: &Arc<Mutex<FailureSyndicatorService>>,
    auth_header: Option<&str>,
    expected_token_sha256: Option<&[u8; 32]>,
    body: &[u8],
    now: i64,
) -> AsyncHttpResponse {
    let Some(expected) = expected_token_sha256 else {
        return AsyncHttpResponse {
            status_code: 503,
            content_type: "application/json",
            extra_headers: vec![],
            body: b"{\"error\":\"SYNDICATOR_INGEST_TOKEN not configured\"}".to_vec(),
        };
    };
    let provided = auth_header
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or("");
    let cand = Sha256::digest(provided.as_bytes());
    if !bool::from(cand.as_slice().ct_eq(expected)) {
        return AsyncHttpResponse {
            status_code: 401,
            content_type: "application/json",
            extra_headers: vec![],
            body: b"{\"error\":\"unauthorized\"}".to_vec(),
        };
    }
    let Ok(ev) = serde_json::from_slice::<Nip01SignedEvent>(body) else {
        return AsyncHttpResponse {
            status_code: 400,
            content_type: "application/json",
            extra_headers: vec![],
            body: b"{\"error\":\"invalid NIP-01 event JSON\"}".to_vec(),
        };
    };
    match svc.lock() {
        Ok(mut guard) => match guard.ingest_signed_nostr_issue_event(&ev, now) {
            Ok(brief) => AsyncHttpResponse {
                status_code: 200,
                content_type: "application/json",
                extra_headers: vec![],
                body: serde_json::to_vec(&brief).unwrap_or_else(|_| b"{\"ok\":true}".to_vec()),
            },
            Err(e) => AsyncHttpResponse {
                status_code: 400,
                content_type: "application/json",
                extra_headers: vec![],
                body: serde_json::json!({ "error": e.to_string() })
                    .to_string()
                    .into_bytes(),
            },
        },
        Err(_) => AsyncHttpResponse {
            status_code: 500,
            content_type: "application/json",
            extra_headers: vec![],
            body: b"{\"error\":\"lock poisoned\"}".to_vec(),
        },
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr =
        env::var("SYNDICATOR_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8090".to_string());
    let public_base = env::var("SYNDICATOR_PUBLIC_URL")
        .unwrap_or_else(|_| "https://syndicator.civic-ward.example".to_string());
    let nsite_base = env::var("SYNDICATOR_NSITE_URL")
        .unwrap_or_else(|_| "https://civic.nsite.example".to_string());
    let seo_base = env::var("SYNDICATOR_SEO_BASE_URL")
        .unwrap_or_else(|_| "https://sionhub.com".to_string());

    let mut sk = [0_u8; 32];
    getrandom::fill(&mut sk).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let mut service = FailureSyndicatorService::new(public_base, nsite_base, &sk)?;
    service.set_seo_base_url(seo_base);

    if let Ok(pem_path) = env::var("SYNDICATOR_RSA_PUB_PEM_PATH") {
        if let Ok(pem) = std::fs::read_to_string(pem_path) {
            service.set_rsa_public_key_pem(pem);
        }
    }
    if let Ok(db_path) = env::var("SYNDICATOR_DB_PATH") {
        if !db_path.trim().is_empty() {
            let replayed = service.attach_sqlite_store(Path::new(&db_path))?;
            eprintln!("syndicator SQLite store ready ({replayed} persisted briefs replayed)");
        }
    }

    if env::args().any(|a| a == "--self-check") {
        let r = service.handle_http_get("/health", 1_766_041_200);
        assert_eq!(r.status_code, 200);
        println!("rss-activitypub-failure-syndicator self-check OK");
        return Ok(());
    }

    let ingest_token_hash: Option<[u8; 32]> = env::var("SYNDICATOR_INGEST_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() >= 16)
        .map(|s| Sha256::digest(s.as_bytes()).into());

    let shared = Arc::new(Mutex::new(service));
    let translate_url = env::var("LIBRETRANSLATE_URL")
        .unwrap_or_else(|_| "http://sion-libretranslate:5000/translate".to_string());
    let translator = Arc::new(Mutex::new(TranslateService::new(translate_url)));

    // Keep blocking WebSocket relay loop on a dedicated OS thread so Tokio blocking pool stays free.
    if let Ok(relay_url) = env::var("SYNDICATOR_RELAY_URL") {
        if !relay_url.trim().is_empty() {
            let svc_ws = Arc::clone(&shared);
            thread::spawn(move || {
                let mut backoff_secs = 2_u64;
                loop {
                    eprintln!("syndicator subscribing to relay {relay_url}");
                    let res = subscribe_nostr_relay(&relay_url, "sion-synd", |frame_text| {
                        if let Ok(serde_json::Value::Array(arr)) =
                            serde_json::from_str::<serde_json::Value>(&frame_text)
                        {
                            if arr.len() >= 3 && arr[0].as_str() == Some("EVENT") {
                                if let Ok(ev) =
                                    serde_json::from_value::<Nip01SignedEvent>(arr[2].clone())
                                {
                                    if let Ok(mut guard) = svc_ws.lock() {
                                        if matches!(ev.kind, 0 | 1 | 5 | 33891) {
                                            let _ = guard.ingest_seo_event(&ev);
                                        } else {
                                            let _ = guard.ingest_signed_nostr_issue_event(&ev, now_unix());
                                        }
                                    }
                                    backoff_secs = 2;
                                }
                            }
                        }
                    });
                    if let Err(e) = res {
                        eprintln!("syndicator relay disconnected ({e}); retry in {backoff_secs}s");
                    }
                    thread::sleep(Duration::from_secs(backoff_secs));
                    backoff_secs = (backoff_secs * 2).min(60);
                }
            });
        }
    }

    let listener = TcpListener::bind(&bind_addr).await?;
    eprintln!("rss-activitypub-failure-syndicator (async HTTP/1.1+HTTP/2) listening on http://{bind_addr}");

    let server_cfg = AsyncHttpServerConfig {
        max_concurrent_conns: MAX_ACTIVE_CONNS,
        max_h1_buf_size: 8_192,
        header_timeout: Duration::from_secs(5),
        body_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let limiter = Arc::new(Mutex::new(PerIpRateLimiter::default()));
    let lim_gate = Arc::clone(&limiter);
    let svc_h = Arc::clone(&shared);
    let tr_h = Arc::clone(&translator);
    serve_async_http_gated(
        listener,
        server_cfg,
        move |peer_ip, _method, route, headers, _now_utc| {
            let trust_proxy = peer_ip.is_loopback()
                || matches!(peer_ip, IpAddr::V4(v4) if v4.is_private());
            let client_ip = if trust_proxy {
                headers
                    .get("x-real-ip")
                    .and_then(|v| v.trim().parse::<IpAddr>().ok())
                    .unwrap_or(peer_ip)
            } else {
                peer_ip
            };
            let clean_route = route.split('?').next().unwrap_or(route);
            let bucket: &'static str = match clean_route {
                "/translate" => "translate",
                "/seo/search" => "search",
                r if r.starts_with("/seo/") => "seo",
                _ => "other",
            };
            let allowed = lim_gate
                .lock()
                .map(|mut l| l.allow(client_ip, bucket, Instant::now()))
                .unwrap_or(false);
            if !allowed {
                Some(AsyncHttpResponse::err(429, "rate limit exceeded"))
            } else {
                None
            }
        },
        |_m, _p| MAX_BODY_BYTES,
        move |req: ParsedRequest| {
            let route_path = req.path.split('?').next().unwrap_or(&req.path);
            if req.method == "POST" && route_path == "/translate" {
                let (text, source, target, key) = match TranslateService::prepare_request(&req.body) {
                    Ok(v) => v,
                    Err((code, val)) => {
                        return AsyncHttpResponse {
                            status_code: code,
                            content_type: "application/json; charset=utf-8",
                            extra_headers: vec![],
                            body: val.to_string().into_bytes(),
                        };
                    }
                };
                if source != "auto" && source == target {
                    let body = serde_json::json!({
                        "ok": true,
                        "translatedText": text,
                        "detectedSource": source,
                        "cached": true
                    })
                    .to_string()
                    .into_bytes();
                    return AsyncHttpResponse {
                        status_code: 200,
                        content_type: "application/json; charset=utf-8",
                        extra_headers: vec![],
                        body,
                    };
                }
                let endpoint = match tr_h.lock() {
                    Ok(mut t) => {
                        if let Some(hit) = t.lookup_cache(&key) {
                            let body = serde_json::json!({
                                "ok": true,
                                "translatedText": hit.translated_text,
                                "detectedSource": hit.detected_source,
                                "cached": true
                            })
                            .to_string()
                            .into_bytes();
                            return AsyncHttpResponse {
                                status_code: 200,
                                content_type: "application/json; charset=utf-8",
                                extra_headers: vec![],
                                body,
                            };
                        }
                        t.endpoint_url().to_string()
                    }
                    Err(_) => {
                        return AsyncHttpResponse::err(500, "lock poisoned");
                    }
                };
                // Execute blocking HTTP call OUTSIDE the cache mutex (and via block_in_place so other tasks proceed).
                let res = tokio::task::block_in_place(|| {
                    post_libretranslate_internal(&endpoint, &text, &source, &target)
                });
                return match res {
                    Ok(entry) => {
                        if let Ok(mut t) = tr_h.lock() {
                            t.store_cache(key, entry.clone());
                        }
                        AsyncHttpResponse {
                            status_code: 200,
                            content_type: "application/json; charset=utf-8",
                            extra_headers: vec![],
                            body: serde_json::json!({
                                "ok": true,
                                "translatedText": entry.translated_text,
                                "detectedSource": entry.detected_source,
                                "cached": false
                            })
                            .to_string()
                            .into_bytes(),
                        }
                    }
                    Err(_) => AsyncHttpResponse {
                        status_code: 503,
                        content_type: "application/json; charset=utf-8",
                        extra_headers: vec![],
                        body: b"{\"ok\":false,\"error\":\"Translation service temporarily unavailable\"}".to_vec(),
                    },
                };
            }
            if req.method == "POST" && route_path == "/internal/ingest" {
                let auth = req.headers.get("authorization").map(|s| s.as_str());
                return handle_ingest_post(
                    &svc_h,
                    auth,
                    ingest_token_hash.as_ref(),
                    &req.body,
                    req.now_utc,
                );
            }
            if req.method == "GET" {
                match svc_h.lock() {
                    Ok(guard) => {
                        let resp = guard.handle_http_get(&req.path, req.now_utc);
                        AsyncHttpResponse {
                            status_code: resp.status_code,
                            content_type: resp.content_type,
                            extra_headers: vec![],
                            body: resp.body,
                        }
                    }
                    Err(_) => AsyncHttpResponse::err(500, "lock poisoned"),
                }
            } else {
                AsyncHttpResponse::err(404, "not found")
            }
        },
    )
    .await?;
    Ok(())
}
