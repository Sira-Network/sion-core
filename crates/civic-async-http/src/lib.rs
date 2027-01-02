//! Shared hardened async HTTP/1.1 + HTTP/2 server runtime (`Rank #5 / #97`).
//!
//! Enforces by construction across ALL 9 SiON backend services:
//! - Bounded connection semaphore (`max_concurrent_conns`), bounded `503` busy-responder pool (64),
//!   bounded global in-flight request semaphore (`max_in_flight_requests`), and bounded global
//!   in-flight body-byte reservation (`max_in_flight_body_bytes`) so HTTP/2 multiplexing can never
//!   starve Tokio's `spawn_blocking` pool or exhaust RAM.
//! - Per-route streaming body caps (`413` before buffering excess bytes; `400` on truncated body).
//! - Strict rejection (`400`) of duplicate security-sensitive headers (except multi-hop
//!   `x-forwarded-for`, which callers only trust from verified proxy IPs).
//! - Header/body/connection-lifetime timeouts, HTTP/2 stream & header-list bounds,
//!   fail-closed `500` on invalid response headers, and `Zeroizing<Vec<u8>>` request bodies.
//! - Pre-body gate hook (rate limiting, `Content-Type` checks) run BEFORE buffering body bytes.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue, CONNECTION, CONTENT_TYPE};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use zeroize::Zeroizing;

/// Headers that MUST appear at most once to prevent smuggling, spoofing, or auth bypass.
/// `x-forwarded-for` is intentionally excluded so multi-hop trusted proxy chains remain valid.
const SINGLETON_HEADERS: &[&str] = &[
    "authorization",
    "x-sion-admin-token",
    "x-sion-quarantine-lease",
    "x-sira-lease-id",
    "x-sion-clearance-token",
    "x-real-ip",
    "x-sion-geo-country",
    "x-sion-pubkey",
    "x-sion-timestamp",
    "x-sion-sig",
    "x-sion-sms-timestamp",
    "x-sion-sms-signature",
    "content-length",
    "transfer-encoding",
    "content-type",
    "host",
    "origin",
    "range",
    "user-agent",
];

#[derive(Debug, Clone)]
pub struct AsyncHttpResponse {
    pub status_code: u16,
    pub content_type: &'static str,
    pub extra_headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

fn escape_json_str(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for ch in msg.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) <= 0x1f => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

impl AsyncHttpResponse {
    pub fn err(status_code: u16, msg: &str) -> Self {
        let escaped = escape_json_str(msg);
        Self {
            status_code,
            content_type: "application/json",
            extra_headers: vec![("Cache-Control", "no-store".to_string())],
            body: format!("{{\"ok\":false,\"error\":\"{escaped}\"}}").into_bytes(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AsyncHttpServerConfig {
    pub max_concurrent_conns: usize,
    pub max_in_flight_requests: usize,
    pub max_in_flight_body_bytes: usize,
    pub max_concurrent_h2_streams: u32,
    pub max_header_list_size: u32,
    pub max_h1_buf_size: usize,
    pub header_timeout: Duration,
    pub body_timeout: Duration,
    pub max_conn_lifetime: Duration,
    pub max_uri_len: usize,
    pub max_header_count: usize,
    pub max_header_value_bytes: usize,
}

impl Default for AsyncHttpServerConfig {
    fn default() -> Self {
        Self {
            max_concurrent_conns: 128,
            max_in_flight_requests: 64,
            max_in_flight_body_bytes: 64 * 1024 * 1024,
            max_concurrent_h2_streams: 16,
            max_header_list_size: 16_384,
            max_h1_buf_size: 16_384,
            header_timeout: Duration::from_secs(10),
            body_timeout: Duration::from_secs(15),
            max_conn_lifetime: Duration::from_secs(60),
            max_uri_len: 4_096,
            max_header_count: 64,
            max_header_value_bytes: 8_192,
        }
    }
}

/// Incoming parsed request passed to service handlers inside `spawn_blocking`.
/// `body` is wrapped in `Zeroizing` so handler buffers are wiped on return or panic.
#[derive(Debug)]
pub struct ParsedRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Zeroizing<Vec<u8>>,
    pub peer_ip: IpAddr,
    pub now_utc: i64,
}

/// RAII reservation against the global in-flight body-byte RAM budget.
struct BodyBudgetGuard {
    used: Arc<AtomicUsize>,
    reserved: usize,
}

impl BodyBudgetGuard {
    fn try_reserve(used: Arc<AtomicUsize>, amount: usize, limit: usize) -> Option<Self> {
        let mut cur = used.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(amount)?;
            if next > limit {
                return None;
            }
            match used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self { used, reserved: amount }),
                Err(actual) => cur = actual,
            }
        }
    }

    fn try_grow(&mut self, additional: usize, limit: usize) -> bool {
        if additional == 0 {
            return true;
        }
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(additional) else {
                return false;
            };
            if next > limit {
                return false;
            }
            match self.used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    self.reserved = self.reserved.saturating_add(additional);
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for BodyBudgetGuard {
    fn drop(&mut self) {
        self.used.fetch_sub(self.reserved, Ordering::AcqRel);
    }
}

fn static_err_response(status: StatusCode, body: &'static [u8], close: bool) -> Response<Full<Bytes>> {
    let mut b = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header("X-Content-Type-Options", "nosniff")
        .header("Cache-Control", "no-store");
    if close {
        b = b.header(CONNECTION, "close");
    }
    b.body(Full::new(Bytes::from_static(body)))
        .expect("static response must build")
}

fn build_hyper_response(resp: AsyncHttpResponse, force_close: bool) -> Response<Full<Bytes>> {
    let status = StatusCode::from_u16(resp.status_code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, resp.content_type)
        .header("X-Content-Type-Options", "nosniff");
    let mut has_cache_control = false;
    for (k, v) in resp.extra_headers {
        if k.eq_ignore_ascii_case("cache-control") {
            has_cache_control = true;
        }
        // Fail closed on invalid header names/values instead of silently dropping Location/Content-Range.
        let Ok(hn) = HeaderName::from_bytes(k.as_bytes()) else {
            return static_err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                b"{\"ok\":false,\"error\":\"invalid response header name\"}",
                true,
            );
        };
        let Ok(hv) = HeaderValue::from_str(&v) else {
            return static_err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                b"{\"ok\":false,\"error\":\"invalid response header value\"}",
                true,
            );
        };
        builder = builder.header(hn, hv);
    }
    if !has_cache_control {
        builder = builder.header("Cache-Control", "no-store");
    }
    if force_close {
        builder = builder.header(CONNECTION, "close");
    }
    builder
        .body(Full::new(Bytes::from(resp.body)))
        .unwrap_or_else(|_| {
            static_err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                b"{\"ok\":false,\"error\":\"response build failed\"}",
                true,
            )
        })
}

fn extract_headers<B>(
    req: &Request<B>,
    cfg: &AsyncHttpServerConfig,
) -> Result<HashMap<String, String>, AsyncHttpResponse> {
    if req.headers().len() > cfg.max_header_count {
        return Err(AsyncHttpResponse::err(431, "too many headers"));
    }
    let mut out = HashMap::with_capacity(req.headers().len());
    for (name, value) in req.headers() {
        let low = name.as_str().to_ascii_lowercase();
        let val_bytes = value.as_bytes();
        if val_bytes.len() > cfg.max_header_value_bytes {
            return Err(AsyncHttpResponse::err(431, "header value too large"));
        }
        let Ok(val_str) = value.to_str() else {
            return Err(AsyncHttpResponse::err(400, "non-ascii header value"));
        };
        if SINGLETON_HEADERS.contains(&low.as_str()) && out.contains_key(&low) {
            return Err(AsyncHttpResponse::err(400, "duplicate singleton header"));
        }
        // Per RFC 9110 / RFC 6265, repeated Cookie headers join with "; "; others join with ",".
        let sep = if low == "cookie" { "; " } else { "," };
        out.entry(low)
            .and_modify(|existing: &mut String| {
                if !existing.is_empty() {
                    existing.push_str(sep);
                }
                existing.push_str(val_str.trim());
            })
            .or_insert_with(|| val_str.trim().to_string());
    }
    Ok(out)
}

/// Serves HTTP/1.1 keep-alive AND HTTP/2 over `listener` until shutdown signal triggers.
pub async fn serve_async_http<F, H>(
    listener: TcpListener,
    cfg: AsyncHttpServerConfig,
    max_body_fn: F,
    handler: H,
) -> std::io::Result<()>
where
    F: Fn(&str, &str) -> usize + Send + Sync + 'static,
    H: Fn(ParsedRequest) -> AsyncHttpResponse + Send + Sync + 'static,
{
    serve_async_http_gated_until(
        listener,
        cfg,
        |_, _, _, _, _| None,
        max_body_fn,
        handler,
        shutdown_signal(),
    )
    .await
}

/// Same as `serve_async_http` with a pre-body gate (e.g. per-IP rate limiting or `Content-Type`
/// checks) executed immediately after headers and BEFORE buffering any body bytes.
pub async fn serve_async_http_gated<G, F, H>(
    listener: TcpListener,
    cfg: AsyncHttpServerConfig,
    pre_body_fn: G,
    max_body_fn: F,
    handler: H,
) -> std::io::Result<()>
where
    G: Fn(IpAddr, &str, &str, &HashMap<String, String>, i64) -> Option<AsyncHttpResponse>
        + Send
        + Sync
        + 'static,
    F: Fn(&str, &str) -> usize + Send + Sync + 'static,
    H: Fn(ParsedRequest) -> AsyncHttpResponse + Send + Sync + 'static,
{
    serve_async_http_gated_until(listener, cfg, pre_body_fn, max_body_fn, handler, shutdown_signal())
        .await
}

/// Same as `serve_async_http` but accepts a caller-supplied shutdown future (useful for tests).
pub async fn serve_async_http_until<F, H, S>(
    listener: TcpListener,
    cfg: AsyncHttpServerConfig,
    max_body_fn: F,
    handler: H,
    shutdown: S,
) -> std::io::Result<()>
where
    F: Fn(&str, &str) -> usize + Send + Sync + 'static,
    H: Fn(ParsedRequest) -> AsyncHttpResponse + Send + Sync + 'static,
    S: std::future::Future<Output = ()>,
{
    serve_async_http_gated_until(listener, cfg, |_, _, _, _, _| None, max_body_fn, handler, shutdown)
        .await
}

/// Full server entry point with pre-body gate and caller-supplied shutdown future.
pub async fn serve_async_http_gated_until<G, F, H, S>(
    listener: TcpListener,
    cfg: AsyncHttpServerConfig,
    pre_body_fn: G,
    max_body_fn: F,
    handler: H,
    shutdown: S,
) -> std::io::Result<()>
where
    G: Fn(IpAddr, &str, &str, &HashMap<String, String>, i64) -> Option<AsyncHttpResponse>
        + Send
        + Sync
        + 'static,
    F: Fn(&str, &str) -> usize + Send + Sync + 'static,
    H: Fn(ParsedRequest) -> AsyncHttpResponse + Send + Sync + 'static,
    S: std::future::Future<Output = ()>,
{
    let cfg = Arc::new(cfg);
    let pre_body_fn = Arc::new(pre_body_fn);
    let max_body_fn = Arc::new(max_body_fn);
    let handler = Arc::new(handler);
    let conn_sem = Arc::new(Semaphore::new(cfg.max_concurrent_conns.max(1)));
    let in_flight_sem = Arc::new(Semaphore::new(cfg.max_in_flight_requests.max(1)));
    let in_flight_bytes = Arc::new(AtomicUsize::new(0));
    let busy_sem = Arc::new(Semaphore::new(64));
    let mut builder = AutoBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .keep_alive(true)
        .max_buf_size(cfg.max_h1_buf_size.max(8_192))
        .timer(TokioTimer::new())
        .header_read_timeout(cfg.header_timeout);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(10))
        .max_concurrent_streams(cfg.max_concurrent_h2_streams.max(1))
        .max_header_list_size(cfg.max_header_list_size.max(4_096));

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let Ok((stream, addr)) = accepted else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let peer_ip = addr.ip();
                let permit = match Arc::clone(&conn_sem).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        let Ok(busy_permit) = Arc::clone(&busy_sem).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let io = TokioIo::new(stream);
                        let busy_svc = service_fn(|_| async {
                            Ok::<_, std::convert::Infallible>(static_err_response(
                                StatusCode::SERVICE_UNAVAILABLE,
                                b"{\"ok\":false,\"error\":\"server busy\"}",
                                true,
                            ))
                        });
                        let b = builder.clone();
                        tokio::spawn(async move {
                            let _busy_permit = busy_permit;
                            let _ = timeout(Duration::from_millis(500), b.serve_connection(io, busy_svc)).await;
                        });
                        continue;
                    }
                };
                let cfg_c = Arc::clone(&cfg);
                let max_lifetime = cfg_c.max_conn_lifetime;
                let pre_body_c = Arc::clone(&pre_body_fn);
                let max_body_c = Arc::clone(&max_body_fn);
                let handler_c = Arc::clone(&handler);
                let req_sem_c = Arc::clone(&in_flight_sem);
                let bytes_c = Arc::clone(&in_flight_bytes);
                let b = builder.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let cfg_r = Arc::clone(&cfg_c);
                        let pre_body_r = Arc::clone(&pre_body_c);
                        let max_body_r = Arc::clone(&max_body_c);
                        let handler_r = Arc::clone(&handler_c);
                        let req_sem_r = Arc::clone(&req_sem_c);
                        let bytes_r = Arc::clone(&bytes_c);
                        async move {
                            let resp = handle_single(
                                req,
                                peer_ip,
                                cfg_r,
                                pre_body_r,
                                max_body_r,
                                handler_r,
                                req_sem_r,
                                bytes_r,
                            )
                            .await;
                            let force_close = resp.status_code == 400
                                || resp.status_code == 408
                                || resp.status_code == 413
                                || resp.status_code == 431;
                            Ok::<_, std::convert::Infallible>(build_hyper_response(resp, force_close))
                        }
                    });
                    let _ = timeout(max_lifetime, b.serve_connection(io, svc)).await;
                });
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_single<G, F, H>(
    req: Request<Incoming>,
    peer_ip: IpAddr,
    cfg: Arc<AsyncHttpServerConfig>,
    pre_body_fn: Arc<G>,
    max_body_fn: Arc<F>,
    handler: Arc<H>,
    in_flight_sem: Arc<Semaphore>,
    in_flight_bytes: Arc<AtomicUsize>,
) -> AsyncHttpResponse
where
    G: Fn(IpAddr, &str, &str, &HashMap<String, String>, i64) -> Option<AsyncHttpResponse>
        + Send
        + Sync
        + 'static,
    F: Fn(&str, &str) -> usize + Send + Sync + 'static,
    H: Fn(ParsedRequest) -> AsyncHttpResponse + Send + Sync + 'static,
{
    let Ok(req_permit) = in_flight_sem.try_acquire_owned() else {
        return AsyncHttpResponse::err(503, "server busy");
    };

    let uri = req.uri();
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    if path_and_query.len() > cfg.max_uri_len || path_and_query.bytes().any(|b| b == 0) {
        return AsyncHttpResponse::err(414, "uri too long or invalid");
    }
    let method = req.method().as_str().to_string();
    let path = path_and_query.to_string();
    let headers = match extract_headers(&req, &cfg) {
        Ok(h) => h,
        Err(e) => return e,
    };

    // Hyper 1.13 removes Content-Length when Transfer-Encoding is present (RFC 9112 §6.3);
    // reject ANY Transfer-Encoding outright to match all 9 services' contract and block CL+TE smuggling.
    if headers.contains_key("transfer-encoding") {
        return AsyncHttpResponse::err(400, "transfer-encoding not supported");
    }

    let Ok(now_dur) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return AsyncHttpResponse::err(503, "clock error");
    };
    let now_utc = now_dur.as_secs() as i64;
    let norm_peer = if peer_ip.is_unspecified() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        peer_ip
    };

    let route_path = path.split_once('?').map(|(p, _)| p).unwrap_or(&path);
    if let Some(early) = pre_body_fn(norm_peer, &method, route_path, &headers, now_utc) {
        return early;
    }

    let max_body = max_body_fn(&method, route_path);
    let reserve_hint = if let Some(cl_raw) = headers.get("content-length") {
        if cl_raw.is_empty() || !cl_raw.bytes().all(|b| b.is_ascii_digit()) {
            return AsyncHttpResponse::err(400, "invalid content-length");
        }
        let Ok(cl) = cl_raw.parse::<usize>() else {
            return AsyncHttpResponse::err(400, "invalid content-length");
        };
        if cl > max_body {
            return AsyncHttpResponse::err(413, "payload too large");
        }
        cl
    } else {
        max_body.min(1024 * 1024)
    };

    let mut budget_guard =
        match BodyBudgetGuard::try_reserve(Arc::clone(&in_flight_bytes), reserve_hint, cfg.max_in_flight_body_bytes) {
            Some(g) => g,
            None => return AsyncHttpResponse::err(503, "body memory budget saturated"),
        };

    // Stream frames directly into Zeroizing<Vec<u8>> enforcing max_body on every frame.
    let mut body_stream = req.into_body();
    let mut buf = Zeroizing::new(Vec::with_capacity(reserve_hint.min(64 * 1024)));
    let read_res = timeout(cfg.body_timeout, async {
        while let Some(frame_res) = body_stream.frame().await {
            let frame = frame_res.map_err(|_| (400_u16, "truncated or invalid request body"))?;
            if let Ok(data) = frame.into_data() {
                let next_len = buf
                    .len()
                    .checked_add(data.len())
                    .ok_or((413_u16, "payload too large"))?;
                if next_len > max_body {
                    return Err((413_u16, "payload too large"));
                }
                if next_len > budget_guard.reserved {
                    let need = next_len - budget_guard.reserved;
                    if !budget_guard.try_grow(need, cfg.max_in_flight_body_bytes) {
                        return Err((503_u16, "body memory budget saturated"));
                    }
                }
                buf.extend_from_slice(&data);
            }
        }
        Ok::<(), (u16, &'static str)>(())
    })
    .await;
    match read_res {
        Ok(Ok(())) => {}
        Ok(Err((code, msg))) => return AsyncHttpResponse::err(code, msg),
        Err(_) => return AsyncHttpResponse::err(408, "request body timeout"),
    }

    let parsed = ParsedRequest {
        method,
        path,
        headers,
        body: buf,
        peer_ip: norm_peer,
        now_utc,
    };

    // Move permits into spawn_blocking so client disconnect / RST_STREAM / conn timeout
    // cannot release concurrency or body-RAM caps while handler(parsed) is still running.
    match tokio::task::spawn_blocking(move || {
        let _req_permit = req_permit;
        let _budget_guard = budget_guard;
        handler(parsed)
    })
    .await
    {
        Ok(resp) => resp,
        Err(_) => AsyncHttpResponse::err(500, "internal handler panic"),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
}

#[cfg(test)]
mod wave_b_tests {
    use super::*;

    #[test]
    fn body_budget_guard_grows_within_limit_and_releases_on_drop() {
        let used = Arc::new(AtomicUsize::new(0));
        {
            let mut g = BodyBudgetGuard::try_reserve(Arc::clone(&used), 10, 25).expect("reserve 10");
            assert_eq!(used.load(Ordering::Acquire), 10);
            assert!(g.try_grow(10, 25));
            assert_eq!(used.load(Ordering::Acquire), 20);
            assert!(!g.try_grow(6, 25), "must reject growth exceeding limit");
            assert_eq!(used.load(Ordering::Acquire), 20);
        }
        assert_eq!(used.load(Ordering::Acquire), 0);
    }

    #[test]
    fn repeated_cookie_headers_join_with_semicolon_space() {
        let cfg = AsyncHttpServerConfig::default();
        let req = Request::builder()
            .method("GET")
            .uri("/test")
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .body(())
            .unwrap();
        let hdrs = extract_headers(&req, &cfg).expect("cookie join");
        assert_eq!(hdrs.get("cookie").map(String::as_str), Some("a=1; b=2"));
    }
}
