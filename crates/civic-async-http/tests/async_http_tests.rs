use civic_async_http::{
    serve_async_http_until, AsyncHttpResponse, AsyncHttpServerConfig, ParsedRequest,
};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

async fn send_raw(addr: &str, raw: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(raw).await.expect("write");
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 4096];
    loop {
        let n = s.read(&mut tmp).await.expect("read");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn enforces_body_cap_dup_singleton_header_and_500_req_50_concurrency() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let stop = Arc::new(Notify::new());
    let stop_srv = Arc::clone(&stop);

    let cfg = AsyncHttpServerConfig {
        max_concurrent_conns: 128,
        header_timeout: Duration::from_secs(5),
        body_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let srv = tokio::spawn(serve_async_http_until(
        listener,
        cfg,
        |_m, p| if p.starts_with("/big") { 1024 } else { 256 },
        |req: ParsedRequest| AsyncHttpResponse {
            status_code: 200,
            content_type: "application/json",
            extra_headers: vec![],
            body: format!("{{\"ok\":true,\"len\":{}}}", req.body.len()).into_bytes(),
        },
        async move { stop_srv.notified().await },
    ));

    // 1. Oversized body (>256B on /health) returns 413
    let big_body = "x".repeat(512);
    let r413 = send_raw(
        &addr,
        format!(
            "POST /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            big_body.len(),
            big_body
        )
        .as_bytes(),
    )
    .await;
    assert!(r413.starts_with("HTTP/1.1 413"), "expected 413, got: {r413}");

    // 2. Duplicate singleton header (x-sion-quarantine-lease) returns 400
    let r400 = send_raw(
        &addr,
        b"POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Sion-Quarantine-Lease: a\r\nX-Sion-Quarantine-Lease: b\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r400.starts_with("HTTP/1.1 400"), "expected 400, got: {r400}");

    // 3. 500 concurrent requests across 50 tasks -> 100% 200 OK, zero drops!
    let t0 = Instant::now();
    let sem = Arc::new(tokio::sync::Semaphore::new(50));
    let mut handles = Vec::with_capacity(500);
    for _ in 0..500 {
        let a = addr.clone();
        let sc = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _p = sc.acquire().await.expect("sem");
            let resp = send_raw(
                &a,
                b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await;
            resp.starts_with("HTTP/1.1 200")
        }));
    }
    let mut ok = 0usize;
    for h in handles {
        if h.await.expect("join") {
            ok += 1;
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let rps = (ok as f64) / (elapsed_ms / 1000.0);
    println!("BENCH_ASYNC_HTTP_500_50C: ok={ok}/500 elapsed={elapsed_ms:.2}ms rps={rps:.1}");
    assert_eq!(ok, 500, "zero dropped requests expected");

    stop.notify_waiters();
    let _ = srv.await;
}

#[tokio::test]
async fn pre_body_gate_429_truncated_400_keep_alive_and_saturated_503() {
    use civic_async_http::serve_async_http_gated_until;
    use std::sync::atomic::{AtomicBool, Ordering};

    // 1. Pre-body gate returns 429 before body is buffered; handler is never invoked.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let stop = Arc::new(Notify::new());
    let stop_srv = Arc::clone(&stop);
    let handler_hit = Arc::new(AtomicBool::new(false));
    let handler_hit_c = Arc::clone(&handler_hit);
    let srv = tokio::spawn(serve_async_http_gated_until(
        listener,
        AsyncHttpServerConfig {
            max_concurrent_conns: 16,
            header_timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(5),
            max_conn_lifetime: Duration::from_secs(10),
            ..Default::default()
        },
        |_ip, _m, p, _h, _now| {
            if p == "/limited" {
                Some(AsyncHttpResponse::err(429, "rate limited"))
            } else {
                None
            }
        },
        |_m, _p| 1024,
        move |req: ParsedRequest| {
            if req.path == "/limited" {
                handler_hit_c.store(true, Ordering::SeqCst);
            }
            AsyncHttpResponse {
                status_code: 200,
                content_type: "application/json",
                extra_headers: vec![],
                body: format!("{{\"ok\":true,\"len\":{}}}", req.body.len()).into_bytes(),
            }
        },
        async move { stop_srv.notified().await },
    ));

    // 429 pre-body rejection even when body exceeds max_body_fn cap.
    let r429 = send_raw(
        &addr,
        b"POST /limited HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2048\r\nConnection: close\r\n\r\nshort",
    )
    .await;
    assert!(r429.starts_with("HTTP/1.1 429"), "expected 429, got: {r429}");
    assert!(!handler_hit.load(Ordering::SeqCst), "handler must not run on 429");

    // Truncated body returns 400 (not 413) once client sends EOF mid-body.
    let r_trunc = {
        let mut s = TcpStream::connect(&addr).await.expect("connect trunc");
        s.write_all(
            b"POST /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 50\r\nConnection: close\r\n\r\nabc",
        )
        .await
        .expect("write trunc");
        s.shutdown().await.expect("shutdown trunc");
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.expect("read trunc");
        String::from_utf8_lossy(&out).into_owned()
    };
    assert!(r_trunc.starts_with("HTTP/1.1 400"), "expected 400 on truncated body, got: {r_trunc}");

    // Oversized body returns 413 before buffering excess bytes.
    let big = "z".repeat(1200);
    let r_over = send_raw(
        &addr,
        format!(
            "POST /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
            big.len()
        )
        .as_bytes(),
    )
    .await;
    assert!(r_over.starts_with("HTTP/1.1 413"), "expected 413 on oversized body, got: {r_over}");

    // Transfer-Encoding: chunked is rejected outright (400) matching all 9 services' contract.
    let r_te = send_raw(
        &addr,
        b"POST /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    )
    .await;
    assert!(r_te.starts_with("HTTP/1.1 400"), "expected 400 on transfer-encoding, got: {r_te}");

    // HTTP/1.1 keep-alive serves 2 sequential requests on a single TCP connection.
    let mut ka = TcpStream::connect(&addr).await.expect("connect ka");
    ka.write_all(b"GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
        .await
        .expect("write ka 1");
    let mut buf = vec![0_u8; 4096];
    let n1 = ka.read(&mut buf).await.expect("read ka 1");
    let resp1 = String::from_utf8_lossy(&buf[..n1]);
    assert!(resp1.starts_with("HTTP/1.1 200"), "expected first 200, got: {resp1}");
    ka.write_all(b"GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("write ka 2");
    let mut tail = Vec::new();
    loop {
        let n = ka.read(&mut buf).await.expect("read ka 2");
        if n == 0 {
            break;
        }
        tail.extend_from_slice(&buf[..n]);
    }
    let resp2 = String::from_utf8_lossy(&tail);
    assert!(resp2.starts_with("HTTP/1.1 200"), "expected second 200, got: {resp2}");

    stop.notify_waiters();
    let _ = srv.await;

    // 2. Saturated max_concurrent_conns=1 returns 503 for second concurrent connection.
    let l2 = TcpListener::bind("127.0.0.1:0").await.expect("bind l2");
    let a2 = l2.local_addr().expect("addr l2").to_string();
    let stop2 = Arc::new(Notify::new());
    let stop2_srv = Arc::clone(&stop2);
    let srv2 = tokio::spawn(serve_async_http_until(
        l2,
        AsyncHttpServerConfig {
            max_concurrent_conns: 1,
            header_timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(5),
            max_conn_lifetime: Duration::from_secs(5),
            ..Default::default()
        },
        |_m, _p| 64,
        |_req: ParsedRequest| AsyncHttpResponse {
            status_code: 200,
            content_type: "application/json",
            extra_headers: vec![],
            body: b"{\"ok\":true}".to_vec(),
        },
        async move { stop2_srv.notified().await },
    ));
    let mut held = TcpStream::connect(&a2).await.expect("connect held");
    // Hold the single permit open with incomplete headers while second client connects.
    held.write_all(b"GET /hold HTTP/1.1\r\n").await.expect("write partial");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let r503 = send_raw(
        &a2,
        b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r503.starts_with("HTTP/1.1 503"), "expected 503 when saturated, got: {r503}");
    drop(held);
    stop2.notify_waiters();
    let _ = srv2.await;
}

#[tokio::test]
async fn rejects_uri_414_header_431_cl_te_400_and_invalid_resp_header_500() {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr").to_string();
    let stop = Arc::new(Notify::new());
    let stop_srv = Arc::clone(&stop);
    let srv = tokio::spawn(serve_async_http_until(
        l,
        AsyncHttpServerConfig {
            max_uri_len: 64,
            max_header_value_bytes: 64,
            max_concurrent_h2_streams: 8,
            max_header_list_size: 4_096,
            ..Default::default()
        },
        |_m, _p| 128,
        |req: ParsedRequest| {
            if req.path == "/bad-hdr" {
                AsyncHttpResponse {
                    status_code: 200,
                    content_type: "application/json",
                    extra_headers: vec![("Location", "https://ok.example/\r\nX-Evil: 1".to_string())],
                    body: b"{\"ok\":true}".to_vec(),
                }
            } else {
                AsyncHttpResponse {
                    status_code: 200,
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: b"{\"ok\":true}".to_vec(),
                }
            }
        },
        async move { stop_srv.notified().await },
    ));

    // 1. URI > 64 bytes -> 414
    let long_path = format!("/{}", "a".repeat(80));
    let r414 = send_raw(
        &addr,
        format!("GET {long_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert!(r414.starts_with("HTTP/1.1 414"), "expected 414, got: {r414}");

    // 2. Header value > 64 bytes -> 431
    let big_hdr = "v".repeat(80);
    let r431 = send_raw(
        &addr,
        format!("GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Custom: {big_hdr}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert!(r431.starts_with("HTTP/1.1 431"), "expected 431, got: {r431}");

    // 3. Multi-hop duplicate X-Forwarded-For is allowed (comma-joined) -> 200
    let r_xff = send_raw(
        &addr,
        b"GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 203.0.113.1\r\nX-Forwarded-For: 10.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r_xff.starts_with("HTTP/1.1 200"), "expected 200 on multi-hop XFF, got: {r_xff}");

    // 4. Conflicting Content-Length + Transfer-Encoding -> 400 (rejected by Hyper or server)
    let r_smug = send_raw(
        &addr,
        b"POST /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    )
    .await;
    assert!(
        r_smug.starts_with("HTTP/1.1 400"),
        "expected 400 on CL+TE smuggling attempt, got: {r_smug}"
    );

    // 5. Invalid response header fails closed 500 instead of silently dropping header
    let r500 = send_raw(
        &addr,
        b"GET /bad-hdr HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r500.starts_with("HTTP/1.1 500"), "expected 500 on invalid resp header, got: {r500}");

    stop.notify_waiters();
    let _ = srv.await;
}
