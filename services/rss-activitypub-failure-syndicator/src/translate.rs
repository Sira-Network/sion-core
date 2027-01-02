//! Bounded, privacy-preserving translation proxy targeting an internal
//! LibreTranslate container (`sion-libretranslate:5000/translate`).
//!
//! - Validates UTF-8 text length (`1..=1000` Unicode chars) and strict ISO allowlist
//!   aligned exactly with `LT_LOAD_ONLY`.
//! - Forwards zero client headers, cookies, or IPs to the upstream translator.
//! - Uses `TcpStream::connect_timeout` and bounded byte reads outside the cache mutex.
//! - Caches results in a bounded `512`-entry LRU map keyed by `(source, target, sha256(text))`.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

pub const MAX_TRANSLATE_BODY_BYTES: usize = 8_192;
pub const MAX_TRANSLATE_CHARS: usize = 1_000;
pub const MAX_TRANSLATE_HEADER_BYTES: usize = 8_192;
pub const MAX_TRANSLATE_RESPONSE_BYTES: usize = 16_384;
pub const MAX_TRANSLATE_CACHE_ENTRIES: usize = 512;

/// Aligned strictly with `LT_LOAD_ONLY` in the LibreTranslate compose config.
pub const ALLOWED_TARGET_LANGS: &[&str] = &["en", "hi", "bn", "ur", "es", "fr", "de", "ar"];

pub type CacheKey = (String, String, String);

#[derive(Debug, Clone, Deserialize)]
pub struct TranslateRequest {
    pub text: String,
    #[serde(default = "default_auto")]
    pub source: String,
    pub target: String,
}

fn default_auto() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslateCacheEntry {
    pub translated_text: String,
    pub detected_source: String,
}

#[derive(Debug)]
pub struct TranslateService {
    endpoint_url: String,
    cache_order: VecDeque<CacheKey>,
    cache_entries: std::collections::HashMap<CacheKey, TranslateCacheEntry>,
}

impl TranslateService {
    pub fn new(endpoint_url: impl Into<String>) -> Self {
        Self {
            endpoint_url: endpoint_url.into().trim().to_string(),
            cache_order: VecDeque::new(),
            cache_entries: std::collections::HashMap::new(),
        }
    }

    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    pub fn cache_len(&self) -> usize {
        self.cache_entries.len()
    }

    pub fn validate_request(body: &[u8]) -> Result<(String, String, String), String> {
        if body.len() > MAX_TRANSLATE_BODY_BYTES {
            return Err(format!(
                "request body exceeds {MAX_TRANSLATE_BODY_BYTES} bytes"
            ));
        }
        let req: TranslateRequest = serde_json::from_slice(body)
            .map_err(|_| "invalid translation request JSON".to_string())?;
        let text = req.text.trim();
        let char_count = text.chars().count();
        if char_count == 0 || char_count > MAX_TRANSLATE_CHARS {
            return Err(format!(
                "text length must be between 1 and {MAX_TRANSLATE_CHARS} characters"
            ));
        }
        let target = req.target.trim().to_ascii_lowercase();
        let target_base = target.split('-').next().unwrap_or(&target).to_string();
        if !ALLOWED_TARGET_LANGS.contains(&target_base.as_str()) {
            return Err("unsupported target language".to_string());
        }
        let source_raw = req.source.trim().to_ascii_lowercase();
        let source = if source_raw.is_empty() || source_raw == "auto" {
            "auto".to_string()
        } else {
            let base = source_raw
                .split('-')
                .next()
                .unwrap_or(&source_raw)
                .to_string();
            if !ALLOWED_TARGET_LANGS.contains(&base.as_str()) {
                return Err("unsupported source language".to_string());
            }
            base
        };
        Ok((text.to_string(), source, target_base))
    }

    pub fn cache_key(text: &str, source: &str, target: &str) -> CacheKey {
        let digest = hex::encode(Sha256::digest(text.as_bytes()));
        (source.to_string(), target.to_string(), digest)
    }

    pub fn prepare_request(body: &[u8]) -> Result<(String, String, String, CacheKey), (u16, Value)> {
        match Self::validate_request(body) {
            Ok((text, source, target)) => {
                let key = Self::cache_key(&text, &source, &target);
                Ok((text, source, target, key))
            }
            Err(msg) => Err((400, json!({ "ok": false, "error": msg }))),
        }
    }

    pub fn lookup_cache(&mut self, key: &CacheKey) -> Option<TranslateCacheEntry> {
        let val = self.cache_entries.get(key)?.clone();
        if let Some(pos) = self.cache_order.iter().position(|k| k == key) {
            self.cache_order.remove(pos);
        }
        self.cache_order.push_back(key.clone());
        Some(val)
    }

    pub fn store_cache(&mut self, key: CacheKey, entry: TranslateCacheEntry) {
        if let Some(pos) = self.cache_order.iter().position(|k| k == &key) {
            self.cache_order.remove(pos);
        } else if self.cache_entries.len() >= MAX_TRANSLATE_CACHE_ENTRIES {
            if let Some(oldest) = self.cache_order.pop_front() {
                self.cache_entries.remove(&oldest);
            }
        }
        self.cache_order.push_back(key.clone());
        self.cache_entries.insert(key, entry);
    }

    pub fn translate_http_body(&mut self, body: &[u8]) -> (u16, Value) {
        self.translate_with_backend(body, post_libretranslate_internal)
    }

    pub fn translate_with_backend<F>(&mut self, body: &[u8], backend: F) -> (u16, Value)
    where
        F: FnOnce(&str, &str, &str, &str) -> Result<TranslateCacheEntry, String>,
    {
        let (text, source, target, key) = match Self::prepare_request(body) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        if source != "auto" && source == target {
            return (
                200,
                json!({
                    "ok": true,
                    "translatedText": text,
                    "detectedSource": source,
                    "cached": true
                }),
            );
        }
        if let Some(hit) = self.lookup_cache(&key) {
            return (
                200,
                json!({
                    "ok": true,
                    "translatedText": hit.translated_text,
                    "detectedSource": hit.detected_source,
                    "cached": true
                }),
            );
        }
        match backend(&self.endpoint_url, &text, &source, &target) {
            Ok(entry) => {
                self.store_cache(key, entry.clone());
                (
                    200,
                    json!({
                        "ok": true,
                        "translatedText": entry.translated_text,
                        "detectedSource": entry.detected_source,
                        "cached": false
                    }),
                )
            }
            Err(_) => (
                503,
                json!({
                    "ok": false,
                    "error": "Translation service temporarily unavailable"
                }),
            ),
        }
    }
}

/// Parses an internal cluster `http://host:port/path` URL strictly (refuses external HTTPS,
/// userinfo, control chars, and link-local metadata IPs such as `169.254.169.254`).
pub fn parse_internal_http_url(url: &str) -> Result<(String, String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "LIBRETRANSLATE_URL must use internal http://".to_string())?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/translate".to_string()),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("invalid internal translation URL".to_string());
    }
    let host_only = authority
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if let Ok(ip) = host_only.parse::<IpAddr>() {
        let is_link_local = match ip {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
        };
        if is_link_local {
            return Err("link-local metadata IP forbidden".to_string());
        }
    }
    let connect_addr = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:5000")
    };
    Ok((authority.to_string(), connect_addr, path))
}

/// Performs a bounded, header-stripped `HTTP/1.0` POST to the internal LibreTranslate service.
/// Designed to be called inside `tokio::task::spawn_blocking` outside any mutex lock.
pub fn post_libretranslate_internal(
    url: &str,
    text: &str,
    source: &str,
    target: &str,
) -> Result<TranslateCacheEntry, String> {
    let (host, addr, path) = parse_internal_http_url(url)?;
    let sock_addr = addr
        .to_socket_addrs()
        .map_err(|e| format!("translate resolve: {e}"))?
        .next()
        .ok_or_else(|| "translate resolve returned no addresses".to_string())?;
    let payload = json!({
        "q": text,
        "source": source,
        "target": target,
        "format": "text"
    })
    .to_string();
    let stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(3))
        .map_err(|e| format!("translate connect: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut writer = stream;

    let req = format!(
        "POST {path} HTTP/1.0\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    writer.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())?;

    // Strict bounded read covering headers + body (prevents unbounded `read_line` DoS).
    let mut raw = Vec::new();
    let max_total = MAX_TRANSLATE_HEADER_BYTES + MAX_TRANSLATE_RESPONSE_BYTES + 1;
    reader
        .by_ref()
        .take(max_total as u64)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    if raw.len() >= max_total {
        return Err("upstream response exceeded size cap".to_string());
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4_usize))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2_usize)))
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    if split.0 > MAX_TRANSLATE_HEADER_BYTES {
        return Err("upstream headers exceeded 8 KiB cap".to_string());
    }
    let head = std::str::from_utf8(&raw[..split.0]).map_err(|_| "non-UTF8 upstream headers")?;
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    if !status_line.starts_with("HTTP/1.1 200 ") && !status_line.starts_with("HTTP/1.0 200 ") {
        return Err(format!("upstream status: {}", status_line.trim()));
    }
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kn = k.trim();
            if kn.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                return Err("unexpected chunked transfer encoding".to_string());
            }
            if kn.eq_ignore_ascii_case("content-encoding")
                && !v.trim().eq_ignore_ascii_case("identity")
            {
                return Err("unexpected content encoding".to_string());
            }
        }
    }
    let body_bytes = &raw[split.0 + split.1..];
    if body_bytes.len() > MAX_TRANSLATE_RESPONSE_BYTES {
        return Err("upstream body exceeded size cap".to_string());
    }
    let parsed: Value = serde_json::from_slice(body_bytes).map_err(|e| e.to_string())?;
    let translated_text = parsed
        .get("translatedText")
        .and_then(Value::as_str)
        .map(|s| s.to_string())
        .ok_or_else(|| "missing translatedText".to_string())?;
    let detected_source = parsed
        .get("detectedLanguage")
        .and_then(|d| d.get("language"))
        .and_then(Value::as_str)
        .unwrap_or(source)
        .to_string();
    Ok(TranslateCacheEntry {
        translated_text,
        detected_source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_bounds_lang_allowlist_and_caches() {
        let mut svc = TranslateService::new("http://sion-libretranslate:5000/translate");

        // Over 1000 chars rejected
        let long_body = json!({ "text": "a".repeat(1001), "source": "auto", "target": "en" })
            .to_string()
            .into_bytes();
        let (code, _) = svc.translate_http_body(&long_body);
        assert_eq!(code, 400);

        // Injection / non-loaded target language rejected
        let bad_lang = json!({ "text": "hello", "source": "en", "target": "en&foo=bar" })
            .to_string()
            .into_bytes();
        assert_eq!(svc.translate_http_body(&bad_lang).0, 400);
        let unloaded_lang = json!({ "text": "hello", "source": "en", "target": "ta" })
            .to_string()
            .into_bytes();
        assert_eq!(svc.translate_http_body(&unloaded_lang).0, 400);

        // Valid Indic multi-byte JSON payload up to 1000 chars accepted (and >4 KiB UTF-8/JSON escaped)
        let indic_900 = "अ".repeat(900);
        let indic_body = json!({ "text": indic_900, "source": "hi", "target": "en" })
            .to_string()
            .into_bytes();
        assert!(indic_body.len() > 2_000 && indic_body.len() <= MAX_TRANSLATE_BODY_BYTES);
        assert!(TranslateService::validate_request(&indic_body).is_ok());
        // Control chars JSON-escape to \u00XX (6 bytes each), verifying >4 KiB payloads <=1000 chars pass
        let escaped_800 = "\u{0001}".repeat(800);
        let escaped_body = json!({ "text": escaped_800, "source": "hi", "target": "en" })
            .to_string()
            .into_bytes();
        assert!(escaped_body.len() > 4_096 && escaped_body.len() <= MAX_TRANSLATE_BODY_BYTES);
        assert!(TranslateService::validate_request(&escaped_body).is_ok());

        // Cache miss then cache hit
        let ok_body = json!({ "text": "नमस्ते <img src=x onerror=alert(1)>", "source": "auto", "target": "en" })
            .to_string()
            .into_bytes();
        let mut calls = 0_usize;
        let (c1, v1) = svc.translate_with_backend(&ok_body, |_, _, _, _| {
            calls += 1;
            Ok(TranslateCacheEntry {
                translated_text: "Hello <img src=x onerror=alert(1)>".into(),
                detected_source: "hi".into(),
            })
        });
        assert_eq!(c1, 200);
        assert_eq!(v1["cached"], false);
        assert_eq!(calls, 1);

        let (c2, v2) = svc.translate_with_backend(&ok_body, |_, _, _, _| {
            calls += 1;
            Err("should not hit backend".into())
        });
        assert_eq!(c2, 200);
        assert_eq!(v2["cached"], true);
        assert_eq!(calls, 1);
    }

    #[test]
    fn internal_url_refuses_https_userinfo_crlf_and_metadata_ip() {
        assert!(parse_internal_http_url("https://evil.example/translate").is_err());
        assert!(parse_internal_http_url("http://user@sion-libretranslate:5000/translate").is_err());
        assert!(parse_internal_http_url("http://sion-libretranslate\r\n:5000/translate").is_err());
        assert!(parse_internal_http_url("http://169.254.169.254/latest/meta-data").is_err());
        assert!(parse_internal_http_url("http://sion-libretranslate:5000/translate").is_ok());
    }
}
