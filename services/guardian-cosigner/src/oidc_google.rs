//! Privacy-first Google OIDC ID-token verifier (`RS256` via `ring` — zero vulnerable `rsa` crate).
//!
//! Enforces:
//! - Strict `alg == "RS256"`, `typ` absent or `"JWT"`, bounded token length (`<= 8192` bytes).
//! - Real RSA PKCS#1 v1.5 SHA-256 signature verification against pinned/fetched Google JWKS (`kid`).
//! - Exact `iss`, `aud` (or array containing `aud` with matching `azp`), `exp`, `iat`, `sub`, and
//!   constant-time `nonce` matching.
//! - Zero PII persisted: callers derive a keyed HMAC commitment from `(iss, sub)` and discard `sub`.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

pub const MAX_ID_TOKEN_BYTES: usize = 8_192;
pub const MAX_JWKS_RESPONSE_BYTES: usize = 65_536;
pub const MAX_JWKS_KEYS: usize = 32;
pub const GOOGLE_JWKS_HOST: &str = "www.googleapis.com";
pub const GOOGLE_JWKS_PATH: &str = "/oauth2/v3/certs";
pub const GOOGLE_JWKS_TTL_SECS: i64 = 3600;
pub const GOOGLE_JWKS_REFRESH_COOLDOWN_SECS: i64 = 60;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GoogleRsaJwk {
    pub kid: String,
    pub kty: String,
    pub n: String,
    pub e: String,
    #[serde(default)]
    pub alg: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGoogleClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub nonce: String,
    pub iat: i64,
    pub exp: i64,
}

/// Extracts the JWT header `kid` without trusting any claim (used only as a JWKS refresh hint).
pub fn peek_jwt_kid(id_token: &str) -> Option<String> {
    if id_token.len() > MAX_ID_TOKEN_BYTES {
        return None;
    }
    let header_b64 = id_token.split('.').next()?;
    let header_bytes = URL_SAFE_NO_PAD.decode(header_b64).ok()?;
    let hdr: Value = serde_json::from_slice(&header_bytes).ok()?;
    let kid = hdr.get("kid").and_then(Value::as_str)?;
    if kid.is_empty() || kid.len() > 128 || !kid.is_ascii() {
        return None;
    }
    Some(kid.to_string())
}

/// Parses Google's `{"keys":[...]}` JWKS JSON or a raw `[...]` array into validated RSA JWKs.
pub fn parse_google_jwks_json(raw: &str) -> Result<Vec<GoogleRsaJwk>, &'static str> {
    let val: Value = serde_json::from_str(raw).map_err(|_| "invalid JWKS JSON")?;
    let arr = if let Some(keys) = val.get("keys").and_then(Value::as_array) {
        keys
    } else if let Some(direct) = val.as_array() {
        direct
    } else {
        return Err("JWKS missing keys array");
    };
    let mut out = Vec::new();
    for item in arr.iter().take(MAX_JWKS_KEYS) {
        let Ok(jwk) = serde_json::from_value::<GoogleRsaJwk>(item.clone()) else {
            continue;
        };
        if jwk.kty != "RSA" || jwk.kid.is_empty() || jwk.kid.len() > 128 || !jwk.kid.is_ascii() {
            continue;
        }
        if let Some(ref alg) = jwk.alg {
            if alg != "RS256" {
                continue;
            }
        }
        let Ok(n) = URL_SAFE_NO_PAD.decode(jwk.n.trim()) else {
            continue;
        };
        let Ok(e) = URL_SAFE_NO_PAD.decode(jwk.e.trim()) else {
            continue;
        };
        if !(256..=1024).contains(&n.len()) || !(1..=8).contains(&e.len()) {
            continue;
        }
        out.push(jwk);
    }
    if out.is_empty() {
        return Err("no usable RSA RS256 JWKs found");
    }
    Ok(out)
}

/// Cryptographically verifies a Google OIDC `id_token` using RS256 (`ring`) and strict claims checks.
pub fn verify_google_rs256_id_token(
    id_token: &str,
    expected_client_id: &str,
    expected_issuer: &str,
    expected_nonce: &str,
    jwks: &[GoogleRsaJwk],
    now_utc: i64,
) -> Result<VerifiedGoogleClaims, (u16, &'static str)> {
    let tok = id_token.trim();
    if tok.is_empty() || tok.len() > MAX_ID_TOKEN_BYTES {
        return Err((401, "invalid ID token length"));
    }
    if expected_client_id.is_empty() || expected_nonce.len() < 16 {
        return Err((503, "Google Sign-In verifier misconfigured"));
    }
    let mut parts = tok.split('.');
    let Some(hdr_b64) = parts.next() else {
        return Err((401, "malformed JWT"));
    };
    let Some(pay_b64) = parts.next() else {
        return Err((401, "malformed JWT"));
    };
    let Some(sig_b64) = parts.next() else {
        return Err((401, "malformed JWT"));
    };
    if parts.next().is_some() {
        return Err((401, "malformed JWT segment count"));
    }
    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64)
        .map_err(|_| (401, "invalid JWT header base64"))?;
    let pay_bytes = URL_SAFE_NO_PAD
        .decode(pay_b64)
        .map_err(|_| (401, "invalid JWT payload base64"))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| (401, "invalid JWT signature base64"))?;

    let hdr: Value =
        serde_json::from_slice(&hdr_bytes).map_err(|_| (401, "invalid JWT header JSON"))?;
    if hdr.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err((401, "JWT alg must be RS256"));
    }
    if let Some(typ) = hdr.get("typ").and_then(Value::as_str) {
        if !typ.eq_ignore_ascii_case("JWT") {
            return Err((401, "JWT typ must be JWT"));
        }
    }
    let kid = hdr
        .get("kid")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128 && s.is_ascii())
        .ok_or((401, "JWT missing valid kid"))?;

    let jwk = jwks
        .iter()
        .find(|k| k.kid == kid && k.kty == "RSA")
        .ok_or((401, "JWT signing key not recognized"))?;

    let n_bytes = URL_SAFE_NO_PAD
        .decode(jwk.n.trim())
        .map_err(|_| (401, "invalid JWK modulus"))?;
    let e_bytes = URL_SAFE_NO_PAD
        .decode(jwk.e.trim())
        .map_err(|_| (401, "invalid JWK exponent"))?;
    if !(256..=1024).contains(&n_bytes.len()) || !(1..=8).contains(&e_bytes.len()) {
        return Err((401, "JWK RSA key size out of bounds"));
    }

    let signing_input_len = hdr_b64.len() + 1 + pay_b64.len();
    let signing_input = &tok.as_bytes()[..signing_input_len];
    let rsa_pub = RsaPublicKeyComponents {
        n: &n_bytes,
        e: &e_bytes,
    };
    rsa_pub
        .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, &sig_bytes)
        .map_err(|_| (401, "JWT RS256 signature verification failed"))?;

    let claims: Value =
        serde_json::from_slice(&pay_bytes).map_err(|_| (401, "invalid JWT claims JSON"))?;
    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or((401, "JWT missing iss"))?;
    let iss_ok = if expected_issuer == "https://accounts.google.com" {
        iss == "https://accounts.google.com" || iss == "accounts.google.com"
    } else {
        iss == expected_issuer
    };
    if !iss_ok {
        return Err((401, "JWT issuer mismatch"));
    }

    let aud_ok = match claims.get("aud") {
        Some(Value::String(s)) => s == expected_client_id,
        Some(Value::Array(arr)) => {
            let contains = arr
                .iter()
                .any(|v| v.as_str() == Some(expected_client_id));
            let azp_ok = claims
                .get("azp")
                .and_then(Value::as_str)
                .is_some_and(|a| a == expected_client_id);
            contains && azp_ok
        }
        _ => false,
    };
    if !aud_ok {
        return Err((401, "JWT audience mismatch"));
    }

    let iat = claims
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or((401, "JWT missing iat"))?;
    let exp = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or((401, "JWT missing exp"))?;
    if exp <= now_utc || iat > now_utc + 120 || iat < now_utc - 3600 || exp <= iat || exp - iat > 7200 {
        return Err((401, "JWT expired or invalid lifetime"));
    }

    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or((401, "JWT missing valid sub"))?;

    let nonce = claims
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or((401, "JWT missing nonce"))?;
    if nonce.len() != expected_nonce.len()
        || !bool::from(nonce.as_bytes().ct_eq(expected_nonce.as_bytes()))
    {
        return Err((401, "JWT nonce mismatch"));
    }

    Ok(VerifiedGoogleClaims {
        iss: iss.to_string(),
        sub: sub.to_string(),
        aud: expected_client_id.to_string(),
        nonce: nonce.to_string(),
        iat,
        exp,
    })
}

fn decode_http_chunked(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    loop {
        let rem = &body[pos..];
        let Some(crlf) = rem.windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunk size".to_string());
        };
        let size_line = std::str::from_utf8(&rem[..crlf])
            .map_err(|_| "invalid chunk size utf8".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| "invalid chunk size hex".to_string())?;
        pos = pos
            .checked_add(crlf)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| "chunk offset overflow".to_string())?;
        if chunk_len == 0 {
            let tail = &body[pos..];
            if tail == b"\r\n" || tail.ends_with(b"\r\n\r\n") {
                return Ok(out);
            }
            return Err("truncated chunk terminator".to_string());
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| "chunk length overflow".to_string())?;
        let next_total = out
            .len()
            .checked_add(chunk_len)
            .ok_or_else(|| "chunk size overflow".to_string())?;
        if end > body.len() || next_total > MAX_JWKS_RESPONSE_BYTES {
            return Err("chunk exceeds bounds".to_string());
        }
        out.extend_from_slice(&body[pos..end]);
        pos = end;
        if !body[pos..].starts_with(b"\r\n") {
            return Err("missing chunk CRLF".to_string());
        }
        pos = pos
            .checked_add(2)
            .ok_or_else(|| "chunk offset overflow".to_string())?;
    }
}

/// Fetches Google's live OAuth2 RSA public JWKS strictly from `https://www.googleapis.com/oauth2/v3/certs`.
pub async fn fetch_google_jwks_https() -> Result<Vec<GoogleRsaJwk>, String> {
    let fut = async {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS versions: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let tcp = tokio::net::TcpStream::connect((GOOGLE_JWKS_HOST, 443))
            .await
            .map_err(|e| format!("JWKS tcp: {e}"))?;
        let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(GOOGLE_JWKS_HOST)
            .map_err(|_| "invalid JWKS server name".to_string())?;
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("JWKS tls: {e}"))?;
        let req = format!(
            "GET {GOOGLE_JWKS_PATH} HTTP/1.1\r\nHost: {GOOGLE_JWKS_HOST}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("JWKS write: {e}"))?;
        tls.flush().await.map_err(|e| format!("JWKS flush: {e}"))?;

        let mut buf = Vec::with_capacity(8192);
        let mut tmp = [0_u8; 4096];
        let mut eof_unexpected = false;
        loop {
            match tls.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() + n > MAX_JWKS_RESPONSE_BYTES {
                        return Err("JWKS response exceeded 64 KiB cap".to_string());
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => {
                    // Google Front End closes TLS without close_notify on Connection: close;
                    // framing is strictly validated below (chunk terminator or Content-Length).
                    eof_unexpected = true;
                    break;
                }
                Err(e) => {
                    return Err(format!("JWKS read ({:?}): {e}", e.kind()));
                }
            }
        }
        let Some(sep) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err("JWKS missing HTTP headers".to_string());
        };
        let head = std::str::from_utf8(&buf[..sep]).map_err(|_| "JWKS header utf8".to_string())?;
        let status_line = head.lines().next().unwrap_or("");
        if !(status_line.starts_with("HTTP/1.1 200 ") || status_line.starts_with("HTTP/1.0 200 ")) {
            return Err(format!("JWKS HTTP status rejected: {status_line}"));
        }
        let is_chunked = head
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
        let raw_body = &buf[sep + 4..];
        let body_bytes = if is_chunked {
            decode_http_chunked(raw_body)?
        } else {
            if let Some(cl_line) = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
            {
                let cl_str = cl_line.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
                let expected_len = cl_str
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length".to_string())?;
                if raw_body.len() != expected_len {
                    return Err("truncated JWKS body".to_string());
                }
            } else if eof_unexpected {
                return Err("unframed JWKS body terminated with UnexpectedEof".to_string());
            }
            raw_body.to_vec()
        };
        let body_str = std::str::from_utf8(&body_bytes).map_err(|_| "JWKS body utf8".to_string())?;
        parse_google_jwks_json(body_str).map_err(str::to_string)
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), fut)
        .await
        .map_err(|_| "JWKS fetch timed out".to_string())?
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{KeyPair, RsaKeyPair, RSA_PKCS1_SHA256};

    pub(crate) fn make_test_rsa_der() -> (Vec<u8>, GoogleRsaJwk) {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("sion-oidc-test-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pem = dir.join("k.pem");
        let der = dir.join("k.der");
        let pub_der = dir.join("pub.der");
        assert!(std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", pem.to_str().unwrap()])
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("openssl")
            .args(["pkcs8", "-topk8", "-nocrypt", "-inform", "PEM", "-outform", "DER", "-in", pem.to_str().unwrap(), "-out", der.to_str().unwrap()])
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("openssl")
            .args(["rsa", "-in", pem.to_str().unwrap(), "-pubout", "-outform", "DER", "-out", pub_der.to_str().unwrap()])
            .status()
            .unwrap()
            .success());
        let pkcs8 = std::fs::read(&der).unwrap();
        let spki = std::fs::read(&pub_der).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        // Extract raw modulus (256 B) and exponent (3 B) from SubjectPublicKeyInfo via ring RsaKeyPair public_key
        let kp = RsaKeyPair::from_pkcs8(&pkcs8).unwrap();
        let pub_bytes = kp.public_key().as_ref();
        // Parse ASN.1 DER SEQUENCE { INTEGER n, INTEGER e } from RSAPublicKey bytes
        assert_eq!(pub_bytes[0], 0x30);
        let mut idx = 1_usize;
        let _seq_len = if pub_bytes[idx] & 0x80 != 0 {
            let nbytes = (pub_bytes[idx] & 0x7f) as usize;
            idx += 1 + nbytes;
            0
        } else {
            idx += 1;
            0
        };
        assert_eq!(pub_bytes[idx], 0x02);
        idx += 1;
        let n_len = if pub_bytes[idx] & 0x80 != 0 {
            let nb = (pub_bytes[idx] & 0x7f) as usize;
            let mut l = 0_usize;
            for b in &pub_bytes[idx + 1..idx + 1 + nb] {
                l = (l << 8) | (*b as usize);
            }
            idx += 1 + nb;
            l
        } else {
            let l = pub_bytes[idx] as usize;
            idx += 1;
            l
        };
        let mut n = &pub_bytes[idx..idx + n_len];
        if n[0] == 0 {
            n = &n[1..];
        }
        idx += n_len;
        assert_eq!(pub_bytes[idx], 0x02);
        let e_len = pub_bytes[idx + 1] as usize;
        let e = &pub_bytes[idx + 2..idx + 2 + e_len];
        let _ = spki;
        (
            pkcs8,
            GoogleRsaJwk {
                kid: "test-kid-1".to_string(),
                kty: "RSA".to_string(),
                n: URL_SAFE_NO_PAD.encode(n),
                e: URL_SAFE_NO_PAD.encode(e),
                alg: Some("RS256".to_string()),
            },
        )
    }

    pub(crate) fn sign_jwt(pkcs8: &[u8], header: Value, claims: Value) -> String {
        let kp = RsaKeyPair::from_pkcs8(pkcs8).unwrap();
        let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let input = format!("{h_b64}.{p_b64}");
        let mut sig = vec![0_u8; kp.public().modulus_len()];
        kp.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), input.as_bytes(), &mut sig)
            .unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(&sig))
    }

    #[test]
    fn rs256_id_token_valid_and_rejects_self_attacks() {
        let (pkcs8, jwk) = make_test_rsa_der();
        let (_other_pkcs8, other_jwk) = make_test_rsa_der();
        let now = 1_800_000_000_i64;
        let client_id = "123456-abc.apps.googleusercontent.com";
        let nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let hdr = serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": "test-kid-1"});
        let valid_claims = serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": client_id,
            "sub": "109876543210987654321",
            "nonce": nonce,
            "iat": now - 10,
            "exp": now + 300,
        });
        let jwt = sign_jwt(&pkcs8, hdr.clone(), valid_claims.clone());
        let ok = verify_google_rs256_id_token(&jwt, client_id, "https://accounts.google.com", nonce, &[jwk.clone()], now)
            .expect("valid RS256 token must verify");
        assert_eq!(ok.sub, "109876543210987654321");
        assert_eq!(peek_jwt_kid(&jwt).as_deref(), Some("test-kid-1"));

        // alg: none rejected
        let none_jwt = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none","kid":"test-kid-1"}"#),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&valid_claims).unwrap())
        );
        assert!(verify_google_rs256_id_token(&none_jwt, client_id, "https://accounts.google.com", nonce, &[jwk.clone()], now).is_err());

        // Wrong RSA key rejected
        assert!(verify_google_rs256_id_token(&jwt, client_id, "https://accounts.google.com", nonce, &[other_jwk], now).is_err());

        // Tampered payload rejected
        let mut parts: Vec<String> = jwt.split('.').map(str::to_string).collect();
        let mut evil_c = valid_claims.clone();
        evil_c["sub"] = serde_json::json!("evil-sub");
        parts[1] = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&evil_c).unwrap());
        assert!(verify_google_rs256_id_token(&parts.join("."), client_id, "https://accounts.google.com", nonce, &[jwk.clone()], now).is_err());

        // Wrong aud, iss, exp, future iat, wrong nonce all rejected
        for mut bad_c in [
            { let mut c = valid_claims.clone(); c["aud"] = serde_json::json!("other.apps.googleusercontent.com"); c },
            { let mut c = valid_claims.clone(); c["iss"] = serde_json::json!("https://evil.example"); c },
            { let mut c = valid_claims.clone(); c["exp"] = serde_json::json!(now - 1); c },
            { let mut c = valid_claims.clone(); c["iat"] = serde_json::json!(now + 500); c },
            { let mut c = valid_claims.clone(); c["nonce"] = serde_json::json!("ffffffffffffffffffffffffffffffff"); c },
        ] {
            let bad_jwt = sign_jwt(&pkcs8, hdr.clone(), bad_c.take());
            assert!(verify_google_rs256_id_token(&bad_jwt, client_id, "https://accounts.google.com", nonce, &[jwk.clone()], now).is_err());
        }
    }

    #[test]
    fn decode_http_chunked_enforces_crlf_and_terminator() {
        let valid = b"5\r\n{\"a\":\r\n4\r\n123}\r\n0\r\n\r\n";
        assert_eq!(decode_http_chunked(valid).unwrap(), br#"{"a":123}"#);

        // Truncated: missing terminating 0\r\n\r\n
        assert!(decode_http_chunked(b"5\r\n{\"a\":\r\n0\r\n").is_err());
        assert!(decode_http_chunked(b"5\r\n{\"a\":\r\n").is_err());
        // Missing trailing \r\n after chunk data
        assert!(decode_http_chunked(b"5\r\n{\"a\":X\r\n0\r\n\r\n").is_err());
        // Trailer header ending in \r\n\r\n is valid
        let with_trailer = b"2\r\n{}\r\n0\r\nX-Test: 1\r\n\r\n";
        assert_eq!(decode_http_chunked(with_trailer).unwrap(), b"{}");
        // Huge chunk length must fail cleanly without overflow/panic
        assert!(decode_http_chunked(b"ffffffffffffffff\r\n{}\r\n0\r\n\r\n").is_err());
        // Trailing garbage past terminator rejected
        assert!(decode_http_chunked(b"2\r\n{}\r\n0\r\n\r\nextra").is_err());
    }
}
