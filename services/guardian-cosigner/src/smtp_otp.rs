//! Built-in Gmail / SMTPS Email OTP verification store & sender (zero Cloudflare Zero Trust).
//! - Privacy-preserving: raw email addresses are NEVER persisted — only salted SHA-256 digests.
//! - Fail-closed: returns explicit 503 when `SION_SMTP_USER` / `SION_SMTP_APP_PASSWORD` are unset.
//! - Strict header-injection defense: rejects CR/LF, angle brackets, quotes, control chars, >254 bytes.
//! - Constant-time SHA-256 code verification, 10-minute TTL, max 3 requests / 10 min, max 5 attempts.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

type HmacSha256 = Hmac<Sha256>;

pub const OTP_TTL_SECS: i64 = 600;
pub const OTP_MAX_PENDING: usize = 2048;
pub const OTP_MAX_REQUESTS_PER_WINDOW: u32 = 3;
pub const OTP_MAX_VERIFY_ATTEMPTS: u32 = 5;
pub const SIGNUP_PROOF_TTL_SECS: i64 = 1800; // 30 minutes
pub const ADMIN_SESSION_TTL_SECS: i64 = 43_200; // 12 hours

#[derive(Debug, Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub app_password: String,
    pub from_addr: String,
    pub admin_emails: Vec<String>,
}

impl SmtpConfig {
    pub fn from_env() -> Self {
        let host = std::env::var("SION_SMTP_HOST").unwrap_or_else(|_| "smtp.gmail.com".to_string());
        let port = std::env::var("SION_SMTP_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(465);
        let user = std::env::var("SION_SMTP_USER").unwrap_or_default().trim().to_string();
        let app_password = std::env::var("SION_SMTP_APP_PASSWORD")
            .unwrap_or_default()
            .replace(' ', "")
            .trim()
            .to_string();
        let from_addr = std::env::var("SION_SMTP_FROM")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| user.clone());
        let raw_admins = std::env::var("SION_ADMIN_EMAILS").unwrap_or_default();
        let admin_emails = raw_admins
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| validate_email_strict(s).is_ok())
            .collect();
        Self {
            host,
            port,
            user,
            app_password,
            from_addr,
            admin_emails,
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.user.is_empty() && !self.app_password.is_empty() && validate_email_strict(&self.from_addr).is_ok()
    }

    pub fn is_admin_email(&self, email_lower: &str) -> bool {
        self.admin_emails.iter().any(|a| a == email_lower)
    }
}

/// Strict email allowlist rejecting SMTP header-injection characters.
pub fn validate_email_strict(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim().to_lowercase();
    if trimmed.is_empty() || trimmed.len() > 254 {
        return Err("Please enter a valid email address.");
    }
    if trimmed.bytes().any(|b| {
        b <= 0x20 || b == 0x7f || matches!(b, b'\r' | b'\n' | b'<' | b'>' | b'"' | b',' | b';' | b'\\')
    }) {
        return Err("Email contains invalid characters.");
    }
    let parts: Vec<&str> = trimmed.split('@').collect();
    if parts.len() != 2 {
        return Err("Please enter a valid email address.");
    }
    let (local, domain) = (parts[0], parts[1]);
    if local.is_empty() || local.len() > 64 || domain.len() < 3 || !domain.contains('.') {
        return Err("Please enter a valid email address.");
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return Err("Please enter a valid email domain.");
    }
    Ok(trimmed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpPurpose {
    Signup,
    Admin,
}

impl OtpPurpose {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_lowercase().as_str() {
            "signup" => Some(Self::Signup),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Signup => "signup",
            Self::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone)]
struct PendingOtp {
    code_sha256: [u8; 32],
    purpose: OtpPurpose,
    expires_at_utc: i64,
    attempts: u32,
}

#[derive(Debug, Clone)]
struct ReqWindow {
    started_at_utc: i64,
    count: u32,
}

pub struct EmailOtpStore {
    salt: [u8; 32],
    hmac_key: [u8; 32],
    pending: BTreeMap<[u8; 32], PendingOtp>,
    windows: BTreeMap<[u8; 32], ReqWindow>,
}

impl EmailOtpStore {
    pub fn new(hmac_key: [u8; 32]) -> Result<Self, &'static str> {
        let mut salt = [0_u8; 32];
        getrandom::fill(&mut salt).map_err(|_| "entropy failed")?;
        Ok(Self {
            salt,
            hmac_key,
            pending: BTreeMap::new(),
            windows: BTreeMap::new(),
        })
    }

    fn email_key(&self, email_lower: &str, purpose: OtpPurpose) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.salt);
        h.update(purpose.as_str().as_bytes());
        h.update(b":");
        h.update(email_lower.as_bytes());
        h.finalize().into()
    }

    fn code_digest(&self, key: &[u8; 32], code: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.salt);
        h.update(key);
        h.update(code.as_bytes());
        h.finalize().into()
    }

    pub fn prune(&mut self, now_utc: i64) {
        self.pending.retain(|_, v| v.expires_at_utc > now_utc);
        self.windows.retain(|_, w| now_utc - w.started_at_utc < OTP_TTL_SECS);
    }

    pub fn issue_code(&mut self, email_lower: &str, purpose: OtpPurpose, now_utc: i64) -> Result<String, (u16, &'static str)> {
        self.prune(now_utc);
        let key = self.email_key(email_lower, purpose);
        if let Some(w) = self.windows.get_mut(&key) {
            if now_utc - w.started_at_utc < OTP_TTL_SECS {
                if w.count >= OTP_MAX_REQUESTS_PER_WINDOW {
                    return Err((429, "Too many verification codes requested — wait 10 minutes and try again."));
                }
                w.count += 1;
            } else {
                w.started_at_utc = now_utc;
                w.count = 1;
            }
        } else {
            if self.windows.len() >= OTP_MAX_PENDING {
                return Err((503, "Verification service is busy — please try again shortly."));
            }
            self.windows.insert(key, ReqWindow { started_at_utc: now_utc, count: 1 });
        }

        if self.pending.len() >= OTP_MAX_PENDING && !self.pending.contains_key(&key) {
            return Err((503, "Verification queue full — please try again shortly."));
        }
        let mut rbytes = [0_u8; 4];
        getrandom::fill(&mut rbytes).map_err(|_| (500, "Could not generate verification code."))?;
        let code_num = u32::from_be_bytes(rbytes) % 1_000_000;
        let code = format!("{code_num:06}");
        let code_sha256 = self.code_digest(&key, &code);
        self.pending.insert(
            key,
            PendingOtp {
                code_sha256,
                purpose,
                expires_at_utc: now_utc + OTP_TTL_SECS,
                attempts: 0,
            },
        );
        Ok(code)
    }

    pub fn verify_code(&mut self, email_lower: &str, code: &str, purpose: OtpPurpose, now_utc: i64) -> Result<String, (u16, &'static str)> {
        self.prune(now_utc);
        let clean_code = code.trim();
        if clean_code.len() != 6 || !clean_code.bytes().all(|b| b.is_ascii_digit()) {
            return Err((400, "Enter the 6-digit verification code from your email."));
        }
        let key = self.email_key(email_lower, purpose);
        let expected_digest = self.code_digest(&key, clean_code);
        let Some(entry) = self.pending.get_mut(&key) else {
            return Err((401, "Verification code expired or not found — request a new one."));
        };
        if entry.purpose != purpose || now_utc > entry.expires_at_utc {
            self.pending.remove(&key);
            return Err((401, "Verification code expired — request a new one."));
        }
        if entry.attempts >= OTP_MAX_VERIFY_ATTEMPTS {
            self.pending.remove(&key);
            return Err((429, "Too many wrong attempts — request a new verification code."));
        }
        if entry.code_sha256.ct_eq(&expected_digest).unwrap_u8() != 1 {
            entry.attempts += 1;
            if entry.attempts >= OTP_MAX_VERIFY_ATTEMPTS {
                self.pending.remove(&key);
                return Err((429, "Too many wrong attempts — request a new verification code."));
            }
            return Err((401, "Incorrect verification code. Please check your email and try again."));
        }
        // Single-use consumption
        self.pending.remove(&key);
        let ttl = if purpose == OtpPurpose::Admin {
            ADMIN_SESSION_TTL_SECS
        } else {
            SIGNUP_PROOF_TTL_SECS
        };
        let exp = now_utc + ttl;
        let email_prefix = hex::encode(&key[..8]);
        let payload = format!("{}.{}.{}", purpose.as_str(), exp, email_prefix);
        let sig = self.sign_token(&payload);
        Ok(format!("{payload}.{sig}"))
    }

    pub fn verify_signed_token(&self, token: &str, expected_purpose: OtpPurpose, now_utc: i64) -> bool {
        let parts: Vec<&str> = token.trim().split('.').collect();
        if parts.len() != 4 {
            return false;
        }
        if parts[0] != expected_purpose.as_str() {
            return false;
        }
        let Ok(exp) = parts[1].parse::<i64>() else {
            return false;
        };
        if exp < now_utc {
            return false;
        }
        if parts[2].len() != 16 || !parts[2].bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let payload = format!("{}.{}.{}", parts[0], parts[1], parts[2]);
        let want_sig = self.sign_token(&payload);
        let got_bytes = parts[3].as_bytes();
        let want_bytes = want_sig.as_bytes();
        got_bytes.len() == want_bytes.len() && got_bytes.ct_eq(want_bytes).unwrap_u8() == 1
    }

    /// Issues a time-limited HMAC-signed `signup` proof token after ALTCHA PoW succeeds and
    /// email OTP delivery is unavailable (e.g. Resend daily 100-email quota reached).
    /// Strictly scoped to `OtpPurpose::Signup` — never valid for `OtpPurpose::Admin`.
    pub fn issue_altcha_fallback_token(&self, email_lower: &str, now_utc: i64) -> (String, String) {
        let key = self.email_key(email_lower, OtpPurpose::Signup);
        let exp = now_utc + SIGNUP_PROOF_TTL_SECS;
        let email_prefix = hex::encode(&key[..8]);
        let payload = format!("{}.{}.{}", OtpPurpose::Signup.as_str(), exp, email_prefix);
        let sig = self.sign_token(&payload);
        (format!("{payload}.{sig}"), email_prefix)
    }

    /// Issues a signed signup proof token bound strictly to a blinded identity commitment hex
    /// (zero email address ever touched or stored).
    pub fn issue_signup_proof_for_commitment(&self, commitment_hex: &str, now_utc: i64) -> (String, String) {
        let exp = now_utc + SIGNUP_PROOF_TTL_SECS;
        let prefix: String = commitment_hex.chars().take(16).collect();
        let payload = format!("{}.{}.{}", OtpPurpose::Signup.as_str(), exp, prefix);
        let sig = self.sign_token(&payload);
        (format!("{payload}.{sig}"), prefix)
    }

    fn sign_token(&self, payload: &str) -> String {
        let Ok(mut mac) = HmacSha256::new_from_slice(&self.hmac_key) else {
            return String::new();
        };
        mac.update(b"SION-OTP-TOKEN-V1:");
        mac.update(payload.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

async fn read_smtp_reply<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Result<(u16, String), String> {
    use tokio::io::AsyncReadExt;
    const MAX_SMTP_LINE_BYTES: u64 = 4096;
    let mut last_line = String::new();
    let mut code = 0_u16;
    for _ in 0..32 {
        last_line.clear();
        let mut bounded = reader.take(MAX_SMTP_LINE_BYTES);
        let n = bounded
            .read_line(&mut last_line)
            .await
            .map_err(|e| format!("SMTP read: {e}"))?;
        if n == 0 {
            return Err("SMTP connection closed unexpectedly".to_string());
        }
        if n as u64 >= MAX_SMTP_LINE_BYTES && !last_line.ends_with('\n') {
            return Err("SMTP reply line exceeded 4096 byte limit".to_string());
        }
        if last_line.len() >= 3 {
            code = last_line[..3].parse::<u16>().unwrap_or(0);
        }
        // Multi-line SMTP responses use '-' at index 3; final line uses ' ' or EOL.
        if last_line.as_bytes().get(3) != Some(&b'-') {
            return Ok((code, last_line.trim().to_string()));
        }
    }
    Err("SMTP reply exceeded line limit".to_string())
}

/// Sends a 6-digit verification code over SMTPS (implicit TLS, port 465 by default, e.g. Gmail).
pub async fn send_smtp_otp_email(
    cfg: &SmtpConfig,
    to_email: &str,
    code: &str,
    purpose: OtpPurpose,
) -> Result<(), String> {
    if !cfg.is_configured() {
        return Err("Email delivery is temporarily unavailable.".to_string());
    }
    let clean_to = validate_email_strict(to_email).map_err(|e| e.to_string())?;
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid OTP code format".to_string());
    }

    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name = ServerName::try_from(cfg.host.clone()).map_err(|_| "Invalid SMTP host".to_string())?;

    let send_fut = async {
        let tcp = TcpStream::connect((cfg.host.as_str(), cfg.port))
            .await
            .map_err(|e| format!("SMTP connect failed: {e}"))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("SMTP TLS failed: {e}"))?;
        let (read_half, mut write_half) = tokio::io::split(tls);
        let mut reader = BufReader::new(read_half);

        let (c, msg) = read_smtp_reply(&mut reader).await?;
        if c != 220 {
            return Err(format!("SMTP greeting rejected ({c}): {msg}"));
        }
        write_half.write_all(b"EHLO sion.siranetwork.org\r\n").await.map_err(|e| e.to_string())?;
        write_half.flush().await.map_err(|e| e.to_string())?;
        let (c, msg) = read_smtp_reply(&mut reader).await?;
        if c != 250 {
            return Err(format!("SMTP EHLO rejected ({c}): {msg}"));
        }

        // AUTH PLAIN \0user\0app_password
        let auth_raw = format!("\0{}\0{}", cfg.user, cfg.app_password);
        let auth_b64 = BASE64.encode(auth_raw.as_bytes());
        write_half.write_all(format!("AUTH PLAIN {auth_b64}\r\n").as_bytes()).await.map_err(|e| e.to_string())?;
        write_half.flush().await.map_err(|e| e.to_string())?;
        let (c, msg) = read_smtp_reply(&mut reader).await?;
        if c != 235 {
            return Err(format!("SMTP auth rejected ({c}): {msg}"));
        }

        write_half.write_all(format!("MAIL FROM:<{}>\r\n", cfg.from_addr).as_bytes()).await.map_err(|e| e.to_string())?;
        write_half.flush().await.map_err(|e| e.to_string())?;
        let (c, _) = read_smtp_reply(&mut reader).await?;
        if c != 250 {
            return Err(format!("SMTP MAIL FROM rejected ({c})"));
        }

        write_half.write_all(format!("RCPT TO:<{clean_to}>\r\n").as_bytes()).await.map_err(|e| e.to_string())?;
        write_half.flush().await.map_err(|e| e.to_string())?;
        let (c, _) = read_smtp_reply(&mut reader).await?;
        if c != 250 && c != 251 {
            return Err(format!("SMTP RCPT TO rejected ({c})"));
        }

        write_half.write_all(b"DATA\r\n").await.map_err(|e| e.to_string())?;
        write_half.flush().await.map_err(|e| e.to_string())?;
        let (c, _) = read_smtp_reply(&mut reader).await?;
        if c != 354 {
            return Err(format!("SMTP DATA rejected ({c})"));
        }

        let subject = match purpose {
            OtpPurpose::Admin => "SiON Admin Console Sign-In Code",
            OtpPurpose::Signup => "SiON Verification Code",
        };
        let body = format!(
            "From: SiON <{from}>\r\nTo: <{to}>\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nYour 6-digit SiON verification code is:\r\n\r\n  {code}\r\n\r\nThis code expires in 10 minutes. If you did not request it, ignore this email.\r\n.\r\n",
            from = cfg.from_addr,
            to = clean_to,
        );
        write_half.write_all(body.as_bytes()).await.map_err(|e| e.to_string())?;
        write_half.flush().await.map_err(|e| e.to_string())?;
        let (c, _) = read_smtp_reply(&mut reader).await?;
        if c != 250 {
            return Err(format!("SMTP send rejected ({c})"));
        }

        let _ = write_half.write_all(b"QUIT\r\n").await;
        let _ = write_half.flush().await;
        Ok(())
    };

    tokio::time::timeout(Duration::from_secs(15), send_fut)
        .await
        .map_err(|_| "SMTP server timed out after 15s".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_smtp_header_injection_and_malformed_emails() {
        assert!(validate_email_strict("user@gmail.com").is_ok());
        assert!(validate_email_strict("a@b.co\r\nBcc: evil@x.com").is_err());
        assert!(validate_email_strict("bad\n@gmail.com").is_err());
        assert!(validate_email_strict("\"evil\"@gmail.com").is_err());
        assert!(validate_email_strict("<user@gmail.com>").is_err());
        assert!(validate_email_strict("not-an-email").is_err());
        assert!(validate_email_strict("a@localhost").is_err());
    }

    #[test]
    fn otp_lifecycle_rate_limit_lockout_and_single_use() {
        let mut store = EmailOtpStore::new([7_u8; 32]).unwrap();
        let now = 1_800_000_000_i64;
        let c1 = store.issue_code("alice@gmail.com", OtpPurpose::Signup, now).unwrap();
        assert_eq!(c1.len(), 6);
        assert!(store.verify_code("alice@gmail.com", "000000", OtpPurpose::Signup, now).is_err());
        let tok = store.verify_code("alice@gmail.com", &c1, OtpPurpose::Signup, now + 10).unwrap();
        assert!(store.verify_signed_token(&tok, OtpPurpose::Signup, now + 20));
        assert!(!store.verify_signed_token(&tok, OtpPurpose::Admin, now + 20));
        assert!(!store.verify_signed_token(&format!("{tok}0"), OtpPurpose::Signup, now + 20));
        // Single-use: second verify fails
        assert!(store.verify_code("alice@gmail.com", &c1, OtpPurpose::Signup, now + 15).is_err());
        // Rate limit: 2 more allowed in same 10-min window, 4th rejected (429)
        let _ = store.issue_code("alice@gmail.com", OtpPurpose::Signup, now + 20).unwrap();
        let _ = store.issue_code("alice@gmail.com", OtpPurpose::Signup, now + 30).unwrap();
        assert_eq!(store.issue_code("alice@gmail.com", OtpPurpose::Signup, now + 40).unwrap_err().0, 429);
    }

    #[test]
    fn admin_session_cookie_and_lockout() {
        let mut store = EmailOtpStore::new([9_u8; 32]).unwrap();
        let now = 1_800_000_000_i64;
        let code = store.issue_code("admin@siranetwork.org", OtpPurpose::Admin, now).unwrap();
        for i in 0..4 {
            assert_eq!(store.verify_code("admin@siranetwork.org", "111111", OtpPurpose::Admin, now + i).unwrap_err().0, 401);
        }
        // 5th wrong attempt locks out and purges OTP
        assert_eq!(store.verify_code("admin@siranetwork.org", "111111", OtpPurpose::Admin, now + 5).unwrap_err().0, 429);
        assert_eq!(store.verify_code("admin@siranetwork.org", &code, OtpPurpose::Admin, now + 6).unwrap_err().0, 401);
    }
}
