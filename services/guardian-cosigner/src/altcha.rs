//! Standard ALTCHA v1 (MIT) stateless SHA-256 Proof-of-Work anti-bot defense.
//! - Zero external containers, zero cookies, zero visual puzzles, zero user tracking.
//! - Stateless challenge issuance: server signs `challenge = SHA256(salt || number)` with HMAC-SHA256.
//! - Bounded single-use replay table (`consumed`) prevents attackers from reusing a solved challenge.
//! - Fail-closed on missing, oversized, expired, tampered, wrong-algorithm, or replayed payloads.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const ALTCHA_TTL_SECS: i64 = 180;
pub const ALTCHA_DEFAULT_MAX_NUMBER: u64 = 50_000;
pub const ALTCHA_MIN_MAX_NUMBER: u64 = 10_000;
pub const ALTCHA_MAX_MAX_NUMBER: u64 = 500_000;
pub const ALTCHA_MAX_PAYLOAD_BYTES: usize = 2048;
pub const ALTCHA_MAX_CONSUMED: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AltchaChallenge {
    pub algorithm: String,
    pub challenge: String,
    pub maxnumber: u64,
    pub salt: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AltchaPayload {
    algorithm: String,
    challenge: String,
    number: u64,
    salt: String,
    signature: String,
}

pub struct AltchaStore {
    hmac_key: [u8; 32],
    max_number: u64,
    consumed: BTreeMap<[u8; 32], i64>,
}

impl AltchaStore {
    pub fn new(master_key: [u8; 32]) -> Self {
        let mut h = Sha256::new();
        h.update(b"SION-ALTCHA-V1:");
        h.update(master_key);
        let hmac_key: [u8; 32] = h.finalize().into();

        let max_number = std::env::var("SION_ALTCHA_MAX_NUMBER")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(ALTCHA_DEFAULT_MAX_NUMBER)
            .clamp(ALTCHA_MIN_MAX_NUMBER, ALTCHA_MAX_MAX_NUMBER);

        Self {
            hmac_key,
            max_number,
            consumed: BTreeMap::new(),
        }
    }

    #[cfg(test)]
    pub fn with_max_number_for_test(master_key: [u8; 32], max_number: u64) -> Self {
        let mut store = Self::new(master_key);
        store.max_number = max_number.clamp(1, ALTCHA_MAX_MAX_NUMBER);
        store
    }

    fn sign_challenge(&self, challenge_hex: &str) -> String {
        let Ok(mut mac) = HmacSha256::new_from_slice(&self.hmac_key) else {
            return String::new();
        };
        mac.update(b"ALTCHA-CHALLENGE-V1:");
        mac.update(challenge_hex.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn compute_challenge(salt: &str, number: u64) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(salt.as_bytes());
        h.update(number.to_string().as_bytes());
        h.finalize().into()
    }

    fn parse_salt_expires(salt: &str) -> Option<i64> {
        let (nonce, query) = salt.split_once("?expires=")?;
        if nonce.len() != 24 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if query.is_empty() || !query.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        query.parse::<i64>().ok()
    }

    pub fn prune(&mut self, now_utc: i64) {
        self.consumed.retain(|_, exp| *exp >= now_utc);
    }

    pub fn create_challenge(&self, now_utc: i64) -> Result<AltchaChallenge, &'static str> {
        let mut nonce = [0_u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| "entropy failed")?;
        let mut num_bytes = [0_u8; 8];
        getrandom::fill(&mut num_bytes).map_err(|_| "entropy failed")?;

        let span = self.max_number.saturating_add(1);
        let secret_number = u64::from_be_bytes(num_bytes) % span;
        let expires = now_utc.saturating_add(ALTCHA_TTL_SECS);
        let salt = format!("{}?expires={expires}", hex::encode(nonce));
        let challenge = hex::encode(Self::compute_challenge(&salt, secret_number));
        let signature = self.sign_challenge(&challenge);

        Ok(AltchaChallenge {
            algorithm: "SHA-256".to_string(),
            challenge,
            maxnumber: self.max_number,
            salt,
            signature,
        })
    }

    pub fn verify_and_consume(&mut self, payload_b64: &str, now_utc: i64) -> Result<(), (u16, &'static str)> {
        self.prune(now_utc);
        let trimmed = payload_b64.trim();
        if trimmed.is_empty() {
            return Err((400, "Anti-bot check required. Please refresh and try again."));
        }
        if trimmed.len() > ALTCHA_MAX_PAYLOAD_BYTES {
            return Err((400, "Anti-bot payload exceeds maximum size."));
        }
        let raw_json = BASE64
            .decode(trimmed.as_bytes())
            .map_err(|_| (400, "Anti-bot payload is not valid base64."))?;
        let payload: AltchaPayload = serde_json::from_slice(&raw_json)
            .map_err(|_| (400, "Anti-bot payload JSON is invalid."))?;

        if payload.algorithm != "SHA-256" {
            return Err((401, "Unsupported anti-bot algorithm."));
        }
        if payload.number > ALTCHA_MAX_MAX_NUMBER {
            return Err((401, "Anti-bot solution number out of bounds."));
        }
        if payload.challenge.len() != 64 || !payload.challenge.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err((401, "Invalid anti-bot challenge format."));
        }
        let Some(expires) = Self::parse_salt_expires(&payload.salt) else {
            return Err((401, "Invalid anti-bot salt."));
        };
        if expires < now_utc || expires > now_utc.saturating_add(ALTCHA_TTL_SECS + 5) {
            return Err((401, "Anti-bot challenge expired. Please try again."));
        }

        let challenge_lower = payload.challenge.to_ascii_lowercase();
        let expected_sig = self.sign_challenge(&challenge_lower);
        let got_sig = payload.signature.to_ascii_lowercase();
        if got_sig.len() != expected_sig.len()
            || got_sig.as_bytes().ct_eq(expected_sig.as_bytes()).unwrap_u8() != 1
        {
            return Err((401, "Invalid anti-bot signature."));
        }

        let computed = hex::encode(Self::compute_challenge(&payload.salt, payload.number));
        if computed.as_bytes().ct_eq(challenge_lower.as_bytes()).unwrap_u8() != 1 {
            return Err((401, "Incorrect anti-bot proof-of-work solution."));
        }

        let replay_key: [u8; 32] = Sha256::digest(challenge_lower.as_bytes()).into();
        if self.consumed.contains_key(&replay_key) {
            return Err((401, "Anti-bot check already used. Please request a fresh check."));
        }
        if self.consumed.len() >= ALTCHA_MAX_CONSUMED {
            return Err((503, "Anti-bot verifier busy. Please try again shortly."));
        }
        self.consumed.insert(replay_key, expires);
        Ok(())
    }
}

/// Deterministic helper used in unit tests to solve a freshly issued ALTCHA challenge.
pub fn solve_for_test(ch: &AltchaChallenge) -> String {
    let want = ch.challenge.to_ascii_lowercase();
    for n in 0..=ch.maxnumber {
        let got = hex::encode(AltchaStore::compute_challenge(&ch.salt, n));
        if got == want {
            let payload = AltchaPayload {
                algorithm: ch.algorithm.clone(),
                challenge: ch.challenge.clone(),
                number: n,
                salt: ch.salt.clone(),
                signature: ch.signature.clone(),
            };
            return BASE64.encode(serde_json::to_vec(&payload).unwrap());
        }
    }
    panic!("challenge unsolvable within maxnumber={}", ch.maxnumber);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_challenge_solves_and_verifies_once() {
        let mut store = AltchaStore::with_max_number_for_test([7_u8; 32], 5000);
        let now = 1_800_000_000_i64;
        let ch = store.create_challenge(now).unwrap();
        let sol = solve_for_test(&ch);
        assert!(store.verify_and_consume(&sol, now + 1).is_ok());
        // Replay rejected with 401
        assert_eq!(store.verify_and_consume(&sol, now + 2).unwrap_err().0, 401);
    }

    #[test]
    fn rejects_tampered_signature() {
        let mut store = AltchaStore::with_max_number_for_test([8_u8; 32], 2000);
        let now = 1_800_000_000_i64;
        let ch = store.create_challenge(now).unwrap();
        let sol = solve_for_test(&ch);
        let mut v: serde_json::Value = serde_json::from_slice(&BASE64.decode(sol).unwrap()).unwrap();
        v["signature"] = serde_json::json!("00".repeat(32));
        let bad = BASE64.encode(serde_json::to_vec(&v).unwrap());
        assert_eq!(store.verify_and_consume(&bad, now).unwrap_err().0, 401);
    }

    #[test]
    fn rejects_tampered_salt_expires() {
        let mut store = AltchaStore::with_max_number_for_test([9_u8; 32], 2000);
        let now = 1_800_000_000_i64;
        let ch = store.create_challenge(now).unwrap();
        let sol = solve_for_test(&ch);
        let mut v: serde_json::Value = serde_json::from_slice(&BASE64.decode(sol).unwrap()).unwrap();
        let salt = v["salt"].as_str().unwrap().split_once("?expires=").unwrap().0.to_string();
        v["salt"] = serde_json::json!(format!("{salt}?expires={}", now + 120));
        let bad = BASE64.encode(serde_json::to_vec(&v).unwrap());
        assert_eq!(store.verify_and_consume(&bad, now).unwrap_err().0, 401);
    }

    #[test]
    fn rejects_wrong_algorithm_and_out_of_bounds_number() {
        let mut store = AltchaStore::with_max_number_for_test([10_u8; 32], 2000);
        let now = 1_800_000_000_i64;
        let ch = store.create_challenge(now).unwrap();
        let sol = solve_for_test(&ch);
        let mut v: serde_json::Value = serde_json::from_slice(&BASE64.decode(sol).unwrap()).unwrap();
        v["algorithm"] = serde_json::json!("MD5");
        let bad_alg = BASE64.encode(serde_json::to_vec(&v).unwrap());
        assert_eq!(store.verify_and_consume(&bad_alg, now).unwrap_err().0, 401);

        v["algorithm"] = serde_json::json!("SHA-256");
        v["number"] = serde_json::json!(ALTCHA_MAX_MAX_NUMBER + 1);
        let bad_num = BASE64.encode(serde_json::to_vec(&v).unwrap());
        assert_eq!(store.verify_and_consume(&bad_num, now).unwrap_err().0, 401);
    }

    #[test]
    fn rejects_expired_missing_and_oversized_payloads() {
        let mut store = AltchaStore::with_max_number_for_test([11_u8; 32], 2000);
        let now = 1_800_000_000_i64;
        assert_eq!(store.verify_and_consume("", now).unwrap_err().0, 400);
        assert_eq!(
            store.verify_and_consume(&"A".repeat(ALTCHA_MAX_PAYLOAD_BYTES + 1), now).unwrap_err().0,
            400
        );
        let ch = store.create_challenge(now).unwrap();
        let sol = solve_for_test(&ch);
        assert_eq!(store.verify_and_consume(&sol, now + ALTCHA_TTL_SECS + 1).unwrap_err().0, 401);
    }

    #[test]
    fn fails_closed_when_replay_table_is_full() {
        let mut store = AltchaStore::with_max_number_for_test([12_u8; 32], 500);
        let now = 1_800_000_000_i64;
        for i in 0..ALTCHA_MAX_CONSUMED {
            let key: [u8; 32] = Sha256::digest((i as u64).to_be_bytes()).into();
            store.consumed.insert(key, now + 60);
        }
        let ch = store.create_challenge(now).unwrap();
        let sol = solve_for_test(&ch);
        assert_eq!(store.verify_and_consume(&sol, now).unwrap_err().0, 503);
    }
}
