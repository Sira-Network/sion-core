//! Real **NIP-44 v2** Authenticated Encryption (`unsafe_code = "forbid"`, `wasm32`-safe).
//!
//! Implements the NIP-44 v2 specification:
//! - Conversation key: `HKDF-Extract(salt="nip44-v2", ikm=secp256k1_ecdh_x(sk, pk))`
//! - Message keys: `HKDF-Expand(prk=conversation_key, info=nonce_32B, len=76)` ->
//!   `chacha_key (32B) || chacha_nonce (12B) || hmac_key (32B)`
//! - Padding: power-of-two NIP-44 v2 padding (`1..=65535` UTF-8 bytes)
//! - Cipher: pure-Rust RFC 8439 ChaCha20 (zero external unsafe deps)
//! - MAC: `HMAC-SHA256(hmac_key, nonce_32B || ciphertext)` verified in constant time
//! - Envelope: `base64(0x02 || nonce_32B || ciphertext || mac_32B)`

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use k256::ecdh::diffie_hellman;
use k256::elliptic_curve::sec1::FromSec1Point;
use k256::{AffinePoint, PublicKey, Sec1Point, SecretKey};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const NIP44_VERSION: u8 = 2;
pub const NIP44_MIN_PLAINTEXT_BYTES: usize = 1;
pub const NIP44_MAX_PLAINTEXT_BYTES: usize = 65_535;
pub const NIP44_MIN_BASE64_BYTES: usize = 132;
pub const NIP44_MAX_BASE64_BYTES: usize = 87_472;

/// Computes the exact NIP-44 v2 32-byte conversation key between `sender_sk` and `recipient_xonly_pk`.
pub fn nip44_conversation_key(
    sender_sk_bytes: &[u8; 32],
    recipient_xonly_pk_bytes: &[u8; 32],
) -> Result<[u8; 32], String> {
    let sk = SecretKey::from_bytes(sender_sk_bytes.into())
        .map_err(|_| "invalid sender secret key".to_string())?;
    let mut sec1 = [0_u8; 33];
    sec1[0] = 0x02;
    sec1[1..33].copy_from_slice(recipient_xonly_pk_bytes);
    let ep = Sec1Point::from_bytes(sec1)
        .map_err(|_| "invalid recipient pubkey encoding".to_string())?;
    let remote_affine = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&ep))
        .ok_or_else(|| "recipient pubkey not on secp256k1".to_string())?;
    let pk = PublicKey::from_affine(remote_affine)
        .map_err(|_| "recipient pubkey not on secp256k1".to_string())?;
    let shared = diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    let (prk, _) = Hkdf::<Sha256>::extract(Some(b"nip44-v2"), shared.raw_secret_bytes().as_slice());
    let mut out = [0_u8; 32];
    out.copy_from_slice(prk.as_slice());
    Ok(out)
}

fn calc_padded_len(unpadded_len: usize) -> Result<usize, String> {
    if !(NIP44_MIN_PLAINTEXT_BYTES..=NIP44_MAX_PLAINTEXT_BYTES).contains(&unpadded_len) {
        return Err(format!("NIP-44 plaintext length {unpadded_len} out of [1, 65535]"));
    }
    if unpadded_len <= 32 {
        return Ok(32);
    }
    let next_pow2 = 1_usize << (usize::BITS - (unpadded_len - 1).leading_zeros());
    let chunk = if next_pow2 <= 256 { 32 } else { next_pow2 / 8 };
    Ok(chunk * ((unpadded_len - 1) / chunk + 1))
}

fn pad_nip44(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let padded_len = calc_padded_len(plaintext.len())?;
    let mut out = Vec::with_capacity(2 + padded_len);
    out.extend_from_slice(&(plaintext.len() as u16).to_be_bytes());
    out.extend_from_slice(plaintext);
    out.resize(2 + padded_len, 0_u8);
    Ok(out)
}

fn unpad_nip44(padded: &[u8]) -> Result<Vec<u8>, String> {
    if padded.len() < 34 {
        return Err("NIP-44 padded payload too short".to_string());
    }
    let len = u16::from_be_bytes([padded[0], padded[1]]) as usize;
    let expected = calc_padded_len(len)?;
    let padded = &padded[2..];
    if padded.len() != expected || len > padded.len() {
        return Err("NIP-44 invalid padding length".to_string());
    }
    if padded[len..].iter().any(|&b| b != 0) {
        return Err("NIP-44 non-zero trailing padding byte rejected".to_string());
    }
    Ok(padded[..len].to_vec())
}

type MessageKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 12]>, Zeroizing<[u8; 32]>);

fn message_keys(conv_key: &[u8; 32], nonce: &[u8; 32]) -> Result<MessageKeys, String> {
    let hk = Hkdf::<Sha256>::from_prk(conv_key).map_err(|_| "invalid HKDF prk".to_string())?;
    let mut okm = Zeroizing::new([0_u8; 76]);
    hk.expand(nonce, okm.as_mut())
        .map_err(|_| "HKDF expand failed".to_string())?;
    let mut chacha_key = Zeroizing::new([0_u8; 32]);
    let mut chacha_nonce = Zeroizing::new([0_u8; 12]);
    let mut hmac_key = Zeroizing::new([0_u8; 32]);
    chacha_key.copy_from_slice(&okm[0..32]);
    chacha_nonce.copy_from_slice(&okm[32..44]);
    hmac_key.copy_from_slice(&okm[44..76]);
    Ok((chacha_key, chacha_nonce, hmac_key))
}

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0_u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }
    let mut w = state;
    for _ in 0..10 {
        quarter_round(&mut w, 0, 4, 8, 12);
        quarter_round(&mut w, 1, 5, 9, 13);
        quarter_round(&mut w, 2, 6, 10, 14);
        quarter_round(&mut w, 3, 7, 11, 15);
        quarter_round(&mut w, 0, 5, 10, 15);
        quarter_round(&mut w, 1, 6, 11, 12);
        quarter_round(&mut w, 2, 7, 8, 13);
        quarter_round(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0_u8; 64];
    for i in 0..16 {
        let v = w[i].wrapping_add(state[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&v);
    }
    out
}

fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter: u32 = 0;
    for chunk in data.chunks_mut(64) {
        let block = chacha20_block(key, counter, nonce);
        for (d, k) in chunk.iter_mut().zip(block.iter()) {
            *d ^= *k;
        }
        counter = counter.wrapping_add(1);
    }
}

fn hmac_aad(hmac_key: &[u8; 32], nonce: &[u8; 32], ciphertext: &[u8]) -> Result<[u8; 32], String> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(hmac_key)
        .map_err(|_| "HMAC init failed".to_string())?;
    mac.update(nonce);
    mac.update(ciphertext);
    let mut out = [0_u8; 32];
    out.copy_from_slice(mac.finalize().into_bytes().as_slice());
    Ok(out)
}

/// Encrypts a UTF-8 message under NIP-44 v2 using a caller-provided 32-byte CSPRNG nonce.
pub fn nip44_encrypt_with_nonce(
    plaintext: &str,
    conv_key: &[u8; 32],
    nonce: &[u8; 32],
) -> Result<String, String> {
    let (chacha_key, chacha_nonce, hmac_key) = message_keys(conv_key, nonce)?;
    let mut buf = pad_nip44(plaintext.as_bytes())?;
    chacha20_xor(&chacha_key, &chacha_nonce, &mut buf);
    let mac = hmac_aad(&hmac_key, nonce, &buf)?;
    let mut payload = Vec::with_capacity(1 + 32 + buf.len() + 32);
    payload.push(NIP44_VERSION);
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&buf);
    payload.extend_from_slice(&mac);
    Ok(BASE64.encode(payload))
}

/// Encrypts a UTF-8 message under NIP-44 v2 with a fresh OS CSPRNG nonce.
pub fn nip44_encrypt(
    sender_sk_bytes: &[u8; 32],
    recipient_xonly_pk_bytes: &[u8; 32],
    plaintext: &str,
) -> Result<String, String> {
    let conv_key = Zeroizing::new(nip44_conversation_key(sender_sk_bytes, recipient_xonly_pk_bytes)?);
    let mut nonce = [0_u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| format!("CSPRNG failed: {e}"))?;
    nip44_encrypt_with_nonce(plaintext, &conv_key, &nonce)
}

/// Decrypts and authenticates a NIP-44 v2 Base64 payload.
pub fn nip44_decrypt_with_conv_key(payload_b64: &str, conv_key: &[u8; 32]) -> Result<String, String> {
    let trimmed = payload_b64.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Err("unsupported NIP-44 payload prefix".to_string());
    }
    if !(NIP44_MIN_BASE64_BYTES..=NIP44_MAX_BASE64_BYTES).contains(&trimmed.len()) {
        return Err("NIP-44 base64 payload length out of bounds".to_string());
    }
    let raw = BASE64
        .decode(trimmed)
        .map_err(|_| "invalid base64 NIP-44 payload".to_string())?;
    if raw.len() < 99 || raw.len() > 65_603 {
        return Err("NIP-44 payload length out of bounds".to_string());
    }
    if raw[0] != NIP44_VERSION {
        return Err(format!("unsupported NIP-44 version {}", raw[0]));
    }
    let mut nonce = [0_u8; 32];
    nonce.copy_from_slice(&raw[1..33]);
    let ciphertext = &raw[33..raw.len() - 32];
    let tag = &raw[raw.len() - 32..];
    let (chacha_key, chacha_nonce, hmac_key) = message_keys(conv_key, &nonce)?;
    let expected_mac = hmac_aad(&hmac_key, &nonce, ciphertext)?;
    if !bool::from(expected_mac.ct_eq(tag)) {
        return Err("NIP-44 HMAC verification failed".to_string());
    }
    let mut plain_padded = Zeroizing::new(ciphertext.to_vec());
    chacha20_xor(&chacha_key, &chacha_nonce, &mut plain_padded);
    let plain = unpad_nip44(&plain_padded)?;
    String::from_utf8(plain).map_err(|_| "decrypted NIP-44 payload is not valid UTF-8".to_string())
}

pub fn nip44_decrypt(
    recipient_sk_bytes: &[u8; 32],
    sender_xonly_pk_bytes: &[u8; 32],
    payload_b64: &str,
) -> Result<String, String> {
    let conv_key = Zeroizing::new(nip44_conversation_key(recipient_sk_bytes, sender_xonly_pk_bytes)?);
    nip44_decrypt_with_conv_key(payload_b64, &conv_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::schnorr::SigningKey;

    #[test]
    fn rfc8439_chacha20_block_vector() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let block = chacha20_block(&key, 1, &nonce);
        let expected_first_4 = [0x10_u8, 0xf1, 0xe7, 0xe4];
        assert_eq!(&block[0..4], &expected_first_4);
    }

    #[test]
    fn nip44_v2_roundtrip_and_tamper_reject() {
        let mut a_bytes = [0_u8; 32];
        let mut b_bytes = [0_u8; 32];
        a_bytes[31] = 11;
        b_bytes[31] = 29;
        let a_sk = SigningKey::from_bytes((&a_bytes).into()).expect("valid test key a");
        let b_sk = SigningKey::from_bytes((&b_bytes).into()).expect("valid test key b");
        let a_pk: [u8; 32] = a_sk.verifying_key().to_bytes().into();
        let b_pk: [u8; 32] = b_sk.verifying_key().to_bytes().into();

        let msg = "Namaste! Encrypted 1-on-1 NIP-44 v2 message.";
        let enc = nip44_encrypt(&a_bytes, &b_pk, msg).expect("encrypt");
        let dec = nip44_decrypt(&b_bytes, &a_pk, &enc).expect("decrypt");
        assert_eq!(dec, msg);

        // Tamper 1 byte -> HMAC fails closed
        let mut raw = BASE64.decode(&enc).expect("valid base64");
        raw[40] ^= 0x01;
        let bad = BASE64.encode(raw);
        assert!(nip44_decrypt(&b_bytes, &a_pk, &bad).is_err());

        // Wrong recipient fails closed
        let mut c_bytes = [0_u8; 32];
        c_bytes[31] = 37;
        assert!(nip44_decrypt(&c_bytes, &a_pk, &enc).is_err());

        // Pre-decode oversized base64 rejected
        let huge = "A".repeat(NIP44_MAX_BASE64_BYTES + 4);
        assert!(nip44_decrypt(&b_bytes, &a_pk, &huge).is_err());

        // Hash-prefixed version rejected even with leading whitespace
        assert!(nip44_decrypt(&b_bytes, &a_pk, "  #v2foo").is_err());
    }

    #[test]
    fn nip44_v2_spec_vectors_padding_and_conversation_key() {
        // Official NIP-44 v2 calc_padded_len table
        assert_eq!(calc_padded_len(1).expect("1"), 32);
        assert_eq!(calc_padded_len(32).expect("32"), 32);
        assert_eq!(calc_padded_len(33).expect("33"), 64);
        assert_eq!(calc_padded_len(64).expect("64"), 64);
        assert_eq!(calc_padded_len(65).expect("65"), 96);
        assert_eq!(calc_padded_len(256).expect("256"), 256);
        assert_eq!(calc_padded_len(257).expect("257"), 320);
        assert_eq!(calc_padded_len(65_535).expect("max"), 65_536);

        // Non-zero trailing padding byte must fail closed
        let mut bad_pad = pad_nip44(b"hi").expect("pad");
        bad_pad[10] = 0x01;
        assert!(unpad_nip44(&bad_pad).is_err());

        // Official NIP-44 v2 valid.get_conversation_key vector #1
        let sec1 = hex::decode("0000000000000000000000000000000000000000000000000000000000000001")
            .expect("sec1");
        let pub2 = hex::decode("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
            .expect("pub2");
        let conv = nip44_conversation_key(
            &sec1.try_into().expect("32"),
            &pub2.try_into().expect("32"),
        )
        .expect("conv");
        assert_eq!(
            hex::encode(conv),
            "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d"
        );
    }
}
