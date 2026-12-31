//! Pure-Rust BIP-39 12-word English recovery phrase ("Backup Word Card") encoder/decoder.
//!
//! - Uses the canonical BIP-39 2048-word English list (`bip39_english.txt`, SHA-256 verified).
//! - 128-bit CSPRNG entropy + 4-bit SHA-256 checksum -> 12 words.
//! - Deterministic HKDF-SHA256 domain-separated derivation -> valid non-zero secp256k1 secret key.
//! - Zero `unsafe`, zero panics, zero secret leaks in error messages.

use crate::errors::FrostrCryptoError;
use hkdf::Hkdf;
use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::ops::Reduce;
use k256::{FieldBytes, Scalar};
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use zeroize::Zeroize;

const WORDLIST_RAW: &str = include_str!("bip39_english.txt");
const WORD_COUNT: usize = 2048;

fn wordlist() -> &'static [&'static str; WORD_COUNT] {
    static WORDS: OnceLock<[&'static str; WORD_COUNT]> = OnceLock::new();
    WORDS.get_or_init(|| {
        let mut arr = [""; WORD_COUNT];
        for (i, line) in WORDLIST_RAW.lines().enumerate() {
            if i < WORD_COUNT {
                arr[i] = line.trim();
            }
        }
        arr
    })
}

fn find_word_index(word: &str) -> Option<usize> {
    wordlist().binary_search(&word).ok()
}

/// Encodes 16 bytes (128 bits) of entropy + 4-bit SHA-256 checksum into 12 BIP-39 English words.
pub fn entropy_16_to_words(entropy: &[u8; 16]) -> String {
    let words = wordlist();
    let checksum = Sha256::digest(entropy)[0] >> 4;
    let mut bits = [0_u8; 17];
    bits[..16].copy_from_slice(entropy);
    bits[16] = checksum << 4;

    let mut out = Vec::with_capacity(12);
    for w in 0..12 {
        let bit_offset = w * 11;
        let mut idx: usize = 0;
        for b in 0..11 {
            let pos = bit_offset + b;
            let byte = bits[pos / 8];
            let bit = (byte >> (7 - (pos % 8))) & 1;
            idx = (idx << 1) | usize::from(bit);
        }
        out.push(words[idx]);
    }
    bits.zeroize();
    out.join(" ")
}

/// Generates a fresh 12-word recovery phrase from CSPRNG entropy.
pub fn generate_recovery_words_12<R: CryptoRng>(rng: &mut R) -> String {
    let mut entropy = [0_u8; 16];
    rng.fill_bytes(&mut entropy);
    let phrase = entropy_16_to_words(&entropy);
    entropy.zeroize();
    phrase
}

/// Validates a 12-word BIP-39 phrase (word membership + 4-bit SHA-256 checksum) and
/// returns the recovered 16-byte entropy.
pub fn words_12_to_entropy(phrase: &str) -> Result<[u8; 16], FrostrCryptoError> {
    if phrase.len() > 512 {
        return Err(FrostrCryptoError::InvalidMnemonic(
            "backup phrase exceeds maximum length".to_string(),
        ));
    }
    let mut tokens: Vec<String> = phrase
        .split_whitespace()
        .map(|w| w.trim().to_ascii_lowercase())
        .collect();
    if tokens.len() != 12 {
        for t in &mut tokens {
            t.zeroize();
        }
        return Err(FrostrCryptoError::InvalidMnemonic(
            "expected exactly 12 backup words".to_string(),
        ));
    }

    let mut bits = [0_u8; 17];
    for (w, tok) in tokens.iter().enumerate() {
        let Some(idx) = find_word_index(tok) else {
            for t in &mut tokens {
                t.zeroize();
            }
            bits.zeroize();
            return Err(FrostrCryptoError::InvalidMnemonic(
                "unknown word in backup phrase".to_string(),
            ));
        };
        let bit_offset = w * 11;
        for b in 0..11 {
            let bit = ((idx >> (10 - b)) & 1) as u8;
            let pos = bit_offset + b;
            bits[pos / 8] |= bit << (7 - (pos % 8));
        }
    }
    for t in &mut tokens {
        t.zeroize();
    }

    let mut entropy = [0_u8; 16];
    entropy.copy_from_slice(&bits[..16]);
    let expected_cs = Sha256::digest(entropy)[0] >> 4;
    let actual_cs = bits[16] >> 4;
    bits.zeroize();
    if actual_cs != expected_cs {
        entropy.zeroize();
        return Err(FrostrCryptoError::InvalidMnemonic(
            "backup word checksum mismatch (check word order and spelling)".to_string(),
        ));
    }
    Ok(entropy)
}

/// Deterministically derives a valid non-zero secp256k1 secret key from a 12-word backup phrase.
pub fn derive_nostr_secret_from_words_12(phrase: &str) -> Result<[u8; 32], FrostrCryptoError> {
    let mut entropy = words_12_to_entropy(phrase)?;
    let hk = Hkdf::<Sha256>::new(Some(b"SION-BIP39-NOSTR-SALT-V1"), &entropy);
    entropy.zeroize();
    let mut okm = [0_u8; 32];
    hk.expand(b"secp256k1-master-v1", &mut okm).map_err(|_| {
        FrostrCryptoError::InvalidMnemonic("HKDF expansion failed".to_string())
    })?;
    let mut scalar = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(okm));
    okm.zeroize();
    if scalar == Scalar::ZERO {
        scalar = Scalar::ONE;
    }
    let repr = scalar.to_repr();
    let mut out = [0_u8; 32];
    out.copy_from_slice(repr.as_slice());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip39_official_all_zero_vector_matches() {
        let words = entropy_16_to_words(&[0_u8; 16]);
        assert_eq!(
            words,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        );
        let recovered = words_12_to_entropy(&words).unwrap();
        assert_eq!(recovered, [0_u8; 16]);
    }

    #[test]
    fn bip39_tampered_checksum_and_wrong_count_fail_closed() {
        let bad_cs = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        assert!(words_12_to_entropy(bad_cs).is_err());
        assert!(words_12_to_entropy("abandon about").is_err());
        let bad_word = "notaword abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert!(words_12_to_entropy(bad_word).is_err());
    }

    #[test]
    fn bip39_roundtrip_derives_stable_secret_key() {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let w = generate_recovery_words_12(&mut rng);
        assert_eq!(w.split_whitespace().count(), 12);
        let sk1 = derive_nostr_secret_from_words_12(&w).unwrap();
        let sk2 = derive_nostr_secret_from_words_12(&w.to_ascii_uppercase()).unwrap();
        assert_eq!(sk1, sk2);
        assert_ne!(sk1, [0_u8; 32]);
    }
}
