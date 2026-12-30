//! High-speed Reed-Solomon erasure coding (`reed-solomon-simd`) for Sira Vault 1 (`SION#44`, `#790`).
//!
//! Splits an encrypted payload into `data_shards` (`K`) + `parity_shards` (`M`) shards so ANY `K`
//! shards reconstruct the exact original bytes. Handles `reed-solomon-simd`'s even-shard-length
//! requirement internally by rounding each shard size up to a multiple of 2 bytes and trimming back
//! to `orig_len` on decode.

use reed_solomon_simd::{ReedSolomonDecoder, ReedSolomonEncoder};

/// Compute padded even shard length (minimum 2 bytes) for `orig_len` across `data_shards`.
pub fn padded_shard_len(orig_len: usize, data_shards: usize) -> Result<usize, String> {
    if data_shards == 0 {
        return Err("data_shards must be >= 1".to_string());
    }
    let raw = if orig_len == 0 {
        2
    } else {
        orig_len.div_ceil(data_shards)
    };
    let even = if raw % 2 == 1 { raw + 1 } else { raw };
    Ok(even.max(2))
}

/// Encode `data` into `data_shards + parity_shards` equal-length shards.
pub fn encode_shards_rs(
    data: &[u8],
    data_shards: usize,
    parity_shards: usize,
) -> Result<Vec<Vec<u8>>, String> {
    if data_shards == 0 || parity_shards == 0 {
        return Err("data_shards and parity_shards must both be >= 1".to_string());
    }
    let shard_len = padded_shard_len(data.len(), data_shards)?;
    let mut encoder = ReedSolomonEncoder::new(data_shards, parity_shards, shard_len)
        .map_err(|e| format!("RS encoder init failed: {e}"))?;

    let mut out = Vec::with_capacity(data_shards + parity_shards);
    for i in 0..data_shards {
        let start = i.saturating_mul(shard_len);
        let mut buf = vec![0u8; shard_len];
        if start < data.len() {
            let end = (start + shard_len).min(data.len());
            let copy_len = end - start;
            buf[..copy_len].copy_from_slice(&data[start..end]);
        }
        encoder
            .add_original_shard(&buf)
            .map_err(|e| format!("RS add_original_shard({i}) failed: {e}"))?;
        out.push(buf);
    }

    let result = encoder
        .encode()
        .map_err(|e| format!("RS encode failed: {e}"))?;
    for parity in result.recovery_iter() {
        out.push(parity.to_vec());
    }
    Ok(out)
}

/// Reconstruct the exact original bytes (`orig_len`) from any `data_shards` valid shards.
pub fn reconstruct_shards_rs(
    shards: &[Option<Vec<u8>>],
    data_shards: usize,
    parity_shards: usize,
    orig_len: usize,
) -> Result<Vec<u8>, String> {
    let total = data_shards + parity_shards;
    if shards.len() != total {
        return Err(format!(
            "expected {total} shard slots, got {}",
            shards.len()
        ));
    }
    let present_count = shards.iter().filter(|s| s.is_some()).count();
    if present_count < data_shards {
        return Err(format!(
            "need at least {data_shards} shards to recover, only {present_count} available"
        ));
    }
    let shard_len = padded_shard_len(orig_len, data_shards)?;

    // Fast path: all original data shards present.
    if (0..data_shards).all(|i| shards[i].is_some()) {
        let mut out = Vec::with_capacity(data_shards * shard_len);
        for slot in shards.iter().take(data_shards) {
            let s = slot.as_ref().ok_or_else(|| "missing shard".to_string())?;
            if s.len() != shard_len {
                return Err(format!("shard length mismatch: expected {shard_len}, got {}", s.len()));
            }
            out.extend_from_slice(s);
        }
        out.truncate(orig_len);
        return Ok(out);
    }

    let mut decoder = ReedSolomonDecoder::new(data_shards, parity_shards, shard_len)
        .map_err(|e| format!("RS decoder init failed: {e}"))?;

    for (i, slot) in shards.iter().enumerate() {
        let Some(bytes) = slot else {
            continue;
        };
        if bytes.len() != shard_len {
            return Err(format!(
                "shard {i} length mismatch: expected {shard_len}, got {}",
                bytes.len()
            ));
        }
        if i < data_shards {
            decoder
                .add_original_shard(i, bytes)
                .map_err(|e| format!("RS decoder add_original_shard({i}) failed: {e}"))?;
        } else {
            decoder
                .add_recovery_shard(i - data_shards, bytes)
                .map_err(|e| format!("RS decoder add_recovery_shard({i}) failed: {e}"))?;
        }
    }

    let restored = decoder
        .decode()
        .map_err(|e| format!("RS decode failed: {e}"))?;

    let mut out = Vec::with_capacity(data_shards * shard_len);
    for (i, slot) in shards.iter().enumerate().take(data_shards) {
        if let Some(orig) = slot {
            out.extend_from_slice(orig);
        } else if let Some(rec) = restored.restored_original(i) {
            out.extend_from_slice(rec);
        } else {
            return Err(format!("RS decoder did not restore missing shard {i}"));
        }
    }
    out.truncate(orig_len);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rs_20_of_35_recovers_after_losing_15_and_fails_with_19() {
        let data: Vec<u8> = (0u32..4099).map(|i| ((i * 37 + 11) % 251) as u8).collect();
        let shards = encode_shards_rs(&data, 20, 15).expect("encode should succeed");
        assert_eq!(shards.len(), 35);

        // Drop 15 shards (10 original + 5 recovery) -> exactly 20 remain
        let mut partial: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
        for i in [0, 1, 2, 3, 5, 7, 11, 13, 17, 19, 20, 22, 24, 28, 34] {
            partial[i] = None;
        }
        let recovered =
            reconstruct_shards_rs(&partial, 20, 15, data.len()).expect("20/35 must recover");
        assert_eq!(recovered, data);

        // Drop 1 more -> 19 remain -> MUST fail closed
        partial[4] = None;
        assert!(reconstruct_shards_rs(&partial, 20, 15, data.len()).is_err());
    }

    #[test]
    fn rs_handles_tiny_odd_and_empty_inputs() {
        for payload in [b"".as_slice(), b"a".as_slice(), b"hello world!".as_slice()] {
            let shards = encode_shards_rs(payload, 4, 3).expect("encode ok");
            let mut partial: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
            partial[0] = None;
            partial[2] = None;
            let rec = reconstruct_shards_rs(&partial, 4, 3, payload.len()).expect("decode ok");
            assert_eq!(rec, payload);
        }
    }
}
