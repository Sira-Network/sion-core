//! Versioned, dictionary-pinned Zstd codec for locally cached Nostr Civic JSON events.
//!
//! Wire format (`version = 1`, native targets):
//! `[magic: b"SIONZ1" (6B)] [version: u8 = 1] [dict_sha256: 32B] [uncompressed_len_le: u32] [zstd_frame]`
//!
//! Legacy uncompressed UTF-8 JSON events starting with `{` (`<= 65_536` bytes) are accepted
//! read-only for backward compatibility with existing caches.

use crate::errors::StorageDuressError;

/// Envelope magic bytes distinguishing compressed events from legacy raw JSON.
pub const EVENT_CODEC_MAGIC: [u8; 6] = *b"SIONZ1";

/// Current envelope format version.
pub const EVENT_CODEC_VERSION: u8 = 1;

/// Fixed envelope header size (`6 + 1 + 32 + 4 = 43` bytes).
pub const EVENT_CODEC_HEADER_LEN: usize = 43;

/// Hard maximum uncompressed Nostr event JSON size (mirrors `strfry.conf` `maxEventSize`).
pub const MAX_EVENT_UNCOMPRESSED_BYTES: usize = 65_536;

/// Hard maximum stored compressed payload size (prevents oversized framing DoS).
pub const MAX_EVENT_COMPRESSED_BYTES: usize = MAX_EVENT_UNCOMPRESSED_BYTES + 1024;

/// Embedded deterministic 8 KiB Zstd dictionary trained on representative Nostr Civic JSON events.
pub const NOSTR_CIVIC_ZSTD_DICT_V1: &[u8] = include_bytes!("nostr_civic_v1.zdict");

/// Pinned SHA-256 digest of `NOSTR_CIVIC_ZSTD_DICT_V1`.
pub const NOSTR_CIVIC_ZSTD_DICT_V1_SHA256: [u8; 32] = [
    0x10, 0x4e, 0x22, 0xa8, 0x4f, 0x23, 0xf9, 0x92,
    0xb3, 0xa4, 0x45, 0xa0, 0x0d, 0x09, 0xca, 0xd4,
    0xb7, 0xce, 0x52, 0xe5, 0x6a, 0x9d, 0x4d, 0x60,
    0x67, 0x47, 0x1a, 0xf7, 0x63, 0x21, 0x94, 0xc5,
];

/// Compresses a UTF-8 Nostr event JSON document into a versioned, dictionary-pinned Zstd envelope.
///
/// On `wasm32`, returns validated raw UTF-8 JSON bytes bounded by `MAX_EVENT_UNCOMPRESSED_BYTES`
/// so browser builds stay free of native C toolchain dependencies while enforcing the same caps.
#[cfg(not(target_arch = "wasm32"))]
pub fn encode_event_json(raw_json: &[u8]) -> Result<Vec<u8>, StorageDuressError> {
    use sha2::{Digest, Sha256};

    if raw_json.len() > MAX_EVENT_UNCOMPRESSED_BYTES {
        return Err(StorageDuressError::EventTooLarge {
            size_bytes: raw_json.len(),
            max_bytes: MAX_EVENT_UNCOMPRESSED_BYTES,
        });
    }
    if std::str::from_utf8(raw_json).is_err() {
        return Err(StorageDuressError::CodecError(
            "event JSON must be valid UTF-8".to_string(),
        ));
    }

    let dict_hash: [u8; 32] = Sha256::digest(NOSTR_CIVIC_ZSTD_DICT_V1).into();
    if dict_hash != NOSTR_CIVIC_ZSTD_DICT_V1_SHA256 {
        return Err(StorageDuressError::DictionaryMismatch);
    }

    let mut compressor = zstd::bulk::Compressor::with_dictionary(3, NOSTR_CIVIC_ZSTD_DICT_V1)
        .map_err(|e| StorageDuressError::CodecError(format!("zstd init failed: {e}")))?;
    let payload = compressor
        .compress(raw_json)
        .map_err(|e| StorageDuressError::CodecError(format!("zstd compress failed: {e}")))?;

    if payload.len() > MAX_EVENT_COMPRESSED_BYTES {
        return Err(StorageDuressError::EventTooLarge {
            size_bytes: payload.len(),
            max_bytes: MAX_EVENT_COMPRESSED_BYTES,
        });
    }

    let len_u32 = u32::try_from(raw_json.len())
        .map_err(|_| StorageDuressError::CodecError("length overflow".to_string()))?;

    let mut out = Vec::with_capacity(EVENT_CODEC_HEADER_LEN + payload.len());
    out.extend_from_slice(&EVENT_CODEC_MAGIC);
    out.push(EVENT_CODEC_VERSION);
    out.extend_from_slice(&NOSTR_CIVIC_ZSTD_DICT_V1_SHA256);
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

#[cfg(target_arch = "wasm32")]
pub fn encode_event_json(raw_json: &[u8]) -> Result<Vec<u8>, StorageDuressError> {
    if raw_json.len() > MAX_EVENT_UNCOMPRESSED_BYTES {
        return Err(StorageDuressError::EventTooLarge {
            size_bytes: raw_json.len(),
            max_bytes: MAX_EVENT_UNCOMPRESSED_BYTES,
        });
    }
    if core::str::from_utf8(raw_json).is_err() {
        return Err(StorageDuressError::CodecError(
            "event JSON must be valid UTF-8".to_string(),
        ));
    }
    Ok(raw_json.to_vec())
}

/// Decodes a stored Nostr event JSON blob, enforcing dictionary SHA-256 pinning,
/// bounded output allocation (`<= 65_536` bytes), and exact length match.
///
/// Transparently reads legacy raw UTF-8 JSON documents starting with `{`.
#[cfg(not(target_arch = "wasm32"))]
pub fn decode_event_json(stored: &[u8]) -> Result<Vec<u8>, StorageDuressError> {
    use subtle::ConstantTimeEq;

    if stored.is_empty() {
        return Err(StorageDuressError::CodecError(
            "empty stored event".to_string(),
        ));
    }

    // Legacy uncompressed JSON compatibility (bounded & UTF-8 validated)
    if stored[0] == b'{' {
        if stored.len() > MAX_EVENT_UNCOMPRESSED_BYTES {
            return Err(StorageDuressError::EventTooLarge {
                size_bytes: stored.len(),
                max_bytes: MAX_EVENT_UNCOMPRESSED_BYTES,
            });
        }
        if std::str::from_utf8(stored).is_err() {
            return Err(StorageDuressError::CodecError(
                "legacy event JSON is not valid UTF-8".to_string(),
            ));
        }
        return Ok(stored.to_vec());
    }

    if stored.len() < EVENT_CODEC_HEADER_LEN {
        return Err(StorageDuressError::CodecError(
            "truncated event codec header".to_string(),
        ));
    }
    if stored[..6] != EVENT_CODEC_MAGIC {
        return Err(StorageDuressError::CodecError(
            "unknown event codec magic".to_string(),
        ));
    }
    let version = stored[6];
    if version != EVENT_CODEC_VERSION {
        return Err(StorageDuressError::CodecError(format!(
            "unsupported event codec version {version}"
        )));
    }
    let dict_id = &stored[7..39];
    if !bool::from(dict_id.ct_eq(&NOSTR_CIVIC_ZSTD_DICT_V1_SHA256)) {
        return Err(StorageDuressError::DictionaryMismatch);
    }

    let len_bytes: [u8; 4] = stored[39..43]
        .try_into()
        .map_err(|_| StorageDuressError::CodecError("invalid length field".to_string()))?;
    let expected_len = u32::from_le_bytes(len_bytes) as usize;
    if expected_len > MAX_EVENT_UNCOMPRESSED_BYTES {
        return Err(StorageDuressError::EventTooLarge {
            size_bytes: expected_len,
            max_bytes: MAX_EVENT_UNCOMPRESSED_BYTES,
        });
    }

    let payload = &stored[EVENT_CODEC_HEADER_LEN..];
    if payload.is_empty() || payload.len() > MAX_EVENT_COMPRESSED_BYTES {
        return Err(StorageDuressError::CodecError(
            "compressed payload out of bounds".to_string(),
        ));
    }

    let mut decompressor = zstd::bulk::Decompressor::with_dictionary(NOSTR_CIVIC_ZSTD_DICT_V1)
        .map_err(|e| StorageDuressError::CodecError(format!("zstd decomp init failed: {e}")))?;

    // Strict bounded decompression: zstd refuses any output exceeding `expected_len` (and <= 65_536).
    let out = decompressor
        .decompress(payload, expected_len)
        .map_err(|e| StorageDuressError::CodecError(format!("zstd decompress rejected: {e}")))?;

    if out.len() != expected_len {
        return Err(StorageDuressError::CodecError(
            "decompressed length mismatch".to_string(),
        ));
    }
    if std::str::from_utf8(&out).is_err() {
        return Err(StorageDuressError::CodecError(
            "decompressed event JSON is not valid UTF-8".to_string(),
        ));
    }
    Ok(out)
}

/// Pure-Rust bounded Zstd dictionary decoder used on `wasm32` and cross-checked in native differential tests.
pub fn decode_event_json_ruzstd(stored: &[u8]) -> Result<Vec<u8>, StorageDuressError> {
    use ruzstd::decoding::{BlockDecodingStrategy, Dictionary, FrameDecoder};
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;

    if stored.is_empty() {
        return Err(StorageDuressError::CodecError(
            "empty stored event".to_string(),
        ));
    }
    if stored[0] == b'{' {
        if stored.len() > MAX_EVENT_UNCOMPRESSED_BYTES {
            return Err(StorageDuressError::EventTooLarge {
                size_bytes: stored.len(),
                max_bytes: MAX_EVENT_UNCOMPRESSED_BYTES,
            });
        }
        if core::str::from_utf8(stored).is_err() {
            return Err(StorageDuressError::CodecError(
                "legacy event JSON is not valid UTF-8".to_string(),
            ));
        }
        return Ok(stored.to_vec());
    }
    if stored.len() < EVENT_CODEC_HEADER_LEN {
        return Err(StorageDuressError::CodecError(
            "truncated event codec header".to_string(),
        ));
    }
    if stored[0..6] != EVENT_CODEC_MAGIC {
        return Err(StorageDuressError::CodecError(
            "unknown event codec magic".to_string(),
        ));
    }
    if stored[6] != EVENT_CODEC_VERSION {
        return Err(StorageDuressError::CodecError(format!(
            "unsupported event codec version: {}",
            stored[6]
        )));
    }
    let stored_dict_hash = &stored[7..39];
    let local_dict_hash: [u8; 32] = Sha256::digest(NOSTR_CIVIC_ZSTD_DICT_V1).into();
    if !bool::from(stored_dict_hash.ct_eq(&NOSTR_CIVIC_ZSTD_DICT_V1_SHA256))
        || !bool::from(local_dict_hash.ct_eq(&NOSTR_CIVIC_ZSTD_DICT_V1_SHA256))
    {
        return Err(StorageDuressError::DictionaryMismatch);
    }
    let len_bytes: [u8; 4] = stored[39..43]
        .try_into()
        .map_err(|_| StorageDuressError::CodecError("invalid length field".to_string()))?;
    let expected_len = u32::from_le_bytes(len_bytes) as usize;
    if expected_len > MAX_EVENT_UNCOMPRESSED_BYTES {
        return Err(StorageDuressError::EventTooLarge {
            size_bytes: expected_len,
            max_bytes: MAX_EVENT_UNCOMPRESSED_BYTES,
        });
    }
    let payload = &stored[EVENT_CODEC_HEADER_LEN..];
    if payload.is_empty() || payload.len() > MAX_EVENT_COMPRESSED_BYTES {
        return Err(StorageDuressError::CodecError(
            "compressed payload out of bounds".to_string(),
        ));
    }

    let dict = Dictionary::decode_dict(NOSTR_CIVIC_ZSTD_DICT_V1)
        .map_err(|e| StorageDuressError::CodecError(format!("ruzstd dict decode failed: {e}")))?;
    let mut fd = FrameDecoder::new();
    // Enforce hard 64 KiB window cap BEFORE reading frame header (blocks 128 MiB window OOM bombs).
    fd.set_max_window_size(MAX_EVENT_UNCOMPRESSED_BYTES as u64);
    fd.add_dict(dict)
        .map_err(|e| StorageDuressError::CodecError(format!("ruzstd dict load failed: {e}")))?;

    let mut src = payload;
    fd.reset(&mut src)
        .map_err(|e| StorageDuressError::CodecError(format!("ruzstd frame header rejected: {e}")))?;

    if fd.content_size() > expected_len as u64 {
        return Err(StorageDuressError::CodecError(
            "frame content_size exceeds envelope header".to_string(),
        ));
    }

    // Drive block-by-block so we abort immediately if decoded bytes ever exceed `expected_len`.
    let mut out = Vec::with_capacity(expected_len.min(MAX_EVENT_UNCOMPRESSED_BYTES));
    let mut blocks = 0usize;
    let max_blocks = MAX_EVENT_UNCOMPRESSED_BYTES + 16;
    while !fd.is_finished() {
        blocks = blocks.saturating_add(1);
        if blocks > max_blocks {
            return Err(StorageDuressError::CodecError(
                "ruzstd block count bound exceeded".to_string(),
            ));
        }
        let finished = fd
            .decode_blocks(&mut src, BlockDecodingStrategy::UptoBlocks(1))
            .map_err(|e| StorageDuressError::CodecError(format!("ruzstd block decode failed: {e}")))?;
        let pending = fd.can_collect();
        if out.len().saturating_add(pending) > expected_len {
            return Err(StorageDuressError::CodecError(
                "ruzstd output exceeded declared length".to_string(),
            ));
        }
        if let Some(chunk) = fd.collect() {
            if out.len().saturating_add(chunk.len()) > expected_len {
                return Err(StorageDuressError::CodecError(
                    "ruzstd output exceeded declared length".to_string(),
                ));
            }
            out.extend_from_slice(&chunk);
        }
        if finished {
            break;
        }
    }

    if let Some(chunk) = fd.collect() {
        if out.len().saturating_add(chunk.len()) > expected_len {
            return Err(StorageDuressError::CodecError(
                "ruzstd output exceeded declared length".to_string(),
            ));
        }
        out.extend_from_slice(&chunk);
    }

    // Reject trailing bytes / concatenated extra frames (matches native zstd::bulk behavior).
    if fd.bytes_read_from_source() != payload.len() as u64 || !src.is_empty() {
        return Err(StorageDuressError::CodecError(
            "trailing bytes or extra frame after zstd payload".to_string(),
        ));
    }

    // Verify XXH64 content checksum if present in frame header.
    if let Some(expected_cksum) = fd.get_checksum_from_data() {
        if fd.get_calculated_checksum() != Some(expected_cksum) {
            return Err(StorageDuressError::CodecError(
                "zstd content checksum mismatch".to_string(),
            ));
        }
    }

    if out.len() != expected_len {
        return Err(StorageDuressError::CodecError(
            "decompressed length mismatch".to_string(),
        ));
    }
    if core::str::from_utf8(&out).is_err() {
        return Err(StorageDuressError::CodecError(
            "decompressed event JSON is not valid UTF-8".to_string(),
        ));
    }
    Ok(out)
}

#[cfg(target_arch = "wasm32")]
pub fn decode_event_json(stored: &[u8]) -> Result<Vec<u8>, StorageDuressError> {
    decode_event_json_ruzstd(stored)
}
