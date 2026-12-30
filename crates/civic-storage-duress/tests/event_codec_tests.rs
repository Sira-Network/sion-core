#![cfg(not(target_arch = "wasm32"))]

use civic_storage_duress::event_codec::{
    decode_event_json, decode_event_json_ruzstd, encode_event_json, EVENT_CODEC_HEADER_LEN,
    EVENT_CODEC_MAGIC, EVENT_CODEC_VERSION, MAX_EVENT_UNCOMPRESSED_BYTES,
    NOSTR_CIVIC_ZSTD_DICT_V1, NOSTR_CIVIC_ZSTD_DICT_V1_SHA256,
};
use civic_storage_duress::prelude::StorageDuressError;
use sha2::{Digest, Sha256};

fn sample_event(i: usize) -> Vec<u8> {
    let ev = format!(
        r#"{{"id":"{:064x}","pubkey":"{:064x}","created_at":{},"kind":1,"tags":[["ward","IN-KA-BLR-W014"],["g","tdr1y9x"],["client","sion-horizon"],["civic-reaction","impact"]],"content":"Streetlight repair needed near the bus stop since Tuesday evening. Report #{}","sig":"{:0128x}"}}"#,
        i + 1,
        (i + 1) * 7,
        1_798_340_000 + i * 37,
        i,
        (i + 1) * 13
    );
    ev.into_bytes()
}

#[test]
fn embedded_dictionary_matches_pinned_sha256() {
    let actual: [u8; 32] = Sha256::digest(NOSTR_CIVIC_ZSTD_DICT_V1).into();
    assert_eq!(actual, NOSTR_CIVIC_ZSTD_DICT_V1_SHA256);
    assert_eq!(NOSTR_CIVIC_ZSTD_DICT_V1.len(), 8192);
}

#[test]
fn roundtrip_and_compression_ratio_on_realistic_nostr_events() {
    let mut raw_total = 0usize;
    let mut enc_total = 0usize;
    let mut payload_total = 0usize;

    for i in 0..20 {
        let raw = sample_event(i);
        let enc = encode_event_json(&raw).expect("encode ok");
        assert_eq!(&enc[..6], &EVENT_CODEC_MAGIC);
        assert_eq!(enc[6], EVENT_CODEC_VERSION);
        let dec = decode_event_json(&enc).expect("decode ok");
        assert_eq!(dec, raw);
        raw_total += raw.len();
        enc_total += enc.len();
        payload_total += enc.len() - EVENT_CODEC_HEADER_LEN;
    }

    // Zstd dictionary payload itself must shrink substantially (>= 1.8x even with random-like hex ids/sigs)
    // and full envelope must still be meaningfully smaller than raw JSON.
    let payload_ratio = raw_total as f64 / payload_total as f64;
    let total_ratio = raw_total as f64 / enc_total as f64;
    assert!(
        payload_ratio >= 1.8,
        "expected >= 1.8x dictionary payload ratio, got {payload_ratio:.2}x"
    );
    assert!(
        total_ratio >= 1.4,
        "expected >= 1.4x full envelope ratio, got {total_ratio:.2}x"
    );
}

#[test]
fn legacy_raw_json_is_transparently_decoded_and_bounded() {
    let raw = sample_event(42);
    assert_eq!(decode_event_json(&raw).expect("legacy decode ok"), raw);

    let mut huge = b"{".to_vec();
    huge.resize(MAX_EVENT_UNCOMPRESSED_BYTES + 2, b'a');
    huge.push(b'}');
    assert!(matches!(
        decode_event_json(&huge),
        Err(StorageDuressError::EventTooLarge { .. })
    ));
    assert!(matches!(
        encode_event_json(&huge),
        Err(StorageDuressError::EventTooLarge { .. })
    ));
}

#[test]
fn self_attack_tampered_dict_id_and_header_rejected() {
    let raw = sample_event(1);
    let mut enc = encode_event_json(&raw).expect("encode ok");

    // Flip 1 bit in pinned dict SHA-256
    enc[10] ^= 0x01;
    assert_eq!(
        decode_event_json(&enc),
        Err(StorageDuressError::DictionaryMismatch)
    );

    // Wrong version
    let mut bad_ver = encode_event_json(&raw).expect("encode ok");
    bad_ver[6] = 99;
    assert!(matches!(
        decode_event_json(&bad_ver),
        Err(StorageDuressError::CodecError(_))
    ));

    // Truncated header
    assert!(matches!(
        decode_event_json(&enc[..12]),
        Err(StorageDuressError::CodecError(_))
    ));
}

#[test]
fn self_attack_zip_bomb_rejected_with_honest_and_forged_length() {
    // Valid highly compressible 256 KiB payload compressed with the pinned dictionary
    let bomb_raw = vec![b'A'; 256 * 1024];
    let mut compressor = zstd::bulk::Compressor::with_dictionary(3, NOSTR_CIVIC_ZSTD_DICT_V1)
        .expect("compressor ok");
    let bomb_payload = compressor.compress(&bomb_raw).expect("compress ok");
    assert!(bomb_payload.len() < 4096, "bomb must look tiny compressed");

    // Case A: honest 256 KiB header -> rejected by MAX_EVENT_UNCOMPRESSED_BYTES
    let mut honest = Vec::with_capacity(EVENT_CODEC_HEADER_LEN + bomb_payload.len());
    honest.extend_from_slice(&EVENT_CODEC_MAGIC);
    honest.push(EVENT_CODEC_VERSION);
    honest.extend_from_slice(&NOSTR_CIVIC_ZSTD_DICT_V1_SHA256);
    honest.extend_from_slice(&(bomb_raw.len() as u32).to_le_bytes());
    honest.extend_from_slice(&bomb_payload);
    assert!(matches!(
        decode_event_json(&honest),
        Err(StorageDuressError::EventTooLarge { .. })
    ));

    // Case B: forged small header (1024 B) hiding 256 KiB bomb -> rejected by zstd bounded decompress!
    let mut forged = Vec::with_capacity(EVENT_CODEC_HEADER_LEN + bomb_payload.len());
    forged.extend_from_slice(&EVENT_CODEC_MAGIC);
    forged.push(EVENT_CODEC_VERSION);
    forged.extend_from_slice(&NOSTR_CIVIC_ZSTD_DICT_V1_SHA256);
    forged.extend_from_slice(&1024u32.to_le_bytes());
    forged.extend_from_slice(&bomb_payload);
    assert!(matches!(
        decode_event_json(&forged),
        Err(StorageDuressError::CodecError(_))
    ));
    // Pure-Rust WASM decoder (ruzstd) must also reject both honest and forged bombs!
    assert!(matches!(
        decode_event_json_ruzstd(&honest),
        Err(StorageDuressError::EventTooLarge { .. })
    ));
    assert!(matches!(
        decode_event_json_ruzstd(&forged),
        Err(StorageDuressError::CodecError(_))
    ));
}

#[test]
fn differential_native_zstd_encode_decodes_identically_via_ruzstd_wasm_path() {
    let raw = br#"{"id":"abc123","pubkey":"deadbeef","created_at":1766041200,"kind":1,"tags":[["t","ward-12"],["p","cafebabe"]],"content":"Road pothole near bus stand repaired?","sig":"00112233445566778899"}"#;
    let enc = encode_event_json(raw).expect("encode ok");
    let dec_native = decode_event_json(&enc).expect("native decode ok");
    let dec_wasm = decode_event_json_ruzstd(&enc).expect("ruzstd decode ok");
    assert_eq!(dec_native, raw);
    assert_eq!(dec_wasm, raw);

    // Legacy uncompressed JSON accepted read-only on ruzstd path too
    assert_eq!(decode_event_json_ruzstd(raw).expect("legacy ok"), raw);

    // Wrong dict hash rejected fail-closed
    let mut bad_dict = enc.clone();
    bad_dict[10] ^= 0xff;
    assert!(matches!(
        decode_event_json_ruzstd(&bad_dict),
        Err(StorageDuressError::DictionaryMismatch)
    ));

    // Trailing garbage byte / extra frame rejected fail-closed
    let mut trailing = enc.clone();
    trailing.push(0x00);
    assert!(matches!(
        decode_event_json_ruzstd(&trailing),
        Err(StorageDuressError::CodecError(_))
    ));
}

#[test]
fn self_attack_ruzstd_rejects_128mib_window_bomb_and_bad_checksum_and_allows_max_64k() {
    // 1. Crafted zstd frame with single_segment_flag=0 and window_descriptor=0xFF (128 MiB+ window)
    let mut win_bomb = Vec::new();
    win_bomb.extend_from_slice(&EVENT_CODEC_MAGIC);
    win_bomb.push(EVENT_CODEC_VERSION);
    win_bomb.extend_from_slice(&NOSTR_CIVIC_ZSTD_DICT_V1_SHA256);
    win_bomb.extend_from_slice(&1u32.to_le_bytes()); // claims 1 byte output
    win_bomb.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]); // Zstd magic
    win_bomb.push(0x00); // FHD: single_segment=0, checksum=0, dict_id=0
    win_bomb.push(0xFF); // Window descriptor -> huge window (>> 64 KiB)
    win_bomb.extend_from_slice(&[0x05, 0x00, 0x00, b'A']); // last raw block (1 byte 'A')
    assert!(matches!(
        decode_event_json_ruzstd(&win_bomb),
        Err(StorageDuressError::CodecError(_))
    ));

    // 2. Checksum-enabled frame with 1-bit flipped trailing checksum MUST fail closed
    let sample = br#"{"id":"cksum1","content":"check integrity"}"#;
    let mut enc_buf = Vec::new();
    {
        let mut enc = zstd::stream::Encoder::with_dictionary(&mut enc_buf, 3, NOSTR_CIVIC_ZSTD_DICT_V1)
            .expect("encoder ok");
        enc.set_pledged_src_size(Some(sample.len() as u64)).expect("pledged size ok");
        enc.include_checksum(true).expect("checksum on");
        std::io::Write::write_all(&mut enc, sample).expect("write ok");
        enc.finish().expect("finish ok");
    }
    let mut good_env = Vec::with_capacity(EVENT_CODEC_HEADER_LEN + enc_buf.len());
    good_env.extend_from_slice(&EVENT_CODEC_MAGIC);
    good_env.push(EVENT_CODEC_VERSION);
    good_env.extend_from_slice(&NOSTR_CIVIC_ZSTD_DICT_V1_SHA256);
    good_env.extend_from_slice(&(sample.len() as u32).to_le_bytes());
    good_env.extend_from_slice(&enc_buf);
    assert_eq!(decode_event_json_ruzstd(&good_env).expect("valid cksum ok"), sample);

    let mut bad_cksum = good_env;
    let last = bad_cksum.len() - 1;
    bad_cksum[last] ^= 0x01;
    assert!(matches!(
        decode_event_json_ruzstd(&bad_cksum),
        Err(StorageDuressError::CodecError(_))
    ));

    // 3. Max legal 65,536-byte JSON event round-trips identically through native -> ruzstd
    let prefix = br#"{"k":""#;
    let suffix = br#""}"#;
    let mut max_legal = Vec::with_capacity(MAX_EVENT_UNCOMPRESSED_BYTES);
    max_legal.extend_from_slice(prefix);
    max_legal.resize(MAX_EVENT_UNCOMPRESSED_BYTES - suffix.len(), b'x');
    max_legal.extend_from_slice(suffix);
    assert_eq!(max_legal.len(), MAX_EVENT_UNCOMPRESSED_BYTES);
    let enc_max = encode_event_json(&max_legal).expect("max encode ok");
    assert_eq!(decode_event_json_ruzstd(&enc_max).expect("max ruzstd ok"), max_legal);
}
