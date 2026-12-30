use civic_dedup_media::prelude::*;

fn make_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(8 + payload.len());
    b.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    b.extend_from_slice(fourcc);
    b.extend_from_slice(payload);
    b
}

#[test]
fn jxl_isobmff_scrubs_exif_xml_brob_and_keeps_codestream() {
    let mut raw = Vec::new();
    raw.extend_from_slice(&make_box(b"JXL ", b"\r\n\x87\n"));
    raw.extend_from_slice(&make_box(b"ftyp", b"jxl \x00\x00\x00\x00jxl "));
    raw.extend_from_slice(&make_box(b"Exif", b"\x00\x00\x00\x00Exif\0\0GPS12.97,77.59"));
    raw.extend_from_slice(&make_box(b"xml ", b"http://ns.adobe.com/xap/1.0/"));
    raw.extend_from_slice(&make_box(b"brob", b"Exifcompressed-secret"));
    raw.extend_from_slice(&make_box(b"uuid", b"vendor-track-id"));
    raw.extend_from_slice(&make_box(b"jbrd", b"\xFF\xE1APP1-secret-headers"));
    let mut meta_inner = vec![0_u8; 4]; // FullBox version+flags
    meta_inner.extend_from_slice(&make_box(b"Exif", b"\x00\x00\x00\x00II*\0offset"));
    meta_inner.extend_from_slice(&make_box(b"xml ", b"<xmp/>"));
    raw.extend_from_slice(&make_box(b"meta", &meta_inner));
    raw.extend_from_slice(&make_box(b"jxlc", b"\xFF\x0A\x01\x02\x03\x04"));

    let rep = scrub_container_metadata(&raw, DEFAULT_PROOF_BUDGET_BYTES).expect("jxl scrub ok");
    assert_eq!(rep.format, MediaFormat::Jxl);
    assert_eq!(rep.format.mime_type(), "image/jxl");
    assert_eq!(rep.stripped_segments_count, 7);
    assert!(!rep.scrubbed_bytes.windows(4).any(|w| w == b"Exif"));
    assert!(!rep.scrubbed_bytes.windows(4).any(|w| w == b"brob"));
    assert!(!rep.scrubbed_bytes.windows(4).any(|w| w == b"jbrd"));
    assert!(!rep.scrubbed_bytes.windows(4).any(|w| w == b"II*\0"));
    assert!(rep.scrubbed_bytes.windows(4).any(|w| w == b"jxlc"));
    assert_eq!(rep.blossom_sha256_hex.len(), 64);

    // Overflow / truncated 64-bit box length fails closed
    let mut bad = raw[..12].to_vec();
    bad.extend_from_slice(&1u32.to_be_bytes());
    bad.extend_from_slice(b"jxlc");
    assert!(scrub_container_metadata(&bad, DEFAULT_PROOF_BUDGET_BYTES).is_err());
}

#[test]
fn jxl_bare_codestream_accepts_clean_and_rejects_embedded_exif() {
    let clean = b"\xFF\x0A\x10\x20\x30\x40";
    let rep = scrub_container_metadata(clean, DEFAULT_PROOF_BUDGET_BYTES).expect("clean bare jxl");
    assert_eq!(rep.format, MediaFormat::Jxl);
    assert_eq!(rep.scrubbed_bytes, clean);

    let mut dirty = clean.to_vec();
    dirty.extend_from_slice(b"Exif\0\0GPS");
    assert!(matches!(
        scrub_container_metadata(&dirty, DEFAULT_PROOF_BUDGET_BYTES),
        Err(DedupMediaError::ResidualMetadataDetected)
    ));
}

#[test]
fn wuffs_dimension_gate_rejects_pixel_bomb_and_accepts_valid_png() {
    let bomb_gif = [
        0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00,
    ];
    assert!(verify_safe_image_dimensions(&bomb_gif, 4096, 4096).is_err());

    let png_1x1: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
        0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00,
        0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
        0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    assert_eq!(verify_safe_image_dimensions(png_1x1, 4096, 4096).expect("png ok"), (1, 1));
}
