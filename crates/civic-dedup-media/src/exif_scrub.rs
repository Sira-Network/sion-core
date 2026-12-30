use crate::errors::DedupMediaError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Strict V2 proof image budget (`40 KB`) for instant Blossom & congested 4G sync.
pub const DEFAULT_PROOF_BUDGET_BYTES: usize = 40 * 1024;

/// Extended rural / multi-page notice proof budget (`50 KB`).
pub const RURAL_FALLBACK_BUDGET_BYTES: usize = 50 * 1024;

/// Supported compressed civic proof containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaFormat {
    Avif,
    Jxl,
    Webp,
    Jpeg,
}

impl MediaFormat {
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Avif => "image/avif",
            Self::Jxl => "image/jxl",
            Self::Webp => "image/webp",
            Self::Jpeg => "image/jpeg",
        }
    }
}

/// Output produced after container metadata scrubbing, privacy verification, and Blossom hashing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubbedMediaReport {
    pub format: MediaFormat,
    pub original_bytes: usize,
    pub scrubbed_bytes: Vec<u8>,
    pub stripped_segments_count: usize,
    /// NIP-B7 Blossom canonical `SHA-256` content address of the scrubbed payload.
    pub blossom_sha256_hex: String,
}

/// Sniffs magic header bytes to classify `Avif`, `Jxl`, `Webp`, or `Jpeg`.
pub fn detect_media_format(raw: &[u8]) -> Result<MediaFormat, DedupMediaError> {
    if raw.len() >= 12 && &raw[0..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
        return Ok(MediaFormat::Webp);
    }
    if raw.len() >= 12
        && &raw[0..12] == b"\x00\x00\x00\x0CJXL \r\n\x87\x0A"
    {
        return Ok(MediaFormat::Jxl);
    }
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0x0A {
        return Ok(MediaFormat::Jxl);
    }
    if raw.len() >= 4 && raw[0] == 0xFF && raw[1] == 0xD8 {
        return Ok(MediaFormat::Jpeg);
    }
    if raw.len() >= 12 && &raw[4..8] == b"ftyp" {
        let brand = &raw[8..12];
        if brand == b"avif" || brand == b"avis" || brand == b"mif1" {
            return Ok(MediaFormat::Avif);
        }
        if brand == b"jxl " {
            return Ok(MediaFormat::Jxl);
        }
    }
    Err(DedupMediaError::UnsupportedMediaFormat)
}

/// Validates untrusted PNG/JPEG/WebP/GIF image dimensions via zero-capability `google/wuffs` v0.4
/// before any full pixel buffer is allocated. Rejects pixel-bomb headers fail-closed.
pub fn verify_safe_image_dimensions(
    raw: &[u8],
    max_width: u32,
    max_height: u32,
) -> Result<(u32, u32), DedupMediaError> {
    let info = civic_wuffs_decode::probe_untrusted_image(raw).map_err(|e| {
        DedupMediaError::CorruptedContainer {
            format: "WuffsImage",
            reason: e.to_string(),
        }
    })?;
    let pixels = u64::from(info.width).saturating_mul(u64::from(info.height));
    if info.width == 0
        || info.height == 0
        || info.width > max_width
        || info.height > max_height
        || pixels > civic_wuffs_decode::MAX_WUFFS_PIXELS
    {
        return Err(DedupMediaError::CorruptedContainer {
            format: "WuffsImage",
            reason: format!(
                "dimensions {}x{} outside cap {}x{}",
                info.width, info.height, max_width, max_height
            ),
        });
    }
    Ok((info.width, info.height))
}

/// Strips EXIF, GPS, XMP, IPTC, and comment segments losslessly from JPEG, WebP, AVIF, or JXL
/// containers, verifies zero residual `Exif\0\0` signatures remain, enforces `max_budget_bytes`,
/// and computes the NIP-B7 Blossom `SHA-256` digest.
pub fn scrub_container_metadata(
    raw: &[u8],
    max_budget_bytes: usize,
) -> Result<ScrubbedMediaReport, DedupMediaError> {
    let format = detect_media_format(raw)?;
    let (scrubbed_bytes, stripped_segments_count) = match format {
        MediaFormat::Jpeg => scrub_jpeg(raw)?,
        MediaFormat::Webp => scrub_webp(raw)?,
        MediaFormat::Avif => scrub_avif_isobmff(raw)?,
        MediaFormat::Jxl => scrub_jxl(raw)?,
    };

    if contains_subslice(&scrubbed_bytes, b"Exif\0\0")
        || contains_subslice(&scrubbed_bytes, b"http://ns.adobe.com/xap")
    {
        return Err(DedupMediaError::ResidualMetadataDetected);
    }

    if scrubbed_bytes.len() > max_budget_bytes {
        return Err(DedupMediaError::MediaBudgetExceeded {
            actual_bytes: scrubbed_bytes.len(),
            max_bytes: max_budget_bytes,
        });
    }

    let mut hasher = Sha256::new();
    hasher.update(&scrubbed_bytes);
    let blossom_sha256_hex = hex::encode(hasher.finalize());

    Ok(ScrubbedMediaReport {
        format,
        original_bytes: raw.len(),
        scrubbed_bytes,
        stripped_segments_count,
        blossom_sha256_hex,
    })
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Losslessly removes `APP1` (EXIF/XMP), `APP2..APP15` (except `APP0` JFIF density header),
/// and `COM` (`0xFE`) segments from a JPEG stream while keeping quantization tables and
/// Huffman scan data intact.
fn scrub_jpeg(raw: &[u8]) -> Result<(Vec<u8>, usize), DedupMediaError> {
    if raw.len() < 4 || raw[0] != 0xFF || raw[1] != 0xD8 {
        return Err(DedupMediaError::CorruptedContainer {
            format: "JPEG",
            reason: "missing SOI marker".to_string(),
        });
    }

    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut pos = 2_usize;
    let mut stripped = 0_usize;

    while pos < raw.len() {
        if raw[pos] != 0xFF {
            return Err(DedupMediaError::CorruptedContainer {
                format: "JPEG",
                reason: format!("expected 0xFF marker prefix at byte {pos}"),
            });
        }
        while pos < raw.len() && raw[pos] == 0xFF {
            pos += 1;
        }
        if pos >= raw.len() {
            break;
        }
        let marker = raw[pos];
        pos += 1;

        // End of Image (EOI)
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            return Ok((out, stripped));
        }
        // Standalone markers without length (`RST0..RST7`, `TEM`)
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }

        if pos + 2 > raw.len() {
            return Err(DedupMediaError::CorruptedContainer {
                format: "JPEG",
                reason: "truncated segment length".to_string(),
            });
        }
        let seg_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > raw.len() {
            return Err(DedupMediaError::CorruptedContainer {
                format: "JPEG",
                reason: "segment length overflows buffer".to_string(),
            });
        }

        // Start of Scan (`SOS = 0xDA`): copy header + entropy-coded bitstream until EOI
        if marker == 0xDA {
            out.extend_from_slice(&[0xFF, 0xDA]);
            out.extend_from_slice(&raw[pos..]);
            return Ok((out, stripped));
        }

        // Strip APP1..APP15 (`0xE1..=0xEF`) and COM (`0xFE`)
        if (0xE1..=0xEF).contains(&marker) || marker == 0xFE {
            stripped += 1;
        } else {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&raw[pos..pos + seg_len]);
        }
        pos += seg_len;
    }

    Err(DedupMediaError::CorruptedContainer {
        format: "JPEG",
        reason: "missing EOI marker".to_string(),
    })
}

/// Losslessly strips `EXIF` and `XMP ` chunks from a RIFF `WEBP` container, clears
/// the `VP8X` EXIF/XMP flags (`0x08 | 0x04`), and recalculates the 32-bit RIFF size header.
fn scrub_webp(raw: &[u8]) -> Result<(Vec<u8>, usize), DedupMediaError> {
    if raw.len() < 12 || &raw[0..4] != b"RIFF" || &raw[8..12] != b"WEBP" {
        return Err(DedupMediaError::CorruptedContainer {
            format: "WebP",
            reason: "invalid RIFF WEBP header".to_string(),
        });
    }

    let mut body = Vec::with_capacity(raw.len());
    body.extend_from_slice(b"WEBP");

    let mut pos = 12_usize;
    let mut stripped = 0_usize;

    while pos + 8 <= raw.len() {
        let fourcc = &raw[pos..pos + 4];
        let chunk_len =
            u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        let padded_len = chunk_len + (chunk_len % 2);
        if pos + 8 + padded_len > raw.len() {
            return Err(DedupMediaError::CorruptedContainer {
                format: "WebP",
                reason: "RIFF chunk exceeds container length".to_string(),
            });
        }

        if fourcc == b"EXIF" || fourcc == b"XMP " {
            stripped += 1;
        } else if fourcc == b"VP8X" && chunk_len >= 10 {
            body.extend_from_slice(b"VP8X");
            body.extend_from_slice(&(chunk_len as u32).to_le_bytes());
            let mut vp8x_data = raw[pos + 8..pos + 8 + padded_len].to_vec();
            // Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) feature flags in byte 0
            vp8x_data[0] &= !(0x08 | 0x04);
            body.extend_from_slice(&vp8x_data);
        } else {
            body.extend_from_slice(&raw[pos..pos + 8 + padded_len]);
        }

        pos += 8 + padded_len;
    }

    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok((out, stripped))
}

/// Drops top-level `Exif` / `xml ` metadata boxes from ISO-BMFF (`AVIF`) containers
/// and scrubs any embedded `Exif\0\0` payload blocks inside `mdat`/`meta`.
fn scrub_avif_isobmff(raw: &[u8]) -> Result<(Vec<u8>, usize), DedupMediaError> {
    if raw.len() < 16 {
        return Err(DedupMediaError::CorruptedContainer {
            format: "AVIF",
            reason: "container shorter than 16-byte ftyp box".to_string(),
        });
    }

    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0_usize;
    let mut stripped = 0_usize;

    while pos + 8 <= raw.len() {
        let box_size =
            u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
        let box_type = &raw[pos + 4..pos + 8];
        let actual_size = if box_size == 0 {
            raw.len() - pos
        } else {
            box_size
        };
        if actual_size < 8 || pos + actual_size > raw.len() {
            return Err(DedupMediaError::CorruptedContainer {
                format: "AVIF",
                reason: "invalid ISO-BMFF box length".to_string(),
            });
        }

        if box_type == b"Exif" || box_type == b"xml " || box_type == b"uuid" {
            stripped += 1;
        } else {
            let mut slice = raw[pos..pos + actual_size].to_vec();
            // Zero out any embedded Exif\0\0 header signature inside composite meta boxes
            while let Some(idx) = slice.windows(6).position(|w| w == b"Exif\0\0") {
                for b in &mut slice[idx..idx + 6] {
                    *b = 0;
                }
                stripped += 1;
            }
            out.extend_from_slice(&slice);
        }
        pos += actual_size;
    }

    Ok((out, stripped))
}

/// Scrubs JPEG XL (`JXL`) bare codestreams (`FF 0A`) and ISOBMFF containers (`\0\0\0\x0CJXL ...`).
/// Strips `Exif`, `xml `, `uuid`, `brob` (brotli-compressed metadata), and `jbrd` (JPEG bitstream
/// reconstruction headers), recurses safely into `meta` boxes, and rejects any residual signatures.
fn scrub_jxl(raw: &[u8]) -> Result<(Vec<u8>, usize), DedupMediaError> {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0x0A {
        if contains_subslice(raw, b"Exif\0\0")
            || contains_subslice(raw, b"http://ns.adobe.com/xap")
        {
            return Err(DedupMediaError::ResidualMetadataDetected);
        }
        return Ok((raw.to_vec(), 0));
    }
    if raw.len() < 12 {
        return Err(DedupMediaError::CorruptedContainer {
            format: "JXL",
            reason: "container shorter than 12 bytes".to_string(),
        });
    }
    scrub_jxl_boxes(raw, 0)
}

fn scrub_jxl_boxes(raw: &[u8], depth: usize) -> Result<(Vec<u8>, usize), DedupMediaError> {
    const MAX_JXL_DEPTH: usize = 4;
    const MAX_JXL_BOXES: usize = 4_096;
    if depth > MAX_JXL_DEPTH {
        return Err(DedupMediaError::CorruptedContainer {
            format: "JXL",
            reason: "container nesting depth exceeded".to_string(),
        });
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0_usize;
    let mut stripped = 0_usize;
    let mut boxes = 0_usize;

    while pos + 8 <= raw.len() {
        boxes += 1;
        if boxes > MAX_JXL_BOXES {
            return Err(DedupMediaError::CorruptedContainer {
                format: "JXL",
                reason: "box count exceeded bound".to_string(),
            });
        }
        let box_size32 =
            u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as u64;
        let box_type = &raw[pos + 4..pos + 8];
        let (header_len, actual_size_u64) = if box_size32 == 0 {
            (8_usize, (raw.len() - pos) as u64)
        } else if box_size32 == 1 {
            if pos + 16 > raw.len() {
                return Err(DedupMediaError::CorruptedContainer {
                    format: "JXL",
                    reason: "truncated 64-bit box size".to_string(),
                });
            }
            let sz = u64::from_be_bytes([
                raw[pos + 8],
                raw[pos + 9],
                raw[pos + 10],
                raw[pos + 11],
                raw[pos + 12],
                raw[pos + 13],
                raw[pos + 14],
                raw[pos + 15],
            ]);
            (16_usize, sz)
        } else {
            (8_usize, box_size32)
        };
        let actual_size = usize::try_from(actual_size_u64).map_err(|_| {
            DedupMediaError::CorruptedContainer {
                format: "JXL",
                reason: "box length overflow".to_string(),
            }
        })?;
        if actual_size < header_len || raw.len() - pos < actual_size {
            return Err(DedupMediaError::CorruptedContainer {
                format: "JXL",
                reason: "invalid JXL box length".to_string(),
            });
        }
        if matches!(box_type, b"Exif" | b"xml " | b"uuid" | b"brob" | b"jbrd") {
            stripped += 1;
        } else if box_type == b"meta" {
            // ISO-BMFF `meta` is a FullBox (4-byte version+flags followed by child boxes).
            let payload = &raw[pos + header_len..pos + actual_size];
            if payload.len() < 4 {
                return Err(DedupMediaError::CorruptedContainer {
                    format: "JXL",
                    reason: "truncated meta FullBox header".to_string(),
                });
            }
            let (clean_children, child_stripped) = scrub_jxl_boxes(&payload[4..], depth + 1)?;
            stripped += child_stripped;
            if contains_subslice(&clean_children, b"II*\0")
                || contains_subslice(&clean_children, b"MM\0*")
            {
                return Err(DedupMediaError::ResidualMetadataDetected);
            }
            let new_box_len = u32::try_from(8 + 4 + clean_children.len()).map_err(|_| {
                DedupMediaError::CorruptedContainer {
                    format: "JXL",
                    reason: "meta box size overflow".to_string(),
                }
            })?;
            out.extend_from_slice(&new_box_len.to_be_bytes());
            out.extend_from_slice(b"meta");
            out.extend_from_slice(&payload[..4]);
            out.extend_from_slice(&clean_children);
        } else {
            out.extend_from_slice(&raw[pos..pos + actual_size]);
        }
        pos += actual_size;
    }
    if pos != raw.len() {
        return Err(DedupMediaError::CorruptedContainer {
            format: "JXL",
            reason: "trailing bytes after final box".to_string(),
        });
    }
    Ok((out, stripped))
}
