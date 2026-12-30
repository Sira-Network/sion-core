//! Safe Rust wrapper around the isolated zero-capability `google/wuffs` v0.4 C shim.
//!
//! Guarantees:
//! - Zero `malloc` inside Wuffs: caller supplies bounded decoder scratch & workbuf (`<= 4 MiB`).
//! - Hard dimension/pixel bounds enforced **before** allocating any RGBA output buffer.
//! - Rejects unsupported, malformed, truncated, or oversized image bombs fail-closed.

use thiserror::Error;

/// Maximum input image container bytes accepted by the untrusted decoder gate (16 MiB).
pub const MAX_WUFFS_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum total decoded pixels accepted (4096 × 4096 = 16,777,216).
pub const MAX_WUFFS_PIXELS: u64 = 16_777_216;
/// Maximum Wuffs internal scratch workbuf allowed per decode (4 MiB).
pub const MAX_WUFFS_WORKBUF_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WuffsImageFormat {
    Png,
    Jpeg,
    Webp,
    Gif,
}

impl WuffsImageFormat {
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
            Self::Gif => "image/gif",
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Png),
            2 => Some(Self::Jpeg),
            3 => Some(Self::Webp),
            4 => Some(Self::Gif),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WuffsImageInfo {
    pub format: WuffsImageFormat,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WuffsDecodedImage {
    pub format: WuffsImageFormat,
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WuffsDecodeError {
    #[error("empty or oversized input image ({0} bytes)")]
    InputBounds(usize),
    #[error("unsupported image format")]
    UnsupportedFormat,
    #[error("image dimensions {width}x{height} exceed limit {max_width}x{max_height}")]
    DimensionsExceeded {
        width: u32,
        height: u32,
        max_width: u32,
        max_height: u32,
    },
    #[error("decoder workbuf exceeds {0}-byte cap")]
    WorkbufExceeded(usize),
    #[error("memory-safe image decode rejected: {0}")]
    DecodeFailed(String),
}

#[cfg(not(target_arch = "wasm32"))]
extern "C" {
    fn sion_wuffs_decoder_scratch_size() -> usize;
    fn sion_wuffs_probe_image(
        data: *const u8,
        len: usize,
        scratch: *mut u8,
        scratch_cap: usize,
        out_fmt: *mut u32,
        out_w: *mut u32,
        out_h: *mut u32,
    ) -> i32;
    #[allow(clippy::too_many_arguments)]
    fn sion_wuffs_decode_rgba(
        data: *const u8,
        len: usize,
        scratch: *mut u8,
        scratch_cap: usize,
        max_w: u32,
        max_h: u32,
        max_pixels: u64,
        out_rgba: *mut u8,
        out_cap: usize,
        workbuf: *mut u8,
        workbuf_cap: usize,
        out_fmt: *mut u32,
        out_w: *mut u32,
        out_h: *mut u32,
    ) -> i32;
}

#[cfg(not(target_arch = "wasm32"))]
fn alloc_aligned_scratch() -> Vec<u128> {
    let scratch_len = unsafe { sion_wuffs_decoder_scratch_size() };
    vec![0_u128; scratch_len.div_ceil(16)]
}

#[cfg(not(target_arch = "wasm32"))]
fn probe_with_scratch(
    data: &[u8],
    scratch: &mut [u128],
) -> Result<WuffsImageInfo, WuffsDecodeError> {
    if data.is_empty() || data.len() > MAX_WUFFS_INPUT_BYTES {
        return Err(WuffsDecodeError::InputBounds(data.len()));
    }
    let byte_len = scratch.len().saturating_mul(16);
    let mut fmt_code = 0_u32;
    let mut width = 0_u32;
    let mut height = 0_u32;
    let rc = unsafe {
        sion_wuffs_probe_image(
            data.as_ptr(),
            data.len(),
            scratch.as_mut_ptr() as *mut u8,
            byte_len,
            &mut fmt_code,
            &mut width,
            &mut height,
        )
    };
    match rc {
        0 => {
            let format = WuffsImageFormat::from_code(fmt_code)
                .ok_or(WuffsDecodeError::UnsupportedFormat)?;
            Ok(WuffsImageInfo {
                format,
                width,
                height,
            })
        }
        -2 => Err(WuffsDecodeError::UnsupportedFormat),
        _ => Err(WuffsDecodeError::DecodeFailed(format!("wuffs probe rc={rc}"))),
    }
}

/// Probes untrusted PNG/JPEG/WebP/GIF header and dimensions without allocating pixel memory.
#[cfg(not(target_arch = "wasm32"))]
pub fn probe_untrusted_image(data: &[u8]) -> Result<WuffsImageInfo, WuffsDecodeError> {
    let mut scratch = alloc_aligned_scratch();
    probe_with_scratch(data, &mut scratch)
}

/// Decodes untrusted PNG/JPEG/WebP/GIF bytes into non-premultiplied RGBA8 pixels via Wuffs v0.4.
/// Dimensions and pixel count are checked BEFORE allocating the RGBA buffer.
#[cfg(not(target_arch = "wasm32"))]
pub fn decode_untrusted_image_rgba(
    data: &[u8],
    max_width: u32,
    max_height: u32,
) -> Result<WuffsDecodedImage, WuffsDecodeError> {
    let mut scratch = alloc_aligned_scratch();
    let info = probe_with_scratch(data, &mut scratch)?;
    let pixels = u64::from(info.width).saturating_mul(u64::from(info.height));
    if info.width > max_width || info.height > max_height || pixels > MAX_WUFFS_PIXELS {
        return Err(WuffsDecodeError::DimensionsExceeded {
            width: info.width,
            height: info.height,
            max_width,
            max_height,
        });
    }
    let out_len = usize::try_from(pixels.saturating_mul(4))
        .map_err(|_| WuffsDecodeError::InputBounds(data.len()))?;
    let byte_len = scratch.len().saturating_mul(16);
    let mut workbuf = vec![0_u8; MAX_WUFFS_WORKBUF_BYTES];
    let mut rgba = vec![0_u8; out_len];
    let mut fmt_code = 0_u32;
    let mut out_w = 0_u32;
    let mut out_h = 0_u32;
    let rc = unsafe {
        sion_wuffs_decode_rgba(
            data.as_ptr(),
            data.len(),
            scratch.as_mut_ptr() as *mut u8,
            byte_len,
            max_width,
            max_height,
            MAX_WUFFS_PIXELS,
            rgba.as_mut_ptr(),
            rgba.len(),
            workbuf.as_mut_ptr(),
            workbuf.len(),
            &mut fmt_code,
            &mut out_w,
            &mut out_h,
        )
    };
    match rc {
        0 => Ok(WuffsDecodedImage {
            format: info.format,
            width: out_w,
            height: out_h,
            rgba,
        }),
        -2 => Err(WuffsDecodeError::UnsupportedFormat),
        -4 => Err(WuffsDecodeError::DimensionsExceeded {
            width: info.width,
            height: info.height,
            max_width,
            max_height,
        }),
        -5 => Err(WuffsDecodeError::WorkbufExceeded(MAX_WUFFS_WORKBUF_BYTES)),
        _ => Err(WuffsDecodeError::DecodeFailed(format!("wuffs decode rc={rc}"))),
    }
}

/// Bounded magic-byte probe on `wasm32` (browsers decode via native sandboxed WebCodecs/ImageDecoder).
#[cfg(target_arch = "wasm32")]
pub fn probe_untrusted_image(data: &[u8]) -> Result<WuffsImageInfo, WuffsDecodeError> {
    if data.is_empty() || data.len() > MAX_WUFFS_INPUT_BYTES {
        return Err(WuffsDecodeError::InputBounds(data.len()));
    }
    if data.len() >= 24 && data.starts_with(b"\x89PNG\r\n\x1a\n") && &data[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
        let h = u32::from_be_bytes([data[20], data[21], data[22], data[23]]);
        if w == 0 || h == 0 {
            return Err(WuffsDecodeError::DecodeFailed("zero png dims".to_string()));
        }
        return Ok(WuffsImageInfo {
            format: WuffsImageFormat::Png,
            width: w,
            height: h,
        });
    }
    if data.len() >= 10 && (data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) {
        let w = u16::from_le_bytes([data[6], data[7]]) as u32;
        let h = u16::from_le_bytes([data[8], data[9]]) as u32;
        if w == 0 || h == 0 {
            return Err(WuffsDecodeError::DecodeFailed("zero gif dims".to_string()));
        }
        return Ok(WuffsImageInfo {
            format: WuffsImageFormat::Gif,
            width: w,
            height: h,
        });
    }
    Err(WuffsDecodeError::UnsupportedFormat)
}

#[cfg(target_arch = "wasm32")]
pub fn decode_untrusted_image_rgba(
    _data: &[u8],
    _max_width: u32,
    _max_height: u32,
) -> Result<WuffsDecodedImage, WuffsDecodeError> {
    Err(WuffsDecodeError::DecodeFailed(
        "use browser ImageDecoder/createImageBitmap on wasm32".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Minimal valid 1x1 red GIF89a (43 bytes)
    const GIF_1X1_RED: &[u8] = &[
        0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
        0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3B,
    ];

    // Minimal valid 1x1 blue PNG (69 bytes)
    const PNG_1X1_BLUE: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
        0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00,
        0x0C, 0x49, 0x44, 0x41, 0x54, 0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
        0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];

    #[test]
    fn decodes_valid_gif_and_png_via_wuffs() {
        let g = decode_untrusted_image_rgba(GIF_1X1_RED, 64, 64).expect("gif ok");
        assert_eq!(g.format, WuffsImageFormat::Gif);
        assert_eq!((g.width, g.height), (1, 1));
        assert_eq!(g.rgba, vec![255, 0, 0, 255]);

        let p = probe_untrusted_image(PNG_1X1_BLUE).expect("png probe ok");
        assert_eq!(p.format, WuffsImageFormat::Png);
        assert_eq!((p.width, p.height), (1, 1));
        let p_dec = decode_untrusted_image_rgba(PNG_1X1_BLUE, 64, 64).expect("png decode ok");
        assert_eq!((p_dec.width, p_dec.height), (1, 1));
        assert_eq!(p_dec.rgba.len(), 4);
    }

    #[test]
    fn decodes_1024x1024_rgba_png_with_streaming_workbuf() {
        // Build valid 1024x1024 RGBA PNG with uncompressed zlib stored blocks (exercises streaming row decode).
        fn crc32(data: &[u8]) -> u32 {
            let mut crc = 0xFFFF_FFFF_u32;
            for &b in data {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    crc = if (crc & 1) != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
                }
            }
            !crc
        }
        fn adler32(data: &[u8]) -> u32 {
            let (mut a, mut b) = (1_u32, 0_u32);
            for &byte in data {
                a = (a + u32::from(byte)) % 65_521;
                b = (b + a) % 65_521;
            }
            (b << 16) | a
        }
        fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(tag);
            out.extend_from_slice(data);
            let mut crc_in = Vec::with_capacity(4 + data.len());
            crc_in.extend_from_slice(tag);
            crc_in.extend_from_slice(data);
            out.extend_from_slice(&crc32(&crc_in).to_be_bytes());
        }
        let (w, h) = (1024_u32, 1024_u32);
        let row_bytes = 1 + (w as usize) * 4;
        let raw_scanlines = vec![0_u8; row_bytes * (h as usize)];
        // Zlib header (0x78, 0x01) + stored deflate blocks (max 65535 B each) + adler32
        let mut zlib = Vec::new();
        zlib.extend_from_slice(&[0x78, 0x01]);
        for chunk in raw_scanlines.chunks(65_535) {
            let is_last = chunk.as_ptr_range().end == raw_scanlines.as_ptr_range().end;
            zlib.push(if is_last { 0x01 } else { 0x00 });
            let len = chunk.len() as u16;
            zlib.extend_from_slice(&len.to_le_bytes());
            zlib.extend_from_slice(&(!len).to_le_bytes());
            zlib.extend_from_slice(chunk);
        }
        zlib.extend_from_slice(&adler32(&raw_scanlines).to_be_bytes());

        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&w.to_be_bytes());
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
        push_chunk(&mut png, b"IHDR", &ihdr);
        push_chunk(&mut png, b"IDAT", &zlib);
        push_chunk(&mut png, b"IEND", &[]);

        let decoded = decode_untrusted_image_rgba(&png, 2048, 2048).expect("1024x1024 RGBA PNG must decode");
        assert_eq!((decoded.width, decoded.height), (1024, 1024));
        assert_eq!(decoded.rgba.len(), 1024 * 1024 * 4);
    }

    #[test]
    fn rejects_pixel_bomb_header_before_allocating() {
        // Complete valid-structure GIF89a declaring 65535 x 65535 (~16 GiB RGBA!)
        let bomb_gif = [
            0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0xFF, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00,
            0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x2C, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF,
            0xFF, 0xFF, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3B,
        ];
        let err = decode_untrusted_image_rgba(&bomb_gif, 4096, 4096).unwrap_err();
        assert!(
            matches!(err, WuffsDecodeError::DimensionsExceeded { width: 65535, height: 65535, .. }),
            "expected DimensionsExceeded(65535x65535), got {err:?}"
        );
    }

    #[test]
    fn rejects_corrupt_truncated_and_empty_inputs() {
        assert!(probe_untrusted_image(&[]).is_err());
        assert!(probe_untrusted_image(b"not-an-image").is_err());
        assert!(decode_untrusted_image_rgba(&PNG_1X1_BLUE[..20], 64, 64).is_err());
    }
}
