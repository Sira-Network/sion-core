use crate::errors::DedupMediaError;

/// Default maximum Hamming distance (`<= 8` out of 64 bits) treated as a perceptual match
/// for the same physical street hazard photographed from slightly shifted positions.
pub const DEFAULT_MAX_HAMMING_DISTANCE: u32 = 8;

/// Deterministically downsamples an `RGB24` (`width * height * 3`) pixel buffer to a
/// `9 columns x 8 rows` grayscale grid using integer ITU-R BT.601 luminance
/// (`Y = (77*R + 150*G + 29*B) >> 8`) and integer box averaging.
///
/// Produces bit-identical results across `aarch64`, `armv7`, `x86_64`, and `wasm32`.
pub fn downsample_rgb_to_gray_9x8(
    rgb: &[u8],
    width: usize,
    height: usize,
) -> Result<[[u8; 9]; 8], DedupMediaError> {
    let expected = width.saturating_mul(height).saturating_mul(3);
    if width < 2 || height < 2 || rgb.len() != expected {
        return Err(DedupMediaError::InvalidPixelBuffer {
            width,
            height,
            expected,
            actual: rgb.len(),
        });
    }

    let mut grid = [[0_u8; 9]; 8];
    for (gy, row_out) in grid.iter_mut().enumerate() {
        let y0 = (gy * height) / 8;
        let y1 = (((gy + 1) * height) / 8).max(y0 + 1).min(height);
        for (gx, cell_out) in row_out.iter_mut().enumerate() {
            let x0 = (gx * width) / 9;
            let x1 = (((gx + 1) * width) / 9).max(x0 + 1).min(width);
            let mut acc: u64 = 0;
            let mut count: u64 = 0;
            for py in y0..y1 {
                for px in x0..x1 {
                    let off = (py * width + px) * 3;
                    let r = u64::from(rgb[off]);
                    let g = u64::from(rgb[off + 1]);
                    let b = u64::from(rgb[off + 2]);
                    let luma = (77 * r + 150 * g + 29 * b) >> 8;
                    acc += luma;
                    count += 1;
                }
            }
            *cell_out = (acc / count.max(1)) as u8;
        }
    }
    Ok(grid)
}

/// Deterministically downsamples an 8-bit single-channel grayscale image (`width * height`)
/// into a `9 columns x 8 rows` grid.
pub fn downsample_gray_to_9x8(
    gray: &[u8],
    width: usize,
    height: usize,
) -> Result<[[u8; 9]; 8], DedupMediaError> {
    let expected = width.saturating_mul(height);
    if width < 2 || height < 2 || gray.len() != expected {
        return Err(DedupMediaError::InvalidPixelBuffer {
            width,
            height,
            expected,
            actual: gray.len(),
        });
    }

    let mut grid = [[0_u8; 9]; 8];
    for (gy, row_out) in grid.iter_mut().enumerate() {
        let y0 = (gy * height) / 8;
        let y1 = (((gy + 1) * height) / 8).max(y0 + 1).min(height);
        for (gx, cell_out) in row_out.iter_mut().enumerate() {
            let x0 = (gx * width) / 9;
            let x1 = (((gx + 1) * width) / 9).max(x0 + 1).min(width);
            let mut acc: u64 = 0;
            let mut count: u64 = 0;
            for py in y0..y1 {
                for px in x0..x1 {
                    acc += u64::from(gray[py * width + px]);
                    count += 1;
                }
            }
            *cell_out = (acc / count.max(1)) as u8;
        }
    }
    Ok(grid)
}

/// Computes a 64-bit horizontal difference hash (`dHash`) from a `9x8` luminance grid:
/// bit `(row * 8 + col)` is `1` when `grid[row][col] > grid[row][col + 1]`.
pub const fn dhash_from_grid_9x8(grid: &[[u8; 9]; 8]) -> u64 {
    let mut hash: u64 = 0;
    let mut row = 0;
    while row < 8 {
        let mut col = 0;
        while col < 8 {
            if grid[row][col] > grid[row][col + 1] {
                hash |= 1_u64 << (row * 8 + col);
            }
            col += 1;
        }
        row += 1;
    }
    hash
}

/// Computes a 64-bit perceptual `dHash` directly from an `RGB24` frame.
pub fn compute_dhash_from_rgb(
    rgb: &[u8],
    width: usize,
    height: usize,
) -> Result<u64, DedupMediaError> {
    let grid = downsample_rgb_to_gray_9x8(rgb, width, height)?;
    Ok(dhash_from_grid_9x8(&grid))
}

/// Computes a 64-bit perceptual `dHash` directly from an 8-bit grayscale frame.
pub fn compute_dhash_from_gray(
    gray: &[u8],
    width: usize,
    height: usize,
) -> Result<u64, DedupMediaError> {
    let grid = downsample_gray_to_9x8(gray, width, height)?;
    Ok(dhash_from_grid_9x8(&grid))
}

/// Bitwise Hamming distance (`0..=64`) between two 64-bit perceptual `dHash` values.
#[inline]
pub const fn hamming_distance_64(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Formats a 64-bit `dHash` as a fixed 16-character lowercase hex string (`"528d0e8f0e8f2994"`).
#[inline]
pub fn dhash_to_hex16(dhash: u64) -> String {
    format!("{dhash:016x}")
}

/// Parses a 16-character hex `dHash` tag from a Nostr `kind: 30880` event.
pub fn dhash_from_hex16(hex_str: &str) -> Result<u64, DedupMediaError> {
    if hex_str.len() != 16 {
        return Err(DedupMediaError::InvalidDhashHex(hex_str.to_string()));
    }
    u64::from_str_radix(hex_str, 16)
        .map_err(|_| DedupMediaError::InvalidDhashHex(hex_str.to_string()))
}
