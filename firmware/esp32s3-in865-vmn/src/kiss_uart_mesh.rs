//! Zero-heap KISS/SLIP UART framing (`CRC-16-CCITT` `0x1021`) + 64-slot mesh deduplicator.

use crate::sx1262_driver::FirmwareHalError;

pub const LORA_MAX_PAYLOAD_BYTES: usize = 250;
/// Worst-case KISS-escaped buffer: `2` FEND + `1` CMD + `2 * (250 + 2 CRC)` = `507` -> `520 B`.
pub const KISS_MAX_ENCODED_BYTES: usize = 520;

const KISS_FEND: u8 = 0xC0;
const KISS_FESC: u8 = 0xDB;
const KISS_TFEND: u8 = 0xDC;
const KISS_TFESC: u8 = 0xDD;
const KISS_CMD_DATA: u8 = 0x00;

/// Exact `CRC-16-CCITT` (`poly = 0x1021`, `init = 0xFFFF`) matching `services/vmn-lora-gateway-daemon`.
pub const fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    let mut i = 0;
    while i < data.len() {
        crc ^= (data[i] as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    crc
}

/// Encodes `payload` (`<= 250 B`) + big-endian `CRC-16-CCITT` into `out_kiss` without heap allocation.
pub fn kiss_encode_fixed(
    payload: &[u8],
    out_kiss: &mut [u8; KISS_MAX_ENCODED_BYTES],
) -> Result<usize, FirmwareHalError> {
    if payload.is_empty() || payload.len() > LORA_MAX_PAYLOAD_BYTES {
        return Err(FirmwareHalError::PayloadTooLarge(payload.len()));
    }
    let crc = crc16_ccitt(payload).to_be_bytes();
    let mut pos = 0_usize;
    out_kiss[pos] = KISS_FEND;
    pos += 1;
    out_kiss[pos] = KISS_CMD_DATA;
    pos += 1;

    for &b in payload.iter().chain(crc.iter()) {
        match b {
            KISS_FEND => {
                out_kiss[pos] = KISS_FESC;
                out_kiss[pos + 1] = KISS_TFEND;
                pos += 2;
            }
            KISS_FESC => {
                out_kiss[pos] = KISS_FESC;
                out_kiss[pos + 1] = KISS_TFESC;
                pos += 2;
            }
            other => {
                out_kiss[pos] = other;
                pos += 1;
            }
        }
    }
    out_kiss[pos] = KISS_FEND;
    pos += 1;
    Ok(pos)
}

/// Decodes a KISS-framed UART packet into `out_payload` and verifies its `CRC-16-CCITT`.
pub fn kiss_decode_fixed(
    kiss_frame: &[u8],
    out_payload: &mut [u8; LORA_MAX_PAYLOAD_BYTES],
) -> Result<usize, FirmwareHalError> {
    let trimmed = kiss_frame
        .strip_prefix(&[KISS_FEND])
        .unwrap_or(kiss_frame);
    let trimmed = trimmed.strip_suffix(&[KISS_FEND]).unwrap_or(trimmed);
    if trimmed.len() < 4 || trimmed[0] != KISS_CMD_DATA {
        return Err(FirmwareHalError::InvalidFrameHeader);
    }

    let mut temp = [0_u8; LORA_MAX_PAYLOAD_BYTES + 2];
    let mut t_len = 0_usize;
    let mut idx = 1_usize;

    while idx < trimmed.len() {
        let byte = if trimmed[idx] == KISS_FESC {
            idx += 1;
            if idx >= trimmed.len() {
                return Err(FirmwareHalError::InvalidFrameHeader);
            }
            match trimmed[idx] {
                KISS_TFEND => KISS_FEND,
                KISS_TFESC => KISS_FESC,
                _ => return Err(FirmwareHalError::InvalidFrameHeader),
            }
        } else {
            trimmed[idx]
        };

        if t_len >= temp.len() {
            return Err(FirmwareHalError::PayloadTooLarge(t_len));
        }
        temp[t_len] = byte;
        t_len += 1;
        idx += 1;
    }

    if t_len < 3 {
        return Err(FirmwareHalError::InvalidFrameHeader);
    }
    let data_len = t_len - 2;
    let expected_crc = u16::from_be_bytes([temp[data_len], temp[data_len + 1]]);
    let actual_crc = crc16_ccitt(&temp[..data_len]);
    if expected_crc != actual_crc {
        return Err(FirmwareHalError::InvalidFrameHeader);
    }

    out_payload[..data_len].copy_from_slice(&temp[..data_len]);
    Ok(data_len)
}

/// 64-slot 64-bit FNV-1a ring filter preventing off-grid village LoRa nodes from
/// endlessly re-broadcasting packets already heard over the air.
#[derive(Debug, Clone)]
pub struct MeshDeduplicatorRing {
    seen_hashes: [u64; 64],
    cursor: usize,
}

impl Default for MeshDeduplicatorRing {
    fn default() -> Self {
        Self::new()
    }
}

impl MeshDeduplicatorRing {
    pub const fn new() -> Self {
        Self {
            seen_hashes: [0_u64; 64],
            cursor: 0,
        }
    }

    pub fn hash64(frame: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in frame {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        if h == 0 { 1 } else { h }
    }

    /// Returns `true` if `frame` is NEW (and records it); returns `false` if already seen.
    pub fn check_and_record(&mut self, frame: &[u8]) -> bool {
        let digest = Self::hash64(frame);
        if self.seen_hashes.contains(&digest) {
            return false;
        }
        self.seen_hashes[self.cursor] = digest;
        self.cursor = (self.cursor + 1) % self.seen_hashes.len();
        true
    }
}
