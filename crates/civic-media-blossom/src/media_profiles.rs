//! Next-generation media codec ladder (`AVIF` → `JXL` → `WebP`, `AV1` → `VP9` → `H.264`)
//! and `Opus 1.5/1.6 DRED` low-bitrate speech profiles (`6–16 kbps`, zero dormant neural codec bloat).

use crate::errors::MediaBlossomError;
use serde::{Deserialize, Serialize};

pub const MIN_OPUS_BITRATE_BPS: u32 = 6_000;
pub const MAX_OPUS_BITRATE_BPS: u32 = 16_000;
pub const MAX_OPUS_DRED_DURATION_MS: u16 = 1_000;

/// Validated `Opus 1.5/1.6` speech encoding profile with Deep Redundancy (`DRED`) recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpusDredProfile {
    pub bitrate_bps: u32,
    pub frame_ms: u8,
    pub dred_duration_ms: u16,
    pub inband_fec: bool,
    pub dtx: bool,
}

impl OpusDredProfile {
    /// Ultra-frugal `6 kbps` speech with DRED recovery for rural 2G/3G & LoRa-bridged gateways.
    pub const fn rural_2g_6kbps() -> Self {
        Self {
            bitrate_bps: 6_000,
            frame_ms: 60,
            dred_duration_ms: 1_000,
            inband_fec: true,
            dtx: true,
        }
    }

    /// Balanced `12 kbps` default for citizen civic voice notes on congested 4G.
    pub const fn standard_civic_12kbps() -> Self {
        Self {
            bitrate_bps: 12_000,
            frame_ms: 40,
            dred_duration_ms: 400,
            inband_fec: true,
            dtx: true,
        }
    }

    /// High-clarity `16 kbps` wideband speech profile for official statements & hearings.
    pub const fn voice_clear_16kbps() -> Self {
        Self {
            bitrate_bps: 16_000,
            frame_ms: 20,
            dred_duration_ms: 200,
            inband_fec: true,
            dtx: false,
        }
    }

    pub fn validate(&self) -> Result<(), MediaBlossomError> {
        if self.bitrate_bps < MIN_OPUS_BITRATE_BPS || self.bitrate_bps > MAX_OPUS_BITRATE_BPS {
            return Err(MediaBlossomError::InvalidConfig(format!(
                "Opus bitrate {} outside [{MIN_OPUS_BITRATE_BPS}, {MAX_OPUS_BITRATE_BPS}]",
                self.bitrate_bps
            )));
        }
        if !matches!(self.frame_ms, 20 | 40 | 60) {
            return Err(MediaBlossomError::InvalidConfig(
                "Opus frame_ms must be 20, 40, or 60".to_string(),
            ));
        }
        if self.dred_duration_ms > MAX_OPUS_DRED_DURATION_MS {
            return Err(MediaBlossomError::InvalidConfig(format!(
                "DRED duration {}ms exceeds {MAX_OPUS_DRED_DURATION_MS}ms cap",
                self.dred_duration_ms
            )));
        }
        Ok(())
    }

    /// Estimated payload bytes for a continuous voice clip (excluding container overhead).
    pub fn estimated_bytes(&self, duration_secs: u64) -> u64 {
        (u64::from(self.bitrate_bps).saturating_mul(duration_secs)) / 8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageCodecChoice {
    Avif,
    Jxl,
    Webp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoCodecChoice {
    Av1,
    Vp9,
    H264,
}

/// Client capability flags used to choose the optimal next-gen media encode/decode ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMediaCapabilities {
    pub total_ram_mb: u32,
    pub supports_avif_encode: bool,
    pub supports_jxl_decode: bool,
    pub supports_av1_hw_decode: bool,
    pub supports_vp9_decode: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaCodecLadder {
    pub image_upload_codec: ImageCodecChoice,
    pub image_decode_preferred: ImageCodecChoice,
    pub max_upload_edge_px: u32,
    pub video_preferred: VideoCodecChoice,
    pub opus_profile: OpusDredProfile,
}

impl MediaCodecLadder {
    /// Selects image, video, and audio codecs while capping AVIF CPU encoding on low-RAM Android Go phones.
    pub fn select(caps: DeviceMediaCapabilities, constrained_network: bool) -> Self {
        let is_low_ram = caps.total_ram_mb > 0 && caps.total_ram_mb < 3_072;
        let image_upload_codec = if caps.supports_avif_encode && !is_low_ram {
            ImageCodecChoice::Avif
        } else {
            ImageCodecChoice::Webp
        };
        let image_decode_preferred = if caps.supports_jxl_decode {
            ImageCodecChoice::Jxl
        } else if caps.supports_avif_encode {
            ImageCodecChoice::Avif
        } else {
            ImageCodecChoice::Webp
        };
        let max_upload_edge_px = if is_low_ram {
            1_024
        } else if image_upload_codec == ImageCodecChoice::Avif {
            1_600
        } else {
            1_280
        };
        let video_preferred = if caps.supports_av1_hw_decode {
            VideoCodecChoice::Av1
        } else if caps.supports_vp9_decode {
            VideoCodecChoice::Vp9
        } else {
            VideoCodecChoice::H264
        };
        let opus_profile = if constrained_network {
            OpusDredProfile::rural_2g_6kbps()
        } else if is_low_ram {
            OpusDredProfile::standard_civic_12kbps()
        } else {
            OpusDredProfile::voice_clear_16kbps()
        };
        Self {
            image_upload_codec,
            image_decode_preferred,
            max_upload_edge_px,
            video_preferred,
            opus_profile,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opus_6kbps_dred_saves_62_5_percent_vs_16kbps() {
        let rural = OpusDredProfile::rural_2g_6kbps();
        let clear = OpusDredProfile::voice_clear_16kbps();
        rural.validate().expect("rural ok");
        clear.validate().expect("clear ok");
        let b6 = rural.estimated_bytes(60);
        let b16 = clear.estimated_bytes(60);
        assert_eq!(b6, 45_000);
        assert_eq!(b16, 120_000);
        assert_eq!((b16 - b6) * 1000 / b16, 625); // 62.5% reduction!
        assert!(OpusDredProfile { bitrate_bps: 3_000, ..rural }.validate().is_err());
        assert!(OpusDredProfile { frame_ms: 15, ..rural }.validate().is_err());
        assert!(OpusDredProfile { dred_duration_ms: 2_000, ..rural }.validate().is_err());
    }

    #[test]
    fn codec_ladder_caps_low_ram_android_go_and_prefers_modern_codecs() {
        let go_phone = DeviceMediaCapabilities {
            total_ram_mb: 2_048,
            supports_avif_encode: true,
            supports_jxl_decode: false,
            supports_av1_hw_decode: false,
            supports_vp9_decode: true,
        };
        let l_go = MediaCodecLadder::select(go_phone, true);
        assert_eq!(l_go.image_upload_codec, ImageCodecChoice::Webp);
        assert_eq!(l_go.max_upload_edge_px, 1_024);
        assert_eq!(l_go.video_preferred, VideoCodecChoice::Vp9);
        assert_eq!(l_go.opus_profile.bitrate_bps, 6_000);

        let modern = DeviceMediaCapabilities {
            total_ram_mb: 8_192,
            supports_avif_encode: true,
            supports_jxl_decode: true,
            supports_av1_hw_decode: true,
            supports_vp9_decode: true,
        };
        let l_mod = MediaCodecLadder::select(modern, false);
        assert_eq!(l_mod.image_upload_codec, ImageCodecChoice::Avif);
        assert_eq!(l_mod.image_decode_preferred, ImageCodecChoice::Jxl);
        assert_eq!(l_mod.video_preferred, VideoCodecChoice::Av1);
    }
}
