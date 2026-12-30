//! Global region-selectable LoRa RP002 profiles & Sira micro-alert wire parser (`SION#44`).
//!
//! Keeps LoRa globally usable (NOT restricted to India `IN865`): each node picks the legal local
//! ISM band, EIRP ceiling, and duty cycle per LoRa Alliance RP002. `SiraLoRaMicroAlert` parses
//! the compact `<= 165 B` signed Sira micro-alert matching Python `encode_lora_micro_alert`
//! byte-for-byte (Audit #6b).

use k256::schnorr::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SIRA_LORA_MAX_FRAME_BYTES: usize = 165;
pub const SIRA_LORA_MAX_SUMMARY_BYTES: usize = 80;
pub const SIRA_LORA_VERSION: u8 = 1;
const SIRA_LORA_DOMAIN: &[u8] = b"SIRA-LORA-V1|";
const SIRA_LORA_HEADER_BYTES: usize = 1 + 2 + 4 + 2 + 1 + 1; // 11 B
const SIRA_LORA_SIG_BYTES: usize = 64;
const SIRA_LORA_MIN_FRAME_BYTES: usize = SIRA_LORA_HEADER_BYTES + SIRA_LORA_SIG_BYTES; // 75 B

/// Global LoRa Alliance RP002 regional ISM profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LoRaRegionProfile {
    /// Europe ETSI: 863-870 MHz, 14 dBm EIRP, <= 1.0% duty cycle
    Eu868,
    /// North America FCC: 902-928 MHz, 30 dBm EIRP, FHSS (no duty-cycle cap)
    Us915,
    /// India WPC: 865-867 MHz, 30 dBm EIRP
    In865,
    /// Asia-Pacific: 915-928 MHz, 16 dBm EIRP
    As923,
    /// Australia / South America: 915-928 MHz, 30 dBm EIRP
    Au915,
    /// South Korea KCC: 920-923 MHz, 14 dBm EIRP
    Kr920,
}

impl LoRaRegionProfile {
    /// Legal ISM band boundaries `(min_hz, max_hz)` inclusive.
    pub const fn freq_range_hz(self) -> (u32, u32) {
        match self {
            Self::Eu868 => (863_000_000, 870_000_000),
            Self::Us915 => (902_000_000, 928_000_000),
            Self::In865 => (865_000_000, 867_000_000),
            Self::As923 => (915_000_000, 928_000_000),
            Self::Au915 => (915_000_000, 928_000_000),
            Self::Kr920 => (920_000_000, 923_000_000),
        }
    }

    /// Maximum typical EIRP ceiling in dBm for the region.
    pub const fn max_eirp_dbm(self) -> i8 {
        match self {
            Self::Eu868 | Self::Kr920 => 14,
            Self::As923 => 16,
            Self::Us915 | Self::In865 | Self::Au915 => 30,
        }
    }

    /// Regional statutory duty-cycle cap percentage, if applicable.
    pub const fn max_duty_cycle_pct(self) -> Option<f32> {
        match self {
            Self::Eu868 => Some(1.0),
            Self::Us915 | Self::In865 | Self::As923 | Self::Au915 | Self::Kr920 => None,
        }
    }

    /// Returns `true` if `freq_hz` lies inside this region's legal ISM band.
    pub const fn validate_freq_hz(self, freq_hz: u32) -> bool {
        let (min_hz, max_hz) = self.freq_range_hz();
        freq_hz >= min_hz && freq_hz <= max_hz
    }
}

/// Parsed compact Sira LoRa micro-alert (`<= 165 B`, matches Python `encode_lora_micro_alert`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiraLoRaMicroAlert {
    pub version: u8,
    pub msg_type: u8,
    pub key_id: u16,
    pub seq_ts: u32,
    pub ministry_id: u16,
    pub ges_score: u8,
    pub summary: String,
    pub raw_body: Vec<u8>,
    #[serde(with = "sig_hex_serde")]
    pub sig: [u8; 64],
}

mod sig_hex_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let raw = String::deserialize(d)?;
        let decoded = hex::decode(raw).map_err(serde::de::Error::custom)?;
        let arr: [u8; 64] = decoded
            .try_into()
            .map_err(|_| serde::de::Error::custom("signature must be 64 bytes"))?;
        Ok(arr)
    }
}

impl SiraLoRaMicroAlert {
    /// Parse and bounds-check a wire-encoded LoRa micro-alert fail-closed.
    pub fn parse(frame: &[u8]) -> Result<Self, String> {
        if frame.len() > SIRA_LORA_MAX_FRAME_BYTES {
            return Err(format!(
                "LoRa frame {} B exceeds {SIRA_LORA_MAX_FRAME_BYTES} B limit",
                frame.len()
            ));
        }
        if frame.len() < SIRA_LORA_MIN_FRAME_BYTES {
            return Err(format!(
                "LoRa frame too short ({} B < {SIRA_LORA_MIN_FRAME_BYTES} B)",
                frame.len()
            ));
        }
        let body_len = frame.len() - SIRA_LORA_SIG_BYTES;
        let body = &frame[..body_len];
        let sig_slice = &frame[body_len..];

        let ver_type = body[0];
        let version = (ver_type >> 4) & 0x0F;
        let msg_type = ver_type & 0x0F;
        if version != SIRA_LORA_VERSION {
            return Err(format!("unsupported LoRa alert version {version}"));
        }
        let key_id = u16::from_be_bytes([body[1], body[2]]);
        let seq_ts = u32::from_be_bytes([body[3], body[4], body[5], body[6]]);
        let ministry_id = u16::from_be_bytes([body[7], body[8]]);
        let ges_score = body[9];
        if ges_score > 100 {
            return Err(format!("invalid ges_score {ges_score} (> 100)"));
        }
        let summary_len = usize::from(body[10]);
        if summary_len > SIRA_LORA_MAX_SUMMARY_BYTES
            || SIRA_LORA_HEADER_BYTES + summary_len != body_len
        {
            return Err("LoRa summary length mismatch".to_string());
        }
        let summary = std::str::from_utf8(&body[SIRA_LORA_HEADER_BYTES..])
            .map_err(|_| "LoRa summary is not valid UTF-8".to_string())?
            .to_string();

        let mut sig = [0u8; 64];
        sig.copy_from_slice(sig_slice);

        Ok(Self {
            version,
            msg_type,
            key_id,
            seq_ts,
            ministry_id,
            ges_score,
            summary,
            raw_body: body.to_vec(),
            sig,
        })
    }

    /// Compute `SHA256(b"SIRA-LORA-V1|" || raw_body)` matching Sira's Python signer.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(SIRA_LORA_DOMAIN);
        hasher.update(&self.raw_body);
        let d = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    /// Verify BIP-340 Schnorr signature against a 32-byte x-only public key.
    pub fn verify_signature(&self, xonly_pubkey: &[u8; 32]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(xonly_pubkey.into()) else {
            return false;
        };
        let Ok(sig) = Signature::try_from(self.sig.as_slice()) else {
            return false;
        };
        let digest = self.signing_digest();
        vk.verify_raw(&digest, &sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_six_global_rp002_regions_validate_bands() {
        let cases = [
            (LoRaRegionProfile::Eu868, 868_100_000, 915_000_000, Some(1.0)),
            (LoRaRegionProfile::Us915, 915_000_000, 868_100_000, None),
            (LoRaRegionProfile::In865, 865_402_500, 915_000_000, None),
            (LoRaRegionProfile::As923, 923_200_000, 865_402_500, None),
            (LoRaRegionProfile::Au915, 916_800_000, 868_100_000, None),
            (LoRaRegionProfile::Kr920, 921_900_000, 915_000_000, None),
        ];
        for (region, good, bad, duty) in cases {
            assert!(region.validate_freq_hz(good), "{region:?} rejected {good}");
            assert!(!region.validate_freq_hz(bad), "{region:?} accepted {bad}");
            assert_eq!(region.max_duty_cycle_pct(), duty);
        }
    }

    #[test]
    fn micro_alert_parse_roundtrip_and_reject_oversize() {
        let summary = b"SO 1234(E) Min Finance";
        let mut frame = Vec::with_capacity(SIRA_LORA_HEADER_BYTES + summary.len() + 64);
        frame.push((SIRA_LORA_VERSION << 4) | 1);
        frame.extend_from_slice(&7u16.to_be_bytes());
        frame.extend_from_slice(&1_798_000_000u32.to_be_bytes());
        frame.extend_from_slice(&42u16.to_be_bytes());
        frame.push(78);
        frame.push(summary.len() as u8);
        frame.extend_from_slice(summary);
        frame.extend_from_slice(&[0xAAu8; 64]);

        let parsed = SiraLoRaMicroAlert::parse(&frame).expect("valid frame should parse");
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.msg_type, 1);
        assert_eq!(parsed.key_id, 7);
        assert_eq!(parsed.seq_ts, 1_798_000_000);
        assert_eq!(parsed.ministry_id, 42);
        assert_eq!(parsed.ges_score, 78);
        assert_eq!(parsed.summary, "SO 1234(E) Min Finance");

        // > 165 B frame rejected
        let too_big = vec![0u8; SIRA_LORA_MAX_FRAME_BYTES + 1];
        assert!(SiraLoRaMicroAlert::parse(&too_big).is_err());

        // > 80 B summary rejected
        let mut bad_sum = Vec::new();
        bad_sum.push((SIRA_LORA_VERSION << 4) | 1);
        bad_sum.extend_from_slice(&1u16.to_be_bytes());
        bad_sum.extend_from_slice(&1u32.to_be_bytes());
        bad_sum.extend_from_slice(&1u16.to_be_bytes());
        bad_sum.push(50);
        bad_sum.push(81);
        bad_sum.extend_from_slice(&[b'x'; 81]);
        bad_sum.extend_from_slice(&[0u8; 64]);
        assert!(SiraLoRaMicroAlert::parse(&bad_sum).is_err());
    }

    #[test]
    fn cross_language_python_bip340_vector_verifies_in_rust() {
        let pk_hex = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let frame_hex = "1100076b2b4d80002a4e16534f2031323334284529204d696e2046696e616e63655bb98b2e6960e93071a93a211f92ebd58c2ce6dd02788fc59a9d1fad1f46805986f445e77635cf4638c8bc9ff47efb2091081e09007d3aa4056506fd75e4b0f6";
        let pk: [u8; 32] = hex::decode(pk_hex)
            .expect("valid pk hex")
            .try_into()
            .expect("32 B pk");
        let frame = hex::decode(frame_hex).expect("valid frame hex");
        let parsed = SiraLoRaMicroAlert::parse(&frame).expect("python frame should parse");
        assert_eq!(parsed.summary, "SO 1234(E) Min Finance");
        assert!(parsed.verify_signature(&pk), "BIP-340 signature must match Sira Python");

        let mut wrong_pk = pk;
        wrong_pk[0] ^= 0x01;
        assert!(!parsed.verify_signature(&wrong_pk));
    }
}
