use crate::errors::RouterTransportError;
use civic_types::issue::LORA_VMN_MAX_FRAME_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// India WPC G.S.R. 853(E) license-exempt Short Range Device LoRa band boundaries (`865-868 MHz`).
pub const WPC_IN865_MIN_FREQ_HZ: u32 = 865_000_000;
pub const WPC_IN865_MAX_FREQ_HZ: u32 = 868_000_000;
pub const WPC_IN865_MAX_ERP_DBM: i8 = 30; // 1 Watt ERP ceiling

const ROLLING_WINDOW_MS: u64 = 3_600_000; // 1 hour in milliseconds

/// Standard LoRaWAN Regional Parameters RP002-1.0.4 **`IN865`** mandatory + civic uplink channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum In865ChannelHz {
    /// 865.0625 MHz (Mandatory Join/Uplink Channel 1)
    Ch1_865_0625MHz = 865_062_500,
    /// 865.4025 MHz (Mandatory Join/Uplink Channel 2)
    Ch2_865_4025MHz = 865_402_500,
    /// 865.9850 MHz (Mandatory Join/Uplink Channel 3)
    Ch3_865_9850MHz = 865_985_000,
    /// 866.5500 MHz (Civic VMN Inter-Village Mesh Channel 4)
    Ch4_866_5500MHz = 866_550_000,
}

impl In865ChannelHz {
    #[inline]
    pub const fn freq_hz(self) -> u32 {
        self as u32
    }
}

/// WPC `IN865` duty-cycle hardware class:
/// - `SolarVmnGateway`: `<= 10.0%` (`360,000 ms` per rolling hour)
/// - `CitizenEndNode`: `<= 2.5%` (`90,000 ms` per rolling hour)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum In865DutyRole {
    SolarVmnGateway,
    CitizenEndNode,
}

impl In865DutyRole {
    pub const fn max_airtime_ms_per_hour(self) -> u64 {
        match self {
            Self::SolarVmnGateway => 360_000, // 10.0% of 3,600,000 ms
            Self::CitizenEndNode => 90_000,   //  2.5% of 3,600,000 ms
        }
    }
}

/// SX1262 LoRa physical-layer radio configuration validated against WPC `IN865` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct In865LoRaModemConfig {
    pub freq_hz: u32,
    pub erp_dbm: i8,
    /// Spreading factor (`7..=12`; default `9` for ~2-8 km village/urban-slum reach).
    pub spreading_factor: u8,
    /// Bandwidth in Hz (`125_000`, `250_000`, or `500_000`).
    pub bandwidth_hz: u32,
    /// Coding rate denominator (`5..=8` representing `4/5 .. 4/8`).
    pub coding_rate_denom: u8,
    pub preamble_symbols: u16,
    pub crc_enabled: bool,
    pub explicit_header: bool,
}

impl In865LoRaModemConfig {
    /// Default WPC-compliant `IN865` Village Mesh Node profile (`865.4025 MHz`, `SF9/BW125`, `CR 4/5`, `27 dBm`).
    pub const fn default_in865_vmn() -> Self {
        Self {
            freq_hz: In865ChannelHz::Ch2_865_4025MHz.freq_hz(),
            erp_dbm: 27,
            spreading_factor: 9,
            bandwidth_hz: 125_000,
            coding_rate_denom: 5,
            preamble_symbols: 8,
            crc_enabled: true,
            explicit_header: true,
        }
    }

    pub fn validate(&self) -> Result<(), RouterTransportError> {
        if !(WPC_IN865_MIN_FREQ_HZ..=WPC_IN865_MAX_FREQ_HZ).contains(&self.freq_hz) {
            return Err(RouterTransportError::FrequencyOutsideIn865Band {
                freq_hz: self.freq_hz,
            });
        }
        if self.erp_dbm > WPC_IN865_MAX_ERP_DBM {
            return Err(RouterTransportError::ErpExceedsWpcLimit {
                erp_dbm: self.erp_dbm,
            });
        }
        if !(7..=12).contains(&self.spreading_factor) {
            return Err(RouterTransportError::InvalidLoRaModemConfig(
                "spreading_factor must be in 7..=12",
            ));
        }
        if !matches!(self.bandwidth_hz, 125_000 | 250_000 | 500_000) {
            return Err(RouterTransportError::InvalidLoRaModemConfig(
                "bandwidth_hz must be 125000, 250000, or 500000",
            ));
        }
        if !(5..=8).contains(&self.coding_rate_denom) {
            return Err(RouterTransportError::InvalidLoRaModemConfig(
                "coding_rate_denom must be in 5..=8 (4/5..4/8)",
            ));
        }
        Ok(())
    }
}

/// Computes exact Semtech SX1262 LoRa Time-on-Air (`ToA`) in ceiling milliseconds per
/// Semtech SX1261/2 Datasheet Section 6.1.4 using pure integer/microsecond arithmetic.
pub fn compute_sx1262_airtime_ms(
    modem: &In865LoRaModemConfig,
    payload_bytes: usize,
) -> Result<u64, RouterTransportError> {
    modem.validate()?;
    if payload_bytes > LORA_VMN_MAX_FRAME_BYTES {
        return Err(RouterTransportError::ProtocolError(
            civic_types::errors::CivicTypeError::PayloadBudgetExceeded {
                actual: payload_bytes,
                max: LORA_VMN_MAX_FRAME_BYTES,
            },
        ));
    }

    let sf = i64::from(modem.spreading_factor);
    let bw = u64::from(modem.bandwidth_hz);
    // Symbol time in microseconds: (2^SF * 1_000_000) / BW
    let t_sym_us = ((1_u64 << modem.spreading_factor) * 1_000_000) / bw;
    // Low Data Rate Optimization active when symbol duration >= 16.38 ms (16,380 us)
    let de = if t_sym_us >= 16_380 { 1_i64 } else { 0_i64 };
    let ih = if modem.explicit_header { 0_i64 } else { 1_i64 };
    let crc = if modem.crc_enabled { 1_i64 } else { 0_i64 };

    let num = 8 * (payload_bytes as i64) - 4 * sf + 28 + 16 * crc - 20 * ih;
    let den = 4 * (sf - 2 * de);
    let ceil_div = if num <= 0 {
        0_i64
    } else {
        (num + den - 1) / den
    };
    let n_payload_symbols = (8 + ceil_div * i64::from(modem.coding_rate_denom)) as u64;

    // Total frame time in quarter-symbols: 4*(preamble + n_payload) + 17 (since 4.25 * 4 = 17)
    let total_quarter_symbols = 4 * (u64::from(modem.preamble_symbols) + n_payload_symbols) + 17;
    let total_us = (total_quarter_symbols * t_sym_us).div_ceil(4);
    Ok(total_us.div_ceil(1_000))
}

/// Statutory priority queue tier for off-grid solar Village Mesh Node transmissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LoRaTxPriority {
    CompactCosignBatch = 0,
    StandardCivicTicket = 1,
    StatutoryBreachOrEmergency = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedLoRaPacket {
    pub packet_id: String,
    pub priority: LoRaTxPriority,
    pub channel: In865ChannelHz,
    pub raw_frame_bytes: Vec<u8>,
    pub computed_airtime_ms: u64,
}

/// Sliding 1-hour WPC `IN865` duty-cycle governor & priority packet scheduler for
/// ESP32-S3 / Raspberry Pi Zero 2 W Village Mesh Nodes (`VMN`).
#[derive(Debug, Clone)]
pub struct In865LoRaScheduler {
    role: In865DutyRole,
    modem: In865LoRaModemConfig,
    /// `(transmitted_at_unix_ms, airtime_ms)` entries within the last `3,600,000 ms`.
    tx_history: VecDeque<(u64, u64)>,
    tx_queue: Vec<QueuedLoRaPacket>,
    rr_channel_cursor: usize,
}

impl In865LoRaScheduler {
    const CHANNELS: [In865ChannelHz; 4] = [
        In865ChannelHz::Ch1_865_0625MHz,
        In865ChannelHz::Ch2_865_4025MHz,
        In865ChannelHz::Ch3_865_9850MHz,
        In865ChannelHz::Ch4_866_5500MHz,
    ];

    pub fn new(role: In865DutyRole, modem: In865LoRaModemConfig) -> Result<Self, RouterTransportError> {
        modem.validate()?;
        Ok(Self {
            role,
            modem,
            tx_history: VecDeque::new(),
            tx_queue: Vec::new(),
            rr_channel_cursor: 0,
        })
    }

    /// Validates `raw_frame_bytes` (`<= 250 B`), computes SX1262 airtime, assigns the next
    /// round-robin `IN865` channel, and enqueues by statutory `LoRaTxPriority`.
    pub fn enqueue_frame(
        &mut self,
        packet_id: impl Into<String>,
        priority: LoRaTxPriority,
        raw_frame_bytes: Vec<u8>,
    ) -> Result<u64, RouterTransportError> {
        let computed_airtime_ms = compute_sx1262_airtime_ms(&self.modem, raw_frame_bytes.len())?;
        let channel = Self::CHANNELS[self.rr_channel_cursor % Self::CHANNELS.len()];
        self.rr_channel_cursor = self.rr_channel_cursor.wrapping_add(1);

        self.tx_queue.push(QueuedLoRaPacket {
            packet_id: packet_id.into(),
            priority,
            channel,
            raw_frame_bytes,
            computed_airtime_ms,
        });
        // Keep highest statutory priority at the back for O(1) pop
        self.tx_queue.sort_by_key(|p| p.priority);
        Ok(computed_airtime_ms)
    }

    pub fn airtime_used_in_rolling_hour(&mut self, now_unix_ms: u64) -> u64 {
        let cutoff = now_unix_ms.saturating_sub(ROLLING_WINDOW_MS);
        while let Some(&(ts, _)) = self.tx_history.front() {
            if ts < cutoff {
                self.tx_history.pop_front();
            } else {
                break;
            }
        }
        self.tx_history.iter().map(|&(_, dur)| dur).sum()
    }

    #[inline]
    pub fn queued_len(&self) -> usize {
        self.tx_queue.len()
    }

    /// Pops and authorizes transmission of the highest-priority queued `IN865` LoRa frame if
    /// doing so strictly honors the WPC rolling 1-hour duty-cycle ceiling (`<= 10%` or `<= 2.5%`).
    pub fn pop_next_authorized_tx(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<Option<QueuedLoRaPacket>, RouterTransportError> {
        let Some(candidate) = self.tx_queue.last() else {
            return Ok(None);
        };
        let packet_ms = candidate.computed_airtime_ms;
        let used_ms = self.airtime_used_in_rolling_hour(now_unix_ms);
        let max_ms = self.role.max_airtime_ms_per_hour();

        if used_ms + packet_ms > max_ms {
            return Err(RouterTransportError::DutyCycleBudgetExhausted {
                used_ms,
                packet_ms,
                max_ms,
            });
        }

        let pkt = self.tx_queue.pop();
        if let Some(ref p) = pkt {
            self.tx_history.push_back((now_unix_ms, p.computed_airtime_ms));
        }
        Ok(pkt)
    }
}
