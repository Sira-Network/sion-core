//! Zero-heap (`no_std`) WPC G.S.R. 853(E) `IN865` (`865–868 MHz`) rolling 60-minute duty-cycle
//! governor and static statutory priority TX ring.

use crate::kiss_uart_mesh::LORA_MAX_PAYLOAD_BYTES;
use crate::sx1262_driver::FirmwareHalError;

/// Four WPC `IN865` LoRa channels hopped round-robin across village transmissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum In865FirmwareChannel {
    Ch1_865_0625 = 865_062_500,
    Ch2_865_4025 = 865_402_500,
    Ch3_865_9850 = 865_985_000,
    Ch4_866_5500 = 866_550_000,
}

impl In865FirmwareChannel {
    pub const ALL: [Self; 4] = [
        Self::Ch1_865_0625,
        Self::Ch2_865_4025,
        Self::Ch3_865_9850,
        Self::Ch4_866_5500,
    ];

    #[inline]
    pub const fn freq_hz(self) -> u32 {
        self as u32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WpcNodeClass {
    /// Solar Village Mesh Gateway (`<= 10.0%` = `360,000 ms` per rolling hour).
    SolarVmnGateway10Pct,
    /// Citizen Tethered End-Node (`<= 2.5%` = `90,000 ms` per rolling hour).
    CitizenEndNode2_5Pct,
}

impl WpcNodeClass {
    #[inline]
    pub const fn max_hourly_airtime_ms(self) -> u32 {
        match self {
            Self::SolarVmnGateway10Pct => 360_000,
            Self::CitizenEndNode2_5Pct => 90_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct In865FirmwareModem {
    pub spreading_factor: u8,
    pub bandwidth_hz: u32,
    pub coding_rate_denom: u8,
    pub preamble_symbols: u16,
}

impl In865FirmwareModem {
    pub const fn default_sf9_bw125() -> Self {
        Self {
            spreading_factor: 9,
            bandwidth_hz: 125_000,
            coding_rate_denom: 5,
            preamble_symbols: 8,
        }
    }
}

/// Exact integer Semtech SX1262 Time-on-Air (`ToA`) in ceiling milliseconds (matches
/// `civic-router-transport::compute_sx1262_airtime_ms` to the exact millisecond!).
pub const fn compute_in865_airtime_ms(
    modem: &In865FirmwareModem,
    payload_len: usize,
) -> Result<u32, FirmwareHalError> {
    if payload_len == 0 || payload_len > LORA_MAX_PAYLOAD_BYTES {
        return Err(FirmwareHalError::PayloadTooLarge(payload_len));
    }
    let sf = modem.spreading_factor as i64;
    let bw = modem.bandwidth_hz as u64;
    let t_sym_us = ((1_u64 << modem.spreading_factor) * 1_000_000) / bw;
    let de = if t_sym_us >= 16_380 { 1_i64 } else { 0_i64 };

    let num = 8 * (payload_len as i64) - 4 * sf + 28 + 16; // explicit header (ih=0), CRC on (crc=1)
    let den = 4 * (sf - 2 * de);
    let ceil_div = if num <= 0 { 0 } else { (num + den - 1) / den };
    let n_payload = (8 + ceil_div * (modem.coding_rate_denom as i64)) as u64;

    let quarter_syms = 4 * ((modem.preamble_symbols as u64) + n_payload) + 17;
    let total_us = quarter_syms.saturating_mul(t_sym_us).div_ceil(4);
    Ok(total_us.div_ceil(1_000) as u32)
}

/// Fixed 60-minute (`60 x 60_000 ms` 1-minute buckets) rolling duty-cycle tracker requiring
/// only `256 bytes` of static SRAM (`no_std` safe, zero `VecDeque` heap allocations).
#[derive(Debug, Clone)]
pub struct Rolling60MinDutyRegulator {
    class: WpcNodeClass,
    minute_buckets_ms: [u32; 60],
    last_minute_epoch: Option<u64>,
}

impl Rolling60MinDutyRegulator {
    pub const fn new(class: WpcNodeClass) -> Self {
        Self {
            class,
            minute_buckets_ms: [0_u32; 60],
            last_minute_epoch: None,
        }
    }

    fn advance_clock(&mut self, now_ms: u64) -> usize {
        let cur_min = now_ms / 60_000;
        match self.last_minute_epoch {
            None => {
                self.last_minute_epoch = Some(cur_min);
            }
            Some(prev_min) if cur_min > prev_min => {
                let elapsed_mins = cur_min - prev_min;
                if elapsed_mins >= 60 {
                    self.minute_buckets_ms = [0_u32; 60];
                } else {
                    let mut m = prev_min + 1;
                    while m <= cur_min {
                        self.minute_buckets_ms[(m % 60) as usize] = 0;
                        m += 1;
                    }
                }
                self.last_minute_epoch = Some(cur_min);
            }
            _ => {}
        }
        (cur_min % 60) as usize
    }

    pub fn used_airtime_ms(&mut self, now_ms: u64) -> u32 {
        let _ = self.advance_clock(now_ms);
        let mut sum = 0_u32;
        let mut i = 0;
        while i < 60 {
            sum = sum.saturating_add(self.minute_buckets_ms[i]);
            i += 1;
        }
        sum
    }

    pub fn can_transmit(&mut self, now_ms: u64, frame_airtime_ms: u32) -> bool {
        let used = self.used_airtime_ms(now_ms);
        used.saturating_add(frame_airtime_ms) <= self.class.max_hourly_airtime_ms()
    }

    pub fn try_commit_airtime(&mut self, now_ms: u64, frame_airtime_ms: u32) -> bool {
        if !self.can_transmit(now_ms, frame_airtime_ms) {
            return false;
        }
        let slot = self.advance_clock(now_ms);
        self.minute_buckets_ms[slot] =
            self.minute_buckets_ms[slot].saturating_add(frame_airtime_ms);
        true
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StaticQueuedFrame {
    pub occupied: bool,
    pub is_urgent_breach: bool,
    pub len: u8,
    pub airtime_ms: u32,
    pub payload: [u8; LORA_MAX_PAYLOAD_BYTES],
}

impl StaticQueuedFrame {
    const fn empty() -> Self {
        Self {
            occupied: false,
            is_urgent_breach: false,
            len: 0,
            airtime_ms: 0,
            payload: [0_u8; LORA_MAX_PAYLOAD_BYTES],
        }
    }
}

/// Static 16-slot priority TX buffer stored completely on the stack/BSS (`~4.1 KB` SRAM).
#[derive(Debug, Clone)]
pub struct FixedTxQueue {
    slots: [StaticQueuedFrame; 16],
    rr_channel_idx: usize,
}

impl Default for FixedTxQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl FixedTxQueue {
    pub const fn new() -> Self {
        Self {
            slots: [StaticQueuedFrame::empty(); 16],
            rr_channel_idx: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.occupied).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn enqueue(
        &mut self,
        modem: &In865FirmwareModem,
        frame: &[u8],
        is_urgent_breach: bool,
    ) -> Result<u32, FirmwareHalError> {
        let airtime_ms = compute_in865_airtime_ms(modem, frame.len())?;
        // Find free slot, or evict a non-urgent slot if an urgent statutory breach arrives
        let target_idx = self
            .slots
            .iter()
            .position(|s| !s.occupied)
            .or_else(|| {
                if is_urgent_breach {
                    self.slots.iter().position(|s| !s.is_urgent_breach)
                } else {
                    None
                }
            });

        let Some(idx) = target_idx else {
            return Err(FirmwareHalError::BusyTimeout);
        };

        let mut buf = [0_u8; LORA_MAX_PAYLOAD_BYTES];
        buf[..frame.len()].copy_from_slice(frame);
        self.slots[idx] = StaticQueuedFrame {
            occupied: true,
            is_urgent_breach,
            len: frame.len() as u8,
            airtime_ms,
            payload: buf,
        };
        Ok(airtime_ms)
    }

    pub fn peek_highest_priority(&self) -> Option<(usize, &StaticQueuedFrame)> {
        // Urgent statutory breaches preempt normal tickets & co-signs
        if let Some(pos) = self
            .slots
            .iter()
            .position(|s| s.occupied && s.is_urgent_breach)
        {
            return Some((pos, &self.slots[pos]));
        }
        self.slots
            .iter()
            .position(|s| s.occupied)
            .map(|pos| (pos, &self.slots[pos]))
    }

    pub fn pop_slot(&mut self, slot_idx: usize) -> Option<(In865FirmwareChannel, StaticQueuedFrame)> {
        if slot_idx >= self.slots.len() || !self.slots[slot_idx].occupied {
            return None;
        }
        let item = self.slots[slot_idx];
        self.slots[slot_idx].occupied = false;
        let ch = In865FirmwareChannel::ALL[self.rr_channel_idx % 4];
        self.rr_channel_idx = self.rr_channel_idx.wrapping_add(1);
        Some((ch, item))
    }
}
