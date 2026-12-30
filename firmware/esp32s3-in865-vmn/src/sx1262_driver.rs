//! Register-accurate Semtech `SX1262` SPI command state machine (`no_std`, zero heap).

/// Standard Semtech SX1262 TCXO/XTAL reference clock (`32.000 MHz`).
pub const SX1262_XTAL_FREQ_HZ: u64 = 32_000_000;

// Semtech SX1261/2 Datasheet Rev 2.1 Table 11-1 Operational Opcodes
pub const OPCODE_SET_SLEEP: u8 = 0x84;
pub const OPCODE_SET_STANDBY: u8 = 0x80;
pub const OPCODE_SET_TX: u8 = 0x83;
pub const OPCODE_SET_RX: u8 = 0x82;
pub const OPCODE_SET_CAD: u8 = 0xC5;
pub const OPCODE_SET_PACKET_TYPE: u8 = 0x8A;
pub const OPCODE_SET_RF_FREQUENCY: u8 = 0x86;
pub const OPCODE_SET_PA_CONFIG: u8 = 0x95;
pub const OPCODE_SET_TX_PARAMS: u8 = 0x8E;
pub const OPCODE_SET_BUFFER_BASE_ADDR: u8 = 0x8F;
pub const OPCODE_SET_MODULATION_PARAMS: u8 = 0x8B;
pub const OPCODE_SET_PACKET_PARAMS: u8 = 0x8C;
pub const OPCODE_SET_CAD_PARAMS: u8 = 0x88;
pub const OPCODE_SET_DIO_IRQ_PARAMS: u8 = 0x08;
pub const OPCODE_GET_IRQ_STATUS: u8 = 0x12;
pub const OPCODE_CLEAR_IRQ_STATUS: u8 = 0x02;
pub const OPCODE_SET_DIO2_AS_RF_SWITCH: u8 = 0x9D;
pub const OPCODE_SET_DIO3_AS_TCXO_CTRL: u8 = 0x97;
pub const OPCODE_CALIBRATE_IMAGE: u8 = 0x98;
pub const OPCODE_WRITE_BUFFER: u8 = 0x0E;
pub const OPCODE_READ_BUFFER: u8 = 0x1E;
pub const OPCODE_GET_RX_BUFFER_STATUS: u8 = 0x13;
pub const OPCODE_GET_PACKET_STATUS: u8 = 0x14;
pub const OPCODE_WRITE_REGISTER: u8 = 0x0D;

/// SX1262 Over-Current Protection (`OCP`) register address (`140 mA` for `+22 dBm` HP PA).
pub const REG_OCP_CONFIGURATION: u16 = 0x08E7;
/// SX1262 LoRa SyncWord MSB register (`0x3444` public / `0x1424` private; `0x24B4` Civic Mesh).
pub const REG_LORA_SYNC_WORD_MSB: u16 = 0x0740;

/// Global LoRa Alliance RP002 regional ISM profiles enforced inside the SX1262 driver
/// before any PLL frequency or PA TX power register write (`UC-34`, `UC-36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareLoRaRegion {
    In865,
    Eu868,
    Us915,
    As923,
    Au915,
    Kr920,
}

impl FirmwareLoRaRegion {
    pub const fn freq_range_hz(self) -> (u32, u32) {
        match self {
            Self::In865 => (865_000_000, 868_000_000),
            Self::Eu868 => (863_000_000, 870_000_000),
            Self::Us915 => (902_000_000, 928_000_000),
            Self::As923 => (920_000_000, 923_000_000),
            Self::Au915 => (915_000_000, 928_000_000),
            Self::Kr920 => (920_000_000, 923_000_000),
        }
    }

    /// Maximum TX power supported by SX1262 hardware (22 dBm) capped by regional conducted limit.
    pub const fn max_tx_power_dbm(self) -> i8 {
        match self {
            Self::Eu868 | Self::Kr920 => 14,
            Self::As923 => 16,
            Self::In865 | Self::Us915 | Self::Au915 => 22,
        }
    }

    /// Semtech SX1262 Datasheet Table 9-2 `CalibrateImage` `(freq1, freq2)` bytes.
    pub const fn calibrate_image_bytes(self) -> (u8, u8) {
        match self {
            Self::In865 | Self::Eu868 => (0xD7, 0xDB), // 863-870 MHz
            Self::Us915 | Self::As923 | Self::Au915 | Self::Kr920 => (0xE1, 0xE9), // 902-928 MHz
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareHalError {
    SpiBusFailure,
    BusyTimeout,
    FrequencyOutOfIn865Band(u32),
    FrequencyOutOfRegionBand(FirmwareLoRaRegion, u32),
    TxPowerAboveHardwareMax(i8),
    TxPowerAboveRegionMax(FirmwareLoRaRegion, i8),
    PayloadTooLarge(usize),
    InvalidFrameHeader,
}

impl core::fmt::Display for FirmwareHalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SpiBusFailure => write!(f, "SX1262 SPI bus failure"),
            Self::BusyTimeout => write!(f, "SX1262 BUSY pin timeout"),
            Self::FrequencyOutOfIn865Band(hz) => {
                write!(f, "RF frequency {hz} Hz is outside WPC IN865 (865-868 MHz)")
            }
            Self::FrequencyOutOfRegionBand(region, hz) => {
                write!(f, "RF frequency {hz} Hz is outside {region:?} legal ISM band")
            }
            Self::TxPowerAboveHardwareMax(dbm) => {
                write!(f, "TX power {dbm} dBm exceeds SX1262 hardware maximum")
            }
            Self::TxPowerAboveRegionMax(region, dbm) => {
                write!(f, "TX power {dbm} dBm exceeds {region:?} regulatory cap")
            }
            Self::PayloadTooLarge(len) => write!(f, "LoRa payload {len} bytes exceeds limit"),
            Self::InvalidFrameHeader => write!(f, "invalid SX1262 frame header"),
        }
    }
}

impl core::error::Error for FirmwareHalError {}

/// IRQ bitmasks per Semtech SX1262 Table 13-29.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sx1262IrqMask(pub u16);

impl Sx1262IrqMask {
    pub const TX_DONE: u16 = 1 << 0;
    pub const RX_DONE: u16 = 1 << 1;
    pub const CRC_ERR: u16 = 1 << 6;
    pub const CAD_DONE: u16 = 1 << 7;
    pub const CAD_DETECTED: u16 = 1 << 8;
    pub const TIMEOUT: u16 = 1 << 9;

    pub const DEFAULT_ACTIVE: u16 = Self::TX_DONE
        | Self::RX_DONE
        | Self::CRC_ERR
        | Self::CAD_DONE
        | Self::CAD_DETECTED
        | Self::TIMEOUT;
}

/// Demodulated RSSI / SNR metrics read after `RX_DONE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sx1262PacketStatus {
    pub rssi_pkt_dbm: i16,
    pub snr_pkt_db_quarter: i8,
}

/// Hardware Abstraction Layer trait implemented by `esp-hal` SPI2 + GPIO pins on ESP32-S3
/// and by `MockSx1262Hal` during `cargo test --workspace`.
pub trait RadioBusHal {
    fn reset_pulse(&mut self) -> Result<(), FirmwareHalError>;
    fn wait_while_busy(&mut self, max_polls: u32) -> Result<(), FirmwareHalError>;
    fn spi_write_cmd(&mut self, cmd_and_args: &[u8]) -> Result<(), FirmwareHalError>;
    fn spi_transfer_cmd(
        &mut self,
        tx_header: &[u8],
        rx_out: &mut [u8],
    ) -> Result<(), FirmwareHalError>;
    fn spi_write_fifo(&mut self, offset: u8, payload: &[u8]) -> Result<(), FirmwareHalError>;
    fn spi_read_fifo(&mut self, offset: u8, rx_buf: &mut [u8]) -> Result<(), FirmwareHalError>;
}

/// Converts an RF carrier frequency in Hz (`865_000_000..=868_000_000`) to the 32-bit
/// Semtech SX1262 PLL step register:
/// $\text{rf\_freq\_reg} = \left\lfloor \frac{f_{\text{Hz}} \times 2^{25}}{32{,}000{,}000} \right\rfloor$.
pub const fn freq_hz_to_sx1262_pll_steps(freq_hz: u32) -> Result<u32, FirmwareHalError> {
    if freq_hz < 865_000_000 || freq_hz > 868_000_000 {
        return Err(FirmwareHalError::FrequencyOutOfIn865Band(freq_hz));
    }
    let steps = ((freq_hz as u64) << 25) / SX1262_XTAL_FREQ_HZ;
    Ok(steps as u32)
}

/// Converts an RF carrier frequency in Hz for any supported LoRa Alliance RP002 region
/// to the 32-bit Semtech SX1262 PLL step register, failing closed outside the region's band.
pub const fn freq_hz_to_sx1262_pll_steps_for_region(
    region: FirmwareLoRaRegion,
    freq_hz: u32,
) -> Result<u32, FirmwareHalError> {
    let (min_hz, max_hz) = region.freq_range_hz();
    if freq_hz < min_hz || freq_hz > max_hz {
        return Err(FirmwareHalError::FrequencyOutOfRegionBand(region, freq_hz));
    }
    let steps = ((freq_hz as u64) << 25) / SX1262_XTAL_FREQ_HZ;
    Ok(steps as u32)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioOperatingState {
    Uninitialized,
    StandbyXosc,
    RxContinuous,
    CadListenBeforeTalk,
    Transmitting,
    DeepSleep,
}

/// Deterministic `SX1262` radio driver enforcing WPC `IN865` band limits and CAD Listen-Before-Talk.
#[derive(Debug)]
pub struct Sx1262Driver<H: RadioBusHal> {
    hal: H,
    state: RadioOperatingState,
    active_region: FirmwareLoRaRegion,
    active_freq_hz: u32,
    tx_power_dbm: i8,
    spreading_factor: u8,
}

impl<H: RadioBusHal> Sx1262Driver<H> {
    pub const fn new(hal: H) -> Self {
        Self {
            hal,
            state: RadioOperatingState::Uninitialized,
            active_region: FirmwareLoRaRegion::In865,
            active_freq_hz: 865_402_500,
            tx_power_dbm: 22,
            spreading_factor: 9,
        }
    }

    #[inline]
    pub const fn state(&self) -> RadioOperatingState {
        self.state
    }

    #[inline]
    pub const fn active_freq_hz(&self) -> u32 {
        self.active_freq_hz
    }

    #[inline]
    pub fn hal_mut(&mut self) -> &mut H {
        &mut self.hal
    }

    /// Initializes the Semtech SX1262 for any of the 6 LoRa Alliance RP002 regions,
    /// enforcing regional ISM frequency bounds and conducted TX power limits fail-closed:
    /// 1. Hardware NRST pulse + BUSY wait
    /// 2. `SetStandby(STDBY_RC)`
    /// 3. `SetDio3AsTcxoCtrl(1.8V, 5ms delay)` + `SetDio2AsRfSwitchCtrl(true)`
    /// 4. `SetPacketType(PACKET_TYPE_LORA = 0x01)`
    /// 5. `CalibrateImage` per Table 9-2 (863–870 MHz or 902–928 MHz)
    /// 6. High-Power PA config + `OCP=0x38`
    /// 7. `SetBufferBaseAddress(tx=0x00, rx=0x00)` + carrier frequency + `SF/BW125/CR4_5`
    /// 8. Custom Civic Mesh SyncWord (`0x24B4`) + DIO1 IRQ mask.
    pub fn init_region_vmn(
        &mut self,
        region: FirmwareLoRaRegion,
        initial_freq_hz: u32,
        tx_power_dbm: i8,
        spreading_factor: u8,
    ) -> Result<(), FirmwareHalError> {
        if tx_power_dbm < -9 {
            return Err(FirmwareHalError::TxPowerAboveHardwareMax(tx_power_dbm));
        }
        if tx_power_dbm > region.max_tx_power_dbm() {
            return Err(FirmwareHalError::TxPowerAboveRegionMax(region, tx_power_dbm));
        }
        let pll = freq_hz_to_sx1262_pll_steps_for_region(region, initial_freq_hz)?;
        let (img_lo, img_hi) = region.calibrate_image_bytes();

        self.hal.reset_pulse()?;
        self.hal.wait_while_busy(10_000)?;
        self.cmd(&[OPCODE_SET_STANDBY, 0x00])?;
        self.cmd(&[OPCODE_SET_DIO3_AS_TCXO_CTRL, 0x02, 0x00, 0x01, 0x40])?;
        self.cmd(&[OPCODE_SET_DIO2_AS_RF_SWITCH, 0x01])?;
        self.cmd(&[OPCODE_SET_PACKET_TYPE, 0x01])?;
        self.cmd(&[OPCODE_CALIBRATE_IMAGE, img_lo, img_hi])?;
        self.cmd(&[OPCODE_SET_PA_CONFIG, 0x04, 0x07, 0x00, 0x01])?;
        self.write_reg(REG_OCP_CONFIGURATION, &[0x38])?;
        self.cmd(&[OPCODE_SET_TX_PARAMS, tx_power_dbm as u8, 0x04])?;
        self.cmd(&[OPCODE_SET_BUFFER_BASE_ADDR, 0x00, 0x00])?;
        let fb = pll.to_be_bytes();
        self.cmd(&[OPCODE_SET_RF_FREQUENCY, fb[0], fb[1], fb[2], fb[3]])?;
        let sf = spreading_factor;
        if !(7..=12).contains(&sf) {
            return Err(FirmwareHalError::InvalidFrameHeader);
        }
        let ldro = u8::from(sf >= 11);
        self.cmd(&[OPCODE_SET_MODULATION_PARAMS, sf, 0x04, 0x01, ldro])?;
        self.write_reg(REG_LORA_SYNC_WORD_MSB, &[0x24, 0xB4])?;
        let irq = Sx1262IrqMask::DEFAULT_ACTIVE.to_be_bytes();
        self.cmd(&[
            OPCODE_SET_DIO_IRQ_PARAMS,
            irq[0],
            irq[1],
            irq[0],
            irq[1],
            0x00,
            0x00,
            0x00,
            0x00,
        ])?;

        self.active_region = region;
        self.active_freq_hz = initial_freq_hz;
        self.tx_power_dbm = tx_power_dbm;
        self.spreading_factor = sf;
        self.state = RadioOperatingState::StandbyXosc;
        Ok(())
    }

    /// Tunes the SX1262 PLL to a new channel inside the currently initialized region's ISM band.
    pub fn set_region_channel(&mut self, freq_hz: u32) -> Result<(), FirmwareHalError> {
        let pll = freq_hz_to_sx1262_pll_steps_for_region(self.active_region, freq_hz)?;
        let fb = pll.to_be_bytes();
        self.cmd(&[OPCODE_SET_RF_FREQUENCY, fb[0], fb[1], fb[2], fb[3]])?;
        self.active_freq_hz = freq_hz;
        Ok(())
    }

    pub fn init_in865_vmn(
        &mut self,
        initial_freq_hz: u32,
        tx_power_dbm: i8,
        spreading_factor: u8,
    ) -> Result<(), FirmwareHalError> {
        if !(-9..=22).contains(&tx_power_dbm) {
            return Err(FirmwareHalError::TxPowerAboveHardwareMax(tx_power_dbm));
        }
        let _ = freq_hz_to_sx1262_pll_steps(initial_freq_hz)?;
        self.init_region_vmn(
            FirmwareLoRaRegion::In865,
            initial_freq_hz,
            tx_power_dbm,
            spreading_factor,
        )
    }

    /// Tunes the SX1262 PLL to a new WPC `IN865` channel (`865.0625`, `865.4025`, `865.9850`, `866.5500 MHz`).
    pub fn set_in865_channel(&mut self, freq_hz: u32) -> Result<(), FirmwareHalError> {
        let pll = freq_hz_to_sx1262_pll_steps(freq_hz)?;
        let fb = pll.to_be_bytes();
        self.cmd(&[OPCODE_SET_RF_FREQUENCY, fb[0], fb[1], fb[2], fb[3]])?;
        self.active_freq_hz = freq_hz;
        Ok(())
    }

    /// Starts Channel Activity Detection (`CAD` Listen-Before-Talk, 4 symbols, exit to Standby)
    /// so multiple village nodes never collide mid-packet.
    pub fn start_cad_listen_before_talk(&mut self) -> Result<(), FirmwareHalError> {
        // cadSymbolNum = CAD_ON_4_SYMB (0x02), cadDetPeak = SF + 13, cadDetMin = 10, cadExitMode = CAD_ONLY (0x00)
        let det_peak = self.spreading_factor.saturating_add(13);
        self.cmd(&[OPCODE_SET_CAD_PARAMS, 0x02, det_peak, 10, 0x00, 0x00, 0x00, 0x00])?;
        self.cmd(&[OPCODE_SET_CAD])?;
        self.state = RadioOperatingState::CadListenBeforeTalk;
        Ok(())
    }

    /// Loads a `<= 250 B` civic LoRa frame into the SX1262 256-byte FIFO and triggers `SetTx`.
    pub fn transmit_frame(&mut self, frame: &[u8]) -> Result<(), FirmwareHalError> {
        if frame.is_empty() || frame.len() > 250 {
            return Err(FirmwareHalError::PayloadTooLarge(frame.len()));
        }
        self.cmd(&[OPCODE_SET_STANDBY, 0x01])?; // STDBY_XOSC

        // PacketParams: Preamble=8 (0x0008), ExplicitHeader=0x00, PayloadLen, CRC_ON=0x01, StandardIQ=0x00
        self.cmd(&[
            OPCODE_SET_PACKET_PARAMS,
            0x00,
            0x08,
            0x00,
            frame.len() as u8,
            0x01,
            0x00,
        ])?;

        self.hal.wait_while_busy(5_000)?;
        self.hal.spi_write_fifo(0x00, frame)?;

        // Clear prior IRQs and start TX with 5-second safety hardware timeout (5000 ms / 15.625 us = 320_000 = 0x04E200)
        self.cmd(&[OPCODE_CLEAR_IRQ_STATUS, 0xFF, 0xFF])?;
        self.cmd(&[OPCODE_SET_TX, 0x04, 0xE2, 0x00])?;
        self.state = RadioOperatingState::Transmitting;
        Ok(())
    }

    /// Places the SX1262 into continuous LoRa receive mode (`0xFFFFFF`).
    pub fn start_rx_continuous(&mut self) -> Result<(), FirmwareHalError> {
        self.cmd(&[
            OPCODE_SET_PACKET_PARAMS,
            0x00,
            0x08,
            0x00,
            250,
            0x01,
            0x00,
        ])?;
        self.cmd(&[OPCODE_SET_RX, 0xFF, 0xFF, 0xFF])?;
        self.state = RadioOperatingState::RxContinuous;
        Ok(())
    }

    /// Places the SX1262 into warm-config retention sleep (`0x04`, `< 1.2 uA`) during LiFePO4 brownouts.
    pub fn enter_warm_sleep(&mut self) -> Result<(), FirmwareHalError> {
        self.cmd(&[OPCODE_SET_SLEEP, 0x04])?;
        self.state = RadioOperatingState::DeepSleep;
        Ok(())
    }

    /// Reads and clears pending SX1262 DIO1 IRQ flags.
    pub fn poll_and_clear_irq(&mut self) -> Result<u16, FirmwareHalError> {
        self.hal.wait_while_busy(5_000)?;
        // GetIrqStatus: [0x12, NOP] -> [status, irq_msb, irq_lsb]
        let mut rx = [0_u8; 3];
        self.hal
            .spi_transfer_cmd(&[OPCODE_GET_IRQ_STATUS, 0x00], &mut rx)?;
        let flags = u16::from_be_bytes([rx[1], rx[2]]);
        if flags != 0 {
            self.cmd(&[OPCODE_CLEAR_IRQ_STATUS, rx[1], rx[2]])?;
        }
        if (flags & Sx1262IrqMask::TX_DONE) != 0 {
            self.state = RadioOperatingState::StandbyXosc;
        }
        Ok(flags)
    }

    /// Reads a received LoRa frame (`<= 250 B`) and its RSSI/SNR metadata out of the SX1262 FIFO.
    pub fn read_received_packet(
        &mut self,
        out_buf: &mut [u8; 250],
    ) -> Result<(usize, Sx1262PacketStatus), FirmwareHalError> {
        self.hal.wait_while_busy(5_000)?;
        let mut rx_stat = [0_u8; 3];
        self.hal
            .spi_transfer_cmd(&[OPCODE_GET_RX_BUFFER_STATUS, 0x00], &mut rx_stat)?;
        let payload_len = rx_stat[1] as usize;
        let start_ptr = rx_stat[2];
        if payload_len == 0 || payload_len > 250 {
            return Err(FirmwareHalError::PayloadTooLarge(payload_len));
        }

        self.hal.wait_while_busy(5_000)?;
        self.hal
            .spi_read_fifo(start_ptr, &mut out_buf[..payload_len])?;

        self.hal.wait_while_busy(5_000)?;
        let mut pkt_stat = [0_u8; 4];
        self.hal
            .spi_transfer_cmd(&[OPCODE_GET_PACKET_STATUS, 0x00], &mut pkt_stat)?;
        let rssi_pkt_dbm = -(i16::from(pkt_stat[1]) / 2);
        let snr_pkt_db_quarter = pkt_stat[2] as i8;

        Ok((
            payload_len,
            Sx1262PacketStatus {
                rssi_pkt_dbm,
                snr_pkt_db_quarter,
            },
        ))
    }

    fn cmd(&mut self, bytes: &[u8]) -> Result<(), FirmwareHalError> {
        self.hal.wait_while_busy(5_000)?;
        self.hal.spi_write_cmd(bytes)
    }

    fn write_reg(&mut self, addr: u16, data: &[u8]) -> Result<(), FirmwareHalError> {
        let ab = addr.to_be_bytes();
        let mut buf = [0_u8; 7];
        if data.len() > 4 {
            return Err(FirmwareHalError::PayloadTooLarge(data.len()));
        }
        buf[0] = OPCODE_WRITE_REGISTER;
        buf[1] = ab[0];
        buf[2] = ab[1];
        buf[3..(3 + data.len())].copy_from_slice(data);
        self.cmd(&buf[..(3 + data.len())])
    }
}
