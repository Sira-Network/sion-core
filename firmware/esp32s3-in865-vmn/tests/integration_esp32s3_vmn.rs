use esp32s3_in865_vmn::prelude::*;
use esp32s3_in865_vmn::sx1262_driver::{
    RadioOperatingState, OPCODE_SET_CAD, OPCODE_SET_RF_FREQUENCY, OPCODE_SET_TX,
};

struct MockSx1262Hal {
    recorded_opcodes: Vec<Vec<u8>>,
    fifo: [u8; 256],
    rx_ready_len: u8,
    pending_irq: u16,
    simulate_channel_busy_once: bool,
}

impl Default for MockSx1262Hal {
    fn default() -> Self {
        Self {
            recorded_opcodes: Vec::new(),
            fifo: [0_u8; 256],
            rx_ready_len: 0,
            pending_irq: 0,
            simulate_channel_busy_once: false,
        }
    }
}

impl RadioBusHal for MockSx1262Hal {
    fn reset_pulse(&mut self) -> Result<(), FirmwareHalError> {
        Ok(())
    }
    fn wait_while_busy(&mut self, _max_polls: u32) -> Result<(), FirmwareHalError> {
        Ok(())
    }
    fn spi_write_cmd(&mut self, cmd: &[u8]) -> Result<(), FirmwareHalError> {
        self.recorded_opcodes.push(cmd.to_vec());
        match cmd.first().copied() {
            Some(OPCODE_SET_CAD) => {
                self.pending_irq |= Sx1262IrqMask::CAD_DONE;
                if self.simulate_channel_busy_once {
                    self.pending_irq |= Sx1262IrqMask::CAD_DETECTED;
                    self.simulate_channel_busy_once = false;
                }
            }
            Some(OPCODE_SET_TX) => {
                self.pending_irq |= Sx1262IrqMask::TX_DONE;
            }
            _ => {}
        }
        Ok(())
    }
    fn spi_transfer_cmd(
        &mut self,
        tx_header: &[u8],
        rx_out: &mut [u8],
    ) -> Result<(), FirmwareHalError> {
        match tx_header.first().copied() {
            Some(0x12) => {
                let b = self.pending_irq.to_be_bytes();
                rx_out[1] = b[0];
                rx_out[2] = b[1];
                self.pending_irq = 0;
            }
            Some(0x13) => {
                rx_out[1] = self.rx_ready_len;
                rx_out[2] = 0x00;
            }
            Some(0x14) => {
                rx_out[1] = 128; // -64 dBm
                rx_out[2] = 32;  // +8.0 dB SNR
            }
            _ => {}
        }
        Ok(())
    }
    fn spi_write_fifo(&mut self, offset: u8, payload: &[u8]) -> Result<(), FirmwareHalError> {
        let start = offset as usize;
        self.fifo[start..(start + payload.len())].copy_from_slice(payload);
        Ok(())
    }
    fn spi_read_fifo(&mut self, offset: u8, rx_buf: &mut [u8]) -> Result<(), FirmwareHalError> {
        let start = offset as usize;
        rx_buf.copy_from_slice(&self.fifo[start..(start + rx_buf.len())]);
        Ok(())
    }
}

#[test]
fn test_sx1262_in865_pll_steps_cad_lbt_kiss_uart_repeat_solar_brownout_and_10pct_wpc_cap() {
    // 1. Verify exact SX1262 32 MHz PLL register math & rejection of US915 / EU433 frequencies
    assert!(freq_hz_to_sx1262_pll_steps(915_000_000).is_err());
    assert!(freq_hz_to_sx1262_pll_steps(433_920_000).is_err());
    let pll_ch2 = freq_hz_to_sx1262_pll_steps(865_402_500).expect("valid IN865 Ch2");
    assert_eq!(pll_ch2, 907_440_291);

    // 2. Verify integer ToA matches Module 5's `civic-router-transport` vectors (128B->677ms, 190B->964ms, 250B->1230ms)
    let modem = In865FirmwareModem::default_sf9_bw125();
    assert_eq!(compute_in865_airtime_ms(&modem, 128).expect("128B"), 677);
    assert_eq!(compute_in865_airtime_ms(&modem, 190).expect("190B"), 964);
    assert_eq!(compute_in865_airtime_ms(&modem, 250).expect("250B"), 1230);

    // 3. Boot ESP32-S3 controller with CAD busy collision on first try -> backs off cleanly, then transmits!
    let mut hal = MockSx1262Hal {
        simulate_channel_busy_once: true,
        ..Default::default()
    };
    // Preload an inbound 190B frame with 0xC0/0xDB bytes to test KISS escaping + 1-hop mesh repeat
    let mut over_the_air = [0x42_u8; 190];
    over_the_air[0] = 0xC2;
    over_the_air[5] = 0xC0; // KISS_FEND byte inside payload
    over_the_air[6] = 0xDB; // KISS_FESC byte inside payload
    hal.fifo[..190].copy_from_slice(&over_the_air);
    hal.rx_ready_len = 190;
    hal.pending_irq = Sx1262IrqMask::RX_DONE;

    let mut ctrl = Esp32S3VmnController::boot_solar_gateway(hal).expect("boot VMN");
    let mut uart_out = [0_u8; KISS_MAX_ENCODED_BYTES];

    // Tick 1: Receives 190B frame over the air -> forwards KISS-framed packet to Raspberry Pi UART
    // AND enqueues 1-hop repeat -> starts CAD Listen-Before-Talk!
    let r1 = ctrl
        .step_tick(10_000, 3_340, true, &mut uart_out)
        .expect("tick 1");
    assert!(r1.forwarded_uart_rx_bytes > 192);
    let mut decoded_uart = [0_u8; LORA_MAX_PAYLOAD_BYTES];
    let dlen = kiss_decode_fixed(&uart_out[..r1.forwarded_uart_rx_bytes], &mut decoded_uart)
        .expect("decode KISS");
    assert_eq!(&decoded_uart[..dlen], &over_the_air);

    // Tick 2: CAD reports channel busy (`CAD_DETECTED`) -> triggers LBT backoff without transmitting!
    let r2 = ctrl
        .step_tick(10_015, 3_340, true, &mut uart_out)
        .expect("tick 2");
    assert!(r2.cad_backoff_triggered);
    assert_eq!(r2.used_hourly_airtime_ms, 0);

    // Tick 3 & 4 (after backoff expires at +500ms): CAD clear -> transmits 190B frame (964ms ToA recorded)!
    let _ = ctrl
        .step_tick(10_600, 3_340, true, &mut uart_out)
        .expect("tick 3 start CAD");
    let r4 = ctrl
        .step_tick(10_615, 3_340, true, &mut uart_out)
        .expect("tick 4 TX");
    assert_eq!(r4.used_hourly_airtime_ms, 964);
    assert!(ctrl
        .radio_mut()
        .hal_mut()
        .recorded_opcodes
        .iter()
        .any(|c| c.first() == Some(&OPCODE_SET_RF_FREQUENCY)));

    // 4. LiFePO4 brownout (`2890 mV` < `2950 mV`) puts SX1262 into `<1.2 uA` DeepSleep when idle
    let _ = ctrl
        .step_tick(12_000, 3_340, false, &mut uart_out)
        .expect("clear TX_DONE");
    let brownout = ctrl
        .step_tick(13_000, 2_890, false, &mut uart_out)
        .expect("brownout tick");
    assert_eq!(
        brownout.power_mode,
        SolarPowerMode::EmergencyBreachOnlyDeepSleep
    );
    assert_eq!(brownout.radio_state, RadioOperatingState::DeepSleep);

    // 5. Verify 60-minute rolling WPC 10% gateway cap (`360,000 ms/hr`) & 1-hour bucket expiry
    let mut reg = Rolling60MinDutyRegulator::new(WpcNodeClass::SolarVmnGateway10Pct);
    for idx in 0..292_u64 {
        // 292 * 1,230 ms = 359,160 ms (spread across minutes 0..29)
        assert!(reg.try_commit_airtime(idx * 6_000, 1_230));
    }
    // Next 1,230 ms packet would hit 360,390 ms > 360,000 ms -> strictly blocked!
    assert!(!reg.try_commit_airtime(292 * 6_000, 1_230));
    // Advance clock by 60 minutes -> old minute buckets expire cleanly and TX resumes!
    assert!(reg.try_commit_airtime(292 * 6_000 + 3_600_000, 1_230));
}
