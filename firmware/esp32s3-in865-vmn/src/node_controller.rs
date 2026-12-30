//! Top-level ESP32-S3 Village Mesh Node (`VMN`) event-loop coordinator combining
//! `Sx1262Driver`, `Rolling60MinDutyRegulator`, `FixedTxQueue`, `MeshDeduplicatorRing`,
//! KISS UART framing, and `LiFePo4PowerGovernor`.

use crate::kiss_uart_mesh::{
    kiss_decode_fixed, kiss_encode_fixed, MeshDeduplicatorRing, KISS_MAX_ENCODED_BYTES,
    LORA_MAX_PAYLOAD_BYTES,
};
use crate::solar_power_fsm::{LiFePo4PowerGovernor, SolarPowerMode};
use crate::sx1262_driver::{
    FirmwareHalError, RadioBusHal, RadioOperatingState, Sx1262Driver, Sx1262IrqMask,
};
use crate::wpc_in865_duty::{
    FixedTxQueue, In865FirmwareChannel, In865FirmwareModem, Rolling60MinDutyRegulator, WpcNodeClass,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareStepReport {
    pub power_mode: SolarPowerMode,
    pub radio_state: RadioOperatingState,
    pub used_hourly_airtime_ms: u32,
    pub pending_tx_frames: usize,
    pub forwarded_uart_rx_bytes: usize,
    pub cad_backoff_triggered: bool,
}

#[derive(Debug)]
pub struct Esp32S3VmnController<H: RadioBusHal> {
    radio: Sx1262Driver<H>,
    modem: In865FirmwareModem,
    duty: Rolling60MinDutyRegulator,
    tx_queue: FixedTxQueue,
    dedup: MeshDeduplicatorRing,
    power: LiFePo4PowerGovernor,
    cad_backoff_until_ms: u64,
}

impl<H: RadioBusHal> Esp32S3VmnController<H> {
    pub fn boot_solar_gateway(hal: H) -> Result<Self, FirmwareHalError> {
        let mut radio = Sx1262Driver::new(hal);
        let modem = In865FirmwareModem::default_sf9_bw125();
        radio.init_in865_vmn(
            In865FirmwareChannel::Ch2_865_4025.freq_hz(),
            22,
            modem.spreading_factor,
        )?;
        radio.start_rx_continuous()?;

        Ok(Self {
            radio,
            modem,
            duty: Rolling60MinDutyRegulator::new(WpcNodeClass::SolarVmnGateway10Pct),
            tx_queue: FixedTxQueue::new(),
            dedup: MeshDeduplicatorRing::new(),
            power: LiFePo4PowerGovernor::new(),
            cad_backoff_until_ms: 0,
        })
    }

    #[inline]
    pub fn radio_mut(&mut self) -> &mut Sx1262Driver<H> {
        &mut self.radio
    }

    /// Ingests a KISS-framed UART packet from the Raspberry Pi Zero 2 W (`vmn-lora-gateway-daemon`)
    /// or USB-tethered citizen smartphone, verifies `CRC-16-CCITT`, records its mesh hash,
    /// and queues it for WPC `IN865` CAD Listen-Before-Talk transmission.
    pub fn ingest_host_kiss_uart(
        &mut self,
        kiss_bytes: &[u8],
        is_urgent_breach: bool,
    ) -> Result<u32, FirmwareHalError> {
        let mut raw = [0_u8; LORA_MAX_PAYLOAD_BYTES];
        let len = kiss_decode_fixed(kiss_bytes, &mut raw)?;
        let _ = self.dedup.check_and_record(&raw[..len]);
        self.tx_queue
            .enqueue(&self.modem, &raw[..len], is_urgent_breach)
    }

    /// Executes one deterministic non-blocking firmware tick:
    /// 1. Updates `LiFePO4` solar brownout state.
    /// 2. Polls SX1262 DIO1 IRQs (`RX_DONE`, `CAD_DONE`, `CAD_DETECTED`, `TX_DONE`).
    /// 3. On `RX_DONE`, exports KISS-framed UART bytes to the host Pi/phone and optionally
    ///    re-queues 1-hop mesh repeat if `FullRepeaterAndCad` is active and unseen.
    /// 4. Initiates `CAD` Listen-Before-Talk when queued packets fit the WPC `IN865` 10% duty cap.
    pub fn step_tick(
        &mut self,
        now_ms: u64,
        lifepo4_mv: u16,
        solar_charging: bool,
        uart_tx_out: &mut [u8; KISS_MAX_ENCODED_BYTES],
    ) -> Result<FirmwareStepReport, FirmwareHalError> {
        let power_mode = self.power.update_telemetry(lifepo4_mv, solar_charging);
        let mut forwarded_uart_rx_bytes = 0_usize;
        let mut cad_backoff_triggered = false;

        if power_mode == SolarPowerMode::EmergencyBreachOnlyDeepSleep {
            let has_urgent = self
                .tx_queue
                .peek_highest_priority()
                .is_some_and(|(_, f)| f.is_urgent_breach);
            if !has_urgent && self.radio.state() != RadioOperatingState::DeepSleep {
                self.radio.enter_warm_sleep()?;
            }
        }

        if self.radio.state() != RadioOperatingState::DeepSleep {
            let irq = self.radio.poll_and_clear_irq()?;

            // Handle inbound LoRa packet
            if (irq & Sx1262IrqMask::RX_DONE) != 0 && (irq & Sx1262IrqMask::CRC_ERR) == 0 {
                let mut rx_payload = [0_u8; LORA_MAX_PAYLOAD_BYTES];
                let (plen, _stat) = self.radio.read_received_packet(&mut rx_payload)?;
                if self.dedup.check_and_record(&rx_payload[..plen]) {
                    forwarded_uart_rx_bytes =
                        kiss_encode_fixed(&rx_payload[..plen], uart_tx_out)?;
                    if power_mode == SolarPowerMode::FullRepeaterAndCad {
                        let _ = self
                            .tx_queue
                            .enqueue(&self.modem, &rx_payload[..plen], false);
                    }
                }
            }

            // Handle CAD Listen-Before-Talk completion
            if (irq & Sx1262IrqMask::CAD_DONE) != 0 {
                if (irq & Sx1262IrqMask::CAD_DETECTED) != 0 {
                    // Channel busy! Pseudo-random deterministic LBT backoff (180..430 ms)
                    self.cad_backoff_until_ms = now_ms + 180 + ((now_ms * 37) % 250);
                    cad_backoff_triggered = true;
                    self.radio.start_rx_continuous()?;
                } else if let Some((slot_idx, candidate)) = self.tx_queue.peek_highest_priority() {
                    if self.duty.try_commit_airtime(now_ms, candidate.airtime_ms) {
                        if let Some((ch, pkt)) = self.tx_queue.pop_slot(slot_idx) {
                            self.radio.set_in865_channel(ch.freq_hz())?;
                            self.radio
                                .transmit_frame(&pkt.payload[..(pkt.len as usize)])?;
                        }
                    } else {
                        self.radio.start_rx_continuous()?;
                    }
                }
            } else if (irq & Sx1262IrqMask::TX_DONE) != 0 {
                self.radio.start_rx_continuous()?;
            }
        }

        // Kick off CAD Listen-Before-Talk if idle in RX/Standby and a queued packet fits WPC 10% duty cap
        let can_start_tx = matches!(
            self.radio.state(),
            RadioOperatingState::RxContinuous
                | RadioOperatingState::StandbyXosc
                | RadioOperatingState::DeepSleep
        ) && now_ms >= self.cad_backoff_until_ms;

        if can_start_tx {
            if let Some((_, next_frame)) = self.tx_queue.peek_highest_priority() {
                let allowed_by_power = power_mode != SolarPowerMode::EmergencyBreachOnlyDeepSleep
                    || next_frame.is_urgent_breach;
                if allowed_by_power && self.duty.can_transmit(now_ms, next_frame.airtime_ms) {
                    self.radio.start_cad_listen_before_talk()?;
                }
            }
        }

        let used_hourly_airtime_ms = self.duty.used_airtime_ms(now_ms);
        Ok(FirmwareStepReport {
            power_mode,
            radio_state: self.radio.state(),
            used_hourly_airtime_ms,
            pending_tx_frames: self.tx_queue.len(),
            forwarded_uart_rx_bytes,
            cad_backoff_triggered,
        })
    }
}
