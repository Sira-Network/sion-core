//! `#![no_std]`, zero-`unsafe` `embedded-hal 1.0` SPI + GPIO hardware bus adapter for SX1262.
//! Works directly with `esp-hal` SPI2 + GPIO pins on physical ESP32-S3 + SX1262 boards
//! (e.g. Heltec WiFi LoRa 32 V3 / LilyGO T3-S3) as well as mock `embedded-hal` buses in tests.

use crate::sx1262_driver::{
    FirmwareHalError, RadioBusHal, OPCODE_READ_BUFFER, OPCODE_WRITE_BUFFER,
};
use embedded_hal::delay::DelayNs;
use embedded_hal::digital::{InputPin, OutputPin};
use embedded_hal::spi::{Operation, SpiDevice};

#[derive(Debug)]
pub struct EmbeddedHalSx1262Bus<SPI, BUSY, RST, D> {
    spi: SPI,
    busy: BUSY,
    nrst: RST,
    delay: D,
}

impl<SPI, BUSY, RST, D> EmbeddedHalSx1262Bus<SPI, BUSY, RST, D>
where
    SPI: SpiDevice<u8>,
    BUSY: InputPin,
    RST: OutputPin,
    D: DelayNs,
{
    pub const fn new(spi: SPI, busy: BUSY, nrst: RST, delay: D) -> Self {
        Self {
            spi,
            busy,
            nrst,
            delay,
        }
    }

    pub fn into_inner(self) -> (SPI, BUSY, RST, D) {
        (self.spi, self.busy, self.nrst, self.delay)
    }
}

impl<SPI, BUSY, RST, D> RadioBusHal for EmbeddedHalSx1262Bus<SPI, BUSY, RST, D>
where
    SPI: SpiDevice<u8>,
    BUSY: InputPin,
    RST: OutputPin,
    D: DelayNs,
{
    fn reset_pulse(&mut self) -> Result<(), FirmwareHalError> {
        self.nrst
            .set_low()
            .map_err(|_| FirmwareHalError::SpiBusFailure)?;
        self.delay.delay_ms(2);
        self.nrst
            .set_high()
            .map_err(|_| FirmwareHalError::SpiBusFailure)?;
        self.delay.delay_ms(5);
        Ok(())
    }

    fn wait_while_busy(&mut self, max_polls: u32) -> Result<(), FirmwareHalError> {
        for _ in 0..max_polls {
            match self.busy.is_high() {
                Ok(false) => return Ok(()),
                Ok(true) => self.delay.delay_us(100),
                Err(_) => return Err(FirmwareHalError::SpiBusFailure),
            }
        }
        Err(FirmwareHalError::BusyTimeout)
    }

    fn spi_write_cmd(&mut self, cmd_and_args: &[u8]) -> Result<(), FirmwareHalError> {
        self.spi
            .write(cmd_and_args)
            .map_err(|_| FirmwareHalError::SpiBusFailure)
    }

    fn spi_transfer_cmd(
        &mut self,
        tx_header: &[u8],
        rx_out: &mut [u8],
    ) -> Result<(), FirmwareHalError> {
        // Callers pass `[opcode, 0x00]` expecting `rx_out` to contain `[status, payload...]`.
        // On real SX1262 hardware, the first byte after the 1-byte opcode IS the `Status` byte,
        // so clock out only the 1-byte opcode before reading `rx_out` to avoid a 1-byte shift.
        let opcode_slice = if tx_header.len() == 2 && tx_header[1] == 0x00 {
            &tx_header[..1]
        } else {
            tx_header
        };
        let mut ops = [Operation::Write(opcode_slice), Operation::Read(rx_out)];
        self.spi
            .transaction(&mut ops)
            .map_err(|_| FirmwareHalError::SpiBusFailure)
    }

    fn spi_write_fifo(&mut self, offset: u8, payload: &[u8]) -> Result<(), FirmwareHalError> {
        if payload.len() > 250 {
            return Err(FirmwareHalError::PayloadTooLarge(payload.len()));
        }
        let header = [OPCODE_WRITE_BUFFER, offset];
        let mut ops = [Operation::Write(&header), Operation::Write(payload)];
        self.spi
            .transaction(&mut ops)
            .map_err(|_| FirmwareHalError::SpiBusFailure)
    }

    fn spi_read_fifo(&mut self, offset: u8, rx_buf: &mut [u8]) -> Result<(), FirmwareHalError> {
        if rx_buf.len() > 250 {
            return Err(FirmwareHalError::PayloadTooLarge(rx_buf.len()));
        }
        let header = [OPCODE_READ_BUFFER, offset, 0x00];
        let mut ops = [Operation::Write(&header), Operation::Read(rx_buf)];
        self.spi
            .transaction(&mut ops)
            .map_err(|_| FirmwareHalError::SpiBusFailure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sx1262_driver::{FirmwareLoRaRegion, Sx1262Driver};
    use core::convert::Infallible;
    use embedded_hal::digital::ErrorType as DigitalErrorType;
    use embedded_hal::spi::ErrorType as SpiErrorType;

    struct MockSpi {
        writes: Vec<Vec<u8>>,
    }
    impl SpiErrorType for MockSpi {
        type Error = Infallible;
    }
    impl SpiDevice<u8> for MockSpi {
        fn transaction(&mut self, ops: &mut [Operation<'_, u8>]) -> Result<(), Self::Error> {
            let mut combined = Vec::new();
            for op in ops.iter_mut() {
                match op {
                    Operation::Write(w) => combined.extend_from_slice(w),
                    Operation::Read(r) => r.fill(0),
                    Operation::Transfer(r, w) => {
                        combined.extend_from_slice(w);
                        r.fill(0);
                    }
                    Operation::TransferInPlace(buf) => combined.extend_from_slice(buf),
                    Operation::DelayNs(_) => {}
                }
            }
            self.writes.push(combined);
            Ok(())
        }
    }

    struct MockBusy(bool);
    impl DigitalErrorType for MockBusy {
        type Error = Infallible;
    }
    impl InputPin for MockBusy {
        fn is_high(&mut self) -> Result<bool, Self::Error> {
            Ok(self.0)
        }
        fn is_low(&mut self) -> Result<bool, Self::Error> {
            Ok(!self.0)
        }
    }

    struct MockRst(Vec<bool>);
    impl DigitalErrorType for MockRst {
        type Error = Infallible;
    }
    impl OutputPin for MockRst {
        fn set_low(&mut self) -> Result<(), Self::Error> {
            self.0.push(false);
            Ok(())
        }
        fn set_high(&mut self) -> Result<(), Self::Error> {
            self.0.push(true);
            Ok(())
        }
    }

    struct MockDelay;
    impl DelayNs for MockDelay {
        fn delay_ns(&mut self, _ns: u32) {}
    }

    #[test]
    fn embedded_hal_bus_enforces_rp002_and_busy_timeout() {
        let bus = EmbeddedHalSx1262Bus::new(MockSpi { writes: Vec::new() }, MockBusy(false), MockRst(Vec::new()), MockDelay);
        let mut drv = Sx1262Driver::new(bus);

        // Self-attack #6: EU868 rejects US915 frequency & >14 dBm TX power fail-closed
        assert_eq!(
            drv.init_region_vmn(FirmwareLoRaRegion::Eu868, 915_000_000, 14, 9),
            Err(FirmwareHalError::FrequencyOutOfRegionBand(FirmwareLoRaRegion::Eu868, 915_000_000))
        );
        assert_eq!(
            drv.init_region_vmn(FirmwareLoRaRegion::Eu868, 868_100_000, 22, 9),
            Err(FirmwareHalError::TxPowerAboveRegionMax(FirmwareLoRaRegion::Eu868, 22))
        );

        // Valid IN865 & EU868 init emit proper SPI commands
        assert!(drv.init_region_vmn(FirmwareLoRaRegion::Eu868, 868_100_000, 14, 9).is_ok());
        assert!(drv.init_region_vmn(FirmwareLoRaRegion::Us915, 902_300_000, 20, 9).is_ok());

        // BUSY stuck high fails closed with BusyTimeout
        let stuck = EmbeddedHalSx1262Bus::new(MockSpi { writes: Vec::new() }, MockBusy(true), MockRst(Vec::new()), MockDelay);
        let mut stuck_drv = Sx1262Driver::new(stuck);
        assert_eq!(
            stuck_drv.init_region_vmn(FirmwareLoRaRegion::In865, 865_402_500, 14, 9),
            Err(FirmwareHalError::BusyTimeout)
        );
    }

    #[test]
    fn sx1262_spi_transfer_cmd_no_off_by_one_and_controller_api() {
        use crate::kiss_uart_mesh::KISS_MAX_ENCODED_BYTES;
        use crate::node_controller::Esp32S3VmnController;
        use crate::sx1262_driver::{
            Sx1262IrqMask, OPCODE_GET_IRQ_STATUS, OPCODE_GET_PACKET_STATUS,
            OPCODE_GET_RX_BUFFER_STATUS, OPCODE_READ_BUFFER,
        };

        struct ByteAccurateSx1262Spi {
            last_cmd: u8,
            fifo: Vec<u8>,
        }
        impl SpiErrorType for ByteAccurateSx1262Spi {
            type Error = Infallible;
        }
        impl SpiDevice<u8> for ByteAccurateSx1262Spi {
            fn transaction(&mut self, ops: &mut [Operation<'_, u8>]) -> Result<(), Self::Error> {
                let mut tx = Vec::new();
                for op in ops.iter_mut() {
                    match op {
                        Operation::Write(w) => tx.extend_from_slice(w),
                        Operation::Read(r) => match tx.first().copied().unwrap_or(0) {
                            OPCODE_GET_IRQ_STATUS => {
                                // Only 1-byte opcode should have been written before reading [Status, IRQ_MSB, IRQ_LSB]
                                assert_eq!(tx.len(), 1, "GetIrqStatus must write 1 opcode byte only");
                                r.copy_from_slice(&[0x22, 0x00, Sx1262IrqMask::RX_DONE as u8]);
                            }
                            OPCODE_GET_RX_BUFFER_STATUS => {
                                assert_eq!(tx.len(), 1, "GetRxBufferStatus must write 1 opcode byte only");
                                r.copy_from_slice(&[0x22, 5, 0x10]);
                            }
                            OPCODE_GET_PACKET_STATUS => {
                                assert_eq!(tx.len(), 1, "GetPacketStatus must write 1 opcode byte only");
                                r.copy_from_slice(&[0x22, 160, 20, 0]);
                            }
                            OPCODE_READ_BUFFER => {
                                assert_eq!(tx.len(), 3);
                                r.copy_from_slice(&self.fifo[..r.len()]);
                            }
                            _ => r.fill(0),
                        },
                        _ => {}
                    }
                }
                self.last_cmd = tx.first().copied().unwrap_or(0);
                Ok(())
            }
        }

        let bus = EmbeddedHalSx1262Bus::new(
            ByteAccurateSx1262Spi {
                last_cmd: 0,
                fifo: b"HELLO".to_vec(),
            },
            MockBusy(false),
            MockRst(Vec::new()),
            MockDelay,
        );
        let mut drv = Sx1262Driver::new(bus);
        assert_eq!(drv.poll_and_clear_irq(), Ok(Sx1262IrqMask::RX_DONE));
        let mut rx_buf = [0_u8; 250];
        let (len, stat) = drv.read_received_packet(&mut rx_buf).expect("rx packet");
        assert_eq!(len, 5);
        assert_eq!(&rx_buf[..5], b"HELLO");
        assert_eq!(stat.rssi_pkt_dbm, -80);

        // Compile-time + runtime check matching esp32s3-board/src/main.rs exact API
        let bus2 = EmbeddedHalSx1262Bus::new(
            ByteAccurateSx1262Spi {
                last_cmd: 0,
                fifo: b"WORLD".to_vec(),
            },
            MockBusy(false),
            MockRst(Vec::new()),
            MockDelay,
        );
        let mut ctrl = Esp32S3VmnController::boot_solar_gateway(bus2).expect("boot");
        let mut uart_out = [0_u8; KISS_MAX_ENCODED_BYTES];
        let rep = ctrl.step_tick(100, 3_320, true, &mut uart_out).expect("tick");
        assert!(rep.forwarded_uart_rx_bytes > 0);
    }
}
