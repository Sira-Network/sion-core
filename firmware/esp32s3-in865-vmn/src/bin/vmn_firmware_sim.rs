use esp32s3_in865_vmn::prelude::*;

struct LoopbackHal {
    pending_irq: u16,
}

impl RadioBusHal for LoopbackHal {
    fn reset_pulse(&mut self) -> Result<(), FirmwareHalError> {
        Ok(())
    }
    fn wait_while_busy(&mut self, _max_polls: u32) -> Result<(), FirmwareHalError> {
        Ok(())
    }
    fn spi_write_cmd(&mut self, cmd: &[u8]) -> Result<(), FirmwareHalError> {
        if cmd.first().copied() == Some(esp32s3_in865_vmn::sx1262_driver::OPCODE_SET_CAD) {
            self.pending_irq |= Sx1262IrqMask::CAD_DONE;
        } else if cmd.first().copied() == Some(esp32s3_in865_vmn::sx1262_driver::OPCODE_SET_TX) {
            self.pending_irq |= Sx1262IrqMask::TX_DONE;
        }
        Ok(())
    }
    fn spi_transfer_cmd(
        &mut self,
        tx_header: &[u8],
        rx_out: &mut [u8],
    ) -> Result<(), FirmwareHalError> {
        if tx_header.first().copied()
            == Some(esp32s3_in865_vmn::sx1262_driver::OPCODE_GET_IRQ_STATUS)
            && rx_out.len() >= 3
        {
            let b = self.pending_irq.to_be_bytes();
            rx_out[1] = b[0];
            rx_out[2] = b[1];
            self.pending_irq = 0;
        }
        Ok(())
    }
    fn spi_write_fifo(&mut self, _offset: u8, _payload: &[u8]) -> Result<(), FirmwareHalError> {
        Ok(())
    }
    fn spi_read_fifo(&mut self, _offset: u8, _rx_buf: &mut [u8]) -> Result<(), FirmwareHalError> {
        Ok(())
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut ctrl = Esp32S3VmnController::boot_solar_gateway(LoopbackHal { pending_irq: 0 })?;
    let mut kiss_in = [0_u8; KISS_MAX_ENCODED_BYTES];
    let kiss_len = kiss_encode_fixed(b"CIVIC-IN865-SOLAR-VMN-BEACON", &mut kiss_in)
        .map_err(|e| format!("{e:?}"))?;
    let toa = ctrl
        .ingest_host_kiss_uart(&kiss_in[..kiss_len], true)
        .map_err(|e| format!("{e:?}"))?;

    let mut uart_out = [0_u8; KISS_MAX_ENCODED_BYTES];
    let _ = ctrl
        .step_tick(1_000, 3_320, true, &mut uart_out)
        .map_err(|e| format!("{e:?}"))?;
    let rep = ctrl
        .step_tick(1_010, 3_320, true, &mut uart_out)
        .map_err(|e| format!("{e:?}"))?;

    println!(
        "ESP32-S3 IN865 VMN simulator OK: ToA={}ms, HourlyUsed={}ms, State={:?}",
        toa, rep.used_hourly_airtime_ms, rep.radio_state
    );
    Ok(())
}
