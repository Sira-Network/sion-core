//! # `esp32s3-in865-vmn`
//!
//! Heap-free, `#![no_std]`-compatible firmware engine for off-grid Solar Village Mesh Nodes (`VMN`)
//! built on **ESP32-S3 + Semtech SX1262** operating in India's license-exempt **WPC `IN865`
//! (`865.000–868.000 MHz`)** band:
//! - **`sx1262_driver`**: Hardware-abstracted SPI + BUSY/DIO1/NRST driver implementing exact
//!   Semtech SX1261/2 datasheet opcodes, 32 MHz TCXO PLL synthesis, Channel Activity Detection
//!   (`CAD`) Listen-Before-Talk collision avoidance, and `<= 250 B` packet TX/RX.
//! - **`wpc_in865_duty`**: Zero-allocation 60-minute ring-bucket duty-cycle enforcer guaranteeing
//!   `<= 10.0%` (`360,000 ms/hr`) gateway airtime and `<= 2.5%` (`90,000 ms/hr`) end-node airtime.
//! - **`kiss_uart_mesh`**: Stack-allocated KISS/SLIP UART codec (`CRC-16-CCITT` `0x1021`)
//!   interoperating byte-for-byte with `services/vmn-lora-gateway-daemon`, paired with a 64-slot
//!   1-hop mesh repeater deduplication ring.
//! - **`solar_power_fsm`**: `LiFePO4` (`3.2V` nominal / `3.65V` charge) MPPT solar voltage
//!   hysteresis controller protecting rural nodes through multi-day monsoon cloud cover.

#![cfg_attr(not(any(test, feature = "std-host")), no_std)]

#[cfg(feature = "embedded-hal-bus")]
pub mod hal_embedded;
pub mod kiss_uart_mesh;
pub mod node_controller;
pub mod solar_power_fsm;
pub mod sx1262_driver;
pub mod wpc_in865_duty;

pub mod prelude {
    pub use crate::kiss_uart_mesh::{
        crc16_ccitt, kiss_decode_fixed, kiss_encode_fixed, MeshDeduplicatorRing,
        KISS_MAX_ENCODED_BYTES, LORA_MAX_PAYLOAD_BYTES,
    };
    pub use crate::node_controller::{Esp32S3VmnController, FirmwareStepReport};
    pub use crate::solar_power_fsm::{LiFePo4PowerGovernor, SolarPowerMode};
    #[cfg(feature = "embedded-hal-bus")]
    pub use crate::hal_embedded::EmbeddedHalSx1262Bus;
    pub use crate::sx1262_driver::{
        freq_hz_to_sx1262_pll_steps, freq_hz_to_sx1262_pll_steps_for_region, FirmwareHalError,
        FirmwareLoRaRegion, RadioBusHal, Sx1262Driver, Sx1262IrqMask, Sx1262PacketStatus,
        SX1262_XTAL_FREQ_HZ,
    };
    pub use crate::wpc_in865_duty::{
        compute_in865_airtime_ms, FixedTxQueue, In865FirmwareChannel, In865FirmwareModem,
        Rolling60MinDutyRegulator, WpcNodeClass,
    };
}
