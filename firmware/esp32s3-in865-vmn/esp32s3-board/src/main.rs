//! Physical ESP32-S3 + SX1262 Village Mesh Node entry point (Heltec WiFi LoRa 32 V3 pinout).
//! Pin mapping: SPI2 SCK=GPIO9, MOSI=GPIO10, MISO=GPIO11, NSS=GPIO8, NRST=GPIO12, BUSY=GPIO13, DIO1=GPIO14.
#![no_std]
#![no_main]

use embedded_hal_bus::spi::ExclusiveDevice;
use esp32s3_in865_vmn::prelude::{
    EmbeddedHalSx1262Bus, Esp32S3VmnController, KISS_MAX_ENCODED_BYTES,
};
use esp_backtrace as _;
use esp_hal::delay::Delay;
use esp_hal::gpio::{Input, Level, Output, Pull};
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::spi::Mode as SpiMode;
use esp_hal::time::RateExtU32;
use esp_hal::{init, main};
use esp_println::println;

#[main]
fn main() -> ! {
    let peripherals = init(esp_hal::Config::default());
    let delay = Delay::new();

    let spi = Spi::new(
        peripherals.SPI2,
        SpiConfig::default()
            .with_frequency(8_u32.MHz())
            .with_mode(SpiMode::_0),
    )
    .expect("SPI2 init")
    .with_sck(peripherals.GPIO9)
    .with_mosi(peripherals.GPIO10)
    .with_miso(peripherals.GPIO11);

    let nss = Output::new(peripherals.GPIO8, Level::High);
    let nrst = Output::new(peripherals.GPIO12, Level::High);
    let busy = Input::new(peripherals.GPIO13, Pull::None);
    let spi_dev = ExclusiveDevice::new_no_delay(spi, nss).expect("SPI device");

    let bus = EmbeddedHalSx1262Bus::new(spi_dev, busy, nrst, delay);
    let mut controller =
        Esp32S3VmnController::boot_solar_gateway(bus).expect("boot SX1262 solar gateway");
    println!("SION ESP32-S3 VMN booting (IN865 865-868 MHz, <=10% duty-cycle)");

    let mut uart_out = [0_u8; KISS_MAX_ENCODED_BYTES];
    let mut now_ms: u64 = 0;
    loop {
        match controller.step_tick(now_ms, 3_320, true, &mut uart_out) {
            Ok(rep) if rep.forwarded_uart_rx_bytes > 0 => {
                println!(
                    "RX forwarded {} B KISS frame (duty {} ms)",
                    rep.forwarded_uart_rx_bytes, rep.used_hourly_airtime_ms
                );
            }
            Ok(_) => {}
            Err(e) => {
                println!("VMN tick error: {e}");
            }
        }
        delay.delay_ms(100);
        now_ms = now_ms.saturating_add(100);
    }
}
