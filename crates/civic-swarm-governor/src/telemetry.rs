use serde::{Deserialize, Serialize};

/// Current physical network interface state reported by Android ConnectivityManager / iOS NWPathMonitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RadioLinkType {
    /// Home/office/community Wi-Fi without cellular data metering.
    WifiUnmetered,
    /// Metered 4G/5G cellular data link.
    CellularMetered,
    /// Zero IP internet; local Bluetooth Low Energy / Wi-Fi Direct / USB LoRa `VMN` only.
    OfflineRadioOnly,
}

/// Real-time OS hardware telemetry snapshot sampled before admitting swarm tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTelemetrySnapshot {
    pub sampled_at_utc: i64,
    /// Battery charge level (`0..=100`).
    pub battery_pct: u8,
    /// True when connected to AC, USB-PD, or wireless charger.
    pub is_charging: bool,
    /// Battery / SoC thermal sensor in tenths of degrees Celsius (e.g. `365` = `36.5 C`).
    pub thermal_celsius_tenths: u16,
    /// Current resident memory consumed by the embedded civic swarm worker in MB.
    pub swarm_ram_used_mb: u32,
    /// Current disk usage of the local Blossom + event ring-buffer in MB.
    pub storage_used_mb: u32,
    pub link_type: RadioLinkType,
    /// Estimated payload transfer size in bytes for the candidate task being admitted.
    pub estimated_task_network_bytes: u64,
}
