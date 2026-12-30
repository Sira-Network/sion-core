use crate::errors::CivicTypeError;
use crate::geohash::validate_geohash;
use crate::kinds::CivicEventKind;
use crate::time_utc::UtcDateTime;
use crate::CIVIC_PROTOCOL_VERSION;
use bitflags::bitflags;
use serde::{Deserialize, Serialize};

bitflags! {
    /// Micro-services a citizen explicitly authorizes their smartphone to donate.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct NodeRole: u32 {
        /// Geohash-sharded NIP-77 + ContextVM CEP-41 Ward Feed Cache
        const WARD_CACHE       = 0b0000_0001;
        /// Blinded FROSTR k-of-n Guardian Co-Signer (verifies zkLogin OIDC proofs)
        const FROSTR_GUARDIAN  = 0b0000_0010;
        /// NIP-B7 Blossom Content-Addressed Civic Evidence Mirror
        const BLOSSOM_MIRROR   = 0b0000_0100;
        /// On-Device NPU / Quantized IndicASR & Summarization ContextVM Worker
        const CVM_AI_WORKER    = 0b0000_1000;
        /// Hardened BitChat Noise BLE + Wi-Fi Direct Store-and-Forward Mule
        const BLE_MESH_MULE    = 0b0001_0000;
        /// USB/BLE-tethered WPC IN865 LoRa Village Mesh Node Uplink Bridge
        const LORA_VMN_BRIDGE  = 0b0010_0000;
    }
}

impl NodeRole {
    pub fn to_slug_list(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.contains(Self::WARD_CACHE) {
            out.push("cache");
        }
        if self.contains(Self::FROSTR_GUARDIAN) {
            out.push("frost_guardian");
        }
        if self.contains(Self::BLOSSOM_MIRROR) {
            out.push("blossom");
        }
        if self.contains(Self::CVM_AI_WORKER) {
            out.push("cvm_ai");
        }
        if self.contains(Self::BLE_MESH_MULE) {
            out.push("ble_mule");
        }
        if self.contains(Self::LORA_VMN_BRIDGE) {
            out.push("lora_bridge");
        }
        out
    }

    pub fn from_slug(slug: &str) -> Option<Self> {
        match slug {
            "cache" => Some(Self::WARD_CACHE),
            "frost_guardian" => Some(Self::FROSTR_GUARDIAN),
            "blossom" => Some(Self::BLOSSOM_MIRROR),
            "cvm_ai" => Some(Self::CVM_AI_WORKER),
            "ble_mule" => Some(Self::BLE_MESH_MULE),
            "lora_bridge" => Some(Self::LORA_VMN_BRIDGE),
            _ => None,
        }
    }
}

/// User-defined network metering constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "daily_cap_mb")]
pub enum NetworkMode {
    UnmeteredWifiOnly,
    MeteredWithDailyCapMb(u32),
    AlwaysAllowed,
}

/// Daily UTC availability schedule supporting overnight wrap-around (e.g. `23:00 -> 07:00`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailabilityWindow {
    /// Start minute of day in UTC (`0..1440`).
    pub start_minute_utc: u16,
    /// End minute of day in UTC (`0..1440`). If equal to `start_minute_utc`, 24h active.
    pub end_minute_utc: u16,
    /// 7-bit mask (`bit 0 = Monday .. bit 6 = Sunday`). `0x7F` = every day.
    pub active_weekdays_mask: u8,
}

impl AvailabilityWindow {
    pub const fn always_open() -> Self {
        Self {
            start_minute_utc: 0,
            end_minute_utc: 0,
            active_weekdays_mask: 0x7F,
        }
    }

    pub fn validate(&self) -> Result<(), CivicTypeError> {
        if self.start_minute_utc >= 1440 || self.end_minute_utc >= 1440 {
            return Err(CivicTypeError::InvalidResourceBudget(
                "availability minutes must be in 0..1440".to_string(),
            ));
        }
        if self.active_weekdays_mask & 0x7F == 0 {
            return Err(CivicTypeError::InvalidResourceBudget(
                "at least one weekday must be enabled".to_string(),
            ));
        }
        Ok(())
    }

    /// Evaluates whether a given Unix timestamp (seconds UTC) falls inside the user's window.
    pub fn is_open_at(&self, unix_timestamp_utc: i64) -> bool {
        let Some(dt) = UtcDateTime::from_unix_timestamp(unix_timestamp_utc) else {
            return false;
        };
        let weekday_bit = dt.weekday_mon0;
        if (self.active_weekdays_mask & (1 << weekday_bit)) == 0 {
            return false;
        }
        if self.start_minute_utc == self.end_minute_utc {
            return true;
        }
        let minute_now = u16::from(dt.hour) * 60 + u16::from(dt.minute);
        if self.start_minute_utc < self.end_minute_utc {
            minute_now >= self.start_minute_utc && minute_now < self.end_minute_utc
        } else {
            // Overnight wrap-around (e.g., 22:30 UTC -> 06:30 UTC)
            minute_now >= self.start_minute_utc || minute_now < self.end_minute_utc
        }
    }
}

/// Hardware resource envelope configured by the device owner via the 3-slider UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceBudget {
    /// Ring-buffer disk quota (`50 MB` Android Go floor up to `15,360 MB` flagship cap).
    pub storage_quota_mb: u32,
    /// Minimum battery percentage (`10..=100`) required when unplugged.
    pub min_battery_pct: u8,
    /// If true, node may run below `min_battery_pct` while actively plugged into AC/USB power.
    pub run_when_charging: bool,
    /// Hard thermal cutoff in tenths of degrees Celsius (default `380` = `38.0 C`).
    pub max_thermal_celsius_tenths: u16,
    /// Maximum resident memory budget in MB allocated to embedded `rust-nostr` + Blossom cache.
    pub max_ram_mb: u32,
    /// Network metering policy.
    pub network_mode: NetworkMode,
}

impl ResourceBudget {
    /// Safe default for high-end smartphones (2 GB cache, >35% battery, 38.0 C thermal cap, Wi-Fi only).
    pub const fn default_flagship() -> Self {
        Self {
            storage_quota_mb: 2048,
            min_battery_pct: 35,
            run_when_charging: true,
            max_thermal_celsius_tenths: 380,
            max_ram_mb: 256,
            network_mode: NetworkMode::UnmeteredWifiOnly,
        }
    }

    pub fn validate(&self) -> Result<(), CivicTypeError> {
        if !(50..=15_360).contains(&self.storage_quota_mb) {
            return Err(CivicTypeError::InvalidResourceBudget(format!(
                "storage_quota_mb {} outside [50, 15360]",
                self.storage_quota_mb
            )));
        }
        if !(10..=100).contains(&self.min_battery_pct) {
            return Err(CivicTypeError::InvalidResourceBudget(format!(
                "min_battery_pct {} outside [10, 100]",
                self.min_battery_pct
            )));
        }
        // Hard hardware safety ceiling: do not permit > 43.0 C battery/SoC temperature.
        if !(250..=430).contains(&self.max_thermal_celsius_tenths) {
            return Err(CivicTypeError::InvalidResourceBudget(format!(
                "max_thermal_celsius_tenths {} outside safe [250, 430] tenths-C range",
                self.max_thermal_celsius_tenths
            )));
        }
        if !(32..=2048).contains(&self.max_ram_mb) {
            return Err(CivicTypeError::InvalidResourceBudget(format!(
                "max_ram_mb {} outside [32, 2048]",
                self.max_ram_mb
            )));
        }
        if let NetworkMode::MeteredWithDailyCapMb(cap) = self.network_mode {
            if cap == 0 || cap > 50_000 {
                return Err(CivicTypeError::InvalidResourceBudget(
                    "metered daily cap must be 1..=50000 MB".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// `kind: 33885` Parameterized Replaceable Mobile Edge Node Manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileNodeManifest {
    /// Unique per-device identifier mapped to Nostr `["d", device_id]`.
    pub device_id: String,
    pub protocol_version: String,
    pub roles: NodeRole,
    pub budget: ResourceBudget,
    pub schedule: AvailabilityWindow,
    /// Geohash prefixes (`5` or `6` chars) this mobile node indexes and seeds.
    pub geohash_shards: Vec<String>,
    /// Public relays monitored for WebRTC signaling and NIP-46/CEP-8 RPC requests.
    pub webrtc_signal_relays: Vec<String>,
    /// Cashu mint URL for NIP-61 P2PK Nutzap micro-yield settlement.
    pub cashu_mint_url: String,
    /// P2PK hex public key locked on incoming NIP-61 Nutzaps.
    pub nutzap_p2pk_pubkey: String,
    /// Live pause indicator toggled immediately when any hardware constraint trips.
    pub paused_by_governor: bool,
    pub updated_at_utc: i64,
}

impl MobileNodeManifest {
    pub const KIND: CivicEventKind = CivicEventKind::MobileNodeManifest;

    pub fn validate(&self) -> Result<(), CivicTypeError> {
        if self.device_id.trim().is_empty() {
            return Err(CivicTypeError::MissingRequiredTag("d"));
        }
        if self.roles.is_empty() {
            return Err(CivicTypeError::InvalidResourceBudget(
                "at least one NodeRole must be enabled".to_string(),
            ));
        }
        self.budget.validate()?;
        self.schedule.validate()?;
        if self.geohash_shards.is_empty() {
            return Err(CivicTypeError::MissingRequiredTag("g"));
        }
        for gh in &self.geohash_shards {
            validate_geohash(gh)?;
        }
        Ok(())
    }

    /// Generates standard indexable Nostr tags so peers can query nearby active swarm
    /// nodes directly via `#g` and `#role` relay filters.
    pub fn to_nostr_tags(&self) -> Vec<Vec<String>> {
        let mut tags = vec![
            vec!["d".to_string(), self.device_id.clone()],
            vec!["ver".to_string(), self.protocol_version.clone()],
            vec![
                "status".to_string(),
                if self.paused_by_governor {
                    "paused".to_string()
                } else {
                    "active".to_string()
                },
            ],
            vec![
                "storage_mb".to_string(),
                self.budget.storage_quota_mb.to_string(),
            ],
            vec!["mint".to_string(), self.cashu_mint_url.clone()],
            vec!["p2pk".to_string(), self.nutzap_p2pk_pubkey.clone()],
        ];

        for role_slug in self.roles.to_slug_list() {
            tags.push(vec!["role".to_string(), role_slug.to_string()]);
        }
        for gh in &self.geohash_shards {
            tags.push(vec!["g".to_string(), gh.clone()]);
        }
        for relay in &self.webrtc_signal_relays {
            tags.push(vec!["signal".to_string(), relay.clone()]);
        }
        tags
    }

    /// Serializes the JSON `content` payload of the `kind: 33885` Nostr event.
    pub fn to_event_content_json(&self) -> Result<String, CivicTypeError> {
        self.validate()?;
        serde_json::to_string(self).map_err(|e| CivicTypeError::JsonError(e.to_string()))
    }

    /// Parses and validates a `kind: 33885` event from its kind integer and JSON content.
    pub fn from_event_content_json(kind: u16, content: &str) -> Result<Self, CivicTypeError> {
        if kind != Self::KIND.as_u16() {
            return Err(CivicTypeError::InvalidEventKind {
                expected: Self::KIND.as_u16(),
                actual: kind,
            });
        }
        let mut parsed: Self =
            serde_json::from_str(content).map_err(|e| CivicTypeError::JsonError(e.to_string()))?;
        if parsed.protocol_version.is_empty() {
            parsed.protocol_version = CIVIC_PROTOCOL_VERSION.to_string();
        }
        parsed.validate()?;
        Ok(parsed)
    }
}
