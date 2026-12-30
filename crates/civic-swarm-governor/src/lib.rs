//! # `civic-swarm-governor`
//!
//! Hardware resource policy gate and ContextVM `CEP-8` micro-economy accounting engine
//! turning user-governed smartphones into zero-server Nostr cache, guardian, Blossom,
//! and on-device NPU workers without draining battery or overheating handsets.

pub mod cep8_settlement;
pub mod errors;
pub mod policy_gate;
pub mod telemetry;
pub mod user_limits;

pub use civic_types::reliability_tier;

pub mod prelude {
    pub use civic_types::reliability_tier::{
        evaluate_broker_tier, BackgroundKillReason, BackgroundReliabilityTier,
        KillRecoveryBannerGate, ReliabilityHeartbeatTracker, KILL_RECOVERY_COOLDOWN_SECS,
        RELIABILITY_MIN_HEARTBEAT_HOURS_24H, RELIABILITY_MIN_SPAN_HOURS,
        RELIABILITY_MIN_UPTIME_BPS, RELIABILITY_WINDOW_HOURS,
    };
    pub use crate::cep8_settlement::{
        AdImpressionSettlement, Cep8ExecutionOutcome, Cep8SettlementLedger, NutzapPaymentProof,
    };
    pub use crate::errors::GovernorError;
    pub use crate::policy_gate::{
        classify_storage_tier, CitizenGovernor, DiskGovernorDecision, GovernorDecision,
        NodeStorageTier, PauseReason, MIN_FREE_DISK_MB, MIN_FREE_DISK_PCT,
        STORAGE_TIER_MIN_FREE_MB, THERMAL_HYSTERESIS_TENTHS_C,
    };
    pub use crate::telemetry::{DeviceTelemetrySnapshot, RadioLinkType};
    pub use crate::user_limits::{
        estimate_monthly_earnings, EarningsAdvisorEstimate, UserDataPlan, UserNodeLimitsConfig,
        UserNodePreset, HARD_MAX_BATTERY_PCT, HARD_MAX_DAILY_DATA_MB, HARD_MAX_STORAGE_SHARE_GB,
        HARD_MAX_THERMAL_TENTHS_C, HARD_MIN_BATTERY_PCT, HARD_MIN_THERMAL_TENTHS_C,
    };
}
