use crate::dto::{
    DiagnosticsReportDto, MediaIntakeOutcomeDto, RtiAndSyndicationExportDto, SwarmTickOutcomeDto,
    UnlockStatusDto, WalletAndYieldSummaryDto,
};
use crate::errors::CivicFfiError;
use crate::runtime::CivicClientRuntime;
use crate::wasm_bridge::dispatch_runtime_json_command;
use civic_swarm_governor::prelude::{DeviceTelemetrySnapshot, RadioLinkType};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Returns the semantic protocol version across FFI (`"2.0.0"`).
#[cfg_attr(feature = "uniffi-bindings", uniffi::export)]
pub fn protocol_version() -> String {
    civic_types::CIVIC_PROTOCOL_VERSION.to_string()
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default)]
struct IrohSlotState {
    gen: u64,
    active: Option<(tokio::runtime::Runtime, civic_iroh_node::SionIrohNode)>,
}

#[cfg(not(target_arch = "wasm32"))]
type IrohSlot = Arc<Mutex<IrohSlotState>>;

#[cfg(not(target_arch = "wasm32"))]
fn shutdown_iroh_pair_safely(pair: (tokio::runtime::Runtime, civic_iroh_node::SionIrohNode)) {
    let run = move || {
        let (rt, node) = pair;
        let _ = rt.block_on(node.shutdown());
        drop(rt);
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        let _ = std::thread::spawn(run).join();
    } else {
        run();
    }
}

/// Thread-safe `Arc<Mutex<CivicClientRuntime>>` handle exported to Kotlin (Android / Android Go)
/// and Swift (iOS / App Clip) via `UniFFI` proc-macros.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "uniffi-bindings", derive(uniffi::Object))]
pub struct CivicFfiHandle {
    inner: Arc<Mutex<CivicClientRuntime>>,
    #[cfg(not(target_arch = "wasm32"))]
    iroh_node: IrohSlot,
}

#[cfg_attr(feature = "uniffi-bindings", uniffi::export)]
impl CivicFfiHandle {
    #[cfg_attr(feature = "uniffi-bindings", uniffi::constructor)]
    pub fn new(
        ward_id: String,
        default_geohash_7: String,
        storage_quota_mb: u32,
    ) -> Result<Self, CivicFfiError> {
        let rt = CivicClientRuntime::new_cold_start(ward_id, default_geohash_7, storage_quota_mb)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(rt)),
            #[cfg(not(target_arch = "wasm32"))]
            iroh_node: Arc::new(Mutex::new(IrohSlotState::default())),
        })
    }

    pub fn active_npub_hex(&self) -> Result<Option<String>, CivicFfiError> {
        let guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        Ok(guard.active_npub_hex())
    }

    pub fn cast_instant_coldstart_poll_vote(
        &self,
        poll_event_id_hex: String,
        option_code: String,
        now_utc: i64,
    ) -> Result<String, CivicFfiError> {
        let mut guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        let ev = guard.cast_instant_coldstart_poll_vote(&poll_event_id_hex, &option_code, now_utc)?;
        serde_json::to_string(&ev).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))
    }

    pub fn provision_citizen_vault(
        &self,
        primary_pin: String,
        duress_pin: String,
    ) -> Result<String, CivicFfiError> {
        let mut guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        guard.provision_citizen_vault_and_frostr(
            &primary_pin,
            &duress_pin,
            crate::runtime::PRODUCTION_VAULT_KDF_ITERATIONS,
        )
    }

    pub fn unlock_with_pin(
        &self,
        pin: String,
        storage_dir_path: Option<String>,
    ) -> Result<UnlockStatusDto, CivicFfiError> {
        let mut guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        let path_ref = storage_dir_path.as_deref().map(Path::new);
        guard.unlock_vault_with_pin(&pin, path_ref)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_photo_report(
        &self,
        statutory_rule_id: String,
        title: String,
        summary: String,
        geohash_7: String,
        raw_image_bytes: Vec<u8>,
        rgb_width: u32,
        rgb_height: u32,
        rgb_preview_bytes: Vec<u8>,
        now_utc: i64,
    ) -> Result<MediaIntakeOutcomeDto, CivicFfiError> {
        let mut guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        guard.submit_photo_civic_report(
            &statutory_rule_id,
            title,
            summary,
            &geohash_7,
            &raw_image_bytes,
            rgb_width as usize,
            rgb_height as usize,
            &rgb_preview_bytes,
            now_utc,
        )
    }

    pub fn submit_vernacular_voice_report(
        &self,
        bcp47_lang: String,
        geohash_7: String,
        duration_ms: u32,
        audio_mime_type: String,
        audio_bytes: Vec<u8>,
        now_utc: i64,
    ) -> Result<String, CivicFfiError> {
        let mut guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        let (_, signed_ev) = guard.submit_vernacular_voice_report(
            &bcp47_lang,
            &geohash_7,
            duration_ms,
            &audio_mime_type,
            &audio_bytes,
            now_utc,
        )?;
        serde_json::to_string(&signed_ev).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))
    }

    pub fn ingest_compact_cosign_128b(
        &self,
        issue_id: String,
        wire_128: Vec<u8>,
    ) -> Result<u32, CivicFfiError> {
        let mut guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        let (count, _) = guard.ingest_compact_cosign_128b(&issue_id, &wire_128)?;
        Ok(count)
    }

    pub fn export_rti_and_syndication(
        &self,
        issue_id: String,
        ngo_proxy_name: String,
        ngo_reg_ref: String,
        filing_address: String,
        nsite_gateway_base: String,
        now_utc: i64,
    ) -> Result<RtiAndSyndicationExportDto, CivicFfiError> {
        let guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        guard.export_rti_pdf_and_syndication(
            &issue_id,
            &ngo_proxy_name,
            &ngo_reg_ref,
            &filing_address,
            &nsite_gateway_base,
            now_utc,
        )
    }

    pub fn wallet_summary(&self) -> Result<WalletAndYieldSummaryDto, CivicFfiError> {
        let guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        Ok(guard.wallet_summary())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tick_hardware_governor(
        &self,
        battery_pct: u8,
        is_charging: bool,
        thermal_celsius_tenths: u16,
        swarm_ram_used_mb: u32,
        storage_used_mb: u32,
        radio_link_mode: String,
        now_utc: i64,
    ) -> Result<SwarmTickOutcomeDto, CivicFfiError> {
        let link_type = match radio_link_mode.as_str() {
            "wifi" | "WifiUnmetered" => RadioLinkType::WifiUnmetered,
            "cellular" | "CellularMetered" => RadioLinkType::CellularMetered,
            _ => RadioLinkType::OfflineRadioOnly,
        };
        let snap = DeviceTelemetrySnapshot {
            sampled_at_utc: now_utc,
            battery_pct,
            is_charging,
            thermal_celsius_tenths,
            swarm_ram_used_mb,
            storage_used_mb,
            link_type,
            estimated_task_network_bytes: 32 * 1024,
        };
        let mut guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        guard.tick_hardware_and_router(&snap)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_vernacular_voice_report_with_transcript(
        &self,
        bcp47_lang: String,
        geohash_7: String,
        duration_ms: u32,
        audio_mime_type: String,
        audio_bytes: Vec<u8>,
        transcript_hint: Option<String>,
        now_utc: i64,
    ) -> Result<String, CivicFfiError> {
        let mut guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        let (_, signed_ev) = guard.submit_vernacular_voice_report_with_transcript(
            &bcp47_lang,
            &geohash_7,
            duration_ms,
            &audio_mime_type,
            &audio_bytes,
            transcript_hint.as_deref(),
            now_utc,
        )?;
        serde_json::to_string(&signed_ev).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))
    }

    pub fn configure_endpoints(
        &self,
        relay_url: Option<String>,
        mint_url: Option<String>,
    ) -> Result<(), CivicFfiError> {
        let mut guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        guard.configure_endpoints(relay_url, mint_url)
    }

    pub fn export_vault_snapshot_json(&self) -> Result<String, CivicFfiError> {
        let guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        guard.export_vault_snapshot_json()
    }

    pub fn import_vault_snapshot_json(&self, snapshot_json: String) -> Result<(), CivicFfiError> {
        let mut guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        guard.import_vault_snapshot_json(&snapshot_json)
    }

    /// Runs the 13-engine self-test in an isolated runtime (never touches this handle's data).
    pub fn run_self_diagnostics(&self, now_utc: i64) -> Result<DiagnosticsReportDto, CivicFfiError> {
        CivicClientRuntime::run_self_diagnostics(now_utc)
    }

    pub fn dispatch_json_rpc(&self, command_json: String) -> Result<String, CivicFfiError> {
        let mut guard = self.inner.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
        dispatch_runtime_json_command(&mut guard, &command_json)
    }

    /// Starts a live native Iroh P2P QUIC node enforcing Grill-Me Q3 flavour policy (`#98`).
    /// `civicPlay` is strictly limited to `foreground_interactive` and `charging_idle_window`.
    pub fn start_iroh_p2p(
        &self,
        flavour: String,
        mode: String,
        relay_https_url: Option<String>,
    ) -> Result<String, CivicFfiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (flavour, mode, relay_https_url);
            Err(CivicFfiError::invalid_arg(
                "browser WASM cannot bind raw Iroh QUIC UDP sockets",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            use civic_iroh_node::{
                IrohNodeConfig, IrohRelayPolicy, IrohSessionMode, SionIrohNode,
                MAX_IROH_BLOB_BYTES,
            };
            use civic_router_transport::cgnat_traversal::RuntimeFlavourCap;
            use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

            let cap = match flavour.as_str() {
                "civicFullOpen" | "civic_full_open" => RuntimeFlavourCap::CivicFullOpen,
                "civicFloss" | "civic_floss" => RuntimeFlavourCap::CivicFloss,
                "civicPlay" | "civic_play" => RuntimeFlavourCap::CivicPlay,
                other => {
                    return Err(CivicFfiError::invalid_arg(format!(
                        "unknown Iroh flavour: {other}"
                    )))
                }
            };
            let session_mode = match mode.as_str() {
                "foreground_interactive" => IrohSessionMode::ForegroundInteractive,
                "charging_idle_window" => IrohSessionMode::ChargingIdleWindow,
                "background_daemon" => IrohSessionMode::BackgroundDaemon,
                other => {
                    return Err(CivicFfiError::invalid_arg(format!(
                        "unknown Iroh session mode: {other}"
                    )))
                }
            };
            let relay_policy = match relay_https_url {
                Some(u) if !u.trim().is_empty() => IrohRelayPolicy::custom_https(u.trim())
                    .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?,
                _ => IrohRelayPolicy::Disabled,
            };
            let cfg = IrohNodeConfig::new_guarded(
                cap,
                session_mode,
                relay_policy,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                MAX_IROH_BLOB_BYTES,
            )
            .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;

            // Take old node and bump generation WITHOUT holding mutex across block_on().
            let (my_gen, old_pair) = {
                let mut slot = self.iroh_node.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
                slot.gen = slot.gen.wrapping_add(1);
                (slot.gen, slot.active.take())
            };
            if let Some(old) = old_pair {
                shutdown_iroh_pair_safely(old);
            }

            let start_fn = move || -> Result<(tokio::runtime::Runtime, SionIrohNode), CivicFfiError> {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
                let node = rt
                    .block_on(SionIrohNode::start(cfg))
                    .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
                Ok((rt, node))
            };
            let (rt, node) = if tokio::runtime::Handle::try_current().is_ok() {
                std::thread::spawn(start_fn)
                    .join()
                    .map_err(|_| CivicFfiError::invalid_arg("iroh start thread panicked"))??
            } else {
                start_fn()?
            };
            let id_hex = node.endpoint_id_hex();
            let stale_pair = {
                let mut slot = self.iroh_node.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
                if slot.gen != my_gen {
                    Some((rt, node))
                } else {
                    slot.active = Some((rt, node));
                    None
                }
            };
            if let Some(stale) = stale_pair {
                shutdown_iroh_pair_safely(stale);
                return Err(CivicFfiError::invalid_arg(
                    "iroh start superseded by concurrent stop/start",
                ));
            }
            Ok(id_hex)
        }
    }

    /// Gracefully stops the active native Iroh P2P QUIC node, if running.
    pub fn stop_iroh_p2p(&self) -> Result<(), CivicFfiError> {
        #[cfg(target_arch = "wasm32")]
        {
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let old_pair = {
                let mut slot = self.iroh_node.lock().map_err(|_| CivicFfiError::MutexPoisoned)?;
                slot.gen = slot.gen.wrapping_add(1);
                slot.active.take()
            };
            if let Some(pair) = old_pair {
                shutdown_iroh_pair_safely(pair);
            }
            Ok(())
        }
    }

    /// Computes JSON `{"blake3_hex":...,"sha256_hex":...,"size_bytes":...}` bridging Iroh & Blossom.
    pub fn iroh_dual_hash_hex(&self, data: Vec<u8>) -> Result<String, CivicFfiError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = data;
            Err(CivicFfiError::invalid_arg(
                "native BLAKE3 dual-hash unavailable on wasm32",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let dual = civic_iroh_node::compute_dual_hash(&data);
            serde_json::to_string(&dual).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod iroh_ffi_tests {
    use super::*;

    #[test]
    fn uniffi_iroh_enforces_civic_play_policy_and_live_lifecycle() {
        let h = CivicFfiHandle::new("IN-KA-BLR-W148".to_string(), "tdr1v9q".to_string(), 250)
            .expect("handle");
        // civicPlay MUST fail closed on background_daemon inside Rust too
        assert!(h
            .start_iroh_p2p("civicPlay".to_string(), "background_daemon".to_string(), None)
            .is_err());
        // SSRF relay URL rejected
        assert!(h
            .start_iroh_p2p(
                "civicFullOpen".to_string(),
                "foreground_interactive".to_string(),
                Some("http://169.254.169.254".to_string()),
            )
            .is_err());
        // civicPlay foreground_interactive starts live endpoint & stops cleanly
        let id = h
            .start_iroh_p2p(
                "civicPlay".to_string(),
                "foreground_interactive".to_string(),
                None,
            )
            .expect("start foreground");
        assert!(!id.is_empty());
        let dh = h.iroh_dual_hash_hex(b"hello-sion".to_vec()).expect("dual hash");
        assert!(dh.contains("blake3_hex") && dh.contains("sha256_hex"));
        h.stop_iroh_p2p().expect("stop");
    }
}
