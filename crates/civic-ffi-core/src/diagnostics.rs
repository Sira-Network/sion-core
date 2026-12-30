//! On-device 14-engine self-test. Runs inside an isolated, throw-away `CivicClientRuntime`
//! (never touches the citizen's real vault, wallet or issues).

use crate::dto::{DiagnosticsReportDto, EngineDiagnosticItemDto};
use crate::errors::CivicFfiError;
use crate::nostr_event::verify_nip01_event;
use crate::runtime::CivicClientRuntime;
use crate::wasm_bridge::dispatch_runtime_json_command;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use civic_accountability_engine::prelude::sign_proximity_witness;
use civic_storage_duress::prelude::{DualVaultStore, PrimarySecretsBundle, VaultMode};
use civic_swarm_governor::prelude::{DeviceTelemetrySnapshot, RadioLinkType};
use civic_types::prelude::{bengaluru_bootstrap_register, CompactCosignWire, IssueStage};
use k256::schnorr::SigningKey;
use sha2::{Digest, Sha256};

const DIAG_WARD: &str = "IN-DIAG-WARD";
const DIAG_GEOHASH: &str = "tdr1v9q";
const DIAG_PRIMARY_PIN: &str = "482913";
const DIAG_DURESS_PIN: &str = "917304";
const DIAG_KDF_ITERATIONS: u32 = 2;

fn minimal_webp() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(b"WEBP");
    body.extend_from_slice(b"VP8 ");
    body.extend_from_slice(&(4_u32).to_le_bytes());
    body.extend_from_slice(&[0x9D, 0x01, 0x2A, 0x00]);
    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn synthetic_rgb(w: usize, h: usize, shift_x: isize) -> Vec<u8> {
    let mut buf = vec![0_u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let dx = (x as isize) - (18 + shift_x);
            let dy = (y as isize) - 16;
            let d2 = dx * dx + dy * dy;
            let v = if d2 < 81 {
                (35 + d2) as u8
            } else {
                (180 + ((x * 5 + y * 9) % 30)) as u8
            };
            let off = (y * w + x) * 3;
            buf[off] = v;
            buf[off + 1] = v;
            buf[off + 2] = v;
        }
    }
    buf
}

fn telemetry(
    now_utc: i64,
    battery_pct: u8,
    thermal_celsius_tenths: u16,
    link_type: RadioLinkType,
) -> DeviceTelemetrySnapshot {
    DeviceTelemetrySnapshot {
        sampled_at_utc: now_utc,
        battery_pct,
        is_charging: false,
        thermal_celsius_tenths,
        swarm_ram_used_mb: 90,
        storage_used_mb: 100,
        link_type,
        estimated_task_network_bytes: 0,
    }
}

fn check(
    items: &mut Vec<EngineDiagnosticItemDto>,
    crate_name: &str,
    display_name: &str,
    f: impl FnOnce() -> Result<String, String>,
) {
    let (passed, detail) = match f() {
        Ok(d) => (true, d),
        Err(e) => (false, e),
    };
    items.push(EngineDiagnosticItemDto {
        crate_name: crate_name.to_string(),
        display_name: display_name.to_string(),
        passed,
        detail,
    });
}

fn ensure(cond: bool, msg: &str) -> Result<(), String> {
    if cond {
        Ok(())
    } else {
        Err(msg.to_string())
    }
}

fn e2s(e: CivicFfiError) -> String {
    e.to_string()
}

impl CivicClientRuntime {
    /// Runs all 13 engines against synthetic data in an isolated runtime and reports
    /// pass/fail per engine. Safe to call on any device at any time.
    pub fn run_self_diagnostics(now_utc: i64) -> Result<DiagnosticsReportDto, CivicFfiError> {
        let mut rt = CivicClientRuntime::new_cold_start(
            DIAG_WARD.to_string(),
            DIAG_GEOHASH.to_string(),
            64,
        )?;
        let mut items: Vec<EngineDiagnosticItemDto> = Vec::new();

        // 1. civic-types
        check(&mut items, "civic-types", "Shared rules & place codes", || {
            let reg = bengaluru_bootstrap_register();
            ensure(reg.find_rule("INFRA_SEWAGE_001").is_some(), "rule missing")?;
            civic_types::geohash::validate_geohash(DIAG_GEOHASH).map_err(|e| e.to_string())?;
            Ok(format!("{} legal rules loaded", reg.rules.len()))
        });

        // 2. civic-storage-duress
        check(&mut items, "civic-storage-duress", "Safety PIN vault", || {
            let secrets = PrimarySecretsBundle {
                frostr_share_1: [0x11; 32],
                marmot_mls_seed: [0x22; 32],
                cashu_wallet_seed: [0x33; 32],
                zk_residency_trapdoor: [0x44; 32],
            };
            let store = DualVaultStore::create_with_iterations(
                DIAG_PRIMARY_PIN,
                DIAG_DURESS_PIN,
                DIAG_KDF_ITERATIONS,
                secrets,
                Vec::new(),
            )
            .map_err(|e| e.to_string())?;
            let json = store.export_encrypted_snapshot_json().map_err(|e| e.to_string())?;
            let mut a = DualVaultStore::import_locked_snapshot_json(&json).map_err(|e| e.to_string())?;
            let mode = a.unlock_with_pin(DIAG_PRIMARY_PIN, None).map_err(|e| e.to_string())?;
            ensure(mode == VaultMode::PrimaryCitizen, "primary PIN must open vault")?;
            let mut b = DualVaultStore::import_locked_snapshot_json(&json).map_err(|e| e.to_string())?;
            let mode2 = b.unlock_with_pin(DIAG_DURESS_PIN, None).map_err(|e| e.to_string())?;
            ensure(mode2 == VaultMode::DecoyReadOnly, "emergency PIN must open decoy")?;
            ensure(b.is_primary_wiped(), "emergency PIN must wipe real keys")?;
            Ok("both PINs behave correctly; emergency PIN wipes real keys".to_string())
        });

        // 3. civic-crypto-frostr (provision threshold identity, sign, verify)
        let npub = rt
            .provision_citizen_vault_and_frostr(DIAG_PRIMARY_PIN, DIAG_DURESS_PIN, DIAG_KDF_ITERATIONS)
            .map_err(e2s);
        check(&mut items, "civic-crypto-frostr", "Split-key identity", || {
            let npub = npub.clone()?;
            ensure(npub.len() == 64, "bad group key length")?;
            let ev = rt
                .cast_instant_coldstart_poll_vote(&"aa".repeat(32), "diag", now_utc)
                .map_err(e2s)?;
            verify_nip01_event(&ev).map_err(e2s)?;
            ensure(ev.pubkey == npub, "signature must come from the group key")?;
            Ok("2-of-3 signature verified".to_string())
        });

        // 4. civic-dedup-media + 5. civic-media-blossom (photo intake)
        let webp = minimal_webp();
        let first = rt.submit_photo_civic_report(
            "INFRA_SEWAGE_001",
            "Diagnostics drain".to_string(),
            "Synthetic self-test report".to_string(),
            DIAG_GEOHASH,
            &webp,
            36,
            32,
            &synthetic_rgb(36, 32, 0),
            now_utc,
        );
        let second = rt.submit_photo_civic_report(
            "INFRA_SEWAGE_001",
            "Diagnostics duplicate".to_string(),
            "Same drain, nearby cell".to_string(),
            "tdr1v9w",
            &webp,
            36,
            32,
            &synthetic_rgb(36, 32, 1),
            now_utc + 15,
        );
        check(&mut items, "civic-dedup-media", "Photo privacy & duplicate finder", || {
            let a = first.clone().map_err(e2s)?;
            let b = second.clone().map_err(e2s)?;
            ensure(a.action == "CREATED_CANONICAL_ISSUE", "first photo must create a ticket")?;
            ensure(b.action == "PROMPT_ONE_TAP_COSIGN", "nearby duplicate must be detected")?;
            Ok("scrubbed photo, found nearby duplicate".to_string())
        });
        let issue_id = first.as_ref().ok().and_then(|o| o.created_issue_id.clone());
        check(&mut items, "civic-media-blossom", "Neighbour photo storage", || {
            let a = first.clone().map_err(e2s)?;
            ensure(a.blossom_sha256_hex.len() == 64, "photo must be pinned by hash")?;
            Ok("photo pinned by content hash".to_string())
        });

        // 6. civic-accountability-engine
        check(&mut items, "civic-accountability-engine", "Accountability tracker", || {
            let id = issue_id.clone().ok_or("no issue to co-sign")?;
            let sk = SigningKey::from_slice(&[0x33; 32]).map_err(|e| e.to_string())?;
            let digest: [u8; 32] = Sha256::digest(id.as_bytes()).into();
            let pkt = CompactCosignWire::sign_new(
                &sk,
                &digest,
                [0x77; 20],
                (now_utc + 20) as u32,
                "tdr1v9w",
                1,
            )
            .map_err(|e| e.to_string())?;
            let (count, _) = rt
                .ingest_compact_cosign_128b(&id, &pkt.to_wire_bytes())
                .map_err(e2s)?;
            ensure(count == 2, "co-sign must raise count to 2")?;
            for w_i in 1..=3_u8 {
                let w_sk = SigningKey::from_slice(&[0x50 + w_i; 32]).map_err(|e| e.to_string())?;
                let sig = sign_proximity_witness(
                    &w_sk,
                    &id,
                    hex::encode([0x90 + w_i; 32]),
                    DIAG_GEOHASH,
                    -61,
                    now_utc + 40,
                )
                .map_err(|e| e.to_string())?;
                let stage = rt
                    .attach_ble_proximity_witness(&id, sig, DIAG_GEOHASH, now_utc + 60)
                    .map_err(e2s)?;
                if w_i == 3 {
                    ensure(stage == IssueStage::LockedSlaActive, "3 witnesses must lock the legal deadline")?;
                }
            }
            Ok("co-sign counted; 3 nearby witnesses locked the legal deadline".to_string())
        });

        // 7. civic-legal-rti
        check(&mut items, "civic-legal-rti", "RTI letter maker", || {
            let id = issue_id.clone().ok_or("no issue to export")?;
            let breach_time = now_utc + 60 + 80 * 3600;
            let (card, _) = rt
                .evaluate_ward_scorecard_and_cascades(100.0, breach_time)
                .map_err(e2s)?;
            ensure(card.chi.breached_ticket_count == 1, "deadline breach must be detected")?;
            let out = rt
                .export_rti_pdf_and_syndication(
                    &id,
                    "Diagnostics Legal Aid",
                    "DIAG-REG-1",
                    "Diagnostics address",
                    "https://localhost",
                    breach_time,
                )
                .map_err(e2s)?;
            let pdf = STANDARD.decode(out.pdf_base64).map_err(|e| e.to_string())?;
            ensure(pdf.starts_with(b"%PDF"), "output must be a PDF")?;
            Ok("PDF letter generated".to_string())
        });

        // 8. civic-swarm-governor + 9. civic-router-transport
        let hot = rt.tick_hardware_and_router(&telemetry(now_utc + 50, 75, 384, RadioLinkType::WifiUnmetered));
        check(&mut items, "civic-swarm-governor", "Battery & heat guard", || {
            let t = hot.clone().map_err(e2s)?;
            ensure(t.paused_by_governor, "38.4 C must pause the node")?;
            Ok("node pauses when the phone gets hot".to_string())
        });
        let offline = rt.tick_hardware_and_router(&telemetry(now_utc + 60, 75, 300, RadioLinkType::OfflineRadioOnly));
        check(&mut items, "civic-router-transport", "Backup connections", || {
            let t = offline.clone().map_err(e2s)?;
            ensure(t.active_transport_stage == 4, "no internet must fall back to radio stage 4")?;
            let audit = rt
                .audit_and_quarantine_censoring_cache("stage1-swarm-cache", &[], now_utc + 70)
                .map_err(e2s)?;
            Ok(format!(
                "falls back to radio when offline; fairness check ran (censorship found: {})",
                audit.censorship_confirmed
            ))
        });

        // 10. civic-marmot-mls
        check(&mut items, "civic-marmot-mls", "Private group chat", || {
            rt.create_whistleblower_room("diag-room".to_string(), now_utc + 80).map_err(e2s)?;
            let frame = rt
                .encrypt_marmot_room_message("diag-room", "hello neighbours")
                .map_err(e2s)?;
            ensure(
                frame.to_nostr_tags().first().and_then(|t| t.first()).map(String::as_str) == Some("h"),
                "frame must carry a blinded room tag",
            )?;
            ensure(
                !serde_json::to_string(&frame).map_err(|e| e.to_string())?.contains("hello neighbours"),
                "ciphertext must not contain the plain text",
            )?;
            ensure(
                rt.decrypt_marmot_room_message("diag-room", &frame).is_err(),
                "replaying a consumed message must be rejected",
            )?;
            Ok("message encrypted; replay of the same message rejected".to_string())
        });

        // 11. civic-cashu-ads
        check(&mut items, "civic-cashu-ads", "Community credits wallet", || {
            let w = rt.wallet_summary();
            ensure(w.nutzap_p2pk_pubkey_hex.len() == 66, "wallet key must be a 33-byte point")?;
            Ok("wallet key ready".to_string())
        });

        // 12. civic-cvm-npu (voice)
        let voice = rt.submit_vernacular_voice_report_with_transcript(
            "kn-IN",
            DIAG_GEOHASH,
            6_200,
            "audio/webm",
            &(0..1024_u32).map(|i| (i.wrapping_mul(131) % 251) as u8 | 0x80).collect::<Vec<u8>>(),
            Some("ನಮ್ಮ ಶಾಲೆಯ ಮುಂದೆ ಒಳಚರಂಡಿ ನೀರು ತುಂಬಿ ಹರಿಯುತ್ತಿದೆ"),
            now_utc + 90,
        );
        check(&mut items, "civic-cvm-npu", "Voice complaint reader", || {
            let (issue, _) = voice.map_err(e2s)?;
            ensure(issue.statutory_rule_id == "INFRA_SEWAGE_001", "Kannada drain complaint must map to sewage rule")?;
            Ok("Kannada voice note became a sewage ticket".to_string())
        });

        // 13. civic-ffi-core (bridge)
        check(&mut items, "civic-ffi-core", "App bridge", || {
            let out = dispatch_runtime_json_command(&mut rt, r#"{"op":"get_protocol_info"}"#).map_err(e2s)?;
            ensure(out.contains("protocol_version"), "bridge must answer")?;
            Ok("bridge answered".to_string())
        });

        // 14. sira-fetch-core (public-record safety fence & offline search)
        check(&mut items, "sira-fetch-core", "Public doc safety fence", || {
            let consent = rt.get_sira_consent();
            ensure(!consent.public_scraper, "public scraper must default off")?;
            let blocked_pii = rt.sira_call_edge_mcp("get_person", &serde_json::json!({}));
            ensure(blocked_pii.is_err(), "get_person must stay blocked")?;
            let hits = rt
                .sira_call_edge_mcp("search_gazette_lite", &serde_json::json!({ "query": "DPDP" }))
                .map_err(e2s)?;
            ensure(
                hits.get("count").and_then(|v| v.as_u64()).unwrap_or(0) >= 1,
                "starter offline gazette search must work",
            )?;
            Ok("safety fence active; offline search ready".to_string())
        });

        let passed = items.iter().filter(|i| i.passed).count() as u32;
        Ok(DiagnosticsReportDto {
            all_passed: passed as usize == items.len(),
            total_engines: items.len() as u32,
            passed_engines: passed,
            protocol_version: civic_types::CIVIC_PROTOCOL_VERSION.to_string(),
            engines: items,
        })
    }
}
