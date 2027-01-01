use crate::errors::CivicFfiError;
use crate::runtime::CivicClientRuntime;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use civic_accountability_engine::prelude::SignedEndorseCauseEvent;
use civic_cashu_ads::prelude::{Nip61NutzapEvent, WardZapGoalPool};
use civic_crypto_frostr::prelude::{
    KeySharePackage, NonceCommitment, PartialSignatureShare, PublicVerificationPackage,
};
use civic_cvm_npu::prelude::{
    EffectivenessRecord, GazetteSummaryRecord, McpJsonRpcRequest, StatuteRecord,
};
use civic_marmot_mls::prelude::{MarmotGroupFrame, MarmotWelcomeEnvelope};
use civic_router_transport::prelude::BitChatHandshakeAnnouncement;
use civic_swarm_governor::prelude::DeviceTelemetrySnapshot;
use sira_fetch_core::{DeviceProfile, NodeClass, NodeConsentConfig};
use civic_types::prelude::{
    CivicAdCampaign, GroundIssueRecord, MobileNodeManifest, ProximityWitnessSig,
    StatuteUntagProof, VerificationVote,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Complete 18-operation JSON-RPC command protocol shared across `wasm-bindgen`
/// (`NIP-5A` Web PWA & Local Merchant Ad Portal) and mobile `dispatch_json_rpc` callers.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WebRpcCommand {
    GetProtocolInfo,
    UpdateResourceManifest {
        manifest: MobileNodeManifest,
        now_utc: i64,
    },
    ListWardIssues,
    GetDecoyNewsFeed,
    CastPollVote {
        poll_event_id_hex: String,
        option_code: String,
        now_utc: i64,
    },
    ProvisionVault {
        primary_pin: String,
        duress_pin: String,
    },
    UnlockVault {
        pin: String,
    },
    SubmitPhotoReport {
        statutory_rule_id: String,
        title: String,
        summary: String,
        geohash_7: String,
        raw_image_base64: String,
        rgb_width: usize,
        rgb_height: usize,
        rgb_preview_base64: String,
        now_utc: i64,
    },
    SubmitVoiceReport {
        bcp47_lang: String,
        geohash_7: String,
        duration_ms: u32,
        audio_mime_type: String,
        audio_base64: String,
        #[serde(default)]
        transcript_hint: Option<String>,
        now_utc: i64,
    },
    SubmitCompactCosign {
        issue_id: String,
        wire_128_hex: String,
    },
    AttachProximityWitness {
        issue_id: String,
        witness: ProximityWitnessSig,
        witness_geohash_7: String,
        now_utc: i64,
    },
    ApplyTrap1StatuteUntag {
        issue_id: String,
        entity_code: String,
        proof: StatuteUntagProof,
    },
    ApplyTrap2BottleneckDesk {
        issue_id: String,
        official_secret_hex: String,
        entity_code: String,
        desk_designation: String,
        file_reference_code: String,
        now_utc: i64,
    },
    ApplyTrap3AttachPrecedents {
        issue_id: String,
        official_excuse_text: String,
    },
    CastTrap4NeighborVote {
        issue_id: String,
        vote: VerificationVote,
    },
    VerifyTrap5EndorseCause {
        issue_id: String,
        endorsement: SignedEndorseCauseEvent,
    },
    EvaluateWardScorecard {
        population_factor: f64,
        now_utc: i64,
    },
    ExportRtiAndSyndication {
        issue_id: String,
        ngo_proxy_name: String,
        ngo_reg_ref: String,
        filing_address: String,
        nsite_gateway_base: String,
        now_utc: i64,
    },
    RegisterLocalAdEscrow {
        campaign: CivicAdCampaign,
        escrow_units: u64,
        merchant_refund_p2pk_hex: String,
        ward_treasury_p2pk_hex: String,
        ward_treasury_nostr_hex: String,
        optional_zap_goal: Option<WardZapGoalPool>,
    },
    MatchAndSettleLocalAd {
        campaign_id: String,
        reader_topics: Vec<String>,
        reader_wot_score: u8,
        swarm_node_nostr_hex: String,
        swarm_node_p2pk_hex: String,
        now_utc: i64,
    },
    RedeemNutzap {
        nutzap: Nip61NutzapEvent,
        token_bucket_id: String,
        now_utc: i64,
    },
    CreateWhistleblowerRoom {
        room_id: String,
        now_utc: i64,
    },
    EncryptMarmotMessage {
        room_id: String,
        plaintext_utf8: String,
    },
    DecryptMarmotMessage {
        room_id: String,
        frame: MarmotGroupFrame,
    },
    HandleContextVmMcp {
        request: McpJsonRpcRequest,
        telemetry: DeviceTelemetrySnapshot,
    },
    AuditStage1CacheCensorship {
        suspect_endpoint_id: String,
        suspect_known_event_ids_hex: Vec<String>,
        now_utc: i64,
    },
    TickHardwareGovernor {
        telemetry: DeviceTelemetrySnapshot,
    },
    GetWalletSummary,
    ConfigureEndpoints {
        relay_url: Option<String>,
        mint_url: Option<String>,
    },
    ExportVaultSnapshot,
    ImportVaultSnapshot {
        snapshot_json: String,
    },
    RunSelfDiagnostics {
        now_utc: i64,
    },
    CreateMarmotKeyPackage {
        now_utc: i64,
    },
    InviteMarmotMember {
        room_id: String,
        key_package_public_json: String,
        now_utc: i64,
    },
    JoinMarmotRoomFromWelcome {
        welcome_frame: MarmotWelcomeEnvelope,
    },
    ApplyMarmotCommit {
        room_id: String,
        commit_frame: MarmotGroupFrame,
        now_utc: i64,
    },
    RotateMarmotEpoch {
        room_id: String,
        now_utc: i64,
    },
    CreateMarmotDmRoom {
        peer_pubkey_hex: String,
        peer_key_package_public_json: String,
        now_utc: i64,
    },
    EncryptPrivateFollows {
        pubkeys: Vec<String>,
    },
    DecryptPrivateFollows {
        ciphertext: String,
    },
    ListMarmotRooms,
    ProvisionVaultRemote {
        primary_pin: String,
        duress_pin: String,
    },
    GetGuardianAuthToken,
    FrostrRemoteSignBegin {
        created_at: i64,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
        guardian_commitment: NonceCommitment,
    },
    FrostrRemoteSignFinish {
        local_session_id: String,
        guardian_partial_sig: PartialSignatureShare,
    },
    ExportDedupIndex,
    ImportDedupIndex {
        index_json: String,
    },
    Nip44Encrypt {
        recipient_xonly_pk_hex: String,
        plaintext: String,
    },
    Nip44Decrypt {
        sender_xonly_pk_hex: String,
        payload_b64: String,
    },
    Nip17WrapDm {
        sender_sk_hex: String,
        recipient_xonly_pk_hex: String,
        plaintext: String,
        now_utc: i64,
    },
    Nip17WrapDmSelf {
        recipient_xonly_pk_hex: String,
        plaintext: String,
        now_utc: i64,
    },
    Nip17UnwrapDmSelf {
        gift_wrap: crate::nostr_event::Nip01SignedEvent,
    },
    Nip17UnwrapDm {
        recipient_sk_hex: String,
        gift_wrap: crate::nostr_event::Nip01SignedEvent,
    },
    FrostrProactiveRefresh {
        guardian_shares: Vec<KeySharePackage>,
    },
    FrostrRecover3of5Sign {
        three_guardian_shares: Vec<KeySharePackage>,
        #[serde(default)]
        public_pkg: Option<PublicVerificationPackage>,
        message_digest_hex: String,
    },
    ComputeWardChi {
        ward_id: String,
        records: Vec<GroundIssueRecord>,
        population_factor: f64,
        now_utc: i64,
    },
    ResolveStatutoryRuleId {
        state_code: String,
        category: String,
    },
    GenerateResidencyDleqProof {
        ward_id: String,
        scope_id: String,
    },
    GetSiraConsent,
    SetSiraConsent {
        config: NodeConsentConfig,
    },
    ValidateSiraFetchRequest {
        url: String,
        resolved_ips: Vec<String>,
        device_profile: DeviceProfile,
        node_class: NodeClass,
        estimated_bytes: usize,
        lease_id: String,
        now_ms: u64,
    },
    SiraConfigureTrustedReplicas {
        trusted_pubkeys: Vec<String>,
    },
    SiraRegisterReplica {
        pubkey_hex: String,
        relay_url: String,
        latency_ms: u32,
        now_utc: i64,
    },
    SiraSelectReplica {
        now_utc: i64,
        max_stale_secs: i64,
    },
    SiraRecordReplicaOutcome {
        pubkey_hex: String,
        elapsed_ms: u32,
        ok: bool,
    },
    SiraLoadVault2Snapshot {
        index_sha256: String,
        effectiveness: Vec<EffectivenessRecord>,
        gazettes: Vec<GazetteSummaryRecord>,
        statutes: Vec<StatuteRecord>,
    },
    SiraCallEdgeMcp {
        tool_name: String,
        params: Value,
    },
    ProvisionVaultFromSecret {
        #[serde(default)]
        existing_secret_hex: Option<String>,
        primary_pin: String,
        #[serde(default)]
        duress_pin: Option<String>,
    },
    GenerateRecoveryWords,
    RestoreFromRecoveryWords {
        words: String,
    },
    SignHandleClaim {
        secret_hex: String,
        handle: String,
        ts_utc: i64,
    },
    BuildZkLoginProof {
        issuer: String,
        audience: String,
        subject_sub: String,
        user_privacy_salt_hex: String,
        kid: String,
        jwk_modulus_sha256_hex: String,
        ephemeral_session_pubkey_hex: String,
        max_epoch_utc: i64,
    },
    SiraVerifyDosGate {
        event_id_hex: String,
        min_pow_bits: u32,
        #[serde(default)]
        credit_token: Option<String>,
        #[serde(default)]
        valid_token_hashes_hex: Vec<String>,
    },
    ComputeShardAuditProof {
        shard_base64: String,
        nonce_hex: String,
    },
    VerifyShardAuditProof {
        shard_base64: String,
        nonce_hex: String,
        claimed_proof_hex: String,
    },
    EvaluateVaultHealth {
        healthy: usize,
        repair_threshold: usize,
        min_recoverable: usize,
    },
    PublishSiraVaultManifest {
        kind: u16,
        vault_id: String,
        root_sha256_hex: String,
        shard_count: u32,
        now_utc: i64,
    },
    RecordRouterHealth {
        endpoint_id: String,
        ok: bool,
        latency_ms: u32,
        now_utc: i64,
    },
    ExportNegentropyDiff {
        peer_known_event_ids_hex: Vec<String>,
    },
    BleMeshInitSession {
        peer_id: String,
        remote_announcement: BitChatHandshakeAnnouncement,
        observed_rssi_dbm: i8,
        now_utc: i64,
    },
    BleMeshEncryptPacket {
        peer_id: String,
        payload_base64: String,
    },
    BleMeshDecryptPacket {
        peer_id: String,
        ciphertext_base64: String,
    },
    SignLiveAudioRoom {
        room_id: String,
        title: String,
        now_utc: i64,
    },
    SignSocialNote {
        content: String,
        ward_id: String,
        reporter_role: String,
        #[serde(default)]
        ai_edited: bool,
        now_utc: i64,
    },
    SignPrivacyEvent {
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
        now_utc: i64,
    },
    VerifyNip01Event {
        event: crate::nostr_event::Nip01SignedEvent,
    },
}

/// Dispatches any serialized `WebRpcCommand` against `CivicClientRuntime` and returns JSON.
pub fn dispatch_runtime_json_command(
    runtime: &mut CivicClientRuntime,
    command_json: &str,
) -> Result<String, CivicFfiError> {
    let cmd: WebRpcCommand =
        serde_json::from_str(command_json).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;

    let response_val: Value = match cmd {
        WebRpcCommand::GetProtocolInfo => json!({
            "protocol_version": civic_types::CIVIC_PROTOCOL_VERSION,
            "ward_id": runtime.ward_id,
            "default_geohash_7": runtime.default_geohash_7,
            "active_npub_hex": runtime.active_npub_hex(),
        }),
        WebRpcCommand::UpdateResourceManifest { manifest, now_utc } => {
            let ev = runtime.update_resource_manifest(manifest, now_utc)?;
            json!({ "signed_manifest_event": ev })
        }
        WebRpcCommand::ListWardIssues => {
            let list = runtime.list_ward_issues()?;
            json!({ "issues": list })
        }
        WebRpcCommand::GetDecoyNewsFeed => {
            json!({ "decoy_news": runtime.decoy_news_feed() })
        }
        WebRpcCommand::CastPollVote {
            poll_event_id_hex,
            option_code,
            now_utc,
        } => {
            let ev =
                runtime.cast_instant_coldstart_poll_vote(&poll_event_id_hex, &option_code, now_utc)?;
            json!({ "signed_event": ev })
        }
        WebRpcCommand::ProvisionVault {
            primary_pin,
            duress_pin,
        } => {
            let npub_hex =
                runtime.provision_citizen_vault_and_frostr(
                &primary_pin,
                &duress_pin,
                crate::runtime::PRODUCTION_VAULT_KDF_ITERATIONS,
            )?;
            json!({ "npub_xonly_hex": npub_hex })
        }
        WebRpcCommand::UnlockVault { pin } => {
            let status = runtime.unlock_vault_with_pin(&pin, None)?;
            json!(status)
        }
        WebRpcCommand::SubmitPhotoReport {
            statutory_rule_id,
            title,
            summary,
            geohash_7,
            raw_image_base64,
            rgb_width,
            rgb_height,
            rgb_preview_base64,
            now_utc,
        } => {
            let raw_img = STANDARD
                .decode(&raw_image_base64)
                .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
            let rgb_prev = STANDARD
                .decode(&rgb_preview_base64)
                .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
            let out = runtime.submit_photo_civic_report(
                &statutory_rule_id,
                title,
                summary,
                &geohash_7,
                &raw_img,
                rgb_width,
                rgb_height,
                &rgb_prev,
                now_utc,
            )?;
            json!(out)
        }
        WebRpcCommand::SubmitVoiceReport {
            bcp47_lang,
            geohash_7,
            duration_ms,
            audio_mime_type,
            audio_base64,
            transcript_hint,
            now_utc,
        } => {
            let audio_bytes = STANDARD
                .decode(&audio_base64)
                .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
            let (issue, signed_event) = runtime.submit_vernacular_voice_report_with_transcript(
                &bcp47_lang,
                &geohash_7,
                duration_ms,
                &audio_mime_type,
                &audio_bytes,
                transcript_hint.as_deref(),
                now_utc,
            )?;
            json!({ "issue": issue, "signed_event": signed_event })
        }
        WebRpcCommand::SubmitCompactCosign {
            issue_id,
            wire_128_hex,
        } => {
            let wire = hex::decode(&wire_128_hex)
                .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
            let (cosign_count, merkle_root_hex) =
                runtime.ingest_compact_cosign_128b(&issue_id, &wire)?;
            json!({ "cosign_count": cosign_count, "cosign_merkle_root_hex": merkle_root_hex })
        }
        WebRpcCommand::AttachProximityWitness {
            issue_id,
            witness,
            witness_geohash_7,
            now_utc,
        } => {
            let stage = runtime.attach_ble_proximity_witness(
                &issue_id,
                witness,
                &witness_geohash_7,
                now_utc,
            )?;
            json!({ "stage": stage.as_str() })
        }
        WebRpcCommand::ApplyTrap1StatuteUntag {
            issue_id,
            entity_code,
            proof,
        } => {
            runtime.apply_trap1_statute_untag(&issue_id, &entity_code, proof)?;
            json!({ "status": "untagged_and_redirected" })
        }
        WebRpcCommand::ApplyTrap2BottleneckDesk {
            issue_id,
            official_secret_hex,
            entity_code,
            desk_designation,
            file_reference_code,
            now_utc,
        } => {
            let stage = runtime.apply_trap2_bottleneck_desk(
                &issue_id,
                &official_secret_hex,
                &entity_code,
                desk_designation,
                file_reference_code,
                now_utc,
            )?;
            json!({ "stage": stage.as_str() })
        }
        WebRpcCommand::ApplyTrap3AttachPrecedents {
            issue_id,
            official_excuse_text,
        } => {
            let attached =
                runtime.apply_trap3_attach_precedents(&issue_id, &official_excuse_text)?;
            json!({ "attached_precedent_ids": attached })
        }
        WebRpcCommand::CastTrap4NeighborVote { issue_id, vote } => {
            let stage = runtime.cast_trap4_neighbor_vote(&issue_id, vote)?;
            json!({ "stage": stage.as_str() })
        }
        WebRpcCommand::VerifyTrap5EndorseCause {
            issue_id,
            endorsement,
        } => {
            runtime.verify_trap5_endorse_cause(&issue_id, &endorsement)?;
            json!({ "verified": true })
        }
        WebRpcCommand::EvaluateWardScorecard {
            population_factor,
            now_utc,
        } => {
            let (scorecard, cascades) =
                runtime.evaluate_ward_scorecard_and_cascades(population_factor, now_utc)?;
            json!({ "scorecard": scorecard, "spatial_cascades": cascades })
        }
        WebRpcCommand::ExportRtiAndSyndication {
            issue_id,
            ngo_proxy_name,
            ngo_reg_ref,
            filing_address,
            nsite_gateway_base,
            now_utc,
        } => {
            let dto = runtime.export_rti_pdf_and_syndication(
                &issue_id,
                &ngo_proxy_name,
                &ngo_reg_ref,
                &filing_address,
                &nsite_gateway_base,
                now_utc,
            )?;
            json!(dto)
        }
        WebRpcCommand::RegisterLocalAdEscrow {
            campaign,
            escrow_units,
            merchant_refund_p2pk_hex,
            ward_treasury_p2pk_hex,
            ward_treasury_nostr_hex,
            optional_zap_goal,
        } => {
            runtime.register_local_ad_escrow(
                campaign,
                escrow_units,
                merchant_refund_p2pk_hex,
                ward_treasury_p2pk_hex,
                ward_treasury_nostr_hex,
                optional_zap_goal,
            )?;
            json!({ "status": "escrow_registered" })
        }
        WebRpcCommand::MatchAndSettleLocalAd {
            campaign_id,
            reader_topics,
            reader_wot_score,
            swarm_node_nostr_hex,
            swarm_node_p2pk_hex,
            now_utc,
        } => {
            let bundle = runtime.match_and_settle_local_ad_view(
                &campaign_id,
                &reader_topics,
                reader_wot_score,
                &swarm_node_nostr_hex,
                &swarm_node_p2pk_hex,
                now_utc,
            )?;
            json!(bundle)
        }
        WebRpcCommand::RedeemNutzap {
            nutzap,
            token_bucket_id,
            now_utc,
        } => {
            let summary = runtime.redeem_nutzap(&nutzap, token_bucket_id, now_utc)?;
            json!(summary)
        }
        WebRpcCommand::CreateWhistleblowerRoom { room_id, now_utc } => {
            let h_tag = runtime.create_whistleblower_room(room_id, now_utc)?;
            json!({ "blinded_h_tag": h_tag })
        }
        WebRpcCommand::EncryptMarmotMessage {
            room_id,
            plaintext_utf8,
        } => {
            let frame = runtime.encrypt_marmot_room_message(&room_id, &plaintext_utf8)?;
            json!(frame)
        }
        WebRpcCommand::DecryptMarmotMessage { room_id, frame } => {
            let (sender_hex, plaintext_utf8) =
                runtime.decrypt_marmot_room_message(&room_id, &frame)?;
            json!({ "sender_pubkey_hex": sender_hex, "plaintext_utf8": plaintext_utf8 })
        }
        WebRpcCommand::HandleContextVmMcp { request, telemetry } => {
            let resp = runtime.handle_contextvm_mcp(&request, &telemetry)?;
            json!(resp)
        }
        WebRpcCommand::AuditStage1CacheCensorship {
            suspect_endpoint_id,
            suspect_known_event_ids_hex,
            now_utc,
        } => {
            let mut parsed_ids = Vec::with_capacity(suspect_known_event_ids_hex.len());
            for h in &suspect_known_event_ids_hex {
                let b = hex::decode(h).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
                if b.len() != 32 {
                    return Err(CivicFfiError::invalid_arg("event_id must be 32 bytes"));
                }
                let mut arr = [0_u8; 32];
                arr.copy_from_slice(&b);
                parsed_ids.push(arr);
            }
            let report = runtime.audit_and_quarantine_censoring_cache(
                &suspect_endpoint_id,
                &parsed_ids,
                now_utc,
            )?;
            json!(report)
        }
        WebRpcCommand::TickHardwareGovernor { telemetry } => {
            let tick = runtime.tick_hardware_and_router(&telemetry)?;
            json!(tick)
        }
        WebRpcCommand::GetWalletSummary => json!(runtime.wallet_summary()),
        WebRpcCommand::ConfigureEndpoints {
            relay_url,
            mint_url,
        } => {
            runtime.configure_endpoints(relay_url, mint_url)?;
            json!({ "relay_url": runtime.relay_url(), "mint_url": runtime.mint_url() })
        }
        WebRpcCommand::ExportVaultSnapshot => {
            json!({ "snapshot_json": runtime.export_vault_snapshot_json()? })
        }
        WebRpcCommand::ImportVaultSnapshot { snapshot_json } => {
            runtime.import_vault_snapshot_json(&snapshot_json)?;
            json!({ "status": "vault_locked_ready_for_pin" })
        }
        WebRpcCommand::RunSelfDiagnostics { now_utc } => {
            json!(CivicClientRuntime::run_self_diagnostics(now_utc)?)
        }
        WebRpcCommand::CreateMarmotKeyPackage { now_utc } => {
            let (kp_id, pub_json) = runtime.create_marmot_key_package(now_utc)?;
            json!({ "key_package_id": kp_id, "key_package_public_json": pub_json })
        }
        WebRpcCommand::InviteMarmotMember {
            room_id,
            key_package_public_json,
            now_utc,
        } => {
            let (epoch, h_tag, commit_frame, welcome_frame) =
                runtime.invite_marmot_member(&room_id, &key_package_public_json, now_utc)?;
            json!({
                "room_id": room_id,
                "epoch": epoch,
                "blinded_h_tag": h_tag,
                "commit_frame": commit_frame,
                "welcome_frame": welcome_frame,
            })
        }
        WebRpcCommand::JoinMarmotRoomFromWelcome { welcome_frame } => {
            let (room_id, epoch, h_tag, member_count) =
                runtime.join_marmot_room_from_welcome(&welcome_frame)?;
            json!({
                "room_id": room_id,
                "epoch": epoch,
                "blinded_h_tag": h_tag,
                "member_count": member_count,
            })
        }
        WebRpcCommand::ApplyMarmotCommit {
            room_id,
            commit_frame,
            now_utc,
        } => {
            let (epoch, h_tag) = runtime.apply_marmot_commit(&room_id, &commit_frame, now_utc)?;
            json!({ "room_id": room_id, "epoch": epoch, "blinded_h_tag": h_tag })
        }
        WebRpcCommand::RotateMarmotEpoch { room_id, now_utc } => {
            let (epoch, h_tag, commit_frame) = runtime.rotate_marmot_epoch(&room_id, now_utc)?;
            json!({
                "room_id": room_id,
                "epoch": epoch,
                "blinded_h_tag": h_tag,
                "commit_frame": commit_frame,
            })
        }
        WebRpcCommand::CreateMarmotDmRoom {
            peer_pubkey_hex,
            peer_key_package_public_json,
            now_utc,
        } => {
            let (room_id, epoch, h_tag, commit_frame, welcome_frame) = runtime
                .create_marmot_dm_room(&peer_pubkey_hex, &peer_key_package_public_json, now_utc)?;
            json!({
                "room_id": room_id,
                "epoch": epoch,
                "blinded_h_tag": h_tag,
                "commit_frame": commit_frame,
                "welcome_frame": welcome_frame,
            })
        }
        WebRpcCommand::EncryptPrivateFollows { pubkeys } => {
            let (ciphertext, count) = runtime.encrypt_private_follows(pubkeys)?;
            json!({ "ciphertext": ciphertext, "count": count })
        }
        WebRpcCommand::DecryptPrivateFollows { ciphertext } => {
            let pubkeys = runtime.decrypt_private_follows(&ciphertext)?;
            json!({ "pubkeys": pubkeys })
        }
        WebRpcCommand::ListMarmotRooms => {
            let rooms: Vec<Value> = runtime
                .list_marmot_rooms()?
                .into_iter()
                .map(|(room_id, epoch, blinded_h_tag, member_count)| {
                    json!({
                        "room_id": room_id,
                        "epoch": epoch,
                        "blinded_h_tag": blinded_h_tag,
                        "member_count": member_count,
                    })
                })
                .collect();
            json!({ "rooms": rooms })
        }
        WebRpcCommand::ProvisionVaultRemote {
            primary_pin,
            duress_pin,
        } => {
            let (npub_hex, cloud_share, auth_token_sha256, enroll_sig_hex) = runtime
                .provision_vault_remote_guardian(
                    &primary_pin,
                    &duress_pin,
                    crate::runtime::PRODUCTION_VAULT_KDF_ITERATIONS,
                )?;
            json!({
                "npub_xonly_hex": npub_hex,
                "cloud_share": cloud_share,
                "auth_token_sha256": auth_token_sha256,
                "enroll_sig_hex": enroll_sig_hex,
            })
        }
        WebRpcCommand::ProvisionVaultFromSecret {
            existing_secret_hex,
            primary_pin,
            duress_pin,
        } => {
            let (npub_hex, cloud_share, auth_token_sha256, enroll_sig_hex, recovery_words_12) =
                runtime.provision_vault_from_secret(
                    existing_secret_hex.as_deref(),
                    &primary_pin,
                    duress_pin.as_deref(),
                    crate::runtime::PRODUCTION_VAULT_KDF_ITERATIONS,
                )?;
            json!({
                "npub_xonly_hex": npub_hex,
                "cloud_share": cloud_share,
                "auth_token_sha256": auth_token_sha256,
                "enroll_sig_hex": enroll_sig_hex,
                "recovery_words_12": recovery_words_12,
            })
        }
        WebRpcCommand::GenerateRecoveryWords => {
            let (words, secret_hex, npub_hex) = runtime.generate_recovery_words_and_secret()?;
            json!({
                "words": words,
                "secret_hex": secret_hex,
                "npub_xonly_hex": npub_hex,
            })
        }
        WebRpcCommand::RestoreFromRecoveryWords { words } => {
            let (secret_hex, npub_hex) = runtime.restore_secret_from_words(&words)?;
            json!({
                "secret_hex": secret_hex,
                "npub_xonly_hex": npub_hex,
            })
        }
        WebRpcCommand::SignHandleClaim {
            secret_hex,
            handle,
            ts_utc,
        } => {
            use sha2::{Digest, Sha256};
            use zeroize::Zeroize;
            let raw = hex::decode(secret_hex.trim())
                .map_err(|_| CivicFfiError::invalid_arg("invalid secret_hex"))?;
            if raw.len() != 32 {
                return Err(CivicFfiError::invalid_arg("secret_hex must be 32 bytes"));
            }
            let mut sk = [0_u8; 32];
            sk.copy_from_slice(&raw);
            let norm_h = handle.trim().trim_start_matches('@').to_ascii_lowercase();
            let npub_hex = crate::nostr_event::xonly_pubkey_hex_from_secret(&sk)?;
            let digest: [u8; 32] = {
                let mut h = Sha256::new();
                h.update(b"SION-HANDLE-CLAIM-V1|");
                h.update(norm_h.as_bytes());
                h.update(b"|");
                h.update(npub_hex.as_bytes());
                h.update(b"|");
                h.update(ts_utc.to_be_bytes());
                h.finalize().into()
            };
            let sig_hex = crate::nostr_event::sign_bip340_digest_hex(&sk, &digest)?;
            sk.zeroize();
            json!({
                "handle": norm_h,
                "npub_hex": npub_hex,
                "ts_utc": ts_utc,
                "sig_hex": sig_hex,
            })
        }
        WebRpcCommand::BuildZkLoginProof {
            issuer,
            audience,
            subject_sub,
            user_privacy_salt_hex,
            kid,
            jwk_modulus_sha256_hex,
            ephemeral_session_pubkey_hex,
            max_epoch_utc,
        } => {
            let proof_json = runtime.build_zklogin_proof_json(
                &issuer,
                &audience,
                &subject_sub,
                &user_privacy_salt_hex,
                &kid,
                &jwk_modulus_sha256_hex,
                &ephemeral_session_pubkey_hex,
                max_epoch_utc,
            )?;
            let proof_val: Value = serde_json::from_str(&proof_json)
                .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
            json!({ "proof": proof_val })
        }
        WebRpcCommand::GetGuardianAuthToken => {
            let (npub_hex, auth_token) = runtime.get_guardian_auth_token()?;
            json!({ "npub_xonly_hex": npub_hex, "auth_token": auth_token })
        }
        WebRpcCommand::FrostrRemoteSignBegin {
            created_at,
            kind,
            tags,
            content,
            guardian_commitment,
        } => {
            let (local_session_id, signing_package) = runtime.frostr_remote_sign_begin(
                created_at,
                kind,
                tags,
                content,
                guardian_commitment,
            )?;
            json!({ "local_session_id": local_session_id, "signing_package": signing_package })
        }
        WebRpcCommand::FrostrRemoteSignFinish {
            local_session_id,
            guardian_partial_sig,
        } => {
            let signed_event =
                runtime.frostr_remote_sign_finish(&local_session_id, guardian_partial_sig)?;
            json!({ "signed_event": signed_event })
        }
        WebRpcCommand::ExportDedupIndex => {
            json!({ "index_json": runtime.export_dedup_index_json()? })
        }
        WebRpcCommand::ImportDedupIndex { index_json } => {
            let count = runtime.import_dedup_index_json(&index_json)?;
            json!({ "imported_count": count })
        }
        WebRpcCommand::Nip44Encrypt {
            recipient_xonly_pk_hex,
            plaintext,
        } => {
            let ciphertext_b64 = runtime.nip44_encrypt_dm(&recipient_xonly_pk_hex, &plaintext)?;
            json!({ "ciphertext_b64": ciphertext_b64 })
        }
        WebRpcCommand::Nip44Decrypt {
            sender_xonly_pk_hex,
            payload_b64,
        } => {
            let plaintext = runtime.nip44_decrypt_dm(&sender_xonly_pk_hex, &payload_b64)?;
            json!({ "plaintext": plaintext })
        }
        WebRpcCommand::Nip17WrapDm {
            sender_sk_hex,
            recipient_xonly_pk_hex,
            plaintext,
            now_utc,
        } => {
            let gift_wrap =
                runtime.nip17_wrap_dm(&sender_sk_hex, &recipient_xonly_pk_hex, &plaintext, now_utc)?;
            json!({ "gift_wrap": gift_wrap })
        }
        WebRpcCommand::Nip17WrapDmSelf {
            recipient_xonly_pk_hex,
            plaintext,
            now_utc,
        } => {
            let gift_wrap =
                runtime.nip17_wrap_dm_self(&recipient_xonly_pk_hex, &plaintext, now_utc)?;
            json!({ "gift_wrap": gift_wrap })
        }
        WebRpcCommand::Nip17UnwrapDmSelf { gift_wrap } => {
            let (sender_pubkey_hex, content, created_at) =
                runtime.nip17_unwrap_dm_self(&gift_wrap)?;
            json!({
                "sender_pubkey_hex": sender_pubkey_hex,
                "content": content,
                "created_at": created_at,
            })
        }
        WebRpcCommand::Nip17UnwrapDm {
            recipient_sk_hex,
            gift_wrap,
        } => {
            let (sender_pubkey_hex, content, created_at) =
                runtime.nip17_unwrap_dm(&recipient_sk_hex, &gift_wrap)?;
            json!({
                "sender_pubkey_hex": sender_pubkey_hex,
                "content": content,
                "created_at": created_at,
            })
        }
        WebRpcCommand::FrostrProactiveRefresh { guardian_shares } => {
            let refreshed_shares = runtime.frostr_proactive_refresh_shares(guardian_shares)?;
            json!({ "refreshed_shares": refreshed_shares })
        }
        WebRpcCommand::FrostrRecover3of5Sign {
            three_guardian_shares,
            public_pkg,
            message_digest_hex,
        } => {
            let signature_hex = runtime.frostr_recover_3of5_sign(
                three_guardian_shares,
                public_pkg,
                &message_digest_hex,
            )?;
            json!({ "signature_hex": signature_hex })
        }
        WebRpcCommand::ComputeWardChi {
            ward_id,
            records,
            population_factor,
            now_utc,
        } => {
            let scorecard =
                runtime.compute_live_ward_chi(&ward_id, records, population_factor, now_utc)?;
            json!({ "scorecard": scorecard })
        }
        WebRpcCommand::ResolveStatutoryRuleId {
            state_code,
            category,
        } => {
            let rule_id = runtime.resolve_rule_id(&state_code, &category);
            json!({ "rule_id": rule_id })
        }
        WebRpcCommand::GenerateResidencyDleqProof { ward_id, scope_id } => {
            json!(runtime.generate_residency_dleq_proof(&ward_id, &scope_id)?)
        }
        WebRpcCommand::GetSiraConsent => {
            json!({ "config": runtime.get_sira_consent() })
        }
        WebRpcCommand::SetSiraConsent { config } => {
            let updated = runtime.set_sira_consent(config)?;
            json!({ "config": updated })
        }
        WebRpcCommand::ValidateSiraFetchRequest {
            url,
            resolved_ips,
            device_profile,
            node_class,
            estimated_bytes,
            lease_id,
            now_ms,
        } => {
            let host = runtime.validate_sira_fetch_request(
                &url,
                &resolved_ips,
                device_profile,
                node_class,
                estimated_bytes,
                &lease_id,
                now_ms,
            )?;
            json!({ "allowed": true, "host": host })
        }
        WebRpcCommand::SiraConfigureTrustedReplicas { trusted_pubkeys } => {
            runtime.sira_configure_trusted_replicas(trusted_pubkeys)?;
            json!({ "ok": true })
        }
        WebRpcCommand::SiraRegisterReplica {
            pubkey_hex,
            relay_url,
            latency_ms,
            now_utc,
        } => {
            runtime.sira_register_replica(pubkey_hex, relay_url, latency_ms, now_utc)?;
            json!({ "ok": true })
        }
        WebRpcCommand::SiraSelectReplica {
            now_utc,
            max_stale_secs,
        } => {
            json!({ "replica": runtime.sira_select_replica(now_utc, max_stale_secs) })
        }
        WebRpcCommand::SiraRecordReplicaOutcome {
            pubkey_hex,
            elapsed_ms,
            ok,
        } => {
            runtime.sira_record_replica_outcome(&pubkey_hex, elapsed_ms, ok);
            json!({ "ok": true })
        }
        WebRpcCommand::SiraLoadVault2Snapshot {
            index_sha256,
            effectiveness,
            gazettes,
            statutes,
        } => {
            let count = runtime.sira_load_vault2_snapshot(
                index_sha256,
                effectiveness,
                gazettes,
                statutes,
            )?;
            json!({ "loaded_records": count })
        }
        WebRpcCommand::SiraCallEdgeMcp { tool_name, params } => {
            let result = runtime.sira_call_edge_mcp(&tool_name, &params)?;
            json!({ "result": result })
        }
        WebRpcCommand::SiraVerifyDosGate {
            event_id_hex,
            min_pow_bits,
            credit_token,
            valid_token_hashes_hex,
        } => {
            runtime.sira_verify_dos_gate(
                &event_id_hex,
                min_pow_bits,
                credit_token.as_deref(),
                &valid_token_hashes_hex,
            )?;
            json!({ "allowed": true })
        }
        WebRpcCommand::ComputeShardAuditProof {
            shard_base64,
            nonce_hex,
        } => {
            let proof_hex = runtime.compute_shard_audit_proof_hex(&shard_base64, &nonce_hex)?;
            json!({ "proof_hex": proof_hex })
        }
        WebRpcCommand::VerifyShardAuditProof {
            shard_base64,
            nonce_hex,
            claimed_proof_hex,
        } => {
            let valid = runtime.verify_shard_audit_proof_hex(
                &shard_base64,
                &nonce_hex,
                &claimed_proof_hex,
            )?;
            json!({ "valid": valid })
        }
        WebRpcCommand::EvaluateVaultHealth {
            healthy,
            repair_threshold,
            min_recoverable,
        } => {
            let status =
                runtime.evaluate_vault_health_status(healthy, repair_threshold, min_recoverable);
            json!({ "status": status })
        }
        WebRpcCommand::PublishSiraVaultManifest {
            kind,
            vault_id,
            root_sha256_hex,
            shard_count,
            now_utc,
        } => {
            let ev = runtime.publish_sira_vault_manifest(
                kind,
                &vault_id,
                &root_sha256_hex,
                shard_count,
                now_utc,
            )?;
            json!({ "signed_event": ev })
        }
        WebRpcCommand::RecordRouterHealth {
            endpoint_id,
            ok,
            latency_ms,
            now_utc,
        } => {
            let state = runtime.record_router_health(&endpoint_id, ok, latency_ms, now_utc)?;
            json!({ "health": state })
        }
        WebRpcCommand::ExportNegentropyDiff {
            peer_known_event_ids_hex,
        } => {
            let (missing_issue_ids, range_count) =
                runtime.export_negentropy_diff(&peer_known_event_ids_hex)?;
            json!({
                "missing_issue_ids": missing_issue_ids,
                "range_count": range_count,
            })
        }
        WebRpcCommand::BleMeshInitSession {
            peer_id,
            remote_announcement,
            observed_rssi_dbm,
            now_utc,
        } => {
            let local_announcement = runtime.ble_mesh_init_session(
                &peer_id,
                &remote_announcement,
                observed_rssi_dbm,
                now_utc,
            )?;
            json!({ "local_announcement": local_announcement })
        }
        WebRpcCommand::BleMeshEncryptPacket {
            peer_id,
            payload_base64,
        } => {
            let ciphertext_base64 = runtime.ble_mesh_encrypt_packet(&peer_id, &payload_base64)?;
            json!({ "ciphertext_base64": ciphertext_base64 })
        }
        WebRpcCommand::BleMeshDecryptPacket {
            peer_id,
            ciphertext_base64,
        } => {
            let payload_base64 = runtime.ble_mesh_decrypt_packet(&peer_id, &ciphertext_base64)?;
            json!({ "payload_base64": payload_base64 })
        }
        WebRpcCommand::SignLiveAudioRoom {
            room_id,
            title,
            now_utc,
        } => {
            let ev = runtime.sign_live_audio_room(&room_id, &title, now_utc)?;
            json!({ "signed_event": ev })
        }
        WebRpcCommand::SignSocialNote {
            content,
            ward_id,
            reporter_role,
            ai_edited,
            now_utc,
        } => {
            let ev = runtime.sign_social_note(&content, &ward_id, &reporter_role, ai_edited, now_utc)?;
            json!({ "signed_event": ev })
        }
        WebRpcCommand::SignPrivacyEvent {
            kind,
            tags,
            content,
            now_utc,
        } => {
            let ev = runtime.sign_privacy_event(kind, tags, content, now_utc)?;
            json!({ "signed_event": ev })
        }
        WebRpcCommand::VerifyNip01Event { event } => {
            crate::nostr_event::verify_nip01_event(&event)?;
            json!({ "valid": true })
        }
    };

    serde_json::to_string(&response_val).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))
}

#[cfg(feature = "wasm-bindings")]
#[allow(unsafe_code)]
pub mod wasm_exports {
    use super::*;
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    #[derive(Debug)]
    pub struct WasmCivicClient {
        runtime: CivicClientRuntime,
    }

    #[wasm_bindgen]
    impl WasmCivicClient {
        #[wasm_bindgen(constructor)]
        pub fn new(
            ward_id: String,
            default_geohash_7: String,
            storage_quota_mb: u32,
        ) -> Result<WasmCivicClient, JsValue> {
            let runtime =
                CivicClientRuntime::new_cold_start(ward_id, default_geohash_7, storage_quota_mb)
                    .map_err(|e| JsValue::from_str(&e.to_string()))?;
            Ok(Self { runtime })
        }

        #[wasm_bindgen]
        pub fn dispatch(&mut self, command_json: &str) -> Result<String, JsValue> {
            dispatch_runtime_json_command(&mut self.runtime, command_json)
                .map_err(|e| JsValue::from_str(&e.to_string()))
        }
    }
}
