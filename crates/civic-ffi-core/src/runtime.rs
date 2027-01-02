use crate::dto::{
    MediaIntakeOutcomeDto, RtiAndSyndicationExportDto, SwarmTickOutcomeDto, UnlockStatusDto,
    WalletAndYieldSummaryDto,
};
use crate::errors::CivicFfiError;
use crate::nostr_event::{
    compute_nip01_event_id, sign_ephemeral_nip01_event, sign_frostr_2of2_nip01_event,
    verify_nip01_event, Nip01SignedEvent,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use civic_accountability_engine::prelude::{
    apply_statute_untag, attach_policy_precedents, cast_neighbor_verification_vote,
    evaluate_sla_and_escalation, submit_official_resolution_claim, tag_bottleneck_desk,
    verify_and_attach_proximity_witness, verify_signed_endorse_cause, CosignLedger,
    PrecedentArchive, SignedEndorseCauseEvent,
};
use civic_cashu_ads::prelude::{
    AdEscrowPool, ImpressionNutzapBundle, Nip60WalletState, Nip61NutzapEvent, WardZapGoalPool,
};
use civic_crypto_frostr::prelude::{
    aggregate_bip340_signature, compute_dleq_nullifier, deal_hierarchical_frostr_keys,
    frost_round1_commit, frost_round2_sign, nip44_decrypt, nip44_encrypt,
    proactive_refresh_guardian_shares, residency_commitment_sec1, residency_merkle_leaf_from_c,
    KeySharePackage, NonceCommitment, NullifierRegistry, ParticipantId, PartialSignatureShare,
    PublicVerificationPackage, ResidencyMerkleDleqProof, SignedElectoralQrCredential,
    SigningPackage, WardResidencyMerkleTree,
};
use civic_crypto_frostr::voter_qr_residency::ResidencyPrivateWitness;
use civic_crypto_frostr::zk_unlinkable_v3::{
    ResidencyUnlinkableV3Proof, ResidentCredentialV3, WardIssuerPublicKeyV3,
};
use civic_cvm_npu::prelude::{
    draft_issue_from_voice_complaint, verify_contextvm_dos_gate, ContextVmEdgeServer,
    EffectivenessRecord, GazetteSummaryRecord, IndicLanguage, McpJsonRpcRequest,
    McpJsonRpcResponse, NipA0VoiceComplaint, SiraReplicaEndpoint, SiraReplicaPool, StatuteRecord,
    TranscriptHintAsrEngine, Vault2EdgeMcp,
};
use civic_dedup_media::prelude::{
    compute_dhash_from_rgb, dhash_to_hex16, scrub_container_metadata, CandidateTicketIndexEntry,
    DedupConfig, DedupDecision, NineCellDedupEngine, DEFAULT_PROOF_BUDGET_BYTES,
};
use civic_legal_rti::prelude::{
    build_civic_failure_brief, compile_constituency_scorecard, detect_spatial_escalation_cascades,
    draft_statutory_rti_application, render_activitypub_create_article_json,
    render_minimal_pdf_bytes, render_rss20_feed, ConstituencyScorecard, RtiApplicantMode,
    SystemicFailureAlert,
};
use civic_marmot_mls::prelude::{
    MarmotCommitOperation, MarmotGroupFrame, MarmotKeyPackagePrivate, MarmotKeyPackagePublic,
    MarmotWelcomeEnvelope, MarmotWhistleblowerRoom,
};
use civic_media_blossom::prelude::{
    compute_shard_audit_proof, evaluate_vault_health, verify_shard_audit_proof,
    BlossomChunkedSwarmStore, VaultHealthStatus,
};
use civic_router_transport::prelude::{
    audit_cache_for_censorship, establish_bitchat_ble_session, BitChatHandshakeAnnouncement,
    BleNoiseSession, CensorshipAuditReport, EndpointHealthState, FailoverRouter, In865DutyRole,
    In865LoRaModemConfig, In865LoRaScheduler, LoRaTxPriority, NegentropyRecord,
    NegentropyStorageVector, TransportEndpoint, TransportStage,
};
use sira_fetch_core::{
    DeviceProfile, FetchGuard, NodeClass, NodeConsentConfig,
};
use civic_storage_duress::prelude::{
    DecoyNewsItem, DualVaultStore, PinPriority, PrimarySecretsBundle, VaultMode,
};
use civic_swarm_governor::prelude::{CitizenGovernor, DeviceTelemetrySnapshot, RadioLinkType};
use civic_types::prelude::{
    bengaluru_bootstrap_register, AvailabilityWindow, CivicAdCampaign, CivicEventKind,
    CompactCosignWire, CurrencyUnit, DepartmentJurisdictionState, GroundIssueRecord, IssueStage,
    LegalRegister, LoRaVmnTicketFrame, MobileNodeManifest, NodeRole, ProximityWitnessSig,
    ResourceBudget, StatuteUntagProof, VerificationVote, ZkResidencyProofRef,
};
use k256::schnorr::SigningKey;
use rand_core::Rng;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

/// HMAC-SHA256 stretching rounds used when a citizen provisions the Dual-PIN vault from the
/// browser (WASM) or phone (UniFFI). Far above the 4,096 library default to slow offline guessing.
pub const PRODUCTION_VAULT_KDF_ITERATIONS: u32 = civic_storage_duress::pin_router::DEFAULT_ARGON2_T_COST;

const MAX_ENDPOINT_URL_BYTES: usize = 256;
const MAX_LOCAL_KEY_PACKAGES: usize = 32;
const MAX_PENDING_REMOTE_SIGNS: usize = 32;
const MAX_BLE_SESSIONS: usize = 32;
const RUNTIME_SNAPSHOT_VERSION: u8 = 1;
const DEFAULT_RELAY_URL: &str = "wss://localhost/relay";
const DEFAULT_MINT_URL: &str = "https://localhost/mint";

struct PendingRemoteSignSession {
    pubkey: String,
    created_at: i64,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
    id_bytes: [u8; 32],
    pkg: SigningPackage,
    p_dev: PartialSignatureShare,
}

/// Persisted (browser/phone storage) bundle: ciphertext vault + public FROSTR group package +
/// the cloud-side signing share. The device share lives only inside the PIN-sealed vault, so the
/// Duress wipe still destroys the ability to sign even though this snapshot remains on disk.
#[derive(Serialize, Deserialize)]
struct RuntimeSnapshotV1 {
    version: u8,
    vault_snapshot_json: String,
    frostr_public_pkg: Option<PublicVerificationPackage>,
    frostr_cloud_share: Option<KeySharePackage>,
}

fn starter_vault2_edge_mcp() -> Vault2EdgeMcp {
    let sha = |b: &[u8]| hex::encode(Sha256::digest(b));
    let statutes = vec![
        StatuteRecord {
            act: "Right to Information (RTI) Act, 2005".to_string(),
            section: "6(1)".to_string(),
            text: "A person desiring to obtain information may make a request in writing or electronically to the Public Information Officer specifying the particulars of information sought.".to_string(),
            source_sha256: sha(b"IN-ACT-2005-RTI-6-1"),
        },
        StatuteRecord {
            act: "Right to Information (RTI) Act, 2005".to_string(),
            section: "7(1)".to_string(),
            text: "The Public Information Officer shall provide information within 30 days (48 hours where life or liberty is involved).".to_string(),
            source_sha256: sha(b"IN-ACT-2005-RTI-7-1"),
        },
        StatuteRecord {
            act: "Digital Personal Data Protection Act, 2023".to_string(),
            section: "9".to_string(),
            text: "Processing personal data of a child requires verifiable consent of the parent or lawful guardian and prohibits tracking or behavioural monitoring of children.".to_string(),
            source_sha256: sha(b"IN-ACT-2023-DPDP-9"),
        },
        StatuteRecord {
            act: "Information Technology Act, 2000".to_string(),
            section: "79".to_string(),
            text: "Safe harbour protection for intermediaries observing due diligence guidelines when hosting third-party user content.".to_string(),
            source_sha256: sha(b"IN-ACT-2000-IT-79"),
        },
    ];
    let gazettes = vec![
        GazetteSummaryRecord {
            doc_key: "IN-GAZ-IT-RULES-2021".to_string(),
            title: "Information Technology (Intermediary Guidelines and Digital Media Ethics Code) Rules, 2021".to_string(),
            ministry: "MeitY".to_string(),
            summary: "Due diligence timelines, grievance officer obligations, and takedown notice requirements for digital intermediaries.".to_string(),
            source_sha256: sha(b"IN-GAZ-IT-RULES-2021"),
        },
        GazetteSummaryRecord {
            doc_key: "IN-GAZ-DPDP-RULES-2025".to_string(),
            title: "Digital Personal Data Protection (DPDP) Rules, 2025".to_string(),
            ministry: "MeitY".to_string(),
            summary: "Operationalizes consent notices, breach reporting, verifiable parental consent, and Data Protection Board procedures.".to_string(),
            source_sha256: sha(b"IN-GAZ-DPDP-RULES-2025"),
        },
        GazetteSummaryRecord {
            doc_key: "IN-GAZ-WPC-GSR-853E".to_string(), // gitleaks:allow
            title: "WPC G.S.R. 853(E) License-Exempt 865-868 MHz Band".to_string(),
            ministry: "Ministry of Communications".to_string(),
            summary: "Short-range device license-exempt spectrum parameters enabling low-power village mesh relay radios in India.".to_string(),
            source_sha256: sha(b"IN-GAZ-WPC-GSR-853E"),
        },
    ];
    let eff = vec![
        EffectivenessRecord {
            doc_key: "IN-GAZ-IT-RULES-2021".to_string(),
            ministry: "MeitY".to_string(),
            band: "high".to_string(),
            readiness_score: 0.78,
            source_sha256: sha(b"IN-GAZ-IT-RULES-2021"),
        },
        EffectivenessRecord {
            doc_key: "IN-GAZ-DPDP-RULES-2025".to_string(),
            ministry: "MeitY".to_string(),
            band: "medium".to_string(),
            readiness_score: 0.64,
            source_sha256: sha(b"IN-GAZ-DPDP-RULES-2025"),
        },
        EffectivenessRecord {
            doc_key: "IN-GAZ-WPC-GSR-853E".to_string(), // gitleaks:allow
            ministry: "Ministry of Communications".to_string(),
            band: "high".to_string(),
            readiness_score: 0.85,
            source_sha256: sha(b"IN-GAZ-WPC-GSR-853E"),
        },
    ];
    Vault2EdgeMcp::new(
        sha(b"SION-STARTER-VAULT2-PUBLIC-V1"),
        eff,
        gazettes,
        statutes,
    )
}

/// Validates a user/relay-supplied endpoint URL against an explicit scheme allow-list.
pub fn validate_endpoint_url(url: &str, allowed_schemes: &[&str]) -> Result<String, CivicFfiError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ENDPOINT_URL_BYTES {
        return Err(CivicFfiError::invalid_arg("endpoint URL empty or too long"));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CivicFfiError::invalid_arg(
            "endpoint URL contains whitespace or control characters",
        ));
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(CivicFfiError::invalid_arg("endpoint URL must include a scheme"));
    };
    let scheme_lc = scheme.to_ascii_lowercase();
    if !allowed_schemes.iter().any(|s| *s == scheme_lc) {
        return Err(CivicFfiError::invalid_arg(format!(
            "endpoint scheme '{scheme_lc}' is not allowed"
        )));
    }
    let host_part = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host_part.is_empty() || host_part.contains('@') {
        return Err(CivicFfiError::invalid_arg(
            "endpoint URL must have a host and no embedded credentials",
        ));
    }
    Ok(trimmed.to_string())
}

/// Unified stateful orchestrator binding all 12 Nostr Civic V2 crates into a single
/// local-first citizen client & user-governed smartphone micro-relay node.
pub struct CivicClientRuntime {
    pub ward_id: String,
    pub default_geohash_7: String,
    storage_quota_mb: u32,
    pub legal_register: LegalRegister,

    /// Ephemeral device key generated on `< 2s` cold-start tap before vault provisioning.
    ephemeral_coldstart_sk: SigningKey,

    /// Provisioned once citizen upgrades to 1-Click OAuth/Passkey + Dual-PIN protection.
    vault: Option<DualVaultStore>,
    frostr_cloud_share_cache: Option<KeySharePackage>,
    frostr_public_pkg: Option<PublicVerificationPackage>,
    wallet: Option<Nip60WalletState>,

    /// Optional enrolled Electoral Roll credential + Merkle path against a real ward root (`v2`).
    enrolled_residency: Option<(SignedElectoralQrCredential, ResidencyPrivateWitness, [u8; 32])>,
    /// Optional enrolled Pointcheval-Sanders BLS12-381 credential for fully unlinkable `v3` proofs.
    enrolled_residency_v3: Option<(String, ResidentCredentialV3, WardIssuerPublicKeyV3)>,
    /// Local Accountability, Precedent, Official Directory, Deduplication & Sybil engines.
    issues: BTreeMap<String, GroundIssueRecord>,
    cosign_ledgers: BTreeMap<String, CosignLedger>,
    precedent_archive: PrecedentArchive,
    authorized_department_keys: HashMap<String, HashSet<String>>,
    dedup_engine: NineCellDedupEngine,
    nullifier_registry: NullifierRegistry,

    /// Ad Escrow & NIP-75 Street-Repair Bounty pools.
    ad_escrows: BTreeMap<String, AdEscrowPool>,
    ward_zap_goals: BTreeMap<String, WardZapGoalPool>,

    /// Persistent CitizenGovernor, Blossom P2P media ring, ContextVM NPU server,
    /// 4-stage FailoverRouter, WPC IN865 LoRa scheduler & Marmot MLS whistleblower rooms.
    governor: CitizenGovernor,
    blossom_store: BlossomChunkedSwarmStore,
    cvm_server: ContextVmEdgeServer,
    router: FailoverRouter,
    lora_scheduler: In865LoRaScheduler,
    relayed_over_lora_ids: HashSet<String>,
    marmot_rooms: BTreeMap<String, MarmotWhistleblowerRoom>,
    marmot_key_packages: BTreeMap<String, MarmotKeyPackagePrivate>,
    next_marmot_kp_slot: u32,
    pending_remote_signs: BTreeMap<String, PendingRemoteSignSession>,

    /// Wave 2 SIRA safety fence, trusted replica pool, offline Vault 2 Edge MCP, and BLE sessions.
    sira_consent: NodeConsentConfig,
    sira_replica_pool: SiraReplicaPool,
    vault2_mcp: Vault2EdgeMcp,
    ble_sessions: HashMap<String, BleNoiseSession>,
    fetch_guard: FetchGuard,

    /// Citizen-configurable endpoints (validated; never hardcoded production domains).
    relay_url: String,
    mint_url: String,
}

impl std::fmt::Debug for CivicClientRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CivicClientRuntime")
            .field("ward_id", &self.ward_id)
            .field("default_geohash_7", &self.default_geohash_7)
            .field("ephemeral_coldstart_sk", &"<redacted>")
            .field("vault_loaded", &self.vault.is_some())
            .field("frostr_cloud_share_cached", &self.frostr_cloud_share_cache.is_some())
            .field("issues_count", &self.issues.len())
            .field("marmot_rooms_count", &self.marmot_rooms.len())
            .finish_non_exhaustive()
    }
}

impl CivicClientRuntime {
    /// Initializes a zero-signup cold-start runtime ready for `< 2s` QR / App-Clip browsing
    /// and instant 1-tap `NIP-88` neighborhood voting.
    pub fn new_cold_start(
        ward_id: String,
        default_geohash_7: String,
        storage_quota_mb: u32,
    ) -> Result<Self, CivicFfiError> {
        let quota = storage_quota_mb.clamp(50, 15_360);
        let mut eph_bytes = [0_u8; 32];
        getrandom::fill(&mut eph_bytes).map_err(|e| CivicFfiError::FrostrCrypto {
            message: e.to_string(),
        })?;
        let ephemeral_coldstart_sk =
            SigningKey::from_slice(&eph_bytes).map_err(|e| CivicFfiError::FrostrCrypto {
                message: e.to_string(),
            })?;

        let gh_prefix = if default_geohash_7.len() >= 5 {
            default_geohash_7[..5].to_string()
        } else {
            "tdr1v".to_string()
        };

        let mut budget = ResourceBudget::default_flagship();
        budget.storage_quota_mb = quota;

        // Per-device Cashu P2PK receiving key (domain-separated from the signing key).
        let mut p2pk_seed = Sha256::new();
        p2pk_seed.update(b"CIVICv2-COLDSTART-NUTZAP-P2PK|");
        p2pk_seed.update(eph_bytes);
        let p2pk_sk = SigningKey::from_slice(&p2pk_seed.finalize()).map_err(|e| {
            CivicFfiError::FrostrCrypto {
                message: e.to_string(),
            }
        })?;
        let p2pk_xonly: [u8; 32] = p2pk_sk.verifying_key().to_bytes().into();
        let coldstart_p2pk_hex = format!("02{}", hex::encode(p2pk_xonly));

        let manifest = MobileNodeManifest {
            device_id: format!("node-{ward_id}-{gh_prefix}"),
            protocol_version: civic_types::CIVIC_PROTOCOL_VERSION.to_string(),
            roles: NodeRole::WARD_CACHE
                | NodeRole::FROSTR_GUARDIAN
                | NodeRole::BLOSSOM_MIRROR
                | NodeRole::CVM_AI_WORKER
                | NodeRole::BLE_MESH_MULE
                | NodeRole::LORA_VMN_BRIDGE,
            budget,
            schedule: AvailabilityWindow::always_open(),
            geohash_shards: vec![gh_prefix.clone()],
            webrtc_signal_relays: vec![DEFAULT_RELAY_URL.to_string()],
            cashu_mint_url: DEFAULT_MINT_URL.to_string(),
            nutzap_p2pk_pubkey: coldstart_p2pk_hex,
            paused_by_governor: false,
            updated_at_utc: 1_766_041_200,
        };

        let legal_register = bengaluru_bootstrap_register();
        let governor = CitizenGovernor::new(manifest.clone())?;
        let cvm_gov = CitizenGovernor::new(manifest)?;
        let eph_pub_hex = hex::encode(ephemeral_coldstart_sk.verifying_key().to_bytes());
        let cvm_server = ContextVmEdgeServer::new(eph_pub_hex, cvm_gov, legal_register.clone());

        let mut router = FailoverRouter::new();
        router.register_endpoint(TransportEndpoint::new(
            "stage1-swarm-cache",
            TransportStage::Stage1FastCacheSwarm,
            "webrtc+cep41://local-ward-cache-swarm",
            Some(gh_prefix.clone()),
            24,
        ));
        router.register_endpoint(TransportEndpoint::new(
            "stage2-nip65-outbox",
            TransportStage::Stage2Nip65OutboxRelays,
            DEFAULT_RELAY_URL,
            None,
            62,
        ));
        router.register_endpoint(TransportEndpoint::new(
            "stage3-webrtc-peers",
            TransportStage::Stage3WebRtcCitizenMesh,
            "webrtc://citizen-peer-mesh",
            Some(gh_prefix.clone()),
            45,
        ));
        router.register_endpoint(TransportEndpoint::new(
            "stage4-ble-in865-lora",
            TransportStage::Stage4OfflineBlackoutRadio,
            "ble+in865://street-blackout-mesh",
            Some(gh_prefix),
            175,
        ));

        let lora_scheduler = In865LoRaScheduler::new(
            In865DutyRole::CitizenEndNode,
            In865LoRaModemConfig::default_in865_vmn(),
        )?;

        Ok(Self {
            ward_id,
            default_geohash_7,
            storage_quota_mb: quota,
            legal_register,
            ephemeral_coldstart_sk,
            vault: None,
            frostr_cloud_share_cache: None,
            frostr_public_pkg: None,
            wallet: None,
            issues: BTreeMap::new(),
            cosign_ledgers: BTreeMap::new(),
            precedent_archive: PrecedentArchive::new(),
            enrolled_residency: None,
            enrolled_residency_v3: None,
            authorized_department_keys: HashMap::new(),
            dedup_engine: NineCellDedupEngine::new(DedupConfig::default()),
            nullifier_registry: NullifierRegistry::new(),
            ad_escrows: BTreeMap::new(),
            ward_zap_goals: BTreeMap::new(),
            governor,
            blossom_store: BlossomChunkedSwarmStore::with_quota_mb(quota),
            cvm_server,
            router,
            lora_scheduler,
            relayed_over_lora_ids: HashSet::new(),
            marmot_rooms: BTreeMap::new(),
            marmot_key_packages: BTreeMap::new(),
            next_marmot_kp_slot: 100,
            pending_remote_signs: BTreeMap::new(),
            sira_consent: NodeConsentConfig::default(),
            sira_replica_pool: SiraReplicaPool::new(Vec::<String>::new()),
            vault2_mcp: starter_vault2_edge_mcp(),
            ble_sessions: HashMap::new(),
            fetch_guard: FetchGuard::new(DeviceProfile::Phone, NodeConsentConfig::default()),
            relay_url: DEFAULT_RELAY_URL.to_string(),
            mint_url: DEFAULT_MINT_URL.to_string(),
        })
    }

    /// Updates the live relay (`ws`/`wss`) and Cashu mint (`http`/`https`) endpoints after
    /// strict validation; all-or-nothing (nothing changes if either value is rejected).
    pub fn configure_endpoints(
        &mut self,
        relay_url: Option<String>,
        mint_url: Option<String>,
    ) -> Result<(), CivicFfiError> {
        let relay = relay_url
            .as_deref()
            .map(|u| validate_endpoint_url(u, &["ws", "wss"]))
            .transpose()?;
        let mint = mint_url
            .as_deref()
            .map(|u| validate_endpoint_url(u, &["http", "https"]))
            .transpose()?;

        let mut manifest = self.governor.manifest().clone();
        if let Some(r) = &relay {
            manifest.webrtc_signal_relays = vec![r.clone()];
        }
        if let Some(m) = &mint {
            manifest.cashu_mint_url = m.clone();
        }
        self.governor.update_citizen_manifest(manifest)?;

        if let Some(r) = relay {
            self.router.register_endpoint(TransportEndpoint::new(
                "stage2-nip65-outbox",
                TransportStage::Stage2Nip65OutboxRelays,
                r.clone(),
                None,
                62,
            ));
            self.relay_url = r;
        }
        if let Some(m) = mint {
            self.mint_url = m;
        }
        Ok(())
    }

    #[inline]
    pub fn relay_url(&self) -> &str {
        &self.relay_url
    }

    #[inline]
    pub fn mint_url(&self) -> &str {
        &self.mint_url
    }

    /// Exports the persistable (ciphertext-only vault + public FROSTR data) snapshot.
    pub fn export_vault_snapshot_json(&self) -> Result<String, CivicFfiError> {
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| CivicFfiError::invalid_arg("citizen vault not provisioned yet"))?;
        let snap = RuntimeSnapshotV1 {
            version: RUNTIME_SNAPSHOT_VERSION,
            vault_snapshot_json: vault.export_encrypted_snapshot_json()?,
            frostr_public_pkg: self.frostr_public_pkg.clone(),
            frostr_cloud_share: self.frostr_cloud_share_cache.clone(),
        };
        serde_json::to_string(&snap).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))
    }

    /// Clears all sensitive in-memory session state across wallet, residency, civic logs,
    /// precedent archive, P2P media store, edge CVM server, governor, MLS rooms, and BLE sessions.
    fn clear_sensitive_session_state(&mut self) {
        self.wallet = None;
        self.enrolled_residency = None;
        self.enrolled_residency_v3 = None;
        self.dedup_engine = NineCellDedupEngine::new(DedupConfig::default());
        self.nullifier_registry = NullifierRegistry::new();
        self.ad_escrows.clear();
        self.ward_zap_goals.clear();
        self.authorized_department_keys.clear();
        self.issues.clear();
        self.cosign_ledgers.clear();
        self.precedent_archive = PrecedentArchive::new();
        self.relayed_over_lora_ids.clear();
        self.marmot_rooms.clear();
        self.marmot_key_packages.clear();
        self.pending_remote_signs.clear();
        self.ble_sessions.clear();
        self.sira_consent = NodeConsentConfig::default();
        self.fetch_guard = FetchGuard::new(DeviceProfile::Phone, self.sira_consent.clone());
        self.sira_replica_pool = SiraReplicaPool::new(Vec::<String>::new());
        self.vault2_mcp = starter_vault2_edge_mcp();
        self.blossom_store = BlossomChunkedSwarmStore::with_quota_mb(self.storage_quota_mb);

        let gh_prefix = if self.default_geohash_7.len() >= 5 {
            self.default_geohash_7[..5].to_string()
        } else {
            "tdr1v".to_string()
        };
        let mut budget = ResourceBudget::default_flagship();
        budget.storage_quota_mb = self.storage_quota_mb;
        let eph_pub_hex = hex::encode(self.ephemeral_coldstart_sk.verifying_key().to_bytes());
        let manifest = MobileNodeManifest {
            device_id: format!("node-{}-{gh_prefix}", self.ward_id),
            protocol_version: civic_types::CIVIC_PROTOCOL_VERSION.to_string(),
            roles: NodeRole::WARD_CACHE,
            budget,
            schedule: AvailabilityWindow::always_open(),
            geohash_shards: vec![gh_prefix],
            webrtc_signal_relays: vec![self.relay_url.clone()],
            cashu_mint_url: self.mint_url.clone(),
            nutzap_p2pk_pubkey: format!("02{eph_pub_hex}"),
            paused_by_governor: true,
            updated_at_utc: 1_766_041_200,
        };
        if let Ok(gov) = CitizenGovernor::new(manifest.clone()) {
            self.governor = gov;
        }
        if let Ok(cvm_gov) = CitizenGovernor::new(manifest) {
            self.cvm_server = ContextVmEdgeServer::new(eph_pub_hex, cvm_gov, self.legal_register.clone());
        }
    }

    /// Restores a previously exported snapshot into a **locked** vault; call
    /// `unlock_vault_with_pin` afterwards to open it.
    pub fn import_vault_snapshot_json(&mut self, snapshot_json: &str) -> Result<(), CivicFfiError> {
        if snapshot_json.len() > 2 * civic_storage_duress::prelude::MAX_VAULT_SNAPSHOT_BYTES {
            return Err(CivicFfiError::invalid_arg("runtime snapshot too large"));
        }
        let snap: RuntimeSnapshotV1 = serde_json::from_str(snapshot_json)
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad runtime snapshot: {e}")))?;
        if snap.version != RUNTIME_SNAPSHOT_VERSION {
            return Err(CivicFfiError::invalid_arg("unsupported runtime snapshot version"));
        }
        let vault = DualVaultStore::import_locked_snapshot_json(&snap.vault_snapshot_json)?;
        self.vault = Some(vault);
        self.frostr_public_pkg = snap.frostr_public_pkg;
        self.frostr_cloud_share_cache = snap.frostr_cloud_share;
        self.clear_sensitive_session_state();
        Ok(())
    }

    /// Returns the citizen's current active x-only `npub` hex (`FROSTR` group key if upgraded,
    /// otherwise the device's cold-start ephemeral key; `None` if in `DecoyReadOnly` mode).
    pub fn active_npub_hex(&self) -> Option<String> {
        if let Some(v) = &self.vault {
            if v.active_mode() == Some(VaultMode::DecoyReadOnly) {
                return None;
            }
        }
        if let Some(pkg) = &self.frostr_public_pkg {
            Some(hex::encode(pkg.group_xonly_pubkey))
        } else {
            let b: [u8; 32] = self.ephemeral_coldstart_sk.verifying_key().to_bytes().into();
            Some(hex::encode(b))
        }
    }

    /// Hot-updates the citizen's 3-slider `kind: 30166` `MobileNodeManifest` in the persistent
    /// `CitizenGovernor` and returns a signed `kind: 30166` Nostr event ready for broadcast.
    pub fn update_resource_manifest(
        &mut self,
        manifest: MobileNodeManifest,
        now_utc: i64,
    ) -> Result<Nip01SignedEvent, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let tags = manifest.to_nostr_tags();
        let content = manifest.to_event_content_json()?;
        self.governor.update_citizen_manifest(manifest)?;
        self.sign_event(
            now_utc,
            CivicEventKind::MobileNodeManifest.as_u16(),
            tags,
            content,
        )
    }

    /// Registers an official department `xonly_pubkey` authorized to execute Trap 1 untags,
    /// Trap 2 bottleneck tags, and Trap 4 resolution proof uploads.
    pub fn register_authorized_department_key(&mut self, entity_code: String, pubkey_hex: String) {
        self.authorized_department_keys
            .entry(entity_code)
            .or_default()
            .insert(pubkey_hex.to_ascii_lowercase());
    }

    /// Lists all active ward `kind: 30880` issues (blocked in `DecoyReadOnly` mode).
    pub fn list_ward_issues(&self) -> Result<Vec<GroundIssueRecord>, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        Ok(self.issues.values().cloned().collect())
    }

    /// Returns the benign municipal news feed displayed when unlocked with the Duress PIN.
    pub fn decoy_news_feed(&self) -> Vec<DecoyNewsItem> {
        self.vault
            .as_ref()
            .map(|v| v.decoy_feed().to_vec())
            .unwrap_or_default()
    }

    /// BJ Fogg `< 2s` Entry ("Dot Behavior"): 1-tap `NIP-88` (`kind: 1018`) poll vote.
    pub fn cast_instant_coldstart_poll_vote(
        &mut self,
        poll_event_id_hex: &str,
        option_code: &str,
        now_utc: i64,
    ) -> Result<Nip01SignedEvent, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let tags = vec![
            vec!["e".to_string(), poll_event_id_hex.to_string()],
            vec!["response".to_string(), option_code.to_string()],
            vec!["ward".to_string(), self.ward_id.clone()],
            vec!["g".to_string(), self.default_geohash_7.clone()],
        ];
        self.sign_event(
            now_utc,
            CivicEventKind::PollResponse.as_u16(),
            tags,
            String::new(),
        )
    }

    /// Upgrades the citizen from ephemeral cold-start to `2-of-3 + 3-of-5` `FROSTR` threshold
    /// identity, `DualVaultStore` duress protection, and non-custodial `NIP-60` Cashu wallet.
    pub fn provision_citizen_vault_and_frostr(
        &mut self,
        primary_pin: &str,
        duress_pin: &str,
        kdf_iterations: u32,
    ) -> Result<String, CivicFfiError> {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let deal = deal_hierarchical_frostr_keys(&mut rng)?;

        let mut marmot_mls_seed = [0_u8; 32];
        let mut cashu_wallet_seed = [0_u8; 32];
        let mut zk_residency_trapdoor = [0_u8; 32];
        rng.fill_bytes(&mut marmot_mls_seed);
        rng.fill_bytes(&mut cashu_wallet_seed);
        rng.fill_bytes(&mut zk_residency_trapdoor);

        let mut bundle = PrimarySecretsBundle {
            frostr_share_1: [0_u8; 32],
            marmot_mls_seed,
            cashu_wallet_seed,
            zk_residency_trapdoor,
        };
        deal.device_share.write_into_duress_bundle(&mut bundle)?;

        let decoy_news = vec![
            DecoyNewsItem {
                item_id: "decoy-01".to_string(),
                ward_id: self.ward_id.clone(),
                headline: "Monthly Horticulture & Composting Drive".to_string(),
                summary: "Free saplings distributed Saturday morning at Ward Park.".to_string(),
                published_at_utc: 1_766_030_400,
            },
            DecoyNewsItem {
                item_id: "decoy-02".to_string(),
                ward_id: self.ward_id.clone(),
                headline: "Library Reading Room Weekend Timings".to_string(),
                summary: "Public reading hall open 8 AM to 8 PM.".to_string(),
                published_at_utc: 1_766_034_000,
            },
        ];

        let wallet = Nip60WalletState::from_duress_bundle(
            &bundle,
            vec![self.mint_url.clone()],
        )?;

        // Sync governor's NIP-61 Nutzap P2PK receiving key with the citizen's newly derived wallet!
        let mut updated_manifest = self.governor.manifest().clone();
        updated_manifest.nutzap_p2pk_pubkey = wallet.nutzap_p2pk_pubkey_hex().to_string();
        self.governor.update_citizen_manifest(updated_manifest)?;

        let vault = DualVaultStore::create_with_iterations(
            primary_pin,
            duress_pin,
            kdf_iterations,
            bundle,
            decoy_news,
        )?;

        let npub_hex = hex::encode(deal.public_package.group_xonly_pubkey);
        self.vault = Some(vault);
        self.frostr_cloud_share_cache = Some(deal.cloud_share);
        self.frostr_public_pkg = Some(deal.public_package);
        self.wallet = Some(wallet);
        Ok(npub_hex)
    }

    /// Evaluates `pin` in constant time: Primary PIN unlocks citizen secrets; Duress PIN shreds
    /// keyslots, clears active issues/wallet/Marmot rooms from RAM, and boots `DECOY_READ_ONLY`.
    pub fn unlock_vault_with_pin(
        &mut self,
        pin: &str,
        storage_dir: Option<&Path>,
    ) -> Result<UnlockStatusDto, CivicFfiError> {
        let vault = self
            .vault
            .as_mut()
            .ok_or_else(|| CivicFfiError::invalid_arg("citizen vault not provisioned yet"))?;

        // Capture auth token only if session is already unlocked in Primary mode so a Duress
        // unlock can immediately signal the remote Guardian server to shred Share #2 as well.
        let prior_guardian_token = vault.guardian_auth_token().ok().flatten().map(str::to_string);

        let mode = vault.unlock_with_pin(pin, storage_dir)?;
        match mode {
            VaultMode::DecoyReadOnly => {
                let mut eph_bytes = [0u8; 32];
                getrandom::fill(&mut eph_bytes).map_err(|e| CivicFfiError::FrostrCrypto {
                    message: e.to_string(),
                })?;
                self.ephemeral_coldstart_sk =
                    SigningKey::from_slice(&eph_bytes).map_err(|e| CivicFfiError::FrostrCrypto {
                        message: e.to_string(),
                    })?;
                let primary_wiped = vault.is_primary_wiped();
                let decoy_headlines_count = vault.decoy_feed().len() as u32;
                let revoke_tok = vault.take_duress_revoke_token().or(prior_guardian_token);
                self.frostr_cloud_share_cache = None;
                self.frostr_public_pkg = None;
                self.clear_sensitive_session_state();
                Ok(UnlockStatusDto {
                    mode: "DECOY_READ_ONLY".to_string(),
                    primary_wiped,
                    decoy_headlines_count,
                    active_npub_xonly_hex: None,
                    guardian_auth_token_for_revoke: revoke_tok,
                })
            }
            VaultMode::PrimaryCitizen => {
                let secrets = vault.primary_secrets()?;
                self.wallet = Some(Nip60WalletState::from_duress_bundle(
                    secrets,
                    vec![self.mint_url.clone()],
                )?);
                let active_npub_xonly_hex = self
                    .frostr_public_pkg
                    .as_ref()
                    .map(|p| hex::encode(p.group_xonly_pubkey));
                Ok(UnlockStatusDto {
                    mode: "PRIMARY_CITIZEN".to_string(),
                    primary_wiped: vault.is_primary_wiped(),
                    decoy_headlines_count: 0,
                    active_npub_xonly_hex,
                    guardian_auth_token_for_revoke: None,
                })
            }
        }
    }

    /// Full Camera-to-Accountability intake: EXIF/GPS scrub (`<= 40 KB`), 64-bit `dHash`,
    /// 9-cell borderless duplicate check, Blossom `SHA-256` pin, and `FROSTR` `kind: 30880` sign.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_photo_civic_report(
        &mut self,
        statutory_rule_id: &str,
        title: String,
        summary: String,
        geohash_7: &str,
        raw_image_bytes: &[u8],
        rgb_width: usize,
        rgb_height: usize,
        rgb_preview_bytes: &[u8],
        now_utc: i64,
    ) -> Result<MediaIntakeOutcomeDto, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;

        let scrubbed = scrub_container_metadata(raw_image_bytes, DEFAULT_PROOF_BUDGET_BYTES)?;
        let dhash_u64 = compute_dhash_from_rgb(rgb_preview_bytes, rgb_width, rgb_height)?;
        let dhash_hex = dhash_to_hex16(dhash_u64);

        match self.dedup_engine.evaluate_new_report(
            geohash_7,
            None,
            statutory_rule_id,
            dhash_u64,
            now_utc,
        )? {
            DedupDecision::PromptOneTapCosign {
                matched_issue_id, ..
            } => Ok(MediaIntakeOutcomeDto {
                action: "PROMPT_ONE_TAP_COSIGN".to_string(),
                matched_existing_issue_id: Some(matched_issue_id),
                created_issue_id: None,
                blossom_sha256_hex: scrubbed.blossom_sha256_hex,
                dhash_hex,
                signed_nostr_event_json: None,
            }),
            DedupDecision::CreateCanonicalIssue => {
                let rule = self
                    .legal_register
                    .find_rule(statutory_rule_id)
                    .ok_or_else(|| {
                        CivicFfiError::invalid_arg(format!(
                            "unknown statutory_rule_id '{statutory_rule_id}'"
                        ))
                    })?
                    .clone();

                let blossom_hash = self.blossom_store.put_verified_blob(
                    Some(&scrubbed.blossom_sha256_hex),
                    scrubbed.scrubbed_bytes,
                    PinPriority::LocalWardCivic,
                    None,
                )?;

                let issue_id =
                    format!("issue-{}-{}-{}", self.ward_id, geohash_7, &blossom_hash[..10]);
                let zk_ref = self.derive_local_zk_proof_ref(&issue_id)?;
                let jurisdictions = rule
                    .responsible_entities
                    .iter()
                    .map(|code| DepartmentJurisdictionState {
                        entity_code: code.clone(),
                        active_liability: true,
                        untag_proof: None,
                    })
                    .collect();

                let record = GroundIssueRecord {
                    issue_id: issue_id.clone(),
                    ward_id: self.ward_id.clone(),
                    geohash_7: geohash_7.to_string(),
                    statutory_rule_id: statutory_rule_id.to_string(),
                    title,
                    summary,
                    stage: IssueStage::Reported,
                    created_at_utc: now_utc,
                    sla_locked_at_utc: None,
                    sla_deadline_utc: None,
                    official_silent_on_breach: false,
                    primary_media_sha256_hex: blossom_hash.clone(),
                    primary_media_dhash_hex: dhash_hex.clone(),
                    ots_event_id_hex: None,
                    reporter_zk_proof: zk_ref,
                    proximity_witnesses: Vec::new(),
                    jurisdictions,
                    current_bottleneck: None,
                    attached_precedent_ids: Vec::new(),
                    official_resolution_media_sha256_hex: None,
                    official_resolution_claim: None,
                    verification_votes: Vec::new(),
                    cosign_count: 1,
                    cosign_merkle_root_hex: "00".repeat(32),
                    zap_goal_event_id_hex: None,
                };

                let signed_ev = self.persist_and_sign_issue(record, dhash_u64, now_utc)?;
                let ev_json = serde_json::to_string(&signed_ev)
                    .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;

                Ok(MediaIntakeOutcomeDto {
                    action: "CREATED_CANONICAL_ISSUE".to_string(),
                    matched_existing_issue_id: None,
                    created_issue_id: Some(issue_id),
                    blossom_sha256_hex: blossom_hash,
                    dhash_hex,
                    signed_nostr_event_json: Some(ev_json),
                })
            }
        }
    }

    /// 22-Language Vernacular Voice-to-Ticket (`NIP-A0` `kind: 1222`, `<= 15s`) pipeline.
    pub fn submit_vernacular_voice_report(
        &mut self,
        bcp47_lang: &str,
        geohash_7: &str,
        duration_ms: u32,
        audio_mime_type: &str,
        audio_bytes: &[u8],
        now_utc: i64,
    ) -> Result<(GroundIssueRecord, Nip01SignedEvent), CivicFfiError> {
        self.submit_vernacular_voice_report_with_transcript(
            bcp47_lang,
            geohash_7,
            duration_ms,
            audio_mime_type,
            audio_bytes,
            None,
            now_utc,
        )
    }

    /// Same pipeline, accepting the device's own speech-to-text transcript for real binary
    /// recordings (Opus/WebM). The audio SHA-256 is always verified, fail-closed.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_vernacular_voice_report_with_transcript(
        &mut self,
        bcp47_lang: &str,
        geohash_7: &str,
        duration_ms: u32,
        audio_mime_type: &str,
        audio_bytes: &[u8],
        transcript_hint: Option<&str>,
        now_utc: i64,
    ) -> Result<(GroundIssueRecord, Nip01SignedEvent), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;

        let lang = IndicLanguage::from_bcp47(bcp47_lang).unwrap_or(IndicLanguage::EnglishCodeMix);
        let audio_sha = self.blossom_store.put_verified_blob(
            None,
            audio_bytes.to_vec(),
            PinPriority::LocalWardCivic,
            None,
        )?;

        let complaint = NipA0VoiceComplaint {
            voice_event_id_hex: audio_sha.clone(),
            ward_id: self.ward_id.clone(),
            geohash_7: geohash_7.to_string(),
            language_hint: lang,
            duration_ms,
            audio_mime_type: audio_mime_type.to_string(),
            audio_blossom_sha256_hex: audio_sha,
            waveform_bars: vec![25, 60, 85, 45, 20],
            companion_photo_sha256_hex: None,
            companion_photo_dhash_hex: None,
            recorded_at_utc: now_utc,
        };

        let zk_ref = self.derive_local_zk_proof_ref(&complaint.voice_event_id_hex)?;
        let asr = TranscriptHintAsrEngine { transcript_hint };
        let (_, issue) = draft_issue_from_voice_complaint(
            &complaint,
            audio_bytes,
            &asr,
            &self.legal_register,
            zk_ref,
        )?;

        let signed = self.persist_and_sign_issue(issue.clone(), 0, now_utc)?;
        Ok((issue, signed))
    }

    /// Attaches a BLE RSSI Proximity Proof-of-Presence (`PoP`) witness (`<= 200 m`);
    /// automatically locks the statutory Right-to-Service SLA on the 3rd witness.
    pub fn attach_ble_proximity_witness(
        &mut self,
        issue_id: &str,
        witness: ProximityWitnessSig,
        witness_geohash_7: &str,
        now_utc: i64,
    ) -> Result<IssueStage, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let issue = self
            .issues
            .get_mut(issue_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown issue '{issue_id}'")))?;
        let stage = verify_and_attach_proximity_witness(
            issue,
            witness,
            witness_geohash_7,
            &self.legal_register,
            now_utc,
        )?;
        Ok(stage)
    }

    /// Appends a verified 128-byte `CompactCosignWire` co-sign into the issue's Merkle root.
    pub fn ingest_compact_cosign_128b(
        &mut self,
        issue_id: &str,
        wire_128: &[u8],
    ) -> Result<(u32, String), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let pkt = CompactCosignWire::from_wire_bytes(wire_128)?;
        let issue = self
            .issues
            .get_mut(issue_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown issue '{issue_id}'")))?;
        let ledger = self
            .cosign_ledgers
            .entry(issue_id.to_string())
            .or_insert_with(|| CosignLedger::for_issue_id(issue_id));
        let root = ledger.ingest_cosign(issue, &pkt)?;

        let dhash_u64 = u64::from_str_radix(&issue.primary_media_dhash_hex, 16).unwrap_or(0);
        let _ = self.dedup_engine.upsert_ticket(CandidateTicketIndexEntry {
            issue_id: issue.issue_id.clone(),
            ward_id: issue.ward_id.clone(),
            geohash_7: issue.geohash_7.clone(),
            exact_coord: None,
            statutory_rule_id: issue.statutory_rule_id.clone(),
            stage: issue.stage,
            media_dhash: dhash_u64,
            created_at_utc: issue.created_at_utc,
            cosign_count: issue.cosign_count,
        });

        Ok((issue.cosign_count, hex::encode(root)))
    }

    /// Trap 1: Applies a signed statutory untag proof redirecting liability to another agency.
    pub fn apply_trap1_statute_untag(
        &mut self,
        issue_id: &str,
        entity_code: &str,
        proof: StatuteUntagProof,
    ) -> Result<(), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let issue = self
            .issues
            .get_mut(issue_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown issue '{issue_id}'")))?;
        apply_statute_untag(issue, entity_code, proof, &self.authorized_department_keys)?;
        Ok(())
    }

    /// Trap 2: Tags a concrete stalling bureaucratic desk without pausing the statutory SLA clock.
    pub fn apply_trap2_bottleneck_desk(
        &mut self,
        issue_id: &str,
        official_secret_hex: &str,
        entity_code: &str,
        desk_designation: String,
        file_reference_code: String,
        now_utc: i64,
    ) -> Result<IssueStage, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let sk_bytes = hex::decode(official_secret_hex)
            .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
        let official_sk = SigningKey::from_slice(sk_bytes.as_slice()).map_err(|e| {
            CivicFfiError::FrostrCrypto {
                message: e.to_string(),
            }
        })?;
        let issue = self
            .issues
            .get_mut(issue_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown issue '{issue_id}'")))?;
        tag_bottleneck_desk(
            issue,
            &official_sk,
            entity_code,
            desk_designation,
            file_reference_code,
            now_utc,
            &self.authorized_department_keys,
        )?;
        Ok(issue.stage)
    }

    /// Trap 3: Queries historical `RESOLVED` precedents to refute policy/budget excuses.
    pub fn apply_trap3_attach_precedents(
        &mut self,
        issue_id: &str,
        official_excuse_text: &str,
    ) -> Result<Vec<String>, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let issue = self
            .issues
            .get_mut(issue_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown issue '{issue_id}'")))?;
        Ok(attach_policy_precedents(
            issue,
            &self.precedent_archive,
            official_excuse_text,
        ))
    }

    /// Trap 4 (Step A): Official submits photographic repair claim (`PendingVerification`).
    pub fn submit_official_resolution(
        &mut self,
        issue_id: &str,
        official_secret_hex: &str,
        entity_code: &str,
        resolution_media_sha256_hex: String,
        signed_at_utc: i64,
    ) -> Result<IssueStage, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let sk_bytes = hex::decode(official_secret_hex)
            .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
        let official_sk = SigningKey::from_slice(sk_bytes.as_slice()).map_err(|e| {
            CivicFfiError::FrostrCrypto {
                message: e.to_string(),
            }
        })?;
        let issue = self
            .issues
            .get_mut(issue_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown issue '{issue_id}'")))?;
        let stage = submit_official_resolution_claim(
            issue,
            &official_sk,
            entity_code,
            resolution_media_sha256_hex,
            signed_at_utc,
            &self.authorized_department_keys,
        )?;
        Ok(stage)
    }

    /// Trap 4 (Step B): Neighbor casts `<= 500 m` confirmation or veto ballot.
    /// Automatically records newly `Resolved` issues into `self.precedent_archive`!
    pub fn cast_trap4_neighbor_vote(
        &mut self,
        issue_id: &str,
        vote: VerificationVote,
    ) -> Result<IssueStage, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let issue = self
            .issues
            .get_mut(issue_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown issue '{issue_id}'")))?;
        let stage = cast_neighbor_verification_vote(issue, vote)?;
        if stage == IssueStage::Resolved {
            self.precedent_archive.record_resolved_issue(issue.clone());
        }
        Ok(stage)
    }

    /// Trap 5: Verifies a `kind: 30882` `ENDORSE_CAUSE` opposition/press pledge against `issue_id`.
    pub fn verify_trap5_endorse_cause(
        &self,
        issue_id: &str,
        endorsement: &SignedEndorseCauseEvent,
    ) -> Result<(), CivicFfiError> {
        let issue = self
            .issues
            .get(issue_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown issue '{issue_id}'")))?;
        verify_signed_endorse_cause(endorsement, issue, None)?;
        Ok(())
    }

    /// Evaluates statutory SLAs at `now_utc` and compiles the Ward `CHI` Scorecard + `1 km^2` Cascades.
    pub fn evaluate_ward_scorecard_and_cascades(
        &mut self,
        population_factor: f64,
        now_utc: i64,
    ) -> Result<(ConstituencyScorecard, Vec<SystemicFailureAlert>), CivicFfiError> {
        for issue in self.issues.values_mut() {
            let _ = evaluate_sla_and_escalation(issue, &self.legal_register, now_utc)?;
        }
        let all_issues: Vec<GroundIssueRecord> = self.issues.values().cloned().collect();
        let scorecard = compile_constituency_scorecard(
            &self.ward_id,
            &all_issues,
            &self.legal_register,
            population_factor,
            now_utc,
        )?;
        let cascades = detect_spatial_escalation_cascades(&all_issues, &self.legal_register)?;
        Ok((scorecard, cascades))
    }

    /// Exports a Section 6(1) & Section 4(1)(d) RTI `%PDF-1.4` document + RSS 2.0 + ActivityPub dossier.
    pub fn export_rti_pdf_and_syndication(
        &self,
        issue_id: &str,
        ngo_proxy_name: &str,
        ngo_reg_ref: &str,
        filing_address: &str,
        nsite_gateway_base: &str,
        now_utc: i64,
    ) -> Result<RtiAndSyndicationExportDto, CivicFfiError> {
        let issue = self
            .issues
            .get(issue_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown issue '{issue_id}'")))?;

        let draft = draft_statutory_rti_application(
            issue,
            &self.legal_register,
            &RtiApplicantMode::LegalAidClinicProxy {
                ngo_name: ngo_proxy_name.to_string(),
                ngo_registration_ref: ngo_reg_ref.to_string(),
                filing_address: filing_address.to_string(),
            },
            now_utc,
        )?;
        let pdf_bytes = render_minimal_pdf_bytes(&draft);

        let brief =
            build_civic_failure_brief(issue, &self.legal_register, nsite_gateway_base, now_utc)?;
        let rss20_xml = render_rss20_feed(
            &format!("{} Statutory Accountability Wire", self.ward_id),
            nsite_gateway_base,
            std::slice::from_ref(&brief),
        );
        let ap_val = render_activitypub_create_article_json(
            &format!(
                "{}/actors/{}",
                nsite_gateway_base.trim_end_matches('/'),
                self.ward_id
            ),
            &brief,
        );

        Ok(RtiAndSyndicationExportDto {
            rti_reference_id: draft.rti_reference_id,
            pdf_base64: STANDARD.encode(pdf_bytes),
            rss20_xml,
            activitypub_json: serde_json::to_string(&ap_val)
                .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?,
        })
    }

    /// Registers a `kind: 30405` Local Merchant Ad Escrow + optional `NIP-75` Street-Repair Zap Goal.
    pub fn register_local_ad_escrow(
        &mut self,
        campaign: CivicAdCampaign,
        escrow_units: u64,
        merchant_refund_p2pk_hex: String,
        ward_treasury_p2pk_hex: String,
        ward_treasury_nostr_hex: String,
        optional_zap_goal: Option<WardZapGoalPool>,
    ) -> Result<(), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        if let Some(goal) = optional_zap_goal {
            self.ward_zap_goals
                .insert(goal.goal_event_id_hex.clone(), goal);
        }
        let cid = campaign.campaign_id.clone();
        let pool = AdEscrowPool::new(
            campaign,
            escrow_units,
            merchant_refund_p2pk_hex,
            ward_treasury_p2pk_hex,
            ward_treasury_nostr_hex,
        )?;
        self.ad_escrows.insert(cid, pool);
        Ok(())
    }

    /// Locally matches and settles a `kind: 30405` ad impression:
    /// - Issues 3-way `NIP-61` P2PK Nutzaps (`40%` reader, `40%` swarm phone, `20%` `NIP-75` street bounty),
    /// - Auto-redeems the reader's `40%` share into `self.wallet` (if provisioned),
    /// - Auto-credits any linked `NIP-75` `WardZapGoalPool`!
    pub fn match_and_settle_local_ad_view(
        &mut self,
        campaign_id: &str,
        reader_topics: &[String],
        reader_wot_score: u8,
        swarm_node_nostr_hex: &str,
        swarm_node_p2pk_hex: &str,
        now_utc: i64,
    ) -> Result<ImpressionNutzapBundle, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let reader_npub = self
            .active_npub_hex()
            .ok_or(CivicFfiError::VaultReadOnlyDecoy)?;
        let reader_p2pk = self
            .wallet_p2pk_hex()
            .ok_or_else(|| CivicFfiError::invalid_arg("provision NIP-60 wallet before ad claim"))?;

        let pool = self.ad_escrows.get_mut(campaign_id).ok_or_else(|| {
            CivicFfiError::invalid_arg(format!("unknown ad campaign '{campaign_id}'"))
        })?;

        let bundle = pool.issue_3way_impression_nutzaps(
            "00ad268c",
            &reader_npub,
            &reader_p2pk,
            &self.default_geohash_7,
            reader_topics,
            reader_wot_score,
            swarm_node_nostr_hex,
            swarm_node_p2pk_hex,
            now_utc,
        )?;

        if let Some(goal_id) = pool.campaign.ward_zap_goal_id_hex.clone() {
            if let Some(goal) = self.ward_zap_goals.get_mut(&goal_id) {
                let _ = goal.apply_bounty_nutzap(&bundle.ward_bounty_nutzap)?;
            }
        }
        if let Some(w) = self.wallet.as_mut() {
            let bucket_id = format!("ad-view-{campaign_id}-{now_utc}");
            let _ = w.redeem_incoming_nutzap(&bundle.viewer_nutzap, bucket_id, now_utc)?;
        }

        Ok(bundle)
    }

    /// Creates a forward-secret Marmot Protocol (`kinds: 443, 444, 445`) whistleblower room.
    pub fn create_whistleblower_room(
        &mut self,
        room_id: String,
        now_utc: i64,
    ) -> Result<String, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let seed = match &self.vault {
            Some(v) => v.primary_secrets()?.marmot_mls_seed,
            None => self.coldstart_domain_seed(b"CIVICv2-COLDSTART-MARMOT-SEED|"),
        };
        let (kp_pub, kp_priv) = MarmotKeyPackagePublic::derive_from_raw_seed(
            &seed,
            &self.ephemeral_coldstart_sk,
            self.marmot_rooms.len() as u32,
            now_utc,
            now_utc + 86_400 * 7,
        )?;
        let room = MarmotWhistleblowerRoom::create_room(
            &mut rng,
            room_id.clone(),
            self.ward_id.clone(),
            &kp_pub,
            &kp_priv,
            now_utc,
        )?;
        let blinded_h_tag = room.current_blinded_h_tag()?;
        self.marmot_rooms.insert(room_id, room);
        Ok(blinded_h_tag)
    }

    /// Encrypts a `kind: 445` forward-secret message inside a Marmot whistleblower room.
    pub fn encrypt_marmot_room_message(
        &mut self,
        room_id: &str,
        plaintext_utf8: &str,
    ) -> Result<MarmotGroupFrame, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let room = self
            .marmot_rooms
            .get_mut(room_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown Marmot room '{room_id}'")))?;
        Ok(room.encrypt_application_message(plaintext_utf8.as_bytes())?)
    }

    /// Decrypts a `kind: 445` message inside a Marmot whistleblower room.
    pub fn decrypt_marmot_room_message(
        &mut self,
        room_id: &str,
        frame: &MarmotGroupFrame,
    ) -> Result<(String, String), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let room = self
            .marmot_rooms
            .get_mut(room_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown Marmot room '{room_id}'")))?;
        let (sender_hex, pt) = room.decrypt_application_message(frame)?;
        let text =
            String::from_utf8(pt).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
        Ok((sender_hex, text))
    }

    /// Generates a shareable Marmot `kind: 443` public key package so another phone can invite this device.
    pub fn create_marmot_key_package(
        &mut self,
        now_utc: i64,
    ) -> Result<(String, String), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        if self.marmot_key_packages.len() >= MAX_LOCAL_KEY_PACKAGES {
            if let Some(first_key) = self.marmot_key_packages.keys().next().cloned() {
                self.marmot_key_packages.remove(&first_key);
            }
        }
        let seed = match &self.vault {
            Some(v) => v.primary_secrets()?.marmot_mls_seed,
            None => self.coldstart_domain_seed(b"CIVICv2-COLDSTART-MARMOT-SEED|"),
        };
        let slot = self.next_marmot_kp_slot;
        self.next_marmot_kp_slot = self.next_marmot_kp_slot.wrapping_add(1);
        let (kp_pub, kp_priv) = MarmotKeyPackagePublic::derive_from_raw_seed(
            &seed,
            &self.ephemeral_coldstart_sk,
            slot,
            now_utc,
            now_utc + 86_400 * 30,
        )?;
        let kp_id = kp_pub.key_package_id.clone();
        let pub_json = serde_json::to_string(&kp_pub)
            .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
        self.marmot_key_packages.insert(kp_id.clone(), kp_priv);
        Ok((kp_id, pub_json))
    }

    /// Invites a second phone into an existing Marmot MLS room using its public key package JSON.
    pub fn invite_marmot_member(
        &mut self,
        room_id: &str,
        key_package_public_json: &str,
        now_utc: i64,
    ) -> Result<(u64, String, MarmotGroupFrame, MarmotWelcomeEnvelope), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let key_package: MarmotKeyPackagePublic = serde_json::from_str(key_package_public_json)
            .map_err(|e| CivicFfiError::invalid_arg(format!("invalid invite code: {e}")))?;
        let room = self
            .marmot_rooms
            .get_mut(room_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown Marmot room '{room_id}'")))?;
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let (commit_frame, mut welcomes) = room.commit_operations(
            &mut rng,
            vec![MarmotCommitOperation::AddMember { key_package }],
            None,
            now_utc,
        )?;
        let welcome = welcomes
            .pop()
            .ok_or_else(|| CivicFfiError::invalid_arg("no welcome envelope produced"))?;
        let h_tag = room.current_blinded_h_tag()?;
        Ok((room.epoch(), h_tag, commit_frame, welcome))
    }

    /// Joins an encrypted Marmot MLS room from a `kind: 444` Welcome envelope matching a local key package.
    pub fn join_marmot_room_from_welcome(
        &mut self,
        welcome: &MarmotWelcomeEnvelope,
    ) -> Result<(String, u64, String, usize), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let kp_priv = self
            .marmot_key_packages
            .get(&welcome.target_key_package_id)
            .ok_or_else(|| CivicFfiError::invalid_arg("welcome does not match this device's invite code"))?;
        let room = MarmotWhistleblowerRoom::join_from_welcome(welcome, kp_priv)?;
        let room_id = room.room_id().to_string();
        let epoch = room.epoch();
        let h_tag = room.current_blinded_h_tag()?;
        let members = room.active_member_count();
        self.marmot_rooms.insert(room_id.clone(), room);
        Ok((room_id, epoch, h_tag, members))
    }

    /// Applies an incoming `kind: 445` epoch Commit frame to stay synchronized with roster changes.
    pub fn apply_marmot_commit(
        &mut self,
        room_id: &str,
        commit_frame: &MarmotGroupFrame,
        now_utc: i64,
    ) -> Result<(u64, String), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let room = self
            .marmot_rooms
            .get_mut(room_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown Marmot room '{room_id}'")))?;
        let epoch = room.apply_incoming_commit(commit_frame, now_utc)?;
        let h_tag = room.current_blinded_h_tag()?;
        Ok((epoch, h_tag))
    }

    /// Lists active Marmot rooms on this device (room ID, epoch, blinded routing tag, member count).
    pub fn list_marmot_rooms(&self) -> Result<Vec<(String, u64, String, usize)>, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let mut out = Vec::with_capacity(self.marmot_rooms.len());
        for (id, room) in &self.marmot_rooms {
            out.push((
                id.clone(),
                room.epoch(),
                room.current_blinded_h_tag()?,
                room.active_member_count(),
            ));
        }
        Ok(out)
    }

    /// Rotates this device's own MLS leaf key inside an active Marmot room (`kind: 445` Commit),
    /// advancing the epoch for forward secrecy & post-compromise healing.
    pub fn rotate_marmot_epoch(
        &mut self,
        room_id: &str,
        now_utc: i64,
    ) -> Result<(u64, String, MarmotGroupFrame), CivicFfiError> {
        use k256::elliptic_curve::sec1::ToSec1Point;
        self.ensure_not_in_decoy_mode()?;
        let room = self
            .marmot_rooms
            .get_mut(room_id)
            .ok_or_else(|| CivicFfiError::invalid_arg(format!("unknown Marmot room '{room_id}'")))?;
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let mut new_leaf_sk = [0_u8; 32];
        getrandom::fill(&mut new_leaf_sk)
            .map_err(|e| CivicFfiError::invalid_arg(format!("CSPRNG failed: {e}")))?;
        let sk_obj = k256::SecretKey::from_bytes((&new_leaf_sk).into())
            .map_err(|_| CivicFfiError::invalid_arg("invalid generated leaf key"))?;
        let new_pk_hex = hex::encode(sk_obj.public_key().to_sec1_point(true).as_bytes());
        let leaf_index = room.local_leaf_index();
        let (commit_frame, _) = room.commit_operations(
            &mut rng,
            vec![MarmotCommitOperation::UpdateSelfLeafKey {
                leaf_index,
                new_leaf_pubkey_sec1_hex: new_pk_hex,
            }],
            Some(new_leaf_sk),
            now_utc,
        )?;
        zeroize::Zeroize::zeroize(&mut new_leaf_sk);
        let h_tag = room.current_blinded_h_tag()?;
        Ok((room.epoch(), h_tag, commit_frame))
    }

    /// Creates a deterministic 2-member forward-secret Marmot MLS room for 1:1 DMs (`dm-<a16>-<b16>`)
    /// and invites the peer using their `kind: 443` public key package JSON.
    pub fn create_marmot_dm_room(
        &mut self,
        peer_pubkey_hex: &str,
        peer_key_package_public_json: &str,
        now_utc: i64,
    ) -> Result<(String, u64, String, MarmotGroupFrame, MarmotWelcomeEnvelope), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let peer_pk = peer_pubkey_hex.trim().to_ascii_lowercase();
        if peer_pk.len() != 64 || !peer_pk.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(CivicFfiError::invalid_arg("peer pubkey must be 64 lowercase hex chars"));
        }
        let my_sk = self.active_marmot_sk()?;
        let sk_obj = k256::schnorr::SigningKey::from_bytes((&*my_sk).into())
            .map_err(|_| CivicFfiError::invalid_arg("invalid local identity key"))?;
        let my_pk = hex::encode(sk_obj.verifying_key().to_bytes());
        let (first, second) = if my_pk <= peer_pk {
            (&my_pk[..16], &peer_pk[..16])
        } else {
            (&peer_pk[..16], &my_pk[..16])
        };
        let room_id = format!("dm-{first}-{second}");
        if !self.marmot_rooms.contains_key(&room_id) {
            self.create_whistleblower_room(room_id.clone(), now_utc)?;
        }
        let (epoch, h_tag, commit_frame, welcome) =
            self.invite_marmot_member(&room_id, peer_key_package_public_json, now_utc)?;
        Ok((room_id, epoch, h_tag, commit_frame, welcome))
    }

    /// Encrypts a user's follow list into an opaque NIP-51 `kind: 30000` payload using NIP-44 v2
    /// encrypted to self (zero plaintext `"p"` tags leaked to relays).
    pub fn encrypt_private_follows(&self, pubkeys: Vec<String>) -> Result<(String, usize), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        if pubkeys.len() > 2_000 {
            return Err(CivicFfiError::invalid_arg("follow list exceeds 2,000 entries"));
        }
        let mut clean: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for pk in pubkeys {
            let low = pk.trim().to_ascii_lowercase();
            if low.len() != 64 || !low.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(CivicFfiError::invalid_arg("follow pubkey must be 64 lowercase hex chars"));
            }
            clean.insert(low);
        }
        let tags: Vec<Vec<&str>> = clean.iter().map(|pk| vec!["p", pk.as_str()]).collect();
        let count = tags.len();
        let plaintext = serde_json::to_string(&tags)
            .map_err(|e| CivicFfiError::invalid_arg(format!("serialize follows: {e}")))?;
        let my_sk = self.active_marmot_sk()?;
        let sk_obj = k256::schnorr::SigningKey::from_bytes((&*my_sk).into())
            .map_err(|_| CivicFfiError::invalid_arg("invalid local identity key"))?;
        let my_pk: [u8; 32] = sk_obj.verifying_key().to_bytes().into();
        let ct = nip44_encrypt(&my_sk, &my_pk, &plaintext).map_err(CivicFfiError::invalid_arg)?;
        Ok((ct, count))
    }

    /// Decrypts a self-encrypted NIP-51 `kind: 30000` private follow list payload.
    pub fn decrypt_private_follows(&self, ciphertext: &str) -> Result<Vec<String>, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let my_sk = self.active_marmot_sk()?;
        let sk_obj = k256::schnorr::SigningKey::from_bytes((&*my_sk).into())
            .map_err(|_| CivicFfiError::invalid_arg("invalid local identity key"))?;
        let my_pk: [u8; 32] = sk_obj.verifying_key().to_bytes().into();
        let plaintext = nip44_decrypt(&my_sk, &my_pk, ciphertext).map_err(CivicFfiError::invalid_arg)?;
        let tags: Vec<Vec<String>> = serde_json::from_str(&plaintext)
            .map_err(|e| CivicFfiError::invalid_arg(format!("invalid follow list JSON: {e}")))?;
        let mut out: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for t in tags.into_iter().take(2_000) {
            if t.len() >= 2 && t[0] == "p" {
                let low = t[1].trim().to_ascii_lowercase();
                if low.len() == 64 && low.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    out.insert(low);
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    /// Provisions a 2-of-3 FROSTR identity where Share #2 is returned **once** for enrollment on a
    /// separate Guardian Co-Signer server and **never** cached in RAM or exported in snapshots.
    /// Upgrades the citizen's vault with remote Guardian Share #2 and returns a real
    /// BIP-340 proof-of-possession signature over the enrollment challenge (`npub_hex || auth_token_sha256`).
    pub fn provision_vault_remote_guardian(
        &mut self,
        primary_pin: &str,
        duress_pin: &str,
        kdf_iterations: u32,
    ) -> Result<(String, KeySharePackage, String, String), CivicFfiError> {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let deal = deal_hierarchical_frostr_keys(&mut rng)?;

        let mut marmot_mls_seed = [0_u8; 32];
        let mut cashu_wallet_seed = [0_u8; 32];
        let mut zk_residency_trapdoor = [0_u8; 32];
        let mut auth_tok_bytes = [0_u8; 32];
        rng.fill_bytes(&mut marmot_mls_seed);
        rng.fill_bytes(&mut cashu_wallet_seed);
        rng.fill_bytes(&mut zk_residency_trapdoor);
        rng.fill_bytes(&mut auth_tok_bytes);
        let auth_token = hex::encode(auth_tok_bytes);
        auth_tok_bytes.zeroize();
        let auth_token_sha256 = hex::encode(Sha256::digest(auth_token.as_bytes()));

        let mut bundle = PrimarySecretsBundle {
            frostr_share_1: [0_u8; 32],
            marmot_mls_seed,
            cashu_wallet_seed,
            zk_residency_trapdoor,
        };
        marmot_mls_seed.zeroize();
        cashu_wallet_seed.zeroize();
        zk_residency_trapdoor.zeroize();
        deal.device_share.write_into_duress_bundle(&mut bundle)?;

        let decoy_news = vec![
            DecoyNewsItem {
                item_id: "decoy-01".to_string(),
                ward_id: self.ward_id.clone(),
                headline: "Monthly Horticulture & Composting Drive".to_string(),
                summary: "Free saplings distributed Saturday morning at Ward Park.".to_string(),
                published_at_utc: 1_766_030_400,
            },
            DecoyNewsItem {
                item_id: "decoy-02".to_string(),
                ward_id: self.ward_id.clone(),
                headline: "Library Reading Room Weekend Timings".to_string(),
                summary: "Public reading hall open 8 AM to 8 PM.".to_string(),
                published_at_utc: 1_766_034_000,
            },
        ];

        let wallet = Nip60WalletState::from_duress_bundle(&bundle, vec![self.mint_url.clone()])?;
        let mut updated_manifest = self.governor.manifest().clone();
        updated_manifest.nutzap_p2pk_pubkey = wallet.nutzap_p2pk_pubkey_hex().to_string();
        self.governor.update_citizen_manifest(updated_manifest)?;

        let mut vault = DualVaultStore::create_with_iterations(
            primary_pin,
            duress_pin,
            kdf_iterations,
            bundle,
            decoy_news,
        )?;
        vault.set_guardian_auth_token(Some(auth_token))?;

        let npub_hex = hex::encode(deal.public_package.group_xonly_pubkey);
        let enroll_msg: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"SION-GUARDIAN-ENROLL-V1|");
            h.update(npub_hex.as_bytes());
            h.update(b"|");
            h.update(auth_token_sha256.as_bytes());
            h.finalize().into()
        };
        let (n1, c1) = frost_round1_commit(&mut rng, &deal.device_share)?;
        let (n2, c2) = frost_round1_commit(&mut rng, &deal.cloud_share)?;
        let mut comms = BTreeMap::new();
        comms.insert(c1.participant, c1);
        comms.insert(c2.participant, c2);
        let pkg = SigningPackage {
            group_xonly_pubkey: deal.public_package.group_xonly_pubkey,
            message: enroll_msg.to_vec(),
            commitments: comms,
        };
        let p1 = frost_round2_sign(&deal.device_share, n1, &pkg)?;
        let p2 = frost_round2_sign(&deal.cloud_share, n2, &pkg)?;
        let enroll_sig = aggregate_bip340_signature(&pkg, &deal.public_package, &[p1, p2])?;
        let enroll_sig_hex = hex::encode(enroll_sig);

        self.vault = Some(vault);
        self.frostr_cloud_share_cache = None; // Share #2 NEVER stays on this device!
        self.frostr_public_pkg = Some(deal.public_package);
        self.wallet = Some(wallet);
        Ok((npub_hex, deal.cloud_share, auth_token_sha256, enroll_sig_hex))
    }

    /// Splits an **existing** secret key (or freshly generated 12-word BIP-39 Backup Word Card)
    /// into a remote-Guardian FROSTR vault while **preserving the exact same `npub`**.
    /// `duress_pin` is optional: when omitted, a 32-byte CSPRNG sentinel protects the unused slot
    /// so single-PIN / Fingerprint-first users aren't forced into a 2-PIN wall during onboarding.
    pub fn provision_vault_from_secret(
        &mut self,
        existing_secret_hex: Option<&str>,
        primary_pin: &str,
        duress_pin: Option<&str>,
        kdf_iterations: u32,
    ) -> Result<(String, KeySharePackage, String, String, Option<String>), CivicFfiError> {
        use civic_crypto_frostr::prelude::{
            deal_hierarchical_frostr_keys_from_secret, derive_nostr_secret_from_words_12,
            generate_recovery_words_12,
        };
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let (mut secret_32, recovery_words_opt) = match existing_secret_hex {
            Some(s) if !s.trim().is_empty() => {
                let mut raw = hex::decode(s.trim())
                    .map_err(|_| CivicFfiError::invalid_arg("invalid secret key hex"))?;
                if raw.len() != 32 {
                    raw.zeroize();
                    return Err(CivicFfiError::invalid_arg("secret key must be 32 bytes"));
                }
                let mut arr = [0_u8; 32];
                arr.copy_from_slice(&raw);
                raw.zeroize();
                (arr, None)
            }
            _ => {
                let words = generate_recovery_words_12(&mut rng);
                let arr = derive_nostr_secret_from_words_12(&words)?;
                (arr, Some(words))
            }
        };
        let deal = deal_hierarchical_frostr_keys_from_secret(&secret_32, &mut rng)?;
        secret_32.zeroize();

        let mut sentinel_bytes = [0_u8; 32];
        let mut effective_duress: String = match duress_pin {
            Some(p) if !p.trim().is_empty() => p.trim().to_string(),
            _ => {
                rng.fill_bytes(&mut sentinel_bytes);
                format!("__UNUSED_DURESS_{}", hex::encode(sentinel_bytes))
            }
        };
        sentinel_bytes.zeroize();

        let mut marmot_mls_seed = [0_u8; 32];
        let mut cashu_wallet_seed = [0_u8; 32];
        let mut zk_residency_trapdoor = [0_u8; 32];
        let mut auth_tok_bytes = [0_u8; 32];
        rng.fill_bytes(&mut marmot_mls_seed);
        rng.fill_bytes(&mut cashu_wallet_seed);
        rng.fill_bytes(&mut zk_residency_trapdoor);
        rng.fill_bytes(&mut auth_tok_bytes);
        let auth_token = hex::encode(auth_tok_bytes);
        auth_tok_bytes.zeroize();
        let auth_token_sha256 = hex::encode(Sha256::digest(auth_token.as_bytes()));

        let mut bundle = PrimarySecretsBundle {
            frostr_share_1: [0_u8; 32],
            marmot_mls_seed,
            cashu_wallet_seed,
            zk_residency_trapdoor,
        };
        marmot_mls_seed.zeroize();
        cashu_wallet_seed.zeroize();
        zk_residency_trapdoor.zeroize();
        deal.device_share.write_into_duress_bundle(&mut bundle)?;

        let decoy_news = vec![
            DecoyNewsItem {
                item_id: "decoy-01".to_string(),
                ward_id: self.ward_id.clone(),
                headline: "Monthly Horticulture & Composting Drive".to_string(),
                summary: "Free saplings distributed Saturday morning at Ward Park.".to_string(),
                published_at_utc: 1_766_030_400,
            },
            DecoyNewsItem {
                item_id: "decoy-02".to_string(),
                ward_id: self.ward_id.clone(),
                headline: "Library Reading Room Weekend Timings".to_string(),
                summary: "Public reading hall open 8 AM to 8 PM.".to_string(),
                published_at_utc: 1_766_034_000,
            },
        ];

        let wallet = Nip60WalletState::from_duress_bundle(&bundle, vec![self.mint_url.clone()])?;
        let mut updated_manifest = self.governor.manifest().clone();
        updated_manifest.nutzap_p2pk_pubkey = wallet.nutzap_p2pk_pubkey_hex().to_string();
        self.governor.update_citizen_manifest(updated_manifest)?;

        let mut vault = DualVaultStore::create_with_iterations(
            primary_pin,
            &effective_duress,
            kdf_iterations,
            bundle,
            decoy_news,
        )?;
        effective_duress.zeroize();
        vault.set_guardian_auth_token(Some(auth_token))?;

        let npub_hex = hex::encode(deal.public_package.group_xonly_pubkey);
        let enroll_msg: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"SION-GUARDIAN-ENROLL-V1|");
            h.update(npub_hex.as_bytes());
            h.update(b"|");
            h.update(auth_token_sha256.as_bytes());
            h.finalize().into()
        };
        let (n1, c1) = frost_round1_commit(&mut rng, &deal.device_share)?;
        let (n2, c2) = frost_round1_commit(&mut rng, &deal.cloud_share)?;
        let mut comms = BTreeMap::new();
        comms.insert(c1.participant, c1);
        comms.insert(c2.participant, c2);
        let pkg = SigningPackage {
            group_xonly_pubkey: deal.public_package.group_xonly_pubkey,
            message: enroll_msg.to_vec(),
            commitments: comms,
        };
        let p1 = frost_round2_sign(&deal.device_share, n1, &pkg)?;
        let p2 = frost_round2_sign(&deal.cloud_share, n2, &pkg)?;
        let enroll_sig = aggregate_bip340_signature(&pkg, &deal.public_package, &[p1, p2])?;
        let enroll_sig_hex = hex::encode(enroll_sig);

        self.vault = Some(vault);
        self.frostr_cloud_share_cache = None;
        self.frostr_public_pkg = Some(deal.public_package);
        self.wallet = Some(wallet);
        Ok((
            npub_hex,
            deal.cloud_share,
            auth_token_sha256,
            enroll_sig_hex,
            recovery_words_opt,
        ))
    }

    /// Generates a fresh 12-word BIP-39 Backup Word Card and derives its Nostr secret/npub.
    pub fn generate_recovery_words_and_secret(&self) -> Result<(String, String, String), CivicFfiError> {
        use civic_crypto_frostr::prelude::{
            derive_nostr_secret_from_words_12, generate_recovery_words_12,
        };
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let words = generate_recovery_words_12(&mut rng);
        let mut sk = derive_nostr_secret_from_words_12(&words)?;
        let npub_hex = crate::nostr_event::xonly_pubkey_hex_from_secret(&sk)?;
        let sk_hex = hex::encode(sk);
        sk.zeroize();
        Ok((words, sk_hex, npub_hex))
    }

    /// Validates a 12-word BIP-39 Backup Word Card and derives its Nostr secret/npub.
    pub fn restore_secret_from_words(&self, words: &str) -> Result<(String, String), CivicFfiError> {
        use civic_crypto_frostr::prelude::derive_nostr_secret_from_words_12;
        let mut sk = derive_nostr_secret_from_words_12(words)?;
        let npub_hex = crate::nostr_event::xonly_pubkey_hex_from_secret(&sk)?;
        let sk_hex = hex::encode(sk);
        sk.zeroize();
        Ok((sk_hex, npub_hex))
    }

    /// Produces a client-side `zkLogin` statement proof envelope matching `circuits/zk_login_oidc`.
    /// Notice: raw OIDC `sub` and email NEVER leave the device!
    pub fn build_zklogin_proof_json(
        &self,
        issuer: &str,
        audience: &str,
        subject_sub: &str,
        user_privacy_salt_hex: &str,
        kid: &str,
        jwk_modulus_sha256_hex: &str,
        ephemeral_session_pubkey_hex: &str,
        max_epoch_utc: i64,
    ) -> Result<String, CivicFfiError> {
        use civic_crypto_frostr::prelude::{produce_deterministic_zklogin_proof, ZkLoginWitness};
        let salt_vec = hex::decode(user_privacy_salt_hex.trim())
            .map_err(|_| CivicFfiError::invalid_arg("invalid privacy salt hex"))?;
        let jwk_vec = hex::decode(jwk_modulus_sha256_hex.trim())
            .map_err(|_| CivicFfiError::invalid_arg("invalid jwk modulus digest hex"))?;
        let eph_vec = hex::decode(ephemeral_session_pubkey_hex.trim())
            .map_err(|_| CivicFfiError::invalid_arg("invalid ephemeral session pubkey hex"))?;
        if salt_vec.len() != 32 || jwk_vec.len() != 32 || eph_vec.len() != 32 {
            return Err(CivicFfiError::invalid_arg("salt, jwk digest, and ephemeral pubkey must be 32 bytes"));
        }
        let mut user_privacy_salt = [0_u8; 32];
        let mut jwk_modulus_sha256 = [0_u8; 32];
        let mut ephemeral_session_pubkey = [0_u8; 32];
        user_privacy_salt.copy_from_slice(&salt_vec);
        jwk_modulus_sha256.copy_from_slice(&jwk_vec);
        ephemeral_session_pubkey.copy_from_slice(&eph_vec);

        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let mut jwt_nonce_randomness = [0_u8; 16];
        rng.fill_bytes(&mut jwt_nonce_randomness);
        let witness = ZkLoginWitness {
            issuer: issuer.trim().to_string(),
            audience: audience.trim().to_string(),
            subject_sub: subject_sub.trim().to_string(),
            user_privacy_salt,
            jwt_nonce_randomness,
            jwk_modulus_sha256,
            kid: kid.trim().to_string(),
        };
        let proof = produce_deterministic_zklogin_proof(
            &witness,
            ephemeral_session_pubkey,
            max_epoch_utc,
        )?;
        serde_json::to_string(&proof).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))
    }

    /// Reads `(npub_xonly_hex, guardian_auth_token)` strictly while unlocked in `PrimaryCitizen` mode.
    pub fn get_guardian_auth_token(&self) -> Result<(String, String), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| CivicFfiError::invalid_arg("citizen vault not provisioned"))?;
        let pub_pkg = self
            .frostr_public_pkg
            .as_ref()
            .ok_or_else(|| CivicFfiError::invalid_arg("FROSTR identity missing"))?;
        let token = vault
            .guardian_auth_token()?
            .ok_or_else(|| CivicFfiError::invalid_arg("no remote guardian enrolled"))?;
        Ok((hex::encode(pub_pkg.group_xonly_pubkey), token.to_string()))
    }

    /// Begins a 2-of-2 split FROSTR signing round using Share #1 (in vault) + Guardian's Round-1 commitment.
    /// Nonce pair is consumed immediately when producing `p_dev`, so it can never be reused.
    pub fn frostr_remote_sign_begin(
        &mut self,
        created_at: i64,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
        guardian_commitment: NonceCommitment,
    ) -> Result<(String, SigningPackage), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        if self.pending_remote_signs.len() >= MAX_PENDING_REMOTE_SIGNS {
            if let Some(first) = self.pending_remote_signs.keys().next().cloned() {
                self.pending_remote_signs.remove(&first);
            }
        }
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| CivicFfiError::invalid_arg("citizen vault not provisioned"))?;
        let pub_pkg = self
            .frostr_public_pkg
            .as_ref()
            .ok_or_else(|| CivicFfiError::invalid_arg("FROSTR identity missing"))?;
        let secrets = vault.primary_secrets()?;
        let dev_share = KeySharePackage::from_duress_bundle(secrets, pub_pkg.group_xonly_pubkey);

        let pubkey = hex::encode(pub_pkg.group_xonly_pubkey);
        let id_bytes = compute_nip01_event_id(&pubkey, created_at, kind, &tags, &content)?;
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let (n_dev, c_dev) = frost_round1_commit(&mut rng, &dev_share)?;

        let mut commitments = BTreeMap::new();
        commitments.insert(c_dev.participant, c_dev);
        commitments.insert(guardian_commitment.participant, guardian_commitment);
        let pkg = SigningPackage {
            group_xonly_pubkey: pub_pkg.group_xonly_pubkey,
            message: id_bytes.to_vec(),
            commitments,
        };
        let p_dev = frost_round2_sign(&dev_share, n_dev, &pkg)?;

        let mut sid = [0_u8; 16];
        getrandom::fill(&mut sid).map_err(|e| CivicFfiError::FrostrCrypto {
            message: e.to_string(),
        })?;
        let local_session_id = hex::encode(sid);
        self.pending_remote_signs.insert(
            local_session_id.clone(),
            PendingRemoteSignSession {
                pubkey,
                created_at,
                kind,
                tags,
                content,
                id_bytes,
                pkg: pkg.clone(),
                p_dev,
            },
        );
        Ok((local_session_id, pkg))
    }

    /// Completes a 2-of-2 split FROSTR signing round by combining Share #1 + Guardian's Round-2 partial sig.
    pub fn frostr_remote_sign_finish(
        &mut self,
        local_session_id: &str,
        guardian_partial_sig: PartialSignatureShare,
    ) -> Result<Nip01SignedEvent, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let sess = self
            .pending_remote_signs
            .remove(local_session_id)
            .ok_or_else(|| CivicFfiError::invalid_arg("unknown local signing session"))?;
        let pub_pkg = self
            .frostr_public_pkg
            .as_ref()
            .ok_or_else(|| CivicFfiError::invalid_arg("FROSTR identity missing"))?;
        let sig_64 =
            aggregate_bip340_signature(&sess.pkg, pub_pkg, &[sess.p_dev, guardian_partial_sig])?;
        let ev = Nip01SignedEvent {
            id: hex::encode(sess.id_bytes),
            pubkey: sess.pubkey,
            created_at: sess.created_at,
            kind: sess.kind,
            tags: sess.tags,
            content: sess.content,
            sig: hex::encode(sig_64),
        };
        verify_nip01_event(&ev)?;
        Ok(ev)
    }

    /// Exports the local duplicate-photo index so it survives browser reloads.
    pub fn export_dedup_index_json(&self) -> Result<String, CivicFfiError> {
        Ok(self.dedup_engine.export_index_json()?)
    }

    /// Restores a previously exported duplicate-photo index into this runtime.
    pub fn import_dedup_index_json(&mut self, json: &str) -> Result<usize, CivicFfiError> {
        Ok(self.dedup_engine.import_index_json(json)?)
    }

    /// Executes an incoming ContextVM `CEP-8` paid MCP JSON-RPC request on this smartphone's edge worker.
    pub fn handle_contextvm_mcp(
        &mut self,
        req: &McpJsonRpcRequest,
        telemetry: &DeviceTelemetrySnapshot,
    ) -> Result<McpJsonRpcResponse, CivicFfiError> {
        Ok(self.cvm_server.handle_mcp_request(req, telemetry)?)
    }

    /// Audits a Stage 1 cache endpoint via `NIP-77` Negentropy set reconciliation against local
    /// accountability records and quarantines the endpoint for 24h if censorship is confirmed!
    pub fn audit_and_quarantine_censoring_cache(
        &mut self,
        suspect_endpoint_id: &str,
        suspect_known_event_ids: &[[u8; 32]],
        now_utc: i64,
    ) -> Result<CensorshipAuditReport, CivicFfiError> {
        let mut local_witness = NegentropyStorageVector::new();
        let mut suspect_vec = NegentropyStorageVector::new();

        for id in suspect_known_event_ids {
            suspect_vec.insert(NegentropyRecord {
                timestamp_utc: now_utc.max(1) as u64,
                event_id: *id,
                is_critical_accountability_event: false,
            });
        }
        for issue in self.issues.values() {
            let id_32: [u8; 32] = Sha256::digest(issue.issue_id.as_bytes()).into();
            local_witness.insert(NegentropyRecord {
                timestamp_utc: issue.created_at_utc.max(1) as u64,
                event_id: id_32,
                is_critical_accountability_event: true,
            });
        }

        local_witness.seal();
        suspect_vec.seal();

        let report = audit_cache_for_censorship(
            suspect_endpoint_id,
            &suspect_vec,
            &local_witness,
            1,
        );
        let _ = self.router.apply_censorship_audit(&report, now_utc)?;
        Ok(report)
    }

    /// Redeems an incoming `NIP-61` (`kind: 9321`) Cashu Nutzap into the citizen's `NIP-60` wallet.
    pub fn redeem_nutzap(
        &mut self,
        nutzap: &Nip61NutzapEvent,
        token_bucket_id: String,
        now_utc: i64,
    ) -> Result<WalletAndYieldSummaryDto, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let wallet = self.wallet.as_mut().ok_or_else(|| {
            CivicFfiError::invalid_arg("NIP-60 wallet requires provisioned vault")
        })?;
        let _ = wallet.redeem_incoming_nutzap(nutzap, token_bucket_id, now_utc)?;
        Ok(self.wallet_summary())
    }

    pub fn wallet_summary(&self) -> WalletAndYieldSummaryDto {
        let (p2pk, bal) = match &self.wallet {
            Some(w) => (
                w.nutzap_p2pk_pubkey_hex().to_string(),
                w.balance(&self.mint_url, CurrencyUnit::Sat),
            ),
            None => (self.governor.manifest().nutzap_p2pk_pubkey.clone(), 0),
        };
        let bounty_sum: u64 = self.ward_zap_goals.values().map(|g| g.funded_amount).sum();
        WalletAndYieldSummaryDto {
            nutzap_p2pk_pubkey_hex: p2pk,
            wallet_balance_sats: bal,
            cvm_earned_units: self.cvm_server.settlement_ledger().total_earned_units(),
            active_ward_bounty_funded_sats: bounty_sum,
        }
    }

    /// Executes a stateful hardware telemetry + 4-stage transport tick:
    /// 1. Evaluates the persistent `self.governor` (preserving `1.5 C` thermal hysteresis & daily 5G caps).
    /// 2. Signs an updated `kind: 30166` `MobileNodeManifest` beacon whenever `manifest_beacon_dirty` flips.
    /// 3. Prunes stale `CEP-41` WebRTC streams.
    /// 4. Selects optimal Stage 1..4 route via `FailoverRouter`.
    /// 5. During `OfflineRadioOnly` blackouts, deduplicates and queues un-relayed civic tickets
    ///    into the WPC `IN865` (`865-868 MHz`, `<= 2.5%` node duty-cycle) LoRa `VMN` scheduler!
    pub fn tick_hardware_and_router(
        &mut self,
        telemetry: &DeviceTelemetrySnapshot,
    ) -> Result<SwarmTickOutcomeDto, CivicFfiError> {
        let pruned = self
            .cvm_server
            .streams_mut()
            .prune_stale_streams(telemetry.sampled_at_utc);

        let decision = self.governor.evaluate_telemetry(telemetry);
        let signed_manifest_event_json = if decision.manifest_beacon_dirty {
            let m = self.governor.manifest().clone();
            let ev = self.sign_event(
                telemetry.sampled_at_utc,
                CivicEventKind::MobileNodeManifest.as_u16(),
                m.to_nostr_tags(),
                m.to_event_content_json()?,
            )?;
            Some(
                serde_json::to_string(&ev)
                    .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?,
            )
        } else {
            None
        };

        let route = self.router.select_route(
            &self.default_geohash_7,
            telemetry.link_type,
            telemetry.sampled_at_utc,
        )?;

        if telemetry.link_type == RadioLinkType::OfflineRadioOnly
            && decision
                .admitted_roles
                .contains(NodeRole::LORA_VMN_BRIDGE)
        {
            for issue in self.issues.values() {
                if matches!(issue.stage, IssueStage::Resolved)
                    || self.relayed_over_lora_ids.contains(&issue.issue_id)
                {
                    continue;
                }
                let mut summary_short = issue.title.clone();
                while summary_short.len() > LoRaVmnTicketFrame::MAX_SUMMARY_BYTES {
                    summary_short.pop();
                }
                let Ok(proof_ref) = self.derive_local_zk_proof_ref(&issue.issue_id) else {
                    continue;
                };
                let merkle_32: [u8; 32] = hex::decode(&proof_ref.ward_merkle_root_hex)
                    .ok()
                    .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
                    .unwrap_or_else(|| Sha256::digest(issue.ward_id.as_bytes()).into());
                let nul_8: [u8; 8] = hex::decode(&proof_ref.issue_nullifier_hex)
                    .ok()
                    .and_then(|v| v.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok()))
                    .unwrap_or([0_u8; 8]);
                let proof_digest_24: [u8; 24] = {
                    let h: [u8; 32] = Sha256::digest(proof_ref.ultraplonk_proof_hex.as_bytes()).into();
                    let mut out = [0_u8; 24];
                    out.copy_from_slice(&h[0..24]);
                    out
                };
                if let Ok(frame) = LoRaVmnTicketFrame::sign_new(
                    &self.ephemeral_coldstart_sk,
                    telemetry.sampled_at_utc as u32,
                    &issue.geohash_7,
                    &issue.statutory_rule_id,
                    merkle_32,
                    nul_8,
                    proof_digest_24,
                    summary_short,
                ) {
                    if let Ok(raw) = frame.to_bytes() {
                        let prio = if matches!(
                            issue.stage,
                            IssueStage::BreachedEscalated | IssueStage::FlaggedFraudulent
                        ) {
                            LoRaTxPriority::StatutoryBreachOrEmergency
                        } else {
                            LoRaTxPriority::StandardCivicTicket
                        };
                        if self
                            .lora_scheduler
                            .enqueue_frame(issue.issue_id.clone(), prio, raw)
                            .is_ok()
                        {
                            self.relayed_over_lora_ids.insert(issue.issue_id.clone());
                        }
                    }
                }
            }
        }

        Ok(SwarmTickOutcomeDto {
            admitted_roles_mask: decision.admitted_roles.bits(),
            paused_by_governor: decision.admitted_roles.is_empty(),
            manifest_beacon_dirty: decision.manifest_beacon_dirty,
            signed_manifest_event_json,
            active_transport_stage: route.active_stage as u8,
            selected_endpoint_uri: route.uri_or_peer_id,
            pruned_stale_streams: pruned.len() as u32,
            queued_in865_lora_frames: self.lora_scheduler.queued_len() as u32,
        })
    }

    #[inline]
    pub fn queued_lora_packets(&self) -> usize {
        self.lora_scheduler.queued_len()
    }

    #[inline]
    pub fn nullifier_registry_mut(&mut self) -> &mut NullifierRegistry {
        &mut self.nullifier_registry
    }

    #[inline]
    pub fn wallet_p2pk_hex(&self) -> Option<String> {
        self.wallet
            .as_ref()
            .map(|w| w.nutzap_p2pk_pubkey_hex().to_string())
    }

    fn ensure_not_in_decoy_mode(&self) -> Result<(), CivicFfiError> {
        if let Some(v) = &self.vault {
            return match v.active_mode() {
                Some(VaultMode::PrimaryCitizen) => Ok(()),
                Some(VaultMode::DecoyReadOnly) => Err(CivicFfiError::VaultReadOnlyDecoy),
                None => Err(CivicFfiError::StorageDuress {
                    message: "vault is locked; unlock with Primary PIN first".to_string(),
                }),
            };
        }
        Ok(())
    }

    fn ensure_primary_if_vaulted(&self) -> Result<(), CivicFfiError> {
        if let Some(v) = &self.vault {
            return match v.active_mode() {
                Some(VaultMode::PrimaryCitizen) => Ok(()),
                Some(VaultMode::DecoyReadOnly) => Err(CivicFfiError::VaultReadOnlyDecoy),
                None => Err(CivicFfiError::StorageDuress {
                    message: "vault is locked; unlock with Primary PIN first".to_string(),
                }),
            };
        }
        Ok(())
    }

    /// Returns the active 32-byte Marmot/NIP-44/NIP-17 secret in a panic-safe `Zeroizing` buffer.
    /// Fails closed whenever a provisioned vault is locked or in decoy mode.
    fn active_marmot_sk(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, CivicFfiError> {
        self.ensure_primary_if_vaulted()?;
        let bytes: [u8; 32] = match &self.vault {
            Some(v) => v.primary_secrets()?.marmot_mls_seed,
            None => self.ephemeral_coldstart_sk.to_bytes().into(),
        };
        Ok(zeroize::Zeroizing::new(bytes))
    }

    /// Returns the active 32-byte ZK residency trapdoor in a panic-safe `Zeroizing` buffer.
    /// Fails closed whenever a provisioned vault is locked or in decoy mode.
    fn active_zk_trapdoor(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, CivicFfiError> {
        self.ensure_primary_if_vaulted()?;
        let bytes: [u8; 32] = match &self.vault {
            Some(v) => v.primary_secrets()?.zk_residency_trapdoor,
            None => self.coldstart_domain_seed(b"CIVICv2-COLDSTART-ZK-TRAPDOOR|"),
        };
        Ok(zeroize::Zeroizing::new(bytes))
    }

    /// Per-device 32-byte secret derived from the ephemeral cold-start key (never a constant).
    fn coldstart_domain_seed(&self, domain: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(domain);
        h.update(self.ephemeral_coldstart_sk.to_bytes());
        h.finalize().into()
    }

    fn derive_local_zk_proof_ref(&self, scope_id: &str) -> Result<ZkResidencyProofRef, CivicFfiError> {
        self.generate_residency_dleq_proof(&self.ward_id, scope_id)
    }

    /// Encrypts a 1-on-1 message using real NIP-44 v2 (`UC-07`). Fails closed in locked or `DecoyReadOnly` mode.
    pub fn nip44_encrypt_dm(
        &self,
        recipient_xonly_pk_hex: &str,
        plaintext: &str,
    ) -> Result<String, CivicFfiError> {
        let sk_bytes = self.active_marmot_sk()?;
        let pk_bytes = hex::decode(recipient_xonly_pk_hex.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad recipient hex: {e}")))?;
        let pk_arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| CivicFfiError::invalid_arg("recipient pubkey must be 32 bytes"))?;
        nip44_encrypt(&sk_bytes, &pk_arr, plaintext).map_err(CivicFfiError::invalid_arg)
    }

    /// Decrypts a 1-on-1 message using real NIP-44 v2 (`UC-07`). Fails closed in locked or `DecoyReadOnly` mode.
    pub fn nip44_decrypt_dm(
        &self,
        sender_xonly_pk_hex: &str,
        payload_b64: &str,
    ) -> Result<String, CivicFfiError> {
        let sk_bytes = self.active_marmot_sk()?;
        let pk_bytes = hex::decode(sender_xonly_pk_hex.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad sender hex: {e}")))?;
        let pk_arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| CivicFfiError::invalid_arg("sender pubkey must be 32 bytes"))?;
        nip44_decrypt(&sk_bytes, &pk_arr, payload_b64).map_err(CivicFfiError::invalid_arg)
    }

    /// Wraps a direct message in NIP-17 using the runtime's own vault/coldstart secret key
    /// so caller runtimes (Kotlin/Swift/JS) never handle raw private keys.
    /// Zeroizes temporary key buffers via `Zeroizing` and fails closed if a provisioned vault is locked.
    pub fn nip17_wrap_dm_self(
        &self,
        recipient_xonly_pk_hex: &str,
        plaintext: &str,
        now_utc: i64,
    ) -> Result<Nip01SignedEvent, CivicFfiError> {
        let sk_bytes = self.active_marmot_sk()?;
        let sender_sk_hex = zeroize::Zeroizing::new(hex::encode(*sk_bytes));
        self.nip17_wrap_dm(&sender_sk_hex, recipient_xonly_pk_hex, plaintext, now_utc)
    }

    /// Wraps a direct message in NIP-17 (`kind: 1059` gift wrap -> `kind: 13` seal -> unsigned `kind: 14` rumor).
    /// Fails closed in `DecoyReadOnly` mode.
    pub fn nip17_wrap_dm(
        &self,
        sender_sk_hex: &str,
        recipient_xonly_pk_hex: &str,
        plaintext: &str,
        now_utc: i64,
    ) -> Result<Nip01SignedEvent, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let sk_bytes = zeroize::Zeroizing::new(
            <[u8; 32]>::try_from(
                hex::decode(sender_sk_hex.trim())
                    .map_err(|e| CivicFfiError::invalid_arg(format!("bad sender sk hex: {e}")))?,
            )
            .map_err(|_| CivicFfiError::invalid_arg("sender sk must be 32 bytes"))?,
        );
        let sender_sk = SigningKey::from_bytes((&*sk_bytes).into())
            .map_err(|_| CivicFfiError::invalid_arg("invalid sender secp256k1 secret key"))?;
        let sender_pk_hex = hex::encode(sender_sk.verifying_key().to_bytes());
        let recip_bytes: [u8; 32] = hex::decode(recipient_xonly_pk_hex.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad recipient hex: {e}")))?
            .try_into()
            .map_err(|_| CivicFfiError::invalid_arg("recipient pubkey must be 32 bytes"))?;
        let recip_pk_hex = hex::encode(recip_bytes);

        let rumor_tags = vec![vec!["p".to_string(), recip_pk_hex.clone()]];
        let rumor_id = compute_nip01_event_id(&sender_pk_hex, now_utc, 14, &rumor_tags, plaintext)?;
        let rumor_json = serde_json::json!({
            "id": hex::encode(rumor_id),
            "pubkey": sender_pk_hex,
            "created_at": now_utc,
            "kind": 14,
            "tags": rumor_tags,
            "content": plaintext,
        })
        .to_string();

        let seal_ct = nip44_encrypt(&sk_bytes, &recip_bytes, &rumor_json)
            .map_err(CivicFfiError::invalid_arg)?;
        let mut jitter_raw = [0_u8; 4];
        getrandom::fill(&mut jitter_raw)
            .map_err(|e| CivicFfiError::invalid_arg(format!("CSPRNG failed: {e}")))?;
        let jitter_secs = i64::from(u32::from_be_bytes(jitter_raw) % 172_800);
        let seal_ts = now_utc.saturating_sub(jitter_secs / 2);
        let seal_ev = sign_ephemeral_nip01_event(&sender_sk, seal_ts, 13, vec![], seal_ct)?;
        let seal_json = serde_json::to_string(&seal_ev)
            .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;

        let mut eph_bytes = zeroize::Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut *eph_bytes)
            .map_err(|e| CivicFfiError::invalid_arg(format!("CSPRNG failed: {e}")))?;
        let eph_sk = SigningKey::from_bytes((&*eph_bytes).into())
            .map_err(|_| CivicFfiError::invalid_arg("ephemeral key generation failed"))?;
        let wrap_ct = nip44_encrypt(&eph_bytes, &recip_bytes, &seal_json)
            .map_err(CivicFfiError::invalid_arg)?;
        let wrap_ts = now_utc.saturating_sub(jitter_secs);
        sign_ephemeral_nip01_event(
            &eph_sk,
            wrap_ts,
            1059,
            vec![vec!["p".to_string(), recip_pk_hex]],
            wrap_ct,
        )
    }

    /// Unwraps a NIP-17 `kind: 1059` gift wrap using the runtime's own vault/coldstart secret key
    /// so caller runtimes (Kotlin/Swift/JS) never handle raw private keys.
    pub fn nip17_unwrap_dm_self(
        &self,
        gift_wrap: &Nip01SignedEvent,
    ) -> Result<(String, String, i64), CivicFfiError> {
        let sk_bytes = self.active_marmot_sk()?;
        let recip_sk_hex = zeroize::Zeroizing::new(hex::encode(*sk_bytes));
        self.nip17_unwrap_dm(&recip_sk_hex, gift_wrap)
    }

    /// Unwraps and authenticates a NIP-17 `kind: 1059` gift wrap -> `kind: 13` seal -> `kind: 14` rumor.
    /// Fails closed in `DecoyReadOnly` mode.
    pub fn nip17_unwrap_dm(
        &self,
        recipient_sk_hex: &str,
        gift_wrap: &Nip01SignedEvent,
    ) -> Result<(String, String, i64), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        if gift_wrap.kind != 1059 {
            return Err(CivicFfiError::invalid_arg("expected NIP-17 kind:1059 gift wrap"));
        }
        verify_nip01_event(gift_wrap)?;
        let recip_sk_bytes: [u8; 32] = hex::decode(recipient_sk_hex.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad recipient sk hex: {e}")))?
            .try_into()
            .map_err(|_| CivicFfiError::invalid_arg("recipient sk must be 32 bytes"))?;
        let wrap_pk: [u8; 32] = hex::decode(gift_wrap.pubkey.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad gift wrap pubkey: {e}")))?
            .try_into()
            .map_err(|_| CivicFfiError::invalid_arg("gift wrap pubkey must be 32 bytes"))?;
        let seal_json = nip44_decrypt(&recip_sk_bytes, &wrap_pk, &gift_wrap.content)
            .map_err(CivicFfiError::invalid_arg)?;
        let seal_ev: Nip01SignedEvent = serde_json::from_str(&seal_json)
            .map_err(|e| CivicFfiError::invalid_arg(format!("invalid NIP-17 seal JSON: {e}")))?;
        if seal_ev.kind != 13 {
            return Err(CivicFfiError::invalid_arg("expected NIP-17 kind:13 seal"));
        }
        verify_nip01_event(&seal_ev)?;
        let seal_pk: [u8; 32] = hex::decode(seal_ev.pubkey.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad seal pubkey: {e}")))?
            .try_into()
            .map_err(|_| CivicFfiError::invalid_arg("seal pubkey must be 32 bytes"))?;
        let rumor_json = nip44_decrypt(&recip_sk_bytes, &seal_pk, &seal_ev.content)
            .map_err(CivicFfiError::invalid_arg)?;
        let rumor: serde_json::Value = serde_json::from_str(&rumor_json)
            .map_err(|e| CivicFfiError::invalid_arg(format!("invalid NIP-17 rumor JSON: {e}")))?;
        if rumor.get("kind").and_then(|v| v.as_u64()) != Some(14) {
            return Err(CivicFfiError::invalid_arg("expected NIP-17 kind:14 rumor"));
        }
        let rumor_pubkey = rumor
            .get("pubkey")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !rumor_pubkey.eq_ignore_ascii_case(&seal_ev.pubkey) {
            return Err(CivicFfiError::invalid_arg(
                "NIP-17 rumor pubkey does not match authenticated seal sender",
            ));
        }
        let content = rumor
            .get("content")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CivicFfiError::invalid_arg("missing rumor content"))?
            .to_string();
        let created_at = rumor
            .get("created_at")
            .and_then(|v| v.as_i64())
            .unwrap_or(seal_ev.created_at);
        Ok((seal_ev.pubkey, content, created_at))
    }

    /// Attaches an enrolled Electoral Roll credential + depth-16 ward Merkle witness so
    /// `generate_residency_dleq_proof` emits relay-verifiable `zk_residency_nullifier_v2` proofs.
    pub fn enroll_ward_residency_witness(
        &mut self,
        credential: SignedElectoralQrCredential,
        witness: ResidencyPrivateWitness,
        authoritative_ward_root: [u8; 32],
    ) {
        self.enrolled_residency = Some((credential, witness, authoritative_ward_root));
    }

    /// Attaches an enrolled Pointcheval-Sanders BLS12-381 credential so `generate_residency_dleq_proof`
    /// emits fully cross-scope unlinkable `circuit_id: "zk_residency_nullifier_v3"` (`432B`) proofs.
    pub fn enroll_ward_residency_v3(
        &mut self,
        ward_id: String,
        credential: ResidentCredentialV3,
        issuer_pk: WardIssuerPublicKeyV3,
    ) {
        self.enrolled_residency_v3 = Some((ward_id, credential, issuer_pk));
    }

    /// Generates a real residency + nullifier proof:
    /// - When a `v3` PS BLS12-381 credential matches `ward_id`, emits a fully unlinkable
    ///   `circuit_id: "zk_residency_nullifier_v3"` proof (`432B` / `864` lowercase hex chars).
    /// - When an enrolled `v2` ward credential + witness matches `ward_id`, emits an authoritative
    ///   `circuit_id: "zk_residency_nullifier_v2"` proof (`712B` / `1424` hex chars).
    /// - Otherwise emits a local dev proof explicitly tagged `circuit_id: "zk_residency_nullifier_v2_local_dev"`
    ///   (rejected by production relays unless `ALLOW_UNPINNED_WARD_ROOTS_DEV=1`).
    pub fn generate_residency_dleq_proof(
        &self,
        ward_id: &str,
        scope_id: &str,
    ) -> Result<ZkResidencyProofRef, CivicFfiError> {
        if let Some((ref enrolled_ward, ref cred, ref issuer_pk)) = self.enrolled_residency_v3 {
            if enrolled_ward == ward_id {
                let auth_root = issuer_pk.ward_root_hash(ward_id);
                let nul_arr = cred
                    .compute_scope_nullifier(ward_id, scope_id)
                    .map_err(CivicFfiError::invalid_arg)?;
                let v3 = ResidencyUnlinkableV3Proof::prove(
                    cred,
                    issuer_pk,
                    ward_id,
                    scope_id,
                    &auth_root,
                    &nul_arr,
                )
                .map_err(CivicFfiError::invalid_arg)?;
                return Ok(ZkResidencyProofRef {
                    circuit_id: "zk_residency_nullifier_v3".to_string(),
                    ward_merkle_root_hex: hex::encode(auth_root),
                    issue_nullifier_hex: hex::encode(nul_arr),
                    ultraplonk_proof_hex: hex::encode(v3.to_bytes()),
                });
            }
        }
        if let Some((ref cred, ref witness, auth_root)) = self.enrolled_residency {
            if cred.ward_id == ward_id {
                let mut secret_seed =
                    Vec::with_capacity(32 + cred.epic_alphanumeric_ref.len());
                secret_seed.extend_from_slice(&witness.citizen_trapdoor);
                secret_seed.extend_from_slice(cred.epic_alphanumeric_ref.as_bytes());
                let mut blind_seed = Vec::with_capacity(ward_id.len() + 1 + secret_seed.len());
                blind_seed.extend_from_slice(ward_id.as_bytes());
                blind_seed.push(b'|');
                blind_seed.extend_from_slice(&secret_seed);
                let nul_arr = compute_dleq_nullifier(&secret_seed, ward_id, scope_id)
                    .map_err(CivicFfiError::invalid_arg)?;
                let merkle_dleq = ResidencyMerkleDleqProof::prove(
                    &secret_seed,
                    &blind_seed,
                    ward_id,
                    scope_id,
                    &auth_root,
                    &nul_arr,
                    witness.merkle_proof.leaf_index,
                    witness.merkle_proof.siblings,
                )
                .map_err(CivicFfiError::invalid_arg)?;
                return Ok(ZkResidencyProofRef {
                    circuit_id: "zk_residency_nullifier_v2".to_string(),
                    ward_merkle_root_hex: hex::encode(auth_root),
                    issue_nullifier_hex: hex::encode(nul_arr),
                    ultraplonk_proof_hex: hex::encode(merkle_dleq.to_bytes()),
                });
            }
        }

        let trapdoor = self.active_zk_trapdoor()?;
        let mut blind_seed = Vec::with_capacity(ward_id.len() + 1 + trapdoor.len());
        blind_seed.extend_from_slice(ward_id.as_bytes());
        blind_seed.push(b'|');
        blind_seed.extend_from_slice(trapdoor.as_slice());

        let c_sec1 = residency_commitment_sec1(trapdoor.as_slice(), &blind_seed)
            .map_err(CivicFfiError::invalid_arg)?;
        let leaf = residency_merkle_leaf_from_c(ward_id, &c_sec1);
        let mut tree = WardResidencyMerkleTree::new(ward_id);
        let leaf_idx = tree
            .append_leaf(leaf)
            .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
        let merkle_proof = tree
            .prove(leaf_idx)
            .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
        let root_arr = tree.root();

        let nul_arr = compute_dleq_nullifier(trapdoor.as_slice(), ward_id, scope_id)
            .map_err(CivicFfiError::invalid_arg)?;
        let merkle_dleq = ResidencyMerkleDleqProof::prove(
            trapdoor.as_slice(),
            &blind_seed,
            ward_id,
            scope_id,
            &root_arr,
            &nul_arr,
            merkle_proof.leaf_index,
            merkle_proof.siblings,
        )
        .map_err(CivicFfiError::invalid_arg)?;
        Ok(ZkResidencyProofRef {
            circuit_id: "zk_residency_nullifier_v2_local_dev".to_string(),
            ward_merkle_root_hex: hex::encode(root_arr),
            issue_nullifier_hex: hex::encode(nul_arr),
            ultraplonk_proof_hex: hex::encode(merkle_dleq.to_bytes()),
        })
    }

    /// Proactively refreshes all 5 `3-of-5` guardian shares without changing group `npub` (`UC-22`).
    pub fn frostr_proactive_refresh_shares(
        &mut self,
        guardian_shares: Vec<KeySharePackage>,
    ) -> Result<Vec<KeySharePackage>, CivicFfiError> {
        let arr: [KeySharePackage; 5] = guardian_shares.try_into().map_err(|_| {
            CivicFfiError::invalid_arg("proactive refresh requires all 5 guardian shares (ordered 1..=5)")
        })?;
        let mut pub_pkg = self.frostr_public_pkg.clone().unwrap_or_else(|| {
            PublicVerificationPackage {
                group_xonly_pubkey: arr[0].group_xonly_pubkey,
                verifying_shares_sec1: BTreeMap::new(),
            }
        });
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let refreshed = proactive_refresh_guardian_shares(&mut rng, &arr, &mut pub_pkg)
            .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
        self.frostr_public_pkg = Some(pub_pkg);
        Ok(refreshed.to_vec())
    }

    /// Recovers signing capability using 3 of 5 guardian shares + 1 surviving top-level share (`UC-22`).
    pub fn frostr_recover_3of5_sign(
        &self,
        shares: Vec<KeySharePackage>,
        public_pkg: Option<PublicVerificationPackage>,
        message_digest_hex: &str,
    ) -> Result<String, CivicFfiError> {
        let mut active_shares = shares;
        if active_shares.len() == 3 {
            if let Some(cloud) = self.frostr_cloud_share_cache.clone() {
                active_shares.push(cloud);
            } else if let (Some(vault), Some(pk)) = (&self.vault, &self.frostr_public_pkg) {
                if let Ok(secrets) = vault.primary_secrets() {
                    active_shares.push(KeySharePackage::from_duress_bundle(
                        secrets,
                        pk.group_xonly_pubkey,
                    ));
                }
            }
        }
        if active_shares.len() != 4 {
            return Err(CivicFfiError::invalid_arg(
                "hierarchical 3-of-5 recovery requires 3 Citizen Guardian shares + 1 surviving top-level share",
            ));
        }
        let msg_bytes = hex::decode(message_digest_hex.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad message hex: {e}")))?;
        let msg: [u8; 32] = msg_bytes
            .try_into()
            .map_err(|_| CivicFfiError::invalid_arg("message digest must be 32 bytes"))?;
        let group_pk = active_shares[0].group_xonly_pubkey;
        let pub_pkg = match public_pkg.or_else(|| self.frostr_public_pkg.clone()) {
            Some(p) if p.group_xonly_pubkey == group_pk => p,
            _ => {
                return Err(CivicFfiError::invalid_arg(
                    "matching PublicVerificationPackage required for hierarchical 3-of-5 recovery",
                ))
            }
        };
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let mut nonces = Vec::with_capacity(active_shares.len());
        let mut commitments: BTreeMap<ParticipantId, NonceCommitment> = BTreeMap::new();
        for sh in &active_shares {
            let (n, c) = frost_round1_commit(&mut rng, sh)
                .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
            commitments.insert(sh.participant, c);
            nonces.push(n);
        }
        let pkg = SigningPackage {
            group_xonly_pubkey: group_pk,
            message: msg.to_vec(),
            commitments,
        };
        let mut partials = Vec::with_capacity(active_shares.len());
        for (sh, n) in active_shares.iter().zip(nonces) {
            let p = frost_round2_sign(sh, n, &pkg)
                .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
            partials.push(p);
        }
        let sig = aggregate_bip340_signature(&pkg, &pub_pkg, &partials)
            .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
        Ok(hex::encode(sig))
    }

    /// Computes live ward CHI scorecard from supplied `GroundIssueRecord`s (`UC-13`).
    pub fn compute_live_ward_chi(
        &self,
        ward_id: &str,
        records: Vec<GroundIssueRecord>,
        population_factor: f64,
        now_utc: i64,
    ) -> Result<ConstituencyScorecard, CivicFfiError> {
        compile_constituency_scorecard(
            ward_id,
            &records,
            &self.legal_register,
            population_factor,
            now_utc,
        )
        .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))
    }

    /// Resolves any Indian state/UT + UI category slug into a canonical statutory rule ID (`UC-12`).
    pub fn resolve_rule_id(&self, state_code: &str, category: &str) -> String {
        civic_types::legal::resolve_statutory_rule_id(state_code, category)
    }

    // --- Wave 2: SIRA Consent, Fetch Fence, Replica Pool, Edge MCP, Shard Audits, Router & BLE ---

    pub fn get_sira_consent(&self) -> NodeConsentConfig {
        self.sira_consent.clone()
    }

    pub fn set_sira_consent(&mut self, config: NodeConsentConfig) -> Result<NodeConsentConfig, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        self.sira_consent = config;
        self.fetch_guard = FetchGuard::new(DeviceProfile::Phone, self.sira_consent.clone());
        Ok(self.sira_consent.clone())
    }

    /// Validates a candidate SIRA public fetch request against consent, domain allowlist,
    /// post-DNS IP fence, device class, and byte caps (`UC-25`, `UC-28`).
    #[allow(clippy::too_many_arguments)]
    pub fn validate_sira_fetch_request(
        &mut self,
        url: &str,
        resolved_ips: &[String],
        _device_profile: DeviceProfile,
        node_class: NodeClass,
        estimated_bytes: usize,
        lease_id: &str,
        now_ms: u64,
    ) -> Result<String, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let mut parsed_ips = Vec::with_capacity(resolved_ips.len());
        for raw in resolved_ips {
            let ip: std::net::IpAddr = raw
                .trim()
                .parse()
                .map_err(|_| CivicFfiError::invalid_arg(format!("invalid IP address: {raw}")))?;
            parsed_ips.push(ip);
        }
        self.fetch_guard
            .authorize_fetch(url, &parsed_ips, node_class, estimated_bytes, lease_id, now_ms)
            .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))
    }

    pub fn sira_configure_trusted_replicas(&mut self, trusted_pubkeys: Vec<String>) -> Result<(), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        self.sira_replica_pool = SiraReplicaPool::new(trusted_pubkeys);
        Ok(())
    }

    pub fn sira_register_replica(
        &mut self,
        pubkey_hex: String,
        relay_url: String,
        latency_ms: u32,
        now_utc: i64,
    ) -> Result<(), CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        validate_endpoint_url(&relay_url, &["ws", "wss"])?;
        self.sira_replica_pool
            .register_replica(pubkey_hex, relay_url, latency_ms, now_utc)
            .map_err(CivicFfiError::invalid_arg)
    }

    pub fn sira_select_replica(&self, now_utc: i64, max_stale_secs: i64) -> Option<SiraReplicaEndpoint> {
        self.sira_replica_pool
            .select_best_replica(now_utc, max_stale_secs)
            .cloned()
    }

    pub fn sira_record_replica_outcome(&mut self, pubkey_hex: &str, elapsed_ms: u32, ok: bool) {
        self.sira_replica_pool
            .record_call_outcome(pubkey_hex, elapsed_ms, ok);
    }

    pub fn sira_load_vault2_snapshot(
        &mut self,
        index_sha256: String,
        effectiveness: Vec<EffectivenessRecord>,
        gazettes: Vec<GazetteSummaryRecord>,
        statutes: Vec<StatuteRecord>,
    ) -> Result<usize, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let claimed_sha = index_sha256.trim().to_ascii_lowercase();
        if claimed_sha.len() != 64 || !claimed_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CivicFfiError::invalid_arg("index_sha256 must be 64-char hex"));
        }
        let total = effectiveness.len() + gazettes.len() + statutes.len();
        if total > 5_000 {
            return Err(CivicFfiError::invalid_arg("vault2 snapshot exceeds 5,000 record cap"));
        }
        let valid_sha = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        for r in &effectiveness {
            if r.doc_key.len() > 256 || r.ministry.len() > 256 || r.band.len() > 64 {
                return Err(CivicFfiError::invalid_arg("effectiveness field exceeds cap"));
            }
            if !valid_sha(&r.source_sha256) {
                return Err(CivicFfiError::invalid_arg("effectiveness source_sha256 must be 64-char hex"));
            }
            if !r.readiness_score.is_finite() || !(0.0..=1.0).contains(&r.readiness_score) {
                return Err(CivicFfiError::invalid_arg("readiness_score must be finite in 0.0..=1.0"));
            }
        }
        for g in &gazettes {
            if g.doc_key.len() > 256 || g.title.len() > 512 || g.ministry.len() > 256 || g.summary.len() > 2_048 {
                return Err(CivicFfiError::invalid_arg("gazette field exceeds cap"));
            }
            if !valid_sha(&g.source_sha256) {
                return Err(CivicFfiError::invalid_arg("gazette source_sha256 must be 64-char hex"));
            }
        }
        for st in &statutes {
            if st.act.len() > 256 || st.section.len() > 64 || st.text.len() > 2_048 {
                return Err(CivicFfiError::invalid_arg("statute field exceeds cap"));
            }
            if !valid_sha(&st.source_sha256) {
                return Err(CivicFfiError::invalid_arg("statute source_sha256 must be 64-char hex"));
            }
        }
        // Verify canonical SHA-256 over the exact records matches claimed index_sha256 (fail-closed)
        let canonical = serde_json::json!({
            "effectiveness": effectiveness,
            "gazettes": gazettes,
            "statutes": statutes,
        })
        .to_string();
        let computed_sha = hex::encode(Sha256::digest(canonical.as_bytes()));
        if computed_sha != claimed_sha {
            return Err(CivicFfiError::invalid_arg(format!(
                "vault2 snapshot integrity mismatch: claimed {claimed_sha}, computed {computed_sha}"
            )));
        }
        self.vault2_mcp = Vault2EdgeMcp::new(computed_sha, effectiveness, gazettes, statutes);
        Ok(total)
    }

    pub fn sira_call_edge_mcp(
        &self,
        tool_name: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, CivicFfiError> {
        self.vault2_mcp
            .call_tool(tool_name, params)
            .map_err(CivicFfiError::invalid_arg)
    }

    pub fn sira_verify_dos_gate(
        &self,
        event_id_hex: &str,
        min_pow_bits: u32,
        credit_token: Option<&str>,
        valid_token_hashes_hex: &[String],
    ) -> Result<(), CivicFfiError> {
        verify_contextvm_dos_gate(event_id_hex, min_pow_bits, credit_token, valid_token_hashes_hex)
            .map_err(CivicFfiError::invalid_arg)
    }

    pub fn compute_shard_audit_proof_hex(
        &self,
        shard_base64: &str,
        nonce_hex: &str,
    ) -> Result<String, CivicFfiError> {
        let shard = STANDARD
            .decode(shard_base64.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad shard base64: {e}")))?;
        let nonce: [u8; 32] = hex::decode(nonce_hex.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad nonce hex: {e}")))?
            .try_into()
            .map_err(|_| CivicFfiError::invalid_arg("nonce must be 32 bytes"))?;
        Ok(hex::encode(compute_shard_audit_proof(&shard, &nonce)))
    }

    pub fn verify_shard_audit_proof_hex(
        &self,
        shard_base64: &str,
        nonce_hex: &str,
        claimed_proof_hex: &str,
    ) -> Result<bool, CivicFfiError> {
        let shard = STANDARD
            .decode(shard_base64.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad shard base64: {e}")))?;
        let nonce: [u8; 32] = hex::decode(nonce_hex.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad nonce hex: {e}")))?
            .try_into()
            .map_err(|_| CivicFfiError::invalid_arg("nonce must be 32 bytes"))?;
        let proof: [u8; 32] = hex::decode(claimed_proof_hex.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad proof hex: {e}")))?
            .try_into()
            .map_err(|_| CivicFfiError::invalid_arg("proof must be 32 bytes"))?;
        Ok(verify_shard_audit_proof(&shard, &nonce, &proof))
    }

    pub fn evaluate_vault_health_status(
        &self,
        healthy: usize,
        repair_threshold: usize,
        min_recoverable: usize,
    ) -> VaultHealthStatus {
        evaluate_vault_health(healthy, repair_threshold, min_recoverable)
    }

    pub fn publish_sira_vault_manifest(
        &self,
        kind: u16,
        vault_id: &str,
        root_sha256_hex: &str,
        shard_count: u32,
        now_utc: i64,
    ) -> Result<Nip01SignedEvent, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let ev_kind = CivicEventKind::from_u16(kind).ok_or_else(|| {
            CivicFfiError::invalid_arg(format!("unsupported vault manifest kind {kind}"))
        })?;
        if !matches!(
            ev_kind,
            CivicEventKind::SiraVault2RootManifest | CivicEventKind::SiraVault1EncryptedRoot
        ) {
            return Err(CivicFfiError::invalid_arg(
                "vault manifest kind must be 33886 (Vault 2) or 33887 (Vault 1)",
            ));
        }
        if vault_id.trim().is_empty() || vault_id.len() > 128 {
            return Err(CivicFfiError::invalid_arg("vault_id must be 1..=128 chars"));
        }
        if root_sha256_hex.trim().len() != 64 || hex::decode(root_sha256_hex.trim()).is_err() {
            return Err(CivicFfiError::invalid_arg("root_sha256_hex must be 64-char hex"));
        }
        let tags = vec![
            vec!["d".to_string(), vault_id.trim().to_string()],
            vec!["x".to_string(), root_sha256_hex.trim().to_ascii_lowercase()],
            vec!["shards".to_string(), shard_count.to_string()],
        ];
        let content = serde_json::json!({
            "vault_id": vault_id.trim(),
            "root_sha256": root_sha256_hex.trim().to_ascii_lowercase(),
            "shard_count": shard_count,
            "updated_at": now_utc,
        })
        .to_string();
        civic_types::kinds::validate_strfry_bounds(&content, &tags)
            .map_err(CivicFfiError::invalid_arg)?;
        self.sign_event(now_utc, kind, tags, content)
    }

    /// Signs a NIP-53 `kind:30311` live audio room announcement event.
    pub fn sign_live_audio_room(
        &self,
        room_id: &str,
        title: &str,
        now_utc: i64,
    ) -> Result<Nip01SignedEvent, CivicFfiError> {
        let rid = room_id.trim();
        let ttl = title.trim();
        if rid.is_empty()
            || rid.len() > 64
            || !rid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(CivicFfiError::invalid_arg("invalid room_id"));
        }
        if ttl.is_empty() || ttl.len() > 120 {
            return Err(CivicFfiError::invalid_arg("title must be 1..=120 bytes"));
        }
        let tags = vec![
            vec!["d".to_string(), rid.to_string()],
            vec!["title".to_string(), ttl.to_string()],
            vec!["status".to_string(), "live".to_string()],
        ];
        self.sign_event(now_utc, 30311, tags, ttl.to_string())
    }

    pub fn sign_social_note(
        &self,
        content: &str,
        ward_id: &str,
        reporter_role: &str,
        ai_edited: bool,
        now_utc: i64,
    ) -> Result<Nip01SignedEvent, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let body = content.trim();
        let ward = ward_id.trim();
        if body.is_empty() || body.chars().count() > 500 {
            return Err(CivicFfiError::invalid_arg("content must be 1..=500 chars"));
        }
        if ward.is_empty()
            || ward.len() > 48
            || !ward
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(CivicFfiError::invalid_arg("invalid ward_id"));
        }
        let role = match reporter_role {
            "resident" => "resident",
            "visitor" => "visitor",
            _ => {
                return Err(CivicFfiError::invalid_arg(
                    "reporter_role must be 'resident' or 'visitor'",
                ));
            }
        };
        let mut tags = vec![
            vec!["ward".to_string(), ward.to_string()],
            vec!["role".to_string(), role.to_string()],
        ];
        if ai_edited {
            tags.push(vec!["ai".to_string(), "true".to_string()]);
        }
        self.sign_event(now_utc, 1, tags, body.to_string())
    }

    /// Signs profile metadata (`kind: 0`) or privacy/E2EE protocol events (`kind: 443`, `444`, `445`, or NIP-51 `30000`).
    /// Enforces strict bounds and blocks plaintext `"p"` tags on `kind: 30000` private follow lists.
    pub fn sign_privacy_event(
        &self,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
        now_utc: i64,
    ) -> Result<Nip01SignedEvent, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        if !matches!(kind, 0 | 443 | 444 | 445 | 30000) {
            return Err(CivicFfiError::invalid_arg(format!(
                "sign_privacy_event disallowed kind {kind}"
            )));
        }
        if kind == 0 {
            if !tags.is_empty() {
                return Err(CivicFfiError::invalid_arg(
                    "kind:0 profile metadata must have empty tags",
                ));
            }
            if content.len() > 4_096 {
                return Err(CivicFfiError::invalid_arg(
                    "kind:0 metadata exceeds 4096 bytes",
                ));
            }
            let parsed: serde_json::Value = serde_json::from_str(&content)
                .map_err(|_| CivicFfiError::invalid_arg("kind:0 metadata must be valid JSON"))?;
            if !parsed.is_object() {
                return Err(CivicFfiError::invalid_arg(
                    "kind:0 metadata must be a JSON object",
                ));
            }
        }
        if tags.len() > 16 {
            return Err(CivicFfiError::invalid_arg("tags exceed max count 16"));
        }
        for t in &tags {
            if t.len() > 4 {
                return Err(CivicFfiError::invalid_arg("tag exceeds max length 4"));
            }
            for item in t {
                if item.len() > 256 {
                    return Err(CivicFfiError::invalid_arg("tag item exceeds 256 bytes"));
                }
            }
        }
        if content.len() > 65_536 {
            return Err(CivicFfiError::invalid_arg("content exceeds 65536 bytes"));
        }
        if kind == 444 {
            for t in &tags {
                if t.first().map(|s| s.as_str()) == Some("p") {
                    return Err(CivicFfiError::invalid_arg(
                        "kind 444 Welcome must not leak recipient via plaintext 'p' tag; gift-wrap in kind 1059",
                    ));
                }
                if t.len() >= 2 && t[0] == "room" && t[1].starts_with("dm-") {
                    return Err(CivicFfiError::invalid_arg(
                        "kind 444 DM Welcome must be gift-wrapped in kind 1059 (no plaintext dm- room tag)",
                    ));
                }
            }
        }
        if kind == 30000 {
            let mut has_private_d = false;
            for t in &tags {
                if t.first().map(|s| s.as_str()) == Some("p") {
                    return Err(CivicFfiError::invalid_arg(
                        "kind 30000 private follow list must not include plaintext 'p' tags",
                    ));
                }
                if t.len() >= 2 && t[0] == "d" && t[1] == "sion-private-follows" {
                    has_private_d = true;
                }
            }
            if !has_private_d {
                return Err(CivicFfiError::invalid_arg(
                    "kind 30000 requires [\"d\", \"sion-private-follows\"] tag",
                ));
            }
        }
        self.sign_event(now_utc, kind, tags, content)
    }

    pub fn record_router_health(
        &mut self,
        endpoint_id: &str,
        ok: bool,
        latency_ms: u32,
        now_utc: i64,
    ) -> Result<EndpointHealthState, CivicFfiError> {
        if ok {
            self.router
                .record_success(endpoint_id, latency_ms)
                .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
            self.router
                .endpoint(endpoint_id)
                .map(|ep| ep.health)
                .ok_or_else(|| CivicFfiError::invalid_arg("unknown endpoint"))
        } else {
            self.router
                .record_failure(endpoint_id, now_utc)
                .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))
        }
    }

    pub fn export_negentropy_diff(
        &self,
        peer_known_event_ids_hex: &[String],
    ) -> Result<(Vec<String>, usize), CivicFfiError> {
        let mut peer_set = HashSet::new();
        for h in peer_known_event_ids_hex {
            peer_set.insert(h.trim().to_ascii_lowercase());
        }
        let mut local_vec = NegentropyStorageVector::new();
        let mut missing_on_peer = Vec::new();
        for issue in self.issues.values() {
            let digest: [u8; 32] = Sha256::digest(issue.issue_id.as_bytes()).into();
            let id_hex = hex::encode(digest);
            if !peer_set.contains(&id_hex) {
                missing_on_peer.push(issue.issue_id.clone());
            }
            local_vec.insert(NegentropyRecord {
                timestamp_utc: issue.created_at_utc.max(1) as u64,
                event_id: digest,
                is_critical_accountability_event: true,
            });
        }
        local_vec.seal();
        let ranges = local_vec.build_initial_message();
        Ok((missing_on_peer, ranges.len()))
    }

    pub fn ble_mesh_init_session(
        &mut self,
        peer_id: &str,
        remote_announcement: &BitChatHandshakeAnnouncement,
        observed_rssi_dbm: i8,
        now_utc: i64,
    ) -> Result<BitChatHandshakeAnnouncement, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        if peer_id.trim().is_empty() || peer_id.len() > 64 {
            return Err(CivicFfiError::invalid_arg("invalid peer_id"));
        }
        if self.ble_sessions.len() >= MAX_BLE_SESSIONS && !self.ble_sessions.contains_key(peer_id) {
            return Err(CivicFfiError::invalid_arg("BLE session limit (32) reached"));
        }
        let mut eph_bytes = [0_u8; 32];
        getrandom::fill(&mut eph_bytes).map_err(|e| CivicFfiError::FrostrCrypto {
            message: e.to_string(),
        })?;
        let local_eph_sk = k256::SecretKey::from_slice(&eph_bytes).map_err(|e| {
            CivicFfiError::FrostrCrypto {
                message: e.to_string(),
            }
        })?;
        let local_ann = BitChatHandshakeAnnouncement::sign_new(
            &self.ephemeral_coldstart_sk,
            &local_eph_sk,
            self.default_geohash_7.clone(),
            now_utc,
        )
        .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
        let session = establish_bitchat_ble_session(
            &local_eph_sk,
            &local_ann,
            remote_announcement,
            observed_rssi_dbm,
            now_utc,
        )
        .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
        self.ble_sessions.insert(peer_id.to_string(), session);
        Ok(local_ann)
    }

    pub fn ble_mesh_encrypt_packet(
        &mut self,
        peer_id: &str,
        payload_base64: &str,
    ) -> Result<String, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let pt = STANDARD
            .decode(payload_base64.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad payload base64: {e}")))?;
        if pt.len() > 16_384 {
            return Err(CivicFfiError::invalid_arg("BLE packet exceeds 16 KiB cap"));
        }
        let sess = self
            .ble_sessions
            .get_mut(peer_id)
            .ok_or_else(|| CivicFfiError::invalid_arg("unknown BLE peer session"))?;
        let ct = sess
            .encrypt_frame(&pt)
            .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
        Ok(STANDARD.encode(ct))
    }

    pub fn ble_mesh_decrypt_packet(
        &mut self,
        peer_id: &str,
        ciphertext_base64: &str,
    ) -> Result<String, CivicFfiError> {
        self.ensure_not_in_decoy_mode()?;
        let ct = STANDARD
            .decode(ciphertext_base64.trim())
            .map_err(|e| CivicFfiError::invalid_arg(format!("bad ciphertext base64: {e}")))?;
        if ct.len() > 16_448 {
            return Err(CivicFfiError::invalid_arg("BLE ciphertext exceeds cap"));
        }
        let sess = self
            .ble_sessions
            .get_mut(peer_id)
            .ok_or_else(|| CivicFfiError::invalid_arg("unknown BLE peer session"))?;
        let pt = sess
            .decrypt_frame(&ct)
            .map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;
        Ok(STANDARD.encode(pt))
    }

    /// Fail-closed check blocking private-transport-only kinds (`3880`, `3881`, `3882`, `3885`)
    /// from ever leaving the device over a public Nostr relay broadcast.
    pub fn assert_kind_allowed_on_public_relay(kind: u16) -> Result<(), CivicFfiError> {
        if let Some(k) = CivicEventKind::from_u16(kind) {
            if k.is_private_transport_only() {
                return Err(CivicFfiError::invalid_arg(format!(
                    "event kind {kind} is private-transport-only and forbidden on public relays"
                )));
            }
        }
        Ok(())
    }

    fn persist_and_sign_issue(
        &mut self,
        issue: GroundIssueRecord,
        dhash_u64: u64,
        now_utc: i64,
    ) -> Result<Nip01SignedEvent, CivicFfiError> {
        let tags = issue.to_nostr_tags()?;
        let content =
            serde_json::to_string(&issue).map_err(|e| CivicFfiError::invalid_arg(e.to_string()))?;

        self.dedup_engine.upsert_ticket(CandidateTicketIndexEntry {
            issue_id: issue.issue_id.clone(),
            ward_id: issue.ward_id.clone(),
            geohash_7: issue.geohash_7.clone(),
            exact_coord: None,
            statutory_rule_id: issue.statutory_rule_id.clone(),
            stage: issue.stage,
            media_dhash: dhash_u64,
            created_at_utc: issue.created_at_utc,
            cosign_count: issue.cosign_count,
        })?;

        if let Some(vault) = self.vault.as_mut() {
            if vault.active_mode() == Some(VaultMode::PrimaryCitizen) {
                vault.upsert_issue_draft(issue.clone())?;
            }
        }
        self.issues.insert(issue.issue_id.clone(), issue);

        self.sign_event(
            now_utc,
            CivicEventKind::GroundIssueLifecycle.as_u16(),
            tags,
            content,
        )
    }

    fn sign_event(
        &self,
        created_at: i64,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
    ) -> Result<Nip01SignedEvent, CivicFfiError> {
        self.ensure_primary_if_vaulted()?;
        if let (Some(vault), Some(cloud_share), Some(pub_pkg)) = (
            &self.vault,
            &self.frostr_cloud_share_cache,
            &self.frostr_public_pkg,
        ) {
            let secrets = vault.primary_secrets()?;
            let dev_share =
                KeySharePackage::from_duress_bundle(secrets, pub_pkg.group_xonly_pubkey);
            let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
            return sign_frostr_2of2_nip01_event(
                &mut rng,
                &dev_share,
                cloud_share,
                pub_pkg,
                created_at,
                kind,
                tags,
                content,
            );
        }
        if self.vault.is_some() {
            return Err(CivicFfiError::StorageDuress {
                message: "FROSTR cloud share unavailable; use remote guardian split signing"
                    .to_string(),
            });
        }
        sign_ephemeral_nip01_event(&self.ephemeral_coldstart_sk, created_at, kind, tags, content)
    }
}

#[cfg(test)]
mod v41_privacy_e2ee_tests {
    use super::*;

    #[test]
    fn marmot_dm_room_epoch_rotation_and_private_follows_roundtrip() {
        let mut alice = CivicClientRuntime::new_cold_start("W148".into(), "tdr1v9q".into(), 64).unwrap();
        let mut bob = CivicClientRuntime::new_cold_start("W148".into(), "tdr1v9q".into(), 64).unwrap();
        let now = 1_767_200_000_i64;

        let (_kp_id, bob_kp_json) = bob.create_marmot_key_package(now).unwrap();
        let bob_kp_val: serde_json::Value = serde_json::from_str(&bob_kp_json).unwrap();
        let bob_pk = bob_kp_val["identity_xonly_pubkey_hex"].as_str().unwrap().to_string();

        let (room_id, ep1, _h1, _c1, welcome) = alice.create_marmot_dm_room(&bob_pk, &bob_kp_json, now).unwrap();
        assert!(room_id.starts_with("dm-"));
        assert_eq!(ep1, 1);
        let (bob_room_id, bob_ep1, _bh1, members) = bob.join_marmot_room_from_welcome(&welcome).unwrap();
        assert_eq!(bob_room_id, room_id);
        assert_eq!(bob_ep1, 1);
        assert_eq!(members, 2);

        let f1 = alice.encrypt_marmot_room_message(&room_id, "secret hello").unwrap();
        assert_eq!(bob.decrypt_marmot_room_message(&room_id, &f1).unwrap().1, "secret hello");

        // Rotate epoch for forward secrecy & post-compromise healing
        let (ep2, _h2, rot_commit) = alice.rotate_marmot_epoch(&room_id, now + 10).unwrap();
        assert_eq!(ep2, 2);
        let (bob_ep2, _) = bob.apply_marmot_commit(&room_id, &rot_commit, now + 10).unwrap();
        assert_eq!(bob_ep2, 2);

        // New message at epoch 2 decrypts; old epoch 1 frame MUST be rejected
        let f2 = alice.encrypt_marmot_room_message(&room_id, "post-rotation").unwrap();
        assert_eq!(bob.decrypt_marmot_room_message(&room_id, &f2).unwrap().1, "post-rotation");
        assert!(bob.decrypt_marmot_room_message(&room_id, &f1).is_err());

        // NIP-51 private follow list encrypt/decrypt roundtrip + reject cross-key & invalid pubkey
        let p1 = "a".repeat(64);
        let p2 = "b".repeat(64);
        let (ct, count) = alice.encrypt_private_follows(vec![p1.clone(), p2.clone(), p1.clone()]).unwrap();
        assert_eq!(count, 2);
        assert!(!ct.contains(&p1));
        assert_eq!(alice.decrypt_private_follows(&ct).unwrap(), vec![p1, p2]);
        assert!(bob.decrypt_private_follows(&ct).is_err());
        assert!(alice.encrypt_private_follows(vec!["not-a-pubkey".into()]).is_err());

        // Empty follow list roundtrip (unfollowing last account)
        let (empty_ct, empty_count) = alice.encrypt_private_follows(vec![]).unwrap();
        assert_eq!(empty_count, 0);
        assert!(alice.decrypt_private_follows(&empty_ct).unwrap().is_empty());

        // sign_privacy_event allowlist & zero plaintext 'p' tag guard for kind: 30000
        let signed_pf = alice
            .sign_privacy_event(
                30000,
                vec![vec!["d".into(), "sion-private-follows".into()]],
                ct.clone(),
                now,
            )
            .unwrap();
        verify_nip01_event(&signed_pf).unwrap();
        assert!(alice
            .sign_privacy_event(
                30000,
                vec![
                    vec!["d".into(), "sion-private-follows".into()],
                    vec!["p".into(), bob_pk.clone()],
                ],
                ct.clone(),
                now,
            )
            .is_err());
        assert!(alice
            .sign_privacy_event(30000, vec![], ct.clone(), now)
            .is_err());
        assert!(alice
            .sign_privacy_event(1, vec![], "nope".into(), now)
            .is_err());

        // kind: 444 must reject plaintext 'p' tag and deterministic 'dm-' room tags
        assert!(alice
            .sign_privacy_event(444, vec![vec!["p".into(), bob_pk.clone()]], "{}".into(), now)
            .is_err());
        assert!(alice
            .sign_privacy_event(444, vec![vec!["room".into(), room_id.clone()]], "{}".into(), now)
            .is_err());

        // Gift-wrapped 1:1 DM Welcome roundtrip via nip17_wrap_dm_self -> nip17_unwrap_dm_self
        let payload = serde_json::json!({
            "type": "sion_marmot_dm_welcome",
            "room_id": room_id,
            "welcome_frame": welcome,
        })
        .to_string();
        let wrap = alice.nip17_wrap_dm_self(&bob_pk, &payload, now).unwrap();
        assert_eq!(wrap.kind, 1059);
        let (sender_pk, unwrapped, _ts) = bob.nip17_unwrap_dm_self(&wrap).unwrap();
        assert_eq!(unwrapped, payload);
        assert_eq!(sender_pk.len(), 64);
    }

    #[test]
    fn wave_b_duress_wipe_and_distinct_marmot_slots() {
        let now = 1_767_240_000_i64;
        let mut rt = CivicClientRuntime::new_cold_start(
            "IN-KA-BLR-W148".to_string(),
            "tdr1v9q".to_string(),
            256,
        )
        .expect("cold start");
        rt.provision_citizen_vault_and_frostr("492817", "911000", 2)
            .expect("provision");
        let (kp1_id, _) = rt.create_marmot_key_package(now).expect("kp1");
        let (kp2_id, _) = rt.create_marmot_key_package(now + 1).expect("kp2");
        assert_ne!(kp1_id, kp2_id, "consecutive marmot key packages must use distinct HKDF slots");
        rt.relayed_over_lora_ids.insert("lora-1".to_string());

        // Trigger Duress PIN -> wipes sensitive runtime state and rejects mutations
        assert!(rt.frostr_public_pkg.is_some());
        let status = rt.unlock_vault_with_pin("911000", None).expect("duress unlock");
        assert!(status.primary_wiped);
        assert!(rt.frostr_public_pkg.is_none(), "duress wipe must clear frostr_public_pkg");
        assert!(rt.frostr_cloud_share_cache.is_none(), "duress wipe must clear frostr_cloud_share_cache");
        assert!(rt.marmot_key_packages.is_empty());
        assert!(rt.marmot_rooms.is_empty());
        assert!(rt.issues.is_empty());
        assert!(rt.relayed_over_lora_ids.is_empty());
        assert!(rt.pending_remote_signs.is_empty());
        assert!(rt.governor.manifest().paused_by_governor, "duress wipe must pause governor");
        assert!(rt.ensure_not_in_decoy_mode().is_err());

        // Locked-vault duress unlock from freshly imported snapshot MUST still expose revoke token once!
        let mut r_lock = CivicClientRuntime::new_cold_start("IN-KA-BLR-W148".to_string(), "tdr1v9q".to_string(), 256).unwrap();
        let (_npub, _cs, _sha, _sig, _words) = r_lock.provision_vault_from_secret(None, "492817", Some("911000"), 2).unwrap();
        let snap_for_lock = r_lock.export_vault_snapshot_json().unwrap();
        let mut imported_locked = CivicClientRuntime::new_cold_start("IN-KA-BLR-W148".to_string(), "tdr1v9q".to_string(), 256).unwrap();
        imported_locked.import_vault_snapshot_json(&snap_for_lock).unwrap();
        let lock_duress = imported_locked.unlock_vault_with_pin("911000", None).expect("locked duress unlock");
        assert_eq!(lock_duress.mode, "DECOY_READ_ONLY");
        assert!(lock_duress.guardian_auth_token_for_revoke.is_some(), "locked-vault duress unlock must return revoke token");
        let after_duress_snap = imported_locked.export_vault_snapshot_json().unwrap();
        assert!(!after_duress_snap.contains("\"duress_revoke_envelope\":{\""), "duress_revoke_envelope must be wiped after duress unlock");

        // Freshly imported locked vault also fails closed before PIN unlock
        let snap = {
            let mut r2 = CivicClientRuntime::new_cold_start("IN-KA-BLR-W148".to_string(), "tdr1v9q".to_string(), 256).unwrap();
            r2.provision_citizen_vault_and_frostr("492817", "911000", 2).unwrap();
            r2.export_vault_snapshot_json().unwrap()
        };
        let mut locked = CivicClientRuntime::new_cold_start("IN-KA-BLR-W148".to_string(), "tdr1v9q".to_string(), 256).unwrap();
        locked.import_vault_snapshot_json(&snap).unwrap();
        assert!(locked.ensure_not_in_decoy_mode().is_err());
    }

    #[test]
    fn sign_privacy_event_kind0_enforces_bounds_json_tags_and_lock_state() {
        let now = 1_767_240_000_i64;
        let mut rt = CivicClientRuntime::new_cold_start(
            "IN-KA-BLR-W148".to_string(),
            "tdr1v9q".to_string(),
            256,
        )
        .expect("cold start");
        rt.provision_citizen_vault_and_frostr("492817", "911000", 2)
            .expect("provision");
        let meta = r#"{"name":"Sira Network","display_name":"Sira Network","handle":"@siranetwork","nip05":"siranetwork@siranetwork.org"}"#;
        let ev = rt
            .sign_privacy_event(0, Vec::new(), meta.to_string(), now)
            .expect("valid kind:0");
        assert_eq!(ev.kind, 0);
        assert!(crate::nostr_event::verify_nip01_event(&ev).is_ok());

        // Non-empty tags -> fail
        assert!(rt
            .sign_privacy_event(0, vec![vec!["p".into(), "ab".repeat(32)]], meta.to_string(), now)
            .is_err());
        // Oversized (>4096 B) -> fail
        let big = format!(r#"{{"name":"{}"}}"#, "x".repeat(4100));
        assert!(rt.sign_privacy_event(0, Vec::new(), big, now).is_err());
        // Non-object / invalid JSON -> fail
        assert!(rt.sign_privacy_event(0, Vec::new(), "not-json".to_string(), now).is_err());
        assert!(rt.sign_privacy_event(0, Vec::new(), "[1,2,3]".to_string(), now).is_err());

        // Locked vault -> fail
        let snap = rt.export_vault_snapshot_json().unwrap();
        let mut locked = CivicClientRuntime::new_cold_start("IN-KA-BLR-W148".to_string(), "tdr1v9q".to_string(), 256).unwrap();
        locked.import_vault_snapshot_json(&snap).unwrap();
        assert!(locked.sign_privacy_event(0, Vec::new(), meta.to_string(), now).is_err());

        // Decoy mode -> fail
        rt.unlock_vault_with_pin("911000", None).unwrap();
        assert!(rt.sign_privacy_event(0, Vec::new(), meta.to_string(), now).is_err());
    }
}
