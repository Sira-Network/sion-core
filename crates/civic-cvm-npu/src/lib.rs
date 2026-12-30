//! # `civic-cvm-npu`
//!
//! Mobile Edge AI & **ContextVM** (`CEP-6`, `CEP-8`, `CEP-15`, `CEP-41`) runtime:
//! - **22-Language `IndicASR` Voice-to-Ticket Pipeline (`NIP-A0` `kind: 1222`)**: Validates
//!   `<= 15s` vernacular citizen voice notes, runs quantized on-device ASR + multilingual
//!   intent extraction, and maps ground complaints directly to verified `LegalRegister`
//!   statutory `rule_id`s and structured `kind: 30880` `GroundIssueRecord` drafts.
//! - **ContextVM Edge Worker**: Exposes hardware-governed MCP JSON-RPC 2.0 tools paid via
//!   idempotent `CEP-8` Cashu Nutzaps and streams pre-ranked neighborhood feeds via `CEP-41`
//!   open-ended streams with strict outbound buffer backpressure & stale-session eviction.

pub mod cvm_server;
pub mod errors;
pub mod indic_voice_intake;
pub mod sira_mcp_pool;

pub mod prelude {
    pub use crate::cvm_server::{
        Cep6ServerAnnouncement, Cep15ToolDescriptor, Cep41BoundedStreamManager,
        ContextVmEdgeServer, McpJsonRpcRequest, McpJsonRpcResponse,
    };
    pub use crate::errors::CvmNpuError;
    pub use crate::indic_voice_intake::{
        classify_vernacular_transcript_to_rule, draft_issue_from_voice_complaint,
        DeterministicRuleBasedAsrMock, IndicLanguage, NipA0VoiceComplaint, OnDeviceAsrEngine,
        TranscriptHintAsrEngine, VoiceTranscriptionResult, MAX_TRANSCRIPT_CHARS,
        MAX_VOICE_AUDIO_BYTES, MAX_VOICE_NOTE_DURATION_MS,
    };
    pub use crate::sira_mcp_pool::{
        count_leading_zero_bits, verify_contextvm_dos_gate, EffectivenessRecord,
        GazetteSummaryRecord, SiraReplicaEndpoint, SiraReplicaPool, StatuteRecord, Vault2EdgeMcp,
        FAILOVER_LATENCY_MS,
    };
}
