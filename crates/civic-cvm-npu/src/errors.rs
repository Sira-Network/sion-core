use civic_swarm_governor::errors::GovernorError;
use civic_types::errors::CivicTypeError;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CvmNpuError {
    #[error("NIP-A0 voice note duration {duration_ms} ms exceeds 15,000 ms civic intake limit")]
    VoiceNoteTooLong { duration_ms: u32 },

    #[error("invalid NIP-A0 audio metadata: {0}")]
    InvalidVoiceMetadata(String),

    #[error("on-device NPU ASR inference failure: {0}")]
    AsrInferenceFailure(String),

    #[error("unknown ContextVM MCP tool '{0}'")]
    UnknownMcpTool(String),

    #[error("CEP-41 stream '{stream_id}' outbound buffer limit ({max_frames} frames) exceeded")]
    StreamOutboundBufferFull {
        stream_id: String,
        max_frames: usize,
    },

    #[error("CEP-41 stream '{0}' not found or closed due to staleness")]
    StreamNotFound(String),

    #[error("governor or CEP-8 payment gate rejected execution: {0}")]
    GovernorRejected(#[from] GovernorError),

    #[error("protocol type error: {0}")]
    ProtocolError(#[from] CivicTypeError),
}
