//! # `civic-ffi-core`
//!
//! Top-level orchestrator and FFI / WebAssembly facade for the 13-crate Nostr Civic V2 platform.

// UniFFI scaffolding must live at the crate root (it defines `crate::UniFfiTag`); the generated
// FFI shims need `unsafe`, so the deny lint is relaxed only when the feature is enabled.
#![cfg_attr(feature = "uniffi-bindings", allow(unsafe_code))]

#[cfg(feature = "uniffi-bindings")]
uniffi::setup_scaffolding!("civic_core");

pub mod diagnostics;
pub mod dto;
pub mod errors;
pub mod nostr_event;
pub mod runtime;
pub mod uniffi_bridge;
pub mod wasm_bridge;

pub mod prelude {
    pub use crate::dto::{
        DiagnosticsReportDto, EngineDiagnosticItemDto, MediaIntakeOutcomeDto,
        RtiAndSyndicationExportDto, SwarmTickOutcomeDto, UnlockStatusDto, WalletAndYieldSummaryDto,
    };
    pub use crate::errors::CivicFfiError;
    pub use crate::nostr_event::{
        compute_nip01_event_id, sign_ephemeral_nip01_event, sign_frostr_2of2_nip01_event,
        verify_nip01_event, Nip01SignedEvent,
    };
    pub use crate::runtime::{validate_endpoint_url, CivicClientRuntime};
    pub use crate::uniffi_bridge::{protocol_version, CivicFfiHandle};
    pub use crate::wasm_bridge::{dispatch_runtime_json_command, WebRpcCommand};
}
