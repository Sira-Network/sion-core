//! # `civic-miniapp-sdk`
//!
//! Pure-Rust Wave 6 crate (`Sira/SION#61`, `UC-55B`, `UC-54`):
//! - `manifest`: BIP-340 signed `kind:33888` Mini-App manifest & SHA-256 bundle verifier.
//! - `sandbox`: Strict iframe sandbox/CSP policy & capability-gated `postMessage` RPC router
//!   (structurally excludes raw `nsec`, private key, and duress-vault access).
//! - `store_policy`: Multi-store build flavour compliance verifier (`civicPlay`, `civicFloss`,
//!   `civicFullOpen`, `ios-foreground`).

pub mod manifest;
pub mod sandbox;
pub mod store_policy;

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MiniAppError {
    #[error("invalid manifest or input: {0}")]
    Invalid(String),
    #[error("forbidden operation or policy violation: {0}")]
    Forbidden(String),
    #[error("cryptographic verification failed: {0}")]
    VerificationFailed(String),
    #[error("rate limit exceeded: {0}")]
    RateLimited(String),
}

pub(crate) fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn is_hex128(s: &str) -> bool {
    s.len() == 128 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn has_unsafe_display_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
    })
}

pub mod prelude {
    pub use crate::manifest::{
        manifest_signing_digest, sign_manifest, verify_manifest_and_bundle,
        verify_manifest_and_bundle_pinned, MiniAppManifest, MiniAppPermission, MAX_BUNDLE_BYTES,
        MINIAPP_MANIFEST_KIND,
    };
    pub use crate::sandbox::{
        validate_sandbox_attr, MiniAppBridgeRouter, MiniAppRpcRequest, MiniAppRpcDecision,
        MiniAppSandboxPolicy, MAX_RPC_BODY_BYTES, MAX_RPC_PER_MIN,
    };
    pub use crate::store_policy::{
        verify_flavour_compliance, FlavourArtifactInspection, MobileBuildFlavour,
    };
    pub use crate::MiniAppError;
}
