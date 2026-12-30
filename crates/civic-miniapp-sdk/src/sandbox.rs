//! Sandboxed iframe/CSP Policy & Capability-Gated `postMessage` Bridge Router (`UC-55B`).

use crate::manifest::MiniAppPermission;
use crate::MiniAppError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub const MAX_RPC_BODY_BYTES: usize = 64 * 1024;
pub const MAX_RPC_PER_MIN: u32 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MiniAppSandboxPolicy;

impl MiniAppSandboxPolicy {
    /// Strict opaque-origin iframe sandbox attribute (NEVER includes `allow-same-origin`).
    pub const fn iframe_sandbox_attr() -> &'static str {
        "allow-scripts"
    }

    /// Strict CSP header injected into every Mini-App container document.
    pub const fn csp_header() -> &'static str {
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; connect-src 'none'"
    }
}

/// Validates any requested `iframe` `sandbox` attribute, failing closed on escape tokens.
pub fn validate_sandbox_attr(attr: &str) -> Result<(), MiniAppError> {
    let tokens: HashSet<&str> = attr.split_ascii_whitespace().collect();
    if tokens.contains("allow-same-origin") {
        return Err(MiniAppError::Forbidden(
            "allow-same-origin is forbidden inside Mini-App sandboxes".to_string(),
        ));
    }
    if tokens.contains("allow-top-navigation")
        || tokens.contains("allow-top-navigation-by-user-activation")
        || tokens.contains("allow-popups-to-escape-sandbox")
    {
        return Err(MiniAppError::Forbidden(
            "top-navigation / popup sandbox escape tokens are forbidden".to_string(),
        ));
    }
    if attr.to_ascii_lowercase().contains("unsafe-eval") {
        return Err(MiniAppError::Forbidden("unsafe-eval is forbidden".to_string()));
    }
    if tokens.iter().any(|t| *t != "allow-scripts") {
        return Err(MiniAppError::Forbidden(
            "only allow-scripts is permitted in Mini-App iframe sandbox".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiniAppRpcRequest {
    pub id: String,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MiniAppRpcDecision {
    Allowed {
        required_permission: MiniAppPermission,
        requires_user_prompt: bool,
    },
}

fn required_permission_for_method(method: &str) -> Result<(MiniAppPermission, bool), MiniAppError> {
    match method {
        "export_nsec" | "get_private_key" | "read_duress_pin" | "wipe_vault"
        | "raw_sign_without_prompt" | "get_vault_snapshot" => Err(MiniAppError::Forbidden(
            "method permanently forbidden in Mini-App sandbox".to_string(),
        )),
        "feed.list_public" => Ok((MiniAppPermission::ReadPublicFeed, false)),
        "ward.get_coarse_geo" => Ok((MiniAppPermission::ReadWardGeo, false)),
        "report.open_draft" => Ok((MiniAppPermission::RequestCivicReportDraft, true)),
        "event.request_sign" => Ok((MiniAppPermission::RequestSignedEventPrompt, true)),
        "storage.get" | "storage.set" => Ok((MiniAppPermission::LocalAppStorage, false)),
        _ => Err(MiniAppError::Forbidden(format!(
            "unknown or disallowed Mini-App RPC method: {method}"
        ))),
    }
}

#[derive(Debug, Default)]
pub struct MiniAppBridgeRouter {
    rate_buckets: HashMap<String, (i64, u32)>,
}

impl MiniAppBridgeRouter {
    pub fn dispatch(
        &mut self,
        app_id: &str,
        message_origin: &str,
        granted_permissions: &HashSet<MiniAppPermission>,
        raw_payload: &[u8],
        now_utc: i64,
    ) -> Result<(MiniAppRpcRequest, MiniAppRpcDecision), MiniAppError> {
        if app_id.trim().is_empty() || app_id.len() > 64 {
            return Err(MiniAppError::Invalid("app_id must be 1..=64 bytes".to_string()));
        }
        if message_origin != "null" {
            return Err(MiniAppError::Forbidden(
                "Mini-App postMessage origin must be opaque 'null'".to_string(),
            ));
        }
        if raw_payload.len() > MAX_RPC_BODY_BYTES {
            return Err(MiniAppError::Invalid("RPC payload exceeds 64 KiB cap".to_string()));
        }
        let req: MiniAppRpcRequest = serde_json::from_slice(raw_payload)
            .map_err(|_| MiniAppError::Invalid("malformed Mini-App RPC JSON".to_string()))?;
        if req.id.trim().is_empty() || req.id.len() > 64 {
            return Err(MiniAppError::Invalid("RPC id must be 1..=64 bytes".to_string()));
        }
        let (perm, needs_prompt) = required_permission_for_method(&req.method)?;
        if !granted_permissions.contains(&perm) {
            return Err(MiniAppError::Forbidden(format!(
                "Mini-App '{app_id}' lacks required permission '{}'",
                perm.as_str()
            )));
        }
        let window = now_utc.div_euclid(60);
        if self.rate_buckets.len() >= 1024 && !self.rate_buckets.contains_key(app_id) {
            self.rate_buckets.retain(|_, (w, _)| *w == window);
            if self.rate_buckets.len() >= 1024 {
                return Err(MiniAppError::RateLimited("global Mini-App rate table full".to_string()));
            }
        }
        let entry = self
            .rate_buckets
            .entry(app_id.to_string())
            .or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        if entry.1 >= MAX_RPC_PER_MIN {
            return Err(MiniAppError::RateLimited(
                "per-app RPC limit (60/min) exceeded".to_string(),
            ));
        }
        entry.1 += 1;
        Ok((
            req,
            MiniAppRpcDecision::Allowed {
                required_permission: perm,
                requires_user_prompt: needs_prompt,
            },
        ))
    }
}
