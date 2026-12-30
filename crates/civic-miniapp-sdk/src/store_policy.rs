//! Multi-Store Mobile Build Flavour Compliance Policy (`UC-54`, `UC-55B`).

use crate::MiniAppError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileBuildFlavour {
    CivicPlay,
    CivicFloss,
    CivicFullOpen,
    IosForeground,
}

#[derive(Debug, Clone, Default)]
pub struct FlavourArtifactInspection<'a> {
    pub flavour: Option<MobileBuildFlavour>,
    pub android_manifest_xml: &'a str,
    pub dependencies_text: &'a str,
    pub ios_info_plist_xml: &'a str,
}

const PLAY_FORBIDDEN_TOKENS: &[&str] = &[
    "FOREGROUND_SERVICE_DATA_SYNC",
    "FOREGROUND_SERVICE_MEDIA_PROCESSING",
    "FOREGROUND_SERVICE_CONNECTED_DEVICE",
    "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "CivicMicroRelayForegroundService",
    "blossom_s3_cdn",
];

const FLOSS_FORBIDDEN_SDKS: &[&str] = &[
    "com.google.firebase",
    "com.google.android.gms",
    "com.crashlytics",
    "com.appsflyer",
    "com.facebook.appevents",
];

const IOS_ALLOWED_BG_MODES: &[&str] = &[
    "processing",
    "bluetooth-central",
    "bluetooth-peripheral",
];

const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";
const TOOLS_NS: &str = "http://schemas.android.com/tools";

fn has_remove_attr(node: roxmltree::Node<'_, '_>) -> bool {
    node.attributes().any(|a| {
        a.name() == "node"
            && a.value().trim() == "remove"
            && a.namespace() == Some(TOOLS_NS)
    })
}

fn is_removed_or_descendant(node: roxmltree::Node<'_, '_>) -> bool {
    node.ancestors().any(|a| a.is_element() && has_remove_attr(a))
}

fn element_text_strict(node: roxmltree::Node<'_, '_>) -> Result<String, MiniAppError> {
    let mut out = String::new();
    for ch in node.children() {
        if ch.is_comment() {
            return Err(MiniAppError::Invalid(
                "XML comments forbidden inside plist key/string values".to_string(),
            ));
        }
        if let Some(t) = ch.text() {
            out.push_str(t);
        } else if ch.is_element() {
            return Err(MiniAppError::Invalid(
                "unexpected nested element inside plist key/string".to_string(),
            ));
        }
    }
    Ok(out.trim().to_string())
}

fn contains_play_forbidden(text: &str) -> Option<&'static str> {
    PLAY_FORBIDDEN_TOKENS.iter().copied().find(|tok| text.contains(tok))
}

/// Verifies a build flavour artifact manifest & dependency list fail-closed using strict XML DOM parsing (`roxmltree`).
pub fn verify_flavour_compliance(
    art: &FlavourArtifactInspection<'_>,
) -> Result<(), MiniAppError> {
    let flavour = art
        .flavour
        .ok_or_else(|| MiniAppError::Invalid("missing build flavour".to_string()))?;
    match flavour {
        MobileBuildFlavour::CivicPlay => {
            let doc = roxmltree::Document::parse(art.android_manifest_xml)
                .map_err(|e| MiniAppError::Invalid(format!("invalid AndroidManifest XML: {e}")))?;
            for node in doc.descendants() {
                if node.is_element() {
                    if has_remove_attr(node) && matches!(node.tag_name().name(), "manifest" | "application") {
                        return Err(MiniAppError::Forbidden(
                            "civicPlay manifest must not apply tools:node=\"remove\" to <manifest> or <application>".to_string(),
                        ));
                    }
                    if is_removed_or_descendant(node) {
                        continue;
                    }
                    if let Some(tok) = contains_play_forbidden(node.tag_name().name()) {
                        return Err(MiniAppError::Forbidden(format!(
                            "civicPlay flavour must not declare '{tok}'"
                        )));
                    }
                    for attr in node.attributes() {
                        if let Some(tok) = contains_play_forbidden(attr.name())
                            .or_else(|| contains_play_forbidden(attr.value()))
                        {
                            return Err(MiniAppError::Forbidden(format!(
                                "civicPlay flavour must not declare '{tok}'"
                            )));
                        }
                    }
                } else if node.is_text() {
                    if is_removed_or_descendant(node) {
                        continue;
                    }
                    if let Some(t) = node.text() {
                        if let Some(tok) = contains_play_forbidden(t) {
                            return Err(MiniAppError::Forbidden(format!(
                                "civicPlay flavour must not declare '{tok}'"
                            )));
                        }
                    }
                }
            }
            for tok in PLAY_FORBIDDEN_TOKENS {
                if art.dependencies_text.contains(tok) {
                    return Err(MiniAppError::Forbidden(format!(
                        "civicPlay dependencies must not include '{tok}'"
                    )));
                }
            }
            Ok(())
        }
        MobileBuildFlavour::CivicFloss => {
            let deps_lc = art.dependencies_text.to_ascii_lowercase();
            for sdk in FLOSS_FORBIDDEN_SDKS {
                if deps_lc.contains(sdk) {
                    return Err(MiniAppError::Forbidden(format!(
                        "civicFloss (F-Droid) must not include proprietary SDK '{sdk}'"
                    )));
                }
            }
            Ok(())
        }
        MobileBuildFlavour::CivicFullOpen => {
            let doc = roxmltree::Document::parse(art.android_manifest_xml)
                .map_err(|e| MiniAppError::Invalid(format!("invalid AndroidManifest XML: {e}")))?;
            let has_active_fgs = doc.descendants().any(|node| {
                if !node.is_element() || is_removed_or_descendant(node) {
                    return false;
                }
                let tag = node.tag_name().name();
                if tag == "uses-permission" {
                    node.attributes().any(|a| {
                        a.name() == "name"
                            && a.namespace() == Some(ANDROID_NS)
                            && a.value().trim() == "android.permission.FOREGROUND_SERVICE_DATA_SYNC"
                    })
                } else if tag == "service" {
                    node.attributes().any(|a| {
                        a.name() == "foregroundServiceType"
                            && a.namespace() == Some(ANDROID_NS)
                            && a.value().split('|').any(|part| part.trim() == "dataSync")
                    })
                } else {
                    false
                }
            });
            if !has_active_fgs {
                return Err(MiniAppError::Invalid(
                    "civicFullOpen requires active Android 15 dataSync FGS declaration".to_string(),
                ));
            }
            Ok(())
        }
        MobileBuildFlavour::IosForeground => {
            let doc = roxmltree::Document::parse(art.ios_info_plist_xml)
                .map_err(|e| MiniAppError::Invalid(format!("invalid Info.plist XML: {e}")))?;
            for dict in doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "dict") {
                let mut children = dict.children().filter(|n| n.is_element());
                while let Some(k) = children.next() {
                    if k.tag_name().name() != "key" {
                        return Err(MiniAppError::Invalid(
                            "malformed Info.plist <dict>: expected <key> element".to_string(),
                        ));
                    }
                    let Some(val) = children.next() else {
                        return Err(MiniAppError::Invalid(
                            "malformed Info.plist <dict>: trailing <key> without value".to_string(),
                        ));
                    };
                    if val.tag_name().name() == "key" {
                        return Err(MiniAppError::Invalid(
                            "malformed Info.plist <dict>: consecutive <key> elements".to_string(),
                        ));
                    }
                    let key_name = element_text_strict(k)?;
                    if key_name == "UIBackgroundModes" {
                        if val.tag_name().name() != "array" {
                            return Err(MiniAppError::Invalid(
                                "malformed UIBackgroundModes: expected <array>".to_string(),
                            ));
                        }
                        for item in val.children().filter(|n| n.is_element()) {
                            if item.tag_name().name() != "string" {
                                return Err(MiniAppError::Invalid(
                                    "malformed UIBackgroundModes: expected <string> item".to_string(),
                                ));
                            }
                            let mode = element_text_strict(item)?;
                            if !IOS_ALLOWED_BG_MODES.contains(&mode.as_str()) {
                                return Err(MiniAppError::Forbidden(format!(
                                    "disallowed iOS UIBackgroundModes entry '{mode}'"
                                )));
                            }
                        }
                    }
                }
            }
            Ok(())
        }
    }
}
