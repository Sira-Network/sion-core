use civic_miniapp_sdk::prelude::*;
use k256::schnorr::SigningKey;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

#[test]
fn self_attack_1_tampered_bundle_and_forged_signature() {
    let sk = SigningKey::from_slice(&[0x31; 32]).expect("sk");
    let rogue_sk = SigningKey::from_slice(&[0x32; 32]).expect("rogue");
    let bundle = b"<!doctype html><html><body>Ward Water Tracker</body></html>";
    let now = 1_766_041_200_i64;
    let base = MiniAppManifest {
        kind: MINIAPP_MANIFEST_KIND,
        app_id: "org.sira.ward-water".to_string(),
        version: "1.0.0".to_string(),
        name: "Ward Water Tracker".to_string(),
        bundle_sha256_hex: hex::encode(Sha256::digest(bundle)),
        bundle_size_bytes: bundle.len() as u64,
        permissions: vec![MiniAppPermission::ReadPublicFeed],
        developer_pubkey_hex: String::new(),
        issued_at_utc: now,
        expires_at_utc: now + 86_400,
        sig_hex: String::new(),
    };
    let signed = sign_manifest(&sk, base).expect("sign");
    assert!(verify_manifest_and_bundle(&signed, bundle, now).is_ok());

    // Tampered bundle rejected
    let mut bad = bundle.to_vec();
    bad[0] ^= 0x01;
    assert!(verify_manifest_and_bundle(&signed, &bad, now).is_err());

    // Forged signature rejected
    let mut forged = signed;
    let r_sig = sign_manifest(&rogue_sk, forged.clone()).expect("rsig");
    forged.sig_hex = r_sig.sig_hex;
    assert!(verify_manifest_and_bundle(&forged, bundle, now).is_err());
}

#[test]
fn self_attack_2_and_3_privilege_escalation_and_sandbox_escape() {
    let mut router = MiniAppBridgeRouter::default();
    let granted: HashSet<MiniAppPermission> = [MiniAppPermission::ReadPublicFeed].into_iter().collect();
    let now = 1_766_041_200_i64;

    // Allowed read works on opaque null origin
    let ok_req = br#"{"id":"1","method":"feed.list_public","params":{}}"#;
    assert!(router.dispatch("org.sira.water", "null", &granted, ok_req, now).is_ok());

    // Spoofed non-null origin rejected
    assert!(router.dispatch("org.sira.water", "https://evil.example", &granted, ok_req, now).is_err());

    // Escalation to signing without permission rejected
    let sign_req = br#"{"id":"2","method":"event.request_sign","params":{}}"#;
    assert!(router.dispatch("org.sira.water", "null", &granted, sign_req, now).is_err());

    // Forbidden nsec / duress methods ALWAYS rejected even with all permissions
    for bad_method in ["export_nsec", "get_private_key", "read_duress_pin", "wipe_vault"] {
        let raw = format!(r#"{{"id":"x","method":"{bad_method}","params":{{}}}}"#);
        assert!(router.dispatch("org.sira.water", "null", &granted, raw.as_bytes(), now).is_err());
    }

    // Sandbox escapes rejected
    assert!(validate_sandbox_attr(MiniAppSandboxPolicy::iframe_sandbox_attr()).is_ok());
    assert!(validate_sandbox_attr("allow-scripts allow-same-origin").is_err());
    assert!(validate_sandbox_attr("allow-scripts allow-top-navigation").is_err());
    assert!(validate_sandbox_attr("allow-scripts unsafe-eval").is_err());
}

#[test]
fn self_attack_4_flavour_bleed_rejected() {
    // civicPlay rejects FGS dataSync, REQUEST_IGNORE_BATTERY_OPTIMIZATIONS & micro-relay service
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::CivicPlay),
        android_manifest_xml: r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="http://schemas.android.com/tools"><uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" /></manifest>"#,
        ..Default::default()
    }).is_err());
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::CivicPlay),
        android_manifest_xml: r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="http://schemas.android.com/tools"><uses-permission android:name="android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" /></manifest>"#,
        ..Default::default()
    }).is_err());
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::CivicPlay),
        android_manifest_xml: r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="http://schemas.android.com/tools"><uses-permission android:name="android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" tools:node="remove" /></manifest>"#,
        ..Default::default()
    }).is_ok());
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::CivicPlay),
        android_manifest_xml: r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="http://schemas.android.com/tools"><uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" tools:node="remove" /></manifest>"#,
        ..Default::default()
    }).is_ok());

    // Comment-spoofed & same-line active+remove bypasses rejected on civicPlay
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::CivicPlay),
        android_manifest_xml: r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="http://schemas.android.com/tools"><uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" /><!-- tools:node="remove" --></manifest>"#,
        ..Default::default()
    }).is_err());
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::CivicPlay),
        android_manifest_xml: r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="http://schemas.android.com/tools"><uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" /><uses-permission android:name="android.permission.VIBRATE" tools:node="remove" /></manifest>"#,
        ..Default::default()
    }).is_err());

    // civicFloss rejects Firebase / GMS
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::CivicFloss),
        dependencies_text: "implementation(\"com.google.firebase:firebase-messaging:24.0.0\")",
        ..Default::default()
    }).is_err());

    // iosForeground rejects unauthorized background modes & unclosed array
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::IosForeground),
        ios_info_plist_xml: "<plist><dict><key>UIBackgroundModes</key><array><string>remote-notification</string></array></dict></plist>",
        ..Default::default()
    }).is_err());
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::IosForeground),
        ios_info_plist_xml: "<plist><dict><key>UIBackgroundModes</key><array><string>processing</string></dict></plist>",
        ..Default::default()
    }).is_err());
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::IosForeground),
        ios_info_plist_xml: "<plist><dict><key>UIBackgroundModes</key><array><string>processing</string></array></dict></plist>",
        ..Default::default()
    }).is_ok());

    // Manifest validation: leading '-', duplicate perms, bad sig length rejected
    let sk = SigningKey::from_slice(&[0x33; 32]).expect("sk");
    let now = 1_766_041_200_i64;
    let body = b"hi";
    let sha = hex::encode(Sha256::digest(body));
    let mut bad_id = MiniAppManifest {
        kind: MINIAPP_MANIFEST_KIND,
        app_id: "-leading".to_string(),
        version: "1.0.0".to_string(),
        name: "Test".to_string(),
        bundle_sha256_hex: sha.clone(),
        bundle_size_bytes: body.len() as u64,
        permissions: vec![MiniAppPermission::ReadPublicFeed],
        developer_pubkey_hex: String::new(),
        issued_at_utc: now,
        expires_at_utc: now + 3600,
        sig_hex: String::new(),
    };
    assert!(sign_manifest(&sk, bad_id.clone()).is_err());
    bad_id.app_id = "org.sira.ok".to_string();
    bad_id.permissions = vec![MiniAppPermission::ReadPublicFeed, MiniAppPermission::ReadPublicFeed];
    assert!(sign_manifest(&sk, bad_id.clone()).is_err());
    bad_id.permissions = vec![MiniAppPermission::ReadPublicFeed];
    let mut signed_ok = sign_manifest(&sk, bad_id).expect("ok");
    signed_ok.sig_hex = "aa".repeat(32); // 64 hex, not 128
    assert!(verify_manifest_and_bundle(&signed_ok, body, now).is_err());
}

#[test]
fn wave17_xml_entity_bypass_and_pinned_signer() {
    // 1. XML entity encoding of forbidden token MUST be rejected by roxmltree DOM parser
    let entity_manifest = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="http://schemas.android.com/tools">
        <uses-permission android:name="android.permission.&#x46;OREGROUND_SERVICE_DATA_SYNC"/>
    </manifest>"#;
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::CivicPlay),
        android_manifest_xml: entity_manifest,
        ios_info_plist_xml: "",
        dependencies_text: "",
    })
    .is_err());

    // 2. Fake tools:node='remove' inside unrelated attribute MUST NOT exempt element
    let fake_remove_manifest = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
        <uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" android:label="tools:node='remove'"/>
    </manifest>"#;
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::CivicPlay),
        android_manifest_xml: fake_remove_manifest,
        ios_info_plist_xml: "",
        dependencies_text: "",
    })
    .is_err());

    // 3. iOS Info.plist entity-encoded disallowed background mode MUST be rejected
    let plist_entity = r#"<plist version="1.0"><dict>
        <key>UIBackgroundModes</key>
        <array><string>vo&#x69;p</string></array>
    </dict></plist>"#;
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::IosForeground),
        android_manifest_xml: "",
        ios_info_plist_xml: plist_entity,
        dependencies_text: "",
    })
    .is_err());

    // 4. iOS Info.plist allowed mode with attribute works accurately; trailing <key> & comment-split rejected
    let plist_ok = r#"<plist version="1.0"><dict>
        <key>UIBackgroundModes</key>
        <array><string xml:lang="en">processing</string></array>
    </dict></plist>"#;
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::IosForeground),
        android_manifest_xml: "",
        ios_info_plist_xml: plist_ok,
        dependencies_text: "",
    })
    .is_ok());
    let plist_odd = r#"<plist><dict><key>Foo</key><string>bar</string><key>UIBackgroundModes</key></dict></plist>"#;
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::IosForeground),
        ios_info_plist_xml: plist_odd,
        ..Default::default()
    })
    .is_err());
    let plist_comment = r#"<plist><dict><key>UI<!--x-->BackgroundModes</key><array><string>processing</string></array></dict></plist>"#;
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::IosForeground),
        ios_info_plist_xml: plist_comment,
        ..Default::default()
    })
    .is_err());
    let fake_tools_ns = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="https://evil.example/tools">
        <uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" tools:node="remove"/>
    </manifest>"#;
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::CivicPlay),
        android_manifest_xml: fake_tools_ns,
        ..Default::default()
    })
    .is_err());
    let root_remove = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="http://schemas.android.com/tools" tools:node="remove">
        <uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC"/>
    </manifest>"#;
    assert!(verify_flavour_compliance(&FlavourArtifactInspection {
        flavour: Some(MobileBuildFlavour::CivicPlay),
        android_manifest_xml: root_remove,
        ..Default::default()
    })
    .is_err());

    // 5. Pinned developer pubkey check rejects valid signature from untrusted signer
    let sk = SigningKey::from_slice(&[0x88; 32]).expect("sk");
    let now = 1_766_041_200_i64;
    let body = b"console.log('hi')";
    let m = MiniAppManifest {
        kind: MINIAPP_MANIFEST_KIND,
        app_id: "org.sion.w17".to_string(),
        name: "W17 App".to_string(),
        version: "1.0.0".to_string(),
        bundle_sha256_hex: hex::encode(Sha256::digest(body)),
        bundle_size_bytes: body.len() as u64,
        permissions: vec![MiniAppPermission::ReadPublicFeed],
        issued_at_utc: now - 10,
        expires_at_utc: now + 3600,
        developer_pubkey_hex: String::new(),
        sig_hex: String::new(),
    };
    let signed = sign_manifest(&sk, m).expect("sign");
    assert!(verify_manifest_and_bundle(&signed, body, now).is_ok());
    let untrusted: std::collections::HashSet<String> = ["ff".repeat(32)].into_iter().collect();
    assert!(verify_manifest_and_bundle_pinned(&signed, body, &untrusted, now).is_err());
    let empty: std::collections::HashSet<String> = std::collections::HashSet::new();
    assert!(verify_manifest_and_bundle_pinned(&signed, body, &empty, now).is_err());
    let trusted: std::collections::HashSet<String> = [signed.developer_pubkey_hex.clone()].into_iter().collect();
    assert!(verify_manifest_and_bundle_pinned(&signed, body, &trusted, now).is_ok());
}
