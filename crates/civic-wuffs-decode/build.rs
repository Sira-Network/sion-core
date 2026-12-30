use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

const WUFFS_V04_SHA256: &str =
    "5b2475dcc2488cace29dc9e62d94b509c2176b8a5e0529387c8c4d369784ad6b";

fn main() {
    let wuffs_path = Path::new("vendor/wuffs-v0.4.c");
    let shim_path = Path::new("csrc/wuffs_shim.c");
    println!("cargo:rerun-if-changed={}", wuffs_path.display());
    println!("cargo:rerun-if-changed={}", shim_path.display());

    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_arch == "wasm32" {
        return;
    }

    let raw = fs::read(wuffs_path)
        .expect("missing vendor/wuffs-v0.4.c (expected pinned google/wuffs release)");
    let got_hex = Sha256::digest(&raw)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(
        got_hex, WUFFS_V04_SHA256,
        "vendor/wuffs-v0.4.c SHA-256 mismatch: expected {WUFFS_V04_SHA256}, got {got_hex}"
    );

    cc::Build::new()
        .file(shim_path)
        .include("vendor")
        .opt_level(2)
        .flag_if_supported("-Wno-unused-function")
        .flag_if_supported("-Wno-unused-parameter")
        .compile("sion_wuffs_shim");
}
