//! Fast CLI wrapper for Sira Vault 1 Reed-Solomon erasure coding (`sira-rs-codec`).
//!
//! Usage:
//!   sira-rs-codec encode --k 20 --n 35 --in <file> --out-dir <dir>
//!   sira-rs-codec decode --k 20 --n 35 --orig-len <N> --in-dir <dir> --out <file>

use civic_media_blossom::rs_erasure::{encode_shards_rs, reconstruct_shards_rs};
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn arg_val(args: &[String], flag: &str) -> Result<String, String> {
    let pos = args
        .iter()
        .position(|a| a == flag)
        .ok_or_else(|| format!("missing required flag {flag}"))?;
    args.get(pos + 1)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let k: usize = arg_val(&args, "--k")?
        .parse()
        .map_err(|_| "invalid --k integer".to_string())?;
    let n: usize = arg_val(&args, "--n")?
        .parse()
        .map_err(|_| "invalid --n integer".to_string())?;
    if n <= k || k == 0 {
        return Err("require 0 < k < n".to_string());
    }
    let parity = n - k;

    match cmd {
        "encode" => {
            let in_file = arg_val(&args, "--in")?;
            let out_dir = arg_val(&args, "--out-dir")?;
            let data = fs::read(&in_file).map_err(|e| format!("read {in_file}: {e}"))?;
            let shards = encode_shards_rs(&data, k, parity)?;
            fs::create_dir_all(&out_dir).map_err(|e| format!("mkdir {out_dir}: {e}"))?;
            for (i, shard) in shards.iter().enumerate() {
                let path = Path::new(&out_dir).join(format!("shard_{i:03}.bin"));
                fs::write(&path, shard).map_err(|e| format!("write {}: {e}", path.display()))?;
            }
            println!(
                "{{\"ok\":true,\"k\":{k},\"n\":{n},\"orig_len\":{},\"shard_len\":{}}}",
                data.len(),
                shards.first().map(Vec::len).unwrap_or(0)
            );
            Ok(())
        }
        "decode" => {
            let orig_len: usize = arg_val(&args, "--orig-len")?
                .parse()
                .map_err(|_| "invalid --orig-len integer".to_string())?;
            let in_dir = arg_val(&args, "--in-dir")?;
            let out_file = arg_val(&args, "--out")?;
            let mut slots: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
            for i in 0..n {
                let path = Path::new(&in_dir).join(format!("shard_{i:03}.bin"));
                if path.is_file() {
                    let bytes =
                        fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
                    slots.push(Some(bytes));
                } else {
                    slots.push(None);
                }
            }
            let recovered = reconstruct_shards_rs(&slots, k, parity, orig_len)?;
            fs::write(&out_file, &recovered).map_err(|e| format!("write {out_file}: {e}"))?;
            println!(
                "{{\"ok\":true,\"k\":{k},\"n\":{n},\"recovered_bytes\":{}}}",
                recovered.len()
            );
            Ok(())
        }
        _ => Err("usage: sira-rs-codec <encode|decode> --k K --n N ...".to_string()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
