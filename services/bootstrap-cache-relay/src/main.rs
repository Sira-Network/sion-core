use bootstrap_cache_relay::CivicStrfryPolicyEngine;
use std::env;
use std::io::{self, BufRead, Write};
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if env::args().any(|a| a == "--self-check") {
        let _ = CivicStrfryPolicyEngine::new();
        println!("strfry-civic-policy self-check OK");
        return Ok(());
    }

    let mut engine = match env::var("STRFRY_POLICY_DB_PATH") {
        Ok(p) if !p.trim().is_empty() => CivicStrfryPolicyEngine::open_persistent(Path::new(&p))?,
        _ => CivicStrfryPolicyEngine::new(),
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out_handle = stdout.lock();

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }
        match engine.evaluate_jsonl_line(&line) {
            Ok(resp_jsonl) => {
                writeln!(out_handle, "{resp_jsonl}")?;
                out_handle.flush()?;
            }
            Err(err) => {
                eprintln!("strfry-civic-policy parse error: {err}");
                writeln!(
                    out_handle,
                    r#"{{"id":"","action":"reject","msg":"blocked: malformed input JSONL"}}"#
                )?;
                out_handle.flush()?;
            }
        }
    }
    Ok(())
}
