use bootstrap_cache_relay::CivicStrfryPolicyEngine;
use std::env;
use std::io::{self, BufRead, Read, Write};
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

    const MAX_POLICY_LINE_BYTES: usize = 1024 * 1024;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut in_lock = stdin.lock();
    let mut out_handle = stdout.lock();
    let mut raw_buf = Vec::with_capacity(4096);

    loop {
        raw_buf.clear();
        let mut reader = (&mut in_lock).take((MAX_POLICY_LINE_BYTES + 1) as u64);
        let n = match reader.read_until(b'\n', &mut raw_buf) {
            Ok(0) => break,
            Ok(bytes) => bytes,
            Err(_) => break,
        };
        if n > MAX_POLICY_LINE_BYTES {
            // Drain strictly through the first '\n' so subsequent valid JSONL events are never swallowed.
            while !raw_buf.ends_with(b"\n") {
                let avail = match in_lock.fill_buf() {
                    Ok([]) | Err(_) => break,
                    Ok(buf) => buf,
                };
                if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                    let consume_len = pos + 1;
                    in_lock.consume(consume_len);
                    break;
                }
                let consume_len = avail.len();
                in_lock.consume(consume_len);
            }
            writeln!(
                out_handle,
                r#"{{"id":"","action":"reject","msg":"blocked: input JSONL line exceeds 1 MiB"}}"#
            )?;
            out_handle.flush()?;
            continue;
        }
        let Ok(line) = std::str::from_utf8(&raw_buf) else {
            writeln!(
                out_handle,
                r#"{{"id":"","action":"reject","msg":"blocked: invalid UTF-8 JSONL"}}"#
            )?;
            out_handle.flush()?;
            continue;
        };
        let line = line.trim_end_matches(&['\r', '\n'][..]);
        if line.trim().is_empty() {
            continue;
        }
        match engine.evaluate_jsonl_line(line) {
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
