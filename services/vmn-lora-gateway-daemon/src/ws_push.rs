//! Minimal zero-dependency RFC 6455 WebSocket publisher (`unsafe_code = "forbid"`)
//! pushing spooled `kind: 30880` Nostr events from `vmn-lora-gateway-daemon` to `VMN_RELAY_URL`.
//! Uses bounded line reads (no OOM), control-char URL checks, `Ping`/`Close` handling,
//! continuation frame reassembly, and a total wall-clock reply deadline.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const MAX_WS_HEADER_BYTES: usize = 8_192;
const MAX_WS_LINE_BYTES: usize = 2_048;
const MAX_WS_REPLY_BYTES: u64 = 16_384;
const MAX_REPLY_FRAMES: usize = 16;
const WS_MAGIC_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Parses `ws://host:port/path` into `(host_header, connect_addr, path)`.
pub fn parse_ws_url(url: &str) -> Result<(String, String, String), String> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err("VMN_RELAY_URL contains forbidden control or whitespace characters".to_string());
    }
    let rest = url
        .strip_prefix("ws://")
        .ok_or_else(|| "VMN_RELAY_URL must start with ws:// inside cluster".to_string())?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err("empty relay host".to_string());
    }
    let connect_addr = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    Ok((authority.to_string(), connect_addr, path))
}

fn read_line_bounded<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::with_capacity(max_bytes.min(256));
    let n = reader
        .take((max_bytes as u64).saturating_add(1))
        .read_until(b'\n', &mut buf)
        .map_err(|e| e.to_string())?;
    if n > max_bytes || buf.len() > max_bytes {
        return Err(format!("ws header line exceeds {max_bytes} B cap"));
    }
    String::from_utf8(buf).map_err(|_| "ws header line not valid UTF-8".to_string())
}

fn compute_ws_accept(ws_key: &str) -> String {
    let mut input = Vec::with_capacity(ws_key.len() + WS_MAGIC_GUID.len());
    input.extend_from_slice(ws_key.as_bytes());
    input.extend_from_slice(WS_MAGIC_GUID.as_bytes());
    BASE64.encode(sha1_fips180(&input))
}

/// Connects to `ws_url`, validates HTTP `101` + `Sec-WebSocket-Accept`, sends `["EVENT", <ev>]`,
/// handles `Ping`/`NOTICE`/continuation frames, and waits for `["OK", "<id>", true, ...]`.
pub fn push_nostr_event_ws(ws_url: &str, event_json: &str, event_id: &str) -> Result<(), String> {
    let (host, addr, path) = parse_ws_url(ws_url)?;
    let deadline = Instant::now() + Duration::from_secs(6);
    let stream = TcpStream::connect(&addr).map_err(|e| format!("ws connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut writer = stream;

    let mut key_raw = [0_u8; 16];
    getrandom::fill(&mut key_raw).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let ws_key = BASE64.encode(key_raw);
    let expected_accept = compute_ws_accept(&ws_key);

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    writer.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())?;

    let status_line = read_line_bounded(&mut reader, MAX_WS_LINE_BYTES)?;
    let mut total_hdr = status_line.len();
    if !status_line.starts_with("HTTP/1.1 101 ") && !status_line.starts_with("HTTP/1.0 101 ") {
        return Err(format!("ws upgrade rejected: {}", status_line.trim()));
    }
    let mut got_accept = false;
    loop {
        if Instant::now() >= deadline {
            return Err("ws upgrade deadline exceeded".to_string());
        }
        let line = read_line_bounded(&mut reader, MAX_WS_LINE_BYTES)?;
        let n = line.len();
        total_hdr = total_hdr.saturating_add(n);
        if total_hdr > MAX_WS_HEADER_BYTES {
            return Err("ws headers exceed 8 KiB cap".to_string());
        }
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-accept")
                && v.trim() == expected_accept
            {
                got_accept = true;
            }
        }
    }
    if !got_accept {
        return Err("ws upgrade missing or invalid Sec-WebSocket-Accept".to_string());
    }

    let frame_json = format!(r#"["EVENT",{event_json}]"#);
    write_masked_frame(&mut writer, 0x1, frame_json.as_bytes())?;

    let mut frag_buf = Vec::new();
    let mut in_text_frag = false;
    for _ in 0..MAX_REPLY_FRAMES {
        if Instant::now() >= deadline {
            return Err("ws OK reply deadline exceeded".to_string());
        }
        let mut hdr = [0_u8; 2];
        reader.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len_u64: u64 = match hdr[1] & 0x7F {
            126 => {
                let mut ext = [0_u8; 2];
                reader.read_exact(&mut ext).map_err(|e| e.to_string())?;
                u64::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0_u8; 8];
                reader.read_exact(&mut ext).map_err(|e| e.to_string())?;
                u64::from_be_bytes(ext)
            }
            n => u64::from(n),
        };
        if len_u64 > MAX_WS_REPLY_BYTES {
            return Err("ws reply exceeds 16 KiB cap".to_string());
        }
        let mut mask_key = [0_u8; 4];
        if masked {
            reader.read_exact(&mut mask_key).map_err(|e| e.to_string())?;
        }
        let mut payload = vec![0_u8; len_u64 as usize];
        reader.read_exact(&mut payload).map_err(|e| e.to_string())?;
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask_key[i % 4];
            }
        }
        match opcode {
            0x8 => return Err("ws closed by relay before OK".to_string()),
            0x9 => {
                let _ = write_masked_frame(&mut writer, 0xA, &payload);
            }
            0xA => {}
            0x1 | 0x0 => {
                if opcode == 0x1 {
                    frag_buf.clear();
                    in_text_frag = true;
                }
                if !in_text_frag {
                    continue;
                }
                if (frag_buf.len() as u64).saturating_add(payload.len() as u64) > MAX_WS_REPLY_BYTES
                {
                    return Err("fragmented ws reply exceeds 16 KiB cap".to_string());
                }
                frag_buf.extend_from_slice(&payload);
                if fin {
                    in_text_frag = false;
                    let msg = std::mem::take(&mut frag_buf);
                    if let Ok(reply) = serde_json::from_slice::<serde_json::Value>(&msg) {
                        if reply.get(0).and_then(|v| v.as_str()) == Some("OK")
                            && reply.get(1).and_then(|v| v.as_str()) == Some(event_id)
                        {
                            let _ = write_masked_frame(&mut writer, 0x8, &[]);
                            return if reply.get(2).and_then(|v| v.as_bool()) == Some(true) {
                                Ok(())
                            } else {
                                Err(format!("relay rejected event: {reply}"))
                            };
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Err("ws exceeded max frames waiting for OK reply".to_string())
}

fn write_masked_frame(writer: &mut TcpStream, opcode: u8, payload: &[u8]) -> Result<(), String> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | opcode);
    let len = payload.len();
    if len <= 125 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mut mask = [0_u8; 4];
    getrandom::fill(&mut mask).map_err(|e| format!("CSPRNG failed: {e}"))?;
    frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        frame.push(*b ^ mask[i % 4]);
    }
    writer.write_all(&frame).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

fn sha1_fips180(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0_u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    let mut out = [0_u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}
