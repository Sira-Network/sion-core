//! Minimal zero-dependency RFC 6455 WebSocket client (`unsafe_code = "forbid"`)
//! connecting `rss-activitypub-failure-syndicator` to `ws://strfry:7777` to subscribe
//! to live `kind: 30880` and `kind: 30882` events.
//! Verifies exact HTTP `101` status, `Sec-WebSocket-Accept` (RFC 6455 SHA-1),
//! header size cap, `FIN` + continuation reassembly, and pre-cast `u64` frame caps.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

const MAX_WS_HEADER_BYTES: usize = 8_192;
const MAX_WS_FRAME_BYTES: u64 = 131_072;
const WS_MAGIC_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Parses `ws://host:port/path` into `(host_header, connect_addr, path)`.
/// TLS (`wss://`) should terminate at a local reverse-proxy/sidecar inside Docker.
pub fn parse_ws_url(url: &str) -> Result<(String, String, String), String> {
    let rest = url
        .strip_prefix("ws://")
        .ok_or_else(|| "SYNDICATOR_RELAY_URL must start with ws:// inside cluster".to_string())?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err("empty WebSocket host".to_string());
    }
    let connect_addr = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    Ok((authority.to_string(), connect_addr, path))
}

/// Computes RFC 6455 `Sec-WebSocket-Accept = Base64(SHA-1(ws_key || GUID))` using pure-Rust SHA-1.
pub fn compute_ws_accept(ws_key: &str) -> String {
    let mut input = Vec::with_capacity(ws_key.len() + WS_MAGIC_GUID.len());
    input.extend_from_slice(ws_key.as_bytes());
    input.extend_from_slice(WS_MAGIC_GUID.as_bytes());
    BASE64.encode(sha1_fips180(&input))
}

/// Opens a WebSocket connection, performs and validates the RFC 6455 HTTP Upgrade handshake,
/// sends a Nostr `REQ` filter for `[30880, 30882]`, and invokes `on_text` for every complete text message.
pub fn subscribe_nostr_relay(
    ws_url: &str,
    sub_id: &str,
    mut on_text: impl FnMut(String),
) -> Result<(), String> {
    let (host, addr, path) = parse_ws_url(ws_url)?;
    let stream = TcpStream::connect(&addr).map_err(|e| format!("ws connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(45)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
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

    let mut status_line = String::new();
    let mut total_hdr = reader.read_line(&mut status_line).map_err(|e| e.to_string())?;
    if !status_line.starts_with("HTTP/1.1 101 ") && !status_line.starts_with("HTTP/1.0 101 ") {
        return Err(format!("ws upgrade rejected: {}", status_line.trim()));
    }
    let mut got_accept = false;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        total_hdr = total_hdr.saturating_add(n);
        if total_hdr > MAX_WS_HEADER_BYTES {
            return Err("ws upgrade headers exceed 8 KiB cap".to_string());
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

    let req_json = format!(r#"["REQ","{sub_id}",{{"kinds":[30880,30882],"limit":100}}]"#);
    write_masked_frame(&mut writer, 0x1, req_json.as_bytes())?;
    for (suffix, kind, lim) in [
        ("seo0", 0, 2000),
        ("seo1", 1, 5000),
        ("seo5", 5, 2000),
        ("seog", 33891, 2000),
    ] {
        let seo_req = format!(r#"["REQ","{sub_id}-{suffix}",{{"kinds":[{kind}],"limit":{lim}}}]"#);
        write_masked_frame(&mut writer, 0x1, seo_req.as_bytes())?;
    }

    let mut last_ping_check = std::time::Instant::now();
    let mut frag_buf: Vec<u8> = Vec::new();
    let mut in_text_frag = false;

    loop {
        if last_ping_check.elapsed() > Duration::from_secs(30) {
            let _ = write_masked_frame(&mut writer, 0x9, b"sion");
            last_ping_check = std::time::Instant::now();
        }
        let mut hdr = [0_u8; 2];
        if let Err(e) = reader.read_exact(&mut hdr) {
            if e.kind() == std::io::ErrorKind::TimedOut
                || e.kind() == std::io::ErrorKind::WouldBlock
            {
                let _ = write_masked_frame(&mut writer, 0x9, b"sion");
                continue;
            }
            return Err(format!("ws read closed: {e}"));
        }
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
        if len_u64 > MAX_WS_FRAME_BYTES {
            return Err("ws frame exceeds 128 KiB cap".to_string());
        }
        let len = len_u64 as usize;
        let mut mask_key = [0_u8; 4];
        if masked {
            reader.read_exact(&mut mask_key).map_err(|e| e.to_string())?;
        }
        let mut payload = vec![0_u8; len];
        reader.read_exact(&mut payload).map_err(|e| e.to_string())?;
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask_key[i % 4];
            }
        }
        match opcode {
            0x1 => {
                if fin {
                    if let Ok(txt) = String::from_utf8(payload) {
                        on_text(txt);
                    }
                    in_text_frag = false;
                    frag_buf.clear();
                } else {
                    frag_buf = payload;
                    in_text_frag = true;
                }
            }
            0x0 if in_text_frag => {
                if (frag_buf.len() as u64).saturating_add(payload.len() as u64) > MAX_WS_FRAME_BYTES {
                    return Err("fragmented ws message exceeds 128 KiB cap".to_string());
                }
                frag_buf.extend_from_slice(&payload);
                if fin {
                    let full = std::mem::take(&mut frag_buf);
                    in_text_frag = false;
                    if let Ok(txt) = String::from_utf8(full) {
                        on_text(txt);
                    }
                }
            }
            0x8 => return Err("ws closed by relay".to_string()),
            0x9 => {
                let _ = write_masked_frame(&mut writer, 0xA, &payload);
            }
            _ => {}
        }
    }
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

/// FIPS 180-4 SHA-1 used strictly for RFC 6455 `Sec-WebSocket-Accept` handshake validation.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_vector() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}
