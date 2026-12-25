//! Bounds-checked hand-written TLS ClientHello SNI and HTTP Host parsers.

/// Attempts to parse a TLS ClientHello SNI hostname from one or more
/// concatenated TLS handshake records (supporting multi-record fragmentation
/// such as post-quantum ClientHellos larger than 1500 bytes).
pub fn parse_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 5 || data[0] != 0x16 {
        return None;
    }
    // Reassemble TLS Handshake (content_type 0x16) record payloads up to 16 KiB.
    let mut handshake = Vec::new();
    let mut off = 0usize;
    while off + 5 <= data.len() && handshake.len() < 16_384 {
        let content_type = data[off];
        let major = data[off + 1];
        let rec_len = u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize;
        if content_type != 0x16 || major != 0x03 || rec_len > 18_432 {
            break;
        }
        let payload_start = off + 5;
        let payload_end = payload_start.checked_add(rec_len)?;
        if payload_end > data.len() {
            // Partial record at the end: include what we have and stop.
            let remaining = (16_384 - handshake.len()).min(data.len() - payload_start);
            handshake.extend_from_slice(&data[payload_start..payload_start + remaining]);
            break;
        }
        let take = (16_384 - handshake.len()).min(rec_len);
        handshake.extend_from_slice(&data[payload_start..payload_start + take]);
        off = payload_end;
    }

    parse_client_hello_sni(&handshake)
}

fn parse_client_hello_sni(hs: &[u8]) -> Option<String> {
    // Handshake header: msg_type (1) + length (3). ClientHello == 0x01.
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let msg_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body_end = 4usize.checked_add(msg_len)?.min(hs.len());
    let mut p = 4usize;

    // client_version (2) + random (32).
    p = p.checked_add(34)?;
    if p >= body_end {
        return None;
    }

    // session_id length (1) + bytes.
    let sid_len = hs[p] as usize;
    p = p.checked_add(1 + sid_len)?;
    if p + 2 > body_end {
        return None;
    }

    // cipher_suites length (2) + bytes.
    let cs_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
    p = p.checked_add(2 + cs_len)?;
    if p + 1 > body_end {
        return None;
    }

    // compression_methods length (1) + bytes.
    let cm_len = hs[p] as usize;
    p = p.checked_add(1 + cm_len)?;
    if p + 2 > body_end {
        return None;
    }

    // extensions length (2).
    let ext_total = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
    p += 2;
    let ext_end = p.checked_add(ext_total)?.min(body_end);

    while p + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[p], hs[p + 1]]);
        let ext_len = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
        p += 4;
        let data_end = p.checked_add(ext_len)?;
        if data_end > ext_end {
            return None;
        }
        if ext_type == 0x0000 {
            return parse_sni_extension(&hs[p..data_end]);
        }
        p = data_end;
    }
    None
}

fn parse_sni_extension(ext: &[u8]) -> Option<String> {
    if ext.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    let mut p = 2usize;
    let end = p.checked_add(list_len)?.min(ext.len());
    while p + 3 <= end {
        let name_type = ext[p];
        let name_len = u16::from_be_bytes([ext[p + 1], ext[p + 2]]) as usize;
        p += 3;
        let name_end = p.checked_add(name_len)?;
        if name_end > end {
            return None;
        }
        if name_type == 0x00 && name_len > 0 && name_len <= 253 {
            let bytes = &ext[p..name_end];
            if bytes.iter().all(|b| (0x21..=0x7e).contains(b)) {
                return Some(
                    std::str::from_utf8(bytes)
                        .ok()?
                        .trim_end_matches('.')
                        .to_ascii_lowercase(),
                );
            }
            return None;
        }
        p = name_end;
    }
    None
}

/// Extracts the `Host` header value (port stripped, lowercased) from the start
/// of an HTTP/1.x request, or the target authority for HTTP `CONNECT` requests.
/// Returns `None` if input does not look like HTTP/1.x.
pub fn parse_http_host(data: &[u8]) -> Option<String> {
    let limit = data.len().min(8_192);
    let head = std::str::from_utf8(&data[..limit]).ok()?;
    let mut lines = head
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line));
    let req_line = lines.next()?;
    let mut parts = req_line.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if method.is_empty()
        || target.is_empty()
        || !version.starts_with("HTTP/1.")
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            return normalize_http_host(val.trim());
        }
    }
    if method == "CONNECT" {
        return normalize_http_host(target.trim());
    }
    None
}

fn normalize_http_host(raw: &str) -> Option<String> {
    let host = strip_http_port(raw);
    if !host.is_empty() && host.len() <= 253 && host.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Some(host.trim_end_matches('.').to_ascii_lowercase());
    }
    None
}

fn strip_http_port(val: &str) -> &str {
    if let Some(rest) = val.strip_prefix('[') {
        if let Some((v6, _)) = rest.split_once(']') {
            return v6;
        }
        return val;
    }
    if let Some((host, port)) = val.rsplit_once(':')
        && !host.contains(':')
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return host;
    }
    val
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello(sni: &str, padding_len: usize) -> Vec<u8> {
        let mut exts = Vec::new();
        // Padding extension first to force large ClientHello (>1600 bytes).
        if padding_len > 0 {
            exts.extend_from_slice(&0x0015u16.to_be_bytes());
            exts.extend_from_slice(&(padding_len as u16).to_be_bytes());
            exts.resize(exts.len() + padding_len, 0);
        }
        // SNI extension.
        let name_b = sni.as_bytes();
        let entry_len = 1 + 2 + name_b.len();
        let ext_len = 2 + entry_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(name_b.len() as u16).to_be_bytes());
        exts.extend_from_slice(name_b);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0xaa; 32]); // random
        body.push(0); // session id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01);
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);

        // Split across two TLS records (700 bytes + remainder).
        let split = hs.len().min(700);
        let mut out = Vec::new();
        for chunk in [&hs[..split], &hs[split..]] {
            if chunk.is_empty() {
                continue;
            }
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    #[test]
    fn parses_multi_record_large_client_hello_sni() {
        let rec = build_client_hello("Telemetry.Example.COM", 1550);
        assert!(rec.len() > 1600);
        assert_eq!(
            parse_tls_sni(&rec).as_deref(),
            Some("telemetry.example.com")
        );
    }

    #[test]
    fn parses_http_host_with_port() {
        let req = b"GET /ping HTTP/1.1\r\nHost: Updates.Example.Org:8080\r\n\r\n";
        assert_eq!(parse_http_host(req).as_deref(), Some("updates.example.org"));

        let connect_req = b"CONNECT ProxyTarget.Example.Com:443 HTTP/1.1\n\n";
        assert_eq!(
            parse_http_host(connect_req).as_deref(),
            Some("proxytarget.example.com")
        );

        let connect_v6 = b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n";
        assert_eq!(parse_http_host(connect_v6).as_deref(), Some("2001:db8::1"));
    }

    #[test]
    fn handles_malformed_inputs_without_panicking() {
        assert_eq!(parse_tls_sni(b""), None);
        assert_eq!(parse_tls_sni(b"\x16\x03\x01\xff\xff"), None);
        assert_eq!(parse_http_host(b"NOTHTTP\r\n\r\n"), None);
    }
}
