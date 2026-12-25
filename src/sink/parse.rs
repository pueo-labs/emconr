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

/// Extracts TLS SNI first, or falls back to HTTP `Host`/authority extraction
/// for TCP stream payloads.
pub fn extract_stream_hosts(data: &[u8]) -> (Option<String>, Option<String>) {
    let sni = parse_tls_sni(data);
    let http_host = if sni.is_none() {
        parse_http_host(data)
    } else {
        None
    };
    (sni, http_host)
}

/// Extracts the `Host` header value (port stripped, lowercased) from the start
/// of an HTTP/1.x request, the target authority for HTTP `CONNECT` requests or
/// proxy absolute-URI targets, or the `:authority` pseudo-header from HTTP/2
/// cleartext (`h2c`) `HEADERS` frames. Returns `None` if neither protocol matches.
pub fn parse_http_host(data: &[u8]) -> Option<String> {
    if let Some(host) = parse_http1_host(data) {
        return Some(host);
    }
    parse_h2c_authority(data)
}

fn parse_http1_host(data: &[u8]) -> Option<String> {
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
    extract_uri_host(target.trim())
}

fn extract_uri_host(target: &str) -> Option<String> {
    let rest = if target
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        &target[7..]
    } else if target
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        &target[8..]
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    normalize_http_host(host_port)
}

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_FLAG_PADDED: u8 = 0x08;
const H2_FLAG_PRIORITY: u8 = 0x20;

/// Extracts the normalized `:authority` pseudo-header from an HTTP/2 cleartext
/// (`h2c`) connection preface + initial `HEADERS` frame (RFC 9113 / RFC 7541).
pub fn parse_h2c_authority(data: &[u8]) -> Option<String> {
    if !data.starts_with(H2_PREFACE) {
        return None;
    }
    let mut pos = H2_PREFACE.len();
    let mut frames = 0usize;
    while pos + 9 <= data.len() && frames < 16 {
        frames += 1;
        let len = ((data[pos] as usize) << 16)
            | ((data[pos + 1] as usize) << 8)
            | (data[pos + 2] as usize);
        let ftype = data[pos + 3];
        let flags = data[pos + 4];
        let p_start = pos + 9;
        let Some(p_end) = p_start.checked_add(len) else {
            break;
        };
        if ftype == 0x01 {
            // HEADERS frame: slice within received bytes unless padding needs full length.
            let slice = if p_end <= data.len() {
                &data[p_start..p_end]
            } else if (flags & H2_FLAG_PADDED) == 0 {
                &data[p_start..data.len().min(p_start + 16_384)]
            } else {
                break;
            };
            let mut sub_start = 0usize;
            let mut sub_end = slice.len();
            if (flags & H2_FLAG_PADDED) != 0 {
                if sub_end < 1 {
                    return None;
                }
                let pad = slice[0] as usize;
                sub_start += 1;
                if sub_start + pad > sub_end {
                    return None;
                }
                sub_end -= pad;
            }
            if (flags & H2_FLAG_PRIORITY) != 0 {
                if sub_start + 5 > sub_end {
                    return None;
                }
                sub_start += 5;
            }
            return parse_hpack_authority(&slice[sub_start..sub_end]);
        }
        if p_end > data.len() {
            break;
        }
        pos = p_end;
    }
    None
}

fn parse_hpack_authority(block: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let mut fields = 0usize;
    while pos < block.len() && fields < 128 {
        fields += 1;
        let b = block[pos];
        if (b & 0x80) != 0 {
            let (_, next) = decode_hpack_int(block, pos, 7)?;
            pos = next;
        } else if (b & 0x40) != 0 {
            let (idx, next) = decode_hpack_int(block, pos, 6)?;
            pos = next;
            if let Some(found) = read_hpack_literal(block, &mut pos, idx)? {
                return Some(found);
            }
        } else if (b & 0x20) != 0 {
            let (_, next) = decode_hpack_int(block, pos, 5)?;
            pos = next;
        } else {
            let (idx, next) = decode_hpack_int(block, pos, 4)?;
            pos = next;
            if let Some(found) = read_hpack_literal(block, &mut pos, idx)? {
                return Some(found);
            }
        }
    }
    None
}

fn read_hpack_literal(block: &[u8], pos: &mut usize, name_idx: u32) -> Option<Option<String>> {
    if name_idx == 1 {
        let (val, next) = decode_hpack_string(block, *pos)?;
        *pos = next;
        return Some(normalize_http_host(&val));
    }
    if name_idx == 0 {
        let (name, next1) = decode_hpack_string(block, *pos)?;
        let (val, next2) = decode_hpack_string(block, next1)?;
        *pos = next2;
        if name.eq_ignore_ascii_case(":authority") {
            return Some(normalize_http_host(&val));
        }
        return Some(None);
    }
    let (_, next) = decode_hpack_string(block, *pos)?;
    *pos = next;
    Some(None)
}

fn decode_hpack_int(data: &[u8], pos: usize, prefix_bits: u8) -> Option<(u32, usize)> {
    let first = *data.get(pos)?;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = u32::from(first & mask);
    let mut cur = pos + 1;
    if val < u32::from(mask) {
        return Some((val, cur));
    }
    let mut m = 0u32;
    loop {
        let b = *data.get(cur)?;
        cur += 1;
        if m >= 28 {
            return None;
        }
        let add = u32::from(b & 0x7f).checked_shl(m)?;
        val = val.checked_add(add)?;
        if (b & 0x80) == 0 {
            return Some((val, cur));
        }
        m += 7;
    }
}

fn decode_hpack_string(data: &[u8], pos: usize) -> Option<(String, usize)> {
    let first = *data.get(pos)?;
    let huffman = (first & 0x80) != 0;
    let (len, start) = decode_hpack_int(data, pos, 7)?;
    let len = len as usize;
    if len > 4_096 {
        return None;
    }
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let raw = &data[start..end];
    let text = if huffman {
        let bytes = decode_hpack_huffman(raw)?;
        String::from_utf8(bytes).ok()?
    } else {
        std::str::from_utf8(raw).ok()?.to_string()
    };
    Some((text, end))
}

// RFC 7541 Appendix B canonical symbol counts per bit length (lengths 1..=30)
// and sorted symbols (0..=255 + 256=EOS).
const HPACK_HUFF_COUNTS: [u8; 30] = [
    0, 0, 0, 0, 10, 26, 32, 6, 0, 5, 3, 2, 6, 2, 3, 0, 0, 0, 3, 8, 13, 26, 29, 12, 4, 15, 19, 29,
    0, 4,
];
#[rustfmt::skip]
const HPACK_HUFF_SYMS: [u16; 257] = [
    48, 49, 50, 97, 99, 101, 105, 111, 115, 116, 32, 37, 45, 46, 47, 51, 52, 53, 54, 55, 56, 57,
    61, 65, 95, 98, 100, 102, 103, 104, 108, 109, 110, 112, 114, 117, 58, 66, 67, 68, 69, 70, 71,
    72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 89, 106, 107, 113, 118, 119,
    120, 121, 122, 38, 42, 44, 59, 88, 90, 33, 34, 40, 41, 63, 39, 43, 124, 35, 62, 0, 36, 64, 91,
    93, 126, 94, 125, 60, 96, 123, 92, 195, 208, 128, 130, 131, 162, 184, 194, 224, 226, 153, 161,
    167, 172, 176, 177, 179, 209, 216, 217, 227, 229, 230, 129, 132, 133, 134, 136, 146, 154, 156,
    160, 163, 164, 169, 170, 173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232, 233, 1,
    135, 137, 138, 139, 140, 141, 143, 147, 149, 150, 151, 152, 155, 157, 158, 165, 166, 168, 174,
    175, 180, 182, 183, 188, 191, 197, 231, 239, 9, 142, 144, 145, 148, 159, 171, 206, 215, 225,
    236, 237, 199, 207, 234, 235, 192, 193, 200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242,
    243, 255, 203, 204, 211, 212, 214, 221, 222, 223, 241, 244, 245, 246, 247, 248, 250, 251, 252,
    253, 254, 2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28,
    29, 30, 31, 127, 220, 249, 10, 13, 22, 256,
];

fn decode_hpack_huffman(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len() * 2);
    let mut code: u32 = 0;
    let mut cur_base: u32 = 0;
    let mut cur_idx: usize = 0;
    let mut clen: usize = 0;
    for &byte in raw {
        for shift in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> shift) & 1);
            let cnt = u32::from(HPACK_HUFF_COUNTS[clen]);
            if code >= cur_base && (code - cur_base) < cnt {
                let sym = HPACK_HUFF_SYMS[cur_idx + (code - cur_base) as usize];
                if sym >= 256 {
                    return None;
                }
                out.push(sym as u8);
                code = 0;
                cur_base = 0;
                cur_idx = 0;
                clen = 0;
            } else {
                clen += 1;
                if clen >= HPACK_HUFF_COUNTS.len() {
                    return None;
                }
                cur_base = cur_base.checked_add(cnt)?.checked_shl(1)?;
                cur_idx += cnt as usize;
            }
        }
    }
    if clen > 7 || code != (1u32 << clen) - 1 {
        return None;
    }
    Some(out)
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

        let abs_proxy = b"GET http://ProxyUser@abs.Example.ORG:8080/path?q=1 HTTP/1.1\r\n\r\n";
        assert_eq!(
            parse_http_host(abs_proxy).as_deref(),
            Some("abs.example.org")
        );
    }

    #[test]
    fn parses_h2c_raw_huffman_padded_and_priority_headers() {
        // Real curl --http2-prior-knowledge wire capture for h2c-0123456789-abcdefghijklmnopqrstuvwxyz.example.org:58511
        let curl_hex = concat!(
            "505249202a20485454502f322e300d0a0d0a534d0d0a0d0a",
            "000012040000000000000300000064000440000000000200000000",
            "0000040800000000003fff0001",
            "00004001050000000182848641ac9c445801132d36e3af3eb0e324859669cdd3ad14d47afb5884dbdfc79f5ed72f91d35d055cf64d71b79b087f7a8825b650c3abb8f2e053032a2f2a"
        );
        let bytes: Vec<u8> = (0..curl_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&curl_hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(
            parse_h2c_authority(&bytes).as_deref(),
            Some("h2c-0123456789-abcdefghijklmnopqrstuvwxyz.example.org")
        );
        assert_eq!(
            parse_http_host(&bytes).as_deref(),
            Some("h2c-0123456789-abcdefghijklmnopqrstuvwxyz.example.org")
        );

        // Uncompressed literal `:authority` without indexing (name idx = 0) + PADDED & PRIORITY flags.
        let mut hpack = Vec::new();
        hpack.push(0x82); // :method GET (indexed)
        hpack.push(0x00); // literal without indexing, name idx=0
        hpack.push(10); // raw length
        hpack.extend_from_slice(b":authority");
        hpack.push(19);
        hpack.extend_from_slice(b"gRPC.Example.NET:50");
        let mut frame = Vec::from(&H2_PREFACE[..]);
        let payload_len = 1 + 5 + hpack.len() + 2;
        frame.extend_from_slice(&[
            ((payload_len >> 16) & 0xff) as u8,
            ((payload_len >> 8) & 0xff) as u8,
            (payload_len & 0xff) as u8,
            0x01,
            H2_FLAG_PADDED | H2_FLAG_PRIORITY | 0x04,
            0,
            0,
            0,
            1,
        ]);
        frame.push(2); // pad_len
        frame.extend_from_slice(&[0, 0, 0, 0, 15]); // priority
        frame.extend_from_slice(&hpack);
        frame.extend_from_slice(&[0xaa, 0xbb]); // padding
        assert_eq!(
            parse_h2c_authority(&frame).as_deref(),
            Some("grpc.example.net")
        );
    }

    #[test]
    fn handles_malformed_inputs_without_panicking() {
        assert_eq!(parse_tls_sni(b""), None);
        assert_eq!(parse_tls_sni(b"\x16\x03\x01\xff\xff"), None);
        assert_eq!(parse_http_host(b"NOTHTTP\r\n\r\n"), None);
        assert_eq!(parse_h2c_authority(H2_PREFACE), None);
        // Invalid Huffman padding (0x00 trailing bits instead of 1-bits).
        assert_eq!(decode_hpack_huffman(&[0xff, 0xff, 0xff, 0xf8]), None);

        // HTTP/1 request line negative boundaries: empty method/target, non-HTTP/1, lowercase method, overlong host.
        assert_eq!(parse_http_host(b" / HTTP/1.1\r\nHost: a.com\r\n\r\n"), None);
        assert_eq!(
            parse_http_host(b"GET  HTTP/1.1\r\nHost: a.com\r\n\r\n"),
            None
        );
        assert_eq!(
            parse_http_host(b"GET / HTTP/2.0\r\nHost: a.com\r\n\r\n"),
            None
        );
        assert_eq!(
            parse_http_host(b"get / HTTP/1.1\r\nHost: a.com\r\n\r\n"),
            None
        );
        assert_eq!(parse_http_host(b"GET / HTTP/1.1\r\nHost:   \r\n\r\n"), None);
        let overlong = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", "a".repeat(254));
        assert_eq!(parse_http_host(overlong.as_bytes()), None);
    }

    #[test]
    fn parses_h2c_with_multibyte_hpack_ints_table_update_and_rejects_bad_frames() {
        // Dynamic table size update (0x3f + varint 1), skipped literal custom header with length 135
        // (multi-byte HPACK integer 0x7f + varint 8), followed by indexed-name :authority (0x01).
        let mut hpack = vec![
            0x3f, // 5-bit prefix all 1s (31)
            0x01, // +1 = 32
            0x00, // literal without indexing, name idx 0
            8,
        ];
        hpack.extend_from_slice(b"x-custom");
        hpack.push(0x7f); // 7-bit prefix all 1s (127)
        hpack.push(8); // +8 = 135
        hpack.extend_from_slice(&[b'x'; 135]);
        hpack.push(0x01); // literal without indexing, name idx 1 (:authority)
        hpack.push(16);
        hpack.extend_from_slice(b"api.Example.COM.");

        let mut frame = Vec::from(&H2_PREFACE[..]);
        let plen = hpack.len();
        frame.extend_from_slice(&[
            ((plen >> 16) & 0xff) as u8,
            ((plen >> 8) & 0xff) as u8,
            (plen & 0xff) as u8,
            0x01,
            0x04,
            0,
            0,
            0,
            1,
        ]);
        frame.extend_from_slice(&hpack);
        assert_eq!(
            parse_h2c_authority(&frame).as_deref(),
            Some("api.example.com")
        );

        // Bad PADDED HEADERS where pad length > payload returns None cleanly.
        let mut bad_pad = Vec::from(&H2_PREFACE[..]);
        bad_pad.extend_from_slice(&[0, 0, 2, 0x01, H2_FLAG_PADDED, 0, 0, 0, 1, 5, 0]);
        assert_eq!(parse_h2c_authority(&bad_pad), None);

        // Exceeding bounded non-HEADERS frame limit (> 16 frames) stops safely.
        let mut many = Vec::from(&H2_PREFACE[..]);
        for _ in 0..17 {
            many.extend_from_slice(&[0, 0, 0, 0x04, 0, 0, 0, 0, 0]);
        }
        many.extend_from_slice(&[0, 0, 13, 0x01, 0x04, 0, 0, 0, 1, 0x01, 11]);
        many.extend_from_slice(b"late.host.x");
        assert_eq!(parse_h2c_authority(&many), None);
    }
}
