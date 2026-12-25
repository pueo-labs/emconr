//! Deterministic adversarial fuzz/mutation tests for all untrusted parsers.

use emconr::model::{Manifest, normalize_unix_path};
use emconr::sink::dns;
use emconr::sink::parse::{parse_h2c_authority, parse_http_host, parse_tls_sni};
use emconr::supervise::sockaddr::parse_sockaddr;

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() & 0xff) as u8;
        }
    }
}

#[test]
fn parsers_never_panic_on_adversarial_or_random_inputs() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);

    // Crafted DNS corner cases: self-pointer, mutual pointer cycle, max label length, truncated.
    let dns_seeds: &[&[u8]] = &[
        &[],
        &[0u8; 12],
        &[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c],
        &[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0e, 0xc0, 0x0c],
        &[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x40, b'a', 0],
        &[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 63, b'a'],
    ];
    for &seed in dns_seeds {
        if let Some(q) = dns::parse_query(seed) {
            let _ = dns::build_nxdomain(seed, &q);
            let _ = dns::build_nodata(seed, &q);
        }
    }

    // Crafted TLS corner cases: oversized record len, zero-length records, truncated extensions.
    let tls_seeds: &[&[u8]] = &[
        &[],
        &[0x16, 0x03, 0x01, 0x00, 0x00],
        &[0x16, 0x03, 0x01, 0xff, 0xff, 0x01, 0xff, 0xff, 0xff],
        &[0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00],
    ];
    for &seed in tls_seeds {
        let _ = parse_tls_sni(seed);
    }

    // Crafted HTTP corner cases: invalid UTF-8, IPv6 host, huge header line.
    let http_seeds: &[&[u8]] = &[
        &[],
        b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost:\xff\xfe\r\n\r\n",
        b"POST /x HTTP/1.0\r\nHost: example.com:abc\r\n\r\n",
    ];
    for &seed in http_seeds {
        let _ = parse_http_host(seed);
        let _ = parse_h2c_authority(seed);
    }

    // Crafted h2c corner cases: truncated headers, PADDED/PRIORITY overflows, invalid HPACK ints/Huffman.
    let h2c_seeds: &[&[u8]] = &[
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\xff\xff\xff\x01\x00\x00\x00\x00\x01",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x02\x01\x28\x00\x00\x00\x01\x05\x00",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x06\x01\x00\x00\x00\x00\x01\x41\xff\xff\xff\xff\x7f",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x06\x01\x00\x00\x00\x00\x01\x41\x83\xff\xff\xf8",
    ];
    for &seed in h2c_seeds {
        let _ = parse_h2c_authority(seed);
    }

    // Unix path normalization corner cases.
    for path in [
        "",
        "/",
        "///",
        "/var/run/systemd//resolve/../resolve/io.systemd.Resolve/",
        "/var/run",
        "/var/run/nscd/socket",
        "../../etc/passwd",
        "@abstract\0tail",
    ] {
        let _ = normalize_unix_path(path);
    }

    // 4,000 deterministic pseudo-random buffers across every wire parser.
    for _ in 0..4_000 {
        let len = rng.next_usize(2048);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        if let Some(q) = dns::parse_query(&buf) {
            let _ = dns::build_nxdomain(&buf, &q);
            let _ = dns::build_nodata(&buf, &q);
        }
        let _ = parse_tls_sni(&buf);
        let _ = parse_http_host(&buf);
        let _ = parse_h2c_authority(&buf);
        let _ = parse_sockaddr(&buf);
    }

    // Mutate valid HTTP/2 preface + HEADERS header across 500 cases.
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    for _ in 0..500 {
        let body_len = rng.next_usize(128);
        let mut h2 = Vec::with_capacity(preface.len() + 9 + body_len);
        h2.extend_from_slice(preface);
        h2.extend_from_slice(&[
            ((body_len >> 16) & 0xff) as u8,
            ((body_len >> 8) & 0xff) as u8,
            (body_len & 0xff) as u8,
            0x01,
            (rng.next_u64() & 0xff) as u8,
            0,
            0,
            0,
            1,
        ]);
        let start = h2.len();
        h2.resize(start + body_len, 0);
        rng.fill_bytes(&mut h2[start..]);
        let _ = parse_h2c_authority(&h2);
    }

    // Also mutate a valid TLS record header and DNS query header across 500 cases.
    for _ in 0..500 {
        let len = 12 + rng.next_usize(300);
        let mut pkt = vec![0u8; len];
        rng.fill_bytes(&mut pkt);
        pkt[2] = 0x01; // QR=0
        pkt[4] = 0x00;
        pkt[5] = 0x01; // QDCOUNT=1
        if let Some(q) = dns::parse_query(&pkt) {
            let _ = dns::build_nxdomain(&pkt, &q);
        }
    }

    // Random ASCII strings through Manifest::parse_toml.
    for i in 0..200 {
        let mut bytes = vec![0u8; rng.next_usize(128)];
        rng.fill_bytes(&mut bytes);
        for b in &mut bytes {
            *b = 0x20 + (*b % 95);
        }
        let s = String::from_utf8(bytes).unwrap_or_default();
        let _ = Manifest::parse_toml(&s);
        let _ = i;
    }
}
