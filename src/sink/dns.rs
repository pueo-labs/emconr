//! Bounds-checked hand-written DNS wire parser and response builder.

use std::net::Ipv4Addr;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_HTTPS: u16 = 65;

const FLAG_QR: u16 = 0x8000;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const RCODE_NXDOMAIN: u16 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub txid: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
    pub has_edns: bool,
}

/// Parses a single DNS query message without panicking on truncated, looping,
/// or oversized input. Returns `None` if the packet is not a valid query.
pub fn parse_query(pkt: &[u8]) -> Option<DnsQuery> {
    if pkt.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // QR bit must be 0 (query).
    if (flags & FLAG_QR) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);
    if qdcount == 0 {
        return None;
    }

    let (qname, after_name) = parse_qname(pkt, 12)?;
    if after_name.checked_add(4)? > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
    let qclass = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);
    let question_end = after_name + 4;

    let has_edns = if arcount > 0 {
        detect_edns_opt(pkt, question_end, qdcount)
    } else {
        false
    };

    Some(DnsQuery {
        txid,
        flags,
        qname,
        qtype,
        qclass,
        question_end,
        has_edns,
    })
}

fn parse_qname(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut total_len = 0usize;
    let mut jumps = 0usize;
    let mut end_pos = None;

    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos] as usize;
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        // Compression pointer (top two bits = 11).
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            let ptr = ((len & 0x3f) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            pos = ptr;
            continue;
        }
        // Reserved label type (01 or 10).
        if (len & 0xc0) != 0 {
            return None;
        }
        if len > 63 {
            return None;
        }
        pos += 1;
        if pos.checked_add(len)? > pkt.len() {
            return None;
        }
        total_len = total_len.checked_add(len + 1)?;
        if total_len > 255 {
            return None;
        }
        let label = &pkt[pos..pos + len];
        let mut s = String::with_capacity(len);
        for &b in label {
            if !(0x21..=0x7e).contains(&b) {
                return None;
            }
            s.push((b as char).to_ascii_lowercase());
        }
        labels.push(s);
        pos += len;
    }

    let qname = labels.join(".");
    Some((qname, end_pos?))
}

fn detect_edns_opt(pkt: &[u8], mut pos: usize, qdcount: u16) -> bool {
    // Skip any extra questions beyond the first.
    for _ in 1..qdcount {
        let Some((_, next)) = parse_qname(pkt, pos) else {
            return false;
        };
        let Some(end) = next.checked_add(4) else {
            return false;
        };
        if end > pkt.len() {
            return false;
        }
        pos = end;
    }
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);
    for _ in 0..(ancount.saturating_add(nscount)) {
        let Some((_, next)) = parse_qname(pkt, pos) else {
            return false;
        };
        if next.checked_add(10).is_none_or(|end| end > pkt.len()) {
            return false;
        }
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let Some(end) = next.checked_add(10 + rdlen) else {
            return false;
        };
        if end > pkt.len() {
            return false;
        }
        pos = end;
    }
    for _ in 0..arcount {
        let Some((name, next)) = parse_qname(pkt, pos) else {
            return false;
        };
        if next.checked_add(10).is_none_or(|end| end > pkt.len()) {
            return false;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        if rtype == 41 && name.is_empty() {
            return true;
        }
        let Some(end) = next.checked_add(10 + rdlen) else {
            return false;
        };
        if end > pkt.len() {
            return false;
        }
        pos = end;
    }
    false
}

/// Builds a DNS `NXDOMAIN` reply echoing the question (and an EDNS0 OPT RR if requested).
pub fn build_nxdomain(query_pkt: &[u8], q: &DnsQuery) -> Vec<u8> {
    build_empty_reply(query_pkt, q, RCODE_NXDOMAIN)
}

/// Builds a DNS `NOERROR` reply with zero answers (NODATA), used for AAAA,
/// HTTPS (65), and SVCB (64) queries.
pub fn build_nodata(query_pkt: &[u8], q: &DnsQuery) -> Vec<u8> {
    build_empty_reply(query_pkt, q, 0)
}

/// Builds a DNS `NOERROR` reply with a single IPv4 `A` record.
pub fn build_a_reply(query_pkt: &[u8], q: &DnsQuery, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut out = build_header_and_question(query_pkt, q, 0, 1);
    // Answer: compression pointer to qname at offset 12 (0xC00C).
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&QTYPE_A.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    if q.has_edns {
        append_edns_opt(&mut out);
    }
    out
}

fn build_empty_reply(query_pkt: &[u8], q: &DnsQuery, rcode: u16) -> Vec<u8> {
    let mut out = build_header_and_question(query_pkt, q, rcode, 0);
    if q.has_edns {
        append_edns_opt(&mut out);
    }
    out
}

fn build_header_and_question(query_pkt: &[u8], q: &DnsQuery, rcode: u16, ancount: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.question_end + 32);
    out.extend_from_slice(&q.txid.to_be_bytes());
    let resp_flags = FLAG_QR | (q.flags & FLAG_RD) | FLAG_RA | (rcode & 0x000f);
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&(u16::from(q.has_edns)).to_be_bytes()); // ARCOUNT
    // Echo the single question verbatim from the query (bounded by question_end).
    let q_slice = &query_pkt[12..q.question_end.min(query_pkt.len())];
    out.extend_from_slice(q_slice);
    out
}

fn append_edns_opt(out: &mut Vec<u8>) {
    // 11-byte minimal EDNS0 OPT RR: root name, type 41, UDP size 1232, ext_rcode/ver/flags 0, rdlen 0.
    out.extend_from_slice(&[
        0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_query(name: &str, qtype: u16, edns: bool) -> Vec<u8> {
        let mut pkt = vec![
            0x12,
            0x34, // txid
            0x01,
            0x00, // RD=1
            0x00,
            0x01, // qdcount=1
            0x00,
            0x00, // ancount
            0x00,
            0x00, // nscount
            0x00,
            u8::from(edns), // arcount
        ];
        for label in name.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        if edns {
            pkt.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        }
        pkt
    }

    #[test]
    fn parses_query_and_builds_replies() {
        let pkt = sample_query("Telemetry.Example.COM", QTYPE_A, true);
        let q = parse_query(&pkt).unwrap();
        assert_eq!(q.txid, 0x1234);
        assert_eq!(q.qname, "telemetry.example.com");
        assert_eq!(q.qtype, QTYPE_A);
        assert!(q.has_edns);

        let nx = build_nxdomain(&pkt, &q);
        assert_eq!(nx[0..2], [0x12, 0x34]);
        assert_eq!(nx[3] & 0x0f, 3);
        assert_eq!(nx[11], 1);

        let a = build_a_reply(&pkt, &q, Ipv4Addr::new(198, 18, 0, 10), 60);
        assert_eq!(a[7], 1);
        assert_eq!(a[11], 1);
        assert!(a.windows(4).any(|w| w == [198, 18, 0, 10]));

        let nd = build_nodata(&pkt, &q);
        assert_eq!(nd[3] & 0x0f, 0);
        assert_eq!(nd[7], 0);
    }

    #[test]
    fn rejects_compression_loop_and_truncated_input() {
        let loop_pkt = [
            0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, // header
            0xc0, 0x0c, // pointer to self
            0, 1, 0, 1,
        ];
        assert!(parse_query(&loop_pkt).is_none());
        assert!(parse_query(&[0u8; 5]).is_none());
    }
}
