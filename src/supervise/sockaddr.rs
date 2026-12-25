use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::{manifest::normalize_ip, normalize_unix_path};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedSockAddr {
    Inet { ip: IpAddr, port: u16 },
    Unix { path: String, is_abstract: bool },
    Netlink,
    Unspec,
    Other { family: u16 },
}

/// Parses a raw Linux `struct sockaddr` buffer read from a subject process.
pub fn parse_sockaddr(bytes: &[u8]) -> Option<ParsedSockAddr> {
    if bytes.len() < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    match family as i32 {
        libc::AF_UNSPEC => Some(ParsedSockAddr::Unspec),
        libc::AF_NETLINK => Some(ParsedSockAddr::Netlink),
        libc::AF_INET => {
            if bytes.len() < 8 {
                return None;
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let ip = IpAddr::V4(Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]));
            Some(ParsedSockAddr::Inet { ip, port })
        }
        libc::AF_INET6 => {
            if bytes.len() < 24 {
                return None;
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[8..24]);
            let ip = normalize_ip(IpAddr::V6(Ipv6Addr::from(octets)));
            Some(ParsedSockAddr::Inet { ip, port })
        }
        libc::AF_UNIX => {
            if bytes.len() == 2 {
                // Unnamed Unix socket.
                return Some(ParsedSockAddr::Unix {
                    path: String::new(),
                    is_abstract: false,
                });
            }
            let raw = &bytes[2..bytes.len().min(110)];
            if raw[0] == 0 {
                // Abstract namespace socket.
                let end = raw.len();
                let s = String::from_utf8_lossy(&raw[1..end]).into_owned();
                Some(ParsedSockAddr::Unix {
                    path: format!("@{s}"),
                    is_abstract: true,
                })
            } else {
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                let s = String::from_utf8_lossy(&raw[..end]).into_owned();
                Some(ParsedSockAddr::Unix {
                    path: normalize_unix_path(&s),
                    is_abstract: false,
                })
            }
        }
        _ => Some(ParsedSockAddr::Other { family }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_mapped_ipv6() {
        let mut v4 = [0u8; 16];
        v4[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        v4[2..4].copy_from_slice(&443u16.to_be_bytes());
        v4[4..8].copy_from_slice(&[203, 0, 113, 7]);
        assert_eq!(
            parse_sockaddr(&v4),
            Some(ParsedSockAddr::Inet {
                ip: "203.0.113.7".parse().unwrap(),
                port: 443,
            })
        );

        let mut v6 = [0u8; 28];
        v6[0..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
        v6[2..4].copy_from_slice(&53u16.to_be_bytes());
        v6[18] = 0xff;
        v6[19] = 0xff;
        v6[20..24].copy_from_slice(&[127, 0, 0, 53]);
        assert_eq!(
            parse_sockaddr(&v6),
            Some(ParsedSockAddr::Inet {
                ip: "127.0.0.53".parse().unwrap(),
                port: 53,
            })
        );
    }

    #[test]
    fn normalizes_unix_paths_and_abstract_sockets() {
        let mut u = vec![0u8; 2];
        u[0..2].copy_from_slice(&(libc::AF_UNIX as u16).to_ne_bytes());
        u.extend_from_slice(b"/var/run/systemd//resolve/../resolve/io.systemd.Resolve\0");
        assert_eq!(
            parse_sockaddr(&u),
            Some(ParsedSockAddr::Unix {
                path: "/run/systemd/resolve/io.systemd.Resolve".to_string(),
                is_abstract: false,
            })
        );

        let mut abs = vec![0u8; 2];
        abs[0..2].copy_from_slice(&(libc::AF_UNIX as u16).to_ne_bytes());
        abs.push(0);
        abs.extend_from_slice(b"example.sock");
        assert_eq!(
            parse_sockaddr(&abs),
            Some(ParsedSockAddr::Unix {
                path: "@example.sock".to_string(),
                is_abstract: true,
            })
        );
    }

    #[test]
    fn distinguishes_netlink_from_other_exotic_families() {
        let mut nl = [0u8; 12];
        nl[0..2].copy_from_slice(&(libc::AF_NETLINK as u16).to_ne_bytes());
        assert_eq!(parse_sockaddr(&nl), Some(ParsedSockAddr::Netlink));

        let mut vsock = [0u8; 16];
        vsock[0..2].copy_from_slice(&(libc::AF_VSOCK as u16).to_ne_bytes());
        assert_eq!(
            parse_sockaddr(&vsock),
            Some(ParsedSockAddr::Other {
                family: libc::AF_VSOCK as u16,
            })
        );
    }
}
