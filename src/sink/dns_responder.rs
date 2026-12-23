//! In-supervisor loopback UDP DNS responder (IPv4 and IPv6).
//!
//! Answers queries immediately on the subject's own redirected socket without
//! root, user namespaces, or real network egress.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::model::{DstAddr, Event, EventAction, EventKind, FakeIpMapping, manifest::normalize_ip};

use super::dns;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsResponderMode {
    RefuseNxdomain,
    FakeIp,
}

#[derive(Debug, Clone)]
pub struct DnsClientMeta {
    pub pid: u32,
    pub comm: String,
    pub orig_peer: DstAddr,
    pub syscall: String,
}

pub struct SharedEventLog {
    started: Instant,
    next_seq: u64,
    events: Vec<Event>,
}

impl SharedEventLog {
    pub fn new(started: Instant) -> Self {
        Self {
            started,
            next_seq: 1,
            events: Vec::new(),
        }
    }

    pub fn push(&mut self, mut ev: Event) {
        ev.seq = self.next_seq;
        self.next_seq += 1;
        ev.t_ms = self.started.elapsed().as_millis() as u64;
        self.events.push(ev);
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// Returns `(total_events, non_local_events, distinct_non_local_targets)` for soak summaries.
    pub fn summary_counts(&self) -> (usize, usize, usize) {
        let mut non_local = 0usize;
        let mut distinct = HashSet::new();
        for ev in &self.events {
            if ev.kind.is_non_local() {
                non_local += 1;
                distinct.insert(ev.display_target());
            }
        }
        (self.events.len(), non_local, distinct.len())
    }
}

struct FakeIpAllocator {
    next_offset: u32,
    name_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_name: HashMap<Ipv4Addr, String>,
    order: Vec<FakeIpMapping>,
}

impl FakeIpAllocator {
    fn new() -> Self {
        Self {
            // Start at 198.18.0.10 inside RFC 2544 benchmark space 198.18.0.0/15.
            next_offset: 10,
            name_to_ip: HashMap::new(),
            ip_to_name: HashMap::new(),
            order: Vec::new(),
        }
    }

    fn alloc(&mut self, name: &str) -> Ipv4Addr {
        let key = name.trim_end_matches('.').to_ascii_lowercase();
        if let Some(&ip) = self.name_to_ip.get(&key) {
            return ip;
        }
        let base = u32::from(Ipv4Addr::new(198, 18, 0, 0));
        let final_ip = loop {
            let off = self.next_offset;
            self.next_offset = if off >= 131_070 { 10 } else { off + 1 };
            let candidate = Ipv4Addr::from(base + off);
            let last = candidate.octets()[3];
            if last == 0 || last == 53 || last == 255 {
                continue;
            }
            break candidate;
        };
        self.name_to_ip.insert(key.clone(), final_ip);
        self.ip_to_name.insert(final_ip, key.clone());
        self.order.push(FakeIpMapping {
            name: key,
            ip: final_ip.to_string(),
        });
        final_ip
    }
}

pub struct DnsResponder {
    pub v4_addr: SocketAddr,
    pub v6_addr: Option<SocketAddr>,
    client_map: Arc<Mutex<HashMap<SocketAddr, DnsClientMeta>>>,
    allocator: Arc<Mutex<FakeIpAllocator>>,
    seen_pids: Arc<Mutex<HashSet<u32>>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

fn normalize_sockaddr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize_ip(addr.ip()), addr.port())
}

impl DnsResponder {
    pub fn start(
        mode: DnsResponderMode,
        event_log: Arc<Mutex<SharedEventLog>>,
    ) -> io::Result<Self> {
        let v4 = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
        let v4_addr = v4.local_addr()?;
        v4.set_read_timeout(Some(Duration::from_millis(20)))?;

        let (v6, v6_addr) =
            match UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)) {
                Ok(sock) => {
                    let addr = sock.local_addr()?;
                    sock.set_read_timeout(Some(Duration::from_millis(20)))?;
                    (Some(sock), Some(addr))
                }
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EADDRNOTAVAIL | libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
                    ) =>
                {
                    (None, None)
                }
                Err(e) => return Err(e),
            };

        let client_map: Arc<Mutex<HashMap<SocketAddr, DnsClientMeta>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let allocator = Arc::new(Mutex::new(FakeIpAllocator::new()));
        let seen_pids = Arc::new(Mutex::new(HashSet::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let mut threads = Vec::new();
        for sock in std::iter::once(v4).chain(v6) {
            let cmap = Arc::clone(&client_map);
            let alloc = Arc::clone(&allocator);
            let spids = Arc::clone(&seen_pids);
            let log = Arc::clone(&event_log);
            let stop_flag = Arc::clone(&stop);
            threads.push(thread::spawn(move || {
                responder_loop(sock, mode, cmap, alloc, spids, log, stop_flag);
            }));
        }

        Ok(Self {
            v4_addr,
            v6_addr,
            client_map,
            allocator,
            seen_pids,
            stop,
            threads,
        })
    }

    pub fn addr_for_domain(&self, domain: libc::c_int) -> SocketAddr {
        if domain == libc::AF_INET6
            && let Some(addr) = self.v6_addr
        {
            addr
        } else {
            self.v4_addr
        }
    }

    pub fn register_client(&self, local_addr: SocketAddr, meta: DnsClientMeta) {
        if let Ok(mut map) = self.client_map.lock() {
            map.insert(normalize_sockaddr(local_addr), meta);
        }
    }

    pub fn has_seen_query_for(&self, pid: u32) -> bool {
        self.seen_pids.lock().is_ok_and(|set| set.contains(&pid))
    }

    pub fn lookup_fake_ip(&self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(v4) = normalize_ip(ip) else {
            return None;
        };
        self.allocator
            .lock()
            .ok()
            .and_then(|a| a.ip_to_name.get(&v4).cloned())
    }

    pub fn fake_ip_entries(&self) -> Vec<FakeIpMapping> {
        self.allocator
            .lock()
            .map(|a| a.order.clone())
            .unwrap_or_default()
    }

    pub fn shutdown(mut self) -> (Vec<FakeIpMapping>, HashSet<u32>) {
        self.stop.store(true, Ordering::Release);
        // Send empty wake datagrams so threads exit immediately after draining queued packets.
        if let Ok(w4) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)) {
            let _ = w4.send_to(&[], self.v4_addr);
        }
        if let Some(v6_addr) = self.v6_addr
            && let Ok(w6) = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0))
        {
            let _ = w6.send_to(&[], v6_addr);
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        let map = self.fake_ip_entries();
        let pids = self.seen_pids.lock().map(|s| s.clone()).unwrap_or_default();
        (map, pids)
    }
}

fn responder_loop(
    sock: UdpSocket,
    mode: DnsResponderMode,
    client_map: Arc<Mutex<HashMap<SocketAddr, DnsClientMeta>>>,
    allocator: Arc<Mutex<FakeIpAllocator>>,
    seen_pids: Arc<Mutex<HashSet<u32>>>,
    event_log: Arc<Mutex<SharedEventLog>>,
    stop: Arc<AtomicBool>,
) {
    let mut buf = [0u8; 4096];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((0, _)) if stop.load(Ordering::Acquire) => {
                // Switch non-blocking and continue draining any queued queries before exit.
                let _ = sock.set_nonblocking(true);
            }
            Ok((n, src)) => {
                let pkt = &buf[..n];
                let norm_src = normalize_sockaddr(src);
                let meta = client_map
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&norm_src).cloned());

                if let Some(q) = dns::parse_query(pkt) {
                    let (pid, comm, orig_peer, syscall) = match meta {
                        Some(m) => (m.pid, m.comm, m.orig_peer, m.syscall),
                        None => (
                            std::process::id(),
                            "unknown".to_string(),
                            DstAddr {
                                ip: "127.0.0.53".to_string(),
                                port: 53,
                            },
                            "sendto".to_string(),
                        ),
                    };

                    let (reply, action) = match mode {
                        DnsResponderMode::RefuseNxdomain => {
                            (dns::build_nxdomain(pkt, &q), EventAction::Faked)
                        }
                        DnsResponderMode::FakeIp => {
                            let bytes = if q.qtype == dns::QTYPE_A {
                                let fake_ip = allocator
                                    .lock()
                                    .map(|mut a| a.alloc(&q.qname))
                                    .unwrap_or(Ipv4Addr::new(198, 18, 0, 10));
                                dns::build_a_reply(pkt, &q, fake_ip, 60)
                            } else {
                                // AAAA, HTTPS (65), SVCB (64), etc.: NODATA (withholds ECH keys).
                                dns::build_nodata(pkt, &q)
                            };
                            (bytes, EventAction::Sunk)
                        }
                    };

                    if let Ok(mut sp) = seen_pids.lock() {
                        sp.insert(pid);
                    }
                    if let Ok(mut log) = event_log.lock() {
                        log.push(Event {
                            seq: 0,
                            t_ms: 0,
                            pid,
                            comm,
                            syscall,
                            kind: EventKind::DnsQuery,
                            family: if orig_peer.ip.contains(':') {
                                "inet6".to_string()
                            } else {
                                "inet".to_string()
                            },
                            proto: Some("udp".to_string()),
                            dst: Some(orig_peer),
                            dns_name: Some(q.qname),
                            qtype: Some(q.qtype),
                            sni: None,
                            http_host: None,
                            unix_path: None,
                            bytes: Some(n as u64),
                            tree_owned: None,
                            action,
                            declared: None,
                        });
                    }
                    let _ = sock.send_to(&reply, src);
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if stop.load(Ordering::Acquire) {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}
