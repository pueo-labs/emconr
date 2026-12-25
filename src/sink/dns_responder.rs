//! In-supervisor loopback UDP DNS responder (IPv4 and IPv6).
//!
//! Answers queries immediately on the subject's own redirected socket without
//! root, user namespaces, or real network egress.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::model::{DstAddr, Event, EventAction, EventKind, FakeIpMapping, manifest::normalize_ip};

use super::dns;

const MAX_CLIENT_MAP_ENTRIES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsResponderMode {
    RefuseNxdomain,
    FakeIp,
}

#[derive(Debug, Clone)]
pub struct DnsClientMeta {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub caller_module: Option<String>,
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
    pub tcp_v4_addr: SocketAddr,
    pub tcp_v6_addr: Option<SocketAddr>,
    client_map: Arc<Mutex<HashMap<SocketAddr, DnsClientMeta>>>,
    tcp_client_map: Arc<Mutex<HashMap<SocketAddr, DnsClientMeta>>>,
    allocator: Arc<Mutex<FakeIpAllocator>>,
    seen_pids: Arc<Mutex<HashSet<u32>>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    tcp_handlers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

fn normalize_sockaddr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize_ip(addr.ip()), addr.port())
}

pub(crate) fn insert_loopback_client<T>(
    map: &mut HashMap<SocketAddr, T>,
    local_addr: SocketAddr,
    meta: T,
) {
    if map.len() >= MAX_CLIENT_MAP_ENTRIES {
        let evict_n = map.len() - (MAX_CLIENT_MAP_ENTRIES / 2);
        let keys: Vec<_> = map.keys().take(evict_n).copied().collect();
        for k in keys {
            map.remove(&k);
        }
    }
    let norm = normalize_sockaddr(local_addr);
    let port = norm.port();
    if norm.ip().is_unspecified() {
        map.remove(&SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        map.remove(&SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port));
    } else {
        map.remove(&SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
        map.remove(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port));
    }
    map.insert(norm, meta);
}

pub(crate) fn lookup_loopback_client<T: Clone>(
    map: &HashMap<SocketAddr, T>,
    peer: SocketAddr,
) -> Option<T> {
    let norm = normalize_sockaddr(peer);
    if let Some(meta) = map.get(&norm) {
        return Some(meta.clone());
    }
    if norm.ip().is_loopback() {
        let port = norm.port();
        if norm.is_ipv4() {
            if let Some(meta) = map.get(&SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)) {
                return Some(meta.clone());
            }
            if let Some(meta) = map.get(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)) {
                return Some(meta.clone());
            }
        } else if let Some(meta) =
            map.get(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
        {
            return Some(meta.clone());
        }
    }
    None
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

        let tcp_v4 = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
        let tcp_v4_addr = tcp_v4.local_addr()?;
        tcp_v4.set_nonblocking(true)?;

        let (tcp_v6, tcp_v6_addr) =
            match TcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)) {
                Ok(listener) => {
                    let addr = listener.local_addr()?;
                    listener.set_nonblocking(true)?;
                    (Some(listener), Some(addr))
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
        let tcp_client_map: Arc<Mutex<HashMap<SocketAddr, DnsClientMeta>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let allocator = Arc::new(Mutex::new(FakeIpAllocator::new()));
        let seen_pids = Arc::new(Mutex::new(HashSet::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let tcp_handlers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));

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
        for listener in std::iter::once(tcp_v4).chain(tcp_v6) {
            let cmap = Arc::clone(&tcp_client_map);
            let alloc = Arc::clone(&allocator);
            let spids = Arc::clone(&seen_pids);
            let log = Arc::clone(&event_log);
            let stop_flag = Arc::clone(&stop);
            let hvec = Arc::clone(&tcp_handlers);
            threads.push(thread::spawn(move || {
                tcp_accept_loop(listener, mode, cmap, alloc, spids, log, stop_flag, hvec);
            }));
        }

        Ok(Self {
            v4_addr,
            v6_addr,
            tcp_v4_addr,
            tcp_v6_addr,
            client_map,
            tcp_client_map,
            allocator,
            seen_pids,
            stop,
            threads,
            tcp_handlers,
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

    pub fn tcp_addr_for_domain(&self, domain: libc::c_int) -> SocketAddr {
        if domain == libc::AF_INET6
            && let Some(addr) = self.tcp_v6_addr
        {
            addr
        } else {
            self.tcp_v4_addr
        }
    }

    pub fn register_client(&self, local_addr: SocketAddr, meta: DnsClientMeta) {
        if let Ok(mut map) = self.client_map.lock() {
            insert_loopback_client(&mut map, local_addr, meta);
        }
    }

    pub fn register_tcp_client(&self, local_addr: SocketAddr, meta: DnsClientMeta) {
        if let Ok(mut map) = self.tcp_client_map.lock() {
            insert_loopback_client(&mut map, local_addr, meta);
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
        // Send empty wake datagrams and loopback TCP wake connects so threads exit promptly.
        if let Ok(w4) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)) {
            let _ = w4.send_to(&[], self.v4_addr);
        }
        if let Some(v6_addr) = self.v6_addr
            && let Ok(w6) = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0))
        {
            let _ = w6.send_to(&[], v6_addr);
        }
        let _ = TcpStream::connect_timeout(&self.tcp_v4_addr, Duration::from_millis(20));
        if let Some(tcp_v6_addr) = self.tcp_v6_addr {
            let _ = TcpStream::connect_timeout(&tcp_v6_addr, Duration::from_millis(20));
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        let hs = self
            .tcp_handlers
            .lock()
            .map(|mut v| std::mem::take(&mut *v))
            .unwrap_or_default();
        for h in hs {
            let _ = h.join();
        }
        let map = self.fake_ip_entries();
        let pids = self.seen_pids.lock().map(|s| s.clone()).unwrap_or_default();
        (map, pids)
    }
}

fn process_dns_query_bytes(
    pkt: &[u8],
    mode: DnsResponderMode,
    meta: Option<&DnsClientMeta>,
    proto_label: &str,
    allocator: &Arc<Mutex<FakeIpAllocator>>,
    seen_pids: &Arc<Mutex<HashSet<u32>>>,
    event_log: &Arc<Mutex<SharedEventLog>>,
) -> Option<Vec<u8>> {
    let q = dns::parse_query(pkt)?;
    let (pid, ppid, caller_module, comm, orig_peer, syscall) = match meta {
        Some(m) => (
            m.pid,
            m.ppid,
            m.caller_module.clone(),
            m.comm.clone(),
            m.orig_peer.clone(),
            m.syscall.clone(),
        ),
        None => (
            std::process::id(),
            None,
            None,
            "unknown".to_string(),
            DstAddr {
                ip: "127.0.0.53".to_string(),
                port: 53,
            },
            "sendto".to_string(),
        ),
    };

    let (reply, action) = match mode {
        DnsResponderMode::RefuseNxdomain => (dns::build_nxdomain(pkt, &q), EventAction::Faked),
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
            proto: Some(proto_label.to_string()),
            dst: Some(orig_peer),
            dns_name: Some(q.qname),
            qtype: Some(q.qtype),
            sni: None,
            http_host: None,
            unix_path: None,
            bytes: Some(pkt.len() as u64),
            tree_owned: None,
            ppid,
            caller_module,
            action,
            declared: None,
        });
    }
    Some(reply)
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
                let meta = client_map
                    .lock()
                    .ok()
                    .and_then(|m| lookup_loopback_client(&m, src));

                if let Some(reply) = process_dns_query_bytes(
                    pkt,
                    mode,
                    meta.as_ref(),
                    "udp",
                    &allocator,
                    &seen_pids,
                    &event_log,
                ) {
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

#[allow(clippy::too_many_arguments)]
fn tcp_accept_loop(
    listener: TcpListener,
    mode: DnsResponderMode,
    tcp_client_map: Arc<Mutex<HashMap<SocketAddr, DnsClientMeta>>>,
    allocator: Arc<Mutex<FakeIpAllocator>>,
    seen_pids: Arc<Mutex<HashSet<u32>>>,
    event_log: Arc<Mutex<SharedEventLog>>,
    stop: Arc<AtomicBool>,
    handlers: Arc<Mutex<Vec<JoinHandle<()>>>>,
) {
    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                let meta = tcp_client_map
                    .lock()
                    .ok()
                    .and_then(|m| lookup_loopback_client(&m, peer));
                if meta.is_none() && stop.load(Ordering::Acquire) {
                    drop(stream);
                    continue;
                }
                let alloc = Arc::clone(&allocator);
                let spids = Arc::clone(&seen_pids);
                let log = Arc::clone(&event_log);
                let handle = thread::spawn(move || {
                    handle_tcp_dns_stream(stream, mode, meta, alloc, spids, log);
                });
                if let Ok(mut vec) = handlers.lock() {
                    vec.retain(|h| !h.is_finished());
                    vec.push(handle);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: pfd references an open TcpListener fd owned by this thread.
                let _ = unsafe { libc::poll(&mut pfd, 1, 50) };
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn handle_tcp_dns_stream(
    mut stream: TcpStream,
    mode: DnsResponderMode,
    meta: Option<DnsClientMeta>,
    allocator: Arc<Mutex<FakeIpAllocator>>,
    seen_pids: Arc<Mutex<HashSet<u32>>>,
    event_log: Arc<Mutex<SharedEventLog>>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

    let mut queries_handled = 0usize;
    let mut len_buf = [0u8; 2];
    loop {
        if stream.read_exact(&mut len_buf).is_err() {
            break;
        }
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if qlen == 0 || qlen > 4096 {
            break;
        }
        let mut pkt = vec![0u8; qlen];
        if stream.read_exact(&mut pkt).is_err() {
            break;
        }
        if let Some(reply) = process_dns_query_bytes(
            &pkt,
            mode,
            meta.as_ref(),
            "tcp",
            &allocator,
            &seen_pids,
            &event_log,
        ) {
            let Ok(rlen) = u16::try_from(reply.len()) else {
                break;
            };
            let mut framed = Vec::with_capacity(2 + reply.len());
            framed.extend_from_slice(&rlen.to_be_bytes());
            framed.extend_from_slice(&reply);
            if stream.write_all(&framed).is_err() {
                break;
            }
            let _ = stream.flush();
            queries_handled += 1;
        } else {
            break;
        }
    }

    // False-pass guard: a TCP :53 connect that never produced a valid DNS query
    // must still record an egress attempt so it can never return `silent`.
    if queries_handled == 0 {
        let (pid, ppid, caller_module, comm, orig_peer, syscall) = match meta {
            Some(m) => (
                m.pid,
                m.ppid,
                m.caller_module.clone(),
                m.comm,
                m.orig_peer,
                m.syscall,
            ),
            None => (
                std::process::id(),
                None,
                None,
                "unknown".to_string(),
                DstAddr {
                    ip: "127.0.0.53".to_string(),
                    port: 53,
                },
                "connect".to_string(),
            ),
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
                kind: EventKind::Egress,
                family: if orig_peer.ip.contains(':') {
                    "inet6".to_string()
                } else {
                    "inet".to_string()
                },
                proto: Some("tcp".to_string()),
                dst: Some(orig_peer),
                dns_name: None,
                qtype: None,
                sni: None,
                http_host: None,
                unix_path: None,
                bytes: Some(0),
                tree_owned: None,
                ppid,
                caller_module,
                action: EventAction::Denied,
                declared: None,
            });
        }
    }
}
