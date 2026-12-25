//! In-supervisor loopback TCP sink listener (IPv4 and IPv6) for `sink` and
//! `both` modes. Captures TLS ClientHello SNI and HTTP Host without forwarding
//! traffic, root, or namespaces.

use std::collections::HashMap;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::model::{DstAddr, Event, EventAction, EventKind, manifest::normalize_ip};

use super::dns_responder::{SharedEventLog, insert_loopback_client};
use super::parse::{parse_http_host, parse_tls_sni};

#[derive(Debug, Clone)]
pub struct SinkConnMeta {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub caller_module: Option<String>,
    pub comm: String,
    pub orig_ip: IpAddr,
    pub orig_port: u16,
    pub dns_name: Option<String>,
}

pub struct TcpSink {
    pub v4_addr: SocketAddr,
    pub v6_addr: Option<SocketAddr>,
    conn_map: Arc<Mutex<HashMap<SocketAddr, SinkConnMeta>>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    handlers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

fn normalize_sockaddr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize_ip(addr.ip()), addr.port())
}

fn remove_loopback_conn(
    map: &mut HashMap<SocketAddr, SinkConnMeta>,
    peer: SocketAddr,
) -> Option<SinkConnMeta> {
    let norm = normalize_sockaddr(peer);
    if let Some(meta) = map.remove(&norm) {
        return Some(meta);
    }
    if norm.ip().is_loopback() {
        let port = norm.port();
        if norm.is_ipv4() {
            if let Some(meta) =
                map.remove(&SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
            {
                return Some(meta);
            }
            if let Some(meta) =
                map.remove(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
            {
                return Some(meta);
            }
        } else if let Some(meta) =
            map.remove(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
        {
            return Some(meta);
        }
    }
    None
}

impl TcpSink {
    pub fn start(event_log: Arc<Mutex<SharedEventLog>>) -> io::Result<Self> {
        let v4 = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
        let v4_addr = v4.local_addr()?;
        v4.set_nonblocking(true)?;

        let (v6, v6_addr) =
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

        let conn_map: Arc<Mutex<HashMap<SocketAddr, SinkConnMeta>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let handlers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));

        let mut threads = Vec::new();
        for listener in std::iter::once(v4).chain(v6) {
            let cmap = Arc::clone(&conn_map);
            let log = Arc::clone(&event_log);
            let stop_flag = Arc::clone(&stop);
            let hvec = Arc::clone(&handlers);
            threads.push(thread::spawn(move || {
                accept_loop(listener, cmap, log, stop_flag, hvec);
            }));
        }

        Ok(Self {
            v4_addr,
            v6_addr,
            conn_map,
            stop,
            threads,
            handlers,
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

    pub fn register_conn(&self, local_addr: SocketAddr, meta: SinkConnMeta) {
        if let Ok(mut map) = self.conn_map.lock() {
            insert_loopback_client(&mut map, local_addr, meta);
        }
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.v4_addr, Duration::from_millis(20));
        if let Some(v6_addr) = self.v6_addr {
            let _ = TcpStream::connect_timeout(&v6_addr, Duration::from_millis(20));
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        let hs = self
            .handlers
            .lock()
            .map(|mut v| std::mem::take(&mut *v))
            .unwrap_or_default();
        for h in hs {
            let _ = h.join();
        }
    }
}

fn accept_loop(
    listener: TcpListener,
    conn_map: Arc<Mutex<HashMap<SocketAddr, SinkConnMeta>>>,
    event_log: Arc<Mutex<SharedEventLog>>,
    stop: Arc<AtomicBool>,
    handlers: Arc<Mutex<Vec<JoinHandle<()>>>>,
) {
    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                let meta = conn_map
                    .lock()
                    .ok()
                    .and_then(|mut m| remove_loopback_conn(&mut m, peer));
                if meta.is_none() && stop.load(Ordering::Acquire) {
                    drop(stream);
                    continue;
                }
                let log = Arc::clone(&event_log);
                let handle = thread::spawn(move || {
                    handle_sink_stream(stream, meta, log);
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

fn handle_sink_stream(
    mut stream: TcpStream,
    meta: Option<SinkConnMeta>,
    event_log: Arc<Mutex<SharedEventLog>>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));

    let mut collected = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let mut sni: Option<String> = None;
    let mut http_host: Option<String> = None;

    // Read across multiple TCP segments up to 16 KiB (covers large post-quantum ClientHellos).
    while collected.len() < 16_384 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let cap = 16_384 - collected.len();
                collected.extend_from_slice(&chunk[..n.min(cap)]);
                if sni.is_none() {
                    sni = parse_tls_sni(&collected);
                }
                if http_host.is_none() && sni.is_none() {
                    http_host = parse_http_host(&collected);
                }
                if sni.is_some() || http_host.is_some() {
                    break;
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    let (pid, ppid, caller_module, comm, orig_ip, orig_port, dns_name) = match meta {
        Some(m) => (
            m.pid,
            m.ppid,
            m.caller_module,
            m.comm,
            m.orig_ip,
            m.orig_port,
            m.dns_name,
        ),
        None => (
            std::process::id(),
            None,
            None,
            "unknown".to_string(),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
            None,
        ),
    };

    if let Ok(mut log) = event_log.lock() {
        log.push(Event {
            seq: 0,
            t_ms: 0,
            pid,
            comm,
            syscall: "connect".to_string(),
            kind: EventKind::Egress,
            family: match orig_ip {
                IpAddr::V4(_) => "inet".to_string(),
                IpAddr::V6(_) => "inet6".to_string(),
            },
            proto: Some("tcp".to_string()),
            dst: Some(DstAddr {
                ip: orig_ip.to_string(),
                port: orig_port,
            }),
            dns_name,
            qtype: None,
            sni,
            http_host,
            unix_path: None,
            bytes: Some(collected.len() as u64),
            tree_owned: None,
            ppid,
            caller_module,
            action: EventAction::Sunk,
            declared: None,
        });
    }
    drop(stream);
}
