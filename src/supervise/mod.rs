pub mod canary;
pub mod doctor;
pub mod mem;
pub mod pidfd;
pub mod sockaddr;
pub mod spawn;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use libc::{c_int, c_ulong, iovec, msghdr};

use crate::filter::build_filter;
use crate::model::{
    Coverage, DstAddr, Event, EventAction, EventKind, FakeIpMapping, LoopbackPolicy, Manifest,
    RunMode, UnixPolicy, is_builtin_delegation_socket, is_builtin_resolver_socket,
    manifest::{is_loopback_ip, normalize_ip},
};
use crate::sink::{
    dns,
    dns_responder::{DnsClientMeta, DnsResponder, DnsResponderMode, SharedEventLog},
    tcp_sink::{SinkConnMeta, TcpSink},
};

use self::mem::{read_remote_mem, read_remote_struct, write_remote_mem};
use self::pidfd::{
    bind_on_behalf, connect_on_behalf, dup_target_fd, encode_sockaddr, encode_sockaddr_for_domain,
    ensure_bound_loopback, fd_inode, fd_is_nonblock, listen_on_behalf, read_comm,
    read_tgid_and_ppid, recv_on_behalf, resolve_caller_module_for_tgid, resolve_tgid,
    sendto_on_behalf, socket_domain, socket_local_bytes, socket_peer_bytes, socket_type,
};
use self::sockaddr::{ParsedSockAddr, parse_sockaddr};
use self::spawn::spawn_under_seccomp;

// Linux ioctl numbers from <linux/seccomp.h>.
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;

/// CI marker environment variables stripped by default so telemetry that
/// disables itself under CI still fires during verification.
pub const CI_ENV_MARKERS: &[&str] = &[
    "CI",
    "GITHUB_ACTIONS",
    "CONTINUOUS_INTEGRATION",
    "BUILDKITE",
    "CIRCLECI",
    "GITLAB_CI",
    "TF_BUILD",
    "TRAVIS",
    "JENKINS_URL",
    "TEAMCITY_VERSION",
    "BITBUCKET_BUILD_NUMBER",
    "CODEBUILD_BUILD_ID",
    "DRONE",
    "GITEA_ACTIONS",
    "WOODPECKER_CI",
    "SEMAPHORE",
    "APPVEYOR",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DnsMode {
    /// Answer DNS queries immediately on the subject's own redirected socket.
    #[default]
    AnswerInSupervisor,
    /// Legacy baseline mode ("fake success, no reply") kept for reproducing timeouts.
    FakeNoReply,
}

const fn ioc(dir: u32, ty: u8, nr: u32, size: usize) -> c_ulong {
    ((dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | nr) as c_ulong
}

const SECCOMP_IOCTL_NOTIF_RECV: c_ulong = ioc(3, b'!', 0, std::mem::size_of::<SeccompNotif>());
const SECCOMP_IOCTL_NOTIF_SEND: c_ulong = ioc(3, b'!', 1, std::mem::size_of::<SeccompNotifResp>());
const SECCOMP_IOCTL_NOTIF_ID_VALID: c_ulong = ioc(1, b'!', 2, std::mem::size_of::<u64>());

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SeccompData {
    nr: c_int,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SeccompNotif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SeccompNotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

pub struct RunConfig {
    pub argv: Vec<String>,
    pub env_overrides: BTreeMap<String, String>,
    pub keep_ci_env: bool,
    pub duration: Duration,
    pub mode: RunMode,
    pub dns_mode: DnsMode,
    pub manifest: Manifest,
    pub run_canary: bool,
    pub inject_handler_panic: bool,
    pub inject_unknown_fd_fault: bool,
    pub capture_stdout: bool,
    pub forward_stdout: bool,
    pub summary_interval: Option<Duration>,
}

pub struct RunOutput {
    pub resolved_exe: std::path::PathBuf,
    pub events: Vec<Event>,
    pub fake_ip_map: Vec<FakeIpMapping>,
    pub coverage: Coverage,
    pub active_modes: Vec<String>,
    pub subject_exit: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub names_set: Vec<String>,
    pub names_removed: Vec<String>,
    pub captured_stdout: Option<Vec<u8>>,
    pub tree_loopback_listeners: usize,
}

#[derive(Clone)]
struct DnsRedirectInfo {
    orig_peer: DstAddr,
    orig_peer_raw: Vec<u8>,
    connected: bool,
    domain: c_int,
}

struct PendingDnsConnect {
    pid: u32,
    ppid: Option<u32>,
    caller_module: Option<String>,
    comm: String,
    dst: DstAddr,
}

struct LoopState {
    event_log: Arc<Mutex<SharedEventLog>>,
    udp_dns_peers: HashMap<(u64, u64), DstAddr>,
    dns_redirected: HashMap<(u64, u64), DnsRedirectInfo>,
    pending_dns_connects: Vec<PendingDnsConnect>,
    bound_sockets: HashMap<(u64, u64), (IpAddr, u16)>,
    tree_loopback_tcp_ports: HashSet<(IpAddr, u16)>,
    tree_loopback_udp_ports: HashSet<(IpAddr, u16)>,
    approved_loopback_tcp_inodes: HashSet<(u64, u64)>,
    dns_responder: Option<DnsResponder>,
    tcp_sink: Option<TcpSink>,
    recv_threads: Vec<thread::JoinHandle<()>>,
    supervisor_faulted: bool,
}

impl LoopState {
    fn push_event(&self, ev: Event) {
        if let Ok(mut log) = self.event_log.lock() {
            log.push(ev);
        }
    }

    fn is_tree_loopback(&self, ip: IpAddr, port: u16, stype: c_int) -> bool {
        let norm = normalize_ip(ip);
        if stype == libc::SOCK_DGRAM {
            self.tree_loopback_udp_ports.contains(&(norm, port))
        } else {
            self.tree_loopback_tcp_ports.contains(&(norm, port))
        }
    }

    fn is_approved_connected_tcp(&self, dup: &OwnedFd, inode: (u64, u64)) -> bool {
        if self.approved_loopback_tcp_inodes.contains(&inode) {
            return true;
        }
        if let Ok(local_raw) = socket_local_bytes(dup)
            && let Some(ParsedSockAddr::Inet { ip, port }) = parse_sockaddr(&local_raw)
        {
            return self.is_tree_loopback(ip, port, libc::SOCK_STREAM);
        }
        false
    }
}

fn notif_id_valid(listener: &OwnedFd, id: u64) -> bool {
    let mut id_val = id;
    // SAFETY: listener is a valid seccomp notification fd and id_val is a valid u64 pointer.
    unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            SECCOMP_IOCTL_NOTIF_ID_VALID as _,
            &mut id_val as *mut u64,
        ) == 0
    }
}

fn notif_recv(listener: &OwnedFd) -> io::Result<SeccompNotif> {
    let mut req = SeccompNotif::default();
    // SAFETY: listener is a valid seccomp notification fd and req is zeroed SeccompNotif.
    let rc = unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            SECCOMP_IOCTL_NOTIF_RECV as _,
            &mut req as *mut SeccompNotif,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(req)
}

fn notif_send(listener: &OwnedFd, resp: &SeccompNotifResp) -> io::Result<()> {
    // SAFETY: listener is a valid seccomp notification fd and resp points to initialized data.
    let rc = unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            SECCOMP_IOCTL_NOTIF_SEND as _,
            resp as *const SeccompNotifResp,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn build_child_env(
    overrides: &BTreeMap<String, String>,
    strip_ci_env: bool,
) -> (Vec<(String, String)>, Vec<String>, Vec<String>) {
    let mut env_map: BTreeMap<String, String> = std::env::vars().collect();
    let mut names_removed = Vec::new();
    if strip_ci_env {
        for &marker in CI_ENV_MARKERS {
            if !overrides.contains_key(marker) && env_map.remove(marker).is_some() {
                names_removed.push(marker.to_string());
            }
        }
    }
    let names_set: Vec<String> = overrides.keys().cloned().collect();
    for (k, v) in overrides {
        env_map.insert(k.clone(), v.clone());
    }
    (env_map.into_iter().collect(), names_set, names_removed)
}

/// Runs a command under emconr's seccomp user-notification supervisor.
pub fn run_command(cfg: &RunConfig) -> io::Result<RunOutput> {
    const STDOUT_CAPTURE_CAP: usize = 1024 * 1024;

    let (canary_ok, io_uring_ok) = if cfg.run_canary {
        let (c, u, _detail) = canary::verify_canary();
        (c, u)
    } else {
        (true, true)
    };

    let strip_ci = !cfg.keep_ci_env && cfg.manifest.defaults.strip_ci_env;
    let (env_pairs, names_set, names_removed) = build_child_env(&cfg.env_overrides, strip_ci);
    let filter = build_filter();
    let spawned = spawn_under_seccomp(&cfg.argv, &env_pairs, &filter, cfg.capture_stdout)?;
    let forward_stdout = cfg.forward_stdout;
    let stdout_handle = spawned.stdout_rd.map(|rd| {
        thread::spawn(move || -> Vec<u8> {
            use std::io::{Read, Write};
            let mut file = std::fs::File::from(rd);
            let mut captured = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if forward_stdout {
                            let mut out = io::stdout();
                            let _ = out.write_all(&buf[..n]);
                            let _ = out.flush();
                        }
                        let rem = STDOUT_CAPTURE_CAP.saturating_sub(captured.len());
                        if rem > 0 {
                            let take = n.min(rem);
                            captured.extend_from_slice(&buf[..take]);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            captured
        })
    });

    let mut result = run_with_spawned(
        cfg,
        spawned.pid,
        spawned.listener_fd,
        spawned.resolved_exe,
        canary_ok,
        io_uring_ok,
        names_set,
        names_removed,
    );
    if let Some(handle) = stdout_handle {
        let captured = handle.join().unwrap_or_default();
        if let Ok(ref mut out) = result {
            out.captured_stdout = Some(captured);
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with_spawned(
    cfg: &RunConfig,
    child_pid_u32: u32,
    listener: OwnedFd,
    resolved_exe: std::path::PathBuf,
    canary_ok: bool,
    io_uring_ok: bool,
    names_set: Vec<String>,
    names_removed: Vec<String>,
) -> io::Result<RunOutput> {
    let started = Instant::now();
    let child_pid = child_pid_u32 as libc::pid_t;
    let event_log = Arc::new(Mutex::new(SharedEventLog::new(started)));
    let sink_enabled = matches!(cfg.mode, RunMode::Sink | RunMode::Both);

    let dns_responder = if cfg.dns_mode == DnsMode::AnswerInSupervisor {
        let rmode = if sink_enabled {
            DnsResponderMode::FakeIp
        } else {
            DnsResponderMode::RefuseNxdomain
        };
        match DnsResponder::start(rmode, Arc::clone(&event_log)) {
            Ok(r) => Some(r),
            Err(e) => {
                spawn::kill_and_reap(child_pid);
                return Err(e);
            }
        }
    } else {
        None
    };

    let tcp_sink = if sink_enabled {
        match TcpSink::start(Arc::clone(&event_log)) {
            Ok(s) => Some(s),
            Err(e) => {
                if let Some(r) = dns_responder {
                    let _ = r.shutdown();
                }
                spawn::kill_and_reap(child_pid);
                return Err(e);
            }
        }
    } else {
        None
    };

    let mut state = LoopState {
        event_log: Arc::clone(&event_log),
        udp_dns_peers: HashMap::new(),
        dns_redirected: HashMap::new(),
        pending_dns_connects: Vec::new(),
        bound_sockets: HashMap::new(),
        tree_loopback_tcp_ports: HashSet::new(),
        tree_loopback_udp_ports: HashSet::new(),
        approved_loopback_tcp_inodes: HashSet::new(),
        dns_responder,
        tcp_sink,
        recv_threads: Vec::new(),
        supervisor_faulted: false,
    };

    let mut subject_exit: Option<i32> = None;
    let mut timed_out = false;
    let mut sent_term = false;
    let deadline = started + cfg.duration;
    let mut next_summary = cfg.summary_interval.map(|d| started + d);

    loop {
        if subject_exit.is_none() {
            let mut status: c_int = 0;
            // SAFETY: Non-blocking waitpid on our own child process.
            let wp = unsafe { libc::waitpid(child_pid, &mut status, libc::WNOHANG) };
            if wp == child_pid {
                subject_exit = Some(decode_wait_status(status));
            }
        }

        let now = Instant::now();
        state.recv_threads.retain(|h| !h.is_finished());
        if let (Some(interval), Some(next)) = (cfg.summary_interval, next_summary)
            && now >= next
        {
            if let Ok(log) = event_log.lock() {
                let (total, non_local, distinct) = log.summary_counts();
                eprintln!(
                    "emconr soak: elapsed={}s events={} non_local={} distinct_targets={}",
                    now.saturating_duration_since(started).as_secs(),
                    total,
                    non_local,
                    distinct
                );
            }
            next_summary = Some(now + interval);
        }
        if subject_exit.is_none() && now >= deadline {
            timed_out = true;
            if !sent_term {
                sent_term = true;
                // SAFETY: Signaling the subject's own process group on timeout.
                unsafe {
                    let _ = libc::kill(-child_pid, libc::SIGTERM);
                }
            } else if now >= deadline + Duration::from_millis(500) {
                // SAFETY: Escalating to SIGKILL after grace period.
                unsafe {
                    let _ = libc::kill(-child_pid, libc::SIGKILL);
                }
            }
        }

        let poll_timeout_ms: c_int = if subject_exit.is_some() { 5 } else { 20 };
        let mut pfd = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd points to a single valid pollfd referencing listener.
        let prc = unsafe { libc::poll(&mut pfd, 1, poll_timeout_ms) };
        if prc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            state.supervisor_faulted = true;
            break;
        }

        if (pfd.revents & libc::POLLIN) != 0 {
            match notif_recv(&listener) {
                Ok(notif) => {
                    let outcome = catch_unwind(AssertUnwindSafe(|| {
                        handle_notification(&listener, &notif, cfg, &mut state)
                    }));
                    match outcome {
                        Ok(Some(resp)) => {
                            if let Err(e) = notif_send(&listener, &resp)
                                && e.raw_os_error() != Some(libc::ENOENT)
                            {
                                state.supervisor_faulted = true;
                            }
                        }
                        Ok(None) => {
                            // Deferred to a scoped helper thread (blocking recv on redirected DNS socket).
                        }
                        Err(_) => {
                            state.supervisor_faulted = true;
                            let _ = notif_send(&listener, &resp_errno(notif.id, libc::EIO));
                            // SAFETY: Terminate subject process group immediately after fault.
                            unsafe {
                                let _ = libc::kill(-child_pid, libc::SIGKILL);
                            }
                            break;
                        }
                    }
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    state.supervisor_faulted = true;
                    break;
                }
            }
        } else if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            if subject_exit.is_none() {
                let mut status: c_int = 0;
                // SAFETY: Reaping child after listener hung up.
                let wp = unsafe { libc::waitpid(child_pid, &mut status, 0) };
                if wp == child_pid {
                    subject_exit = Some(decode_wait_status(status));
                }
            }
            break;
        }
    }

    if subject_exit.is_none() {
        // SAFETY: Ensure child process group is stopped and reaped before returning.
        unsafe {
            let _ = libc::kill(-child_pid, libc::SIGKILL);
            let mut status: c_int = 0;
            let wp = libc::waitpid(child_pid, &mut status, 0);
            if wp == child_pid {
                subject_exit = Some(decode_wait_status(status));
            }
        }
    }

    // Drain any deferred blocking-recv helper threads before closing listener.
    for t in state.recv_threads.drain(..) {
        let _ = t.join();
    }

    // Drain in-supervisor responder and TCP sink threads so zero events are lost.
    let (fake_ip_map, seen_dns_pids) = match state.dns_responder.take() {
        Some(resp) => resp.shutdown(),
        None => (Vec::new(), HashSet::new()),
    };
    if let Some(sink) = state.tcp_sink.take() {
        sink.shutdown();
    }

    // False-pass guard: if a subject connected to UDP :53 and never wrote a DNS
    // packet captured by the responder, record the connect as unnamed egress.
    let pending = std::mem::take(&mut state.pending_dns_connects);
    for entry in pending {
        if !seen_dns_pids.contains(&entry.pid) {
            state.push_event(Event {
                seq: 0,
                t_ms: 0,
                pid: entry.pid,
                comm: entry.comm,
                syscall: "connect".to_string(),
                kind: EventKind::Egress,
                family: if entry.dst.ip.contains(':') {
                    "inet6".to_string()
                } else {
                    "inet".to_string()
                },
                proto: Some("udp".to_string()),
                dst: Some(entry.dst),
                dns_name: None,
                qtype: None,
                sni: None,
                http_host: None,
                unix_path: None,
                bytes: None,
                tree_owned: None,
                ppid: entry.ppid,
                caller_module: entry.caller_module,
                action: EventAction::Faked,
                declared: None,
            });
        }
    }

    let mut events = event_log
        .lock()
        .map(|mut l| l.take_events())
        .unwrap_or_default();
    events.sort_by_key(|e| (e.t_ms, e.seq));
    for (idx, ev) in events.iter_mut().enumerate() {
        ev.seq = (idx + 1) as u64;
    }

    let coverage = Coverage {
        seccomp: "active".to_string(),
        io_uring: if io_uring_ok {
            "blocked".to_string()
        } else {
            "unknown".to_string()
        },
        sink: if sink_enabled {
            "active".to_string()
        } else {
            "not_requested".to_string()
        },
        canary: if cfg.run_canary && !canary_ok {
            "missed".to_string()
        } else {
            "observed".to_string()
        },
        supervisor: if state.supervisor_faulted {
            "faulted".to_string()
        } else {
            "healthy".to_string()
        },
    };

    let active_modes = if sink_enabled {
        vec!["seccomp".to_string(), "sink".to_string()]
    } else {
        vec!["seccomp".to_string()]
    };

    let tree_loopback_listeners =
        state.tree_loopback_tcp_ports.len() + state.tree_loopback_udp_ports.len();

    Ok(RunOutput {
        resolved_exe,
        events,
        fake_ip_map,
        coverage,
        active_modes,
        subject_exit,
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
        names_set,
        names_removed,
        captured_stdout: None,
        tree_loopback_listeners,
    })
}

fn decode_wait_status(status: c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        -1
    }
}

fn resp_continue(id: u64) -> SeccompNotifResp {
    SeccompNotifResp {
        id,
        val: 0,
        error: 0,
        flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
    }
}

fn resp_errno(id: u64, errno: c_int) -> SeccompNotifResp {
    SeccompNotifResp {
        id,
        val: 0,
        error: -errno,
        flags: 0,
    }
}

fn resp_ok(id: u64, val: i64) -> SeccompNotifResp {
    SeccompNotifResp {
        id,
        val,
        error: 0,
        flags: 0,
    }
}

fn handle_notification(
    listener: &OwnedFd,
    notif: &SeccompNotif,
    cfg: &RunConfig,
    state: &mut LoopState,
) -> Option<SeccompNotifResp> {
    if cfg.inject_handler_panic {
        panic!("injected supervisor handler panic");
    }

    let nr = notif.data.nr as i64;
    let id = notif.id;
    let pid = notif.pid;

    if nr == libc::SYS_recvfrom {
        return handle_recvfrom(listener, notif, state);
    }
    if nr == libc::SYS_recvmsg {
        return handle_recvmsg(listener, notif, state);
    }

    let comm = read_comm(pid);
    Some(match nr {
        x if x == libc::SYS_bind => handle_bind(listener, notif, &comm, state),
        x if x == libc::SYS_listen => handle_listen(listener, notif, &comm, state),
        x if x == libc::SYS_connect => handle_connect(listener, notif, &comm, cfg, state),
        x if x == libc::SYS_sendto => handle_sendto(listener, notif, &comm, cfg, state),
        x if x == libc::SYS_sendmsg => handle_sendmsg(listener, notif, &comm, cfg, state),
        x if x == libc::SYS_sendmmsg => handle_sendmmsg(listener, notif, &comm, cfg, state),
        _ => resp_continue(id),
    })
}

fn read_sockaddr_raw(
    listener: &OwnedFd,
    pid: u32,
    id: u64,
    ptr: u64,
    len: u64,
) -> Option<(Vec<u8>, ParsedSockAddr)> {
    if ptr == 0 || len == 0 {
        return None;
    }
    let take = (len as usize).min(128);
    let bytes = read_remote_mem(pid, ptr, take).ok()?;
    if !notif_id_valid(listener, id) {
        return None;
    }
    let parsed = parse_sockaddr(&bytes)?;
    Some((bytes, parsed))
}

fn unix_socket_explicitly_allowed(path: &str, manifest: &Manifest) -> bool {
    manifest.allow.iter().any(|r| r.matches_unix(path))
}

fn loopback_explicitly_allowed(ip: IpAddr, port: u16, proto: &str, manifest: &Manifest) -> bool {
    manifest.allow.iter().any(|r| {
        r.matches_loopback_port(port, Some(proto))
            || (r.matches_ip(ip) && r.matches_port_and_proto(Some(port), Some(proto)))
    })
}

fn fail_closed_fd(listener: &OwnedFd, id: u64, state: &mut LoopState) -> SeccompNotifResp {
    if !notif_id_valid(listener, id) {
        return resp_errno(id, libc::ENOENT);
    }
    state.supervisor_faulted = true;
    resp_errno(id, libc::EIO)
}

fn non_local_attr(tid: u32, rip: u64) -> (u32, Option<u32>, Option<String>) {
    let (tgid, ppid) = read_tgid_and_ppid(tid);
    let caller_module = resolve_caller_module_for_tgid(tgid, rip);
    (tgid, ppid, caller_module)
}

fn handle_bind(
    listener: &OwnedFd,
    notif: &SeccompNotif,
    comm: &str,
    state: &mut LoopState,
) -> SeccompNotifResp {
    let id = notif.id;
    let pid = notif.pid;
    let rip = notif.data.instruction_pointer;
    let fd = notif.data.args[0] as c_int;
    let addr_ptr = notif.data.args[1];
    let addr_len = notif.data.args[2];

    let Some((raw, parsed)) = read_sockaddr_raw(listener, pid, id, addr_ptr, addr_len) else {
        return resp_errno(id, libc::EINVAL);
    };
    let ParsedSockAddr::Inet { ip, port } = parsed else {
        return resp_continue(id);
    };

    let dup = match dup_target_fd(pid, fd) {
        Ok(d) => d,
        Err(_) => return fail_closed_fd(listener, id, state),
    };
    let (Ok(stype), Ok(inode)) = (socket_type(&dup), fd_inode(&dup)) else {
        return fail_closed_fd(listener, id, state);
    };
    let norm_ip = normalize_ip(ip);
    if (stype == libc::SOCK_DGRAM || stype == libc::SOCK_RAW)
        && !is_loopback_ip(norm_ip)
        && port != 0
    {
        let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid: event_pid,
            comm: comm.to_string(),
            syscall: "bind".to_string(),
            kind: EventKind::NonLoopbackListen,
            family: family_name(norm_ip),
            proto: Some(proto_name(stype).to_string()),
            dst: Some(DstAddr {
                ip: norm_ip.to_string(),
                port,
            }),
            dns_name: None,
            qtype: None,
            sni: None,
            http_host: None,
            unix_path: None,
            bytes: None,
            tree_owned: Some(true),
            ppid,
            caller_module,
            action: EventAction::Denied,
            declared: None,
        });
        return resp_errno(id, libc::EACCES);
    }
    if let Err(e) = bind_on_behalf(&dup, &raw) {
        return resp_errno(id, e.raw_os_error().unwrap_or(libc::EINVAL));
    }
    if let Ok(local_raw) = socket_local_bytes(&dup)
        && let Some(ParsedSockAddr::Inet { ip, port }) = parse_sockaddr(&local_raw)
    {
        let norm_ip = normalize_ip(ip);
        state.bound_sockets.insert(inode, (norm_ip, port));
        if stype == libc::SOCK_DGRAM && is_loopback_ip(norm_ip) && port != 53 {
            state.tree_loopback_udp_ports.insert((norm_ip, port));
        }
    }
    resp_ok(id, 0)
}

fn handle_listen(
    listener: &OwnedFd,
    notif: &SeccompNotif,
    comm: &str,
    state: &mut LoopState,
) -> SeccompNotifResp {
    let id = notif.id;
    let pid = notif.pid;
    let fd = notif.data.args[0] as c_int;
    let backlog = notif.data.args[1] as c_int;

    let dup = match dup_target_fd(pid, fd) {
        Ok(d) => d,
        Err(_) => return fail_closed_fd(listener, id, state),
    };
    let (Ok(stype), Ok(inode), Ok(local_raw)) =
        (socket_type(&dup), fd_inode(&dup), socket_local_bytes(&dup))
    else {
        return fail_closed_fd(listener, id, state);
    };
    let Some(parsed) = parse_sockaddr(&local_raw) else {
        return fail_closed_fd(listener, id, state);
    };

    match parsed {
        ParsedSockAddr::Unix { .. } => resp_continue(id),
        ParsedSockAddr::Inet { ip, port } => {
            let norm_ip = normalize_ip(ip);
            if is_loopback_ip(norm_ip) {
                if let Err(e) = listen_on_behalf(&dup, backlog) {
                    return resp_errno(id, e.raw_os_error().unwrap_or(libc::EINVAL));
                }
                let final_port = if port == 0 {
                    socket_local_bytes(&dup)
                        .ok()
                        .and_then(|b| parse_sockaddr(&b))
                        .and_then(|p| match p {
                            ParsedSockAddr::Inet { port, .. } => Some(port),
                            _ => None,
                        })
                        .unwrap_or(0)
                } else {
                    port
                };
                state.bound_sockets.insert(inode, (norm_ip, final_port));
                state.tree_loopback_tcp_ports.insert((norm_ip, final_port));
                resp_ok(id, 0)
            } else {
                let (event_pid, ppid, caller_module) =
                    non_local_attr(pid, notif.data.instruction_pointer);
                state.push_event(Event {
                    seq: 0,
                    t_ms: 0,
                    pid: event_pid,
                    comm: comm.to_string(),
                    syscall: "listen".to_string(),
                    kind: EventKind::NonLoopbackListen,
                    family: family_name(norm_ip),
                    proto: Some(proto_name(stype).to_string()),
                    dst: Some(DstAddr {
                        ip: norm_ip.to_string(),
                        port,
                    }),
                    dns_name: None,
                    qtype: None,
                    sni: None,
                    http_host: None,
                    unix_path: None,
                    bytes: None,
                    tree_owned: Some(true),
                    ppid,
                    caller_module,
                    action: EventAction::Denied,
                    declared: None,
                });
                resp_errno(id, libc::EACCES)
            }
        }
        _ => resp_errno(id, libc::EACCES),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_unix_dest(
    id: u64,
    pid: u32,
    rip: u64,
    comm: &str,
    syscall: &str,
    path: &str,
    cfg: &RunConfig,
    state: &LoopState,
) -> SeccompNotifResp {
    if is_builtin_resolver_socket(path) {
        let allowed = unix_socket_explicitly_allowed(path, &cfg.manifest);
        let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid: event_pid,
            comm: comm.to_string(),
            syscall: syscall.to_string(),
            kind: EventKind::DelegatedResolver,
            family: "unix".to_string(),
            proto: None,
            dst: None,
            dns_name: None,
            qtype: None,
            sni: None,
            http_host: None,
            unix_path: Some(path.to_string()),
            bytes: None,
            tree_owned: None,
            ppid,
            caller_module,
            action: if allowed {
                EventAction::AllowedLocal
            } else {
                EventAction::Denied
            },
            declared: None,
        });
        return if allowed {
            resp_continue(id)
        } else {
            resp_errno(id, libc::ECONNREFUSED)
        };
    }

    if is_builtin_delegation_socket(path) {
        let allowed = unix_socket_explicitly_allowed(path, &cfg.manifest);
        let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid: event_pid,
            comm: comm.to_string(),
            syscall: syscall.to_string(),
            kind: EventKind::Egress,
            family: "unix".to_string(),
            proto: None,
            dst: None,
            dns_name: None,
            qtype: None,
            sni: None,
            http_host: None,
            unix_path: Some(path.to_string()),
            bytes: None,
            tree_owned: None,
            ppid,
            caller_module,
            action: if allowed {
                EventAction::AllowedLocal
            } else {
                EventAction::Denied
            },
            declared: None,
        });
        return if allowed {
            resp_continue(id)
        } else {
            resp_errno(id, libc::ECONNREFUSED)
        };
    }

    if cfg.manifest.defaults.unix == UnixPolicy::Deny
        && !unix_socket_explicitly_allowed(path, &cfg.manifest)
    {
        let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid: event_pid,
            comm: comm.to_string(),
            syscall: syscall.to_string(),
            kind: EventKind::Egress,
            family: "unix".to_string(),
            proto: None,
            dst: None,
            dns_name: None,
            qtype: None,
            sni: None,
            http_host: None,
            unix_path: Some(path.to_string()),
            bytes: None,
            tree_owned: None,
            ppid,
            caller_module,
            action: EventAction::Denied,
            declared: None,
        });
        return resp_errno(id, libc::ECONNREFUSED);
    }

    state.push_event(Event {
        seq: 0,
        t_ms: 0,
        pid: resolve_tgid(pid).unwrap_or(pid),
        comm: comm.to_string(),
        syscall: syscall.to_string(),
        kind: EventKind::LocalUnix,
        family: "unix".to_string(),
        proto: None,
        dst: None,
        dns_name: None,
        qtype: None,
        sni: None,
        http_host: None,
        unix_path: Some(path.to_string()),
        bytes: None,
        tree_owned: None,
        ppid: None,
        caller_module: None,
        action: EventAction::AllowedLocal,
        declared: None,
    });
    resp_continue(id)
}

fn handle_connect(
    listener: &OwnedFd,
    notif: &SeccompNotif,
    comm: &str,
    cfg: &RunConfig,
    state: &mut LoopState,
) -> SeccompNotifResp {
    let id = notif.id;
    let pid = notif.pid;
    let rip = notif.data.instruction_pointer;
    let fd = notif.data.args[0] as c_int;
    let addr_ptr = notif.data.args[1];
    let addr_len = notif.data.args[2];

    if cfg.inject_unknown_fd_fault {
        return fail_closed_fd(listener, id, state);
    }

    let Some((raw_addr, parsed)) = read_sockaddr_raw(listener, pid, id, addr_ptr, addr_len) else {
        return resp_errno(id, libc::EINVAL);
    };

    match parsed {
        ParsedSockAddr::Unix { path, .. } => {
            handle_unix_dest(id, pid, rip, comm, "connect", &path, cfg, state)
        }
        ParsedSockAddr::Netlink | ParsedSockAddr::Unspec => resp_continue(id),
        ParsedSockAddr::Other { family } => {
            let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
            state.push_event(Event {
                seq: 0,
                t_ms: 0,
                pid: event_pid,
                comm: comm.to_string(),
                syscall: "connect".to_string(),
                kind: EventKind::Egress,
                family: other_family_name(family),
                proto: None,
                dst: None,
                dns_name: None,
                qtype: None,
                sni: None,
                http_host: None,
                unix_path: None,
                bytes: None,
                tree_owned: None,
                ppid,
                caller_module,
                action: EventAction::Denied,
                declared: None,
            });
            resp_errno(id, libc::ECONNREFUSED)
        }
        ParsedSockAddr::Inet { ip, port } => {
            let norm_ip = normalize_ip(ip);
            let dup = match dup_target_fd(pid, fd) {
                Ok(d) => d,
                Err(_) => return fail_closed_fd(listener, id, state),
            };
            let (Ok(stype), Ok(inode), Ok(domain)) =
                (socket_type(&dup), fd_inode(&dup), socket_domain(&dup))
            else {
                return fail_closed_fd(listener, id, state);
            };
            let proto = proto_name(stype);
            let family = family_name(norm_ip);

            // UDP port 53 (including loopback stubs) -> DNS responder or legacy FakeNoReply.
            if port == 53 && stype == libc::SOCK_DGRAM {
                let dst = DstAddr {
                    ip: norm_ip.to_string(),
                    port,
                };
                if let Some(ref responder) = state.dns_responder {
                    let local_addr = match ensure_bound_loopback(&dup, domain) {
                        Ok(a) => a,
                        Err(_) => return fail_closed_fd(listener, id, state),
                    };
                    let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
                    responder.register_client(
                        local_addr,
                        DnsClientMeta {
                            pid: event_pid,
                            ppid,
                            caller_module: caller_module.clone(),
                            comm: comm.to_string(),
                            orig_peer: dst.clone(),
                            syscall: "connect".to_string(),
                        },
                    );
                    let target_sock = responder.addr_for_domain(domain);
                    let resp_raw = encode_sockaddr(encode_sockaddr_for_domain(
                        target_sock.ip(),
                        target_sock.port(),
                        domain,
                    ));
                    let orig_peer_raw =
                        encode_sockaddr(encode_sockaddr_for_domain(norm_ip, port, domain));
                    if let Err(e) = connect_on_behalf(&dup, &resp_raw) {
                        return resp_errno(id, e.raw_os_error().unwrap_or(libc::ECONNREFUSED));
                    }
                    state.dns_redirected.insert(
                        inode,
                        DnsRedirectInfo {
                            orig_peer: dst.clone(),
                            orig_peer_raw,
                            connected: true,
                            domain,
                        },
                    );
                    state.udp_dns_peers.insert(inode, dst.clone());
                    state.pending_dns_connects.push(PendingDnsConnect {
                        pid: event_pid,
                        ppid,
                        caller_module,
                        comm: comm.to_string(),
                        dst,
                    });
                    return resp_ok(id, 0);
                }

                // Legacy FakeNoReply baseline mode.
                let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
                state.udp_dns_peers.insert(inode, dst.clone());
                state.push_event(Event {
                    seq: 0,
                    t_ms: 0,
                    pid: event_pid,
                    comm: comm.to_string(),
                    syscall: "connect".to_string(),
                    kind: EventKind::Egress,
                    family,
                    proto: Some(proto.to_string()),
                    dst: Some(dst),
                    dns_name: None,
                    qtype: None,
                    sni: None,
                    http_host: None,
                    unix_path: None,
                    bytes: None,
                    tree_owned: None,
                    ppid,
                    caller_module,
                    action: EventAction::Faked,
                    declared: None,
                });
                return resp_ok(id, 0);
            }

            // TCP port 53 (DNS over TCP) -> redirect into in-supervisor TCP DNS responder.
            if port == 53
                && stype == libc::SOCK_STREAM
                && let Some(ref responder) = state.dns_responder
            {
                let local_addr = match ensure_bound_loopback(&dup, domain) {
                    Ok(a) => a,
                    Err(_) => return fail_closed_fd(listener, id, state),
                };
                let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
                responder.register_tcp_client(
                    local_addr,
                    DnsClientMeta {
                        pid: event_pid,
                        ppid,
                        caller_module,
                        comm: comm.to_string(),
                        orig_peer: DstAddr {
                            ip: norm_ip.to_string(),
                            port,
                        },
                        syscall: "connect".to_string(),
                    },
                );
                let tcp_target = responder.tcp_addr_for_domain(domain);
                let resp_raw = encode_sockaddr(encode_sockaddr_for_domain(
                    tcp_target.ip(),
                    tcp_target.port(),
                    domain,
                ));
                return connect_loopback_tracked(id, &dup, inode, &resp_raw, stype, state);
            }

            if is_loopback_ip(norm_ip) && port != 53 {
                return handle_loopback_connect(
                    id, pid, rip, comm, &dup, inode, &raw_addr, norm_ip, port, stype, proto,
                    family, cfg, state,
                );
            }

            // Sink mode non-local TCP connect -> redirect into in-supervisor TCP sink.
            if stype == libc::SOCK_STREAM
                && let Some(ref sink) = state.tcp_sink
            {
                let local_addr = match ensure_bound_loopback(&dup, domain) {
                    Ok(a) => a,
                    Err(_) => return fail_closed_fd(listener, id, state),
                };
                let dns_name = state
                    .dns_responder
                    .as_ref()
                    .and_then(|r| r.lookup_fake_ip(norm_ip));
                let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
                sink.register_conn(
                    local_addr,
                    SinkConnMeta {
                        pid: event_pid,
                        ppid,
                        caller_module,
                        comm: comm.to_string(),
                        orig_ip: norm_ip,
                        orig_port: port,
                        dns_name,
                    },
                );
                let sink_sock = sink.addr_for_domain(domain);
                let sink_raw = encode_sockaddr(encode_sockaddr_for_domain(
                    sink_sock.ip(),
                    sink_sock.port(),
                    domain,
                ));
                return connect_loopback_tracked(id, &dup, inode, &sink_raw, stype, state);
            }

            // Non-local UDP (including UDP :443 QUIC) or seccomp-mode non-local TCP: refuse and record.
            let dns_name = state
                .dns_responder
                .as_ref()
                .and_then(|r| r.lookup_fake_ip(norm_ip));
            let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
            state.push_event(Event {
                seq: 0,
                t_ms: 0,
                pid: event_pid,
                comm: comm.to_string(),
                syscall: "connect".to_string(),
                kind: EventKind::Egress,
                family,
                proto: Some(proto.to_string()),
                dst: Some(DstAddr {
                    ip: norm_ip.to_string(),
                    port,
                }),
                dns_name,
                qtype: None,
                sni: None,
                http_host: None,
                unix_path: None,
                bytes: None,
                tree_owned: None,
                ppid,
                caller_module,
                action: EventAction::Denied,
                declared: None,
            });
            resp_errno(id, libc::ECONNREFUSED)
        }
    }
}

fn connect_loopback_tracked(
    id: u64,
    dup: &OwnedFd,
    inode: (u64, u64),
    raw_addr: &[u8],
    stype: c_int,
    state: &mut LoopState,
) -> SeccompNotifResp {
    if stype == libc::SOCK_STREAM {
        state.approved_loopback_tcp_inodes.insert(inode);
    }
    match connect_on_behalf(dup, raw_addr) {
        Ok(()) => resp_ok(id, 0),
        Err(e) => {
            let code = e.raw_os_error().unwrap_or(libc::ECONNREFUSED);
            if stype == libc::SOCK_STREAM
                && code != libc::EINPROGRESS
                && code != libc::EALREADY
                && code != libc::EISCONN
            {
                state.approved_loopback_tcp_inodes.remove(&inode);
            }
            resp_errno(id, code)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_loopback_connect(
    id: u64,
    pid: u32,
    rip: u64,
    comm: &str,
    dup: &OwnedFd,
    inode: (u64, u64),
    raw_addr: &[u8],
    norm_ip: IpAddr,
    port: u16,
    stype: c_int,
    proto: &str,
    family: String,
    cfg: &RunConfig,
    state: &mut LoopState,
) -> SeccompNotifResp {
    let dst = Some(DstAddr {
        ip: norm_ip.to_string(),
        port,
    });
    match cfg.manifest.defaults.loopback {
        LoopbackPolicy::Deny => {
            let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
            state.push_event(Event {
                seq: 0,
                t_ms: 0,
                pid: event_pid,
                comm: comm.to_string(),
                syscall: "connect".to_string(),
                kind: EventKind::DelegatedLoopback,
                family,
                proto: Some(proto.to_string()),
                dst,
                dns_name: None,
                qtype: None,
                sni: None,
                http_host: None,
                unix_path: None,
                bytes: None,
                tree_owned: Some(false),
                ppid,
                caller_module,
                action: EventAction::Denied,
                declared: None,
            });
            resp_errno(id, libc::ECONNREFUSED)
        }
        LoopbackPolicy::Allow => {
            state.push_event(Event {
                seq: 0,
                t_ms: 0,
                pid: resolve_tgid(pid).unwrap_or(pid),
                comm: comm.to_string(),
                syscall: "connect".to_string(),
                kind: EventKind::LocalLoopback,
                family,
                proto: Some(proto.to_string()),
                dst,
                dns_name: None,
                qtype: None,
                sni: None,
                http_host: None,
                unix_path: None,
                bytes: None,
                tree_owned: None,
                ppid: None,
                caller_module: None,
                action: EventAction::AllowedLocal,
                declared: None,
            });
            connect_loopback_tracked(id, dup, inode, raw_addr, stype, state)
        }
        LoopbackPolicy::Tree => {
            if state.is_tree_loopback(norm_ip, port, stype) {
                state.push_event(Event {
                    seq: 0,
                    t_ms: 0,
                    pid: resolve_tgid(pid).unwrap_or(pid),
                    comm: comm.to_string(),
                    syscall: "connect".to_string(),
                    kind: EventKind::LocalLoopback,
                    family,
                    proto: Some(proto.to_string()),
                    dst,
                    dns_name: None,
                    qtype: None,
                    sni: None,
                    http_host: None,
                    unix_path: None,
                    bytes: None,
                    tree_owned: Some(true),
                    ppid: None,
                    caller_module: None,
                    action: EventAction::AllowedLocal,
                    declared: None,
                });
                connect_loopback_tracked(id, dup, inode, raw_addr, stype, state)
            } else if loopback_explicitly_allowed(norm_ip, port, proto, &cfg.manifest) {
                let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
                state.push_event(Event {
                    seq: 0,
                    t_ms: 0,
                    pid: event_pid,
                    comm: comm.to_string(),
                    syscall: "connect".to_string(),
                    kind: EventKind::DelegatedLoopback,
                    family,
                    proto: Some(proto.to_string()),
                    dst,
                    dns_name: None,
                    qtype: None,
                    sni: None,
                    http_host: None,
                    unix_path: None,
                    bytes: None,
                    tree_owned: Some(false),
                    ppid,
                    caller_module,
                    action: EventAction::AllowedLocal,
                    declared: None,
                });
                connect_loopback_tracked(id, dup, inode, raw_addr, stype, state)
            } else {
                let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
                state.push_event(Event {
                    seq: 0,
                    t_ms: 0,
                    pid: event_pid,
                    comm: comm.to_string(),
                    syscall: "connect".to_string(),
                    kind: EventKind::DelegatedLoopback,
                    family,
                    proto: Some(proto.to_string()),
                    dst,
                    dns_name: None,
                    qtype: None,
                    sni: None,
                    http_host: None,
                    unix_path: None,
                    bytes: None,
                    tree_owned: Some(false),
                    ppid,
                    caller_module,
                    action: EventAction::Denied,
                    declared: None,
                });
                resp_errno(id, libc::ECONNREFUSED)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn redirect_and_send_dns(
    id: u64,
    pid: u32,
    rip: u64,
    comm: &str,
    syscall: &str,
    dup: &OwnedFd,
    inode: (u64, u64),
    domain: c_int,
    orig_peer: &DstAddr,
    payload: &[u8],
    flags: c_int,
    state: &mut LoopState,
) -> Option<SeccompNotifResp> {
    let responder = state.dns_responder.as_ref()?;
    let existing = state.dns_redirected.get(&inode).cloned();

    let (connected, target_domain) = match existing {
        Some(info) => (info.connected, info.domain),
        None => {
            let Ok(local_addr) = ensure_bound_loopback(dup, domain) else {
                return Some(resp_errno(id, libc::EIO));
            };
            let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
            responder.register_client(
                local_addr,
                DnsClientMeta {
                    pid: event_pid,
                    ppid,
                    caller_module,
                    comm: comm.to_string(),
                    orig_peer: orig_peer.clone(),
                    syscall: syscall.to_string(),
                },
            );
            let Ok(ip) = orig_peer.ip.parse::<IpAddr>() else {
                return Some(resp_errno(id, libc::EINVAL));
            };
            let orig_peer_raw =
                encode_sockaddr(encode_sockaddr_for_domain(ip, orig_peer.port, domain));
            state.dns_redirected.insert(
                inode,
                DnsRedirectInfo {
                    orig_peer: orig_peer.clone(),
                    orig_peer_raw,
                    connected: false,
                    domain,
                },
            );
            (false, domain)
        }
    };

    let res = if connected {
        sendto_on_behalf(dup, payload, flags, None)
    } else {
        let target_sock = responder.addr_for_domain(target_domain);
        let resp_raw = encode_sockaddr(encode_sockaddr_for_domain(
            target_sock.ip(),
            target_sock.port(),
            target_domain,
        ));
        sendto_on_behalf(dup, payload, flags, Some(&resp_raw))
    };

    Some(match res {
        Ok(n) => resp_ok(id, n as i64),
        Err(e) => resp_errno(id, e.raw_os_error().unwrap_or(libc::EIO)),
    })
}

fn handle_sendto(
    listener: &OwnedFd,
    notif: &SeccompNotif,
    comm: &str,
    cfg: &RunConfig,
    state: &mut LoopState,
) -> SeccompNotifResp {
    let id = notif.id;
    let pid = notif.pid;
    let rip = notif.data.instruction_pointer;
    let fd = notif.data.args[0] as c_int;
    let buf_ptr = notif.data.args[1];
    let len = notif.data.args[2];
    let flags = notif.data.args[3] as c_int;
    let dest_ptr = notif.data.args[4];
    let addr_len = notif.data.args[5];

    if cfg.inject_unknown_fd_fault {
        return fail_closed_fd(listener, id, state);
    }

    let dest_pair = if dest_ptr != 0 && addr_len != 0 {
        read_sockaddr_raw(listener, pid, id, dest_ptr, addr_len)
    } else {
        None
    };

    let dup = match dup_target_fd(pid, fd) {
        Ok(d) => d,
        Err(_) => return fail_closed_fd(listener, id, state),
    };
    let (Ok(stype), Ok(inode), Ok(domain)) =
        (socket_type(&dup), fd_inode(&dup), socket_domain(&dup))
    else {
        return fail_closed_fd(listener, id, state);
    };
    let peer_opt = if dest_pair.is_none() {
        socket_peer_bytes(&dup)
            .ok()
            .and_then(|b| parse_sockaddr(&b))
    } else {
        None
    };

    if let Some((_, ParsedSockAddr::Unix { path, .. })) = dest_pair.as_ref() {
        return handle_unix_dest(id, pid, rip, comm, "sendto", path, cfg, state);
    }

    match dest_pair.as_ref().map(|p| &p.1).or(peer_opt.as_ref()) {
        Some(ParsedSockAddr::Netlink) => return resp_continue(id),
        Some(ParsedSockAddr::Other { family }) => {
            return deny_exotic_family(id, pid, rip, comm, "sendto", *family, Some(len), state);
        }
        None if is_exotic_domain(domain) => {
            return deny_exotic_family(
                id,
                pid,
                rip,
                comm,
                "sendto",
                domain as u16,
                Some(len),
                state,
            );
        }
        _ => {}
    }

    let dns_target = match dest_pair.as_ref().map(|p| &p.1) {
        Some(ParsedSockAddr::Inet { ip, port }) if *port == 53 && stype == libc::SOCK_DGRAM => {
            Some(DstAddr {
                ip: normalize_ip(*ip).to_string(),
                port: 53,
            })
        }
        None => state
            .dns_redirected
            .get(&inode)
            .map(|r| r.orig_peer.clone())
            .or_else(|| state.udp_dns_peers.get(&inode).cloned()),
        _ => None,
    };

    if let Some(dst) = dns_target {
        let payload = read_remote_mem(pid, buf_ptr, (len as usize).min(4096)).unwrap_or_default();
        if state.dns_responder.is_some()
            && let Some(r) = redirect_and_send_dns(
                id, pid, rip, comm, "sendto", &dup, inode, domain, &dst, &payload, flags, state,
            )
        {
            return r;
        }
        // Legacy FakeNoReply baseline: record name, pretend sent, send no reply.
        let parsed_dns = dns::parse_query(&payload);
        let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid: event_pid,
            comm: comm.to_string(),
            syscall: "sendto".to_string(),
            kind: EventKind::DnsQuery,
            family: "inet".to_string(),
            proto: Some("udp".to_string()),
            dst: Some(dst),
            dns_name: parsed_dns.as_ref().map(|q| q.qname.clone()),
            qtype: parsed_dns.as_ref().map(|q| q.qtype),
            sni: None,
            http_host: None,
            unix_path: None,
            bytes: Some(len),
            tree_owned: None,
            ppid,
            caller_module,
            action: EventAction::Faked,
            declared: None,
        });
        return resp_ok(id, len as i64);
    }

    let effective_inet = match dest_pair.as_ref().map(|p| &p.1).or(peer_opt.as_ref()) {
        Some(ParsedSockAddr::Inet { ip, port }) => Some((normalize_ip(*ip), *port)),
        _ => None,
    };

    if let Some((ip, port)) = effective_inet {
        if is_loopback_ip(ip) && port != 53 {
            let proto = proto_name(stype);
            let connected_ok = dest_pair.is_none()
                && stype == libc::SOCK_STREAM
                && state.is_approved_connected_tcp(&dup, inode);
            let allowed = connected_ok
                || cfg.manifest.defaults.loopback == LoopbackPolicy::Allow
                || (cfg.manifest.defaults.loopback == LoopbackPolicy::Tree
                    && (state.is_tree_loopback(ip, port, stype)
                        || loopback_explicitly_allowed(ip, port, proto, &cfg.manifest)));
            if allowed {
                let raw_dest = dest_pair.as_ref().map(|p| p.0.as_slice());
                if cfg.manifest.defaults.loopback == LoopbackPolicy::Tree
                    && !connected_ok
                    && !state.is_tree_loopback(ip, port, stype)
                {
                    let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
                    state.push_event(Event {
                        seq: 0,
                        t_ms: 0,
                        pid: event_pid,
                        comm: comm.to_string(),
                        syscall: "sendto".to_string(),
                        kind: EventKind::DelegatedLoopback,
                        family: family_name(ip),
                        proto: Some(proto.to_string()),
                        dst: Some(DstAddr {
                            ip: ip.to_string(),
                            port,
                        }),
                        dns_name: None,
                        qtype: None,
                        sni: None,
                        http_host: None,
                        unix_path: None,
                        bytes: Some(len),
                        tree_owned: Some(false),
                        ppid,
                        caller_module,
                        action: EventAction::AllowedLocal,
                        declared: None,
                    });
                }
                if len == 0 {
                    return match sendto_on_behalf(&dup, &[], flags, raw_dest) {
                        Ok(n) => resp_ok(id, n as i64),
                        Err(e) => resp_errno(id, e.raw_os_error().unwrap_or(libc::EIO)),
                    };
                }
                // Copy in 64 KiB chunks so large loopback writes (>MAX_REMOTE_READ) succeed.
                let total_len = len as usize;
                let mut sent_total = 0usize;
                while sent_total < total_len {
                    let chunk_len = (total_len - sent_total).min(self::mem::MAX_REMOTE_READ);
                    let Some(chunk_addr) = buf_ptr.checked_add(sent_total as u64) else {
                        return resp_errno(id, libc::EFAULT);
                    };
                    let payload = match read_remote_mem(pid, chunk_addr, chunk_len) {
                        Ok(b) => b,
                        Err(_) => return fail_closed_fd(listener, id, state),
                    };
                    match sendto_on_behalf(&dup, &payload, flags, raw_dest) {
                        Ok(n) => {
                            let wrote = n as usize;
                            sent_total += wrote;
                            if wrote < chunk_len || stype == libc::SOCK_DGRAM {
                                break;
                            }
                        }
                        Err(e) => {
                            if sent_total > 0 {
                                break;
                            }
                            return resp_errno(id, e.raw_os_error().unwrap_or(libc::EIO));
                        }
                    }
                }
                return resp_ok(id, sent_total as i64);
            }
            let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
            state.push_event(Event {
                seq: 0,
                t_ms: 0,
                pid: event_pid,
                comm: comm.to_string(),
                syscall: "sendto".to_string(),
                kind: EventKind::DelegatedLoopback,
                family: family_name(ip),
                proto: Some(proto.to_string()),
                dst: Some(DstAddr {
                    ip: ip.to_string(),
                    port,
                }),
                dns_name: None,
                qtype: None,
                sni: None,
                http_host: None,
                unix_path: None,
                bytes: Some(len),
                tree_owned: Some(false),
                ppid,
                caller_module,
                action: EventAction::Denied,
                declared: None,
            });
            return resp_errno(id, libc::ECONNREFUSED);
        }

        let dns_name = state
            .dns_responder
            .as_ref()
            .and_then(|r| r.lookup_fake_ip(ip));
        let is_quic = stype == libc::SOCK_DGRAM && port == 443;
        let (sni, http_host) = if stype == libc::SOCK_STREAM && len > 0 && buf_ptr != 0 {
            let preview =
                read_remote_mem(pid, buf_ptr, (len as usize).min(16_384)).unwrap_or_default();
            crate::sink::parse::extract_stream_hosts(&preview)
        } else {
            (None, None)
        };
        let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid: event_pid,
            comm: comm.to_string(),
            syscall: "sendto".to_string(),
            kind: EventKind::Egress,
            family: family_name(ip),
            proto: Some(proto_name(stype).to_string()),
            dst: Some(DstAddr {
                ip: ip.to_string(),
                port,
            }),
            dns_name,
            qtype: None,
            sni,
            http_host,
            unix_path: None,
            bytes: Some(len),
            tree_owned: None,
            ppid,
            caller_module,
            action: if stype == libc::SOCK_DGRAM && !is_quic {
                EventAction::Faked
            } else {
                EventAction::Denied
            },
            declared: None,
        });
        return if stype == libc::SOCK_DGRAM && !is_quic {
            resp_ok(id, len as i64)
        } else {
            resp_errno(id, libc::ECONNREFUSED)
        };
    }

    resp_continue(id)
}

fn handle_sendmsg(
    listener: &OwnedFd,
    notif: &SeccompNotif,
    comm: &str,
    cfg: &RunConfig,
    state: &mut LoopState,
) -> SeccompNotifResp {
    let id = notif.id;
    let pid = notif.pid;
    let rip = notif.data.instruction_pointer;
    let fd = notif.data.args[0] as c_int;
    let msg_ptr = notif.data.args[1];
    let flags = notif.data.args[2] as c_int;
    let Ok(hdr) = read_remote_struct::<msghdr>(pid, msg_ptr) else {
        return fail_closed_fd(listener, id, state);
    };
    process_one_msghdr(
        listener, id, pid, rip, fd, &hdr, flags, comm, "sendmsg", cfg, state,
    )
}

fn handle_sendmmsg(
    listener: &OwnedFd,
    notif: &SeccompNotif,
    comm: &str,
    cfg: &RunConfig,
    state: &mut LoopState,
) -> SeccompNotifResp {
    let id = notif.id;
    let pid = notif.pid;
    let rip = notif.data.instruction_pointer;
    let fd = notif.data.args[0] as c_int;
    let vec_ptr = notif.data.args[1];
    let vlen = (notif.data.args[2] as usize).min(64);
    let flags = notif.data.args[3] as c_int;
    if vlen == 0 {
        return resp_ok(id, 0);
    }
    let mmsg_size = std::mem::size_of::<libc::mmsghdr>() as u64;
    let msg_len_off = std::mem::offset_of!(libc::mmsghdr, msg_len) as u64;
    let mut sent_count: i64 = 0;
    let mut last_resp = resp_continue(id);

    for i in 0..vlen {
        let entry_addr = vec_ptr + (i as u64) * mmsg_size;
        let Ok(entry) = read_remote_struct::<libc::mmsghdr>(pid, entry_addr) else {
            return fail_closed_fd(listener, id, state);
        };
        let r = process_one_msghdr(
            listener,
            id,
            pid,
            rip,
            fd,
            &entry.msg_hdr,
            flags,
            comm,
            "sendmmsg",
            cfg,
            state,
        );
        if r.flags == 0 && r.error == 0 {
            let msg_len_val = (r.val as u32).to_ne_bytes();
            if notif_id_valid(listener, id) {
                let _ = write_remote_mem(pid, entry_addr + msg_len_off, &msg_len_val);
            }
            sent_count += 1;
        } else if r.flags == 0 {
            last_resp = r;
        }
    }

    if sent_count > 0 {
        resp_ok(id, sent_count)
    } else {
        last_resp
    }
}

#[allow(clippy::too_many_arguments)]
fn process_one_msghdr(
    listener: &OwnedFd,
    id: u64,
    pid: u32,
    rip: u64,
    fd: c_int,
    hdr: &msghdr,
    flags: c_int,
    comm: &str,
    syscall: &str,
    cfg: &RunConfig,
    state: &mut LoopState,
) -> SeccompNotifResp {
    let dest_pair = if !hdr.msg_name.is_null() && hdr.msg_namelen > 0 {
        read_sockaddr_raw(
            listener,
            pid,
            id,
            hdr.msg_name as usize as u64,
            hdr.msg_namelen as u64,
        )
    } else {
        None
    };

    if let Some((_, ParsedSockAddr::Unix { path, .. })) = dest_pair.as_ref() {
        return handle_unix_dest(id, pid, rip, comm, syscall, path, cfg, state);
    }

    let dup = match dup_target_fd(pid, fd) {
        Ok(d) => d,
        Err(_) => return fail_closed_fd(listener, id, state),
    };
    let (Ok(stype), Ok(inode), Ok(domain)) =
        (socket_type(&dup), fd_inode(&dup), socket_domain(&dup))
    else {
        return fail_closed_fd(listener, id, state);
    };
    let peer_opt = if dest_pair.is_none() {
        socket_peer_bytes(&dup)
            .ok()
            .and_then(|b| parse_sockaddr(&b))
    } else {
        None
    };

    let (payload, total_len) = read_iovec_bytes(pid, hdr);

    match dest_pair.as_ref().map(|p| &p.1).or(peer_opt.as_ref()) {
        Some(ParsedSockAddr::Netlink) => return resp_continue(id),
        Some(ParsedSockAddr::Other { family }) => {
            return deny_exotic_family(
                id,
                pid,
                rip,
                comm,
                syscall,
                *family,
                Some(total_len as u64),
                state,
            );
        }
        None if is_exotic_domain(domain) => {
            return deny_exotic_family(
                id,
                pid,
                rip,
                comm,
                syscall,
                domain as u16,
                Some(total_len as u64),
                state,
            );
        }
        _ => {}
    }

    let dns_target = match dest_pair.as_ref().map(|p| &p.1) {
        Some(ParsedSockAddr::Inet { ip, port }) if *port == 53 && stype == libc::SOCK_DGRAM => {
            Some(DstAddr {
                ip: normalize_ip(*ip).to_string(),
                port: 53,
            })
        }
        None => state
            .dns_redirected
            .get(&inode)
            .map(|r| r.orig_peer.clone())
            .or_else(|| state.udp_dns_peers.get(&inode).cloned()),
        _ => None,
    };

    if let Some(dst) = dns_target {
        if state.dns_responder.is_some()
            && let Some(r) = redirect_and_send_dns(
                id, pid, rip, comm, syscall, &dup, inode, domain, &dst, &payload, flags, state,
            )
        {
            return r;
        }
        let parsed_dns = dns::parse_query(&payload);
        let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid: event_pid,
            comm: comm.to_string(),
            syscall: syscall.to_string(),
            kind: EventKind::DnsQuery,
            family: "inet".to_string(),
            proto: Some("udp".to_string()),
            dst: Some(dst),
            dns_name: parsed_dns.as_ref().map(|q| q.qname.clone()),
            qtype: parsed_dns.as_ref().map(|q| q.qtype),
            sni: None,
            http_host: None,
            unix_path: None,
            bytes: Some(total_len as u64),
            tree_owned: None,
            ppid,
            caller_module,
            action: EventAction::Faked,
            declared: None,
        });
        return resp_ok(id, total_len as i64);
    }

    let effective_inet = match dest_pair.as_ref().map(|p| &p.1).or(peer_opt.as_ref()) {
        Some(ParsedSockAddr::Inet { ip, port }) => Some((normalize_ip(*ip), *port)),
        _ => None,
    };

    if let Some((ip, port)) = effective_inet {
        if is_loopback_ip(ip) && port != 53 {
            let proto = proto_name(stype);
            let connected_ok = dest_pair.is_none()
                && stype == libc::SOCK_STREAM
                && state.is_approved_connected_tcp(&dup, inode);
            let allowed = connected_ok
                || cfg.manifest.defaults.loopback == LoopbackPolicy::Allow
                || (cfg.manifest.defaults.loopback == LoopbackPolicy::Tree
                    && (state.is_tree_loopback(ip, port, stype)
                        || loopback_explicitly_allowed(ip, port, proto, &cfg.manifest)));
            if allowed {
                if cfg.manifest.defaults.loopback == LoopbackPolicy::Tree
                    && !connected_ok
                    && !state.is_tree_loopback(ip, port, stype)
                {
                    let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
                    state.push_event(Event {
                        seq: 0,
                        t_ms: 0,
                        pid: event_pid,
                        comm: comm.to_string(),
                        syscall: syscall.to_string(),
                        kind: EventKind::DelegatedLoopback,
                        family: family_name(ip),
                        proto: Some(proto.to_string()),
                        dst: Some(DstAddr {
                            ip: ip.to_string(),
                            port,
                        }),
                        dns_name: None,
                        qtype: None,
                        sni: None,
                        http_host: None,
                        unix_path: None,
                        bytes: Some(total_len as u64),
                        tree_owned: Some(false),
                        ppid,
                        caller_module,
                        action: EventAction::AllowedLocal,
                        declared: None,
                    });
                }
                // Preserve CONTINUE only when ancillary control data is attached
                // to an already-approved local loopback socket.
                if hdr.msg_controllen > 0 {
                    return resp_continue(id);
                }
                let raw_dest = dest_pair.as_ref().map(|p| p.0.as_slice());
                return send_loopback_msghdr_on_behalf(
                    listener, id, pid, &dup, hdr, flags, stype, raw_dest, state,
                );
            }
            let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
            state.push_event(Event {
                seq: 0,
                t_ms: 0,
                pid: event_pid,
                comm: comm.to_string(),
                syscall: syscall.to_string(),
                kind: EventKind::DelegatedLoopback,
                family: family_name(ip),
                proto: Some(proto.to_string()),
                dst: Some(DstAddr {
                    ip: ip.to_string(),
                    port,
                }),
                dns_name: None,
                qtype: None,
                sni: None,
                http_host: None,
                unix_path: None,
                bytes: Some(total_len as u64),
                tree_owned: Some(false),
                ppid,
                caller_module,
                action: EventAction::Denied,
                declared: None,
            });
            return resp_errno(id, libc::ECONNREFUSED);
        }

        let dns_name = state
            .dns_responder
            .as_ref()
            .and_then(|r| r.lookup_fake_ip(ip));
        let is_quic = stype == libc::SOCK_DGRAM && port == 443;
        let (sni, http_host) = if stype == libc::SOCK_STREAM && !payload.is_empty() {
            crate::sink::parse::extract_stream_hosts(&payload)
        } else {
            (None, None)
        };
        let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid: event_pid,
            comm: comm.to_string(),
            syscall: syscall.to_string(),
            kind: EventKind::Egress,
            family: family_name(ip),
            proto: Some(proto_name(stype).to_string()),
            dst: Some(DstAddr {
                ip: ip.to_string(),
                port,
            }),
            dns_name,
            qtype: None,
            sni,
            http_host,
            unix_path: None,
            bytes: Some(total_len as u64),
            tree_owned: None,
            ppid,
            caller_module,
            action: if stype == libc::SOCK_DGRAM && !is_quic {
                EventAction::Faked
            } else {
                EventAction::Denied
            },
            declared: None,
        });
        return if stype == libc::SOCK_DGRAM && !is_quic {
            resp_ok(id, total_len as i64)
        } else {
            resp_errno(id, libc::ECONNREFUSED)
        };
    }

    resp_continue(id)
}

fn handle_recvfrom(
    listener: &OwnedFd,
    notif: &SeccompNotif,
    state: &mut LoopState,
) -> Option<SeccompNotifResp> {
    let id = notif.id;
    let pid = notif.pid;
    if state.dns_redirected.is_empty() {
        return Some(resp_continue(id));
    }
    let fd = notif.data.args[0] as c_int;
    let buf_ptr = notif.data.args[1];
    let buf_len = (notif.data.args[2] as usize).min(65_535);
    let flags = notif.data.args[3] as c_int;
    let src_addr_ptr = notif.data.args[4];
    let addrlen_ptr = notif.data.args[5];

    let dup = match dup_target_fd(pid, fd) {
        Ok(d) => d,
        Err(_) => return Some(resp_continue(id)),
    };
    let Ok(inode) = fd_inode(&dup) else {
        return Some(resp_continue(id));
    };
    let Some(redir) = state.dns_redirected.get(&inode).cloned() else {
        return Some(resp_continue(id));
    };

    let nonblock = (flags & libc::MSG_DONTWAIT) != 0 || fd_is_nonblock(&dup);
    let mut recv_buf = vec![0u8; buf_len.max(1)];
    match recv_on_behalf(&dup, &mut recv_buf[..buf_len], libc::MSG_DONTWAIT) {
        Ok(n) => Some(finish_recvfrom_reply(
            listener,
            id,
            pid,
            buf_ptr,
            src_addr_ptr,
            addrlen_ptr,
            &recv_buf[..n],
            &redir.orig_peer_raw,
        )),
        Err(e)
            if e.raw_os_error() == Some(libc::EAGAIN)
                || e.raw_os_error() == Some(libc::EWOULDBLOCK) =>
        {
            if nonblock {
                return Some(resp_errno(id, libc::EAGAIN));
            }
            // Wait briefly inline (loopback responder answers in ~0.1 ms).
            if poll_readable(&dup, 10) {
                return match recv_on_behalf(&dup, &mut recv_buf[..buf_len], libc::MSG_DONTWAIT) {
                    Ok(n) => Some(finish_recvfrom_reply(
                        listener,
                        id,
                        pid,
                        buf_ptr,
                        src_addr_ptr,
                        addrlen_ptr,
                        &recv_buf[..n],
                        &redir.orig_peer_raw,
                    )),
                    Err(e2) => Some(resp_errno(id, e2.raw_os_error().unwrap_or(libc::EAGAIN))),
                };
            }
            // Defer blocking wait to a scoped helper thread so the main loop never stalls.
            let Ok(listener_dup) = listener.try_clone() else {
                state.supervisor_faulted = true;
                return Some(resp_errno(id, libc::EIO));
            };
            let handle = thread::spawn(move || {
                loop {
                    if !notif_id_valid(&listener_dup, id) {
                        return;
                    }
                    if poll_readable(&dup, 50) {
                        let resp = match recv_on_behalf(
                            &dup,
                            &mut recv_buf[..buf_len],
                            libc::MSG_DONTWAIT,
                        ) {
                            Ok(n) => finish_recvfrom_reply(
                                &listener_dup,
                                id,
                                pid,
                                buf_ptr,
                                src_addr_ptr,
                                addrlen_ptr,
                                &recv_buf[..n],
                                &redir.orig_peer_raw,
                            ),
                            Err(err) => resp_errno(id, err.raw_os_error().unwrap_or(libc::EIO)),
                        };
                        let _ = notif_send(&listener_dup, &resp);
                        return;
                    }
                }
            });
            state.recv_threads.retain(|h| !h.is_finished());
            state.recv_threads.push(handle);
            None
        }
        Err(e) => Some(resp_errno(id, e.raw_os_error().unwrap_or(libc::EIO))),
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_recvfrom_reply(
    listener: &OwnedFd,
    id: u64,
    pid: u32,
    buf_ptr: u64,
    src_addr_ptr: u64,
    addrlen_ptr: u64,
    data: &[u8],
    orig_peer_raw: &[u8],
) -> SeccompNotifResp {
    if !notif_id_valid(listener, id) {
        return resp_errno(id, libc::ENOENT);
    }
    if !data.is_empty() && write_remote_mem(pid, buf_ptr, data).is_err() {
        return resp_errno(id, libc::EFAULT);
    }
    if src_addr_ptr != 0 && addrlen_ptr != 0 {
        let Ok(cap_bytes) = read_remote_mem(pid, addrlen_ptr, 4) else {
            return resp_errno(id, libc::EFAULT);
        };
        let Ok(cap_arr): Result<[u8; 4], _> = cap_bytes.try_into() else {
            return resp_errno(id, libc::EFAULT);
        };
        let cap = u32::from_ne_bytes(cap_arr) as usize;
        let copy_len = cap.min(orig_peer_raw.len());
        if copy_len > 0 && write_remote_mem(pid, src_addr_ptr, &orig_peer_raw[..copy_len]).is_err()
        {
            return resp_errno(id, libc::EFAULT);
        }
        let full_len = (orig_peer_raw.len() as u32).to_ne_bytes();
        if write_remote_mem(pid, addrlen_ptr, &full_len).is_err() {
            return resp_errno(id, libc::EFAULT);
        }
    }
    resp_ok(id, data.len() as i64)
}

fn handle_recvmsg(
    listener: &OwnedFd,
    notif: &SeccompNotif,
    state: &mut LoopState,
) -> Option<SeccompNotifResp> {
    let id = notif.id;
    let pid = notif.pid;
    if state.dns_redirected.is_empty() {
        return Some(resp_continue(id));
    }
    let fd = notif.data.args[0] as c_int;
    let msg_ptr = notif.data.args[1];
    let flags = notif.data.args[2] as c_int;

    let dup = match dup_target_fd(pid, fd) {
        Ok(d) => d,
        Err(_) => return Some(resp_continue(id)),
    };
    let Ok(inode) = fd_inode(&dup) else {
        return Some(resp_continue(id));
    };
    let Some(redir) = state.dns_redirected.get(&inode).cloned() else {
        return Some(resp_continue(id));
    };

    let Ok(hdr) = read_remote_struct::<msghdr>(pid, msg_ptr) else {
        return Some(resp_errno(id, libc::EFAULT));
    };
    let msg_name_addr = hdr.msg_name as usize as u64;
    let msg_namelen = hdr.msg_namelen as usize;
    let iovs = read_iovec_descriptors(pid, &hdr);
    let total_cap: usize = iovs.iter().map(|(_, l)| *l).sum::<usize>().min(65_535);
    let nonblock = (flags & libc::MSG_DONTWAIT) != 0 || fd_is_nonblock(&dup);
    let mut recv_buf = vec![0u8; total_cap.max(1)];

    match recv_on_behalf(&dup, &mut recv_buf[..total_cap], libc::MSG_DONTWAIT) {
        Ok(n) => Some(finish_recvmsg_reply(
            listener,
            id,
            pid,
            msg_ptr,
            msg_name_addr,
            msg_namelen,
            &iovs,
            &recv_buf[..n],
            &redir.orig_peer_raw,
        )),
        Err(e)
            if e.raw_os_error() == Some(libc::EAGAIN)
                || e.raw_os_error() == Some(libc::EWOULDBLOCK) =>
        {
            if nonblock {
                return Some(resp_errno(id, libc::EAGAIN));
            }
            if poll_readable(&dup, 10) {
                return match recv_on_behalf(&dup, &mut recv_buf[..total_cap], libc::MSG_DONTWAIT) {
                    Ok(n) => Some(finish_recvmsg_reply(
                        listener,
                        id,
                        pid,
                        msg_ptr,
                        msg_name_addr,
                        msg_namelen,
                        &iovs,
                        &recv_buf[..n],
                        &redir.orig_peer_raw,
                    )),
                    Err(e2) => Some(resp_errno(id, e2.raw_os_error().unwrap_or(libc::EAGAIN))),
                };
            }
            let Ok(listener_dup) = listener.try_clone() else {
                state.supervisor_faulted = true;
                return Some(resp_errno(id, libc::EIO));
            };
            let handle = thread::spawn(move || {
                loop {
                    if !notif_id_valid(&listener_dup, id) {
                        return;
                    }
                    if poll_readable(&dup, 50) {
                        let resp = match recv_on_behalf(
                            &dup,
                            &mut recv_buf[..total_cap],
                            libc::MSG_DONTWAIT,
                        ) {
                            Ok(n) => finish_recvmsg_reply(
                                &listener_dup,
                                id,
                                pid,
                                msg_ptr,
                                msg_name_addr,
                                msg_namelen,
                                &iovs,
                                &recv_buf[..n],
                                &redir.orig_peer_raw,
                            ),
                            Err(err) => resp_errno(id, err.raw_os_error().unwrap_or(libc::EIO)),
                        };
                        let _ = notif_send(&listener_dup, &resp);
                        return;
                    }
                }
            });
            state.recv_threads.retain(|h| !h.is_finished());
            state.recv_threads.push(handle);
            None
        }
        Err(e) => Some(resp_errno(id, e.raw_os_error().unwrap_or(libc::EIO))),
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_recvmsg_reply(
    listener: &OwnedFd,
    id: u64,
    pid: u32,
    msg_ptr: u64,
    msg_name_addr: u64,
    msg_namelen: usize,
    iovs: &[(u64, usize)],
    data: &[u8],
    orig_peer_raw: &[u8],
) -> SeccompNotifResp {
    if !notif_id_valid(listener, id) {
        return resp_errno(id, libc::ENOENT);
    }
    let mut off = 0usize;
    for &(base, len) in iovs {
        if off >= data.len() {
            break;
        }
        let take = len.min(data.len() - off);
        if take > 0 && write_remote_mem(pid, base, &data[off..off + take]).is_err() {
            return resp_errno(id, libc::EFAULT);
        }
        off += take;
    }
    if msg_name_addr != 0 && msg_namelen > 0 {
        let copy_len = msg_namelen.min(orig_peer_raw.len());
        if copy_len > 0 && write_remote_mem(pid, msg_name_addr, &orig_peer_raw[..copy_len]).is_err()
        {
            return resp_errno(id, libc::EFAULT);
        }
        let namelen_off = std::mem::offset_of!(msghdr, msg_namelen) as u64;
        let full_len = (orig_peer_raw.len() as u32).to_ne_bytes();
        let _ = write_remote_mem(pid, msg_ptr + namelen_off, &full_len);
    }
    // Clear msg_controllen and msg_flags because recv_on_behalf reads no ancillary data.
    let controllen_off = std::mem::offset_of!(msghdr, msg_controllen) as u64;
    let flags_off = std::mem::offset_of!(msghdr, msg_flags) as u64;
    // SAFETY: zeroed msghdr is inspected only via size_of_val to match the target
    // ABI widths of msg_controllen (usize on glibc, socklen_t on musl) and msg_flags.
    let zero_hdr: msghdr = unsafe { std::mem::zeroed() };
    let zero_bytes = [0u8; 8];
    let clen_size = std::mem::size_of_val(&zero_hdr.msg_controllen);
    let flags_size = std::mem::size_of_val(&zero_hdr.msg_flags);
    let _ = write_remote_mem(pid, msg_ptr + controllen_off, &zero_bytes[..clen_size]);
    let _ = write_remote_mem(pid, msg_ptr + flags_off, &zero_bytes[..flags_size]);
    resp_ok(id, data.len() as i64)
}

fn poll_readable(fd: &OwnedFd, timeout_ms: c_int) -> bool {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pfd references a valid open descriptor for timeout_ms milliseconds.
    unsafe { libc::poll(&mut pfd, 1, timeout_ms) > 0 && (pfd.revents & libc::POLLIN) != 0 }
}

#[allow(clippy::too_many_arguments)]
fn send_loopback_msghdr_on_behalf(
    listener: &OwnedFd,
    id: u64,
    pid: u32,
    dup: &OwnedFd,
    hdr: &msghdr,
    flags: c_int,
    stype: c_int,
    raw_dest: Option<&[u8]>,
    state: &mut LoopState,
) -> SeccompNotifResp {
    let iovs = read_iovec_descriptors(pid, hdr);
    if iovs.is_empty() {
        return match sendto_on_behalf(dup, &[], flags, raw_dest) {
            Ok(n) => resp_ok(id, n as i64),
            Err(e) => resp_errno(id, e.raw_os_error().unwrap_or(libc::EIO)),
        };
    }

    // Datagrams must be delivered in one sendto so message boundaries stay intact.
    if stype == libc::SOCK_DGRAM {
        let mut combined = Vec::new();
        for (base, len) in iovs {
            if combined.len().saturating_add(len) > self::mem::MAX_REMOTE_READ {
                return resp_errno(id, libc::EMSGSIZE);
            }
            let chunk = match read_remote_mem(pid, base, len) {
                Ok(b) => b,
                Err(_) => return fail_closed_fd(listener, id, state),
            };
            combined.extend_from_slice(&chunk);
        }
        return match sendto_on_behalf(dup, &combined, flags, raw_dest) {
            Ok(n) => resp_ok(id, n as i64),
            Err(e) => resp_errno(id, e.raw_os_error().unwrap_or(libc::EIO)),
        };
    }

    // Stream sockets: copy and write in MAX_REMOTE_READ chunks without CONTINUE.
    let mut sent_total = 0usize;
    'outer: for (base, len) in iovs {
        let mut off = 0usize;
        while off < len {
            let chunk_len = (len - off).min(self::mem::MAX_REMOTE_READ);
            let Some(chunk_addr) = base.checked_add(off as u64) else {
                return resp_errno(id, libc::EFAULT);
            };
            let chunk = match read_remote_mem(pid, chunk_addr, chunk_len) {
                Ok(b) => b,
                Err(_) => return fail_closed_fd(listener, id, state),
            };
            match sendto_on_behalf(dup, &chunk, flags, raw_dest) {
                Ok(n) => {
                    let wrote = n as usize;
                    sent_total += wrote;
                    off += wrote;
                    if wrote < chunk_len {
                        break 'outer;
                    }
                }
                Err(e) => {
                    if sent_total > 0 {
                        break 'outer;
                    }
                    return resp_errno(id, e.raw_os_error().unwrap_or(libc::EIO));
                }
            }
        }
    }
    resp_ok(id, sent_total as i64)
}

fn read_iovec_array(pid: u32, hdr: &msghdr) -> Vec<iovec> {
    const MAX_IOV: usize = 1024;
    // On glibc msg_iovlen is usize; on musl it is c_int (signed).
    #[allow(clippy::useless_conversion)]
    let count = usize::try_from(hdr.msg_iovlen).unwrap_or(0).min(MAX_IOV);
    if hdr.msg_iov.is_null() || count == 0 {
        return Vec::new();
    }
    let iov_size = std::mem::size_of::<iovec>();
    let base = hdr.msg_iov as usize as u64;
    if let Some(total_bytes) = count.checked_mul(iov_size)
        && total_bytes <= self::mem::MAX_REMOTE_READ
        && let Ok(bytes) = read_remote_mem(pid, base, total_bytes)
    {
        return bytes
            .chunks_exact(iov_size)
            .map(|ch| {
                // SAFETY: `ch` has exact `size_of::<iovec>()` initialized bytes read from remote memory.
                unsafe { ch.as_ptr().cast::<iovec>().read_unaligned() }
            })
            .collect();
    }
    let mut out = Vec::with_capacity(count.min(16));
    for i in 0..count {
        let Ok(iov) = read_remote_struct::<iovec>(pid, base + (i as u64) * (iov_size as u64))
        else {
            break;
        };
        out.push(iov);
    }
    out
}

fn read_iovec_descriptors(pid: u32, hdr: &msghdr) -> Vec<(u64, usize)> {
    read_iovec_array(pid, hdr)
        .into_iter()
        .filter(|iov| !iov.iov_base.is_null() && iov.iov_len > 0)
        .map(|iov| (iov.iov_base as usize as u64, iov.iov_len))
        .collect()
}

fn read_iovec_bytes(pid: u32, hdr: &msghdr) -> (Vec<u8>, usize) {
    let iovs = read_iovec_array(pid, hdr);
    if iovs.is_empty() {
        return (Vec::new(), 0);
    }
    let mut out = Vec::new();
    let mut total = 0usize;
    for iov in iovs {
        total = total.saturating_add(iov.iov_len);
        if out.len() < 4096 && iov.iov_len > 0 && !iov.iov_base.is_null() {
            let take = (4096 - out.len()).min(iov.iov_len);
            if let Ok(chunk) = read_remote_mem(pid, iov.iov_base as usize as u64, take) {
                out.extend_from_slice(&chunk);
            }
        }
    }
    (out, total)
}

fn proto_name(stype: c_int) -> &'static str {
    if stype == libc::SOCK_DGRAM {
        "udp"
    } else {
        "tcp"
    }
}

fn family_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(_) => "inet".to_string(),
        IpAddr::V6(_) => "inet6".to_string(),
    }
}

fn is_exotic_domain(domain: c_int) -> bool {
    !matches!(
        domain,
        libc::AF_INET | libc::AF_INET6 | libc::AF_UNIX | libc::AF_NETLINK | libc::AF_UNSPEC
    )
}

fn other_family_name(family: u16) -> String {
    match family as i32 {
        libc::AF_VSOCK => "vsock".to_string(),
        libc::AF_PACKET => "packet".to_string(),
        libc::AF_BLUETOOTH => "bluetooth".to_string(),
        libc::AF_TIPC => "tipc".to_string(),
        44 => "xdp".to_string(),
        _ => format!("af({family})"),
    }
}

#[allow(clippy::too_many_arguments)]
fn deny_exotic_family(
    id: u64,
    pid: u32,
    rip: u64,
    comm: &str,
    syscall: &str,
    family: u16,
    bytes: Option<u64>,
    state: &LoopState,
) -> SeccompNotifResp {
    let (event_pid, ppid, caller_module) = non_local_attr(pid, rip);
    state.push_event(Event {
        seq: 0,
        t_ms: 0,
        pid: event_pid,
        comm: comm.to_string(),
        syscall: syscall.to_string(),
        kind: EventKind::Egress,
        family: other_family_name(family),
        proto: None,
        dst: None,
        dns_name: None,
        qtype: None,
        sni: None,
        http_host: None,
        unix_path: None,
        bytes,
        tree_owned: None,
        ppid,
        caller_module,
        action: EventAction::Denied,
        declared: None,
    });
    resp_errno(id, libc::ECONNREFUSED)
}
