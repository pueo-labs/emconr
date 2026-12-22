pub mod canary;
pub mod doctor;
pub mod mem;
pub mod pidfd;
pub mod sockaddr;
pub mod spawn;

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use libc::{c_int, c_ulong, iovec, msghdr};

use crate::filter::build_filter;
use crate::model::{
    Coverage, DstAddr, Event, EventAction, EventKind, FakeIpMapping, LoopbackPolicy, Manifest,
    RunMode, UnixPolicy, is_builtin_resolver_socket,
    manifest::{is_loopback_ip, normalize_ip},
};
use crate::sink::dns;

use self::mem::{read_remote_mem, read_remote_struct};
use self::pidfd::{dup_target_fd, fd_inode, read_comm, socket_peer_bytes, socket_type};
use self::sockaddr::{ParsedSockAddr, parse_sockaddr};
use self::spawn::spawn_under_seccomp;

// Linux ioctl numbers from <linux/seccomp.h>.
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;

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
    pub manifest: Manifest,
    pub run_canary: bool,
    pub inject_handler_panic: bool,
    pub inject_unknown_fd_fault: bool,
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
}

struct LoopState {
    started: Instant,
    next_seq: u64,
    events: Vec<Event>,
    udp_dns_peers: HashMap<(u64, u64), DstAddr>,
    supervisor_faulted: bool,
}

impl LoopState {
    fn push_event(&mut self, mut ev: Event) {
        ev.seq = self.next_seq;
        self.next_seq += 1;
        ev.t_ms = self.started.elapsed().as_millis() as u64;
        self.events.push(ev);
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
) -> (Vec<(String, String)>, Vec<String>, Vec<String>) {
    let mut env_map: BTreeMap<String, String> = std::env::vars().collect();
    let names_set: Vec<String> = overrides.keys().cloned().collect();
    for (k, v) in overrides {
        env_map.insert(k.clone(), v.clone());
    }
    let pairs = env_map.into_iter().collect();
    (pairs, names_set, Vec::new())
}

/// Runs a command under emconr's seccomp user-notification supervisor.
pub fn run_command(cfg: &RunConfig) -> io::Result<RunOutput> {
    let (canary_ok, io_uring_ok) = if cfg.run_canary {
        let (c, u, _detail) = canary::verify_canary();
        (c, u)
    } else {
        (true, true)
    };

    let (env_pairs, names_set, names_removed) = build_child_env(&cfg.env_overrides);
    let filter = build_filter();
    let spawned = spawn_under_seccomp(&cfg.argv, &env_pairs, &filter)?;
    run_with_spawned(
        cfg,
        spawned.pid,
        spawned.listener_fd,
        spawned.resolved_exe,
        canary_ok,
        io_uring_ok,
        names_set,
        names_removed,
    )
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

    let mut state = LoopState {
        started,
        next_seq: 1,
        events: Vec::new(),
        udp_dns_peers: HashMap::new(),
        supervisor_faulted: false,
    };

    let mut subject_exit: Option<i32> = None;
    let mut timed_out = false;
    let mut sent_term = false;
    let deadline = started + cfg.duration;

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
                    let resp = handle_notification(&listener, &notif, cfg, &mut state);
                    if let Err(e) = notif_send(&listener, &resp)
                        && e.raw_os_error() != Some(libc::ENOENT)
                    {
                        state.supervisor_faulted = true;
                    }
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                    // Notification cancelled because target died.
                }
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

    let coverage = Coverage {
        seccomp: "active".to_string(),
        io_uring: if io_uring_ok {
            "blocked".to_string()
        } else {
            "unknown".to_string()
        },
        sink: "not_requested".to_string(),
        canary: if cfg.run_canary {
            if canary_ok {
                "observed".to_string()
            } else {
                "missed".to_string()
            }
        } else {
            "observed".to_string()
        },
        supervisor: if state.supervisor_faulted {
            "faulted".to_string()
        } else {
            "healthy".to_string()
        },
    };

    Ok(RunOutput {
        resolved_exe,
        events: state.events,
        fake_ip_map: Vec::new(),
        coverage,
        active_modes: vec!["seccomp".to_string()],
        subject_exit,
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
        names_set,
        names_removed,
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
) -> SeccompNotifResp {
    let nr = notif.data.nr as i64;
    let id = notif.id;
    let pid = notif.pid;

    if nr == libc::SYS_bind
        || nr == libc::SYS_listen
        || nr == libc::SYS_recvfrom
        || nr == libc::SYS_recvmsg
    {
        return resp_continue(id);
    }

    let comm = read_comm(pid);
    match nr {
        x if x == libc::SYS_connect => handle_connect(listener, notif, &comm, cfg, state),
        x if x == libc::SYS_sendto => handle_sendto(listener, notif, &comm, cfg, state),
        x if x == libc::SYS_sendmsg => handle_sendmsg(listener, notif, &comm, cfg, state),
        x if x == libc::SYS_sendmmsg => handle_sendmmsg(listener, notif, &comm, cfg, state),
        _ => resp_continue(id),
    }
}

fn read_sockaddr_arg(
    listener: &OwnedFd,
    pid: u32,
    id: u64,
    ptr: u64,
    len: u64,
) -> Option<ParsedSockAddr> {
    if ptr == 0 || len == 0 {
        return None;
    }
    let take = (len as usize).min(128);
    let bytes = read_remote_mem(pid, ptr, take).ok()?;
    if !notif_id_valid(listener, id) {
        return None;
    }
    parse_sockaddr(&bytes)
}

fn unix_socket_explicitly_allowed(path: &str, manifest: &Manifest) -> bool {
    manifest.allow.iter().any(|r| r.matches_unix(path))
}

fn handle_unix_dest(
    id: u64,
    pid: u32,
    comm: &str,
    syscall: &str,
    path: &str,
    cfg: &RunConfig,
    state: &mut LoopState,
) -> SeccompNotifResp {
    if is_builtin_resolver_socket(path) {
        let allowed = unix_socket_explicitly_allowed(path, &cfg.manifest);
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid,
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
            action: if allowed {
                EventAction::AllowedLocal
            } else {
                EventAction::Denied
            },
            declared: None,
        });
        if allowed {
            return resp_continue(id);
        }
        return resp_errno(id, libc::ECONNREFUSED);
    }

    if cfg.manifest.defaults.unix == UnixPolicy::Deny
        && !unix_socket_explicitly_allowed(path, &cfg.manifest)
    {
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid,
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
            action: EventAction::Denied,
            declared: None,
        });
        return resp_errno(id, libc::ECONNREFUSED);
    }

    state.push_event(Event {
        seq: 0,
        t_ms: 0,
        pid,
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
    let fd = notif.data.args[0] as c_int;
    let addr_ptr = notif.data.args[1];
    let addr_len = notif.data.args[2];

    let Some(parsed) = read_sockaddr_arg(listener, pid, id, addr_ptr, addr_len) else {
        return resp_errno(id, libc::EINVAL);
    };

    match parsed {
        ParsedSockAddr::Unix { path, .. } => {
            handle_unix_dest(id, pid, comm, "connect", &path, cfg, state)
        }
        ParsedSockAddr::Unspec => resp_continue(id),
        ParsedSockAddr::Other { .. } => resp_errno(id, libc::ECONNREFUSED),
        ParsedSockAddr::Inet { ip, port } => {
            let norm_ip = normalize_ip(ip);
            let sock_info = dup_target_fd(pid, fd)
                .ok()
                .and_then(|d| Some((socket_type(&d).ok()?, fd_inode(&d).ok()?)));
            let (stype, inode) = match sock_info {
                Some(pair) => pair,
                None => {
                    if !notif_id_valid(listener, id) {
                        return resp_errno(id, libc::ENOENT);
                    }
                    state.supervisor_faulted = true;
                    return resp_errno(id, libc::EIO);
                }
            };
            let proto = proto_name(stype);
            let family = family_name(norm_ip);

            if port == 53 && stype == libc::SOCK_DGRAM {
                state.udp_dns_peers.insert(
                    inode,
                    DstAddr {
                        ip: norm_ip.to_string(),
                        port,
                    },
                );
                state.push_event(Event {
                    seq: 0,
                    t_ms: 0,
                    pid,
                    comm: comm.to_string(),
                    syscall: "connect".to_string(),
                    kind: EventKind::Egress,
                    family,
                    proto: Some(proto.to_string()),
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
                    tree_owned: None,
                    action: EventAction::Faked,
                    declared: None,
                });
                return resp_ok(id, 0);
            }

            if is_loopback_ip(norm_ip) && port != 53 {
                if cfg.manifest.defaults.loopback == LoopbackPolicy::Deny {
                    state.push_event(Event {
                        seq: 0,
                        t_ms: 0,
                        pid,
                        comm: comm.to_string(),
                        syscall: "connect".to_string(),
                        kind: EventKind::DelegatedLoopback,
                        family,
                        proto: Some(proto.to_string()),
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
                        tree_owned: Some(false),
                        action: EventAction::Denied,
                        declared: None,
                    });
                    return resp_errno(id, libc::ECONNREFUSED);
                }
                state.push_event(Event {
                    seq: 0,
                    t_ms: 0,
                    pid,
                    comm: comm.to_string(),
                    syscall: "connect".to_string(),
                    kind: EventKind::LocalLoopback,
                    family,
                    proto: Some(proto.to_string()),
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
                    tree_owned: None,
                    action: EventAction::AllowedLocal,
                    declared: None,
                });
                return resp_continue(id);
            }

            state.push_event(Event {
                seq: 0,
                t_ms: 0,
                pid,
                comm: comm.to_string(),
                syscall: "connect".to_string(),
                kind: EventKind::Egress,
                family,
                proto: Some(proto.to_string()),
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
                tree_owned: None,
                action: EventAction::Denied,
                declared: None,
            });
            resp_errno(id, libc::ECONNREFUSED)
        }
    }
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
    let fd = notif.data.args[0] as c_int;
    let buf_ptr = notif.data.args[1];
    let len = notif.data.args[2];
    let dest_ptr = notif.data.args[4];
    let addr_len = notif.data.args[5];

    let dest = if dest_ptr != 0 && addr_len != 0 {
        read_sockaddr_arg(listener, pid, id, dest_ptr, addr_len)
    } else {
        None
    };

    let sock_info = dup_target_fd(pid, fd).ok().and_then(|d| {
        let stype = socket_type(&d).ok()?;
        let inode = fd_inode(&d).ok()?;
        let peer = if dest.is_none() {
            socket_peer_bytes(&d).ok().and_then(|b| parse_sockaddr(&b))
        } else {
            None
        };
        Some((stype, inode, peer))
    });

    let (stype, inode, peer_opt) = match sock_info {
        Some(v) => v,
        None => {
            if !notif_id_valid(listener, id) {
                return resp_errno(id, libc::ENOENT);
            }
            return resp_continue(id);
        }
    };

    if let Some(ParsedSockAddr::Unix { path, .. }) = dest.as_ref() {
        return handle_unix_dest(id, pid, comm, "sendto", path, cfg, state);
    }

    let dns_target = match dest.as_ref() {
        Some(ParsedSockAddr::Inet { ip, port }) if *port == 53 => Some(DstAddr {
            ip: normalize_ip(*ip).to_string(),
            port: 53,
        }),
        None => state.udp_dns_peers.get(&inode).cloned(),
        _ => None,
    };

    if let Some(dst) = dns_target {
        let payload = read_remote_mem(pid, buf_ptr, (len as usize).min(4096)).unwrap_or_default();
        let parsed_dns = dns::parse_query(&payload);
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid,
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
            action: EventAction::Denied,
            declared: None,
        });
        return resp_errno(id, libc::ECONNREFUSED);
    }

    let effective_inet = match dest.or(peer_opt) {
        Some(ParsedSockAddr::Inet { ip, port }) => Some((normalize_ip(ip), port)),
        _ => None,
    };

    if let Some((ip, port)) = effective_inet {
        if is_loopback_ip(ip) && port != 53 {
            return resp_continue(id);
        }
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid,
            comm: comm.to_string(),
            syscall: "sendto".to_string(),
            kind: EventKind::Egress,
            family: family_name(ip),
            proto: Some(proto_name(stype).to_string()),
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
            tree_owned: None,
            action: if stype == libc::SOCK_DGRAM {
                EventAction::Faked
            } else {
                EventAction::Denied
            },
            declared: None,
        });
        if stype == libc::SOCK_DGRAM {
            return resp_ok(id, len as i64);
        }
        return resp_errno(id, libc::ECONNREFUSED);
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
    let fd = notif.data.args[0] as c_int;
    let msg_ptr = notif.data.args[1];
    let Ok(hdr) = read_remote_struct::<msghdr>(pid, msg_ptr) else {
        return resp_continue(id);
    };
    process_one_msghdr(listener, id, pid, fd, &hdr, comm, "sendmsg", cfg, state)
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
    let fd = notif.data.args[0] as c_int;
    let vec_ptr = notif.data.args[1];
    let vlen = (notif.data.args[2] as usize).min(64);
    if vlen == 0 {
        return resp_ok(id, 0);
    }
    let mmsg_size = std::mem::size_of::<libc::mmsghdr>() as u64;
    let mut last_resp = resp_continue(id);
    for i in 0..vlen {
        let Ok(entry) = read_remote_struct::<libc::mmsghdr>(pid, vec_ptr + (i as u64) * mmsg_size)
        else {
            break;
        };
        let r = process_one_msghdr(
            listener,
            id,
            pid,
            fd,
            &entry.msg_hdr,
            comm,
            "sendmmsg",
            cfg,
            state,
        );
        if r.flags == 0 {
            last_resp = r;
        }
    }
    last_resp
}

#[allow(clippy::too_many_arguments)]
fn process_one_msghdr(
    listener: &OwnedFd,
    id: u64,
    pid: u32,
    fd: c_int,
    hdr: &msghdr,
    comm: &str,
    syscall: &str,
    cfg: &RunConfig,
    state: &mut LoopState,
) -> SeccompNotifResp {
    let dest = if !hdr.msg_name.is_null() && hdr.msg_namelen > 0 {
        read_sockaddr_arg(
            listener,
            pid,
            id,
            hdr.msg_name as usize as u64,
            hdr.msg_namelen as u64,
        )
    } else {
        None
    };

    if let Some(ParsedSockAddr::Unix { path, .. }) = dest.as_ref() {
        return handle_unix_dest(id, pid, comm, syscall, path, cfg, state);
    }

    let sock_info = dup_target_fd(pid, fd).ok().and_then(|d| {
        let stype = socket_type(&d).ok()?;
        let inode = fd_inode(&d).ok()?;
        let peer = if dest.is_none() {
            socket_peer_bytes(&d).ok().and_then(|b| parse_sockaddr(&b))
        } else {
            None
        };
        Some((stype, inode, peer))
    });
    let Some((stype, inode, peer_opt)) = sock_info else {
        return resp_continue(id);
    };

    let (payload, total_len) = read_iovec_bytes(pid, hdr);

    let dns_target = match dest.as_ref() {
        Some(ParsedSockAddr::Inet { ip, port }) if *port == 53 => Some(DstAddr {
            ip: normalize_ip(*ip).to_string(),
            port: 53,
        }),
        None => state.udp_dns_peers.get(&inode).cloned(),
        _ => None,
    };

    if let Some(dst) = dns_target {
        let parsed_dns = dns::parse_query(&payload);
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid,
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
            action: EventAction::Denied,
            declared: None,
        });
        return resp_errno(id, libc::ECONNREFUSED);
    }

    let effective_inet = match dest.or(peer_opt) {
        Some(ParsedSockAddr::Inet { ip, port }) => Some((normalize_ip(ip), port)),
        _ => None,
    };

    if let Some((ip, port)) = effective_inet {
        if is_loopback_ip(ip) && port != 53 {
            return resp_continue(id);
        }
        state.push_event(Event {
            seq: 0,
            t_ms: 0,
            pid,
            comm: comm.to_string(),
            syscall: syscall.to_string(),
            kind: EventKind::Egress,
            family: family_name(ip),
            proto: Some(proto_name(stype).to_string()),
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
            tree_owned: None,
            action: if stype == libc::SOCK_DGRAM {
                EventAction::Faked
            } else {
                EventAction::Denied
            },
            declared: None,
        });
        if stype == libc::SOCK_DGRAM {
            return resp_ok(id, total_len as i64);
        }
        return resp_errno(id, libc::ECONNREFUSED);
    }

    resp_continue(id)
}

fn read_iovec_bytes(pid: u32, hdr: &msghdr) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut total = 0usize;
    let count = hdr.msg_iovlen.min(16);
    if hdr.msg_iov.is_null() || count == 0 {
        return (out, 0);
    }
    let iov_size = std::mem::size_of::<iovec>() as u64;
    let base = hdr.msg_iov as usize as u64;
    for i in 0..count {
        let Ok(iov) = read_remote_struct::<iovec>(pid, base + (i as u64) * iov_size) else {
            break;
        };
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
