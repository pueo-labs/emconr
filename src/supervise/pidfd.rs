use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use libc::{c_int, c_long, socklen_t, stat};

fn read_proc_status_u32(pid: u32, key: &str) -> io::Result<u32> {
    let path = format!("/proc/{pid}/status");
    let text = fs::read_to_string(path)?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            let val = rest
                .trim()
                .parse::<u32>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(val);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("{key} line missing in /proc status"),
    ))
}

/// Resolves the thread-group ID (TGID) for a kernel task PID via `/proc/<pid>/status`.
pub fn resolve_tgid(pid: u32) -> io::Result<u32> {
    read_proc_status_u32(pid, "Tgid:")
}

fn parse_proc_status_field(line: &str, key: &str) -> Option<u32> {
    line.strip_prefix(key)?.trim().parse::<u32>().ok()
}

pub(crate) fn parse_tgid_and_ppid_from_status(tid: u32, status: &str) -> (u32, Option<u32>) {
    let mut tgid = None;
    let mut ppid = None;
    for line in status.lines() {
        if let Some(v) = parse_proc_status_field(line, "Tgid:") {
            tgid = Some(v);
        } else if let Some(v) = parse_proc_status_field(line, "PPid:") {
            ppid = Some(v);
        }
        if tgid.is_some() && ppid.is_some() {
            break;
        }
    }
    (tgid.unwrap_or(tid), ppid)
}

/// Reads the thread-group ID (`Tgid`, defaulting to `tid` on error) and parent
/// process ID (`PPid`) for `tid` in a single `/proc/<tid>/status` read.
pub fn read_tgid_and_ppid(tid: u32) -> (u32, Option<u32>) {
    match fs::read_to_string(format!("/proc/{tid}/status")) {
        Ok(text) => parse_tgid_and_ppid_from_status(tid, &text),
        Err(_) => (tid, None),
    }
}

/// Resolves the basename of the mapped object (e.g. `libc.so.6`, `python3`, or
/// `[vdso]`) containing `rip` in `/proc/<tgid>/maps`, never returning full
/// directory paths.
pub fn resolve_caller_module_for_tgid(tgid: u32, rip: u64) -> Option<String> {
    if rip == 0 {
        return None;
    }
    let file = fs::File::open(format!("/proc/{tgid}/maps")).ok()?;
    let mut text = String::new();
    file.take(1024 * 1024).read_to_string(&mut text).ok()?;
    parse_caller_module_from_maps(&text, rip)
}

pub(crate) fn parse_caller_module_from_maps(maps: &str, rip: u64) -> Option<String> {
    for line in maps.lines() {
        let mut fields = line.split_ascii_whitespace();
        let Some(range) = fields.next() else {
            continue;
        };
        let Some((start_s, end_s)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            u64::from_str_radix(start_s, 16),
            u64::from_str_radix(end_s, 16),
        ) else {
            continue;
        };
        if rip < start || rip >= end {
            continue;
        }
        // Columns: address perms offset dev inode [pathname]
        let mut rest = line;
        for _ in 0..5 {
            rest = rest.trim_start();
            let Some(ws) = rest.find(char::is_whitespace) else {
                rest = "";
                break;
            };
            rest = &rest[ws..];
        }
        let raw_path = rest.trim();
        if raw_path.is_empty() {
            return None;
        }
        let cleaned = raw_path
            .strip_suffix(" (deleted)")
            .unwrap_or(raw_path)
            .trim();
        if cleaned.starts_with('[') && cleaned.ends_with(']') {
            return Some(cleaned.to_string());
        }
        let base = Path::new(cleaned)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(cleaned);
        if !base.is_empty() {
            return Some(base.to_string());
        }
        return None;
    }
    None
}

/// Reads the short task command name via `/proc/<pid>/comm`.
pub fn read_comm(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

/// Opens a pidfd for the target process (TGID) using `SYS_pidfd_open`.
pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: SYS_pidfd_open takes a pid_t and flags=0 and returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) } as c_long;
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pidfd_open returned a fresh valid file descriptor owned by us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as c_int) })
}

/// Duplicates `target_fd` from the process referenced by `pidfd` via `SYS_pidfd_getfd`.
pub fn pidfd_getfd(pidfd: &OwnedFd, target_fd: c_int) -> io::Result<OwnedFd> {
    // SAFETY: pidfd is a valid OwnedFd, target_fd is an integer fd number, flags=0.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), target_fd, 0u32) }
        as c_long;
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pidfd_getfd returned a newly duplicated file descriptor owned by us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as c_int) })
}

/// Convenience helper: opens a pidfd for `notif_pid`'s thread group and duplicates `target_fd`.
pub fn dup_target_fd(notif_pid: u32, target_fd: c_int) -> io::Result<OwnedFd> {
    let tgid = resolve_tgid(notif_pid)?;
    let pidfd = pidfd_open(tgid)?;
    pidfd_getfd(&pidfd, target_fd)
}

/// Returns `(st_dev, st_ino)` for a duplicated socket fd so state can be tracked
/// across `dup`, `dup2`, and threads.
pub fn fd_inode(fd: &OwnedFd) -> io::Result<(u64, u64)> {
    let mut st = std::mem::MaybeUninit::<stat>::uninit();
    // SAFETY: fd is a valid open descriptor and st points to writable stat storage.
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded and initialized st.
    let st = unsafe { st.assume_init() };
    Ok((st.st_dev, st.st_ino))
}

/// Queries `SO_TYPE` (e.g. `SOCK_STREAM`, `SOCK_DGRAM`) on a duplicated socket descriptor.
pub fn socket_type(fd: &OwnedFd) -> io::Result<c_int> {
    let mut val: c_int = 0;
    let mut len: socklen_t = std::mem::size_of::<c_int>() as socklen_t;
    // SAFETY: fd is open, val/len point to properly sized writable storage.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut val as *mut c_int).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(val)
}

/// Reads the current peer sockaddr from a connected socket descriptor via `getpeername`.
pub fn socket_peer_bytes(fd: &OwnedFd) -> io::Result<Vec<u8>> {
    let mut storage = [0u8; 128];
    let mut len: socklen_t = storage.len() as socklen_t;
    // SAFETY: fd is open and storage has capacity len.
    let rc = unsafe {
        libc::getpeername(
            fd.as_raw_fd(),
            storage.as_mut_ptr().cast::<libc::sockaddr>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let take = (len as usize).min(storage.len());
    Ok(storage[..take].to_vec())
}

/// Reads the local bound sockaddr of a socket descriptor via `getsockname`.
pub fn socket_local_bytes(fd: &OwnedFd) -> io::Result<Vec<u8>> {
    let mut storage = [0u8; 128];
    let mut len: socklen_t = storage.len() as socklen_t;
    // SAFETY: fd is open and storage has capacity len.
    let rc = unsafe {
        libc::getsockname(
            fd.as_raw_fd(),
            storage.as_mut_ptr().cast::<libc::sockaddr>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let take = (len as usize).min(storage.len());
    Ok(storage[..take].to_vec())
}

/// Executes `bind` on a duplicated socket descriptor using supervisor-owned memory
/// (eliminating TOCTOU races versus `SECCOMP_USER_NOTIF_FLAG_CONTINUE`).
pub fn bind_on_behalf(fd: &OwnedFd, raw_addr: &[u8]) -> io::Result<()> {
    // SAFETY: fd is a valid socket descriptor and raw_addr holds socklen bytes.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            raw_addr.as_ptr().cast::<libc::sockaddr>(),
            raw_addr.len() as socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Executes `listen` on a duplicated socket descriptor.
pub fn listen_on_behalf(fd: &OwnedFd, backlog: c_int) -> io::Result<()> {
    // SAFETY: fd is a valid socket descriptor.
    let rc = unsafe { libc::listen(fd.as_raw_fd(), backlog) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Executes `connect` on a duplicated socket descriptor using supervisor-owned memory
/// (eliminating TOCTOU races versus `SECCOMP_USER_NOTIF_FLAG_CONTINUE`).
pub fn connect_on_behalf(fd: &OwnedFd, raw_addr: &[u8]) -> io::Result<()> {
    // SAFETY: fd is a valid socket descriptor and raw_addr holds socklen bytes.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            raw_addr.as_ptr().cast::<libc::sockaddr>(),
            raw_addr.len() as socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Queries `SO_DOMAIN` (e.g. `AF_INET`, `AF_INET6`, `AF_UNIX`) on a duplicated socket.
pub fn socket_domain(fd: &OwnedFd) -> io::Result<c_int> {
    let mut val: c_int = 0;
    let mut len: socklen_t = std::mem::size_of::<c_int>() as socklen_t;
    // SAFETY: fd is open, val/len point to properly sized writable storage.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&mut val as *mut c_int).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(val)
}

/// Returns true if the open file description has `O_NONBLOCK` set.
pub fn fd_is_nonblock(fd: &OwnedFd) -> bool {
    // SAFETY: F_GETFL takes no extra arguments on an open descriptor.
    let fl = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    fl >= 0 && (fl & libc::O_NONBLOCK) != 0
}

/// Executes `recv` on a duplicated socket descriptor.
pub fn recv_on_behalf(fd: &OwnedFd, buf: &mut [u8], flags: c_int) -> io::Result<usize> {
    // SAFETY: fd is open and buf is valid writable memory.
    let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), flags) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

/// Encodes a `SocketAddr` into raw Linux `sockaddr_in` or `sockaddr_in6` bytes.
pub fn encode_sockaddr(addr: std::net::SocketAddr) -> Vec<u8> {
    match addr {
        std::net::SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*v4.ip()).to_be(),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: sockaddr_in is plain old data with no uninitialized padding read needed.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    (&sa as *const libc::sockaddr_in).cast::<u8>(),
                    std::mem::size_of::<libc::sockaddr_in>(),
                )
            };
            bytes.to_vec()
        }
        std::net::SocketAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: sockaddr_in6 is plain old data.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    (&sa as *const libc::sockaddr_in6).cast::<u8>(),
                    std::mem::size_of::<libc::sockaddr_in6>(),
                )
            };
            bytes.to_vec()
        }
    }
}

/// Encodes `(ip, port)` matching the socket's address family (`AF_INET6` maps IPv4
/// to `::ffff:a.b.c.d` so source-address rewrites match dual-stack sockets).
pub fn encode_sockaddr_for_domain(
    ip: std::net::IpAddr,
    port: u16,
    domain: c_int,
) -> std::net::SocketAddr {
    match (ip, domain) {
        (std::net::IpAddr::V4(v4), libc::AF_INET6) => {
            std::net::SocketAddr::new(std::net::IpAddr::V6(v4.to_ipv6_mapped()), port)
        }
        (addr, _) => std::net::SocketAddr::new(addr, port),
    }
}

/// Ensures `fd` has a bound loopback ephemeral address matching `domain`, and
/// returns its normalized local `SocketAddr`.
pub fn ensure_bound_loopback(fd: &OwnedFd, domain: c_int) -> io::Result<std::net::SocketAddr> {
    if let Ok(local_raw) = socket_local_bytes(fd)
        && let Some(super::sockaddr::ParsedSockAddr::Inet { ip, port }) =
            super::sockaddr::parse_sockaddr(&local_raw)
        && port != 0
    {
        return Ok(std::net::SocketAddr::new(ip, port));
    }
    let bind_addr = if domain == libc::AF_INET6 {
        std::net::SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0)
    } else {
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0)
    };
    let raw = encode_sockaddr(bind_addr);
    if let Err(err) = bind_on_behalf(fd, &raw) {
        if domain == libc::AF_INET6 {
            // Fall back to `[::]:0` when IPv6 loopback (`::1`) is unavailable on the host.
            let unspec = encode_sockaddr(std::net::SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                0,
            ));
            bind_on_behalf(fd, &unspec)?;
        } else {
            return Err(err);
        }
    }
    let local_raw = socket_local_bytes(fd)?;
    match super::sockaddr::parse_sockaddr(&local_raw) {
        Some(super::sockaddr::ParsedSockAddr::Inet { ip, port }) => {
            Ok(std::net::SocketAddr::new(ip, port))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected local address after ephemeral loopback bind",
        )),
    }
}

/// Executes `sendto` on a duplicated socket descriptor using supervisor-owned buffers.
pub fn sendto_on_behalf(
    fd: &OwnedFd,
    payload: &[u8],
    flags: c_int,
    raw_addr: Option<&[u8]>,
) -> io::Result<isize> {
    let (ptr, len) = match raw_addr {
        Some(a) => (a.as_ptr().cast::<libc::sockaddr>(), a.len() as socklen_t),
        None => (std::ptr::null(), 0),
    };
    // SAFETY: fd is a valid socket descriptor; payload and optional raw_addr are valid slices.
    let n = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            payload.as_ptr().cast::<libc::c_void>(),
            payload.len(),
            flags,
            ptr,
            len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_caller_module_basename_and_special_mappings_without_paths() {
        let maps = concat!(
            "555555554000-555555560000 r-xp 00000000 08:01 123 /usr/bin/python3.12\n",
            "7f1234500000-7f1234620000 r-xp 00028000 08:01 456 /lib/x86_64-linux-gnu/libc.so.6 (deleted)\n",
            "7fff89abc000-7fff89abe000 r-xp 00000000 00:00 0                          [vdso]\n",
            "7fff89b00000-7fff89b10000 rwxp 00000000 00:00 0\n"
        );
        assert_eq!(
            parse_caller_module_from_maps(maps, 0x5555_5555_5000).as_deref(),
            Some("python3.12")
        );
        assert_eq!(
            parse_caller_module_from_maps(maps, 0x7f12_3451_0000).as_deref(),
            Some("libc.so.6")
        );
        assert_eq!(
            parse_caller_module_from_maps(maps, 0x7fff_89ab_c100).as_deref(),
            Some("[vdso]")
        );
        assert_eq!(parse_caller_module_from_maps(maps, 0x7fff_89b0_0100), None);
        assert_eq!(parse_caller_module_from_maps(maps, 0x1000), None);
    }

    #[test]
    fn parses_tgid_and_ppid_from_proc_status() {
        let status = "Name:\tcurl\nPid:\t1679564\nTgid:\t1679558\nPPid:\t1679541\n";
        assert_eq!(
            parse_tgid_and_ppid_from_status(1679564, status),
            (1679558, Some(1679541))
        );
        assert_eq!(parse_tgid_and_ppid_from_status(42, ""), (42, None));
    }
}
