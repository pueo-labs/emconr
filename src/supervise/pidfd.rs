use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use libc::{c_int, c_long, socklen_t, stat};

/// Resolves the thread-group ID (TGID) for a kernel task PID via `/proc/<pid>/status`.
pub fn resolve_tgid(pid: u32) -> io::Result<u32> {
    let path = format!("/proc/{pid}/status");
    let text = fs::read_to_string(path)?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            let tgid = rest
                .trim()
                .parse::<u32>()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(tgid);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "Tgid line missing in /proc status",
    ))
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
