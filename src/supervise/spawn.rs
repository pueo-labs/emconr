use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use libc::{c_char, c_int, c_long, sock_filter};

use super::pidfd::{pidfd_getfd, pidfd_open};

const SECCOMP_SET_MODE_FILTER: c_long = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: u32 = 1 << 3;
const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: u32 = 1 << 5;
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const sock_filter,
}

pub struct SpawnedSubject {
    pub pid: u32,
    pub listener_fd: OwnedFd,
    pub wait_killable_recv: bool,
    pub resolved_exe: PathBuf,
    pub stdout_rd: Option<OwnedFd>,
}

/// Resolves an executable path using `PATH` if it contains no `/`.
pub fn resolve_executable(program: &str) -> io::Result<PathBuf> {
    let p = Path::new(program);
    if program.contains('/') {
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("executable not found: {program}"),
        ));
    }
    let path_env = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_env) {
        let cand = dir.join(program);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("executable not found in PATH: {program}"),
    ))
}

fn make_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as c_int; 2];
    // SAFETY: fds points to a 2-element c_int array; O_CLOEXEC avoids fd leaks across exec.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe2 succeeded and returned two fresh descriptors owned by us.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn read_exact_raw(fd: c_int, buf: &mut [u8]) -> io::Result<usize> {
    let mut off = 0usize;
    while off < buf.len() {
        // SAFETY: fd is open and buf[off..] is valid writable memory.
        let n = unsafe { libc::read(fd, buf[off..].as_mut_ptr().cast(), buf.len() - off) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            break;
        }
        off += n as usize;
    }
    Ok(off)
}

fn write_all_raw(fd: c_int, buf: &[u8]) -> io::Result<()> {
    let mut off = 0usize;
    while off < buf.len() {
        // SAFETY: fd is open and buf[off..] is valid readable memory.
        let n = unsafe { libc::write(fd, buf[off..].as_ptr().cast(), buf.len() - off) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        off += n as usize;
    }
    Ok(())
}

/// Spawns `argv` with `env_pairs` inside a fresh process group, installs the
/// given classic BPF seccomp filter in the child, acquires the listener fd via
/// `pidfd_getfd`, and releases the child to `execve`.
///
/// Everything inside the forked child uses strictly async-signal-safe libc calls
/// with zero heap allocation or mutex acquisition.
pub fn spawn_under_seccomp(
    argv: &[String],
    env_pairs: &[(String, String)],
    filter: &[sock_filter],
    capture_stdout: bool,
) -> io::Result<SpawnedSubject> {
    if argv.is_empty() || argv[0].is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty command"));
    }

    let resolved_exe = resolve_executable(&argv[0])?;
    let exe_c = CString::new(resolved_exe.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in executable path"))?;

    let argv_c: Vec<CString> = argv
        .iter()
        .map(|s| {
            CString::new(OsStr::new(s).as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in argument"))
        })
        .collect::<io::Result<_>>()?;
    let mut argv_ptrs: Vec<*const c_char> = argv_c.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    let env_c: Vec<CString> = env_pairs
        .iter()
        .map(|(k, v)| {
            CString::new(format!("{k}={v}"))
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in env entry"))
        })
        .collect::<io::Result<_>>()?;
    let mut env_ptrs: Vec<*const c_char> = env_c.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    let filter_len = u16::try_from(filter.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "BPF filter too long"))?;
    let prog = SockFprog {
        len: filter_len,
        filter: filter.as_ptr(),
    };

    // Determine upper bound for closing inherited parent fds >= 3 in the child.
    let mut rlim = libc::rlimit {
        rlim_cur: 1024,
        rlim_max: 1024,
    };
    // SAFETY: rlim points to writable libc::rlimit storage.
    let max_fd = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0 {
        (rlim.rlim_cur as c_int).clamp(64, 4096)
    } else {
        1024
    };

    let (ready_rd, ready_wr) = make_cloexec_pipe()?;
    let (go_rd, go_wr) = make_cloexec_pipe()?;
    let (exec_err_rd, exec_err_wr) = make_cloexec_pipe()?;
    let (stdout_rd, stdout_wr) = if capture_stdout {
        let (r, w) = make_cloexec_pipe()?;
        (Some(r), Some(w))
    } else {
        (None, None)
    };

    let ready_wr_raw = ready_wr.as_raw_fd();
    let go_rd_raw = go_rd.as_raw_fd();
    let exec_err_wr_raw = exec_err_wr.as_raw_fd();
    let stdout_wr_raw = stdout_wr.as_ref().map_or(-1, AsRawFd::as_raw_fd);

    // SAFETY: Pre-fork allocations are done. The child branch calls only
    // async-signal-safe libc functions and exits via execve or _exit.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }

    if pid == 0 {
        // Child process: async-signal-safe calls only.
        // SAFETY: Setting own process group before exec so timeouts can signal -pid.
        unsafe {
            let _ = libc::setpgid(0, 0);
        }
        if stdout_wr_raw >= 0 {
            // SAFETY: Redirecting child stdout onto the fresh pipe write end; dup2
            // clears O_CLOEXEC on STDOUT_FILENO so execve keeps the pipe open.
            if unsafe { libc::dup2(stdout_wr_raw, libc::STDOUT_FILENO) } < 0 {
                // SAFETY: Reading thread-local errno and exiting child with _exit.
                let err = unsafe { *libc::__errno_location() };
                write_raw_errno(exec_err_wr_raw, err);
                // SAFETY: Async-signal-safe immediate termination after dup2 failure.
                unsafe { libc::_exit(126) };
            }
        }
        // Atomically mark all inherited fds >= 3 (including > max_fd) as O_CLOEXEC
        // when the kernel supports close_range, falling back to closing 3..max_fd.
        // SAFETY: close_range with CLOSE_RANGE_CLOEXEC is async-signal-safe and leaves
        // our sync pipes usable until execve closes them automatically.
        let cr_rc =
            unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC) };
        if cr_rc != 0 {
            for fd in 3..max_fd {
                if fd != ready_wr_raw && fd != go_rd_raw && fd != exec_err_wr_raw {
                    // SAFETY: Closing inherited descriptors in freshly forked child.
                    unsafe {
                        let _ = libc::close(fd);
                    }
                }
            }
        }
        // SAFETY: Set NO_NEW_PRIVS required for unprivileged seccomp installation.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            // SAFETY: Reading thread-local errno and exiting child with _exit (async-signal-safe).
            let err = unsafe { *libc::__errno_location() };
            write_raw_errno(exec_err_wr_raw, err);
            // SAFETY: Async-signal-safe immediate termination after prctl failure.
            unsafe { libc::_exit(126) };
        }

        let mut killable: u8 = 1;
        // SAFETY: Installing classic BPF filter with valid SockFprog pointer.
        let mut listener_fd = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
                &prog as *const SockFprog,
            )
        } as c_int;
        // SAFETY: Reading thread-local errno after failed seccomp syscall.
        if listener_fd < 0 && unsafe { *libc::__errno_location() } == libc::EINVAL {
            killable = 0;
            // SAFETY: Fallback for kernels 5.6..5.18 lacking WAIT_KILLABLE_RECV.
            listener_fd = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    SECCOMP_SET_MODE_FILTER,
                    SECCOMP_FILTER_FLAG_NEW_LISTENER,
                    &prog as *const SockFprog,
                )
            } as c_int;
        }
        if listener_fd < 0 {
            // SAFETY: Reading thread-local errno and exiting child with _exit.
            let err = unsafe { *libc::__errno_location() };
            write_raw_errno(exec_err_wr_raw, err);
            // SAFETY: Async-signal-safe immediate termination after seccomp failure.
            unsafe { libc::_exit(125) };
        }

        let mut ready_msg = [0u8; 5];
        ready_msg[0..4].copy_from_slice(&listener_fd.to_ne_bytes());
        ready_msg[4] = killable;
        let mut written = 0usize;
        while written < ready_msg.len() {
            // SAFETY: Writing 5-byte handshake to ready_wr_raw.
            let n = unsafe {
                libc::write(
                    ready_wr_raw,
                    ready_msg[written..].as_ptr().cast(),
                    ready_msg.len() - written,
                )
            };
            if n < 0 {
                // SAFETY: Reading thread-local errno after interrupted write.
                if unsafe { *libc::__errno_location() } == libc::EINTR {
                    continue;
                }
                // SAFETY: Async-signal-safe exit on broken ready pipe.
                unsafe { libc::_exit(124) };
            }
            written += n as usize;
        }

        // Wait until parent duplicates listener_fd via pidfd_getfd.
        let mut go = [0u8; 1];
        loop {
            // SAFETY: Reading 1-byte go signal from go_rd_raw.
            let n = unsafe { libc::read(go_rd_raw, go.as_mut_ptr().cast(), 1) };
            // SAFETY: Reading thread-local errno after interrupted read.
            if n < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
                continue;
            }
            if n <= 0 {
                // SAFETY: Async-signal-safe exit if parent closed go pipe.
                unsafe { libc::_exit(123) };
            }
            break;
        }

        // SAFETY: Close listener_fd and sync pipes so subject only inherits 0, 1, 2.
        // exec_err_wr_raw has O_CLOEXEC and closes automatically on successful execve.
        unsafe {
            let _ = libc::close(listener_fd);
            let _ = libc::close(ready_wr_raw);
            let _ = libc::close(go_rd_raw);
            libc::execve(exe_c.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
            let err = *libc::__errno_location();
            write_raw_errno(exec_err_wr_raw, err);
            libc::_exit(127);
        }
    }

    // Parent process: close child pipe ends immediately.
    drop(ready_wr);
    drop(go_rd);
    drop(exec_err_wr);
    drop(stdout_wr);

    let child_pid = pid as u32;
    let mut ready_msg = [0u8; 5];
    let n = read_exact_raw(ready_rd.as_raw_fd(), &mut ready_msg)?;
    if n != 5 {
        let mut err_buf = [0u8; 4];
        let en = read_exact_raw(exec_err_rd.as_raw_fd(), &mut err_buf).unwrap_or(0);
        kill_and_reap(pid);
        if en == 4 {
            let code = i32::from_ne_bytes(err_buf);
            return Err(io::Error::from_raw_os_error(code));
        }
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "child exited before sending seccomp listener fd",
        ));
    }

    let remote_listener =
        i32::from_ne_bytes([ready_msg[0], ready_msg[1], ready_msg[2], ready_msg[3]]);
    let wait_killable_recv = ready_msg[4] == 1;

    let pidfd = match pidfd_open(child_pid) {
        Ok(fd) => fd,
        Err(e) => {
            kill_and_reap(pid);
            return Err(e);
        }
    };
    let listener_fd = match pidfd_getfd(&pidfd, remote_listener) {
        Ok(fd) => fd,
        Err(e) => {
            kill_and_reap(pid);
            return Err(e);
        }
    };
    drop(pidfd);

    if let Err(e) = write_all_raw(go_wr.as_raw_fd(), b"G") {
        kill_and_reap(pid);
        return Err(e);
    }
    drop(go_wr);

    // Wait for execve (EOF on exec_err_rd) or errno report.
    let mut err_buf = [0u8; 4];
    let en = read_exact_raw(exec_err_rd.as_raw_fd(), &mut err_buf)?;
    if en == 4 {
        let code = i32::from_ne_bytes(err_buf);
        kill_and_reap(pid);
        return Err(io::Error::from_raw_os_error(code));
    }

    Ok(SpawnedSubject {
        pid: child_pid,
        listener_fd,
        wait_killable_recv,
        resolved_exe,
        stdout_rd,
    })
}

fn write_raw_errno(fd: c_int, err: c_int) {
    let bytes = err.to_ne_bytes();
    // SAFETY: Best-effort 4-byte errno write before _exit.
    unsafe {
        let _ = libc::write(fd, bytes.as_ptr().cast(), bytes.len());
    }
}

pub(crate) fn kill_and_reap(pid: libc::pid_t) {
    // SAFETY: Terminating and reaping the child we just forked.
    unsafe {
        let _ = libc::kill(-pid, libc::SIGKILL);
        let _ = libc::kill(pid, libc::SIGKILL);
        let mut status: c_int = 0;
        let _ = libc::waitpid(pid, &mut status, 0);
    }
}

/// Forks a child that installs `filter`, hands the seccomp listener fd to the
/// parent via `pidfd_getfd`, and then runs `child_fn` without calling `execve`.
/// `child_fn` must use only async-signal-safe operations and must not allocate.
pub fn spawn_callback_under_seccomp(
    filter: &[sock_filter],
    child_fn: extern "C" fn() -> c_int,
) -> io::Result<(u32, OwnedFd, bool)> {
    let filter_len = u16::try_from(filter.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "BPF filter too long"))?;
    let prog = SockFprog {
        len: filter_len,
        filter: filter.as_ptr(),
    };

    let (ready_rd, ready_wr) = make_cloexec_pipe()?;
    let (go_rd, go_wr) = make_cloexec_pipe()?;
    let ready_wr_raw = ready_wr.as_raw_fd();
    let go_rd_raw = go_rd.as_raw_fd();

    // SAFETY: Child executes strictly async-signal-safe libc calls and exits via _exit.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }

    if pid == 0 {
        // SAFETY: Set own process group and enable NO_NEW_PRIVS.
        unsafe {
            let _ = libc::setpgid(0, 0);
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                libc::_exit(126);
            }
        }
        let mut killable: u8 = 1;
        // SAFETY: Installing classic BPF filter with valid SockFprog pointer.
        let mut listener_fd = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
                &prog as *const SockFprog,
            )
        } as c_int;
        // SAFETY: Reading thread-local errno after failed seccomp syscall.
        if listener_fd < 0 && unsafe { *libc::__errno_location() } == libc::EINVAL {
            killable = 0;
            // SAFETY: Fallback for kernels without WAIT_KILLABLE_RECV.
            listener_fd = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    SECCOMP_SET_MODE_FILTER,
                    SECCOMP_FILTER_FLAG_NEW_LISTENER,
                    &prog as *const SockFprog,
                )
            } as c_int;
        }
        if listener_fd < 0 {
            // SAFETY: Exit child immediately on seccomp installation failure.
            unsafe { libc::_exit(125) };
        }

        let mut ready_msg = [0u8; 5];
        ready_msg[0..4].copy_from_slice(&listener_fd.to_ne_bytes());
        ready_msg[4] = killable;
        let mut written = 0usize;
        while written < ready_msg.len() {
            // SAFETY: Writing 5-byte ready handshake to parent.
            let n = unsafe {
                libc::write(
                    ready_wr_raw,
                    ready_msg[written..].as_ptr().cast(),
                    ready_msg.len() - written,
                )
            };
            if n < 0 {
                // SAFETY: Reading thread-local errno after interrupted write.
                if unsafe { *libc::__errno_location() } == libc::EINTR {
                    continue;
                }
                // SAFETY: Async-signal-safe exit on broken ready pipe.
                unsafe { libc::_exit(124) };
            }
            written += n as usize;
        }

        let mut go = [0u8; 1];
        loop {
            // SAFETY: Waiting for parent to finish pidfd_getfd.
            let n = unsafe { libc::read(go_rd_raw, go.as_mut_ptr().cast(), 1) };
            // SAFETY: Reading thread-local errno after interrupted read.
            if n < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
                continue;
            }
            if n <= 0 {
                // SAFETY: Async-signal-safe exit if parent closed go pipe.
                unsafe { libc::_exit(123) };
            }
            break;
        }

        // SAFETY: Close handshake fds, run async-signal-safe callback, and _exit.
        unsafe {
            let _ = libc::close(listener_fd);
            let _ = libc::close(ready_wr_raw);
            let _ = libc::close(go_rd_raw);
            let code = child_fn();
            libc::_exit(code);
        }
    }

    drop(ready_wr);
    drop(go_rd);
    let child_pid = pid as u32;
    let mut ready_msg = [0u8; 5];
    let n = read_exact_raw(ready_rd.as_raw_fd(), &mut ready_msg)?;
    if n != 5 {
        kill_and_reap(pid);
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "canary child exited before sending listener fd",
        ));
    }
    let remote_listener =
        i32::from_ne_bytes([ready_msg[0], ready_msg[1], ready_msg[2], ready_msg[3]]);
    let wait_killable_recv = ready_msg[4] == 1;
    let pidfd = match pidfd_open(child_pid) {
        Ok(fd) => fd,
        Err(e) => {
            kill_and_reap(pid);
            return Err(e);
        }
    };
    let listener_fd = match pidfd_getfd(&pidfd, remote_listener) {
        Ok(fd) => fd,
        Err(e) => {
            kill_and_reap(pid);
            return Err(e);
        }
    };
    drop(pidfd);
    if let Err(e) = write_all_raw(go_wr.as_raw_fd(), b"G") {
        kill_and_reap(pid);
        return Err(e);
    }
    Ok((child_pid, listener_fd, wait_killable_recv))
}
