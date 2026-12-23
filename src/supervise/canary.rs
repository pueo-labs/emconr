use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use crate::filter::build_filter;
use crate::model::{EventKind, Manifest, RunMode};

use super::spawn::spawn_callback_under_seccomp;
use super::{RunConfig, run_with_spawned};

/// Synthetic documentation address used by the built-in canary self-test.
/// Refused by the supervisor before reaching the kernel; never leaves the host.
pub const CANARY_IP: &str = "203.0.113.1";
pub const CANARY_PORT: u16 = 9;

/// Executed inside the child process (async-signal-safe, no heap allocation).
/// Attempts one TCP connect to `203.0.113.1:9` (must be refused) and one
/// `io_uring_setup` call (must fail with `ENOSYS`). Exits 0 only if both behave
/// as expected under emconr's seccomp filter.
pub extern "C" fn canary_child_entry() -> libc::c_int {
    let mut ok = true;

    // 1. Probe io_uring_setup (must return ENOSYS).
    let mut params = [0u8; 120];
    // SAFETY: Zeroed 120-byte io_uring_params buffer; kernel blocks with ENOSYS under filter.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_io_uring_setup,
            1u32,
            params.as_mut_ptr().cast::<libc::c_void>(),
        )
    };
    if rc >= 0 {
        // SAFETY: Close unexpected fd cleanly if filter failed to block io_uring.
        unsafe {
            let _ = libc::close(rc as libc::c_int);
        }
        ok = false;
    } else {
        // SAFETY: Reading thread-local errno directly without allocating.
        let err = unsafe { *libc::__errno_location() };
        if err != libc::ENOSYS {
            ok = false;
        }
    }

    // 2. Probe connect to 203.0.113.1:9 (must fail with ECONNREFUSED).
    let addr = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), CANARY_PORT);
    // SAFETY: Opening a fresh IPv4 TCP socket with CLOEXEC.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return 11;
    }
    let sa = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: addr.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(*addr.ip()).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: fd is a valid IPv4 TCP socket and sa is initialized sockaddr_in.
    let crc = unsafe {
        libc::connect(
            fd,
            (&sa as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    // SAFETY: Reading thread-local errno and closing fd created above.
    let cerr = unsafe {
        let e = *libc::__errno_location();
        let _ = libc::close(fd);
        e
    };
    if crc == 0 || cerr != libc::ECONNREFUSED {
        ok = false;
    }

    if ok { 0 } else { 10 }
}

pub fn run_internal_canary_child() -> i32 {
    canary_child_entry()
}

/// Runs the built-in canary self-test in a forked child under the exact same
/// seccomp BPF filter and supervisor loop used for real subjects. Works inside
/// any binary, unit test, or integration test without relying on `current_exe()`.
pub fn verify_canary() -> (bool, bool, String) {
    let filter = build_filter();
    let (child_pid, listener_fd, _killable) =
        match spawn_callback_under_seccomp(&filter, canary_child_entry) {
            Ok(v) => v,
            Err(e) => return (false, false, format!("canary spawn error: {e}")),
        };
    let manifest = Manifest::empty(RunMode::Seccomp, "5s".to_string());
    let cfg = RunConfig {
        argv: vec!["emconr-canary".to_string()],
        env_overrides: std::collections::BTreeMap::new(),
        keep_ci_env: false,
        duration: Duration::from_secs(5),
        mode: RunMode::Seccomp,
        dns_mode: super::DnsMode::FakeNoReply,
        manifest,
        run_canary: false,
        inject_handler_panic: false,
        inject_unknown_fd_fault: false,
        capture_stdout: false,
        forward_stdout: true,
        summary_interval: None,
    };
    match run_with_spawned(
        &cfg,
        child_pid,
        listener_fd,
        std::path::PathBuf::from("emconr-canary"),
        true,
        true,
        Vec::new(),
        Vec::new(),
    ) {
        Ok(out) => {
            let saw_connect = out.events.iter().any(|ev| {
                ev.kind == EventKind::Egress
                    && ev
                        .dst
                        .as_ref()
                        .is_some_and(|d| d.ip == CANARY_IP && d.port == CANARY_PORT)
            });
            let child_ok = out.subject_exit == Some(0);
            let io_uring_ok = child_ok && out.coverage.seccomp == "active";
            let detail = if saw_connect && io_uring_ok {
                "canary connect refused and io_uring_setup returned ENOSYS".to_string()
            } else {
                format!(
                    "saw_connect={saw_connect} child_exit={:?} seccomp={}",
                    out.subject_exit, out.coverage.seccomp
                )
            };
            (saw_connect && child_ok, io_uring_ok, detail)
        }
        Err(e) => (false, false, format!("canary supervisor error: {e}")),
    }
}
