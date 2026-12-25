use std::fs;
use std::net::{TcpListener, UdpSocket};
use std::path::Path;

use serde::Serialize;

use super::canary::verify_canary;
use super::mem::write_remote_mem;

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub kernel: String,
    pub arch: String,
    pub seccomp_available: bool,
    pub new_listener_supported: bool,
    pub wait_killable_recv_supported: bool,
    pub pidfd_getfd_supported: bool,
    pub process_vm_writev_supported: bool,
    pub ipv6_loopback_available: bool,
    pub close_range_supported: bool,
    pub landlock_abi: Option<u32>,
    pub yama_ptrace_scope: Option<u32>,
    pub userns_available: bool,
    pub tun_device_exists: bool,
    pub apparmor_restrict_unprivileged_userns: Option<u32>,
    pub canary_observed: bool,
    pub io_uring_blocked: bool,
    pub canary_detail: String,
    pub ready_for_seccomp: bool,
    pub ready_for_sink: bool,
}

pub fn kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

fn read_sysctl_u32(path: &str) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse::<u32>().ok()
}

fn check_seccomp_status_present() -> bool {
    fs::read_to_string("/proc/self/status")
        .map(|s| s.lines().any(|l| l.starts_with("Seccomp:")))
        .unwrap_or(false)
}

fn probe_pidfd_getfd() -> bool {
    // SAFETY: SYS_pidfd_open on own pid is safe and returns a fresh fd.
    let pidfd =
        unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0u32) } as libc::c_long;
    if pidfd < 0 {
        return false;
    }
    // SAFETY: Probe pidfd_getfd against our own stdout (fd 1); close both fds immediately.
    let dup = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd as libc::c_int, 1, 0u32) }
        as libc::c_long;
    unsafe {
        if dup >= 0 {
            let _ = libc::close(dup as libc::c_int);
        }
        let _ = libc::close(pidfd as libc::c_int);
    }
    dup >= 0
}

fn probe_unprivileged_userns() -> bool {
    let status = std::process::Command::new("unshare")
        .args(["--user", "--net", "--map-root-user", "true"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    status.is_ok_and(|s| s.success())
}

fn probe_process_vm_writev() -> bool {
    let mut target: u8 = 0;
    let addr = (&raw mut target) as usize as u64;
    write_remote_mem(std::process::id(), addr, &[0x5a]).is_ok() && target == 0x5a
}

fn probe_ipv6_loopback() -> bool {
    TcpListener::bind("[::1]:0").is_ok()
}

fn probe_close_range() -> bool {
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
    // SAFETY: Probing an empty high fd range (u32::MAX - 1..=u32::MAX) with
    // CLOSE_RANGE_CLOEXEC leaves every open descriptor untouched.
    unsafe {
        libc::syscall(
            libc::SYS_close_range,
            u32::MAX - 1,
            u32::MAX,
            CLOSE_RANGE_CLOEXEC,
        ) == 0
    }
}

fn probe_sink_binds() -> bool {
    UdpSocket::bind("127.0.0.1:0").is_ok() && TcpListener::bind("127.0.0.1:0").is_ok()
}

fn probe_landlock_abi() -> Option<u32> {
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
    // SAFETY: Passing NULL attr and 0 size with LANDLOCK_CREATE_RULESET_VERSION
    // only queries the kernel's highest supported Landlock ABI version.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi > 0 { Some(abi as u32) } else { None }
}

pub fn run_doctor() -> DoctorReport {
    let kernel = kernel_release();
    let arch = std::env::consts::ARCH.to_string();
    let seccomp_available = check_seccomp_status_present();
    let pidfd_getfd_supported = probe_pidfd_getfd();
    let process_vm_writev_supported = probe_process_vm_writev();
    let ipv6_loopback_available = probe_ipv6_loopback();
    let close_range_supported = probe_close_range();
    let landlock_abi = probe_landlock_abi();
    let yama_ptrace_scope = read_sysctl_u32("/proc/sys/kernel/yama/ptrace_scope");
    let apparmor_restrict_unprivileged_userns =
        read_sysctl_u32("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    let tun_device_exists = Path::new("/dev/net/tun").exists();
    let userns_available = probe_unprivileged_userns();

    let (canary_observed, io_uring_blocked, canary_detail) = verify_canary();
    let wait_killable_recv_supported = canary_observed && parse_kernel_at_least(&kernel, 5, 19);
    let ready_for_seccomp =
        seccomp_available && pidfd_getfd_supported && canary_observed && io_uring_blocked;
    let ready_for_sink = ready_for_seccomp && process_vm_writev_supported && probe_sink_binds();

    DoctorReport {
        kernel,
        arch,
        seccomp_available,
        new_listener_supported: canary_observed,
        wait_killable_recv_supported,
        pidfd_getfd_supported,
        process_vm_writev_supported,
        ipv6_loopback_available,
        close_range_supported,
        landlock_abi,
        yama_ptrace_scope,
        userns_available,
        tun_device_exists,
        apparmor_restrict_unprivileged_userns,
        canary_observed,
        io_uring_blocked,
        canary_detail,
        ready_for_seccomp,
        ready_for_sink,
    }
}

fn parse_kernel_at_least(rel: &str, want_major: u32, want_minor: u32) -> bool {
    let mut parts = rel.split(|c: char| !c.is_ascii_digit());
    let major = parts.next().and_then(|s| s.parse::<u32>().ok());
    let minor = parts.next().and_then(|s| s.parse::<u32>().ok());
    match (major, minor) {
        (Some(ma), Some(mi)) => (ma, mi) >= (want_major, want_minor),
        _ => false,
    }
}
