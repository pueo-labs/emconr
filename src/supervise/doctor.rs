use std::fs;
use std::path::Path;

use serde::Serialize;

use super::canary::verify_canary;

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub kernel: String,
    pub arch: String,
    pub seccomp_available: bool,
    pub new_listener_supported: bool,
    pub wait_killable_recv_supported: bool,
    pub pidfd_getfd_supported: bool,
    pub yama_ptrace_scope: Option<u32>,
    pub userns_available: bool,
    pub tun_device_exists: bool,
    pub apparmor_restrict_unprivileged_userns: Option<u32>,
    pub canary_observed: bool,
    pub io_uring_blocked: bool,
    pub canary_detail: String,
    pub ready_for_seccomp: bool,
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

pub fn run_doctor() -> DoctorReport {
    let kernel = kernel_release();
    let arch = std::env::consts::ARCH.to_string();
    let seccomp_available = check_seccomp_status_present();
    let pidfd_getfd_supported = probe_pidfd_getfd();
    let yama_ptrace_scope = read_sysctl_u32("/proc/sys/kernel/yama/ptrace_scope");
    let apparmor_restrict_unprivileged_userns =
        read_sysctl_u32("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    let tun_device_exists = Path::new("/dev/net/tun").exists();
    let userns_available = probe_unprivileged_userns();

    let (canary_observed, io_uring_blocked, canary_detail) = verify_canary();
    let wait_killable_recv_supported = canary_observed && parse_kernel_at_least(&kernel, 5, 19);
    let ready_for_seccomp =
        seccomp_available && pidfd_getfd_supported && canary_observed && io_uring_blocked;

    DoctorReport {
        kernel,
        arch,
        seccomp_available,
        new_listener_supported: canary_observed,
        wait_killable_recv_supported,
        pidfd_getfd_supported,
        yama_ptrace_scope,
        userns_available,
        tun_device_exists,
        apparmor_restrict_unprivileged_userns,
        canary_observed,
        io_uring_blocked,
        canary_detail,
        ready_for_seccomp,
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
