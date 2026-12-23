//! Hand-written classic BPF seccomp filter.
//!
//! Checks syscall architecture (killing on mismatch and on the x32 syscall bit
//! on x86_64), blocks io_uring setup/enter/register with ENOSYS, and sends
//! network socket syscalls to user notification. `recvfrom` is trapped only
//! when `src_addr` (arg 4) is non-NULL.

use libc::{ENOSYS, sock_filter};

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
// On little-endian 64-bit Linux, struct seccomp_data.args[4] occupies bytes 48..56.
const OFF_ARG4_LO: u32 = 48;
const OFF_ARG4_HI: u32 = 52;

#[cfg(target_arch = "x86_64")]
pub const NATIVE_AUDIT_ARCH: u32 = AUDIT_ARCH_X86_64;

#[cfg(target_arch = "aarch64")]
pub const NATIVE_AUDIT_ARCH: u32 = AUDIT_ARCH_AARCH64;

#[derive(Clone, Copy)]
enum PendingJump {
    Jeq {
        idx: usize,
        k: u32,
        target: usize,
    },
    #[cfg(target_arch = "x86_64")]
    Jge {
        idx: usize,
        k: u32,
        target: usize,
    },
}

struct BpfBuilder {
    insns: Vec<sock_filter>,
    labels: Vec<Option<usize>>,
    jumps: Vec<PendingJump>,
}

impl BpfBuilder {
    fn new() -> Self {
        Self {
            insns: Vec::new(),
            labels: Vec::new(),
            jumps: Vec::new(),
        }
    }

    fn new_label(&mut self) -> usize {
        let id = self.labels.len();
        self.labels.push(None);
        id
    }

    fn bind(&mut self, label: usize) {
        self.labels[label] = Some(self.insns.len());
    }

    fn stmt(&mut self, code: u16, k: u32) {
        self.insns.push(sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        });
    }

    fn jeq_to(&mut self, k: u32, target: usize) {
        let idx = self.insns.len();
        self.insns.push(sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 0,
            k,
        });
        self.jumps.push(PendingJump::Jeq { idx, k, target });
    }

    #[cfg(target_arch = "x86_64")]
    fn jge_to(&mut self, k: u32, target: usize) {
        let idx = self.insns.len();
        self.insns.push(sock_filter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: 0,
            jf: 0,
            k,
        });
        self.jumps.push(PendingJump::Jge { idx, k, target });
    }

    fn finish(mut self) -> Vec<sock_filter> {
        for jump in self.jumps {
            let (idx, k, target, is_jeq) = match jump {
                PendingJump::Jeq { idx, k, target } => (idx, k, target, true),
                #[cfg(target_arch = "x86_64")]
                PendingJump::Jge { idx, k, target } => (idx, k, target, false),
            };
            let target_pos = self.labels[target].expect("unbound BPF label");
            assert!(
                target_pos > idx,
                "classic BPF only supports forward jumps (from {idx} to {target_pos})"
            );
            let rel = target_pos - (idx + 1);
            let jt = u8::try_from(rel).expect("BPF jump offset exceeds u8");
            let code = if is_jeq {
                BPF_JMP | BPF_JEQ | BPF_K
            } else {
                BPF_JMP | BPF_JGE | BPF_K
            };
            self.insns[idx] = sock_filter { code, jt, jf: 0, k };
        }
        self.insns
    }
}

/// Builds the seccomp classic BPF program for the target architecture.
pub fn build_filter() -> Vec<sock_filter> {
    let mut b = BpfBuilder::new();
    #[cfg(target_arch = "x86_64")]
    let kill = b.new_label();
    let arch_ok = b.new_label();
    let enosys = b.new_label();
    let notif = b.new_label();
    let check_recvfrom = b.new_label();
    let check_hi = b.new_label();
    let allow = b.new_label();

    // Validate architecture.
    b.stmt(BPF_LD | BPF_W | BPF_ABS, OFF_ARCH);
    b.jeq_to(NATIVE_AUDIT_ARCH, arch_ok);
    b.stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    b.bind(arch_ok);

    // Load syscall number.
    b.stmt(BPF_LD | BPF_W | BPF_ABS, OFF_NR);

    // Reject x32 ABI on x86_64.
    #[cfg(target_arch = "x86_64")]
    b.jge_to(X32_SYSCALL_BIT, kill);

    // Block io_uring.
    b.jeq_to(libc::SYS_io_uring_setup as u32, enosys);
    b.jeq_to(libc::SYS_io_uring_enter as u32, enosys);
    b.jeq_to(libc::SYS_io_uring_register as u32, enosys);

    // Notify on socket syscalls.
    b.jeq_to(libc::SYS_connect as u32, notif);
    b.jeq_to(libc::SYS_sendto as u32, notif);
    b.jeq_to(libc::SYS_sendmsg as u32, notif);
    b.jeq_to(libc::SYS_sendmmsg as u32, notif);
    b.jeq_to(libc::SYS_bind as u32, notif);
    b.jeq_to(libc::SYS_listen as u32, notif);
    b.jeq_to(libc::SYS_recvmsg as u32, notif);

    // Conditional notify on recvfrom when src_addr != NULL.
    b.jeq_to(libc::SYS_recvfrom as u32, check_recvfrom);
    b.stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    b.bind(check_recvfrom);
    b.stmt(BPF_LD | BPF_W | BPF_ABS, OFF_ARG4_LO);
    b.jeq_to(0, check_hi);
    b.stmt(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    b.bind(check_hi);
    b.stmt(BPF_LD | BPF_W | BPF_ABS, OFF_ARG4_HI);
    b.jeq_to(0, allow);
    b.stmt(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    b.bind(allow);
    b.stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    #[cfg(target_arch = "x86_64")]
    {
        b.bind(kill);
        b.stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    }

    b.bind(enosys);
    b.stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS as u32));

    b.bind(notif);
    b.stmt(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);

    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestSeccompData {
        nr: u32,
        arch: u32,
        args: [u64; 6],
    }

    impl TestSeccompData {
        fn to_bytes(&self) -> [u8; 64] {
            let mut buf = [0u8; 64];
            buf[0..4].copy_from_slice(&self.nr.to_ne_bytes());
            buf[4..8].copy_from_slice(&self.arch.to_ne_bytes());
            for (i, arg) in self.args.iter().enumerate() {
                let start = 16 + i * 8;
                buf[start..start + 8].copy_from_slice(&arg.to_ne_bytes());
            }
            buf
        }
    }

    fn eval_bpf(prog: &[sock_filter], data: &TestSeccompData) -> u32 {
        let bytes = data.to_bytes();
        let mut a: u32 = 0;
        let mut pc: usize = 0;
        let mut steps = 0;
        loop {
            assert!(steps < prog.len() + 1, "BPF execution did not terminate");
            steps += 1;
            let insn = prog[pc];
            match insn.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    let off = insn.k as usize;
                    assert!(off + 4 <= bytes.len(), "BPF load out of bounds: {off}");
                    a = u32::from_ne_bytes(bytes[off..off + 4].try_into().unwrap());
                    pc += 1;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    let skip = if a == insn.k { insn.jt } else { insn.jf } as usize;
                    pc += 1 + skip;
                }
                c if c == (BPF_JMP | BPF_JGE | BPF_K) => {
                    let skip = if a >= insn.k { insn.jt } else { insn.jf } as usize;
                    pc += 1 + skip;
                }
                c if c == (BPF_RET | BPF_K) => return insn.k,
                other => panic!("unexpected BPF opcode: {other:#x}"),
            }
        }
    }

    #[test]
    fn rejects_wrong_architecture() {
        let prog = build_filter();
        let data = TestSeccompData {
            nr: libc::SYS_getpid as u32,
            arch: if NATIVE_AUDIT_ARCH == AUDIT_ARCH_X86_64 {
                AUDIT_ARCH_AARCH64
            } else {
                AUDIT_ARCH_X86_64
            },
            args: [0; 6],
        };
        assert_eq!(eval_bpf(&prog, &data), SECCOMP_RET_KILL_PROCESS);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn rejects_x32_syscall_bit() {
        let prog = build_filter();
        let data = TestSeccompData {
            nr: (libc::SYS_connect as u32) | X32_SYSCALL_BIT,
            arch: NATIVE_AUDIT_ARCH,
            args: [0; 6],
        };
        assert_eq!(eval_bpf(&prog, &data), SECCOMP_RET_KILL_PROCESS);
    }

    #[test]
    fn blocks_io_uring_syscalls_with_enosys() {
        let prog = build_filter();
        for nr in [
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ] {
            let data = TestSeccompData {
                nr: nr as u32,
                arch: NATIVE_AUDIT_ARCH,
                args: [0; 6],
            };
            assert_eq!(eval_bpf(&prog, &data), SECCOMP_RET_ERRNO | (ENOSYS as u32));
        }
    }

    #[test]
    fn notifies_socket_syscalls() {
        let prog = build_filter();
        for nr in [
            libc::SYS_connect,
            libc::SYS_sendto,
            libc::SYS_sendmsg,
            libc::SYS_sendmmsg,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_recvmsg,
        ] {
            let data = TestSeccompData {
                nr: nr as u32,
                arch: NATIVE_AUDIT_ARCH,
                args: [0; 6],
            };
            assert_eq!(eval_bpf(&prog, &data), SECCOMP_RET_USER_NOTIF);
        }
    }

    #[test]
    fn recvfrom_filters_on_src_addr_pointer() {
        let prog = build_filter();
        let null_ptr = TestSeccompData {
            nr: libc::SYS_recvfrom as u32,
            arch: NATIVE_AUDIT_ARCH,
            args: [0, 0, 0, 0, 0, 0],
        };
        assert_eq!(eval_bpf(&prog, &null_ptr), SECCOMP_RET_ALLOW);

        let low_ptr = TestSeccompData {
            nr: libc::SYS_recvfrom as u32,
            arch: NATIVE_AUDIT_ARCH,
            args: [0, 0, 0, 0, 0x7fff_1234, 0],
        };
        assert_eq!(eval_bpf(&prog, &low_ptr), SECCOMP_RET_USER_NOTIF);

        let high_only_ptr = TestSeccompData {
            nr: libc::SYS_recvfrom as u32,
            arch: NATIVE_AUDIT_ARCH,
            args: [0, 0, 0, 0, 0x0001_0000_0000, 0],
        };
        assert_eq!(eval_bpf(&prog, &high_only_ptr), SECCOMP_RET_USER_NOTIF);
    }

    #[test]
    fn allows_ordinary_syscalls() {
        let prog = build_filter();
        for nr in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_close,
            libc::SYS_getpid,
        ] {
            let data = TestSeccompData {
                nr: nr as u32,
                arch: NATIVE_AUDIT_ARCH,
                args: [0; 6],
            };
            assert_eq!(eval_bpf(&prog, &data), SECCOMP_RET_ALLOW);
        }
    }

    #[test]
    fn program_fits_within_bpf_limit() {
        let prog = build_filter();
        assert!(prog.len() < 64, "unexpectedly large filter: {}", prog.len());
    }
}
