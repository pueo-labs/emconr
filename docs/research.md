# Research

This file records why emconr is worth building, what already exists, and what
throwaway prototypes showed before any design was fixed. Bracketed numbers
point to [references.md](references.md). Prototype code was kept outside this
repository on purpose; only the findings are recorded here.

## The problem

Projects increasingly state "no telemetry", "offline first", or "local only"
in their README. A few prove it in CI, and each one builds its own harness:

- project-mri replaces Python socket functions with a tripwire, runs a full
  scan, and keeps a test that proves the tripwire fires against a real
  outbound address [47].
- Nox added an `--offline` switch with a tripwire HTTP transport and a
  positive control showing the online path does attempt egress [48].
- Crux boots its daemon under `strace -e trace=connect,sendto,sendmsg,sendmmsg`
  and fails the release if a non-loopback address appears, with a fallback
  that runs inside an unprivileged network namespace and notes that this mode
  "cannot observe egress attempts" [49].
- A cognirepo issue reports runtime telemetry from a dependency found only by
  running strace, despite the project's own no-telemetry statement [50].

Users of larger tools ask the same question from the other side. An issue on
a vLLM container project reports periodic usage statistics requests [51].
vLLM documents that it collects anonymous usage data by default and offers
three opt-out methods [53]. Hugging Face, Ollama, Next.js, the .NET SDK,
Homebrew, and Go each document a telemetry, analytics, or cloud feature and a
switch to turn it off [54] [55] [56] [57] [58] [59] [60]. Air-gapped users ask
which network calls a tool makes before they move it offline [52].

The pattern: the claim is common, the check is hand-rolled, and the check
usually lives inside one language runtime (a Python socket patch, a Go HTTP
transport), so it misses native libraries and child processes. A syscall
level check sees all of them.

## Prior art

| Project | What it does | Why it is not this |
| --- | --- | --- |
| httptap [20] [21] | Runs a program in a namespace and shows its HTTP and HTTPS requests by forwarding real traffic. | Forwards traffic to the real network. HTTP focused. Its README asks Ubuntu users to turn off the AppArmor user namespace restriction system-wide. |
| Subtrace [22] [23] | Inspects HTTP requests in servers; the Linux runner uses seccomp user notification. | Observability for live traffic, not a declared CI verdict. |
| Fence [24] | Sandbox that blocks network by default, with a monitor mode that shows violations. | Sandboxing and policy for semi-trusted code. No receipt or declared manifest diff. |
| go-witness network trace [25] | Experimental in-toto attestor that observes cgroups and proxies TCP. | Part of a build attestation suite; experimental; needs eBPF. |
| syd and pandora [44] [45] | Rust sandbox built on seccomp; its warn action feeds pandora's learning mode. | General sandbox with a much wider scope; its only non-Rust dependency is libseccomp. |
| landrun [26] [27], bubblewrap [42], Firejail [41], nono [29], sandbox-runtime [28] | Process sandboxes (Landlock, namespaces, profiles). | Restrict access; do not report or compare egress attempts. |
| OpenSnitch [30], LuLu [31], picosnitch [39] | Interactive per-application firewalls and monitors. | Long-running desktop tools, not a one-shot CI check. |
| harden-runner [32], Egret [33], coldstep [34] | CI job level egress monitoring and allow lists. | Watch the whole runner, mostly with eBPF or agents; not per-program, not local. |
| FakeNet-NG [35] | Dynamic network analysis tool from Mandiant's FLARE team. | An analyst's lab tool, not a declared CI gate. |
| Tracee [36], Tetragon [37], ptcpdump [38] | eBPF runtime security and packet capture. | Need privileges; system-wide; no declared manifest. |
| pytest-socket [40] | Disables sockets inside Python tests. | One language; blocks, does not record names or SNI. |
| pipelock [43] | Agent firewall that scans mediated HTTP, MCP, and WebSocket traffic and emits signed action receipts. | Mediates live agent traffic; its receipts cover allowed actions, not a declared offline test run. |
| Exodus Privacy [46] | Static tracker detection for Android apps. | States it is not proof of activity; static, not runtime. |

The gap emconr targets: a small unprivileged tool that runs one command,
records every attempted destination including DNS names and TLS SNI, compares
against a file checked into the repository, and exits non-zero in CI. Nothing
is forwarded. The output is a versioned receipt.

Stars as of 2026-12-08 are listed in [references.md](references.md). httptap
(664 points), landrun (518 points), and Subtrace (369 points) all drew large
Hacker News threads [21] [27] [23], which suggests real interest in small,
single-purpose Linux process tools.

## Technical findings

### Seccomp user notification is the right default

- `SECCOMP_RET_USER_NOTIF` and `SECCOMP_FILTER_FLAG_NEW_LISTENER` exist since
  Linux 5.0 [1]. `SECCOMP_USER_NOTIF_FLAG_CONTINUE` arrived in 5.5 [2].
  `pidfd_getfd` arrived in 5.6 [3]. `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`
  arrived in 5.19 [1].
- An unprivileged process may install a filter after setting
  `no_new_privs` [1] [9]. No user namespace is needed, so the Ubuntu 24.04
  restriction on capabilities inside unprivileged user namespaces [12] [13]
  does not apply.
- Filters are inherited by children and kept across `execve` [1], so child
  processes and native libraries are covered without per-language hooks.
- The supervisor can read the target's arguments (the `sockaddr` for
  `connect`, the buffer for `sendto`) with `process_vm_readv` [4] and must
  then confirm the notification is still valid with
  `SECCOMP_IOCTL_NOTIF_ID_VALID` [2].
- The kernel documentation warns that `CONTINUE` is subject to a
  time-of-check, time-of-use race [2]. emconr therefore never lets a
  non-local destination continue. It only refuses or fakes.

### io_uring must be blocked

io_uring performs I/O without the usual system calls, and ARMO showed runtime
security tools missing activity done through it [11]. emconr's filter returns
`ENOSYS` for `io_uring_setup` so programs fall back to normal syscalls. The
kernel also has an `io_uring_disabled` sysctl [10], but changing it needs
administrator rights and affects the whole host.

### Sink mode works, with a known limit on Ubuntu

A user-space TCP/IP stack on a TUN device inside an unprivileged user and
network namespace [6] can accept connections to every address. smoltcp
supports this with "AnyIP": when enabled, and a route names one of the
interface's own addresses as gateway, it accepts packets addressed to that
prefix [16]. On Ubuntu 24.04 with AppArmor installed, unconfined unprivileged
programs can create the namespace but get no capabilities inside it [12] [13],
so configuring the TUN device fails unless an AppArmor profile allows it.
This is why sink mode is optional and seccomp mode is the default.

### Rust crate gaps

The latest seccompiler release (0.5.0, March 2025) has no user notification
action [17]; its main branch adds one [18]. libseccomp is a C library. emconr
will build its small classic BPF program by hand: it filters on a handful of
syscall numbers and the architecture field.

## Prototype results (round 4)

Two throwaway prototypes ran on 2026-12-08 on a Debian 13 container, kernel
6.12, as an ordinary user (uid 1000) with no added capabilities. They were not
written in Rust for the seccomp part and are not part of this repository.
They establish feasibility only.

**Seccomp deny and record.** A small C supervisor installed a filter for
`connect`, `sendto`, `sendmsg`, `sendmmsg`, and `io_uring_setup`, killing on
an unexpected architecture and on the x32 syscall bit, then ran a Python test
client:

- TCP connect to a documentation address (203.0.113.7:443) was refused with
  `ECONNREFUSED` and recorded with its address and port.
- A 40-byte UDP datagram to 198.51.100.9:443 was recorded and given a fake
  success.
- Loopback and Unix socket connects were passed through and recorded.
- The glibc resolver first tried the nscd Unix socket, then a UDP connect to
  the configured nameserver on port 53 (answered with a fake success), then
  sent the query on the connected socket. The supervisor read the question
  name `telemetry.example.com` from the target's memory. Resolution then
  failed after the resolver timeout, about ten seconds in this run.
- `io_uring_setup` returned a file descriptor without the filter and
  `ENOSYS` with it.
- Practical lessons: the child cannot pass the listener descriptor over a
  Unix socket because `sendmsg` is already filtered (it deadlocks). Taking it
  with `pidfd_getfd` [3] avoids that. The socket type (stream or datagram) is
  available the same way, by duplicating the target's descriptor and reading
  `SO_TYPE`.

**Sink.** A Rust program using smoltcp 0.14.0 opened a TUN device inside
`unshare -Urnm`, enabled AnyIP, answered DNS, and created a TCP listener for a
port the first time a SYN for that port arrived. Results with curl and Python
as clients:

- DNS A queries got fake answers in 10.99.0.0/24; AAAA queries got an empty
  answer.
- HTTPS to `telemetry.example.com` was accepted on port 443 and the TLS SNI
  `telemetry.example.com` was captured from the ClientHello.
- HTTP to `updates.example.org:8080` was accepted on a listener created on
  demand and the Host header was captured.
- A 1200-byte UDP datagram to port 443 (QUIC-shaped) was recorded and dropped.
- A connection to a literal address with no DNS lookup (192.0.2.44:80) was
  accepted and recorded with its Host header.
- Clients saw a reset or timeout, as intended. Nothing left the namespace.

**Design consequences.** Local DNS stubs such as systemd-resolved listen on a
loopback address and forward queries upstream [14], so loopback port 53 is
treated as egress, not as local traffic. Resolver helpers reached over Unix
sockets (nscd, D-Bus) can perform lookups on the program's behalf; emconr
records those connects and the threat model lists them as delegated egress.

## Name

`emconr` comes from EMCON (emission control): keeping a system silent so it
gives nothing away, plus the `r` suffix used by the maintainer's other
projects. On 2026-12-08 the name was free on crates.io, npm, PyPI, and the
AUR [70] [71] [72] [73], and a GitHub repository search returned no
repositories with that name. Bare "EMCON" is used by unrelated industrial
products, which the added `r` avoids.

## Open questions

- How often do common runtimes use `sendmmsg` versus `sendto` for DNS? The
  prototype saw `sendto`; both are handled.
- Can library attribution (which shared object made the call) be done
  cheaply from the user-notification instruction pointer? Treat as a later
  experiment with heuristic output only.
- Should sink mode ship an optional AppArmor profile for Ubuntu, as httptap's
  README says it is investigating [20]?
