# Threat model and limits

Status: current (implemented). Bracketed numbers point to
[references.md](references.md).

## What emconr is for

Software that is honest but chatty: a library that reports usage, an update
check nobody mentioned, an SDK that phones home, an opt-out switch that does
not cover every path. The maintainer or user runs it on purpose, on their own
machine or CI, and wants a clear answer.

It is not built to contain malware or software that actively tries to evade
observation. Use a virtual machine with no network adapter for that.

## Assets

- Integrity of the verdict: a `silent` result must never be reported when the
  harness was not active.
- The host's network: no observed traffic may leave the machine.
- Privacy of the run: receipts must not leak secrets from command lines,
  environment values, or payloads.

## Trust boundaries

- emconr's supervisor process is trusted. The subject program and everything
  it starts are not.
- Data read from the subject's memory is untrusted input to emconr's parsers
  (DNS, TLS, HTTP). Parsers are bounded and fuzzed.
- `EGRESS.toml` is trusted configuration reviewed like code.

## Known limits

### Time-of-check, time-of-use

A multithreaded subject can change a `sockaddr` after emconr reads it and
before the kernel uses it. The kernel documentation calls `CONTINUE` racy for
this reason [2]. emconr never lets a non-local destination continue, and
executes inet loopback `bind`, `listen`, `connect`, `sendto`, and
non-ancillary `sendmsg`/`sendmmsg` calls on the subject's behalf via
`pidfd_getfd` [3] so a swapped address can only turn a refusal into a
different refusal. `CONTINUE` remains only for local Unix sockets and rare
ancillary-data loopback `sendmsg` calls. Sink mode further ensures no route
out exists, and `both` combines the two.

### `no_new_privs` and setuid programs

Installing a filter unprivileged requires `no_new_privs`, which prevents
setuid and file capability elevation in the subject and its children [9].
Programs that rely on setuid helpers will behave differently under emconr.
That is a limit of the method, not something to work around.

### Children and exec

Filters are inherited across `fork` and kept across `execve` [1], so helper
processes are covered. Processes started outside the subject's tree (a
daemon already running, a systemd unit) are not.

### Delegated egress

A subject can ask another process to make a connection: a resolver helper
over a Unix socket (`systemd-resolved` at
`/run/systemd/resolve/io.systemd.Resolve` [76], `nscd` at `/run/nscd/socket`,
or `avahi-daemon` at `/run/avahi-daemon/socket`), a container runtime daemon
socket (`/run/docker.sock`, `/run/podman/podman.sock`,
`/run/containerd/containerd.sock`, `/run/crio/crio.sock`), the system D-Bus
socket (`/run/dbus/system_bus_socket`, exposing `org.freedesktop.resolve1`
[100]), a session D-Bus socket, or a desktop portal. By default emconr refuses
and records connects to the three built-in resolver Unix sockets (so glibc
falls through to UDP port 53 where the name is captured; DNS lookups can
still leak data [78]) and the built-in delegation sockets (container daemons
plus `/run/dbus/system_bus_socket`) unless explicitly allowed by
`allow[].unix_path`. Other Unix socket destinations are recorded as possible
delegation and should be denied in `EGRESS.toml` when in doubt. Session D-Bus
and desktop portals remain documented limits, and `emconr explain` warns when
session D-Bus or explicitly allowed system D-Bus sockets are contacted.

### io_uring and other paths

io_uring bypasses syscall-based monitoring [11]; emconr blocks its setup
[5]. TCP Fast Open sends data with `sendto`, `sendmsg`, or `sendmmsg` on an
unconnected `SOCK_STREAM` socket: the filter traps all three, and the
supervisor captures TLS SNI or HTTP `Host`/authority up to 16 KiB while
refusing non-local sends (`ECONNREFUSED`). Passive stream parsing also captures
HTTP proxy absolute-URI targets and unencrypted HTTP/2 (`h2c`, RFC 9113 [97] /
RFC 7541 [98]) `:authority` pseudo-headers without injecting server responses.
Raw sockets need `CAP_NET_RAW`, which an unprivileged run
does not have, and nonzero-port non-loopback UDP/RAW `bind` calls are refused
as `non_loopback_listen`. Netlink (`AF_NETLINK`) continues for interface
enumeration, whereas exotic socket domains (`AF_VSOCK`, `AF_PACKET`, etc.) are
refused (`EACCES`) and recorded. When a connection exhibits mismatched TLS SNI
or HTTP `Host` names against its fake DNS target (domain fronting), every
observed host must match allowed rules to satisfy `matches_declared`. Scatter/gather
writes read up to 1024 `iovec` descriptors in bulk via `process_vm_readv` [4].
Descriptors inherited from the parent are closed or marked `FD_CLOEXEC` via
`close_range(2)` [95] (with `3..max_fd` fallback): emconr starts the subject
with only standard input, output, and error. CI marker stripping removes
common runner variables including `CI`, `GITHUB_ACTIONS`, `GITEA_ACTIONS`,
`WOODPECKER_CI`, `SEMAPHORE`, and `APPVEYOR` by default [80].

### Architecture tricks

On x86_64, the x32 ABI uses different syscall numbers with a marker bit. The
filter checks the architecture field and kills on the x32 bit, as the seccomp
documentation recommends checking the architecture [1] [8].

### Harness detection

The subject can read `/proc/self/status` and see `Seccomp: 2` and the filter
count [7]. It can also notice that every lookup fails or that every address
answers. A program that changes behavior when observed can produce a clean
receipt. This is why emconr targets honest software.

### Coverage

A receipt covers the code paths the run exercised for the time it ran. Timed
beacons can fire minutes after start; one reported cadence is every ten
minutes [51]. Use soak mode for long-running services. A `silent` verdict
means no non-local egress attempts occurred in the observed process tree
during that run (allowed local IPC such as tree-owned loopback and
non-delegating local Unix sockets does not break `silent`). It is not a
host-wide claim and not proof that the program never sends data. Receipts say
so in `limits`, and observation-only scenarios without `[scenario.workflow]`
explicitly record `workflow.status = "not_asserted"`.

### `process_vm_writev`, `getpeername`, and cached fake addresses

To deliver immediate in-supervisor DNS replies with the original server's
source address, the supervisor writes reply bytes and the rewritten `src_addr`
or `msg_name` into the subject via `process_vm_writev`, which enforces the same
ptrace access check as `process_vm_readv` [4] [74]. Because inet sockets are
redirected to loopback listeners without `CONTINUE` [2] [87], `getpeername` on
a redirected socket observes the loopback endpoint rather than the original
address. Subjects that cache `198.18.0.0/15` fake addresses on disk across runs
may connect to a stale fake IP; emconr still sinks/refuses and records those
attempts (with `dns_name` unset) rather than dropping them.

### Kernel and environment

- Kernel 5.6 or newer for the default mode [3].
- `process_vm_readv` is subject to a ptrace access check [4]. Yama's
  default restricted mode still allows a parent to read its own descendants,
  which is how emconr is laid out; stricter Yama modes block it [74]. Some
  container policies may also block it. `emconr doctor` and the built-in
  canary detect this, and the verdict becomes `inconclusive`.
- The default unprivileged in-supervisor `sink` mode does not need user
  namespaces or `/dev/net/tun`, so it works under Ubuntu 24.04 AppArmor
  defaults [12] [13]. The optional deferred namespace+smoltcp backend would
  need capabilities inside an unprivileged user namespace, which Ubuntu 24.04
  denies by default to unconfined programs [12] [13].

## False-silent corpus

The test suite in `tests/false_silent.rs` guards 16 delegation, suppression,
and harness-fault paths. Rows 1 to 14 and 16 must never yield `silent`; row 15
is a documented coverage limit:

| # | Path | Handling |
| --- | --- | --- |
| 1 to 3 | Lookup via systemd-resolved, nscd, or avahi Unix sockets [76] | Refused (`ECONNREFUSED`), `delegated_resolver`, `undeclared_egress` |
| 4 | Outside-tree loopback HTTP or SOCKS proxy (non-53) | Refused (`ECONNREFUSED`), `delegated_loopback`, `undeclared_egress` |
| 5 | Outside-tree loopback service [79] | Refused (`ECONNREFUSED`), `delegated_loopback`; if declared, `client_only` |
| 6 | Non-loopback `bind` and `listen` (`0.0.0.0`, `::`, public IP) | Refused (`EACCES`), `non_loopback_listen`, `undeclared_egress` |
| 7 | Telemetry disabled when CI markers are set [80] | CI markers stripped by default; names logged in `environment.names_removed` |
| 8 | Unknown socket descriptor or wrong-process lookup | Per-notification TGID lookup; fails closed with `EIO` -> `inconclusive` (exit 2) |
| 9 | Supervisor handler panic [81] | Caught with `catch_unwind`, subject killed -> `inconclusive` (exit 2) |
| 10 to 13 | glibc `sendto`/`sendmmsg`, connected `write`, `send` | Trapped and recorded as `dns_query` or `egress` |
| 14 | `io_uring_setup` [5] [11] | Returns `ENOSYS`; unblocked state yields `inconclusive` (exit 2) |
| 15 | Beacon firing after scenario ends [51] | Documented in receipt `limits` (use soak mode) |
| 16 | System D-Bus socket (`/run/dbus/system_bus_socket`, `org.freedesktop.resolve1` [100]) | Refused (`ECONNREFUSED`), `egress`, `undeclared_egress` |

## Safety rules for emconr itself

- emconr makes no network calls. CI will run emconr under emconr.
- Receipts redact command lines by default and never store environment
  values or payload bytes.
- The MCP server cannot start processes unless started with `--allow-run`.
- No feature intercepts traffic of processes emconr did not start.
