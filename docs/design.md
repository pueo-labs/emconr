# Design

Status: core seccomp mode, `doctor`, `check`, `explain`, `demo`, DNS
question capture, and built-in resolver socket refusal are implemented.
Optional sink mode, soak mode, and MCP server remain planned. Bracketed
numbers point to [references.md](references.md).

## Goals

- Answer one question per run: did this program try to reach anything it did
  not declare?
- Work unprivileged on a stock Linux machine and on GitHub-hosted Ubuntu
  runners [68], with no system configuration changes.
- Produce a stable, versioned receipt that CI can keep, diff, and sign.
- Never let observed traffic leave the machine.

## Non-goals

- Sandboxing hostile or sandbox-aware software.
- Decrypting TLS, proxying, or forwarding traffic.
- Monitoring a whole host, a container fleet, or a CI runner.
- Proving that a program never sends data on paths the run did not exercise.

## Modes

### `seccomp` (default)

1. emconr forks. The child sets `no_new_privs` [9] and installs a classic BPF
   filter with `SECCOMP_FILTER_FLAG_NEW_LISTENER` [1].
2. The filter checks the architecture field and kills on a mismatch or on the
   x32 syscall bit [1]. It sends `connect`, `sendto`, `sendmsg`, and
   `sendmmsg` to the supervisor (`SECCOMP_RET_USER_NOTIF`) and fails
   `io_uring_setup` with `ENOSYS` [5] [11]. Everything else is allowed.
3. The parent takes the listener descriptor with `pidfd_getfd` [3], then
   lets the child `exec` the command.
4. For each notification the supervisor reads the arguments with
   `process_vm_readv` [4], checks `SECCOMP_IOCTL_NOTIF_ID_VALID` [2], and
   responds:
   - Built-in delegating resolver and forwarding Unix sockets
     (`/run/systemd/resolve/io.systemd.Resolve` [76], `/run/nscd/socket`,
     `/run/avahi-daemon/socket`, including normalized `/var/run/...` paths):
     refused with `ECONNREFUSED` and recorded as `delegated_resolver` unless
     explicitly allowed in `EGRESS.toml`.
   - `bind` and `listen` execute on the subject's behalf via `pidfd_getfd`
     (no `CONTINUE`). Loopback listeners started by the subject tree are
     tracked [79]; non-loopback `listen` calls are refused with `EACCES` and
     recorded as `non_loopback_listen`.
   - Loopback connects (except port 53) under default `loopback = "tree"`
     execute on the subject's behalf only when the destination port was bound
     inside the subject tree. Outside-tree loopback connects are refused with
     `ECONNREFUSED` and recorded as `delegated_loopback` (or allowed with
     `process_coverage: "client_only"` when explicitly declared).
   - Other Unix sockets: `CONTINUE`, recorded.
   - Descriptor lookup faults and handler panics fail closed to
     `inconclusive` (exit 2) rather than continuing [81].
   - UDP to port 53 (including loopback port 53), or a send on such a socket:
     DNS question recorded and refused with `ECONNREFUSED` (in-supervisor
     answering is planned next).
   - Any other destination: `ECONNREFUSED` for `connect`, fake success for
     datagram sends. Recorded.
5. When the command exits, or the duration ends, emconr writes the report and
   the receipt.

`CONTINUE` is only used for local destinations, because the kernel warns it
is open to a time-of-check, time-of-use race [2].

Kernel floor: 5.6 (`pidfd_getfd`) [3]. With 5.19 or newer, emconr will also
set `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` [1] so signals do not interrupt
a pending notification in confusing ways.

### `sink` (optional)

1. emconr creates a user and network namespace [6] and a TUN device in it.
2. A user-space stack (smoltcp) runs on the TUN device with AnyIP [16] and a
   default route through its own address, so it accepts every destination.
3. A fake DNS responder answers A queries with addresses from a private
   range and remembers the mapping. AAAA queries get an empty answer.
4. TCP listeners are created on demand when the first SYN for a port is seen.
   The first bytes are parsed for a TLS ClientHello SNI or an HTTP Host
   header, then the connection is closed.
5. UDP datagrams to ports other than 53 are recorded and dropped. QUIC is
   recorded by destination only; it is never decrypted.

On Ubuntu 24.04 with AppArmor installed, unprivileged programs get no
capabilities inside a new user namespace [12] [13], so sink mode reports
`unavailable` with that reason instead of failing silently. `emconr doctor`
explains the options.

### `both`

Seccomp filter inside the sink namespace. Seccomp supplies the exact syscall
view (including Unix sockets and literal addresses); the sink supplies what
the program would send first (SNI, Host, ports).

### Soak

`--duration 15m` keeps the command alive (or restarts a server command once)
to catch timed beacons. Some tools report usage periodically [51] [53].

## Verdicts and exit codes

| Verdict | Meaning | Exit |
| --- | --- | --- |
| `silent` | No non-local egress attempts. | 0 |
| `matches_declared` | Attempts seen, all allowed by `EGRESS.toml`. | 0 |
| `undeclared_egress` | At least one attempt not allowed. | 1 |
| `inconclusive` | The harness could not show it was active (filter missing, canary not observed, sink unavailable when required). | 2 |
| (usage error) | Bad arguments or an invalid `EGRESS.toml`. | 3 |

The subject program's own exit status is recorded but does not change the
verdict. Programs often fail when they cannot reach the network, and that is
expected.

## CLI

```text
emconr run [--mode seccomp|sink|both] [--duration 60s] [--manifest EGRESS.toml]
           [--receipt emconr-receipt.json] [--intoto] [--keep-argv] -- <command>...
emconr check [EGRESS.toml]          # run every [[scenario]] in the manifest
emconr doctor                       # kernel, seccomp, userns, TUN, canary self-test
emconr explain <receipt> [event]    # plain-language reading of a receipt
emconr demo                         # bundled noisy fixture for a first look
emconr mcp [--allow-run]            # stdio MCP server, read-only by default
```

`emconr mcp` speaks MCP over stdio [67]. By default it exposes reading and
explaining receipts and manifests only. Running commands is available only
with `--allow-run`, because running arbitrary commands on request is a larger
trust decision than reading a file.

Output: a plain text report by default, `--json` for machines, and an
optional phosphor green or amber terminal view (`EMCON REPORT`) when stdout is
a terminal and colors are allowed.

## Crates and why

| Crate | Why |
| --- | --- |
| `libc` | Raw syscalls and structures: seccomp, ioctls, `process_vm_readv`, `pidfd_getfd`, TUN. |
| `smoltcp` | User-space TCP/IP stack with AnyIP for sink mode [15] [16]. Behind a cargo feature. |
| `serde`, `serde_json` | Receipt and JSON output. |
| `toml` | `EGRESS.toml` parsing. |
| `clap` (derive) | CLI parsing and help text without hand-written argument handling. |
| `sha2` | Subject binary and manifest digests in receipts. |

Hand-written, small, and fuzzed: the classic BPF program, DNS question
parsing and answer building, TLS ClientHello SNI parsing, HTTP Host parsing,
the netlink calls that configure the TUN device, the MCP stdio server, and
terminal styling.

## Left out on purpose

| Not used | Reason |
| --- | --- |
| `tokio` or any async runtime | One supervisor thread and one sink thread are enough; synchronous code is easier to audit. |
| libseccomp, `seccompiler` | C dependency, and the latest seccompiler release lacks user notification [17]. |
| eBPF (`aya` and similar) | Needs privileges and a heavier toolchain. Several CI tools already cover eBPF monitoring [32] [33] [34]. |
| libpcap | C dependency; not needed when the stack is in-process. |
| rustls, MITM certificates | emconr never decrypts traffic. SNI and Host are enough for a verdict. |
| HTTP client | The tool makes no network calls. |
| Signing | CI already signs artifacts [64]; emconr emits an unsigned statement. |

## Platforms

- Linux x86_64 and aarch64, static musl builds [19]. Primary.
- Windows: later, if at all, and only after research shows a design that
  keeps the unprivileged default.
- macOS: not planned.

## Receipts and manifests

See [receipt-format.md](receipt-format.md) and
[egress-manifest.md](egress-manifest.md).
