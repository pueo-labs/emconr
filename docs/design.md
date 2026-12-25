# Design

Status: `seccomp` mode, unprivileged in-supervisor `sink` and `both` modes,
`doctor`, `run`, `check` (`--sarif`, `--junit`, `--strict-unused`, `-j`,
`--fail-fast`), `record` (`--merge`), `diff` (file or directory), `lint`,
`verify`, `explain`, `demo`, `mcp`, soak periodic summaries, UDP and TCP DNS
answering [93] with source-address rewrite, TLS SNI / HTTP `Host`/absolute-URI
/ cleartext HTTP/2 `:authority` [97] [98] / TFO capture, built-in resolver
and container delegation socket refusal, `loopback = "tree"`, CI marker
stripping, basename-only `caller_module` attribution [96], and the
false-silent and hardening corpora are implemented. The optional
namespace+smoltcp sink remains deferred. Bracketed numbers point to
[references.md](references.md).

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
   - Built-in delegating resolver, container delegation, and system D-Bus
     Unix sockets (`/run/systemd/resolve/io.systemd.Resolve` [76],
     `/run/nscd/socket`, `/run/avahi-daemon/socket`, `/run/docker.sock`,
     `/run/podman/podman.sock`, `/run/containerd/containerd.sock`,
     `/run/crio/crio.sock`, `/run/dbus/system_bus_socket` [100], including
     normalized `/var/run/...` paths): refused with `ECONNREFUSED` and
     recorded unless explicitly allowed in `EGRESS.toml`.
   - `bind` and `listen` execute on the subject's behalf via `pidfd_getfd`
     (no `CONTINUE`). Loopback listeners started by the subject tree are
     tracked [79]; non-loopback `listen` calls and nonzero-port non-loopback
     `bind` calls (UDP/RAW) are refused with `EACCES` and recorded as
     `non_loopback_listen`, while `:0` ephemeral binds stay allowed.
   - Loopback connects (except port 53) under default `loopback = "tree"`
     execute on the subject's behalf only when the destination port was bound
     inside the subject tree (falling back to wildcard `0.0.0.0` / `::`
     listeners when pre-bound). Outside-tree loopback connects are refused with
     `ECONNREFUSED` and recorded as `delegated_loopback` (or allowed with
     `process_coverage: "client_only"` when explicitly declared).
   - Netlink (`AF_NETLINK`) continues for interface enumeration; other Unix
     sockets `CONTINUE` and are recorded; exotic non-inet/unix/netlink socket
     domains (`AF_VSOCK`, `AF_PACKET`, etc.) are refused with `EACCES` and
     recorded.
   - Descriptor lookup faults and handler panics fail closed to
     `inconclusive` (exit 2) rather than continuing [81].
   - UDP and TCP [93] to port 53 (including loopback port 53), or sends on
     such sockets: redirected on the subject's own socket to the in-supervisor
     IPv4+IPv6 DNS responder (no `CONTINUE`, with IPv4-only fallback), which
     records the DNS question name and replies immediately (`NXDOMAIN` in
     `seccomp` mode; unique `198.18.0.0/15` fake `A` address [84] plus `NODATA`
     for `AAAA`, `HTTPS`, and `SVCB` [85] in `sink` and `both` modes). Empty TCP
     port 53 connects still record as non-silent egress. `recvfrom` and
     `recvmsg` on redirected UDP sockets rewrite the source address to the
     original server via `process_vm_writev` so strict resolvers such as
     c-ares [83] and hickory-resolver accept the reply.
   - Any other non-local destination: in `seccomp` mode, `ECONNREFUSED` for
     `connect`, UDP port 443, and non-local `SOCK_STREAM` sends (capturing up to
     16 KiB of TFO TLS SNI or HTTP `Host`/authority), and fake success for other
     datagram sends. In `sink`/`both` mode, TCP connects redirect to the
     in-supervisor loopback listener to capture TLS ClientHello SNI, HTTP
     `Host` (including `CONNECT` authorities and proxy absolute-URIs), and
     cleartext HTTP/2 (`h2c`, RFC 9113 [97] / RFC 7541 [98]) `:authority`
     pseudo-headers before closing, and UDP port 443 is refused by name. Under
     `expect = "declared"`, every distinct observed name (`dns_name`, `sni`,
     `http_host`) must match allowed rules. Recorded with `ppid` and
     basename-only `caller_module` from `/proc/<tgid>/maps` [96].
5. When the command exits, or the duration ends, emconr writes the report and
   the receipt.

`CONTINUE` is only used for local destinations, because the kernel warns it
is open to a time-of-check, time-of-use race [2].

Kernel floor: 5.6 (`pidfd_getfd`) [3]. With 5.19 or newer, emconr will also
set `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` [1] so signals do not interrupt
a pending notification in confusing ways.

### `sink` (in-supervisor, unprivileged)

Runs inside the same seccomp supervisor without root, TUN devices, or user
namespaces (so it works under Ubuntu 24.04 AppArmor restrictions [12] [13]):

1. The in-supervisor UDP DNS responder answers `A` queries with unique
   addresses from `198.18.0.0/15` [84] [89] and records the mapping in
   `fake_ip_map`. `AAAA`, `HTTPS` (65), and `SVCB` (64) receive `NODATA`
   (withholding ECH keys [85]).
2. Non-local TCP connects (to fake addresses or literal IPs) redirect on the
   subject's own socket to an in-supervisor loopback TCP listener (IPv4 and
   IPv6). The listener reads up to 16 KiB across segments to parse TLS
   ClientHello SNI, HTTP `Host`/absolute-URI, or HTTP/2 cleartext `:authority`
   [97] [98], records the `sunk` event correlated with `fake_ip_map`, and
   closes. Nothing is forwarded.
3. UDP datagrams to port 443 (QUIC) are recorded by fake-IP name and refused
   with `ECONNREFUSED` so HTTP/3 falls back to TCP.

The earlier namespace + smoltcp AnyIP sink design is demoted to optional and
deferred (Decision 19).

### `both`

Combines seccomp syscall enforcement with the unprivileged in-supervisor DNS
responder and TCP sink (Decision 19): seccomp provides the exact syscall view
(including Unix sockets, loopback policy, and literal addresses), while the
in-supervisor sink supplies fake DNS answers, TLS SNI, HTTP `Host`, and
refusal of UDP port 443 by name. The optional namespace+smoltcp backend
remains deferred.

### Soak

`--duration 15m --summary-interval 1m` keeps the command alive for the soak
window and writes periodic event counts to stderr (leaving stdout clean for
receipts) to catch timed beacons. Some tools report usage periodically [51]
[53].

## Verdicts and exit codes

| Verdict | Meaning | Exit |
| --- | --- | --- |
| `silent` | No non-local egress attempts (including DNS queries, loopback port 53, refused delegating resolver sockets, outside-tree loopback, and non-loopback listens). Allowed local IPC (tree-owned loopback and non-delegating local Unix sockets) does not break `silent`. Describes this observed run only, with no host-wide claim. | 0 |
| `matches_declared` | Attempts seen, all allowed by `EGRESS.toml`. | 0 |
| `undeclared_egress` | At least one attempt not allowed. | 1 |
| `inconclusive` | The harness could not show it was active (filter missing, canary not observed, sink unavailable when required, supervisor fault). Never passes even when workflow acceptance succeeds. | 2 |
| (usage error) | Bad arguments or an invalid `EGRESS.toml`. | 3 |

The subject program's own exit status is recorded but does not change the
network observation `verdict`. Programs often fail when they cannot reach the
network, and that is expected. When a scenario defines `[scenario.workflow]`,
workflow acceptance is evaluated independently in `receipt.workflow`; a failed
workflow exits 1 in `emconr check` while preserving valid network evidence.

## CLI

```text
emconr run [--mode seccomp|sink|both] [--duration 60s] [--summary-interval 1m]
           [--manifest EGRESS.toml] [--receipt emconr-receipt.json] [--intoto]
           [--keep-argv] [--keep-ci-env] [--json] -- <command>...
emconr check [EGRESS.toml] [--scenario <name>] [--receipt-dir <dir>]
             [--intoto] [--json] [--markdown] [--sarif <path>] [--junit <path>]
             [--strict-unused] [-j|--jobs <N>] [--fail-fast]
             [--keep-argv] [--keep-ci-env]
emconr record [--output EGRESS.toml] [--merge EGRESS.toml] -- <command>...
emconr diff <old.json|old_dir> <new.json|new_dir> [--json] [--markdown]
emconr lint [EGRESS.toml] [--strict] [--json] [--receipt-dir <dir>]
emconr verify <receipt> [--manifest EGRESS.toml] [--binary <path>] [--json]
emconr doctor [--json]              # kernel, seccomp, sink, Landlock ABI, userns, TUN, canary self-test
emconr explain <receipt> [event]    # plain-language reading, attribution, suggested [[allow]]
emconr demo                         # bundled noisy fixture for a first look
emconr mcp [--allow-run]            # stdio MCP server, read-only by default
```

`emconr mcp` speaks MCP over stdio [67]. By default it exposes reading,
verifying, linting, diffing, and explaining receipts and manifests only
(`doctor`, `verify_receipt`, `lint_manifest`, `explain_receipt`,
`inspect_manifest`, `diff_receipts`). Running commands is available only
with `--allow-run`, because running arbitrary commands on request is a larger
trust decision than reading a file.

Output: a plain text report by default, `--json` for machines, and an
optional phosphor green or amber terminal view (`EMCON REPORT`) when stdout is
a terminal and colors are allowed.

## Crates and why

| Crate | Why |
| --- | --- |
| `libc` | Raw syscalls and structures: seccomp, ioctls, `process_vm_readv`, `pidfd_getfd`, TUN. |
| `smoltcp` | Deferred for the optional namespace+AnyIP backend [15] [16]; not currently in `Cargo.toml`. |
| `serde`, `serde_json` | Receipt and JSON output. |
| `toml` | `EGRESS.toml` parsing. |
| `clap` (derive) | CLI parsing and help text without hand-written argument handling. |
| `sha2` | Subject binary and manifest digests in receipts. |

Hand-written, small, and fuzzed: the classic BPF program, DNS question
parsing and answer building (UDP and TCP [93]), TLS ClientHello SNI parsing,
HTTP Host/absolute-URI and HTTP/2 cleartext HPACK `:authority` parsing
[97] [98], static manifest linting, offline receipt verification, SARIF 2.1.0
[94] and JUnit XML formatters, `close_range(2)` [95] descriptor sanitization,
Landlock ABI version probing [99], `/proc/<tgid>/maps` [96] basename extraction, the netlink calls that configure
the TUN device, the MCP stdio server, and terminal styling.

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
