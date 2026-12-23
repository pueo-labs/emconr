# Decisions

Numbered and append-only. A later decision can replace an earlier one by
saying so. Bracketed numbers point to [references.md](references.md).

1. **Separate repository from privr.** privr's product scope explicitly
   excludes traffic interception and proof that an application never sends
   data [69]. emconr is that missing piece as its own small tool.
2. **Seccomp user notification is the default mode.** It needs no root and no
   user namespace [1] [9], so it works under the Ubuntu 24.04 user namespace
   restriction [12].
3. **Never `CONTINUE` a non-local destination.** The kernel documents a
   time-of-check, time-of-use race for `CONTINUE` [2]. Non-local attempts are
   refused or faked, never allowed through.
4. **Block io_uring.** `io_uring_setup` returns `ENOSYS` inside the run [5]
   [11].
5. **Loopback port 53 is egress.** Local DNS stubs forward upstream [14].
6. **Kernel floor 5.6** for `pidfd_getfd` [3]; use
   `WAIT_KILLABLE_RECV` when available (5.19) [1].
7. **Sink mode is optional** and reports `unavailable` with a reason when
   namespaces lack capabilities [12] [13].
8. **No async runtime, no C dependencies, no eBPF.** See
   [design.md](design.md).
9. **Hand-written BPF.** The latest seccompiler release lacks user
   notification [17]; the filter is a few instructions.
10. **`inconclusive` is a first-class verdict with its own exit code.** A
    harness that cannot show it was active must not report `silent`.
11. **Canary self-test.** Following the positive-control pattern projects
    already use [47] [48], every `check` run starts a built-in canary that
    must be caught before results count.
12. **Receipts store metadata, never payloads.** Destination, port, DNS name,
    SNI, Host, sizes. Command lines are redacted unless `--keep-argv`.
13. **emconr does not sign.** It can emit an in-toto Statement [62]; signing
    belongs to CI [64].
14. **MCP server is read-only by default.** Running commands needs
    `--allow-run`.
15. **Owner-independent in-toto `predicateType` URI.** Use
    `https://pueo.io/attestation/emconr-receipt/v1` rather than a URI tied to a
    repository hosting owner. It remains provisional until version 1.0, and
    upstream vetting into `in-toto.io/attestation/` [75] is planned once
    receipt v1 stabilizes.
16. **Self-hosted CI while private.** While `pueo-labs/emconr` is private, its
    own CI runs exclusively on the self-hosted Linux runners with no hosted
    fallback. Adopter compatibility with GitHub-hosted Ubuntu runners [68]
    remains a separate goal in [design.md](design.md), to be checked in a
    scheduled hosted-runner job once the repository is public.
17. **Refuse known delegating resolver Unix sockets by default.** Connects to
    `/run/systemd/resolve/io.systemd.Resolve`, `/run/nscd/socket`, and
    `/run/avahi-daemon/socket` (including normalized `/var/run/...` paths) are
    refused with `ECONNREFUSED` and recorded as `delegated_resolver` events by
    default even when `defaults.unix = "allow"`. On systemd hosts using
    `nss-resolve` [76], allowing the socket lets lookups leave through
    `systemd-resolved` without exposing the DNS name (a DNS lookup itself can
    exfiltrate data [78]). Refusing the socket causes glibc to fall through to
    the `dns` module on UDP port 53, where emconr captures the name. Refused
    resolver sockets are listed in the receipt's `limits`. D-Bus
    `org.freedesktop.resolve1` remains a documented limit pending a separate
    decision.
18. **Tree-owned loopback default, CI marker stripping, and fail-closed
    supervisor.** Default `defaults.loopback` is `"tree"`, matching Debian
    Policy 4.9 [79]: `bind` and `listen` execute on the subject's behalf via
    `pidfd_getfd`, loopback connects are allowed only to listeners started by
    the subject tree (executed on behalf without `CONTINUE`), outside-tree
    loopback connects are refused and recorded as `delegated_loopback` (or
    marked `process_coverage: "client_only"` if explicitly declared), and
    non-loopback `listen` calls are refused with `EACCES` and recorded as
    `non_loopback_listen`. Common CI markers (`CI`, `GITHUB_ACTIONS`, etc.) are
    stripped by default because some telemetry disables itself under CI [80];
    only removed names are recorded. Descriptor faults and handler panics fail
    closed to `inconclusive` (exit 2) rather than continuing like Subtrace safe
    mode [81], with verdict evaluation kept pure [82].
19. **In-supervisor DNS responder and unprivileged TCP sink.** Supersedes
    "fake success, no reply" on port 53 and demotes the namespace+smoltcp sink
    to optional/deferred. DNS queries (connected or unconnected, including Go
    pure resolver writes) are redirected on the subject's own socket to an
    in-process IPv4+IPv6 UDP responder [86] [87] [88]. Replies rewrite the
    source address (`src_addr` / `msg_name`) via `process_vm_writev` so strict
    resolvers such as c-ares [83] and hickory-resolver accept them immediately.
    `seccomp` mode answers `NXDOMAIN`; `sink` and `both` modes allocate unique
    fake IPv4 addresses from `198.18.0.0/15` [84] [89] and return `NODATA` for
    `AAAA`, `HTTPS` (65), and `SVCB` (64) to withhold ECH keys [85]. Non-local
    TCP connects in `sink`/`both` mode redirect to an in-supervisor loopback
    TCP listener that extracts TLS SNI and HTTP `Host` without root or user
    namespaces. UDP port 443 is refused with `ECONNREFUSED` and recorded by
    fake-IP name.
20. **Separate workflow acceptance from network observation in receipt v1.**
    `EGRESS.toml` scenarios accept an optional `[scenario.workflow]` predicate
    (`expect_exit`, `witness_file`, `witness_stdout`, `fallback_stdout`,
    `unchanged_files`, `require_server_coverage`) evaluated into a separate
    `receipt.workflow` block (`status`, `path_exercised`, `witness`,
    `unchanged_verified`, `server_coverage_required`, `server_coverage_met`,
    `reason`). Network observation (`receipt.verdict`) is never altered by
    workflow outcome; observation-only scenarios stay valid with
    `workflow.status = "not_asserted"`. Under `emconr check`, a failing
    workflow exits 1 and `inconclusive` coverage always exits 2 even when the
    workflow passed. Stdout witness matching runs in memory (bounded to 1 MiB)
    and never stores raw stdout or witness file contents. Reconciles `silent`
    across docs as no non-local egress attempts in the observed process tree
    (allowed local IPC excluded; no host-wide claim).
21. **Starter manifest recording (`record`) and local receipt diff (`diff`).**
    `emconr record` wraps a command or test suite and emits a starter
    `EGRESS.toml` where every distinct non-local destination carries
    `why = "TODO"` so `emconr check` refuses (exit 3) until a human reviewer
    justifies each rule, unlike permissive auto-generated profiles [92].
    Refused fallback-capable resolver sockets immediately followed by a DNS
    query from the same pid are omitted, and fake IPs from `198.18.0.0/15` are
    collapsed to their host entries. `emconr diff` compares canonical
    destinations between two local receipts (raw or in-toto wrapped), exits 1
    on added destinations or clean-to-bad verdict regression, and exits 0 for
    vanished destinations listed as pruning candidates (with `--json` and
    `--markdown` for CI summaries [91]). While private, same-owner CI uses
    self-hosted reusable workflows; public adopters use digest-pinned release
    binaries [90] [91].
22. **Soak periodic summaries and read-only-by-default stdio MCP server.**
    `--summary-interval` (CLI flag on `emconr run`, or `summary_interval` in
    `EGRESS.toml` defaults/scenarios) emits periodic counts to stderr during
    long `--duration` runs while keeping stdout clean for receipts.
    `emconr mcp` speaks newline-delimited JSON-RPC 2.0 (MCP `2025-06-18` stdio
    transport [67]) using only `std` and `serde_json` with a 1 MiB line cap,
    no async runtime, and no `unsafe`. By default it exposes read-only tools
    (`doctor`, `explain_receipt`, `inspect_manifest`, `diff_receipts`).
    `run_scenario` is hidden and refused unless started with `--allow-run`, and
    even then executes only an exact named scenario from a strictly validated
    manifest with `argv` redacted (Decision 14).
23. **On-behalf loopback `sendmsg`/`sendmmsg`, `recvmsg` header zeroing, and
    multi-arch CI.** Allowed inet loopback `sendmsg`/`sendmmsg` calls without
    ancillary control data execute on the subject's behalf via `sendto` (chunked
    for streams, single datagram for UDP) instead of `CONTINUE`, closing the
    remaining non-ancillary inet TOCTOU window [2] and letting `sendmmsg` write
    back `msg_len` cleanly. `finish_recvmsg_reply` zeroes `msg_controllen` and
    `msg_flags` using the target ABI field width so callers never inspect stale
    stack metadata. CI runs on both self-hosted Linux x86_64 and ARM64 runners
    using `actions/checkout@v7` (never hosted runners, never
    `cancel-in-progress: true`).
