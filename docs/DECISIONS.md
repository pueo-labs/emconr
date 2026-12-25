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
24. **Unspecified pre-bind correlation, domain-fronting closure, and delegation
    socket/family defense-in-depth.**
    Pre-bound unspecified loopback sockets (`0.0.0.0:P`, `[::]:P`) fall back to
    wildcard listener matching by source port, and IPv4-only fallback encodes
    `198.18.0.0/15` synthetic targets into `::ffff:` mapped IPv6 addresses.
    `Event::observed_hosts` collects DNS, TLS SNI, and HTTP `Host` names, and
    `match_event_rules` requires every distinct observed host to match a rule
    (permitting literal CIDR `Host: <dst_ip>`), closing SNI-vs-DNS and
    Host-vs-DNS domain-fronting gaps. Repeated fallback resolver probes remain
    exempted under `expect = "declared"` across multithreaded event ordering via
    `followed_by_dns_from_same_pid`. `ParsedSockAddr::Netlink` continues
    normally while exotic socket families (`AF_VSOCK`, `AF_PACKET`, etc.) are
    refused (`EACCES`) and recorded; nonzero-port non-loopback UDP/RAW `bind`
    calls are refused as `non_loopback_listen` while `:0` ephemeral binds stay
    allowed; and built-in refused delegation Unix sockets expand to include
    container runtime sockets (`/run/docker.sock`, `/run/podman/podman.sock`,
    `/run/containerd/containerd.sock`, `/run/crio/crio.sock`) unless declared
    via `allow[].unix_path`.
25. **Protocol completeness, supervisor I/O hardening, and basename-only
    process attribution.**
    The in-supervisor DNS responder handles RFC 1035 Section 4.2.2 [93] TCP
    port 53 framing (marking empty TCP :53 connects as non-silent egress), and
    HTTP `Host` parsing handles LF line endings and HTTP `CONNECT` authorities.
    TCP sink and DNS accept loops use `libc::poll` woken on shutdown (draining
    queued connections to `WouldBlock` before exiting), prune finished handler
    threads, and cap client correlation maps at 8192 entries.
    `read_iovec_array` reads up to 1024 `iovec` descriptors in bulk via
    `process_vm_readv` [4], child spawning tries `SYS_close_range` [95]
    (`CLOSE_RANGE_CLOEXEC`) before scanning file descriptors, and
    `CI_ENV_MARKERS` adds `TEAMCITY_VERSION`, `BITBUCKET_BUILD_NUMBER`,
    `CODEBUILD_BUILD_ID`, and `DRONE`. Non-local events attach optional
    `ppid` and `caller_module` (basename-only from `/proc/<tgid>/maps` [96],
    never full host paths), enriching `emconr explain` with suggested
    `[[allow]]` blocks and D-Bus warnings while keeping receipts minimal.
26. **Offline receipt verification, kernel/sink `doctor` probes, and CI report
    formats.**
    `emconr verify <receipt> [--manifest] [--binary] [--json]` and the
    read-only MCP `verify_receipt` tool verify schema/version, monotonic event
    sequences, summary consistency, healthy coverage, silent zero-attempt
    invariants, and optional manifest/binary SHA-256 digests and verdict
    parity. `emconr doctor` adds `process_vm_writev`, IPv6 loopback,
    `close_range`, and real in-supervisor sink readiness probes. `emconr check`
    adds `--sarif` (OASIS SARIF 2.1.0 [94]), `--junit` XML, and
    `--strict-unused`, and `.github/workflows/reusable-check.yml` exposes
    `arch` (`x64`/`arm64`), `intoto`, `sarif_output`, and `strict_unused`.
27. **HTTP/2 cleartext (`h2c`), HTTP proxy absolute-URI, and TCP Fast Open
    (`SOCK_STREAM` `sendto`/`sendmsg`) capture.**
    The passive stream parser extracts `:authority` pseudo-headers from
    unencrypted HTTP/2 (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`, RFC 9113 [97])
    `HEADERS` frames using a hand-written bounds-checked HPACK integer and
    canonical RFC 7541 Appendix B Huffman decoder [98] without active server
    responses or external crates, and extracts authority hosts from HTTP/1.x
    proxy absolute-URI request targets when `Host:` is absent. On non-local
    `SOCK_STREAM` `sendto`, `sendmsg`, and `sendmmsg` calls (TCP Fast Open),
    the supervisor inspects up to 16 KiB of payload for TLS SNI or HTTP `Host`
    and refuses the call (`ECONNREFUSED`) so stream metadata is never dropped.
    `CI_ENV_MARKERS` adds `GITEA_ACTIONS`, `WOODPECKER_CI`, `SEMAPHORE`, and
    `APPVEYOR`.
28. **Static manifest linting (`emconr lint`), delta manifest merging
    (`record --merge`), parallel `check`, and directory `diff`.**
    `emconr lint` (and read-only MCP tool `lint_manifest`) evaluates offline
    policy hygiene checks (`broad-cidr` below `/8` IPv4 or `/16` IPv6,
    `shadowed-rule`, `ci-env-unstripped`, `loopback-allow-all`,
    `builtin-delegation-allowed`, `no-scenarios`, `declared-without-allows`,
    and optional `unused-allow-rule` against `--receipt-dir`), failing with
    exit 1 under `--strict` when warnings or errors are present.
    `emconr record --merge <EGRESS.toml>` emits `[[allow]]` blocks only for
    destinations not yet permitted by an existing manifest, avoiding ID
    collisions and preserving existing comments and scenarios on in-place
    `--output ... --overwrite`. `emconr check` adds `-j/--jobs` for
    bounded worker parallelism (preserving deterministic manifest report order)
    and `--fail-fast` (suppressing partial unused-rule reports). `emconr diff`
    and MCP `diff_receipts` compare matching scenario stems across two receipt
    directories and flag new failing scenarios or destination regressions.
29. **System D-Bus default refusal, Landlock ABI diagnostic, stale fake-IP
    preservation, and incomplete-coverage diagnostics.** Partially supersedes
    the D-Bus deferral in Decision 17: `/run/dbus/system_bus_socket` (including
    normalized `/var/run/dbus/system_bus_socket`) is added to the built-in
    refused delegation Unix sockets so `org.freedesktop.resolve1` [100] and
    other system-bus services cannot act as silent delegation channels under
    default `defaults.unix = "allow"` (explicitly declarable via
    `allow[].unix_path`), while session D-Bus and desktop portals remain
    documented limits highlighted by `emconr explain`. `emconr doctor` probes
    kernel Landlock ABI availability via `landlock_create_ruleset` version
    query [99]. `emconr record` preserves stale cached `198.18.0.0/15` fake IPs
    not allocated in `receipt.fake_ip_map` as `/32` CIDR entries instead of
    dropping them, and `Inconclusive` receipts/reports list every unhealthy
    `coverage` field (`coverage: incomplete (...)` and `limits`) rather than
    reporting raw `coverage.seccomp`.
30. **Public repository on GitHub-hosted Ubuntu 24.04 runners.** Supersedes
    Decision 16 now that `pueo-labs/emconr` is public: CI, reusable check, and
    static musl release workflows run exclusively on GitHub-hosted
    `ubuntu-24.04` (`x86_64`) and `ubuntu-24.04-arm` (`aarch64`) runners [68]
    with no `self-hosted` runners on the public repository. Running directly on
    `ubuntu-24.04` also continuously verifies unprivileged `seccomp` and
    in-supervisor `sink` compatibility under Ubuntu 24.04 AppArmor defaults [12]
    [13], and lets public repositories reuse `.github/workflows/reusable-check.yml`
    directly alongside digest-pinned release downloads [90] [91].
