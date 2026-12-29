# emconr roadmap

## North star

`emconr check` in a project's CI answers one question on every commit: did
the program try to reach anything it did not declare? The answer comes with a
receipt, needs no root, and nothing leaves the machine.

## Current state

- Research, design, formats, and JSON Schemas (`schemas/`) are written.
- Core Rust CLI is implemented (`doctor`, `run`, `check`, `record`, `diff`,
  `lint`, `verify`, `explain`, `demo`, `mcp`):
  hand-written classic BPF filter, seccomp user-notification supervisor,
  canary self-test, in-supervisor IPv4+IPv6 UDP and TCP port 53 DNS responder
  with source-address rewrite (`NXDOMAIN` in `seccomp`; unique `198.18.0.0/15`
  fake `A` IP and `NODATA` for `AAAA`/`HTTPS`/`SVCB` in `sink`/`both`),
  unprivileged loopback TCP sink (multi-segment TLS SNI, HTTP `Host`/`CONNECT`/
  absolute-URI, and cleartext HTTP/2 `:authority` capture via RFC 7541 HPACK
  with domain-fronting consistency checks, UDP 443 refused by name, poll-based
  shutdown draining, and wildcard pre-bind correlation), TCP Fast Open
  `SOCK_STREAM` `sendto`/`sendmsg` host/SNI capture, built-in refusal of
  delegating resolver and container daemon Unix sockets, exotic socket family
  refusal, `loopback = "tree"` with on-behalf `bind`/`listen`/`connect`,
  non-loopback `listen` and nonzero-port UDP/RAW `bind` refusal, default
  refusal of built-in resolver, container delegation, and system D-Bus
  (`/run/dbus/system_bus_socket`) Unix sockets, `emconr doctor` Landlock ABI
  probing, expanded CI marker stripping, fail-closed supervisor fault
  handling with exact incomplete-coverage diagnostics, the 16-row false-silent
  corpus (`tests/false_silent.rs`) plus hardening, ecosystem adoption, and
  workflow suites (`tests/wave_hardening.rs`, `tests/adoption_ecosystems.rs`,
  `tests/wave6_protocol_and_workflow.rs`), resolver matrix tests including
  static musl resolution (`tests/resolver_matrix.rs`), workflow acceptance
  separation with path witnesses and server-coverage checks
  (`tests/workflow_acceptance.rs`), starter manifest recording (preserving
  stale cached fake IPs), `--merge` delta updates, and file/directory receipt
  diffing (`tests/record_and_diff.rs`), static manifest hygiene linting
  (`emconr lint`), offline `emconr verify` integrity/parity checks,
  `EGRESS.toml` parser, receipt v1 JSON writer with basename-only
  `caller_module` and `ppid` attribution, `--intoto` Statement wrapper,
  parallel `-j/--jobs` and `--fail-fast` execution, CI adoption and signing
  guide (`docs/ci-adoption.md`) plus `--sarif`, `--junit`, and `--strict-unused`,
  soak `--summary-interval` stderr summaries, `verify_receipt` and
  `lint_manifest` in the read-only-by-default stdio MCP server
  (`emconr mcp [--allow-run]`), and IPv4-only fallback in the DNS responder and
  TCP sink.
- GitHub-hosted CI runs natively on Ubuntu 24.04 Linux x86_64 and ARM64
  (`ubuntu-24.04` and `ubuntu-24.04-arm`, including static musl resolver
  tests).
- Reusable public CI workflow (`.github/workflows/reusable-check.yml`), static
  musl release pipeline (`.github/workflows/release.yml`), and AUR packaging
  files (`packaging/aur/`) are written.
- Portable evidence-first network-boundary assessment skill
  (`skills/emconr-network-boundary/SKILL.md`) and optional Agent Plugins 1.1.0
  manifest (`agent-plugin/plugin.json`, `agent-plugin/mcp.json`) wiring only the
  existing read-only `emconr mcp` stdio server are added with offline parity
  tests (`tests/skill_and_plugin.rs`).
- Optional namespace+smoltcp sink remains deferred. Static musl release `v0.2.0`
  is prepared (adding digest-pinned reusable CI mode, directory receipt
  verification, and the portable skill and Agent Plugins 1.1.0 manifest).

## Milestones

Each milestone is small, ends with passing CI, and updates this file and the
README status in the same change.

### 0. Documents and schemas
- [x] Research, design, threat model, use cases, references.
- [x] `EGRESS.toml` v1 and receipt v1 drafts.
- [x] JSON Schema files for both formats, with valid and invalid examples.

### 1. `emconr doctor`
- [x] Cargo project, CI (fmt, clippy, test, deny) running natively on
      GitHub-hosted `ubuntu-24.04` (`x64`) and `ubuntu-24.04-arm` (`arm64`)
      runners [68] (originally self-hosted while private; Decision 30 supersedes
      Decision 16 now that the repository is public).
- [x] Report kernel version, seccomp availability, user notification
      support, `pidfd_getfd`, Yama mode, user namespace and TUN availability,
      and the Ubuntu AppArmor restriction.
- [x] Canary self-test: a built-in child that must be caught.

### 2. Seccomp deny and record
- [x] Hand-written BPF filter with architecture and x32 checks.
- [x] Supervisor for `connect`, `sendto`, `sendmsg`, `sendmmsg`.
- [x] Refuse non-local destinations; pass local ones; record everything.
- [x] False-pass guards: tests proving a missing filter or a missed canary
      can never yield `silent`.

### 3. Receipt, manifest, and `check` (the core loop)
- [x] Receipt v1 writer with redaction defaults.
- [x] `EGRESS.toml` parser, matching rules, verdicts, exit codes.
- [x] `emconr check` running every scenario.

### 4. Demo
- [x] `emconr demo` with a bundled noisy fixture.
- [x] A recorded terminal session for the README.

### 5. DNS names, Unix sockets, io_uring
- [x] In-supervisor DNS responder with source-address rewrite (`NXDOMAIN` in
      `seccomp`, fake `A` + `NODATA` for `AAAA`/`HTTPS`/`SVCB` in `sink`/`both`).
- [x] Loopback port 53 treated as egress.
- [x] Unix socket destinations recorded and matchable; built-in delegating
      resolver sockets refused and recorded by default.
- [x] `io_uring_setup` blocked and reported in `coverage`.

### 6. Dogfooding
- [x] emconr runs under emconr in its own CI.
- [ ] `EGRESS.toml` added to the maintainer's other local-first tools.

### 7. Sink mode
- [x] Unprivileged in-supervisor fake DNS (`198.18.0.0/15`), TCP sink
      listener, multi-segment SNI and HTTP `Host` capture, UDP 443 refusal by
      name (Decision 19; works without user namespaces).
- [ ] Optional namespace, TUN, and smoltcp AnyIP backend (deferred).

### 8. Soak
- [x] `--duration` with `--summary-interval` for long-running services, writing
      periodic summaries to stderr (`tests/soak_and_mcp.rs`).

### 9. Read-only MCP server
- [x] Read and explain receipts, inspect manifests, diff receipts, and run
      `doctor` over stdio (`src/mcp/mod.rs`).
- [x] `--allow-run` gate for executing named scenarios from strictly validated
      manifests.

### 10. in-toto Statement output
- [x] `--intoto` wrapping and a documented signing example for CI
      ([docs/ci-adoption.md](docs/ci-adoption.md)).

### 11. Packaging
- [x] Static musl release binaries with checksums and provenance (workflow
      `.github/workflows/release.yml` verified across x86_64 and aarch64 for
      `v0.1.0` and updated for `v0.2.0`).
- [ ] AUR package (`packaging/aur/PKGBUILD` and `.SRCINFO` updated for
      `v0.2.0`; awaiting source tarball checksum update and AUR push).

## Deferred and non-goals

- TLS decryption, proxying, or forwarding: never.
- eBPF backends: not planned.
- Windows: research only, after Linux 1.0.
- macOS: not planned.
- Library instruction-pointer attribution: experiment after 1.0, heuristic
  output only (basename-only `caller_module` from `/proc/<tgid>/maps` is
  already recorded for non-local events).

## Open research questions

See [docs/research.md](docs/research.md#open-questions).
