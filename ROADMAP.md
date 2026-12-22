# emconr roadmap

## North star

`emconr check` in a project's CI answers one question on every commit: did
the program try to reach anything it did not declare? The answer comes with a
receipt, needs no root, and nothing leaves the machine.

## Current state

- Research, design, and formats are written (`docs/`).
- No code exists. No release exists. Every command in the documentation is
  planned behavior.
- Feasibility was checked with throwaway prototypes kept outside this
  repository: unprivileged seccomp user notification with argument reading
  and io_uring blocking, and a smoltcp AnyIP sink on a TUN device inside an
  unprivileged namespace ([research](docs/research.md)).

## Milestones

Each milestone is small, ends with passing CI, and updates this file and the
README status in the same change.

### 0. Documents and schemas
- [x] Research, design, threat model, use cases, references.
- [x] `EGRESS.toml` v1 and receipt v1 drafts.
- [ ] JSON Schema files for both formats, with valid and invalid examples.

### 1. `emconr doctor`
- [ ] Cargo project, CI (fmt, clippy, test, deny) on the self-hosted Linux
      runners while the repository is private, with a separately scheduled
      GitHub-hosted Ubuntu compatibility check once the repository is public.
- [ ] Report kernel version, seccomp availability, user notification
      support, `pidfd_getfd`, Yama mode, user namespace and TUN availability,
      and the Ubuntu AppArmor restriction.
- [ ] Canary self-test: a built-in child that must be caught.

### 2. Seccomp deny and record
- [ ] Hand-written BPF filter with architecture and x32 checks.
- [ ] Supervisor for `connect`, `sendto`, `sendmsg`, `sendmmsg`.
- [ ] Refuse non-local destinations; pass local ones; record everything.
- [ ] False-pass guards: tests proving a missing filter or a missed canary
      can never yield `silent`.

### 3. Receipt, manifest, and `check` (the core loop)
- [ ] Receipt v1 writer with redaction defaults.
- [ ] `EGRESS.toml` parser, matching rules, verdicts, exit codes.
- [ ] `emconr check` running every scenario.

### 4. Demo
- [ ] `emconr demo` with a bundled noisy fixture.
- [ ] A recorded terminal session for the README.

### 5. DNS names, Unix sockets, io_uring
- [ ] Fake success on port 53 and DNS question capture.
- [ ] Loopback port 53 treated as egress.
- [ ] Unix socket destinations recorded and matchable.
- [ ] `io_uring_setup` blocked and reported in `coverage`.

### 6. Dogfooding
- [ ] emconr runs under emconr in its own CI.
- [ ] `EGRESS.toml` added to the maintainer's other local-first tools.

### 7. Sink mode
- [ ] User and network namespace, TUN, smoltcp AnyIP.
- [ ] Fake DNS, on-demand TCP listeners, SNI and Host capture, UDP records.
- [ ] Clear `unavailable` reporting under the Ubuntu restriction.

### 8. Soak
- [ ] `--duration` for long-running services, with periodic summaries.

### 9. Read-only MCP server
- [ ] Read and explain receipts and manifests over stdio.
- [ ] `--allow-run` gate for running scenarios.

### 10. in-toto Statement output
- [ ] `--intoto` wrapping and a documented signing example for CI.

### 11. Packaging
- [ ] Static musl release binaries with checksums and provenance.
- [ ] AUR package.

## Deferred and non-goals

- TLS decryption, proxying, or forwarding: never.
- eBPF backends: not planned.
- Windows: research only, after Linux 1.0.
- macOS: not planned.
- Library attribution from the instruction pointer: experiment after 1.0,
  heuristic output only.

## Open research questions

See [docs/research.md](docs/research.md#open-questions).
