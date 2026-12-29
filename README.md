# emconr

**Your README says "no telemetry." Prove it on every commit.**

emconr runs a program with the network unplugged but pretending to work,
records every host it tries to reach, and fails CI on anything you did not
declare. Nothing leaves the machine. No root. One static binary.

> **Status: `v0.2.0` release.** `seccomp` mode, unprivileged
> in-supervisor `sink` and `both` modes (`doctor`, `run`, `check`, `record`,
> `diff`, `lint`, `verify`, `explain`, `demo`, `mcp`), `EGRESS.toml` v1, receipt
> v1, `--intoto` wrapping, SARIF 2.1.0 / JUnit XML / `--strict-unused` / `-j`
> CI outputs, in-supervisor UDP and TCP DNS answering (with source-address
> rewrite), TLS SNI, HTTP `Host`/absolute-URI, h2c `:authority`, and TFO
> capture (with domain-fronting mismatch checks), default refusal of built-in
> resolver, container delegation, and `/run/dbus/system_bus_socket` Unix sockets,
> Landlock ABI probing, `loopback = "tree"`, CI marker stripping, basename-only
> `caller_module` attribution, the false-silent, ecosystem adoption, and hardening
> corpora (including static musl DNS resolution), independent workflow acceptance
> with path witnesses and server-coverage guards, incomplete-coverage diagnostics,
> soak `--summary-interval` summaries, and a read-only-by-default stdio MCP server are
> implemented. Multi-arch CI runs on GitHub-hosted Ubuntu 24.04 Linux x86_64 and
> ARM64 runners. Digest-pinned reusable CI, portable evidence-first network-boundary
> skill and optional Agent Plugins 1.1.0 manifest, directory receipt verification,
> static musl release workflow (`v0.2.0`), and AUR packaging files are ready; the
> optional namespace+smoltcp sink remains deferred.

Recorded session against synthetic documentation targets (binary path
shortened to `./emconr`):

```text
$ ./emconr doctor
kernel: 7.3.10-5-omarchy
arch: x86_64
seccomp: yes
seccomp new_listener: yes
seccomp wait_killable_recv: yes
pidfd_getfd: yes
yama ptrace_scope: 1
user namespace (unshare -Urn): yes
/dev/net/tun: yes
apparmor_restrict_unprivileged_userns: not present
io_uring blocked: yes
canary self-test: PASS (canary connect refused and io_uring_setup returned ENOSYS)
ready for seccomp mode: yes
ready for unprivileged sink mode: yes

$ ./emconr demo
EMCON REPORT  ./emconr  sha256:27fea2c45aec  0.001s  mode: seccomp
  EGRESS    tcp :443    203.0.113.42:443                        undeclared
  verdict: UNDECLARED EGRESS (1 target(s))  coverage: active  process: full_tree
  subject exit: 0
(demo uses a synthetic documentation address 203.0.113.42:443)
exit=1

$ ./emconr record --mode seccomp --duration 10s --output EGRESS.toml -- \
  python3 -c "import socket
try: socket.getaddrinfo('updates.example.org.', 443, socket.AF_INET)
except OSError: pass"
emconr: wrote starter manifest to EGRESS.toml

$ ./emconr check EGRESS.toml
emconr: allow 'updates-example-org': why is still 'TODO'; provide a review reason before running check
exit=3

$ sed -i 's/why = "TODO"/why = "Synthetic update check fixture"/' EGRESS.toml
$ ./emconr check EGRESS.toml
scenario: recorded
EMCON REPORT  python3  sha256:2b896ae54225  0.026s  mode: seccomp
  RESOLV    unix        /run/systemd/resolve/io.systemd.Resolve  undeclared
  DNS       udp :53     updates.example.org                     declared (updates-example-org)
  verdict: MATCHES DECLARED (1 rule(s))  coverage: active  process: full_tree
  subject exit: 0
exit=0

$ ./emconr diff old.json new.json
verdict: silent -> undeclared_egress
workflow: not_asserted -> not_asserted
added destinations:
  + dns:telemetry.example.com
  + unix:/run/systemd/resolve/io.systemd.Resolve
exit=1
```

Declare what is allowed in `EGRESS.toml`, run `emconr check` in CI, and keep
the receipt. A clean result covers what the run exercised, not every code path.

## Why this exists

Many projects promise "no telemetry" or "offline first", and some already
prove it with hand-written tests: socket tripwires in a test suite, an strace
wrapper in a release script, or a positive control that checks the tripwire
fires ([use cases](docs/use-cases.md)). Each project rebuilds the same harness.
Popular tools such as vLLM, the Hugging Face libraries, Next.js, the .NET SDK,
Homebrew, and Go document telemetry or usage reporting with an opt-out
switch. Checking that a switch holds for the code path you run takes Wireshark,
mitmproxy, or a custom script today.

Existing tools solve nearby problems well. httptap and Subtrace show real
HTTP traffic. Fence, landrun, nono, and bubblewrap sandbox a process.
OpenSnitch and LuLu are interactive firewalls. harden-runner, Egret, and
coldstep watch a whole CI job. None of them gives a project a small, declared,
versioned answer to one question: did this program try to reach anything it
did not promise, on this commit? See [research](docs/research.md) for the full
comparison.

## How it works

- **Deny and record (default `seccomp` mode).** A seccomp user-notification
  filter stops socket syscalls before they happen. emconr reads the
  destination and DNS question from the paused process, answers DNS
  immediately with `NXDOMAIN` (rewriting source addresses so strict resolvers
  accept it), refuses built-in delegating resolver Unix sockets and outside-tree
  loopback connects, and records every attempt. It needs no root and no user
  namespaces, so it works on Ubuntu 24.04 with AppArmor defaults.
- **Unprivileged fake internet (`sink` and `both` modes).** Runs inside the
  same supervisor without root or namespaces. DNS `A` queries receive unique
  `198.18.0.0/15` fake addresses, non-local TCP connects redirect to a local
  listener that captures TLS SNI or HTTP `Host` before closing, and UDP 443
  is refused by name. Nothing is forwarded anywhere.
- **Record and diff.** `emconr record` emits a starter `EGRESS.toml` with
  `why = "TODO"` on each destination (`check` exits 3 until reviewed).
  `emconr diff` compares two local receipts and reports added or vanished
  destinations. Use `emconr explain new.json 1` to inspect event 1 without
  running the program. A denied DNS query shows an attempt. It does not prove
  delivery. Check `run.duration_ms` for elapsed time, especially in older
  receipts whose limits text may show only the configured timeout.
- **Workflow acceptance and soak.** Optional `[scenario.workflow]` predicates
  keep network observation separate from functional acceptance. `--duration`
  with `--summary-interval` catches timed beacons while writing periodic
  counts to stderr.
- **Receipt and MCP.** A versioned JSON record (`emconr.receipt/v1`) captures
  binary digest, optional script interpreter, kernel, mode, events, verdict,
  workflow status, and limits. `--intoto` wraps it as an unsigned in-toto
  Statement v1. `emconr mcp` serves read-only tools over stdio unless
  `--allow-run` is passed.

```toml
# EGRESS.toml (format v1)
version = 1

[[allow]]
id = "update-check"
host = "updates.example.org"
ports = [443]
why = "Update check, only with --check-updates"
```

## What it is not

- Not a sandbox for hostile code. Software that detects the harness can
  behave differently ([threat model](docs/threat-model.md)).
- Not a traffic inspector. It never decrypts TLS and never forwards traffic.
- Not proof that a program never sends data. A receipt describes one run.
- Not a firewall or a monitoring agent. It runs one command and exits.

## Platforms

Linux x86_64 and aarch64 (kernel 5.6 or newer; static musl builds planned).
Windows may follow later; macOS is not planned. See [design](docs/design.md).

## Documentation

- [PRINCIPLES.md](PRINCIPLES.md): the rules the project holds itself to.
- [ROADMAP.md](ROADMAP.md): small milestones, current state.
- [docs/research.md](docs/research.md): problem, prior art, prototype findings.
- [docs/design.md](docs/design.md): modes, CLI, exit codes, crates.
- [docs/egress-manifest.md](docs/egress-manifest.md): `EGRESS.toml` format.
- [docs/receipt-format.md](docs/receipt-format.md): receipt JSON v1.
- [docs/threat-model.md](docs/threat-model.md): what a result does and does
  not mean.
- [docs/use-cases.md](docs/use-cases.md): who would use it and how.
- [docs/DECISIONS.md](docs/DECISIONS.md): recorded design decisions.
- [docs/ci-adoption.md](docs/ci-adoption.md): five-minute CI adoption, diff summaries, and in-toto signing examples.
- [skills/emconr-network-boundary/SKILL.md](skills/emconr-network-boundary/SKILL.md): portable evidence-first network-boundary assessment skill (with optional read-only Agent Plugins 1.1.0 manifest under `agent-plugin/`).
- [docs/references.md](docs/references.md): every source cited.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
