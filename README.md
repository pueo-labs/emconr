# emconr

**Your README says "no telemetry." Prove it on every commit.**

emconr will run a program with the network unplugged but pretending to work,
record every host it tries to reach, and fail CI on anything you did not
declare. Nothing leaves the machine. No root. One static binary.

> **Status: early development (pre-release).** `seccomp` mode, unprivileged
> in-supervisor `sink` and `both` modes (`doctor`, `run`, `check`, `record`,
> `diff`, `explain`, `demo`, `mcp`), `EGRESS.toml` v1, receipt v1, `--intoto`
> wrapping and CI signing docs, in-supervisor DNS answering (with
> source-address rewrite), TLS SNI and HTTP `Host` capture, default refusal of
> built-in delegating resolver Unix sockets, `loopback = "tree"`, CI marker
> stripping, the 15-row false-silent corpus, independent workflow acceptance
> with path witnesses and server-coverage guards, soak `--summary-interval`
> summaries, and a read-only-by-default stdio MCP server are implemented. The
> optional namespace+smoltcp sink and packaging remain planned. No release
> exists yet.

```text
$ emconr run -- ./myapp sync                       # planned
EMCON REPORT  myapp 1.4.2  sha256:3f9c...  60s  mode: seccomp+sink
  DNS     udp       telemetry.example.com          undeclared
  SUNK    tcp :443  sni telemetry.example.com      undeclared
  DNS     udp       updates.example.org            declared (update-check)
  verdict: UNDECLARED EGRESS (1 host)   receipt: emconr-receipt.json
$ echo $?
1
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

## How it will work

- **Deny and record (default).** A seccomp user-notification filter stops
  every `connect`, `sendto`, `sendmsg`, and `sendmmsg` before it happens.
  emconr reads the destination and any DNS question from the paused process,
  records it, and answers with a refusal or a fake success. It needs no root
  and no user namespaces, so it works where those are restricted, such as
  Ubuntu 24.04 with AppArmor defaults.
- **Fake internet (optional sink mode).** Inside an unprivileged network
  namespace, a user-space TCP/IP stack answers every address. DNS gets a fake
  answer, TCP connections are accepted, and emconr records the TLS SNI or HTTP
  Host before closing. Nothing is forwarded anywhere.
- **Soak.** Keep the program running long enough to catch timed beacons.
- **Declare and compare.** `EGRESS.toml` lists allowed hosts with a reason.
  Anything else is undeclared egress and fails the run.
- **Receipt.** A versioned JSON record of the run: binary digest, kernel,
  mode, every event, the verdict, and the limits that applied. CI can wrap it
  in an in-toto statement and sign it. emconr itself never signs or uploads.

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

Linux first (x86_64 and aarch64, static musl binary). Kernel 5.6 or newer for
the default mode. Windows may follow later; macOS is not planned. See
[design](docs/design.md).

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
- [docs/references.md](docs/references.md): every source cited.

## Contributing

Design feedback is the most useful contribution right now. See
[CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
