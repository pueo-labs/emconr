# Principles

These rules decide design questions. When a feature conflicts with one of
them, the feature loses.

1. **Privacy first.** emconr exists so people can check what software sends.
   It must not become another thing that sends. Receipts store destinations
   and sizes, never payload bytes, and redact command lines by default.
2. **No telemetry.** No analytics, crash reporting, update checks, or usage
   counters. Not opt-in, not opt-out: none.
3. **Zero network calls.** The emconr binary never opens a network
   connection of its own. Its CI runs emconr under emconr to check this, once
   the code exists.
4. **Nothing leaves the machine.** Observed traffic is denied or sunk
   locally. emconr never forwards, proxies, or replays a connection.
5. **A wrong pass is the worst bug.** If the harness cannot prove it was
   active (filter not installed, sink not reachable, canary not seen), the
   verdict is `inconclusive`, never `silent`.
6. **Say what a result covers.** Every report and receipt states the mode,
   duration, and known limits. A clean run is evidence about that run.
7. **Minimal dependencies.** Each crate needs a written reason in
   [docs/design.md](docs/design.md). Small protocol parsers are hand-written
   and fuzzed rather than pulled in.
8. **All Rust, one static binary.** No C toolchain, no libseccomp, no
   eBPF loader, no async runtime. Synchronous code with plain threads.
9. **Unprivileged by default.** The default mode needs no root, no
   capabilities, and no system configuration changes. Anything that needs
   more is optional and says so.
10. **Defensive use on your own machine.** emconr is for testing software you
    build or run, on systems you control. It does not intercept other
    people's traffic and has no remote mode.
