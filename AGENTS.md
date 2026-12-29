# Repository instructions

`emconr` is a planned Linux CLI in Rust that runs one program with the network
unplugged but pretending to work, records every destination it tries to
reach, compares the attempts with a declared `EGRESS.toml`, and writes a
receipt. A wrong `silent` verdict is the worst possible bug.

## Current stage

`v0.2.0` release preparation. `seccomp`, unprivileged in-supervisor `sink`,
and `both` modes (`doctor`, `run`, `check`, `record`, `diff`, `lint`, `verify`,
`explain`, `demo`, `mcp`), `EGRESS.toml` v1, receipt v1, `--intoto` wrapping,
SARIF 2.1.0 / JUnit XML / `--strict-unused` / `-j` CI outputs, in-supervisor
UDP and TCP DNS answering with source-address rewrite, TLS SNI / HTTP `Host` /
h2c `:authority` / TFO capture with domain-fronting mismatch checks, default
refusal of built-in resolver, container delegation, and system D-Bus Unix
sockets, Landlock ABI probing, `loopback = "tree"`, CI marker stripping,
basename-only `caller_module` attribution, the false-silent, hardening, and
ecosystem adoption corpora (including static musl DNS checks), independent
workflow acceptance with path witnesses and server-coverage guards, soak
`--summary-interval` summaries, a read-only-by-default stdio MCP server, and
native Linux x86_64/ARM64 GitHub-hosted CI (`ubuntu-24.04` / `ubuntu-24.04-arm`),
reusable check workflow (with digest-pinned release mode and directory receipt
verification), portable assessment skill and optional Agent Plugins 1.1.0
manifest, static musl release workflow, and AUR packaging files are implemented.
Optional namespace+smoltcp sink remains deferred, and AUR push awaits the
`v0.2.0` source tarball checksum. Do not describe unbuilt features as working.

## Layout and seams (planned)

- `src/filter/`: the hand-written classic BPF program and its tests.
- `src/supervise/`: seccomp user-notification loop, argument reading,
  responses. All `unsafe` lives here and in `src/sink/tun.rs`, each block
  with a safety comment.
- `src/sink/`: namespace setup, TUN, smoltcp, fake DNS, SNI and Host parsing.
- `src/model/`: events, verdicts, receipt and manifest types. One
  vocabulary for reports, receipts, and the MCP server.
- `src/report/`: text, JSON, and terminal views.
- The codebase is synchronous: no async runtime. No C dependencies.
- Sources of truth: `README.md`, `PRINCIPLES.md`, `docs/design.md`,
  `docs/DECISIONS.md` (overrides older prose until updated), `ROADMAP.md`
  (Current state is the single place for status), `docs/references.md`.
  Implemented `src/` and `tests/` will outrank prose once they exist.
- Agent scratch directory: `.agents/` (gitignored; never store secrets there).

<!-- agent-baseline v1. Shared across repositories. Edit the canonical copy, not this block. -->
## Working agreements

### Start tidy, stop tidy
Work here may come from several agent tools, and sessions can end partway through a task.
- **Check first.** Before new work, run `git fetch --prune`, then check `git worktree list`, local and remote branches, and open PRs. Finish, merge or park leftover work instead of starting a parallel attempt. Squash merges hide merged work from ancestry, so check PR state, not only `git branch --merged`.
- **Checkpoint and hand off.** Commit and push at meaningful checkpoints. Before stopping, leave a short handoff note in the PR or commit message saying what is done and what is next.
- **Keep the tree clean.** Fixtures, scratch scripts, logs and generated output go only in the designated test or temp locations or this repository's gitignored agent scratch directory. Remove scratch artifacts before finishing.
- **Leave no orphans.** Merge promptly, delete merged branches, and close finished PRs and issues. Remove a worktree or branch only once its work is merged or pushed, never with `--force`. Run `git worktree prune` for entries whose directories are gone.
- **Goal state.** One `main` with CI passing. Never leave `main` red or work stranded on a side branch.
- **Ask when unclear.** If it is unclear whether leftover work should be finished, kept or removed, stop and ask instead of guessing.

### Evidence over assertion
- Done means the repository's own checks pass on the exact revision and the evidence matches the claim: a test, a smoke run, a measurement. Say which commands ran and what they showed.
- The author of a change never certifies its own work. Tests you wrote or changed are judged by CI or an independent reviewer, not by your summary.
- Never weaken, skip or delete a check, test or lint rule to get green. Fix the root cause, or stop and report.

### Stay current
- Use the latest stable release of dependencies, toolchains, actions and base images. Pins and lockfiles exist for reproducibility and are bumped by automation; they are never a reason to stay on an old version.
- Never downgrade or pin back to make CI pass. A hold needs a reason, a linked upstream issue and an expiry date, and is tracked as debt.
- Fix security advisories by updating.

### Privacy, spend and CI
- Privacy first: no telemetry, analytics or phone-home code. Network calls only for the product's stated purpose.
- No paid service calls, cloud resources or new spend without the owner's explicit approval. Add a dependency only with a stated need.
- Private repositories run CI only on the self-hosted runners, with no hosted fallback. Public repositories never use self-hosted runners.
- Never cancel CI runs, and never set `cancel-in-progress: true`.

### Writing and attribution
- No AI or tool attribution anywhere: no `Co-authored-by` trailer naming a tool, model or bot, no "Generated with" lines, and no tool names as credit in commits, PRs, issues, release notes, comments or docs.
- No em dashes, en dashes or emoji in anything written to the repository or forge.
- Instruction files name no individuals. Say "the owner" or "the maintainer".
<!-- end agent-baseline v1 -->

## Verify

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo deny check
```

- Every verdict path needs a false-pass guard test: a state that must never
  be reported as `silent` or `matches_declared`.
- Tests must not reach the network. CI runs emconr under emconr.
- Tests that need seccomp or namespaces must skip with a clear message when
  the kernel lacks them, never pass silently.

## Repository gates

- **Evidence:** every factual claim in documents cites `docs/references.md`.
- **Privacy:** no telemetry, no network calls from the binary, receipts hold
  metadata only, command lines redacted by default.
- **Scope:** defensive use on the user's own machine and CI. No feature
  observes processes emconr did not start.
- **Documentation:** keep `README.md` short, update `ROADMAP.md` Current state
  and the README status in the same change, synthetic examples only, no hype.
