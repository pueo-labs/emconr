---
name: emconr-network-boundary
description: >-
  Portable, evidence-first workflow for inspecting emconr egress receipts,
  manifests, and host readiness without overclaiming protection or executing
  unapproved binaries.
---

# emconr Network-Boundary Assessment Skill

Use `emconr` to answer one bounded question per run: did a specific program try
to reach anything it did not declare in `EGRESS.toml` during that run?

`emconr` is not a firewall or a monitoring agent. It runs one command and exits.
A receipt (`emconr.receipt/v1`) describes one run only. It never decrypts TLS,
never forwards or proxies traffic, and never observes processes it did not
start.

## 1. Identify Binary and Check Host Readiness

Before interpreting or running anything, discover the exact binary version and
host kernel readiness:

```sh
emconr --version
emconr doctor
```

Use `emconr doctor --json` (or the read-only MCP tool `doctor`) when structured
output is needed.

### Unsupported OS or Kernel Stop Rule

`emconr` live observation requires Linux (`x86_64` or `aarch64`, kernel 5.6 or
newer) with working seccomp user-notification, `pidfd_getfd`, `io_uring_setup`
blocking, and a passing canary self-test (`ready for seccomp mode: yes`, exit
code `0`).

If the host OS is unsupported or `emconr doctor` reports
`ready for seccomp mode: no` (exit code `2`):

- Report the exact unsupported OS, kernel, or capability condition honestly and
  STOP any live observation workflow.
- Never fake a pass or claim a program is silent without healthy coverage.
- Never escalate privileges (`sudo`, root, capabilities, setuid) or modify host
  kernel, Yama, or AppArmor settings to work around an unsupported host.
- Offline inspection of already-saved local receipt JSON files (`verify`,
  `diff`, `explain`, `lint`) may still proceed on local files, while explicitly
  stating that no new subject run occurred on this host.

## 2. Separate Read-Only Inspection from Launching a Subject

Keep reading and comparing saved artifacts strictly separate from executing any
subject process.

### Read-Only Commands (Safe Offline, No Subject Execution)

- `emconr verify <receipt-or-dir> [--manifest EGRESS.toml] [--binary <path>] [--json]`
  Checks internal schema consistency, monotonic event numbering, coverage and
  workflow acceptance consistency, optional manifest digest, verdict/workflow
  parity, scenario completeness (for receipt directories), and optional binary
  SHA-256 (for single receipts).
- `emconr diff <old> <new> [--json | --markdown]`
  Compares canonical non-local destinations between two local receipts (or two
  receipt directories) and reports added and vanished destinations.
- `emconr explain <receipt> [event]`
  Prints a plain-language reading of a receipt or a single numbered event
  (including limits and attribution metadata).
- `emconr lint [EGRESS.toml] [--strict] [--json] [--receipt-dir <dir>]`
  Runs static policy hygiene checks on `EGRESS.toml` without executing any
  scenario (including informational flags when a manifest covers only test
  runners or omits `[scenario.workflow]` acceptance witnesses).
- `emconr mcp`
  Starts the existing read-only-by-default stdio MCP server (`doctor`,
  `explain_receipt`, `inspect_manifest`, `diff_receipts`, `lint_manifest`,
  `verify_receipt` for both single receipts and receipt directories).

### Launching a Subject Process (Explicit User Permission Required)

Commands that execute a subject (`emconr run`, `emconr check`, `emconr record`,
`emconr demo`, or `emconr mcp --allow-run`) cross an execution boundary:

- Require explicit user permission before running any subject process or any
  public or private egress test.
- Never run unknown or unreviewed executables.
- Never pass `--allow-run` to `emconr mcp` unless the user explicitly asks for
  it.
- Never request broader scope, never mutate `EGRESS.toml` unasked, and never
  replace `why = "TODO"` without explicit human review.

## 3. Default Offline Sample (No Network, No Subject Execution)

To verify a clean CLI installation and practice receipt comparison offline,
start from the bundled synthetic fixture `schemas/examples/valid-receipt.json`.
Copy it to a temporary file `changed.json` and replace both occurrences of
`telemetry.example.com` with `diagnosis.example.com`:

```sh
emconr verify schemas/examples/valid-receipt.json
emconr verify changed.json
emconr diff schemas/examples/valid-receipt.json changed.json
emconr explain changed.json 1
```

Expected offline findings:

- Both receipts verify as internally consistent (`VALID`).
- `emconr diff` exits `1` and reports 1 added destination
  (`dns:diagnosis.example.com`) and 1 vanished destination
  (`dns:telemetry.example.com`).
- `emconr explain changed.json 1` identifies Event `#1` as a denied DNS attempt
  (`DnsQuery`, `Denied`, undeclared egress attempt).
- Leave `EGRESS.toml` untouched; comparing receipts never authorizes a policy
  edit.

## 4. Evidence Rules and Strict Limits

Apply these rules to every report:

1. **Never infer a policy grant from a receipt.** Observing a destination (or
   seeing a previous `declared` match) does not authorize adding or widening
   rules in `EGRESS.toml`. Policy changes require explicit human review and a
   written `why`.
2. **Distinguish elapsed duration from configured timeout.** Always check
   `run.duration_ms` for how long the subject actually ran (for example `15` ms
   in the synthetic fixture), especially on older receipts where `limits` text
   may state only the configured timeout (for example `60s`).
3. **Separate denied attempts from delivery and workflow outcome.** A denied
   DNS query shows an attempt occurred; it does not prove network delivery or
   that the subject's workflow succeeded. Read `workflow.status` independently
   from `verdict`.
4. **Never overclaim protection.** Never claim a program can never phone home,
   never claim host-wide enforcement, and never claim protection beyond the
   measured kernel, active `run.mode` (`seccomp`, `sink`, `both`), elapsed
   duration, `process_coverage`, and `limits`. Any `inconclusive` verdict (exit
   code `2`) means incomplete harness coverage and is never a clean pass. Report
   Windows and macOS coverage as separate native qualification rather than
   extrapolating Linux receipts.
5. **Preserve privacy and redaction.** Receipts store metadata only (no payload
   bytes and no environment values) and keep `subject.argv = "redacted"` by
   default. Do not pass `--keep-argv` unless explicitly requested and reviewed.

## 5. Optional Agent Plugin Manifest

The repository includes an optional Agent Plugins 1.1.0 manifest under
`agent-plugin/` (`agent-plugin/plugin.json` and `agent-plugin/mcp.json`) that
points only to the existing read-only `emconr mcp` stdio server without
`--allow-run`. The CLI alone is sufficient for offline inspection and receipt
comparison; the plugin manifest is optional wiring, not a separate server.
