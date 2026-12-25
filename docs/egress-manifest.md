# EGRESS.toml

Status: implemented format, version 1 (parsed by `emconr run` and `emconr check`).

`EGRESS.toml` lives at the repository root. It says which destinations a
program may try to reach, why, and which scenarios CI should run. It is meant
to be read in code review, so every allowance carries a reason.

## Example

```toml
version = 1

[subject]
name = "myapp"

[defaults]
loopback = "tree"      # tree | allow | deny
unix = "allow"         # allow | record | deny
duration = "60s"
mode = "seccomp"       # seccomp | sink | both

[[allow]]
id = "update-check"
host = "updates.example.org"
ports = [443]
proto = "tcp"
why = "Update check, only when --check-updates is passed"

[[allow]]
id = "model-hub"
host = "*.example-models.net"
ports = [443]
why = "Model download, only when a model is missing from the cache"

[[scenario]]
name = "offline-default"
run = ["./target/release/myapp", "sync", "--dry-run"]
expect = "silent"

[[scenario]]
name = "update-check"
run = ["./target/release/myapp", "--check-updates"]
env = { DO_NOT_TRACK = "1" }
expect = "declared"
duration = "30s"
```

## Fields

| Field | Required | Meaning |
| --- | --- | --- |
| `version` | yes | Format version. Only `1` exists. Unknown versions are a usage error. |
| `subject.name` | no | Display name for reports. |
| `defaults.loopback` | no | Treatment of loopback destinations other than port 53. Default `tree`: only listeners started by the subject tree are reachable [79]; outside-tree loopback connects are refused and recorded as `delegated_loopback` unless declared (which marks `process_coverage: "client_only"`). Also accepts `allow` or `deny`. Loopback port 53 is always treated as DNS egress ([references](references.md) [14]). |
| `defaults.strip_ci_env` | no | Strip common CI marker variables (`CI`, `GITHUB_ACTIONS`, `CONTINUOUS_INTEGRATION`, `TEAMCITY_VERSION`, `BITBUCKET_BUILD_NUMBER`, `CODEBUILD_BUILD_ID`, `DRONE`, etc.) before exec so CI-suppressed telemetry runs [80]. Default `true`; removed names are listed in `environment.names_removed` (never values). |
| `defaults.unix` | no | Treatment of Unix socket connects. Default `allow` for general local sockets; always recorded. Known delegating resolver, forwarding, and container runtime sockets (`/run/systemd/resolve/io.systemd.Resolve`, `/run/nscd/socket`, `/run/avahi-daemon/socket`, `/run/docker.sock`, `/run/podman/podman.sock`, `/run/containerd/containerd.sock`, `/run/crio/crio.sock`, including normalized `/var/run/...` aliases) are refused and recorded by default unless explicitly allowed by `allow[].unix_path` ([references](references.md) [76] [78]). |
| `defaults.duration` | no | Per-scenario run time. Default `60s`. |
| `defaults.mode` | no | `seccomp`, `sink`, or `both`. Default `seccomp`. |
| `allow[].id` | yes | Stable identifier shown in reports and receipts. |
| `allow[].host` | one of host/cidr | Exact DNS name, or `*.` plus a suffix to match one or more leading labels. |
| `allow[].cidr` | one of host/cidr | IPv4 or IPv6 prefix, for programs that use literal addresses. |
| `allow[].ports` | no | Allowed destination ports. Omitted means any port. |
| `allow[].proto` | no | `tcp`, `udp`, or omitted for both. |
| `allow[].why` | yes | One line a reviewer can check. |
| `scenario[].name` | yes | Identifier for reports. |
| `scenario[].run` | yes | Command as an argument list. No shell. |
| `scenario[].env` | no | Extra environment variables. Values are not stored in receipts, only names. |
| `scenario[].expect` | yes | `silent` (no non-local egress attempts; allowed local IPC such as tree-owned loopback and non-delegating local Unix sockets does not break `silent`, and no host-wide claim is made) or `declared` (non-local attempts allowed if they match). |
| `scenario[].duration`, `scenario[].mode` | no | Overrides of the defaults. |
| `scenario[].workflow.expect_exit` | no | List of accepted subject exit codes (supports expected nonzero exits for refusal tests). |
| `scenario[].workflow.witness_file` | no | Path to a non-empty file that must exist after the run (only a short SHA-256 prefix is recorded, never contents). |
| `scenario[].workflow.witness_stdout` | no | Substring matched in bounded (1 MiB) in-memory stdout to confirm the intended path ran (raw stdout is never stored). |
| `scenario[].workflow.fallback_stdout` | no | Substring identifying an alternate fallback path; if observed without `witness_stdout`, records `path_exercised = "fallback"` and fails workflow acceptance. |
| `scenario[].workflow.unchanged_files` | no | Files that must exist before and after the run with identical SHA-256 digests. |
| `scenario[].workflow.require_server_coverage` | no | When `true`, requires healthy coverage, `process_coverage = "full_tree"`, and at least one loopback listener started inside the subject tree. |

## Matching rules

- A DNS question is matched by name (in both `seccomp` and `sink` modes). A
  `connect` or send is matched by address, and also by name when correlated
  with emconr's fake DNS answer, TLS SNI, or HTTP `Host` in `sink`/`both` mode.
  When multiple hosts are observed on one connection (`dns_name`, `sni`,
  `http_host`), every distinct observed host must match an allowed rule.
- In `seccomp` mode, DNS lookups return `NXDOMAIN` immediately from the
  supervisor, so most programs stop at the named DNS event unless they use
  literal addresses.
- Anything not matched is undeclared. There is no implicit allow list.
- `expect = "silent"` fails on any non-local attempt, even a declared one. Allowed local IPC (tree-owned loopback and non-delegating local Unix sockets) does not break `silent`; `silent` covers only the observed process tree for the scenario duration and makes no host-wide claim.
- Network observation (`receipt.verdict`) and workflow acceptance (`receipt.workflow`) are evaluated independently. Omitting `[scenario.workflow]` keeps the scenario observation-only (`workflow.status = "not_asserted"`). A required CI pass under `emconr check` needs both clean network observation and passed workflow acceptance; `inconclusive` coverage always exits 2.

## Design notes

- TOML keeps comments, which matter for reviewers.
- Scenarios exist so CI runs the same commands every time and the receipt
  names them.
- The format avoids patterns more general than a leading `*.` so a reviewer
  can read every allowance at a glance.
