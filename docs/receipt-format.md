# Receipt format v1

Status: implemented v1 (written by `emconr run`, `check`, and `demo`).
Bracketed numbers point to [references.md](references.md).

A receipt is a JSON file describing one emconr run. It is evidence about that
run only. It records metadata (destinations, names, sizes), never payload
bytes.

## Example

```json
{
  "schema": "emconr.receipt/v1",
  "tool": { "name": "emconr", "version": "0.1.0" },
  "run": {
    "scenario": "offline-default",
    "started_at": "2026-12-08T10:15:00-08:00",
    "duration_ms": 60000,
    "mode": ["seccomp"],
    "kernel": "6.12.0",
    "arch": "x86_64",
    "subject_exit": 0,
    "timed_out": false
  },
  "subject": {
    "name": "myapp",
    "path": "./target/release/myapp",
    "sha256": "3f9c...",
    "argv": "redacted"
  },
  "manifest": { "path": "EGRESS.toml", "sha256": "a1b2..." },
  "environment": { "names_set": ["DO_NOT_TRACK"] },
  "coverage": {
    "seccomp": "active",
    "io_uring": "blocked",
    "sink": "not_requested",
    "canary": "observed"
  },
  "events": [
    {
      "seq": 1,
      "t_ms": 412,
      "pid": 4242,
      "comm": "myapp",
      "syscall": "sendto",
      "family": "inet",
      "proto": "udp",
      "dst": { "ip": "198.18.0.53", "port": 53 },
      "dns_name": "telemetry.example.com",
      "action": "faked",
      "declared": null
    }
  ],
  "summary": {
    "attempts": 1,
    "undeclared": ["telemetry.example.com"],
    "declared_used": []
  },
  "verdict": "undeclared_egress",
  "limits": [
    "only paths exercised in this run are covered (elapsed 60000 ms, configured timeout 60s)",
    "seccomp mode: names seen as DNS questions, connections to literal addresses only"
  ]
}
```

## Fields

- `schema`: always `emconr.receipt/v1` for this version. Any field change
  that alters meaning needs a new version.
- `run.mode`: the modes that were active, not the ones requested.
- `run.started_at`: RFC 3339 with offset.
- `subject.sha256`: digest of the executable that was started. For scripts,
  the interpreter is also listed in `subject.interpreter`.
- `subject.argv`: `"redacted"` unless `--keep-argv`, because command lines
  can contain secrets.
- `environment.names_set`: names of variables set by the scenario, never
  values.
- `environment.names_removed`: names of CI marker variables removed before
  exec (unless `--keep-ci-env` or overridden by scenario `env`), never values.
- `coverage`: what the harness can show about itself (`seccomp`, `io_uring`,
  `sink`, `canary`, `supervisor`). Any value other than `active`, `blocked`,
  `observed`, or `not_requested` (or `healthy` for `supervisor`) makes the
  verdict `inconclusive`.
- `process_coverage`: `full_tree` or `client_only` (set when a run declares
  access to a loopback service started outside the subject tree).
- `events[].kind`: `egress`, `dns_query`, `delegated_resolver`,
  `delegated_loopback`, `non_loopback_listen`, `local_unix`, or
  `local_loopback`.
- `events[].action`: `denied`, `faked`, `sunk`, or `allowed_local`.
- `events[].declared`: the `allow[].id` that matched, or `null`.
- `events[]` may also carry `qtype`, `sni`, `http_host`, `unix_path`,
  `bytes`, `tree_owned`, `ppid`, and `caller_module` (basename only from
  `/proc/<tgid>/maps` [96], never full host paths).
- `fake_ip_map`: name-to-fake-IPv4 (`198.18.0.0/15`) mappings allocated during
  `sink` and `both` runs (omitted when empty).
- `verdict`: `silent` (no non-local egress attempts in this run; allowed local
  IPC such as tree-owned loopback and non-delegating local Unix sockets does
  not break `silent`, and no host-wide claim is made), `matches_declared`,
  `undeclared_egress`, or `inconclusive`.
- `workflow`: independent workflow acceptance result (`status`: `passed`,
  `failed`, or `not_asserted`; `path_exercised`: `intended`, `fallback`,
  `absent`, or `not_asserted`; optional `witness`, `unchanged_verified`,
  `server_coverage_required`, optional `server_coverage_met`, and optional
  `reason`). Raw stdout bytes and witness file contents are never recorded.
  Workflow failure never alters `verdict`, and `inconclusive` coverage always
  exits 2 even if `workflow.status` is `passed`.
- `limits`: plain-language statements of what the run did not cover,
  including the built-in resolver and container delegation Unix sockets
  refused by default.

Offline receipt integrity, schema consistency, manifest digest/verdict parity,
and subject binary SHA-256 can be checked without running a command using
`emconr verify <receipt>` (or the read-only `verify_receipt` MCP tool).

## in-toto Statement wrapping

With `--intoto`, emconr writes the receipt as the predicate of an in-toto
Statement v1 [62]:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    { "name": "myapp", "digest": { "sha256": "3f9c..." } }
  ],
  "predicateType": "https://pueo.io/attestation/emconr-receipt/v1",
  "predicate": { "schema": "emconr.receipt/v1", "...": "..." }
}
```

SLSA provenance is carried in the same Statement layer [63], so existing
tooling can store both side by side. emconr does not sign. A CI workflow can
sign the Statement with its existing attestation setup, for example GitHub
artifact attestations [64]. The predicate type URI uses the project-controlled
`pueo.io` domain rather than a repository hosting owner, and remains
provisional until version 1.0. Upstream vetting into the
`in-toto.io/attestation/` namespace [75] is planned once receipt v1
stabilizes.

## Relation to SBOMs

CycloneDX and SPDX describe what a build contains [65] [66]. An emconr
receipt describes what one run of it tried to reach. They complement each
other; emconr does not try to be an SBOM extension.
