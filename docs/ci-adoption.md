# CI adoption and signing

This guide covers putting a repository under an `emconr` gate in about five
reviewed minutes [90] [91] [92], plus signing receipts wrapped as in-toto
Statements [62] [64].

## Five-minute adoption flow

1. Prefetch dependencies before wrapping the test command, so package fetches
   are not counted as subject egress:
   - Rust: `cargo fetch --locked`
   - Go: `go mod download`
   - Python: `pip download -d .wheelhouse -r requirements.txt` (then install
     with `--no-index --find-links .wheelhouse`)
2. Record a starter manifest from the repository's existing test command:

   ```bash
   emconr record --output EGRESS.toml -- cargo test --locked --workspace --all-targets --all-features --offline
   ```

   Every distinct non-local destination is emitted as an `[[allow]]` block
   with `why = "TODO"`. Unlike learning tools that emit permissive profiles
   automatically [92], `emconr check` exits `3` until a reviewer replaces
   every `TODO` with a clear justification.
3. Review every `[[allow]]` line, replace `why = "TODO"`, and commit
   `EGRESS.toml`. To capture incremental additions without rewriting manual
   rules or comments, use `emconr record --merge EGRESS.toml --output EGRESS.toml --overwrite -- <command>`.
4. Run `emconr lint --strict EGRESS.toml` for offline policy hygiene checks and
   `emconr check --receipt-dir receipts EGRESS.toml` (optionally add `-j 4`,
   `--fail-fast`, `--sarif results.sarif`, `--junit junit.xml`, or
   `--strict-unused`) on every pull request and push.
5. Verify every generated receipt offline against `EGRESS.toml` (single file or
   whole receipt directory, checking manifest digest, policy parity, and
   scenario completeness) and optionally diff against a previous baseline:

   ```bash
   emconr verify receipts --manifest EGRESS.toml
   emconr diff --markdown baseline-receipts receipts >> "$GITHUB_STEP_SUMMARY"
   ```

## Caveats for test suites as scenarios

- A test suite exercises test paths, not necessarily the default user flow.
  Receipts note this explicitly in `limits` when running common test runners,
  and `emconr lint` emits `test-suite-only-scenarios` and
  `no-workflow-acceptance` info findings when a manifest exercises only test
  runners or omits `[scenario.workflow]` predicates.
- `pytest` sets `PYTEST_CURRENT_TEST` itself, and some libraries disable
  telemetry when that variable is present [80]. Keep a separate scenario for
  the installed executable's ordinary user workflows (first launch, offline
  operation, denied network handling, and explicit update or cloud opt-in and
  cancellation where relevant) paired with `[scenario.workflow]` functional
  witnesses (`expect_exit`, `witness_stdout`, `witness_file`,
  `unchanged_files`).
- Outside-tree loopback services (for example local model servers) are refused
  under default `loopback = "tree"` [79] and marked `client_only` when
  explicitly declared.
- Linux receipts prove only what ran on Linux under healthy harness coverage.
  Report Windows and macOS coverage as separate native qualification rather
  than extrapolating Linux receipts.

## First-adopter rollout order

From the portfolio audit in issue `#5`, `blisspixel/noter` is recommended as
the first adopter (backing the audit half of `blisspixel/noter#153`), followed
by `blisspixel/fitr`.

## Public reusable CI workflow

Because `pueo-labs/emconr` is public and publishes static musl release archives
(`v0.1.0` onward, `SHA256SUMS.txt` plus GitHub build provenance), external
repositories can call `.github/workflows/reusable-check.yml` directly (pinned
by commit SHA or tag) [90].

**Fastest path (digest-pinned static musl binary, no Rust build on caller CI):**
pass both `release_tag` and the 64-character `release_sha256` from the release's
`SHA256SUMS.txt`. The reusable workflow refuses to run if `release_tag` is set
without `release_sha256`, verifies `sha256sum -c -`, runs `emconr doctor`, runs
`emconr check`, and runs `emconr verify .emconr-receipts --manifest EGRESS.toml`:

```yaml
name: emconr
on:
  pull_request:
  push:
    branches: [main]

jobs:
  egress-gate:
    uses: pueo-labs/emconr/.github/workflows/reusable-check.yml@v0.1.0
    with:
      manifest: EGRESS.toml
      release_tag: v0.1.0
      release_sha256: "<64-hex sha256 of emconr-v0.1.0-x86_64-unknown-linux-musl.tar.gz>"
      arch: x64
      doctor: true
      lint: true
      verify_receipts: true
      post_summary: true
```

**Source-build path (omit `release_tag` and `release_sha256`):** builds `emconr`
from `emconr_ref` with `cargo build --release --locked` before running `doctor`,
optional `lint --strict`, `check`, and `verify`:

```yaml
jobs:
  egress-gate:
    uses: pueo-labs/emconr/.github/workflows/reusable-check.yml@main
    with:
      manifest: EGRESS.toml
      emconr_ref: main
      post_summary: true
      arch: x64
      doctor: true
      verify_receipts: true
      lint: false
      jobs: "1"
      fail_fast: false
      intoto: false
      sarif_output: results.sarif
      junit_output: ""
      strict_unused: false
```

For repositories that need a custom prefetch step (for example `cargo fetch --locked`,
`go mod download`, or `pip download`) before running `emconr check` in the same job,
download and verify the static musl release archive directly using the exact published
archive layout (`emconr-${TAG}-${TARGET}.tar.gz`) [90] [91]:

```yaml
      - name: Download pinned emconr binary
        env:
          TAG: v0.1.0
          TARGET: x86_64-unknown-linux-musl
          SHA256: "<64-hex sha256 from SHA256SUMS.txt>"
        run: |
          set -euo pipefail
          PKG="emconr-${TAG}-${TARGET}"
          curl --proto '=https' --tlsv1.2 -fsSL -o "${PKG}.tar.gz" \
            "https://github.com/pueo-labs/emconr/releases/download/${TAG}/${PKG}.tar.gz"
          printf '%s  %s\n' "${SHA256}" "${PKG}.tar.gz" | sha256sum -c -
          tar -xzf "${PKG}.tar.gz" "${PKG}/emconr"
          "./${PKG}/emconr" doctor
          "./${PKG}/emconr" lint --strict EGRESS.toml
          "./${PKG}/emconr" check --receipt-dir .emconr-receipts EGRESS.toml
          "./${PKG}/emconr" verify .emconr-receipts --manifest EGRESS.toml
```

## Starter manifests by ecosystem

Every starter manifest begins with `emconr record` (which inserts `why = "TODO"`
for each observed non-local destination) and passes `emconr lint --strict` and
`emconr check` only after a human reviews each line:

- **Rust (offline test suite):** prefetch with `cargo fetch --locked`, then run
  `["cargo", "test", "--locked", "--workspace", "--all-targets", "--offline"]`
  under `expect = "silent"` (or `"declared"` if a positive-control test
  deliberately probes an external address).
- **Go (offline test suite):** prefetch with `go mod download`, set
  `env = { GOPROXY = "off" }`, and run `["go", "test", "-count=1", "./..."]`.
- **Python (offline test suite):** prefetch wheels with
  `pip download -d .wheelhouse -r requirements.txt` and install with
  `--no-index --find-links .wheelhouse`, then run `["python3", "-m", "unittest"]`
  plus a separate scenario for the CLI entry point (outside `pytest`).

## Signing in-toto Statements in CI (Milestone 10)

`emconr` does not sign or upload receipts (Decision 13). Wrap a receipt as an
in-toto Statement v1 [62] with `--intoto`, then sign it using your CI
attestation step [64]:

```yaml
      - name: Run emconr with in-toto wrapper
        run: |
          ./emconr run --manifest EGRESS.toml --intoto \
            --receipt emconr-statement.json -- ./target/release/myapp --help
      - name: Attest receipt statement
        uses: actions/attest-build-provenance@v4
        with:
          subject-path: ./target/release/myapp
```

The emitted Statement sets `predicateType` to
`https://pueo.io/attestation/emconr-receipt/v1` (Decision 15) and can be read
back directly by `emconr explain` and `emconr diff`. Verify signed artifacts
downstream with `gh attestation verify` [64].
