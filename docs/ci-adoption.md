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
5. Optionally compare against the previous baseline receipt or receipt
   directory and verify offline receipts before signing:

   ```bash
   emconr verify receipts/recorded.json --manifest EGRESS.toml
   emconr diff --markdown baseline-receipts receipts >> "$GITHUB_STEP_SUMMARY"
   ```

## Caveats for test suites as scenarios

- A test suite exercises test paths, not necessarily the default user flow.
  Receipts note this explicitly in `limits` when running common test runners.
- `pytest` sets `PYTEST_CURRENT_TEST` itself, and some libraries disable
  telemetry when that variable is present [80]. Keep a separate scenario for
  the default user command when a repository ships a CLI or service.
- Outside-tree loopback services (for example local model servers) are refused
  under default `loopback = "tree"` [79] and marked `client_only` when
  explicitly declared.

## First-adopter rollout order

From the portfolio audit in issue `#5`, `blisspixel/noter` is recommended as
the first adopter (backing the audit half of `blisspixel/noter#153`), followed
by `blisspixel/fitr`.

## Public reusable CI workflow

Because `pueo-labs/emconr` is public, external repositories can call
`.github/workflows/reusable-check.yml` directly (pinned by commit SHA or tag)
[90]. Call it on `ubuntu-24.04` (`arch: x64`) or `ubuntu-24.04-arm`
(`arch: arm64`):

```yaml
name: emconr
on:
  pull_request:
  push:
    branches: [main]

jobs:
  egress-gate:
    uses: pueo-labs/emconr/.github/workflows/reusable-check.yml@main
    with:
      manifest: EGRESS.toml
      emconr_ref: main
      post_summary: true
      arch: x64
      lint: false
      jobs: "1"
      fail_fast: false
      intoto: false
      sarif_output: results.sarif
      junit_output: ""
      strict_unused: false
```

The reusable workflow builds `emconr`, optionally runs `emconr lint --strict`
(`lint: true`), runs `emconr check -j <jobs> --receipt-dir .emconr-receipts --markdown`
(forwarding `fail_fast`, `intoto`, `sarif_output`, `junit_output`, and
`strict_unused` when set), and appends the summary table to
`$GITHUB_STEP_SUMMARY` on the selected `ubuntu-24.04` (`x64`) or
`ubuntu-24.04-arm` (`arm64`) runner.

Alternatively, once release binaries are published (Milestone 11), workflows can
pin the static binary download by SHA-256 checksum instead of building from
source [90] [91]:

```yaml
      - name: Download pinned emconr binary
        run: |
          curl -fsSL -o emconr.tar.gz "https://github.com/<owner>/emconr/releases/download/<tag>/emconr-x86_64-unknown-linux-musl.tar.gz"
          echo "<sha256>  emconr.tar.gz" | sha256sum -c -
          tar -xzf emconr.tar.gz
          ./emconr check --receipt-dir receipts EGRESS.toml
```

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
