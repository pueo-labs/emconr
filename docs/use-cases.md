# Use cases

Status: planned. These describe intended use. Bracketed numbers point to
[references.md](references.md). Naming a project here is not a claim that it
misbehaves; the point is that each one documents a network feature or an
off switch that someone may want to check on their own machine.

## 1. A CI gate for a "no telemetry" promise

Projects already write their own checks: socket tripwires with positive
controls [47] [48] and strace-based release gates [49]. One issue found
dependency telemetry only by running strace [50]. With emconr, a project adds
an `EGRESS.toml` with `expect = "silent"` scenarios and one CI step:

```text
emconr check    # planned; exit 1 on undeclared egress, 2 on inconclusive
```

The receipt becomes a build artifact. The check runs at the syscall level, so
native libraries and child processes are included.

## 2. Checking that an opt-out switch holds

Many tools document telemetry or cloud features with a switch:

| Tool | Documented switch |
| --- | --- |
| vLLM | `VLLM_NO_USAGE_STATS`, `DO_NOT_TRACK`, or `~/.config/vllm/do_not_track` [53] |
| Hugging Face Hub libraries | `HF_HUB_OFFLINE`, `HF_HUB_DISABLE_TELEMETRY` [54] |
| Ollama | `OLLAMA_NO_CLOUD` or `disable_ollama_cloud` [55] [56] |
| Next.js | `NEXT_TELEMETRY_DISABLED` [57] |
| .NET SDK | `DOTNET_CLI_TELEMETRY_OPTOUT` [58] |
| Homebrew | `HOMEBREW_NO_ANALYTICS` [59] |
| Go toolchain | `go telemetry off` [60] |
| Many CLIs | `DO_NOT_TRACK=1` convention [61] |

A scenario with the switch set and `expect = "silent"` checks that the
exercised path stays quiet. A second scenario without the switch documents
what changes. For long-running servers, soak mode covers periodic reporting
such as the cadence reported in [51].

## 3. Local AI stacks

Inference servers and model tools sit close to private data. Typical
questions: does the server stay quiet once the model is cached
(`HF_HUB_OFFLINE` [54])? Does a local runner make cloud calls when cloud
features are off [55]? Does a usage beacon still fire after opting out [51]
[53]? emconr answers these for one run with a receipt that can be compared
release to release.

## 4. MCP servers and agent tools

Local MCP servers usually run as child processes over stdio [67]. A server
that should only touch local files can be started under emconr with an
`EGRESS.toml` that allows nothing, or only the one API it exists to call.
Agent CLIs that launch tools can be checked the same way, since filters
follow child processes [1].

## 5. Before moving a tool to an air-gapped host

Air-gapped users ask which network calls a tool makes [52]. A sink mode run
shows every name and port the tool tries at startup and during a typical
task, so the offline host can be prepared (caches, mirrors, config) instead
of discovered by failure.

## 6. Release evidence

A release workflow runs `emconr check`, wraps the receipt in an in-toto
Statement [62], and signs it with the CI's attestation setup [64]. Users can
see which scenarios ran against which binary digest. This is evidence of a
test, not a certification.

## Who it is not for

- Inspecting the content of real traffic: use httptap [20] or an intercepting
  proxy.
- Sandboxing untrusted code: use a sandbox [24] [26] [42] or a virtual
  machine.
- Monitoring a whole CI runner: use runner-level tools [32] [33] [34].
