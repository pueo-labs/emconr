# References

Every factual claim in this repository cites an entry below as `[n]`. Star
counts, versions, and page contents were checked on 2026-12-08 (Pacific
time). Counts change; treat them as a snapshot.

## Linux kernel and system interfaces

1. seccomp(2), Linux man-pages. https://man7.org/linux/man-pages/man2/seccomp.2.html
2. seccomp_unotify(2), Linux man-pages. https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html
3. pidfd_getfd(2), Linux man-pages. https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html
4. process_vm_readv(2), Linux man-pages. https://man7.org/linux/man-pages/man2/process_vm_readv.2.html
5. io_uring_setup(2), Linux man-pages. https://man7.org/linux/man-pages/man2/io_uring_setup.2.html
6. user_namespaces(7), Linux man-pages. https://man7.org/linux/man-pages/man7/user_namespaces.7.html
7. proc_pid_status(5), Linux man-pages. https://man7.org/linux/man-pages/man5/proc_pid_status.5.html
8. Seccomp BPF, Linux kernel documentation. https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html
9. No New Privileges Flag, Linux kernel documentation. https://docs.kernel.org/userspace-api/no_new_privs.html
10. Documentation for /proc/sys/kernel/ (`io_uring_disabled`), Linux kernel documentation. https://docs.kernel.org/admin-guide/sysctl/kernel.html
11. ARMO, "io_uring Is Back, This Time as a Rootkit". https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/
12. Ubuntu 24.04 LTS release notes, "Unprivileged user namespace restrictions". https://documentation.ubuntu.com/release-notes/24.04/
13. AppArmor wiki, "unprivileged_userns_restriction". https://gitlab.com/apparmor/apparmor/-/wikis/unprivileged_userns_restriction
14. systemd-resolved.service(8), Linux man-pages. https://man7.org/linux/man-pages/man8/systemd-resolved.service.8.html

## Rust building blocks

15. smoltcp repository. https://github.com/smoltcp-rs/smoltcp
16. smoltcp 0.14.0 `Interface` documentation (`set_any_ip`). https://docs.rs/smoltcp/0.14.0/smoltcp/iface/struct.Interface.html
17. seccompiler v0.5.0 `src/backend/mod.rs` (latest release, 2025-03-07; no `UserNotif` action). https://github.com/rust-vmm/seccompiler/blob/v0.5.0/src/backend/mod.rs
18. seccompiler repository (main branch adds `SeccompAction::UserNotif`). https://github.com/rust-vmm/seccompiler
19. Rust platform support (musl targets). https://doc.rust-lang.org/rustc/platform-support.html

## Prior art

20. httptap (4,184 stars). README section on the AppArmor user namespace restriction. https://github.com/monasticacademy/httptap
21. Hacker News, "Httptap: View HTTP/HTTPS requests made by any Linux program", 664 points, 2025-02-03. https://news.ycombinator.com/item?id=42919909
22. Subtrace (3,100 stars); its Linux runner uses seccomp user notification (`cmd/run/run.go`). https://github.com/subtrace/subtrace and https://github.com/subtrace/subtrace/blob/master/cmd/run/run.go
23. Hacker News, "Show HN: Subtrace, Wireshark for Docker Containers", 369 points, 2025-02-18. https://news.ycombinator.com/item?id=43096477
24. Fence (1,034 stars). https://github.com/fencesandbox/fence
25. go-witness (54 stars); the network trace attestor in `attestation/networktrace` observes cgroups, runs a TCP proxy, and reports itself as experimental. https://github.com/in-toto/go-witness/tree/main/attestation/networktrace
26. landrun (2,363 stars). https://github.com/Zouuup/landrun
27. Hacker News, "Landrun: Sandbox any Linux process using Landlock, no root or containers", 518 points, 2025-03-22. https://news.ycombinator.com/item?id=43445662
28. sandbox-runtime (7,444 stars). https://github.com/anthropics/sandbox-runtime
29. nono (5,265 stars). https://github.com/nolabs-ai/nono
30. OpenSnitch (14,394 stars). https://github.com/evilsocket/opensnitch
31. LuLu (13,818 stars). https://github.com/objective-see/LuLu
32. harden-runner (1,314 stars). https://github.com/step-security/harden-runner
33. Egret (1 star; site: https://egret.nx1xlab.dev/). https://github.com/NX1X/Egret
34. coldstep (1 star). https://github.com/coldstep-io/coldstep
35. FakeNet-NG (2,232 stars). https://github.com/mandiant/flare-fakenet-ng
36. Tracee (4,701 stars). https://github.com/aquasecurity/tracee
37. Tetragon (5,269 stars). https://github.com/cilium/tetragon
38. ptcpdump (1,308 stars). https://github.com/mozillazg/ptcpdump
39. picosnitch (1,033 stars). https://github.com/elesiuta/picosnitch
40. pytest-socket (350 stars). https://github.com/miketheman/pytest-socket
41. Firejail (7,770 stars). https://github.com/netblue30/firejail
42. bubblewrap (9,779 stars). https://github.com/containers/bubblewrap
43. pipelock (1,046 stars). https://github.com/pipelab-org/pipelock
44. syd(7) manual (seccomp sandbox written in Rust; only non-Rust dependency is libseccomp; warn action used by pandora for learning mode). https://man.exherbo.org/syd.7.html
45. syd source. https://git.sr.ht/~alip/syd
46. Exodus Privacy, "Understand" (static tracker detection, not proof of activity). https://reports.exodus-privacy.eu.org/en/info/understand/

## Demand evidence

47. project-mri `docs/TRUST.md` (socket tripwire test with a positive control). https://github.com/veter391/project-mri/blob/main/docs/TRUST.md
48. Nox-HQ/nox commit e1999ff, "zero-telemetry offline guarantee (--offline) + enforced no-egress test", 2026-06-05. https://github.com/Nox-HQ/nox/commit/e1999ff75e4b4098d1cb8b4e865716cce81292d9
49. CueCrux/Crux `scripts/assert-no-phone-home.sh` (strace and netns modes). https://github.com/CueCrux/Crux/blob/main/scripts/assert-no-phone-home.sh
50. ashlesh-t/cognirepo issue 354 (runtime telemetry found with strace). https://github.com/ashlesh-t/cognirepo/issues/354
51. eugr/spark-vllm-docker issue 471 (periodic usage stats requests). https://github.com/eugr/spark-vllm-docker/issues/471
52. PaddlePaddle/PaddleOCR issue 18486 (offline and air-gapped use). https://github.com/PaddlePaddle/PaddleOCR/issues/18486

## Documented telemetry and opt-out switches

53. vLLM, "Usage Stats Collection" (`VLLM_NO_USAGE_STATS`, `DO_NOT_TRACK`, `~/.config/vllm/do_not_track`). https://docs.vllm.ai/en/latest/usage/usage_stats.html
54. Hugging Face Hub, environment variables (`HF_HUB_OFFLINE`, `HF_HUB_DISABLE_TELEMETRY`). https://huggingface.co/docs/huggingface_hub/package_reference/environment_variables
55. Ollama FAQ (`OLLAMA_NO_CLOUD`, `disable_ollama_cloud`). https://github.com/ollama/ollama/blob/main/docs/faq.mdx
56. Ollama `envconfig/config.go` ("Disable Ollama cloud features (remote inference and web search)"). https://github.com/ollama/ollama/blob/main/envconfig/config.go
57. Next.js telemetry (`NEXT_TELEMETRY_DISABLED`). https://nextjs.org/telemetry
58. .NET SDK telemetry (`DOTNET_CLI_TELEMETRY_OPTOUT`). https://learn.microsoft.com/en-us/dotnet/core/tools/telemetry
59. Homebrew analytics (`HOMEBREW_NO_ANALYTICS`). https://docs.brew.sh/Analytics
60. Go telemetry (`go telemetry off`, local-only default). https://go.dev/doc/telemetry
61. Console Do Not Track (`DO_NOT_TRACK=1` convention). https://consoledonottrack.com/

## Attestation and inventory formats

62. in-toto Attestation Framework, Statement v1. https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md
63. SLSA v1.0 provenance. https://slsa.dev/spec/v1.0/provenance
64. GitHub Docs, artifact attestations. https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds
65. CycloneDX specification overview. https://cyclonedx.org/specification/overview/
66. SPDX specifications. https://spdx.dev/use/specifications/

## Environment and related projects

67. Model Context Protocol, transports (stdio). https://modelcontextprotocol.io/specification/2025-06-18/basic/transports
68. GitHub Actions runner image, Ubuntu 24.04. https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md
69. privr `docs/PRODUCT.md` (states privr is not a traffic interceptor or proof that an application never sends data). https://github.com/blisspixel/privr/blob/main/docs/PRODUCT.md

## Name check (2026-12-08)

70. crates.io `emconr`: not found. https://crates.io/api/v1/crates/emconr
71. npm `emconr`: not found. https://registry.npmjs.org/emconr
72. PyPI `emconr`: not found. https://pypi.org/pypi/emconr/json
73. AUR `emconr`: no results. https://aur.archlinux.org/rpc/v5/info?arg[]=emconr

## Additional system references

74. ptrace(2), Linux man-pages (Yama `ptrace_scope` modes). https://man7.org/linux/man-pages/man2/ptrace.2.html
75. in-toto Attestation Framework, new predicate guidelines (checked 2026-12-22). https://github.com/in-toto/attestation/blob/main/docs/new_predicate_guidelines.md
76. nss-resolve(8), Linux man-pages (checked 2026-12-22). https://man7.org/linux/man-pages/man8/nss-resolve.8.html
77. resolv.conf(5), Linux man-pages. https://man7.org/linux/man-pages/man5/resolv.conf.5.html
78. Canarytokens DNS token guide (checked 2026-12-22). https://docs.canarytokens.org/guide/dns-token.html
79. Debian Policy Manual section 4.9, Main building script (checked 2026-12-22). https://www.debian.org/doc/debian-policy/ch-source.html
80. NVIDIA NeMo Guardrails v0.22.0 telemetry documentation (checked 2026-12-22). https://docs.nvidia.com/nemo/guardrails/v0.22.0/resources/telemetry
81. Subtrace engine panic safe mode (`cmd/run/engine/engine.go`, checked 2026-12-22). https://github.com/subtrace/subtrace/blob/e3e3546b367ecc23d5fe5642491526ee969a6ff2/cmd/run/engine/engine.go#L227-L266
82. sandlock network module split (`crates/sandlock-core/src/network/mod.rs`, checked 2026-12-22). https://github.com/multikernel/sandlock/blob/ffe7ff2c56e61b12b1194988c53fc97e6a8566d7/crates/sandlock-core/src/network/mod.rs#L1-L21
83. c-ares source address check (`src/lib/ares_conn.c#L269`, checked 2026-12-22). https://github.com/c-ares/c-ares/blob/651e32331f388253b4e4525431bee9f3d4e40ddf/src/lib/ares_conn.c#L269
84. RFC 2544, Benchmarking Methodology for Network Interconnect Devices (`198.18.0.0/15`). https://www.rfc-editor.org/rfc/rfc2544.html
85. RFC 9849, TLS Encrypted Client Hello (ECH, 2026-03). https://www.rfc-editor.org/rfc/rfc9849.html
86. bypass4netns paper (`arXiv:2402.00365`, 2024). https://arxiv.org/abs/2402.00365
87. sandlock on-behalf connect (`crates/sandlock-core/src/network/connect.rs#L22-L33`, checked 2026-12-22). https://github.com/multikernel/sandlock/blob/ffe7ff2c56e61b12b1194988c53fc97e6a8566d7/crates/sandlock-core/src/network/connect.rs#L22-L33
88. Subtrace socket stack notes (`cmd/run/socket/socket.go#L296-L360`, checked 2026-12-22). https://github.com/subtrace/subtrace/blob/e3e3546b367ecc23d5fe5642491526ee969a6ff2/cmd/run/socket/socket.go#L296-L360
89. Harden-Runner DNS proxy sinkhole (`dnsproxy.go#L187-L262`, checked 2026-12-22). https://github.com/step-security/agent/blob/7c29a9409b6586319880e44f5a3c81427fb55228/dnsproxy.go#L187-L262
90. GitHub Docs, sharing workflows from private repositories and reusing pinned workflows (checked 2026-12-22). https://docs.github.com/en/actions/how-tos/reuse-automations/share-across-private-repositories
91. Bullfrog action (`download_agent.sh`, `post.ts` step summary, checked 2026-12-22). https://github.com/bullfrogsec/bullfrog/blob/48c64bce915a545f0911bc9f67aa696f684ac1ea/action/src/post.ts#L53-L117
92. sandlock `learn` mode documentation (checked 2026-12-22). https://github.com/multikernel/sandlock/blob/ffe7ff2c56e61b12b1194988c53fc97e6a8566d7/docs/learn.md
93. RFC 1035, Domain Names - Implementation and Specification, Section 4.2.2 (TCP usage). https://www.rfc-editor.org/rfc/rfc1035.html#section-4.2.2
94. OASIS Static Analysis Results Interchange Format (SARIF) Version 2.1.0. https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
95. close_range(2), Linux man-pages (`CLOSE_RANGE_CLOEXEC`). https://man7.org/linux/man-pages/man2/close_range.2.html
96. proc_pid_maps(5), Linux man-pages (`/proc/[pid]/maps`). https://man7.org/linux/man-pages/man5/proc_pid_maps.5.html
97. RFC 9113, HTTP/2 (Section 3.4, HTTP/2 Connection Preface). https://www.rfc-editor.org/rfc/rfc9113.html
98. RFC 7541, HPACK: Header Compression for HTTP/2 (Appendix B, Huffman Code). https://www.rfc-editor.org/rfc/rfc7541.html
99. Linux Landlock LSM documentation (`landlock_create_ruleset(2)`, ABI version query). https://docs.kernel.org/userspace-api/landlock.html
100. systemd `org.freedesktop.resolve1(5)` D-Bus interface (`io.systemd.Resolve` / system bus). https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html
