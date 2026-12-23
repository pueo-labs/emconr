# Security policy

emconr is in early development (pre-release). This policy applies to the
design documents and implementation.

## Reporting

Report vulnerabilities privately through GitHub Security Advisories
("Report a vulnerability" on the repository's Security tab). If that is not
possible, email nick@pueo.io. Expect an acknowledgement within seven days.
Please allow 90 days before public disclosure, or less once a fix ships.

Include:

- The affected version or commit.
- Steps to reproduce, with a minimal subject program if possible.
- What you expected emconr to report and what it reported.

## Security-sensitive design areas

- **False passes.** Any way to get `silent` or `matches_declared` while the
  harness was not active, or while a non-local attempt went unrecorded, is a
  vulnerability.
- **Leaks.** Any way for observed traffic to leave the machine.
- **Parsers.** DNS, TLS ClientHello, and HTTP parsing of data read from an
  untrusted subject.
- **Receipts.** Any secret (argument, environment value, payload) written to
  a receipt.
- **MCP server.** Any way to start a process without `--allow-run`.

See [docs/threat-model.md](docs/threat-model.md) for the known limits, which
are documented behavior rather than vulnerabilities.
