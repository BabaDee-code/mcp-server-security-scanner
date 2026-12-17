# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository, not in a public issue. Include the version, how to reproduce it, and what you expected.
You should get a reply within a week.

## What counts

- A way to make the scanner miss a finding it is designed to catch (for example, a poisoning
  pattern that slips past MCP201/MCP203) is welcome, but it is a detection gap, not a vulnerability.
  A normal issue or pull request with a test case is fine for those.
- A vulnerability is something that harms the person running the tool: code execution from scanning
  a config or manifest (scanning never starts servers unless you pass `--probe`), a policy proxy bypass
  that lets a denied `tools/call` reach the server, or secrets written to reports or audit logs unredacted.

## Safe use

- `mcp-scan scan` only reads files. `--probe` and `mcp-scan probe` **start the configured servers**,
  which runs their code. Probe only servers you would be willing to run, ideally in a container or VM.
- Reports redact secrets in evidence, but they still describe your setup. Treat them as internal.
