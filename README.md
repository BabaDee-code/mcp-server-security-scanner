# MCP Server Security Scanner

An offline Python CLI for security review of Model Context Protocol (MCP) client configurations and exported tool manifests. Built for AI security engineering, security architecture reviews and CI policy gates.

## What it does

- Detects plaintext remote transport, URL credentials and possible embedded secrets.
- Flags shell launchers, unpinned package launchers and risky isolation arguments.
- Reviews tool descriptions for suspicious instructions and inconsistent read-only hints.
- Highlights potentially destructive or external-facing tools and incomplete schemas.
- Compares current tool metadata against a trusted baseline using SHA-256 fingerprints.
- Produces JSON findings with stable rule IDs, severity, remediation and configurable CI failure thresholds.

## Quick start

Python 3.10+; no third-party runtime dependencies. From the repository root:

```bash
python -m unittest discover -s tests -v
python -m mcp_scanner --config examples/config.json --tools examples/tools.json
python -m mcp_scanner --config examples/risky-config.json --fail-on high
```

Optional installation: `python -m pip install .` then run `mcp-security-scan` instead of `python -m mcp_scanner`.

Scan your authorized exports and compare against an approved manifest:

```bash
python -m mcp_scanner --config client.local.json --tools tools.local.json --baseline approved.local.json --output report.json --fail-on high
```

The output path must not already exist. Config formats: top-level `mcpServers` or `servers` mapping. Tool formats: raw array, `{"tools": [...]}`, or JSON-RPC `{"result":{"tools":[...]}}`. Export all tool-list pages using an authorized client before scanning.

Exit codes: 0 = no findings meeting threshold; 1 = threshold met; 2 = invalid input or operational error. Use `--fail-on none` for report-only mode.

## Rule catalog

| Rule | Severity | Review signal |
|---|---|---|
| MCP001 | High | Non-loopback HTTP |
| MCP002 | High | URL user information |
| MCP003 | Low | Remote authorization verification required |
| MCP004 | High | Possible literal secret in env/headers |
| MCP005 | High | Shell launcher |
| MCP006 | Medium | Unrecognized exact package pin |
| MCP007 | High | Risky isolation arguments |
| MCP008 | High | Possible command-line secret |
| MCP101 | High | Suspicious tool-description instructions |
| MCP102 | Medium | Read-only hint conflicts with wording |
| MCP103 | Medium | Potentially destructive tool |
| MCP104 | Low | Potential external interaction |
| MCP105 | Medium | Unexpected input schema |
| MCP106 | Medium | Added or changed tool metadata |
| MCP107 | Low | Baseline tool removed |

## Architecture

```text
Local JSON inputs -> bounded parser -> config/tool rules -> JSON report -> CI gate
                                   -> baseline fingerprints
```

Reports use ordinal identifiers rather than echoing server names, tool names, input values or descriptions. Server ordinals follow sorted server names; tool ordinals follow manifest order. Keep source exports private and correlate locally. The scanner does not run server commands, install packages, connect to endpoints, invoke tools or transmit scan data.

## Security model and limitations

This is a static, heuristic MVP, not a penetration tester or certification tool. It does not verify runtime authentication, OAuth claims, actual authorization boundaries, package integrity, network behavior, source code, or prompt-injection resistance. Tool annotations are untrusted hints. Findings need analyst validation; false positives and false negatives are possible. Package pin detection is intentionally limited to common launcher syntax. A clean result is not proof of security. Keep baseline manifests in an independently controlled, reviewed location. Never commit production credentials or exports containing confidential data.

The GitHub Actions workflow runs tests and validates both passing and failing scanner gates. Review and pin workflow actions to verified commit SHAs before enterprise deployment.

## References

- [MCP documentation](https://modelcontextprotocol.io/)
- [MCP tool annotations and their limits](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/)
- [MCP Python SDK authorization guidance](https://py.sdk.modelcontextprotocol.io/run/authorization/)

## Next steps

Authorized read-only metadata collection, source-code analysis, dependency provenance verification, SARIF export, configurable rules and an enterprise policy mapping layer are potential future enhancements, not implemented features.
