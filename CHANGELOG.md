# Changelog

## 0.1.0 (2026-12-15)

First release.

- `mcp-scan scan`: config checks (MCP101–107), tool-surface checks (MCP201–211) and registry checks (MCP301–305)
  for Claude Desktop, Claude Code, VS Code, Cursor, Windsurf and Gemini CLI configs and for tool manifests.
- Risk tiers 1–4 with a decision per server and the controls each tier requires.
- `mcp-scan probe` and `scan --probe`: list tools from stdio and Streamable HTTP servers.
- `mcp-scan approve`: approved registry in TOML with pinned SHA-256 tool fingerprints.
- `mcp-scan proxy`: stdio policy proxy with tool allowlist, argument rules and a JSON Lines audit log.
- Text, JSON, Markdown and SARIF 2.1.0 output; composite GitHub Action.
