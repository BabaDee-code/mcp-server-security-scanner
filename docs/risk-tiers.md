# Risk tier model

Every server gets one of four tiers from **what its tools can do**, not from who wrote it.
The tier decides which controls must be in place before the server is connected.
Controls add up: a Tier 3 server needs its own controls and everything Tier 1 and 2 need.

Run `mcp-scan tiers` to print this model from the code.

## How a tier is assigned

1. Each tool is profiled from its name, description, parameters and annotations into capabilities:
   `code-execution`, `filesystem-write`, `filesystem-read`, `network-egress`, `external-side-effects`,
   `credential-access` and `data-store-access`. `openWorldHint: true` counts as network egress.
2. The server's tier is the highest that any of these rules gives:

| Tier | Assigned when the server… |
|---|---|
| **4 (Critical)** | can execute commands or code; can read credentials **and** reach the network; runs in a container with `--privileged`, host namespaces or the container runtime socket (MCP105); or can write anywhere in the home directory or disk (MCP106 with filesystem write) |
| **3 (High)** | writes or deletes files; acts on external systems (creates issues, sends mail, merges PRs); handles credentials; is launched through a shell or remote script (MCP104); has a whole-disk or home-directory scope (MCP106); or auto-approves tools that have side effects (MCP107) |
| **2 (Moderate)** | reads local files; queries data stores; reaches the network; is a remote (HTTP) server, so tool inputs leave the machine; or has not been enumerated yet |
| **1 (Low)** | none of the above: local, read-only, no sensitive data, no network |

3. A server whose tools were not listed (only its config was scanned) is **provisional**. Its capabilities
   are guessed from well-known package names, and it is treated as at least Tier 2 until you scan a manifest
   or use `--probe`.

## Decisions

The tier and the findings together give one decision per server:

| Decision | When | Meaning |
|---|---|---|
| `block` | any critical finding (tool poisoning, hidden Unicode, secret exfiltration in metadata) | Don't connect it. |
| `security-review` | any high finding, or Tier 4 | Fix the findings or record a risk exception; Tier 4 always gets an architecture review. |
| `approve-with-controls` | Tier 3, a provisional tier, or medium findings | Connect once the tier's controls are in place. |
| `approve` | Tier 1–2 with only low findings | Connect with the baseline controls. |

"Not in the registry" (MCP301) is reported but does not change the decision, since every new server starts there.

## Required controls

| Tier | Adds these controls |
|---|---|
| 1 | Recorded in the approved registry with an owner. Launch source pinned to an exact version or digest. Tool definitions pinned and re-reviewed when they change. |
| 2 | Credentials scoped read-only to the minimum resources. A data boundary: allowed paths, databases or domains. Every tool call written to an audit log. |
| 3 | Human approval before write or destructive tools run. A least-privilege service identity with short-lived tokens. A runtime policy proxy with a tool allowlist and argument rules. |
| 4 | An isolated sandbox with no host credentials and egress denied by default. A security architecture review with a named risk owner. Re-review on every version change. |

## How the tool enforces the controls it can

| Control | In this repo |
|---|---|
| Approved registry with an owner | `mcp-scan approve` writes `registry.toml`; `scan --registry` reports servers that aren't in it (MCP301) |
| Pinned launch source | MCP102 flags unpinned `npx`/`uvx`/`docker` launches; MCP305 flags a launch line that differs from the approved one |
| Pinned tool definitions | The registry stores a SHA-256 of each tool's name, description, schema and annotations; a change is MCP302 (rug pull) |
| Tier drift | MCP304 when a server's tier is now higher than when it was approved |
| Least-privilege tool set | `allowed_tools` in the registry (MCP303) and the proxy's allowlist |
| Data boundary | The proxy's argument rules: path prefixes with traversal normalised, deny patterns, length limits |
| Audit log | The proxy writes a JSON line per call decision and result, with argument hashes by default |
| Human approval, scoped tokens, sandboxing, review | Organisational controls; the report lists them per server so they can be checked off |
