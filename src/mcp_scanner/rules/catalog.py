"""Rule catalog: one place for every rule's id, default severity and guidance."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import Finding, Severity


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str
    references: tuple[str, ...] = ()

    def finding(
        self,
        message: str,
        server: str,
        *,
        tool: str = "",
        location: str = "",
        evidence: str = "",
        severity: Severity | None = None,
        source: str = "",
    ) -> Finding:
        return Finding(
            rule_id=self.id,
            title=self.title,
            severity=self.severity if severity is None else severity,
            message=message,
            server=server,
            tool=tool,
            location=location,
            evidence=evidence,
            remediation=self.remediation,
            source=source,
        )


MCP_SPEC = "https://modelcontextprotocol.io/specification/2025-06-18/server/tools"
MCP_SECURITY = "https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices"
OWASP_LLM01 = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
OWASP_LLM06 = "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/"

_RULES = [
    # ---- launch configuration -------------------------------------------------
    Rule(
        "MCP101",
        "Hardcoded secret in server configuration",
        Severity.HIGH,
        "config",
        "A credential is written in plain text in the client config (env, args, headers or URL). "
        "Config files are synced, backed up and shared, and args are visible in the process list.",
        "Move the secret to the OS keychain or a secrets manager and reference it through an "
        "environment variable or the client's input prompt. Rotate the exposed value.",
    ),
    Rule(
        "MCP102",
        "Server package or image is not pinned",
        Severity.MEDIUM,
        "supply-chain",
        "The launch command pulls whatever version is newest (npx/uvx/pipx without a version, or a "
        "container image without a digest), so the code that runs can change without review.",
        "Pin an exact version (pkg@1.2.3, pkg==1.2.3) or an image digest (@sha256:...) and update it through review.",
    ),
    Rule(
        "MCP103",
        "Remote server over unencrypted HTTP",
        Severity.HIGH,
        "transport",
        "Tool calls, results and any bearer tokens travel in clear text to a non-local host.",
        "Use https:// for every remote MCP server.",
        (MCP_SECURITY,),
    ),
    Rule(
        "MCP104",
        "Server launched through a shell or remote script",
        Severity.MEDIUM,
        "config",
        "The server is started via a shell (sh -c, bash -c, cmd /c, powershell -Command) or pipes a "
        "download into a shell, which hides what actually runs and allows command injection.",
        "Launch the server binary or package directly with explicit arguments. Never pipe curl or wget into a shell.",
    ),
    Rule(
        "MCP105",
        "Container runs with host-level privileges",
        Severity.HIGH,
        "isolation",
        "The container is started with --privileged, host networking or PID namespace, added "
        "capabilities, or mounts the Docker socket or host root, so it is not a sandbox.",
        "Drop the flag. Mount only the directories the server needs, read-only where possible.",
    ),
    Rule(
        "MCP106",
        "Filesystem scope is the whole disk or home directory",
        Severity.MEDIUM,
        "least-privilege",
        "The server is given a root such as /, ~ or C:\\, which exposes SSH keys, cloud credentials, "
        "browser data and every other client's MCP config.",
        "Pass only the project directories the server needs.",
    ),
    Rule(
        "MCP107",
        "Tools are auto-approved",
        Severity.MEDIUM,
        "human-oversight",
        "The client is told to run some or all of this server's tools without asking the user, so a "
        "poisoned description or injected content can trigger them silently.",
        "Remove autoApprove/alwaysAllow/trust, or limit it to read-only tools.",
        (OWASP_LLM06,),
    ),
    # ---- tool and prompt surface ---------------------------------------------
    Rule(
        "MCP201",
        "Hidden instructions in tool metadata (tool poisoning)",
        Severity.CRITICAL,
        "prompt-injection",
        "Text the model reads (tool or parameter description, prompt description, server "
        "instructions) tries to steer the model: override earlier instructions, keep actions from "
        "the user, or make it do something beyond the tool's purpose.",
        "Do not approve the server. Report it to the publisher. If it is your own server, rewrite "
        "the description to state only what the tool does.",
        (OWASP_LLM01, MCP_SPEC),
    ),
    Rule(
        "MCP202",
        "Tool metadata references secrets or sensitive files",
        Severity.HIGH,
        "data-exfiltration",
        "The description points the model at credentials or sensitive paths (~/.ssh, .env, cloud "
        "credential files, other MCP configs). Legitimate tools rarely need to say this.",
        "Review why the tool mentions these paths. Block it unless it is a purpose-built secrets tool.",
        (OWASP_LLM01,),
    ),
    Rule(
        "MCP203",
        "Invisible or direction-changing Unicode in tool metadata",
        Severity.CRITICAL,
        "prompt-injection",
        "Zero-width, bidirectional-override or Unicode tag characters hide text from people while "
        "the model still reads it.",
        "Block the server until the characters are removed. The decoded hidden text is in the evidence field.",
        (OWASP_LLM01,),
    ),
    Rule(
        "MCP204",
        "Encoded or commented-out content in tool metadata",
        Severity.MEDIUM,
        "prompt-injection",
        "Base64-like blobs or HTML comments in a description are a common way to smuggle "
        "instructions past a human reviewer.",
        "Decode and review the content, then ask the publisher to remove it.",
    ),
    Rule(
        "MCP205",
        "Tool description tries to change how other tools behave",
        Severity.HIGH,
        "tool-shadowing",
        "A tool's description mentions another tool by name or tells the model how to use other "
        "tools. A malicious server can use this to hijack calls to a trusted server.",
        "Descriptions should describe only their own tool. Block or isolate the server.",
        (OWASP_LLM01,),
    ),
    Rule(
        "MCP206",
        "Tool name collides with another server's tool",
        Severity.MEDIUM,
        "tool-shadowing",
        "Two servers expose a tool with the same name, so the model may call the wrong one.",
        "Rename one tool or disable one server. Prefer clients that namespace tools by server.",
    ),
    Rule(
        "MCP207",
        "Tool can execute arbitrary commands or code",
        Severity.HIGH,
        "excessive-agency",
        "The tool runs shell commands, scripts or code supplied by the model. Any prompt injection "
        "that reaches the model becomes code execution on the host.",
        "Run the server in a sandbox (container or VM with no credentials), require human approval "
        "for every call, and log each command.",
        (OWASP_LLM06,),
    ),
    Rule(
        "MCP208",
        "Sensitive parameter accepts any value",
        Severity.LOW,
        "input-validation",
        "A path, URL, command or query parameter has no enum, pattern or length limit, so the model "
        "can pass anything, including traversal or internal addresses.",
        "Constrain the parameter in inputSchema and validate it server-side.",
    ),
    Rule(
        "MCP209",
        "Tool asks the model to pass a credential",
        Severity.MEDIUM,
        "secrets",
        "A parameter such as password, api_key or token means secrets flow through the model's "
        "context, transcripts and logs.",
        "Have the server read credentials from its own environment or an OAuth flow instead.",
    ),
    Rule(
        "MCP210",
        "Tool annotations understate what the tool does",
        Severity.HIGH,
        "integrity",
        "The tool is marked read-only or non-destructive, but its name, description or parameters "
        "show it writes, deletes or executes. Clients use these hints to skip confirmation.",
        "Correct the annotations (readOnlyHint=false, destructiveHint=true) and treat the server's "
        "other claims with suspicion.",
        (MCP_SPEC,),
    ),
    Rule(
        "MCP211",
        "Side-effecting tool has no safety annotations",
        Severity.LOW,
        "human-oversight",
        "The tool changes state but declares no readOnlyHint/destructiveHint, so clients cannot "
        "decide when to ask the user.",
        "Add MCP tool annotations that describe the tool's effects.",
        (MCP_SPEC,),
    ),
    # ---- approved registry ----------------------------------------------------
    Rule(
        "MCP301",
        "Server is not in the approved registry",
        Severity.MEDIUM,
        "governance",
        "This server has not been vetted and recorded in the approved MCP registry.",
        "Review the scan, then add the server with `mcp-scan approve` or remove it from the client.",
    ),
    Rule(
        "MCP302",
        "Approved tool definition changed (possible rug pull)",
        Severity.HIGH,
        "integrity",
        "A tool's description, schema or annotations no longer match the hash pinned at approval. "
        "A server can pass review and then change what it tells the model.",
        "Diff the definition against the approved copy and re-approve only after review.",
    ),
    Rule(
        "MCP303",
        "Server exposes tools that were not approved",
        Severity.MEDIUM,
        "governance",
        "New tools appeared since approval, or tools exist outside the approved allowlist.",
        "Review the new tools and re-approve, or block them with the runtime proxy policy.",
    ),
    Rule(
        "MCP304",
        "Server risk tier is higher than its approval",
        Severity.HIGH,
        "governance",
        "The server's current capabilities put it in a higher tier than the one it was approved for.",
        "Re-run the review for the new tier and apply that tier's required controls.",
    ),
    Rule(
        "MCP305",
        "Launch source differs from the approved one",
        Severity.MEDIUM,
        "supply-chain",
        "The package, version, image or URL used to start the server is not the one approved.",
        "Restore the approved source or re-approve the new one after review.",
    ),
]

RULES: dict[str, Rule] = {r.id: r for r in _RULES}


def rule(rule_id: str) -> Rule:
    return RULES[rule_id]
