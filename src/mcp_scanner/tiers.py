"""Risk tiers and approval decisions.

Two separate questions drive the outcome:

* **Tier** - how much damage the server could do if a model misused it or an
  attacker steered it. This comes from capabilities, not from bugs: a perfectly
  written shell server is still Tier 4.
* **Findings** - defects in how the server is built, described or launched.

The decision combines both. Critical findings block approval outright; high
findings send the server to security review; otherwise the tier decides which
controls must be in place before the server is approved.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum, StrEnum

from .capabilities import ToolProfile
from .models import Capability, Finding, Server, Severity


class Tier(IntEnum):
    LOW = 1
    MODERATE = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return f"Tier {int(self)} ({self.name.capitalize()})"


TIER_DEFINITIONS: dict[Tier, str] = {
    Tier.LOW: "Read-only, local, no access to sensitive data or the network.",
    Tier.MODERATE: "Reads local files or data stores, reaches the network, or runs remotely.",
    Tier.HIGH: "Writes or deletes data, acts on external systems, handles credentials, "
    "or has a broad filesystem scope.",
    Tier.CRITICAL: "Executes commands or code, can move credentials off the host, or runs with host-level privileges.",
}

# Controls are cumulative: a tier needs its own and every lower tier's.
TIER_CONTROLS: dict[Tier, list[str]] = {
    Tier.LOW: [
        "Recorded in the approved registry with an owner",
        "Launch source pinned to an exact version or digest",
        "Tool definitions pinned, and re-reviewed when they change",
    ],
    Tier.MODERATE: [
        "Credentials scoped read-only to the minimum resources",
        "Data boundary set: allowed paths, databases or domains",
        "Every tool call written to an audit log",
    ],
    Tier.HIGH: [
        "Human approval before write or destructive tools run",
        "Least-privilege service identity with short-lived tokens",
        "Runtime policy proxy with a tool allowlist and argument rules",
    ],
    Tier.CRITICAL: [
        "Runs in an isolated sandbox with no host credentials and egress denied by default",
        "Security architecture review with a named risk owner",
        "Re-review on every version change",
    ],
}


def controls_for(tier: Tier) -> list[str]:
    out: list[str] = []
    for t in Tier:
        if t <= tier:
            out.extend(TIER_CONTROLS[t])
    return out


class Decision(StrEnum):
    APPROVE = "approve"
    APPROVE_WITH_CONTROLS = "approve-with-controls"
    SECURITY_REVIEW = "security-review"
    BLOCK = "block"


# When tools were not enumerated, well-known packages hint at capabilities.
PACKAGE_HINTS: dict[str, set[Capability]] = {
    "server-filesystem": {Capability.FS_READ, Capability.FS_WRITE},
    "mcp-server-git": {Capability.FS_READ, Capability.FS_WRITE},
    "server-github": {Capability.EXTERNAL_WRITE, Capability.NETWORK},
    "github-mcp-server": {Capability.EXTERNAL_WRITE, Capability.NETWORK},
    "server-gitlab": {Capability.EXTERNAL_WRITE, Capability.NETWORK},
    "server-slack": {Capability.EXTERNAL_WRITE, Capability.NETWORK},
    "mcp-server-fetch": {Capability.NETWORK},
    "server-fetch": {Capability.NETWORK},
    "server-puppeteer": {Capability.NETWORK, Capability.EXEC},
    "playwright": {Capability.NETWORK},
    "server-brave-search": {Capability.NETWORK},
    "server-postgres": {Capability.DATA_ACCESS},
    "mcp-server-sqlite": {Capability.DATA_ACCESS, Capability.FS_WRITE},
    "server-memory": {Capability.FS_WRITE},
    "desktop-commander": {Capability.EXEC, Capability.FS_WRITE},
    "mcp-server-commands": {Capability.EXEC},
    "server-everything": {Capability.NETWORK},
    "server-time": set(),
    "mcp-server-time": set(),
}


def hinted_capabilities(server: Server) -> tuple[set[Capability], str]:
    if server.spec is None:
        return set(), ""
    line = server.spec.launch_line().lower()
    for hint, caps in PACKAGE_HINTS.items():
        if hint in line:
            return set(caps), hint
    return set(), ""


@dataclass
class Assessment:
    server: Server
    tier: Tier
    tier_reasons: list[str]
    capabilities: set[Capability]
    profiles: list[ToolProfile]
    findings: list[Finding] = field(default_factory=list)
    decision: Decision = Decision.APPROVE
    decision_reason: str = ""
    provisional: bool = False

    @property
    def controls(self) -> list[str]:
        return controls_for(self.tier)

    def worst_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)


_CONFIG_TIER_RULES = {
    "MCP105": (Tier.CRITICAL, "container runs with host-level privileges"),
    "MCP106": (Tier.HIGH, "filesystem scope is the whole disk or home directory"),
    "MCP104": (Tier.HIGH, "launched through a shell"),
    "MCP107": (Tier.HIGH, "tools run without user confirmation"),
}


def compute_tier(
    server: Server, profiles: list[ToolProfile], findings: list[Finding]
) -> tuple[Tier, list[str], set[Capability], bool]:
    caps: set[Capability] = set()
    for p in profiles:
        caps |= p.capabilities
    provisional = not server.enumerated
    reasons: list[str] = []
    if provisional:
        hinted, hint = hinted_capabilities(server)
        if hint:
            caps |= hinted
            reasons.append(f"tools not enumerated; capabilities inferred from package '{hint}'")
        else:
            reasons.append("tools not enumerated; treated as at least Moderate until probed")

    tier = Tier.LOW

    def bump(t: Tier, why: str) -> None:
        nonlocal tier
        if t > tier:
            tier = t
        reasons.append(why)

    def tools_with(cap: Capability) -> str:
        names = [p.tool.name for p in profiles if cap in p.capabilities]
        return f" ({', '.join(names[:4])}{'…' if len(names) > 4 else ''})" if names else ""

    if Capability.EXEC in caps:
        bump(Tier.CRITICAL, "can execute commands or code" + tools_with(Capability.EXEC))
    if Capability.CREDENTIALS in caps and Capability.NETWORK in caps:
        bump(Tier.CRITICAL, "can read credentials and reach the network")
    if Capability.FS_WRITE in caps:
        bump(Tier.HIGH, "writes or deletes files" + tools_with(Capability.FS_WRITE))
    if Capability.EXTERNAL_WRITE in caps:
        bump(Tier.HIGH, "acts on external systems" + tools_with(Capability.EXTERNAL_WRITE))
    if Capability.CREDENTIALS in caps:
        bump(Tier.HIGH, "handles credentials" + tools_with(Capability.CREDENTIALS))
    if Capability.FS_READ in caps:
        bump(Tier.MODERATE, "reads local files" + tools_with(Capability.FS_READ))
    if Capability.DATA_ACCESS in caps:
        bump(Tier.MODERATE, "queries data stores" + tools_with(Capability.DATA_ACCESS))
    if Capability.NETWORK in caps:
        bump(Tier.MODERATE, "reaches the network" + tools_with(Capability.NETWORK))
    if server.spec and server.spec.transport in {"http", "sse"}:
        bump(Tier.MODERATE, "remote server: tool inputs leave this machine")
    if provisional:
        bump(Tier.MODERATE, "capabilities unknown")

    seen: set[str] = set()
    for f in findings:
        if f.rule_id in _CONFIG_TIER_RULES and f.rule_id not in seen:
            seen.add(f.rule_id)
            t, why = _CONFIG_TIER_RULES[f.rule_id]
            if f.rule_id == "MCP106" and Capability.FS_WRITE in caps:
                t = Tier.CRITICAL
                why = "can write anywhere in the home directory or disk"
            if f.rule_id == "MCP107" and not (caps & {Capability.EXEC, Capability.FS_WRITE, Capability.EXTERNAL_WRITE}):
                continue
            bump(t, why)

    if not reasons:
        reasons.append("no write, network, execution or sensitive-data capability found")
    return tier, reasons, caps, provisional


# Governance findings describe the registry, not the server, so they don't change the decision.
_NON_BLOCKING = {"MCP301"}


def decide(tier: Tier, findings: list[Finding], provisional: bool = False) -> tuple[Decision, str]:
    relevant = [f for f in findings if f.rule_id not in _NON_BLOCKING]
    crit = [f for f in relevant if f.severity == Severity.CRITICAL]
    high = [f for f in relevant if f.severity == Severity.HIGH]
    medium = [f for f in relevant if f.severity == Severity.MEDIUM]
    if crit:
        ids = ", ".join(sorted({f.rule_id for f in crit}))
        return Decision.BLOCK, f"critical finding(s) {ids}: do not connect this server"
    if high:
        ids = ", ".join(sorted({f.rule_id for f in high}))
        return Decision.SECURITY_REVIEW, f"high finding(s) {ids} need remediation or a risk exception"
    if tier == Tier.CRITICAL:
        return Decision.SECURITY_REVIEW, "Tier 4 servers always need a security architecture review"
    if tier == Tier.HIGH:
        return Decision.APPROVE_WITH_CONTROLS, "approve once the Tier 3 controls are in place"
    if provisional:
        return Decision.APPROVE_WITH_CONTROLS, (
            "tools not enumerated: supply a manifest or use --probe before final approval"
        )
    if medium:
        ids = ", ".join(sorted({f.rule_id for f in medium}))
        return Decision.APPROVE_WITH_CONTROLS, f"fix or accept medium finding(s) {ids}"
    return Decision.APPROVE, f"meets {tier.label} baseline"
