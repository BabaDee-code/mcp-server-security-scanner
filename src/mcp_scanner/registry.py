"""Approved MCP server registry: what was vetted, at which tier, with pinned tool hashes.

The registry is a TOML file kept in version control, so every approval and
re-approval is a reviewed diff::

    version = 1

    [servers."filesystem"]
    tier = 3
    decision = "approve-with-controls"
    owner = "platform-team"
    approved_by = "security-team"
    approved_on = "2026-12-15"
    source = "npx -y @modelcontextprotocol/server-filesystem@2025.8.21 /srv/projects"
    allowed_tools = ["read_text_file", "list_directory"]

    [servers."filesystem".tools]
    read_text_file = "sha256:..."
"""

from __future__ import annotations

import datetime as _dt
import json
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Finding, Server
from .rules.catalog import rule


class RegistryError(Exception):
    pass


@dataclass
class Approval:
    name: str
    tier: int = 0
    decision: str = ""
    owner: str = ""
    approved_by: str = ""
    approved_on: str = ""
    source: str = ""
    notes: str = ""
    allowed_tools: list[str] | None = None
    tools: dict[str, str] = field(default_factory=dict)  # tool name -> fingerprint


@dataclass
class Registry:
    servers: dict[str, Approval] = field(default_factory=dict)
    path: Path | None = None

    def get(self, name: str) -> Approval | None:
        if name in self.servers:
            return self.servers[name]
        short = name.rsplit("/", 1)[-1]
        return self.servers.get(short)


def load_registry(path: Path) -> Registry:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise RegistryError(f"cannot read registry {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise RegistryError(f"registry {path} is not valid TOML: {exc}") from exc
    servers: dict[str, Approval] = {}
    for name, entry in (data.get("servers") or {}).items():
        if not isinstance(entry, dict):
            raise RegistryError(f"registry entry {name!r} must be a table")
        allowed = entry.get("allowed_tools")
        servers[name] = Approval(
            name=name,
            tier=int(entry.get("tier", 0)),
            decision=str(entry.get("decision", "")),
            owner=str(entry.get("owner", "")),
            approved_by=str(entry.get("approved_by", "")),
            approved_on=str(entry.get("approved_on", "")),
            source=str(entry.get("source", "")),
            notes=str(entry.get("notes", "")),
            allowed_tools=[str(t) for t in allowed] if isinstance(allowed, list) else None,
            tools={str(k): str(v) for k, v in (entry.get("tools") or {}).items()},
        )
    return Registry(servers=servers, path=path)


def _q(value: str) -> str:
    # JSON string escaping is valid TOML basic-string escaping for our values.
    return json.dumps(value, ensure_ascii=False)


def dump_registry(registry: Registry) -> str:
    lines = [
        "# Approved MCP server registry.",
        "# Written by `mcp-scan approve`. Change it through code review.",
        "version = 1",
    ]
    for name in sorted(registry.servers):
        a = registry.servers[name]
        lines += ["", f"[servers.{_q(name)}]", f"tier = {a.tier}"]
        for key in ("decision", "owner", "approved_by", "approved_on", "source", "notes"):
            value = getattr(a, key)
            if value:
                lines.append(f"{key} = {_q(value)}")
        if a.allowed_tools is not None:
            lines.append("allowed_tools = [" + ", ".join(_q(t) for t in a.allowed_tools) + "]")
        if a.tools:
            lines += ["", f"[servers.{_q(name)}.tools]"]
            for tool in sorted(a.tools):
                lines.append(f"{_q(tool)} = {_q(a.tools[tool])}")
    return "\n".join(lines) + "\n"


def approve(
    registry: Registry,
    server: Server,
    *,
    tier: int,
    decision: str,
    owner: str = "",
    approved_by: str = "",
    today: _dt.date | None = None,
) -> Approval:
    existing = registry.get(server.name)
    approval = Approval(
        name=server.name,
        tier=tier,
        decision=decision,
        owner=owner or (existing.owner if existing else ""),
        approved_by=approved_by or (existing.approved_by if existing else ""),
        approved_on=(today or _dt.date.today()).isoformat(),
        source=server.spec.launch_line() if server.spec else (existing.source if existing else ""),
        notes=existing.notes if existing else "",
        allowed_tools=existing.allowed_tools if existing else None,
        tools={t.name: t.fingerprint() for t in server.tools},
    )
    registry.servers[existing.name if existing else server.name] = approval
    return approval


def check_registry(server: Server, tier: int, registry: Registry) -> Iterator[Finding]:
    src = server.source
    approval = registry.get(server.name)
    if approval is None:
        yield rule("MCP301").finding(
            f"'{server.name}' is not in the approved registry.",
            server.name,
            location="registry",
            source=src,
        )
        return
    if approval.source and server.spec and server.spec.launch_line() != approval.source:
        yield rule("MCP305").finding(
            "Launch source changed since approval.",
            server.name,
            location="command",
            evidence=f"approved: {approval.source} | now: {server.spec.launch_line()}",
            source=src,
        )
    if approval.tier and tier > approval.tier:
        yield rule("MCP304").finding(
            f"Now Tier {tier}, approved as Tier {approval.tier}.",
            server.name,
            location="registry",
            source=src,
        )
    if not server.enumerated:
        return
    unapproved: list[str] = []
    for tool in server.tools:
        pinned = approval.tools.get(tool.name)
        if pinned and pinned != tool.fingerprint():
            yield rule("MCP302").finding(
                f"Definition of '{tool.name}' no longer matches the approved hash.",
                server.name,
                tool=tool.name,
                location="tool definition",
                evidence=f"approved {pinned[:19]}… now {tool.fingerprint()[:19]}…",
                source=src,
            )
        allowed = approval.allowed_tools
        if (allowed is not None and tool.name not in allowed) or (allowed is None and approval.tools and not pinned):
            unapproved.append(tool.name)
    if unapproved:
        yield rule("MCP303").finding(
            f"Tools not covered by the approval: {', '.join(unapproved[:10])}.",
            server.name,
            location="registry",
            evidence=", ".join(unapproved),
            source=src,
        )


def as_dict(approval: Approval) -> dict[str, Any]:
    return {
        "tier": approval.tier,
        "decision": approval.decision,
        "owner": approval.owner,
        "approved_by": approval.approved_by,
        "approved_on": approval.approved_on,
    }
