"""Core data model shared by loaders, rules, tiering and reporters."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            choices = ", ".join(s.label for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from exc


class Capability(StrEnum):
    """What a tool can do. Capabilities drive the inherent risk tier."""

    EXEC = "code-execution"
    FS_WRITE = "filesystem-write"
    FS_READ = "filesystem-read"
    NETWORK = "network-egress"
    EXTERNAL_WRITE = "external-side-effects"
    CREDENTIALS = "credential-access"
    DATA_ACCESS = "data-store-access"


@dataclass
class Tool:
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)
    title: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Tool:
        annotations = data.get("annotations") or {}
        title = data.get("title") or annotations.get("title") or ""
        return cls(
            name=str(data.get("name", "")),
            description=str(data.get("description") or ""),
            input_schema=data.get("inputSchema") or data.get("input_schema") or {},
            annotations=annotations if isinstance(annotations, dict) else {},
            title=str(title),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "description": self.description}
        if self.title:
            out["title"] = self.title
        out["inputSchema"] = self.input_schema
        if self.annotations:
            out["annotations"] = self.annotations
        return out

    def fingerprint(self) -> str:
        """Stable hash of everything a model sees about this tool.

        Used to pin an approved definition and detect silent changes
        ("rug pulls") later.
        """
        canonical = json.dumps(
            {
                "name": self.name,
                "title": self.title,
                "description": self.description,
                "inputSchema": self.input_schema,
                "annotations": self.annotations,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def parameters(self) -> dict[str, dict[str, Any]]:
        props = self.input_schema.get("properties") if isinstance(self.input_schema, dict) else None
        if not isinstance(props, dict):
            return {}
        return {str(k): (v if isinstance(v, dict) else {}) for k, v in props.items()}


@dataclass
class Prompt:
    name: str
    description: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Prompt:
        return cls(name=str(data.get("name", "")), description=str(data.get("description") or ""))


@dataclass
class ServerSpec:
    """How a client launches or reaches one MCP server (from a client config)."""

    name: str
    transport: str = "stdio"  # stdio | http | sse
    command: str = ""
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    auto_approve: list[str] = field(default_factory=list)
    source: str = ""  # file the definition came from
    disabled: bool = False

    def launch_line(self) -> str:
        if self.url:
            return self.url
        return " ".join([self.command, *self.args]).strip()


@dataclass
class Server:
    """Everything known about one server: its config and, if enumerated, its surface."""

    name: str
    spec: ServerSpec | None = None
    tools: list[Tool] = field(default_factory=list)
    prompts: list[Prompt] = field(default_factory=list)
    instructions: str = ""
    server_info: dict[str, Any] = field(default_factory=dict)
    enumerated: bool = False  # True once tools came from a manifest or a live probe
    manifest_source: str = ""

    @property
    def source(self) -> str:
        if self.spec and self.spec.source:
            return self.spec.source
        return self.manifest_source


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    message: str
    server: str
    tool: str = ""
    location: str = ""  # human-readable spot, e.g. "tool description" or "env.GITHUB_TOKEN"
    evidence: str = ""
    remediation: str = ""
    source: str = ""  # file path, for SARIF

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "message": self.message,
            "server": self.server,
            "tool": self.tool,
            "location": self.location,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "source": self.source,
        }
