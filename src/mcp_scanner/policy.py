"""Runtime policy: which tools may be called, with which arguments.

Example ``policy.toml``::

    server = "filesystem"
    mode = "allowlist"                    # or "denylist"
    allow = ["read_text_file", "list_directory"]
    registry = "registry.toml"            # optional: enforce pinned tool definitions
    log_arguments = false                 # true logs redacted values, false only a hash

    [[arguments]]
    tool = "read_text_file"               # "*" applies to every tool
    name = "path"
    allow_prefixes = ["/srv/projects/"]
    deny_patterns = ['(^|/)\\.ssh(/|$)', '\\.env$']
    max_length = 4096
"""

from __future__ import annotations

import posixpath
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Tool
from .registry import Approval, Registry, RegistryError, load_registry


class PolicyError(Exception):
    pass


@dataclass
class ArgumentRule:
    tool: str
    name: str
    allow_prefixes: list[str] = field(default_factory=list)
    deny_patterns: list[re.Pattern[str]] = field(default_factory=list)
    max_length: int | None = None

    def applies(self, tool: str) -> bool:
        return self.tool in {"*", tool}


@dataclass
class Policy:
    server: str = ""
    mode: str = "allowlist"
    allow: set[str] = field(default_factory=set)
    deny: set[str] = field(default_factory=set)
    arguments: list[ArgumentRule] = field(default_factory=list)
    approval: Approval | None = None
    log_arguments: bool = False

    def tool_allowed(self, name: str) -> tuple[bool, str]:
        if name in self.deny:
            return False, f"tool '{name}' is on the deny list"
        if self.mode == "allowlist" and name not in self.allow:
            return False, f"tool '{name}' is not on the allow list"
        return True, ""

    def definition_ok(self, tool: Tool) -> tuple[bool, str]:
        if self.approval is None or not self.approval.tools:
            return True, ""
        pinned = self.approval.tools.get(tool.name)
        if pinned is None:
            return False, f"tool '{tool.name}' was not part of the approval"
        if pinned != tool.fingerprint():
            return False, f"definition of '{tool.name}' changed since approval"
        return True, ""

    def check_arguments(self, tool: str, arguments: Any) -> tuple[bool, str]:
        if not isinstance(arguments, dict):
            arguments = {}
        for r in self.arguments:
            if not r.applies(tool) or r.name not in arguments:
                continue
            value = arguments[r.name]
            if not isinstance(value, str):
                return False, f"argument '{r.name}' must be a string"
            if r.max_length is not None and len(value) > r.max_length:
                return False, f"argument '{r.name}' is longer than {r.max_length} characters"
            candidate = normalize_path(value) if _looks_like_path(value) else value
            for pat in r.deny_patterns:
                if pat.search(value) or pat.search(candidate):
                    return False, f"argument '{r.name}' matches deny pattern {pat.pattern!r}"
            if r.allow_prefixes and not any(_within(candidate, p) for p in r.allow_prefixes):
                return False, f"argument '{r.name}' is outside the allowed prefixes"
        return True, ""


def _looks_like_path(value: str) -> bool:
    return not re.match(r"^[a-z][a-z0-9+.\-]*://", value, re.I)


def normalize_path(value: str) -> str:
    """Collapse ./ and ../ so traversal can't escape an allowed prefix."""
    unified = value.replace("\\", "/")
    if not unified:
        return unified
    norm = posixpath.normpath(unified)
    if unified.endswith("/") and not norm.endswith("/"):
        norm += "/"
    return norm


def _within(candidate: str, prefix: str) -> bool:
    if _looks_like_path(prefix):
        prefix_norm = normalize_path(prefix)
        if prefix_norm.endswith("/"):
            return candidate.startswith(prefix_norm) or candidate + "/" == prefix_norm
        return candidate == prefix_norm or candidate.startswith(prefix_norm + "/")
    return candidate.startswith(prefix)


def _str_list(value: Any, key: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"'{key}' must be a list of strings")
    return list(value)


def load_policy(path: Path) -> Policy:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"cannot read policy {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"policy {path} is not valid TOML: {exc}") from exc
    mode = str(data.get("mode", "allowlist"))
    if mode not in {"allowlist", "denylist"}:
        raise PolicyError("mode must be 'allowlist' or 'denylist'")
    rules: list[ArgumentRule] = []
    for i, entry in enumerate(data.get("arguments") or []):
        if not isinstance(entry, dict) or "name" not in entry:
            raise PolicyError(f"arguments[{i}] needs at least 'name'")
        try:
            patterns = [re.compile(p) for p in _str_list(entry.get("deny_patterns"), "deny_patterns")]
        except re.error as exc:
            raise PolicyError(f"arguments[{i}]: bad regex: {exc}") from exc
        max_len = entry.get("max_length")
        rules.append(
            ArgumentRule(
                tool=str(entry.get("tool", "*")),
                name=str(entry["name"]),
                allow_prefixes=_str_list(entry.get("allow_prefixes"), "allow_prefixes"),
                deny_patterns=patterns,
                max_length=int(max_len) if max_len is not None else None,
            )
        )
    server = str(data.get("server", ""))
    approval: Approval | None = None
    if data.get("registry"):
        reg_path = (path.parent / str(data["registry"])).resolve()
        try:
            registry: Registry = load_registry(reg_path)
        except RegistryError as exc:
            raise PolicyError(str(exc)) from exc
        approval = registry.get(server)
        if approval is None:
            raise PolicyError(f"server {server!r} is not in registry {reg_path}")
    return Policy(
        server=server,
        mode=mode,
        allow=set(_str_list(data.get("allow"), "allow")),
        deny=set(_str_list(data.get("deny"), "deny")),
        arguments=rules,
        approval=approval,
        log_arguments=bool(data.get("log_arguments", False)),
    )
