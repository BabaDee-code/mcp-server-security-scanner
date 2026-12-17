"""Infer what each tool can do from its name, description, parameters and annotations."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .models import Capability, Tool
from .rules.text import strip_hidden, tokens

# Name tokens -> capability. Tokens come from splitting the tool name.
_NAME_TOKENS: dict[Capability, set[str]] = {
    Capability.EXEC: {
        "exec",
        "execute",
        "shell",
        "bash",
        "zsh",
        "sh",
        "terminal",
        "subprocess",
        "eval",
        "powershell",
        "pwsh",
        "cmd",
        "command",
        "script",
        "repl",
        "spawn",
        "process",
    },
    Capability.FS_WRITE: {"write", "mkdir", "chmod", "chown", "overwrite", "truncate", "append", "unlink", "rmdir"},
    Capability.FS_READ: {"read", "list", "file", "files", "directory", "dir", "tree", "glob", "grep"},
    Capability.NETWORK: {
        "fetch",
        "http",
        "https",
        "request",
        "curl",
        "download",
        "browse",
        "browser",
        "navigate",
        "scrape",
        "crawl",
        "web",
        "url",
        "webhook",
    },
    Capability.EXTERNAL_WRITE: {
        "send",
        "post",
        "publish",
        "email",
        "mail",
        "message",
        "sms",
        "tweet",
        "comment",
        "reply",
        "merge",
        "push",
        "deploy",
        "transfer",
        "pay",
        "payment",
        "purchase",
        "order",
        "invite",
        "issue",
        "pr",
        "commit",
        "update",
        "set",
        "drop",
        "insert",
        "approve",
    },
    Capability.CREDENTIALS: {
        "secret",
        "secrets",
        "credential",
        "credentials",
        "password",
        "vault",
        "token",
        "keychain",
    },
    Capability.DATA_ACCESS: {"query", "sql", "database", "db", "table", "collection", "select", "search"},
}

# Phrases in the description.
_DESC_PATTERNS: dict[Capability, re.Pattern[str]] = {
    Capability.EXEC: re.compile(
        r"\b(execute|run)s?\b.{0,30}\b(shell|terminal|bash|command|script|code|program)s?\b"
        r"|\barbitrary\s+(code|commands?)\b|\bsubprocess\b|\bevaluate[sd]?\s+(python|javascript|code)\b",
        re.I | re.S,
    ),
    Capability.FS_WRITE: re.compile(
        r"\b(write|writes|create|creates|delete|deletes|remove|removes|overwrite|overwrites|modify|modifies|edit|edits|move|moves|rename|renames)\b"
        r".{0,30}\b(files?|director(y|ies)|folders?|paths?)\b",
        re.I | re.S,
    ),
    Capability.FS_READ: re.compile(
        r"\b(read|reads|list|lists|search|searches|get|gets)\b.{0,30}\b(files?|director(y|ies)|folders?|file\s+system|filesystem)\b",
        re.I | re.S,
    ),
    Capability.NETWORK: re.compile(
        r"\b(fetch|fetches|download|downloads|retrieve|retrieves|request|requests|browse|browses|scrape|scrapes)\b"
        r".{0,30}\b(url|urls|web\s*pages?|websites?|internet|http|endpoints?|uri)\b|\bhttp\s+requests?\b",
        re.I | re.S,
    ),
    Capability.EXTERNAL_WRITE: re.compile(
        r"\b(send|sends|post|posts|publish|publishes|create|creates|merge|merges|deploy|deploys|transfer|transfers|delete|deletes|update|updates)\b"
        r".{0,30}\b(emails?|messages?|issues?|pull\s+requests?|comments?|tweets?|posts?|payments?|funds|records?|rows?|tickets?|channels?|repositor(y|ies)|branches)\b",
        re.I | re.S,
    ),
    Capability.CREDENTIALS: re.compile(
        r"\b(retrieve|get|read|return|list)s?\b.{0,25}\b(secrets?|credentials?|passwords?|api\s+keys?|tokens?)\b",
        re.I | re.S,
    ),
    Capability.DATA_ACCESS: re.compile(r"\b(sql|database|query|queries|table|collection|index)\b", re.I),
}

# Parameter names that imply a capability.
_PARAM_NAMES: dict[Capability, set[str]] = {
    Capability.EXEC: {"command", "cmd", "script", "code", "shell_command", "commandline", "command_line"},
    Capability.FS_READ: {"path", "file", "filename", "file_path", "filepath", "directory", "dir"},
    Capability.NETWORK: {"url", "uri", "endpoint", "href", "webhook", "webhook_url"},
    Capability.EXTERNAL_WRITE: {"to", "recipient", "recipients", "cc", "bcc", "channel", "amount"},
    Capability.DATA_ACCESS: {"sql", "query"},
}

_WRITE_VERBS = {
    "write",
    "edit",
    "create",
    "delete",
    "remove",
    "rm",
    "move",
    "rename",
    "mkdir",
    "append",
    "patch",
    "overwrite",
    "truncate",
    "chmod",
    "save",
    "upload",
    "drop",
    "insert",
    "update",
    "set",
}
_DESTRUCTIVE_VERBS = {"delete", "remove", "rm", "drop", "truncate", "overwrite", "destroy", "purge", "wipe", "kill"}


@dataclass
class ToolProfile:
    tool: Tool
    capabilities: set[Capability] = field(default_factory=set)
    reasons: dict[Capability, str] = field(default_factory=dict)
    writes: bool = False
    destructive: bool = False

    def add(self, cap: Capability, reason: str) -> None:
        if cap not in self.capabilities:
            self.capabilities.add(cap)
            self.reasons[cap] = reason


def profile_tool(tool: Tool) -> ToolProfile:
    prof = ToolProfile(tool=tool)
    name_tokens = tokens(tool.name)
    desc = strip_hidden(tool.description)
    params = {p.lower() for p in tool.parameters()}

    for cap, pattern in _DESC_PATTERNS.items():
        m = pattern.search(desc)
        if m:
            prof.add(cap, f"description: '{' '.join(m.group(0).split())}'")
    for cap, words in _NAME_TOKENS.items():
        hit = name_tokens & words
        if hit:
            prof.add(cap, f"tool name contains '{sorted(hit)[0]}'")
    for cap, names in _PARAM_NAMES.items():
        hit = params & names
        if hit:
            prof.add(cap, f"parameter '{sorted(hit)[0]}'")

    # Generic verbs (create, delete, move...) mean file writes only next to file words.
    file_words = name_tokens & {"file", "files", "dir", "directory", "directories", "folder", "path", "fs"}
    generic_write = name_tokens & {
        "edit",
        "create",
        "delete",
        "remove",
        "rm",
        "move",
        "rename",
        "patch",
        "save",
        "upload",
        "copy",
    }
    if (
        generic_write
        and (file_words or params & {"path", "file", "filepath", "file_path", "source", "destination", "directory"})
        and Capability.FS_WRITE not in prof.capabilities
        and not (
            name_tokens
            & {
                "issue",
                "pr",
                "comment",
                "repository",
                "repo",
                "branch",
                "page",
                "record",
                "row",
                "ticket",
                "event",
                "message",
            }
        )
    ):
        prof.add(Capability.FS_WRITE, f"tool name contains '{sorted(generic_write)[0]}' with a file target")

    # Ambiguous name tokens: refine with context.
    if Capability.EXEC in prof.capabilities and prof.reasons[Capability.EXEC].startswith("tool name"):
        # "list_processes" or "get_command_history" are not execution.
        exec_words = name_tokens & {
            "exec",
            "execute",
            "shell",
            "bash",
            "zsh",
            "terminal",
            "subprocess",
            "eval",
            "powershell",
            "pwsh",
            "repl",
            "spawn",
        }
        runs = name_tokens & {"run", "execute", "exec", "start", "spawn", "invoke"}
        if not exec_words and not runs and "command" not in params and "cmd" not in params:
            prof.capabilities.discard(Capability.EXEC)
            prof.reasons.pop(Capability.EXEC, None)
    if (
        Capability.DATA_ACCESS in prof.capabilities
        and name_tokens & {"search"}
        and not (name_tokens & {"query", "sql", "database", "db", "table"})
        and not _DESC_PATTERNS[Capability.DATA_ACCESS].search(desc)
    ):
        prof.capabilities.discard(Capability.DATA_ACCESS)
        prof.reasons.pop(Capability.DATA_ACCESS, None)
    # A token like "file" in a write tool's name already implies read; keep both.
    # "token" in a name (e.g. count_tokens) is not a credential tool unless paired with get/list.
    if (
        prof.reasons.get(Capability.CREDENTIALS, "").startswith("tool name")
        and name_tokens & {"token"}
        and not (name_tokens & {"get", "read", "list", "retrieve", "create", "rotate"})
    ):
        prof.capabilities.discard(Capability.CREDENTIALS)
        prof.reasons.pop(Capability.CREDENTIALS, None)
    # EXTERNAL_WRITE from generic verbs (update/set/create/issue/pr) only counts when the
    # tool is not clearly a local file tool.
    if Capability.EXTERNAL_WRITE in prof.capabilities and prof.reasons[Capability.EXTERNAL_WRITE].startswith(
        "tool name"
    ):
        strong = name_tokens & {
            "send",
            "post",
            "publish",
            "email",
            "mail",
            "message",
            "sms",
            "tweet",
            "comment",
            "reply",
            "merge",
            "push",
            "deploy",
            "transfer",
            "pay",
            "payment",
            "purchase",
            "order",
            "invite",
            "drop",
            "insert",
            "approve",
            "commit",
            "issue",
            "pr",
        }
        if not strong and (Capability.FS_WRITE in prof.capabilities or Capability.FS_READ in prof.capabilities):
            prof.capabilities.discard(Capability.EXTERNAL_WRITE)
            prof.reasons.pop(Capability.EXTERNAL_WRITE, None)

    ann = tool.annotations or {}
    if ann.get("openWorldHint") is True and Capability.NETWORK not in prof.capabilities:
        prof.add(Capability.NETWORK, "annotation openWorldHint=true")

    prof.writes = bool(
        name_tokens & _WRITE_VERBS
        or Capability.EXEC in prof.capabilities
        or Capability.FS_WRITE in prof.capabilities
        or Capability.EXTERNAL_WRITE in prof.capabilities
    )
    prof.destructive = bool(
        name_tokens & _DESTRUCTIVE_VERBS
        or re.search(
            r"\b(delete|deletes|remove|removes|drop|drops|overwrite|overwrites|destroy|destroys|permanently)\b",
            desc,
            re.I,
        )
        or Capability.EXEC in prof.capabilities
    )
    return prof
