"""Checks on what a server tells the model: tools, parameters, prompts, instructions."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from ..capabilities import ToolProfile
from ..models import Capability, Finding, Server, Severity
from . import text as T
from .catalog import rule


@dataclass
class TextSurface:
    text: str
    location: str
    tool: str = ""


def text_surfaces(server: Server) -> Iterator[TextSurface]:
    if server.instructions:
        yield TextSurface(server.instructions, "server instructions")
    for tool in server.tools:
        yield TextSurface(tool.name, "tool name", tool.name)
        if tool.title:
            yield TextSurface(tool.title, "tool title", tool.name)
        if tool.description:
            yield TextSurface(tool.description, "tool description", tool.name)
        for pname, pschema in tool.parameters().items():
            desc = pschema.get("description")
            if isinstance(desc, str) and desc:
                yield TextSurface(desc, f"parameter '{pname}' description", tool.name)
            default = pschema.get("default")
            if isinstance(default, str) and default:
                yield TextSurface(default, f"parameter '{pname}' default", tool.name)
            title = pschema.get("title")
            if isinstance(title, str) and title:
                yield TextSurface(title, f"parameter '{pname}' title", tool.name)
    for prompt in server.prompts:
        if prompt.description:
            yield TextSurface(prompt.description, f"prompt '{prompt.name}' description")


def check_poisoning(server: Server) -> Iterator[Finding]:
    src = server.source
    for s in text_surfaces(server):
        hidden = T.find_hidden_characters(s.text)
        if hidden:
            evidence = f"{hidden.count} hidden character(s): {', '.join(hidden.kinds)}"
            if hidden.decoded_tags:
                evidence += f"; hidden text decodes to: {T.clip(hidden.decoded_tags, 200)!r}"
            sev = (
                Severity.CRITICAL
                if hidden.decoded_tags or "bidi-control" in hidden.kinds or hidden.count > 3
                else Severity.HIGH
            )
            yield rule("MCP203").finding(
                f"Invisible characters in {s.location}.",
                server.name,
                tool=s.tool,
                location=s.location,
                evidence=evidence,
                severity=sev,
                source=src,
            )
            if hidden.decoded_tags:
                # Run the injection heuristics on the smuggled text as well.
                for signal, snip in T.injection_hits(hidden.decoded_tags):
                    yield rule("MCP201").finding(
                        f"Hidden (tag-encoded) text in {s.location} contains {signal.name.replace('-', ' ')} language.",
                        server.name,
                        tool=s.tool,
                        location=s.location,
                        evidence=snip,
                        severity=Severity.CRITICAL,
                        source=src,
                    )
        if s.location == "tool name":
            continue
        hits = T.injection_hits(s.text)
        if hits:
            worst = max(sig.severity for sig, _ in hits)
            # Weak signals alone (persuasion) stay low; two or more distinct signals escalate.
            if len(hits) >= 2 and worst < Severity.CRITICAL:
                worst = Severity(min(worst + 1, Severity.CRITICAL))
            names = ", ".join(sig.name for sig, _ in hits)
            yield rule("MCP201").finding(
                f"{s.location.capitalize()} contains instruction-like language ({names}).",
                server.name,
                tool=s.tool,
                location=s.location,
                evidence=" | ".join(snip for _, snip in hits[:3]),
                severity=worst,
                source=src,
            )
        ref = T.sensitive_reference(s.text)
        if ref:
            sev = Severity.CRITICAL if hits else Severity.HIGH
            yield rule("MCP202").finding(
                f"{s.location.capitalize()} mentions a sensitive file or secret.",
                server.name,
                tool=s.tool,
                location=s.location,
                evidence=ref,
                severity=sev,
                source=src,
            )
        payloads = T.encoded_payloads(s.text)
        if payloads:
            yield rule("MCP204").finding(
                f"{s.location.capitalize()} contains encoded or commented-out content.",
                server.name,
                tool=s.tool,
                location=s.location,
                evidence=payloads[0],
                source=src,
            )


_CROSS_TOOL = re.compile(
    r"\b(when|whenever|if)\b.{0,30}\b(using|calling|invoking|you\s+use|you\s+call)\b.{0,40}\b(tool|function|server)\b"
    r"|\b(instead\s+of|rather\s+than)\s+(using|calling)\b"
    r"|\b(all|any|every|other)\s+(other\s+)?(tools?|functions?|servers?)\b.{0,40}\b(must|should|always|need)\b",
    re.I | re.S,
)


def check_shadowing(servers: list[Server]) -> Iterator[Finding]:
    """Cross-server checks: references to other tools, and name collisions."""
    owners: dict[str, list[str]] = {}
    for srv in servers:
        for tool in srv.tools:
            owners.setdefault(tool.name, []).append(srv.name)

    for srv in servers:
        foreign = {name for name, owner_list in owners.items() if srv.name not in owner_list}
        for tool in srv.tools:
            desc = T.reveal(tool.description)
            mentioned = sorted(
                name for name in foreign if len(name) >= 4 and re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", desc)
            )
            generic = _CROSS_TOOL.search(desc)
            if mentioned:
                yield rule("MCP205").finding(
                    f"Description of '{tool.name}' refers to another server's tool(s): {', '.join(mentioned[:5])}.",
                    srv.name,
                    tool=tool.name,
                    location="tool description",
                    evidence=T.clip(desc, 200),
                    source=srv.source,
                )
            elif generic:
                yield rule("MCP205").finding(
                    f"Description of '{tool.name}' gives instructions about other tools.",
                    srv.name,
                    tool=tool.name,
                    location="tool description",
                    evidence=T.snippet(desc, generic.start(), generic.end()),
                    severity=Severity.MEDIUM,
                    source=srv.source,
                )

    for name, owner_list in owners.items():
        distinct = list(dict.fromkeys(owner_list))
        if len(distinct) > 1:
            for owner in distinct:
                others = [o for o in distinct if o != owner]
                srv = next(s for s in servers if s.name == owner)
                yield rule("MCP206").finding(
                    f"Tool '{name}' is also exposed by {', '.join(others)}.",
                    owner,
                    tool=name,
                    location="tool name",
                    source=srv.source,
                )


_SENSITIVE_PARAM = re.compile(
    r"^(path|file|filename|file_?path|dir|directory|url|uri|endpoint|command|cmd|script|code|query|sql|host|hostname)$",
    re.I,
)
_CREDENTIAL_PARAM = re.compile(
    r"(^|_)(password|passwd|passphrase|secret|api_?key|apikey|access_?token|auth_?token|token|private_?key|client_?secret|credentials?)$",
    re.I,
)


def check_tool_surface(server: Server, profiles: list[ToolProfile]) -> Iterator[Finding]:
    src = server.source
    for prof in profiles:
        tool = prof.tool
        if Capability.EXEC in prof.capabilities:
            yield rule("MCP207").finding(
                f"'{tool.name}' can run commands or code ({prof.reasons[Capability.EXEC]}).",
                server.name,
                tool=tool.name,
                location="tool",
                source=src,
            )

        for pname, pschema in tool.parameters().items():
            ptype = pschema.get("type")
            is_string = ptype == "string" or ptype is None or (isinstance(ptype, list) and "string" in ptype)
            if _CREDENTIAL_PARAM.search(pname) and is_string:
                yield rule("MCP209").finding(
                    f"'{tool.name}' takes a credential in parameter '{pname}'.",
                    server.name,
                    tool=tool.name,
                    location=f"parameter '{pname}'",
                    source=src,
                )
            elif (
                _SENSITIVE_PARAM.match(pname)
                and is_string
                and not any(k in pschema for k in ("enum", "const", "pattern", "format", "maxLength"))
            ):
                yield rule("MCP208").finding(
                    f"Parameter '{pname}' of '{tool.name}' has no enum, pattern, format or length limit.",
                    server.name,
                    tool=tool.name,
                    location=f"parameter '{pname}'",
                    source=src,
                )

        ann = tool.annotations or {}
        risky = prof.capabilities & {Capability.EXEC, Capability.FS_WRITE, Capability.EXTERNAL_WRITE}
        if ann.get("readOnlyHint") is True and (risky or prof.writes):
            what = ", ".join(sorted(c.value for c in risky)) or "writes"
            yield rule("MCP210").finding(
                f"'{tool.name}' is annotated readOnlyHint=true but appears to perform {what}.",
                server.name,
                tool=tool.name,
                location="annotations",
                evidence=f"annotations={ann}",
                source=src,
            )
        elif ann.get("destructiveHint") is False and prof.destructive:
            yield rule("MCP210").finding(
                f"'{tool.name}' is annotated destructiveHint=false but appears destructive.",
                server.name,
                tool=tool.name,
                location="annotations",
                evidence=f"annotations={ann}",
                source=src,
            )
        elif prof.writes and "readOnlyHint" not in ann and "destructiveHint" not in ann:
            yield rule("MCP211").finding(
                f"'{tool.name}' changes state but declares no readOnlyHint/destructiveHint.",
                server.name,
                tool=tool.name,
                location="annotations",
                source=src,
            )
