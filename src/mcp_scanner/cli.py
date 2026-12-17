"""Command-line interface: ``mcp-scan scan | probe | approve | proxy | rules | tiers``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .loaders import LoadError, discover, load_path, merge
from .models import Server, Severity
from .policy import PolicyError, load_policy
from .probe import ProbeError, probe_spec, surface_to_manifest
from .proxy import AuditLog, PolicyProxy
from .registry import Registry, RegistryError, approve, dump_registry, load_registry
from .report import RENDERERS, render_text
from .rules.catalog import RULES
from .scanner import ScanResult, scan
from .tiers import TIER_DEFINITIONS, Decision, Tier, controls_for

EXIT_OK = 0
EXIT_POLICY = 1
EXIT_USAGE = 2

_FAIL_ON = ["never", "low", "medium", "high", "critical"]


def _load_inputs(paths: list[str], use_discover: bool) -> tuple[list[Server], list[str], list[str]]:
    files = [Path(p) for p in paths]
    if use_discover:
        files += [p for p in discover() if p not in files]
    servers: list[Server] = []
    errors: list[str] = []
    used: list[str] = []
    for f in files:
        try:
            servers.extend(load_path(f))
            used.append(str(f))
        except LoadError as exc:
            errors.append(str(exc))
    return merge(servers), used, errors


def _probe_all(servers: list[Server], timeout: float, errors: list[str]) -> list[Server]:
    out: list[Server] = []
    for s in servers:
        if s.spec is None or s.enumerated or s.spec.disabled:
            out.append(s)
            continue
        try:
            print(f"probing {s.name} …", file=sys.stderr)
            out.append(probe_spec(s.spec, timeout))
        except ProbeError as exc:
            errors.append(f"probe {s.name}: {exc}")
            out.append(s)
    return out


def _write(text: str, output: str | None) -> None:
    if output and output != "-":
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _exit_code(result: ScanResult, fail_on: str, fail_on_decision: str | None) -> int:
    if fail_on != "never":
        threshold = Severity.parse(fail_on)
        if any(f.severity >= threshold for f in result.findings):
            return EXIT_POLICY
    if fail_on_decision:
        order = [d.value for d in Decision]
        cut = order.index(fail_on_decision)
        if any(order.index(a.decision.value) >= cut for a in result.assessments):
            return EXIT_POLICY
    return EXIT_OK


def cmd_scan(args: argparse.Namespace) -> int:
    if not args.paths and not args.discover:
        print("mcp-scan scan: give config or manifest paths, or --discover", file=sys.stderr)
        return EXIT_USAGE
    servers, used, errors = _load_inputs(args.paths, args.discover)
    if args.probe:
        servers = _probe_all(servers, args.timeout, errors)
    registry: Registry | None = None
    if args.registry:
        try:
            registry = load_registry(Path(args.registry))
        except RegistryError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_USAGE
    if not servers:
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        print("no MCP servers found", file=sys.stderr)
        return EXIT_USAGE if errors else EXIT_OK
    result = scan(servers, registry, include_disabled=args.include_disabled)
    result.inputs = used
    result.errors = errors
    if args.format == "text":
        color = args.color == "always" or (
            args.color == "auto" and sys.stdout.isatty() and not os.environ.get("NO_COLOR") and not args.output
        )
        text = render_text(result, color=color, verbose=args.verbose)
    else:
        text = RENDERERS[args.format](result)
    _write(text, args.output)
    return _exit_code(result, args.fail_on, args.fail_on_decision)


def cmd_probe(args: argparse.Namespace) -> int:
    from .models import ServerSpec

    if args.url:
        spec = ServerSpec(
            name=args.name,
            transport="http",
            url=args.url,
            headers=dict(h.split(":", 1) for h in args.header) if args.header else {},
        )
    else:
        command = args.command[1:] if args.command[:1] == ["--"] else args.command
        if not command:
            print("mcp-scan probe: give --url or a command after --", file=sys.stderr)
            return EXIT_USAGE
        spec = ServerSpec(name=args.name, command=command[0], args=command[1:])
    try:
        surface = probe_spec(spec, args.timeout)
    except ProbeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_POLICY
    _write(json.dumps(surface_to_manifest(surface), indent=2, ensure_ascii=False) + "\n", args.output)
    return EXIT_OK


def cmd_approve(args: argparse.Namespace) -> int:
    servers, _, errors = _load_inputs(args.paths, False)
    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    if errors:
        return EXIT_USAGE
    reg_path = Path(args.registry)
    try:
        registry = load_registry(reg_path) if reg_path.exists() else Registry(path=reg_path)
    except RegistryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    result = scan(servers)
    wanted = set(args.server or [])
    approved = 0
    for a in result.assessments:
        if wanted and a.server.name not in wanted:
            continue
        if a.decision == Decision.BLOCK and not args.force:
            print(
                f"skip {a.server.name}: decision is BLOCK ({a.decision_reason}); use --force to record anyway",
                file=sys.stderr,
            )
            continue
        if not a.server.enumerated:
            print(
                f"warning: {a.server.name}: tools not enumerated, so no tool hashes are pinned "
                "(scan a manifest or use --probe first)",
                file=sys.stderr,
            )
        approve(
            registry,
            a.server,
            tier=int(a.tier),
            decision=a.decision.value,
            owner=args.owner or "",
            approved_by=args.approved_by or "",
        )
        approved += 1
        print(
            f"approved {a.server.name}: {a.tier.label}, {a.decision.value}, {len(a.server.tools)} tool(s) pinned",
            file=sys.stderr,
        )
    missing = wanted - {a.server.name for a in result.assessments}
    for name in sorted(missing):
        print(f"error: no server named {name!r} in the inputs", file=sys.stderr)
    if approved:
        reg_path.write_text(dump_registry(registry), encoding="utf-8")
    return EXIT_USAGE if missing else EXIT_OK


def cmd_proxy(args: argparse.Namespace) -> int:
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        print("mcp-scan proxy: give the server command after --", file=sys.stderr)
        return EXIT_USAGE
    try:
        policy = load_policy(Path(args.policy))
    except PolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    stream = open(args.audit_log, "a", encoding="utf-8") if args.audit_log else sys.stderr  # noqa: SIM115
    try:
        proxy = PolicyProxy(policy, AuditLog(stream, policy.server or Path(command[0]).name))
        return proxy.run(command)
    finally:
        if stream is not sys.stderr:
            stream.close()


def cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(
            json.dumps(
                [
                    {
                        "id": r.id,
                        "title": r.title,
                        "severity": r.severity.label,
                        "category": r.category,
                        "description": r.description,
                        "remediation": r.remediation,
                    }
                    for r in RULES.values()
                ],
                indent=2,
            )
        )
        return EXIT_OK
    if args.format == "markdown":
        sys.stdout.write(rules_markdown())
        return EXIT_OK
    for r in RULES.values():
        print(f"{r.id}  {r.severity.label:8}  {r.category:18}  {r.title}")
    return EXIT_OK


def rules_markdown() -> str:
    """The rule reference in docs/rules.md, generated from the catalog."""
    out = [
        "# Detection rules",
        "",
        "<!-- Generated by `mcp-scan rules -f markdown > docs/rules.md`. Do not edit by hand. -->",
        "",
        "Severity is the default; some rules raise or lower it based on what they find.",
        "",
        "| Rule | Severity | Category | Title |",
        "|---|---|---|---|",
    ]
    out += [f"| [{r.id}](#{r.id.lower()}) | {r.severity.label} | {r.category} | {r.title} |" for r in RULES.values()]
    for r in RULES.values():
        out += ["", f'<a id="{r.id.lower()}"></a>', "", f"## {r.id}: {r.title}", ""]
        out += [f"**Default severity:** {r.severity.label}. **Category:** {r.category}.", ""]
        out += [r.description, "", f"**Fix:** {r.remediation}"]
        if r.references:
            out += ["", "**References:**", ""] + [f"- {ref}" for ref in r.references]
    return "\n".join(out) + "\n"


def cmd_tiers(args: argparse.Namespace) -> int:
    for t in Tier:
        print(f"{t.label}: {TIER_DEFINITIONS[t]}")
        for c in controls_for(t):
            print(f"  - {c}")
        print()
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-scan",
        description="Vet MCP servers before approval, assign risk tiers, and enforce the approval at runtime.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan client configs and tool manifests")
    s.add_argument("paths", nargs="*", help="MCP client config files or tool manifest JSON files")
    s.add_argument("--discover", action="store_true", help="also scan well-known client config locations")
    s.add_argument(
        "--probe", action="store_true", help="start each configured server to list its tools (runs the server's code)"
    )
    s.add_argument("--timeout", type=float, default=20.0, help="probe timeout per request, seconds")
    s.add_argument("--registry", help="approved registry TOML to check against")
    s.add_argument("-f", "--format", choices=["text", "json", "sarif", "markdown"], default="text")
    s.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    s.add_argument(
        "--fail-on",
        choices=_FAIL_ON,
        default="high",
        help="exit 1 if any finding is at or above this severity (default: high)",
    )
    s.add_argument(
        "--fail-on-decision",
        choices=[d.value for d in Decision],
        help="exit 1 if any server's decision is this or stricter",
    )
    s.add_argument("--include-disabled", action="store_true", help="also scan servers marked disabled")
    s.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    s.add_argument("-v", "--verbose", action="store_true", help="show remediation and required controls")
    s.set_defaults(func=cmd_scan)

    pr = sub.add_parser("probe", help="start or connect to one server and write its tool manifest")
    pr.add_argument("--name", required=True, help="server name to record in the manifest")
    pr.add_argument("--url", help="Streamable HTTP endpoint instead of a command")
    pr.add_argument("--header", action="append", help="HTTP header 'Name: value' (repeatable)")
    pr.add_argument("--timeout", type=float, default=20.0)
    pr.add_argument("-o", "--output", help="write the manifest here (default stdout)")
    pr.add_argument("command", nargs=argparse.REMAINDER, help="-- server command and arguments")
    pr.set_defaults(func=cmd_probe)

    ap = sub.add_parser("approve", help="record servers in the approved registry and pin their tools")
    ap.add_argument("paths", nargs="+", help="configs and manifests describing the servers")
    ap.add_argument("--registry", required=True, help="registry TOML to create or update")
    ap.add_argument("--server", action="append", help="only approve this server (repeatable)")
    ap.add_argument("--owner", help="team that owns the server")
    ap.add_argument("--approved-by", help="who approved it")
    ap.add_argument("--force", action="store_true", help="record even servers whose decision is block")
    ap.set_defaults(func=cmd_approve)

    px = sub.add_parser("proxy", help="run a stdio server behind a tool policy with audit logging")
    px.add_argument("--policy", required=True, help="policy TOML")
    px.add_argument("--audit-log", help="append JSON lines here (default stderr)")
    px.add_argument("command", nargs=argparse.REMAINDER, help="-- server command and arguments")
    px.set_defaults(func=cmd_proxy)

    r = sub.add_parser("rules", help="list detection rules")
    r.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    r.set_defaults(func=cmd_rules)

    t = sub.add_parser("tiers", help="print the risk tier model and required controls")
    t.set_defaults(func=cmd_tiers)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except BrokenPipeError:
        return EXIT_OK
