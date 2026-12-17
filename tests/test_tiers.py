from __future__ import annotations

from mcp_scanner.models import Finding, Severity
from mcp_scanner.scanner import scan
from mcp_scanner.tiers import Decision, Tier, controls_for, decide

from .conftest import server, stdio, tool


def assess(srv):
    [a] = scan([srv]).assessments
    return a


def test_read_only_local_server_is_tier_1_and_approved():
    a = assess(server(tools=[tool("get_time", "Get the current time.", readOnlyHint=True)]))
    assert a.tier == Tier.LOW and a.decision == Decision.APPROVE and not a.provisional


def test_network_read_is_tier_2():
    t = tool("fetch", "Fetches a URL.", {"url": {"type": "string", "format": "uri"}}, readOnlyHint=True)
    assert assess(server(tools=[t])).tier == Tier.MODERATE


def test_write_is_tier_3_with_controls():
    t = tool(
        "write_file",
        "Write a file.",
        {"path": {"type": "string", "pattern": "^/srv/"}},
        readOnlyHint=False,
        destructiveHint=True,
    )
    a = assess(server(tools=[t]))
    assert a.tier == Tier.HIGH and a.decision == Decision.APPROVE_WITH_CONTROLS
    assert "Human approval before write or destructive tools run" in a.controls


def test_exec_is_tier_4_and_needs_review():
    a = assess(
        server(
            tools=[
                tool(
                    "run_command",
                    "Execute a shell command.",
                    {"command": {"type": "string", "maxLength": 1000}},
                    destructiveHint=True,
                )
            ]
        )
    )
    assert a.tier == Tier.CRITICAL and a.decision == Decision.SECURITY_REVIEW


def test_credentials_plus_network_is_tier_4():
    a = assess(
        server(
            tools=[
                tool("get_secret", "Retrieve a secret from the vault.", readOnlyHint=True),
                tool("fetch", "Fetches a URL.", {"url": {"type": "string", "format": "uri"}}),
            ]
        )
    )
    assert a.tier == Tier.CRITICAL


def test_broad_scope_with_write_is_tier_4():
    spec = stdio(command="node", args=["fs.js", "/"])
    t = tool("write_file", "Write a file.", destructiveHint=True)
    a = assess(server(spec=spec, tools=[t]))
    assert a.tier == Tier.CRITICAL
    assert "can write anywhere in the home directory or disk" in a.tier_reasons


def test_auto_approve_only_raises_tier_for_risky_tools():
    spec = stdio(command="node", args=["x.js"], auto_approve=["*"])
    assert assess(server(spec=spec, tools=[tool("get_time", "Get the time.", readOnlyHint=True)])).tier == Tier.LOW
    spec = stdio(command="node", args=["x.js"], auto_approve=["send_email"])
    a = assess(
        server(
            spec=spec,
            tools=[
                tool(
                    "send_email", "Send an email.", {"to": {"type": "string", "format": "email"}}, destructiveHint=False
                )
            ],
        )
    )
    assert a.tier == Tier.HIGH


def test_unenumerated_server_is_provisional_and_uses_package_hints():
    a = assess(
        server(spec=stdio(command="npx", args=["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/srv"]))
    )
    assert a.provisional and a.tier == Tier.HIGH
    assert any("server-filesystem" in r for r in a.tier_reasons)
    a = assess(server(spec=stdio(command="/opt/unknown-server")))
    assert a.provisional and a.tier == Tier.MODERATE
    assert a.decision == Decision.APPROVE_WITH_CONTROLS
    assert "not enumerated" in a.decision_reason


def test_remote_transport_is_at_least_tier_2():
    spec = stdio(command="", url="https://mcp.example.com/mcp", transport="http")
    assert assess(server(spec=spec, tools=[tool("get_time", "Get the time.", readOnlyHint=True)])).tier == Tier.MODERATE


def f(sev, rule_id="MCP999"):
    return Finding(rule_id, "t", sev, "m", "s")


def test_decide_precedence():
    assert decide(Tier.LOW, [f(Severity.CRITICAL)])[0] == Decision.BLOCK
    assert decide(Tier.LOW, [f(Severity.HIGH)])[0] == Decision.SECURITY_REVIEW
    assert decide(Tier.CRITICAL, [])[0] == Decision.SECURITY_REVIEW
    assert decide(Tier.HIGH, [f(Severity.MEDIUM)])[0] == Decision.APPROVE_WITH_CONTROLS
    assert decide(Tier.LOW, [f(Severity.MEDIUM)])[0] == Decision.APPROVE_WITH_CONTROLS
    assert decide(Tier.LOW, [f(Severity.LOW)])[0] == Decision.APPROVE
    # Not being in the registry is a governance fact, not a reason to block.
    assert decide(Tier.LOW, [f(Severity.MEDIUM, "MCP301")])[0] == Decision.APPROVE


def test_controls_are_cumulative():
    assert len(controls_for(Tier.LOW)) < len(controls_for(Tier.MODERATE)) < len(controls_for(Tier.CRITICAL))
    assert set(controls_for(Tier.LOW)) <= set(controls_for(Tier.CRITICAL))


def test_disabled_servers_are_skipped_unless_asked():
    srv = server(spec=stdio(command="node", disabled=True))
    assert scan([srv]).assessments == []
    assert len(scan([srv], include_disabled=True).assessments) == 1


def test_examples_end_to_end():
    from mcp_scanner.loaders import load_path, merge

    from .conftest import EXAMPLES

    servers = load_path(EXAMPLES / "claude_desktop_config.json")
    for m in sorted((EXAMPLES / "manifests").glob("*.json")):
        servers += load_path(m)
    result = scan(merge(servers))
    by = {a.server.name: a for a in result.assessments}
    assert by["weather"].decision == Decision.BLOCK
    assert by["shell"].tier == Tier.CRITICAL
    assert by["notes"].decision == Decision.APPROVE and by["notes"].tier == Tier.LOW
    assert by["fetch"].decision == Decision.APPROVE
    assert by["github"].decision == Decision.SECURITY_REVIEW  # hardcoded token
    assert by["docker-tools"].provisional
