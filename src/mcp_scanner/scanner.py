"""Run every check over a set of servers and assign tiers and decisions."""

from __future__ import annotations

from dataclasses import dataclass, field

from .capabilities import profile_tool
from .models import Finding, Server, Severity
from .registry import Registry, check_registry
from .rules.config_rules import CONFIG_CHECKS
from .rules.tool_rules import check_poisoning, check_shadowing, check_tool_surface
from .tiers import Assessment, Decision, compute_tier, decide


@dataclass
class ScanResult:
    assessments: list[Assessment] = field(default_factory=list)
    inputs: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def findings(self) -> list[Finding]:
        return [f for a in self.assessments for f in a.findings]

    def count_by_severity(self) -> dict[Severity, int]:
        counts = {s: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    def count_by_decision(self) -> dict[Decision, int]:
        counts = {d: 0 for d in Decision}
        for a in self.assessments:
            counts[a.decision] += 1
        return counts


_SEVERITY_ORDER = {s: i for i, s in enumerate(sorted(Severity, reverse=True))}


def scan(servers: list[Server], registry: Registry | None = None, include_disabled: bool = False) -> ScanResult:
    active = [s for s in servers if include_disabled or not (s.spec and s.spec.disabled)]
    shadow = list(check_shadowing([s for s in active if s.enumerated]))
    result = ScanResult()
    for server in active:
        profiles = [profile_tool(t) for t in server.tools]
        findings: list[Finding] = []
        for check in CONFIG_CHECKS:
            findings.extend(check(server))
        findings.extend(check_poisoning(server))
        findings.extend(check_tool_surface(server, profiles))
        findings.extend(f for f in shadow if f.server == server.name)

        tier, reasons, caps, provisional = compute_tier(server, profiles, findings)
        if registry is not None:
            findings.extend(check_registry(server, int(tier), registry))
        findings = _dedupe(findings)
        findings.sort(key=lambda f: (_SEVERITY_ORDER[f.severity], f.rule_id, f.tool, f.location))
        decision, why = decide(tier, findings, provisional)
        result.assessments.append(
            Assessment(
                server=server,
                tier=tier,
                tier_reasons=reasons,
                capabilities=caps,
                profiles=profiles,
                findings=findings,
                decision=decision,
                decision_reason=why,
                provisional=provisional,
            )
        )
    result.assessments.sort(key=lambda a: (-int(a.tier), a.server.name))
    return result


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str, str]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.tool, f.location, f.message)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out
