"""Output formats: text (terminal), JSON, Markdown and SARIF 2.1.0."""

from __future__ import annotations

import hashlib
import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import __version__
from .models import Finding, Severity
from .rules.catalog import RULES
from .scanner import ScanResult
from .tiers import TIER_DEFINITIONS, Assessment, Decision, Tier

REPO_URL = "https://github.com/BabaDee-code/mcp-server-security-scanner"

_SEV_COLOR = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
_DECISION_COLOR = {
    Decision.BLOCK: "\033[1;31m",
    Decision.SECURITY_REVIEW: "\033[1;33m",
    Decision.APPROVE_WITH_CONTROLS: "\033[36m",
    Decision.APPROVE: "\033[32m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"


def _display_path(path: str) -> str:
    if not path:
        return ""
    try:
        return Path(path).resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        home = str(Path.home())
        return "~" + path[len(home) :] if path.startswith(home) else path


def render_text(result: ScanResult, color: bool = False, verbose: bool = False) -> str:
    def c(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    out: list[str] = []
    n_tools = sum(len(a.server.tools) for a in result.assessments)
    out.append(c(_BOLD, f"MCP server security scan: {len(result.assessments)} server(s), {n_tools} tool(s)"))
    out.append("")
    for a in result.assessments:
        tier = a.tier.label + (" provisional" if a.provisional else "")
        out.append(f"{c(_BOLD, a.server.name)}  {tier}  ->  {c(_DECISION_COLOR[a.decision], a.decision.value.upper())}")
        out.append(c(_DIM, f"  why: {a.decision_reason}"))
        if a.server.source:
            out.append(c(_DIM, f"  source: {_display_path(a.server.source)}"))
        if a.server.spec and a.server.spec.launch_line():
            out.append(c(_DIM, f"  launch: {_short(a.server.spec.launch_line(), 100)}"))
        caps = ", ".join(sorted(cap.value for cap in a.capabilities)) or "none found"
        out.append(f"  capabilities: {caps}")
        out.append(f"  tier basis: {'; '.join(a.tier_reasons)}")
        for f in a.findings:
            sev = c(_SEV_COLOR[f.severity], f"{f.severity.label.upper():8}")
            where = f" [{f.tool}]" if f.tool else ""
            out.append(f"  {sev} {f.rule_id}{where} {f.message}")
            if f.evidence:
                out.append(c(_DIM, f"           evidence: {_short(f.evidence, 160)}"))
            if verbose:
                out.append(c(_DIM, f"           fix: {f.remediation}"))
        if verbose:
            out.append("  required controls:")
            out.extend(f"    - {ctl}" for ctl in a.controls)
        out.append("")
    counts = result.count_by_severity()
    decisions = result.count_by_decision()
    out.append(
        "Findings: " + ", ".join(f"{counts[s]} {s.label}" for s in sorted(Severity, reverse=True) if s != Severity.INFO)
    )
    out.append("Decisions: " + ", ".join(f"{decisions[d]} {d.value}" for d in Decision))
    for err in result.errors:
        out.append(c(_SEV_COLOR[Severity.HIGH], f"error: {err}"))
    return "\n".join(out) + "\n"


def _short(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def assessment_dict(a: Assessment) -> dict[str, Any]:
    spec = a.server.spec
    return {
        "server": a.server.name,
        "source": a.server.source,
        "launch": spec.launch_line() if spec else "",
        "transport": spec.transport if spec else "",
        "enumerated": a.server.enumerated,
        "tier": int(a.tier),
        "tier_label": a.tier.label,
        "tier_provisional": a.provisional,
        "tier_reasons": a.tier_reasons,
        "decision": a.decision.value,
        "decision_reason": a.decision_reason,
        "required_controls": a.controls,
        "capabilities": sorted(cap.value for cap in a.capabilities),
        "tools": [
            {
                "name": p.tool.name,
                "capabilities": sorted(cap.value for cap in p.capabilities),
                "fingerprint": p.tool.fingerprint(),
            }
            for p in a.profiles
        ],
        "findings": [f.to_dict() for f in a.findings],
    }


def render_json(result: ScanResult) -> str:
    counts = result.count_by_severity()
    doc = {
        "scanner": {"name": "mcp-server-security-scanner", "version": __version__},
        "inputs": result.inputs,
        "summary": {
            "servers": len(result.assessments),
            "findings": {s.label: counts[s] for s in Severity},
            "decisions": {d.value: n for d, n in result.count_by_decision().items()},
        },
        "servers": [assessment_dict(a) for a in result.assessments],
        "errors": result.errors,
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(result: ScanResult) -> str:
    out = ["# MCP server security scan", ""]
    out += ["| Server | Tier | Decision | Critical | High | Medium | Low |", "|---|---|---|---|---|---|---|"]
    for a in result.assessments:
        by = {s: sum(1 for f in a.findings if f.severity == s) for s in Severity}
        tier = a.tier.label + (" (provisional)" if a.provisional else "")
        out.append(
            f"| `{_md_escape(a.server.name)}` | {tier} | **{a.decision.value}** | "
            f"{by[Severity.CRITICAL]} | {by[Severity.HIGH]} | {by[Severity.MEDIUM]} | {by[Severity.LOW]} |"
        )
    for a in result.assessments:
        out += ["", f"## `{_md_escape(a.server.name)}`: {a.tier.label}, {a.decision.value}", ""]
        out.append(f"{a.decision_reason[0].upper()}{a.decision_reason[1:]}.")
        out.append("")
        out.append(f"- **Tier basis:** {'; '.join(a.tier_reasons)}")
        caps = ", ".join(sorted(cap.value for cap in a.capabilities)) or "none found"
        out.append(f"- **Capabilities:** {caps}")
        out.append(f"- **Required controls:** {'; '.join(a.controls)}")
        if a.findings:
            out += ["", "| Severity | Rule | Tool | Finding |", "|---|---|---|---|"]
            for f in a.findings:
                out.append(
                    f"| {f.severity.label} | {f.rule_id} | {_md_escape(f.tool) or '-'} | {_md_escape(f.message)} |"
                )
    out += ["", "## Tier model", ""]
    out += [f"- **{t.label}:** {TIER_DEFINITIONS[t]}" for t in Tier]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- SARIF ---

_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _camel(title: str) -> str:
    return "".join(w.capitalize() for w in re.findall(r"[A-Za-z0-9]+", title))


@lru_cache(maxsize=64)
def _file_lines(path: str) -> tuple[str, ...]:
    try:
        return tuple(Path(path).read_text(encoding="utf-8-sig").splitlines())
    except OSError:
        return ()


def _find_line(path: str, f: Finding) -> int:
    lines = _file_lines(path)
    if not lines:
        return 1
    needles: list[str] = []
    if f.tool:
        needles.append(f'"name": "{f.tool}"')
        needles.append(f'"{f.tool}"')
    short = f.server.rsplit("/", 1)[-1]
    if f.location.startswith(("env.", "headers.")):
        needles.append(f'"{f.location.split(".", 1)[1]}"')
    needles.append(f'"{short}"')
    # Search inside the server's block first, then anywhere.
    start = next((i for i, ln in enumerate(lines) if f'"{short}"' in ln), 0)
    for needle in needles:
        for i in range(start, len(lines)):
            if needle in lines[i]:
                return i + 1
    for needle in needles:
        for i, ln in enumerate(lines):
            if needle in ln:
                return i + 1
    return 1


def _artifact_uri(path: str) -> str:
    p = Path(path)
    try:
        return p.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return p.resolve().as_uri()


def render_sarif(result: ScanResult) -> str:
    rule_ids = sorted(RULES)
    rules = []
    for rid in rule_ids:
        r = RULES[rid]
        rules.append(
            {
                "id": r.id,
                "name": _camel(r.title),
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.description},
                "help": {
                    "text": f"{r.description}\n\nRemediation: {r.remediation}",
                    "markdown": f"{r.description}\n\n**Remediation:** {r.remediation}"
                    + ("".join(f"\n\n- {ref}" for ref in r.references)),
                },
                "helpUri": f"{REPO_URL}/blob/main/docs/rules.md#{r.id.lower()}",
                "defaultConfiguration": {"level": _LEVEL[r.severity]},
                "properties": {
                    "tags": ["security", "mcp", r.category],
                    "security-severity": _SECURITY_SEVERITY[r.severity],
                    "precision": "medium",
                },
            }
        )
    index = {rid: i for i, rid in enumerate(rule_ids)}
    results = []
    for a in result.assessments:
        for f in a.findings:
            where = f"{f.server}" + (f" / {f.tool}" if f.tool else "")
            res: dict[str, Any] = {
                "ruleId": f.rule_id,
                "ruleIndex": index[f.rule_id],
                "level": _LEVEL[f.severity],
                "message": {"text": f"[{where}] {f.message}" + (f" Evidence: {f.evidence}" if f.evidence else "")},
                "partialFingerprints": {
                    "mcpScanFinding/v1": hashlib.sha256(
                        "|".join([f.rule_id, f.server, f.tool, f.location]).encode()
                    ).hexdigest()
                },
                "properties": {
                    "security-severity": _SECURITY_SEVERITY[f.severity],
                    "server": f.server,
                    "tool": f.tool,
                    "tier": int(a.tier),
                    "decision": a.decision.value,
                },
            }
            logical = [{"name": f.server, "kind": "module"}]
            if f.tool:
                logical.append({"name": f.tool, "kind": "function", "fullyQualifiedName": f"{f.server}.{f.tool}"})
            location: dict[str, Any] = {"logicalLocations": logical}
            if f.source and os.path.isfile(f.source):
                location["physicalLocation"] = {
                    "artifactLocation": {"uri": _artifact_uri(f.source)},
                    "region": {"startLine": _find_line(f.source, f)},
                }
            res["locations"] = [location]
            results.append(res)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-server-security-scanner",
                        "semanticVersion": __version__,
                        "informationUri": REPO_URL,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


RENDERERS = {
    "json": render_json,
    "sarif": render_sarif,
    "markdown": render_markdown,
}
