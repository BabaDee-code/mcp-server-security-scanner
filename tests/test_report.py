from __future__ import annotations

import json

import pytest

from mcp_scanner.loaders import load_path, merge
from mcp_scanner.report import render_json, render_markdown, render_sarif, render_text
from mcp_scanner.rules.catalog import RULES
from mcp_scanner.scanner import scan

from .conftest import EXAMPLES


@pytest.fixture(scope="module")
def result():
    servers = []
    for p in [EXAMPLES / "claude_desktop_config.json", *sorted((EXAMPLES / "manifests").glob("*.json"))]:
        servers.extend(load_path(p))
    res = scan(merge(servers))
    res.inputs = ["examples"]
    return res


def test_example_decisions(result):
    by_name = {a.server.name: a for a in result.assessments}
    assert by_name["weather"].decision.value == "block"
    assert by_name["shell"].tier == 4 and by_name["shell"].decision.value == "security-review"
    assert by_name["filesystem"].tier == 4
    assert by_name["github"].tier == 3
    assert by_name["fetch"].tier == 2 and by_name["fetch"].decision.value == "approve"
    assert by_name["notes"].tier == 1 and by_name["notes"].decision.value == "approve"
    assert by_name["docker-tools"].provisional


def test_text_report(result):
    text = render_text(result)
    assert text.startswith("MCP server security scan:")
    assert "weather  Tier 2 (Moderate)  ->  BLOCK" in text
    assert "\033[" not in text
    assert "ghp_EXAMPLE" not in text  # secrets are redacted in evidence
    colored = render_text(result, color=True, verbose=True)
    assert "\033[" in colored and "fix:" in colored and "controls:" in colored


def test_json_report(result):
    doc = json.loads(render_json(result))
    assert doc["summary"]["servers"] == len(result.assessments)
    assert doc["summary"]["decisions"]["block"] == 1
    weather = next(s for s in doc["servers"] if s["server"] == "weather")
    assert {f["rule_id"] for f in weather["findings"]} >= {"MCP201", "MCP202", "MCP203"}
    assert all(t["fingerprint"].startswith("sha256:") for t in weather["tools"])
    assert "ghp_EXAMPLEdoNotUse" not in json.dumps(doc)


def test_markdown_report(result):
    md = render_markdown(result)
    assert md.startswith("# MCP server security scan")
    assert "| `weather` | Tier 2 (Moderate) | **block** |" in md
    assert "## Tier model" in md


def test_sarif_report(result):
    doc = json.loads(render_sarif(result))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == sorted(RULES)
    assert all(float(r["properties"]["security-severity"]) > 0 for r in rules)
    assert run["results"], "expected findings"
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in {"error", "warning", "note"}
        assert len(res["partialFingerprints"]["mcpScanFinding/v1"]) == 64
    located = [r for r in run["results"] if "physicalLocation" in r["locations"][0]]
    assert located
    assert all(r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1 for r in located)


def test_sarif_points_at_the_right_line(result):
    doc = json.loads(render_sarif(result))
    config = (EXAMPLES / "claude_desktop_config.json").read_text().splitlines()
    for res in doc["runs"][0]["results"]:
        if res["ruleId"] != "MCP101":
            continue
        loc = res["locations"][0]["physicalLocation"]
        if loc["artifactLocation"]["uri"].endswith("claude_desktop_config.json"):
            assert "GITHUB_PERSONAL_ACCESS_TOKEN" in config[loc["region"]["startLine"] - 1]
            break
    else:
        pytest.fail("no MCP101 result located in the example config")


def test_rule_catalog_is_documented():
    docs = (EXAMPLES.parent / "docs" / "rules.md").read_text(encoding="utf-8")
    for rid, rule in RULES.items():
        assert f'<a id="{rid.lower()}"></a>' in docs, rid
        assert rule.title and rule.remediation and rule.description


def test_rules_doc_is_current():
    from mcp_scanner.cli import rules_markdown

    docs = (EXAMPLES.parent / "docs" / "rules.md").read_text(encoding="utf-8")
    assert docs == rules_markdown(), "regenerate with: mcp-scan rules -f markdown > docs/rules.md"
