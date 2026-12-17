from __future__ import annotations

from pathlib import Path

import pytest

from mcp_scanner.loaders import (
    LoadError,
    discover,
    load_client_config,
    load_manifest,
    load_path,
    merge,
    read_json,
    strip_jsonc,
)

from .conftest import EXAMPLES


def test_strip_jsonc_keeps_strings_and_removes_comments():
    text = '{\n // comment\n "a": "http://x//y", /* block */ "b": [1, 2,],\n}'
    assert strip_jsonc(text) == '{\n \n "a": "http://x//y",  "b": [1, 2]\n}'


def test_strip_jsonc_handles_escaped_quotes():
    assert strip_jsonc('{"a": "say \\"hi\\" // not a comment",}') == '{"a": "say \\"hi\\" // not a comment"}'


def test_read_json_falls_back_to_jsonc(tmp_path: Path):
    p = tmp_path / "mcp.json"
    p.write_text('{"servers": {"x": {"command": "node",},}, // trailing\n}')
    assert read_json(p) == {"servers": {"x": {"command": "node"}}}


def test_read_json_reports_bad_json(tmp_path: Path):
    p = tmp_path / "bad.json"
    p.write_text("{nope")
    with pytest.raises(LoadError, match="not valid JSON"):
        read_json(p)


def test_claude_desktop_config():
    servers = load_client_config(EXAMPLES / "claude_desktop_config.json")
    by_name = {s.name: s for s in servers}
    assert {"filesystem", "github", "shell", "docker-tools", "weather", "fetch", "notes"} <= set(by_name)
    gh = by_name["github"].spec
    assert gh.command == "npx" and gh.env["GITHUB_PERSONAL_ACCESS_TOKEN"].startswith("ghp_")
    assert by_name["weather"].spec.transport == "http"
    assert by_name["shell"].spec.auto_approve == ["run_command"]


def test_vscode_jsonc_config():
    servers = load_path(EXAMPLES / ".vscode-mcp.json")
    by_name = {s.name: s.spec for s in servers}
    assert by_name["jira"].transport == "http"
    assert by_name["jira"].headers["Authorization"] == "Bearer ${input:jira-token}"
    assert by_name["postgres-readonly"].command == "docker"


def test_vscode_settings_and_claude_json_projects(write_json):
    p = write_json("settings.json", {"mcp": {"servers": {"a": {"command": "x"}}}})
    assert [s.name for s in load_path(p)] == ["a"]
    p = write_json(
        ".claude.json",
        {
            "mcpServers": {"g": {"command": "y"}},
            "projects": {
                "/home/me/proj": {"mcpServers": {"p": {"type": "sse", "url": "https://h/sse"}}},
                "/home/me/empty": {"mcpServers": {}},
            },
        },
    )
    servers = {s.name: s.spec for s in load_path(p)}
    assert set(servers) == {"g", "proj/p"}
    assert servers["proj/p"].transport == "sse"


def test_gemini_trust_means_auto_approve_all(write_json):
    p = write_json("settings.json", {"mcpServers": {"x": {"command": "x", "trust": True}}})
    assert load_path(p)[0].spec.auto_approve == ["*"]


@pytest.mark.parametrize(
    "data",
    [
        {"tools": [{"name": "a"}]},
        {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "a"}]}},
        [{"name": "a"}],
    ],
)
def test_manifest_shapes(write_json, data):
    p = write_json("thing.tools.json", data)
    [srv] = load_manifest(p)
    assert srv.name == "thing" and srv.enumerated and [t.name for t in srv.tools] == ["a"]


def test_multi_server_manifest(write_json):
    p = write_json("all.json", {"servers": {"a": {"tools": [{"name": "t"}]}, "b": {"tools": []}}})
    assert [s.name for s in load_path(p)] == ["a", "b"]


def test_manifest_with_prompts_and_instructions(write_json):
    p = write_json(
        "m.json",
        {
            "server": "srv",
            "instructions": "be nice",
            "tools": [],
            "prompts": [{"name": "p", "description": "d"}],
            "serverInfo": {"name": "s"},
        },
    )
    [srv] = load_path(p)
    assert srv.instructions == "be nice" and srv.prompts[0].description == "d" and srv.server_info == {"name": "s"}


def test_unknown_file_is_rejected(write_json):
    with pytest.raises(LoadError, match="not an MCP client config"):
        load_path(write_json("x.json", {"hello": 1}))


def test_merge_attaches_manifest_to_config():
    servers = load_path(EXAMPLES / "claude_desktop_config.json") + load_path(
        EXAMPLES / "manifests" / "shell.tools.json"
    )
    merged = {s.name: s for s in merge(servers)}
    assert merged["shell"].enumerated and merged["shell"].spec is not None
    assert merged["shell"].tools[0].name == "run_command"
    assert not merged["github"].enumerated


def test_merge_keeps_unmatched_manifest(write_json):
    servers = load_path(write_json("other.tools.json", {"tools": [{"name": "x"}]}))
    assert [s.name for s in merge(servers)] == ["other"]


def test_discover_finds_project_configs(tmp_path: Path):
    home = tmp_path / "home"
    cwd = tmp_path / "proj"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text('{"mcpServers": {"a": {"command": "x"}}}')
    (cwd / ".vscode").mkdir(parents=True)
    (cwd / ".vscode" / "mcp.json").write_text('{"servers": {"b": {"command": "y"}}}')
    (cwd / ".mcp.json").write_text("not json")
    found = discover(home=home, cwd=cwd)
    assert home / ".cursor" / "mcp.json" in found
    assert cwd / ".vscode" / "mcp.json" in found
    assert cwd / ".mcp.json" not in found
