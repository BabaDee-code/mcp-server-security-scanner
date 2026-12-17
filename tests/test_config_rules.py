from __future__ import annotations

import pytest

from mcp_scanner.models import Severity
from mcp_scanner.rules.config_rules import (
    check_auto_approve,
    check_broad_scope,
    check_container_privileges,
    check_pinning,
    check_secrets,
    check_shell_launch,
    check_transport,
    redact,
)

from .conftest import server, stdio


def ids(findings):
    return [f.rule_id for f in findings]


# ---- MCP101 secrets ----------------------------------------------------------


@pytest.mark.parametrize(
    "env",
    [
        {"GITHUB_TOKEN": "ghp_" + "A1b2C3d4" * 5},
        {"OPENAI_API_KEY": "sk-proj-" + "x" * 30},
        {"ANTHROPIC_API_KEY": "sk-ant-api03-" + "y" * 30},
        {"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"},
        {"DB_PASSWORD": "correct-horse-battery"},
        {"DATABASE_URL": "postgres://admin:hunter22@db.internal:5432/app"},
    ],
)
def test_secret_in_env_is_flagged(env):
    findings = list(check_secrets(server(spec=stdio(env=env))))
    assert ids(findings) == ["MCP101"]
    assert findings[0].location.startswith("env.")
    assert next(iter(env.values())) not in findings[0].evidence  # redacted


@pytest.mark.parametrize(
    "value",
    [
        "${GITHUB_TOKEN}",
        "${env:GITHUB_TOKEN}",
        "${input:gh-token}",
        "<your-token>",
        "your_token_here",
        "",
        "op://vault/github/token",
        "changeme",
        "$TOKEN",
        "%TOKEN%",
        "****",
    ],
)
def test_placeholders_are_not_secrets(value):
    assert list(check_secrets(server(spec=stdio(env={"GITHUB_TOKEN": value})))) == []


def test_non_secret_env_names_are_ignored():
    spec = stdio(env={"LOG_LEVEL": "debug-verbose-mode", "ALLOWED_DIRS": "/srv/projects/team-a"})
    assert list(check_secrets(server(spec=spec))) == []


def test_secret_in_args_and_headers_and_url():
    spec = stdio(args=["--api-key", "abcd1234efgh5678ijkl", "--token=zyxw9876vuts5432"])
    assert ids(check_secrets(server(spec=spec))) == ["MCP101", "MCP101"]
    spec = stdio(
        command="",
        url="https://api.example.com/mcp?api_key=abcdef1234567890",
        headers={"Authorization": "Bearer abcdef1234567890abcdef"},
    )
    found = list(check_secrets(server(spec=spec)))
    assert sorted(f.location for f in found) == ["headers.Authorization", "url"]


def test_interpolated_header_is_fine():
    spec = stdio(command="", url="https://x/mcp", headers={"Authorization": "Bearer ${input:token}"})
    assert list(check_secrets(server(spec=spec))) == []


def test_redact():
    assert redact("short") == "****"
    assert redact("ghp_abcdefghijklmnop") == "ghp_…op (20 chars)"


# ---- MCP102 pinning ------------------------------------------------------------


@pytest.mark.parametrize(
    "command,args,pinned",
    [
        ("npx", ["-y", "@modelcontextprotocol/server-filesystem", "/srv"], False),
        ("npx", ["-y", "@modelcontextprotocol/server-filesystem@latest"], False),
        ("npx", ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/srv"], True),
        ("npx", ["mcp-remote@0.1.29", "https://x"], True),
        ("npx", ["mcp-remote", "https://x"], False),
        ("npx.cmd", ["-y", "some-server@^1.2.0"], False),
        ("npm", ["exec", "some-server@1.2.3"], True),
        ("bunx", ["some-server"], False),
        ("uvx", ["mcp-server-fetch"], False),
        ("uvx", ["mcp-server-fetch==2025.4.7"], True),
        ("uvx", ["--from", "mcp-server-git==1.0.0", "mcp-server-git"], True),
        ("uvx", ["--from", "git+https://github.com/x/y", "y"], False),
        ("uvx", ["--from", "git+https://github.com/x/y@" + "a" * 40, "y"], True),
        ("pipx", ["run", "some-server"], False),
        ("uv", ["tool", "run", "some-server==2.0"], True),
        ("node", ["/opt/server/index.js"], True),
        ("/usr/local/bin/my-server", [], True),
    ],
)
def test_pinning(command, args, pinned):
    findings = list(check_pinning(server(spec=stdio(command=command, args=args))))
    assert (findings == []) is pinned, findings


@pytest.mark.parametrize(
    "args,severity",
    [
        (["run", "-i", "--rm", "ghcr.io/org/img"], Severity.MEDIUM),
        (["run", "-i", "--rm", "-e", "X=1", "ghcr.io/org/img:latest"], Severity.MEDIUM),
        (["run", "-i", "--rm", "ghcr.io/org/img:1.4.2"], Severity.LOW),
        (["run", "-i", "--rm", "localhost:5000/img@sha256:" + "a" * 64], None),
    ],
)
def test_docker_image_pinning(args, severity):
    findings = list(check_pinning(server(spec=stdio(command="docker", args=args))))
    if severity is None:
        assert findings == []
    else:
        assert [f.severity for f in findings] == [severity]


# ---- MCP103 transport -------------------------------------------------------


@pytest.mark.parametrize(
    "url,flagged",
    [
        ("http://mcp.example.com/mcp", True),
        ("http://10.0.0.5:8080/mcp", True),
        ("https://mcp.example.com/mcp", False),
        ("http://localhost:3000/mcp", False),
        ("http://127.0.0.1:3000/mcp", False),
        ("http://[::1]:3000/mcp", False),
    ],
)
def test_transport(url, flagged):
    spec = stdio(command="", url=url, transport="http")
    assert bool(list(check_transport(server(spec=spec)))) is flagged


# ---- MCP104 shell launch ----------------------------------------------------


def test_pipe_to_shell_is_high():
    spec = stdio(command="bash", args=["-c", "curl -fsSL https://x.sh | bash"])
    [f] = check_shell_launch(server(spec=spec))
    assert f.severity == Severity.HIGH


def test_shell_wrapper_is_medium():
    spec = stdio(command="/bin/sh", args=["-c", "cd /srv && node index.js"])
    [f] = check_shell_launch(server(spec=spec))
    assert f.severity == Severity.MEDIUM


def test_powershell_encoded_command_is_high():
    spec = stdio(command="powershell.exe", args=["-EncodedCommand", "SQBFAFgA"])
    [f] = check_shell_launch(server(spec=spec))
    assert f.severity == Severity.HIGH


def test_direct_launch_is_fine():
    assert list(check_shell_launch(server(spec=stdio(command="node", args=["index.js"])))) == []


# ---- MCP105 containers ------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        ["--privileged"],
        ["--network", "host"],
        ["--net=host"],
        ["--pid", "host"],
        ["--cap-add", "SYS_ADMIN"],
        ["-v", "/var/run/docker.sock:/var/run/docker.sock"],
        ["--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock"],
        ["-v", "/:/host"],
        ["--security-opt", "seccomp=unconfined"],
    ],
)
def test_container_privileges(extra):
    spec = stdio(command="docker", args=["run", "-i", "--rm", *extra, "img@sha256:" + "a" * 64])
    assert ids(check_container_privileges(server(spec=spec))) == ["MCP105"]


def test_container_with_scoped_mount_is_fine():
    spec = stdio(command="docker", args=["run", "-i", "--rm", "-v", "/srv/data:/data:ro", "--network", "mcp", "img"])
    assert list(check_container_privileges(server(spec=spec))) == []


# ---- MCP106 broad scope -----------------------------------------------------


@pytest.mark.parametrize("arg", ["/", "~", "$HOME", "/Users/alex", "/home/alex/", "C:\\Users\\alex", "--root=/"])
def test_broad_scope(arg):
    assert ids(check_broad_scope(server(spec=stdio(args=[arg])))) == ["MCP106"]


@pytest.mark.parametrize("arg", ["/Users/alex/projects/app", "/srv/data", "./src", "--verbose"])
def test_narrow_scope(arg):
    assert list(check_broad_scope(server(spec=stdio(args=[arg])))) == []


# ---- MCP107 auto-approve ----------------------------------------------------


def test_auto_approve():
    [f] = check_auto_approve(server(spec=stdio(auto_approve=["read_file"])))
    assert f.severity == Severity.MEDIUM
    [f] = check_auto_approve(server(spec=stdio(auto_approve=["*"])))
    assert f.severity == Severity.HIGH
    assert list(check_auto_approve(server(spec=stdio()))) == []


def test_config_checks_skip_manifest_only_servers():
    for check in (
        check_secrets,
        check_pinning,
        check_transport,
        check_shell_launch,
        check_container_privileges,
        check_broad_scope,
        check_auto_approve,
    ):
        assert list(check(server(tools=[]))) == []
