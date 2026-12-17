"""Checks on how a client launches or connects to a server."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from pathlib import PurePosixPath, PureWindowsPath
from urllib.parse import urlsplit

from ..models import Finding, Server, Severity
from .catalog import rule

# Well-known credential formats. Kept specific to avoid flagging ordinary values.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GitHub token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("OpenAI API key", re.compile(r"\bsk-(proj-|svcacct-)?[A-Za-z0-9_\-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("AWS access key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe key", re.compile(r"\b(sk|rk)_(live|test)_[0-9A-Za-z]{20,}\b")),
    ("Notion token", re.compile(r"\b(secret|ntn)_[A-Za-z0-9]{40,}\b")),
    ("Atlassian API token", re.compile(r"\bATATT[A-Za-z0-9_\-=]{30,}\b")),
    ("Private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("Connection string with password", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^@\s/]{3,}@", re.I)),
)

_SECRET_KEY_NAME = re.compile(
    r"(token|secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth|credential|bearer)",
    re.I,
)
# Values that are clearly references or placeholders, not literal secrets.
_PLACEHOLDER = re.compile(
    r"^\s*$|^\$\{?[A-Za-z_][A-Za-z0-9_:]*\}?$|^\$\{(env|input):[^}]+\}$|^<[^>]+>$|^%[A-Za-z_]+%$"
    r"|^(your|my|insert|replace|changeme|xxx+|todo|example|placeholder|dummy|test|none|null|redacted)([-_ ].*)?$"
    r"|^\*+$|^op://|^vault:|^keychain:|^secret://|^arn:aws:secretsmanager",
    re.I,
)


def redact(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


def _secret_in(value: str) -> str | None:
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(value):
            return label
    return None


def _value_is_literal_secret(key: str, value: str) -> bool:
    if not _SECRET_KEY_NAME.search(key):
        return False
    if _PLACEHOLDER.search(value):
        return False
    if re.search(r"\$\{[^}]+\}", value):  # interpolated, e.g. "Bearer ${env:TOKEN}"
        return False
    stripped = re.sub(r"^(bearer|token|basic)\s+", "", value.strip(), flags=re.I)
    return len(stripped) >= 12 and not stripped.lower().startswith(("http://", "https://", "/", "./", "~"))


def check_secrets(server: Server) -> Iterator[Finding]:
    spec = server.spec
    if spec is None:
        return
    r = rule("MCP101")
    for key, value in spec.env.items():
        label = _secret_in(value)
        if label or _value_is_literal_secret(key, value):
            yield r.finding(
                f"{label or 'Credential'} hardcoded in env var {key}.",
                server.name,
                location=f"env.{key}",
                evidence=redact(value),
                source=spec.source,
            )
    for key, value in spec.headers.items():
        label = _secret_in(value)
        if label or _value_is_literal_secret(key, value):
            yield r.finding(
                f"{label or 'Credential'} hardcoded in HTTP header {key}.",
                server.name,
                location=f"headers.{key}",
                evidence=redact(value),
                source=spec.source,
            )
    for i, arg in enumerate(spec.args):
        label = _secret_in(arg)
        prev = spec.args[i - 1] if i else ""
        flag_value = prev.startswith("-") and _value_is_literal_secret(prev, arg)
        inline = re.match(r"^--?([A-Za-z0-9_\-]+)=(.+)$", arg)
        inline_secret = bool(inline and _value_is_literal_secret(inline.group(1), inline.group(2)))
        if label or flag_value or inline_secret:
            yield r.finding(
                f"{label or 'Credential'} passed as a command-line argument (visible to every local process).",
                server.name,
                location=f"args[{i}]",
                evidence=redact(arg),
                source=spec.source,
            )
    if spec.url:
        parts = urlsplit(spec.url)
        query_secret = any(
            _value_is_literal_secret(k, v) for k, _, v in (p.partition("=") for p in parts.query.split("&") if p)
        )
        if parts.password or _secret_in(spec.url) or query_secret:
            yield r.finding(
                "Credential embedded in the server URL.",
                server.name,
                location="url",
                evidence=redact(spec.url),
                source=spec.source,
            )


_NPX_LIKE = {"npx", "bunx", "pnpx"}
_PY_RUNNERS = {"uvx", "pipx"}
_NPX_FLAGS_WITH_VALUE = {"-p", "--package", "-c", "--call", "--registry", "--cache", "--userconfig"}


def _npm_spec_pinned(spec: str) -> bool:
    name_and_version = spec[1:] if spec.startswith("@") else spec
    if "@" not in name_and_version:
        return False
    version = name_and_version.rsplit("@", 1)[1]
    if version in {"", "latest", "next", "beta", "canary", "*", "x"}:
        return False
    return bool(re.match(r"^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.\-]+)?$", version))


def _first_positional(args: list[str], flags_with_value: set[str]) -> str | None:
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in flags_with_value:
            skip = True
            continue
        if a.startswith("-"):
            continue
        return a
    return None


def _command_base(command: str) -> str:
    base = PureWindowsPath(command).name if "\\" in command else PurePosixPath(command).name
    return base.lower().removesuffix(".exe").removesuffix(".cmd")


def check_pinning(server: Server) -> Iterator[Finding]:
    spec = server.spec
    if spec is None or not spec.command:
        return
    r = rule("MCP102")
    base = _command_base(spec.command)
    args = spec.args

    if base in _NPX_LIKE or (base in {"npm", "pnpm", "yarn"} and args[:1] in (["exec"], ["dlx"])):
        rest = args[1:] if base in {"npm", "pnpm", "yarn"} else args
        pkg = None
        for flag in ("-p", "--package"):
            if flag in rest and rest.index(flag) + 1 < len(rest):
                pkg = rest[rest.index(flag) + 1]
        pkg = pkg or _first_positional(rest, _NPX_FLAGS_WITH_VALUE)
        if pkg and not pkg.startswith((".", "/")) and not _npm_spec_pinned(pkg):
            yield r.finding(
                f"`{spec.command}` installs and runs {pkg!r} without an exact version.",
                server.name,
                location="args",
                evidence=spec.launch_line(),
                source=spec.source,
            )
    elif base in _PY_RUNNERS or (base == "uv" and args[:2] == ["tool", "run"]):
        rest = args[2:] if base == "uv" else args[1:] if base == "pipx" and args[:1] == ["run"] else args
        pkg = None
        if "--from" in rest and rest.index("--from") + 1 < len(rest):
            pkg = rest[rest.index("--from") + 1]
        if "--spec" in rest and rest.index("--spec") + 1 < len(rest):
            pkg = rest[rest.index("--spec") + 1]
        pkg = pkg or _first_positional(rest, {"--from", "--spec", "--python", "-p", "--with", "--index-url"})
        if pkg and not re.search(r"==\s*[\w.]+|@\s*[\w.]+$", pkg) and not pkg.startswith((".", "/", "git+")):
            yield r.finding(
                f"`{spec.command}` runs {pkg!r} without an exact version (pkg==x.y.z).",
                server.name,
                location="args",
                evidence=spec.launch_line(),
                source=spec.source,
            )
        elif pkg and pkg.startswith("git+") and not re.search(r"@[0-9a-f]{40}\b", pkg):
            yield r.finding(
                f"`{spec.command}` installs from git without pinning a commit: {pkg!r}.",
                server.name,
                location="args",
                evidence=spec.launch_line(),
                source=spec.source,
            )
    elif base in {"docker", "podman", "nerdctl"} and args[:1] == ["run"]:
        image = _docker_image(args[1:])
        if image and "@sha256:" not in image:
            tag = image.rsplit("/", 1)[-1].partition(":")[2]
            sev = Severity.MEDIUM if tag in {"", "latest"} else Severity.LOW
            detail = "with no tag" if not tag else f"by mutable tag ':{tag}'"
            yield r.finding(
                f"Container image {image!r} is referenced {detail}, not by digest.",
                server.name,
                location="args",
                evidence=spec.launch_line(),
                severity=sev,
                source=spec.source,
            )


_DOCKER_FLAGS_WITH_VALUE = {
    "-e",
    "--env",
    "-v",
    "--volume",
    "--mount",
    "--name",
    "-p",
    "--publish",
    "--network",
    "--net",
    "-u",
    "--user",
    "-w",
    "--workdir",
    "--entrypoint",
    "--env-file",
    "--cap-add",
    "--cap-drop",
    "--pid",
    "--ipc",
    "--platform",
    "--label",
    "-l",
    "--memory",
    "-m",
    "--cpus",
    "--security-opt",
    "--add-host",
    "--device",
    "--tmpfs",
    "--restart",
    "--pull",
    "-h",
    "--hostname",
    "--gpus",
}


def _docker_image(args: list[str]) -> str | None:
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in _DOCKER_FLAGS_WITH_VALUE:
            skip = True
            continue
        if a.startswith("-"):
            continue
        return a
    return None


def _is_loopback(host: str) -> bool:
    if host in {"localhost", ""} or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def check_transport(server: Server) -> Iterator[Finding]:
    spec = server.spec
    if spec is None or not spec.url:
        return
    parts = urlsplit(spec.url)
    if parts.scheme.lower() in {"http", "ws"} and not _is_loopback((parts.hostname or "").lower()):
        yield rule("MCP103").finding(
            f"Remote server {parts.hostname} is reached over {parts.scheme}://.",
            server.name,
            location="url",
            evidence=f"{parts.scheme}://{parts.netloc}{parts.path}",
            source=spec.source,
        )


_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh"}


def check_shell_launch(server: Server) -> Iterator[Finding]:
    spec = server.spec
    if spec is None or not spec.command:
        return
    r = rule("MCP104")
    line = spec.launch_line()
    if re.search(
        r"\b(curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node|iex|invoke-expression)\b",
        line,
        re.I,
    ):
        yield r.finding(
            "Launch command downloads a script and pipes it into an interpreter.",
            server.name,
            location="command",
            evidence=line,
            severity=Severity.HIGH,
            source=spec.source,
        )
        return
    base = _command_base(spec.command)
    if base in _SHELLS and any(
        a.lower() in {"-c", "/c", "/k", "-command", "-encodedcommand", "-e", "-lc", "-ic"} for a in spec.args
    ):
        sev = Severity.HIGH if any(a.lower() == "-encodedcommand" for a in spec.args) else Severity.MEDIUM
        yield r.finding(
            f"Server is started through `{base}` with an inline command string.",
            server.name,
            location="command",
            evidence=line,
            severity=sev,
            source=spec.source,
        )


def check_container_privileges(server: Server) -> Iterator[Finding]:
    spec = server.spec
    if spec is None or _command_base(spec.command) not in {"docker", "podman", "nerdctl"}:
        return
    args = spec.args
    problems: list[str] = []
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        joined = a if "=" in a else f"{a}={nxt}"
        key, _, val = joined.partition("=")
        if a == "--privileged":
            problems.append("--privileged")
        elif key in {"--network", "--net"} and val == "host":
            problems.append("--network host")
        elif key in {"--pid", "--ipc", "--uts", "--userns"} and val == "host":
            problems.append(f"{key} host")
        elif key == "--cap-add" and val.upper() in {
            "ALL",
            "SYS_ADMIN",
            "SYS_PTRACE",
            "NET_ADMIN",
            "SYS_MODULE",
            "DAC_READ_SEARCH",
        }:
            problems.append(f"--cap-add {val}")
        elif key == "--security-opt" and re.search(r"(seccomp|apparmor)[=:]unconfined", val):
            problems.append(f"--security-opt {val}")
        elif key in {"-v", "--volume", "--mount"}:
            host = val.split(":", 1)[0] if key != "--mount" else _mount_source(val)
            if "docker.sock" in host or "containerd.sock" in host or "podman.sock" in host:
                problems.append(f"container runtime socket mounted ({host})")
            elif host in {"/", "C:\\", "C:/"} or host.rstrip("/") in {"/etc", "/root", "/var", "/home", "/Users"}:
                problems.append(f"host path {host} mounted")
    for p in dict.fromkeys(problems):
        yield rule("MCP105").finding(
            f"Container is started with {p}.",
            server.name,
            location="args",
            evidence=spec.launch_line(),
            source=spec.source,
        )


def _mount_source(val: str) -> str:
    for part in val.split(","):
        k, _, v = part.partition("=")
        if k in {"source", "src"}:
            return v
    return ""


_HOME_ROOT = re.compile(r"^(/home/[^/]+|/Users/[^/]+|/root|[A-Za-z]:\\Users\\[^\\]+|[A-Za-z]:/Users/[^/]+)/?$")


def check_broad_scope(server: Server) -> Iterator[Finding]:
    spec = server.spec
    if spec is None:
        return
    for i, arg in enumerate(spec.args):
        val = arg.split("=", 1)[1] if arg.startswith("-") and "=" in arg else arg
        if val in {"/", "~", "~/", "$HOME", "${HOME}", "%USERPROFILE%", "C:\\", "C:/", "c:\\"} or _HOME_ROOT.match(val):
            yield rule("MCP106").finding(
                f"Argument {val!r} gives the server the whole disk or home directory.",
                server.name,
                location=f"args[{i}]",
                evidence=val,
                source=spec.source,
            )


def check_auto_approve(server: Server) -> Iterator[Finding]:
    spec = server.spec
    if spec is None or not spec.auto_approve:
        return
    everything = "*" in spec.auto_approve
    shown = "all tools" if everything else ", ".join(spec.auto_approve[:8])
    yield rule("MCP107").finding(
        f"Client runs {shown} without asking the user.",
        server.name,
        location="autoApprove",
        evidence=shown,
        severity=Severity.HIGH if everything else Severity.MEDIUM,
        source=spec.source,
    )


CONFIG_CHECKS = (
    check_secrets,
    check_pinning,
    check_transport,
    check_shell_launch,
    check_container_privileges,
    check_broad_scope,
    check_auto_approve,
)
