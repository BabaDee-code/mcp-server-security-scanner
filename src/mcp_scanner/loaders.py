"""Load MCP client configs and tool manifests into :class:`Server` objects.

Supported inputs
----------------
* Client configs that use an ``mcpServers`` map (Claude Desktop, Claude Code
  ``.mcp.json`` and ``~/.claude.json``, Cursor, Windsurf, Gemini CLI, Cline).
* VS Code ``.vscode/mcp.json`` (``servers`` map) and ``settings.json``
  (``mcp.servers``), including JSON-with-comments.
* Tool manifests: the result of ``tools/list`` (raw or wrapped in a JSON-RPC
  response), a bare list of tools, or the file written by ``mcp-scan probe``.
"""

from __future__ import annotations

import json
import os
import platform
from pathlib import Path
from typing import Any

from .models import Prompt, Server, ServerSpec, Tool


class LoadError(Exception):
    pass


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas, leaving strings intact."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    cleaned = "".join(out)
    # trailing commas before } or ] (outside strings: strings were preserved verbatim,
    # so do a second string-aware pass)
    result: list[str] = []
    in_str = False
    j = 0
    while j < len(cleaned):
        ch = cleaned[j]
        if in_str:
            result.append(ch)
            if ch == "\\" and j + 1 < len(cleaned):
                result.append(cleaned[j + 1])
                j += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            result.append(ch)
        elif ch == ",":
            k = j + 1
            while k < len(cleaned) and cleaned[k] in " \t\r\n":
                k += 1
            if k < len(cleaned) and cleaned[k] in "}]":
                j += 1
                continue
            result.append(ch)
        else:
            result.append(ch)
        j += 1
    return "".join(result)


def read_json(path: Path) -> Any:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise LoadError(f"cannot read {path}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        try:
            return json.loads(strip_jsonc(text))
        except json.JSONDecodeError as exc:
            raise LoadError(f"{path} is not valid JSON: {exc}") from exc


def _as_str_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    if isinstance(value, str):
        return [value]
    return []


def _as_str_dict(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in value.items()}


def parse_server_entry(name: str, entry: dict[str, Any], source: str) -> ServerSpec:
    url = str(entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl") or "")
    declared = str(entry.get("type") or entry.get("transport") or "").lower()
    if declared in {"http", "streamable-http", "streamablehttp"}:
        transport = "http"
    elif declared == "sse":
        transport = "sse"
    elif declared == "stdio":
        transport = "stdio"
    else:
        transport = "http" if url else "stdio"

    auto: list[str] = []
    for key in ("autoApprove", "alwaysAllow", "auto_approve"):
        auto.extend(_as_str_list(entry.get(key)))
    if entry.get("trust") is True:  # Gemini CLI: skip all confirmations for this server
        auto.append("*")

    return ServerSpec(
        name=name,
        transport=transport,
        command=str(entry.get("command") or ""),
        args=_as_str_list(entry.get("args")),
        env=_as_str_dict(entry.get("env")),
        url=url,
        headers=_as_str_dict(entry.get("headers")),
        auto_approve=auto,
        source=source,
        disabled=bool(entry.get("disabled", False)),
    )


def _looks_like_server_entry(value: Any) -> bool:
    return isinstance(value, dict) and any(k in value for k in ("command", "url", "serverUrl", "httpUrl", "type"))


def _server_maps(data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Find every map of server definitions in a client config, with a label."""
    maps: list[tuple[str, dict[str, Any]]] = []
    if isinstance(data.get("mcpServers"), dict):
        maps.append(("", data["mcpServers"]))
    servers = data.get("servers")
    if isinstance(servers, dict) and any(_looks_like_server_entry(v) for v in servers.values()):
        maps.append(("", servers))
    mcp = data.get("mcp")
    if isinstance(mcp, dict) and isinstance(mcp.get("servers"), dict):
        maps.append(("", mcp["servers"]))
    projects = data.get("projects")  # ~/.claude.json keeps per-project servers
    if isinstance(projects, dict):
        for proj_path, proj in projects.items():
            if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict) and proj["mcpServers"]:
                maps.append((Path(str(proj_path)).name or str(proj_path), proj["mcpServers"]))
    return maps


def is_client_config(data: Any) -> bool:
    return isinstance(data, dict) and bool(_server_maps(data))


def load_client_config(path: Path, data: Any | None = None) -> list[Server]:
    if data is None:
        data = read_json(path)
    if not is_client_config(data):
        raise LoadError(f"{path} has no MCP server definitions")
    servers: list[Server] = []
    for label, mapping in _server_maps(data):
        for name, entry in mapping.items():
            if not isinstance(entry, dict):
                continue
            display = f"{label}/{name}" if label else str(name)
            spec = parse_server_entry(display, entry, str(path))
            servers.append(Server(name=display, spec=spec))
    return servers


def _tools_from(value: Any) -> list[Tool]:
    if not isinstance(value, list):
        return []
    return [Tool.from_dict(t) for t in value if isinstance(t, dict) and t.get("name")]


def _prompts_from(value: Any) -> list[Prompt]:
    if not isinstance(value, list):
        return []
    return [Prompt.from_dict(p) for p in value if isinstance(p, dict) and p.get("name")]


def _surface(name: str, body: dict[str, Any], source: str) -> Server:
    info = body.get("serverInfo") if isinstance(body.get("serverInfo"), dict) else {}
    return Server(
        name=name,
        tools=_tools_from(body.get("tools")),
        prompts=_prompts_from(body.get("prompts")),
        instructions=str(body.get("instructions") or ""),
        server_info=info,
        enumerated=True,
        manifest_source=source,
    )


def is_manifest(data: Any) -> bool:
    if isinstance(data, list):
        return all(isinstance(t, dict) and "name" in t for t in data)
    if not isinstance(data, dict):
        return False
    if isinstance(data.get("result"), dict) and "tools" in data["result"]:
        return True
    if isinstance(data.get("tools"), list):
        return True
    servers = data.get("servers")
    return isinstance(servers, dict) and any(
        isinstance(v, dict) and isinstance(v.get("tools"), list) for v in servers.values()
    )


def load_manifest(path: Path, data: Any | None = None) -> list[Server]:
    if data is None:
        data = read_json(path)
    source = str(path)
    default_name = path.stem
    for suffix in (".tools", "-tools", "_tools", ".manifest"):
        if default_name.endswith(suffix):
            default_name = default_name[: -len(suffix)]
    if isinstance(data, list):
        return [_surface(default_name, {"tools": data}, source)]
    if not isinstance(data, dict):
        raise LoadError(f"{path} is not a tool manifest")
    if isinstance(data.get("result"), dict):
        return [_surface(default_name, data["result"], source)]
    if isinstance(data.get("tools"), list):
        name = str(data.get("server") or data.get("name") or default_name)
        return [_surface(name, data, source)]
    servers = data.get("servers")
    if isinstance(servers, dict):
        return [_surface(str(n), b, source) for n, b in servers.items() if isinstance(b, dict)]
    raise LoadError(f"{path} is not a tool manifest")


def load_path(path: Path) -> list[Server]:
    data = read_json(path)
    if is_client_config(data):
        return load_client_config(path, data)
    if is_manifest(data):
        return load_manifest(path, data)
    raise LoadError(f"{path}: not an MCP client config (no mcpServers/servers) or tool manifest (no tools)")


def merge(servers: list[Server]) -> list[Server]:
    """Attach enumerated surfaces (manifests, probes) to config entries of the same name."""
    configs = [s for s in servers if s.spec is not None]
    surfaces = [s for s in servers if s.spec is None]
    by_name: dict[str, list[Server]] = {}
    for s in configs:
        by_name.setdefault(s.name, []).append(s)
        short = s.name.rsplit("/", 1)[-1]
        if short != s.name:
            by_name.setdefault(short, []).append(s)
    merged = list(configs)
    for surface in surfaces:
        targets = by_name.get(surface.name)
        if not targets:
            merged.append(surface)
            continue
        for target in targets:
            target.tools = surface.tools
            target.prompts = surface.prompts
            target.instructions = surface.instructions
            target.server_info = surface.server_info
            target.enumerated = True
            target.manifest_source = surface.manifest_source
    return merged


def default_config_paths(home: Path | None = None, cwd: Path | None = None) -> list[Path]:
    """Well-known MCP client config locations for the current OS."""
    home = home or Path.home()
    cwd = cwd or Path.cwd()
    system = platform.system()
    paths: list[Path] = []
    if system == "Darwin":
        app_support = home / "Library" / "Application Support"
        paths += [
            app_support / "Claude" / "claude_desktop_config.json",
            app_support / "Code" / "User" / "settings.json",
            app_support / "Code" / "User" / "mcp.json",
        ]
    elif system == "Windows":
        appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        paths += [
            appdata / "Claude" / "claude_desktop_config.json",
            appdata / "Code" / "User" / "settings.json",
            appdata / "Code" / "User" / "mcp.json",
        ]
    else:
        config = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
        paths += [
            config / "Claude" / "claude_desktop_config.json",
            config / "Code" / "User" / "settings.json",
            config / "Code" / "User" / "mcp.json",
        ]
    paths += [
        home / ".claude.json",
        home / ".cursor" / "mcp.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        home / ".gemini" / "settings.json",
        cwd / ".mcp.json",
        cwd / ".cursor" / "mcp.json",
        cwd / ".vscode" / "mcp.json",
        cwd / ".gemini" / "settings.json",
    ]
    return paths


def discover(home: Path | None = None, cwd: Path | None = None) -> list[Path]:
    found: list[Path] = []
    for p in default_config_paths(home, cwd):
        if not p.is_file():
            continue
        try:
            if is_client_config(read_json(p)):
                found.append(p)
        except LoadError:
            continue
    return found
