"""Live introspection: connect to a server and list its tools, prompts and instructions.

Probing *starts the server*, which runs its code on this machine. Only probe
servers you would be willing to run, ideally inside a disposable container.
Static scanning of configs and manifests never runs anything.
"""

from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from typing import Any

from . import __version__
from .models import Prompt, Server, ServerSpec, Tool

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "mcp-server-security-scanner", "version": __version__}
_MAX_PAGES = 50


class ProbeError(Exception):
    pass


def expand_vars(value: str, env: dict[str, str] | None = None) -> str:
    """Expand ${VAR}, ${env:VAR} and $VAR from the environment, as MCP clients do."""
    env = dict(os.environ) if env is None else env

    def sub(m: re.Match[str]) -> str:
        name = m.group(1) or m.group(2) or m.group(3)
        return env.get(name, m.group(0))

    return re.sub(
        r"\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}|\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", sub, value
    )


class StdioClient:
    def __init__(self, argv: list[str], env: dict[str, str] | None = None, timeout: float = 20.0) -> None:
        if not argv:
            raise ProbeError("no command to start")
        self.timeout = timeout
        self._next_id = 0
        self._messages: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self.stderr_tail: deque[str] = deque(maxlen=20)
        try:
            self.proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            raise ProbeError(f"cannot start {argv[0]!r}: {exc}") from exc
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                self.stderr_tail.append(f"(stdout, not JSON) {line[:200]}")
                continue
            if isinstance(msg, dict):
                self._messages.put(msg)
        self._messages.put(None)

    def _read_stderr(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self.stderr_tail.append(line.rstrip()[:300])

    def _send(self, msg: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        try:
            self.proc.stdin.write(json.dumps(msg) + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise ProbeError(f"server closed its input: {exc}{self._tail()}") from exc

    def _tail(self) -> str:
        return ("\nserver stderr:\n  " + "\n  ".join(self.stderr_tail)) if self.stderr_tail else ""

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._next_id += 1
        rid = self._next_id
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)
        while True:
            try:
                reply = self._messages.get(timeout=self.timeout)
            except queue.Empty as exc:
                raise ProbeError(f"timed out after {self.timeout:g}s waiting for {method}{self._tail()}") from exc
            if reply is None:
                raise ProbeError(f"server exited before answering {method}{self._tail()}")
            if "method" in reply and "id" in reply:
                # A request from the server (ping, roots/list, sampling). Answer minimally.
                if reply["method"] == "ping":
                    self._send({"jsonrpc": "2.0", "id": reply["id"], "result": {}})
                elif reply["method"] == "roots/list":
                    self._send({"jsonrpc": "2.0", "id": reply["id"], "result": {"roots": []}})
                else:
                    self._send(
                        {
                            "jsonrpc": "2.0",
                            "id": reply["id"],
                            "error": {"code": -32601, "message": "not supported by scanner"},
                        }
                    )
                continue
            if reply.get("id") != rid:
                continue  # notification or stale reply
            if "error" in reply:
                err = reply["error"] if isinstance(reply["error"], dict) else {"message": str(reply["error"])}
                raise ProbeError(f"{method} failed: {err.get('message', err)}")
            result = reply.get("result")
            return result if isinstance(result, dict) else {}

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()


class HttpClient:
    """Minimal Streamable HTTP client (single POST per request; JSON or SSE replies)."""

    def __init__(self, url: str, headers: dict[str, str] | None = None, timeout: float = 20.0) -> None:
        if urllib.parse.urlsplit(url).scheme not in {"http", "https"}:
            raise ProbeError(f"only http:// and https:// server URLs can be probed, got {url!r}")
        self.url = url
        self.headers = headers or {}
        self.timeout = timeout
        self.session_id = ""
        self.protocol_version = ""
        self._next_id = 0

    def _post(self, msg: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": f"mcp-server-security-scanner/{__version__}",
            **self.headers,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if self.protocol_version:
            headers["MCP-Protocol-Version"] = self.protocol_version
        req = urllib.request.Request(self.url, data=json.dumps(msg).encode(), headers=headers, method="POST")  # noqa: S310
        try:
            # The URL comes from the user's own config; __init__ allows only http(s).
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                ctype = resp.headers.get("Content-Type", "")
                body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raise ProbeError(f"HTTP {exc.code} from {self.url}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise ProbeError(f"cannot reach {self.url}: {exc}") from exc
        if "id" not in msg:
            return None, ""
        if "text/event-stream" in ctype:
            for event in body.split("\n\n"):
                data = "\n".join(ln[5:].lstrip() for ln in event.splitlines() if ln.startswith("data:"))
                if not data:
                    continue
                try:
                    parsed = json.loads(data)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict) and parsed.get("id") == msg["id"]:
                    return parsed, ctype
            raise ProbeError(f"no response to {msg['method']} in event stream")
        try:
            parsed = json.loads(body) if body.strip() else None
        except json.JSONDecodeError as exc:
            raise ProbeError(f"invalid JSON from {self.url}: {exc}") from exc
        if isinstance(parsed, list):  # batched reply
            parsed = next((p for p in parsed if isinstance(p, dict) and p.get("id") == msg["id"]), None)
        return parsed if isinstance(parsed, dict) else None, ctype

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._post(msg)

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._next_id += 1
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": self._next_id, "method": method}
        if params is not None:
            msg["params"] = params
        reply, _ = self._post(msg)
        if reply is None:
            raise ProbeError(f"empty response to {method}")
        if "error" in reply:
            err = reply["error"] if isinstance(reply["error"], dict) else {"message": str(reply["error"])}
            raise ProbeError(f"{method} failed: {err.get('message', err)}")
        result = reply.get("result")
        return result if isinstance(result, dict) else {}

    def close(self) -> None:
        return None


def _paginate(client: StdioClient | HttpClient, method: str, key: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    cursor: str | None = None
    for _ in range(_MAX_PAGES):
        result = client.request(method, {"cursor": cursor} if cursor else {})
        page = result.get(key)
        if isinstance(page, list):
            items.extend(p for p in page if isinstance(p, dict))
        cursor = result.get("nextCursor")
        if not cursor:
            break
    return items


def enumerate_server(client: StdioClient | HttpClient, name: str) -> Server:
    init = client.request(
        "initialize",
        {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": CLIENT_INFO},
    )
    if isinstance(client, HttpClient):
        client.protocol_version = str(init.get("protocolVersion") or PROTOCOL_VERSION)
    client.notify("notifications/initialized")
    caps = init.get("capabilities") if isinstance(init.get("capabilities"), dict) else {}
    tools = _paginate(client, "tools/list", "tools") if "tools" in caps or not caps else []
    prompts: list[dict[str, Any]] = []
    if "prompts" in caps:
        try:
            prompts = _paginate(client, "prompts/list", "prompts")
        except ProbeError:
            prompts = []
    info = init.get("serverInfo") if isinstance(init.get("serverInfo"), dict) else {}
    return Server(
        name=name,
        tools=[Tool.from_dict(t) for t in tools if t.get("name")],
        prompts=[Prompt.from_dict(p) for p in prompts if p.get("name")],
        instructions=str(init.get("instructions") or ""),
        server_info=info,
        enumerated=True,
        manifest_source="live probe",
    )


def probe_spec(spec: ServerSpec, timeout: float = 20.0) -> Server:
    if spec.transport == "sse":
        raise ProbeError("legacy HTTP+SSE transport is not supported for probing; export a manifest instead")
    if spec.url:
        headers = {k: expand_vars(v) for k, v in spec.headers.items()}
        client: StdioClient | HttpClient = HttpClient(expand_vars(spec.url), headers, timeout)
    else:
        env = dict(os.environ)
        env.update({k: expand_vars(v) for k, v in spec.env.items()})
        argv = [expand_vars(spec.command)] + [expand_vars(a) for a in spec.args]
        client = StdioClient(argv, env=env, timeout=timeout)
    try:
        surface = enumerate_server(client, spec.name)
    finally:
        client.close()
    surface.spec = spec
    return surface


def surface_to_manifest(server: Server) -> dict[str, Any]:
    out: dict[str, Any] = {"server": server.name}
    if server.server_info:
        out["serverInfo"] = server.server_info
    if server.instructions:
        out["instructions"] = server.instructions
    out["tools"] = [t.to_dict() for t in server.tools]
    if server.prompts:
        out["prompts"] = [{"name": p.name, "description": p.description} for p in server.prompts]
    return out
