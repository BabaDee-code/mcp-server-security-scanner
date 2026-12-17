"""Stdio policy proxy: sits between an MCP client and a server.

The client launches ``mcp-scan proxy --policy policy.toml -- <server command>``
instead of the server itself. The proxy

* removes tools the policy doesn't allow (or whose definitions changed since
  approval) from ``tools/list`` responses,
* refuses ``tools/call`` requests for those tools or with arguments that break
  the policy, answering the client with a JSON-RPC error, and
* writes one JSON line per decision and result to an audit log.

Everything else passes through unchanged.
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import hashlib
import json
import re
import subprocess
import sys
import threading
import time
from typing import IO, Any

from .models import Tool
from .policy import Policy

POLICY_ERROR_CODE = -32001
_SECRET_KEY = re.compile(r"(pass(word|wd|phrase)?|secret|token|api_?key|auth|credential|private_?key)", re.I)


def _redact(value: Any, key: str = "") -> Any:
    if key and _SECRET_KEY.search(key):
        return "[redacted]"
    if isinstance(value, dict):
        return {k: _redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(v) for v in value[:20]]
    if isinstance(value, str) and len(value) > 200:
        return value[:200] + f"…[{len(value)} chars]"
    return value


class AuditLog:
    def __init__(self, stream: IO[str], server: str) -> None:
        self.stream = stream
        self.server = server
        self.lock = threading.Lock()

    def write(self, event: str, **fields: Any) -> None:
        record = {
            "ts": _dt.datetime.now(_dt.UTC).isoformat(timespec="milliseconds"),
            "server": self.server,
            "event": event,
            **fields,
        }
        with self.lock:
            self.stream.write(json.dumps(record, ensure_ascii=False) + "\n")
            self.stream.flush()


class PolicyProxy:
    def __init__(self, policy: Policy, audit: AuditLog) -> None:
        self.policy = policy
        self.audit = audit
        self.out_lock = threading.Lock()
        self.pending_calls: dict[Any, tuple[str, float]] = {}
        self.list_requests: set[Any] = set()
        self.state_lock = threading.Lock()
        self.blocked_definitions: set[str] = set()

    # -- client -> server -------------------------------------------------
    def handle_client_message(self, line: str) -> tuple[str | None, str | None]:
        """Return (line to forward to the server, line to answer the client with)."""
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            return line, None
        if not isinstance(msg, dict):
            return line, None
        method = msg.get("method")
        rid = msg.get("id")
        if method == "tools/list" and rid is not None:
            with self.state_lock:
                self.list_requests.add(rid)
        elif method == "tools/call":
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            tool = str(params.get("name", ""))
            arguments = params.get("arguments")
            allowed, reason = self.policy.tool_allowed(tool)
            if allowed and tool in self.blocked_definitions:
                allowed, reason = False, f"definition of '{tool}' failed the approval check"
            if allowed:
                allowed, reason = self.policy.check_arguments(tool, arguments)
            args_json = json.dumps(arguments, sort_keys=True, ensure_ascii=False)
            fields: dict[str, Any] = {
                "request_id": rid,
                "tool": tool,
                "args_sha256": hashlib.sha256(args_json.encode()).hexdigest(),
            }
            if self.policy.log_arguments:
                fields["arguments"] = _redact(arguments)
            if not allowed:
                self.audit.write("tool_call", decision="deny", reason=reason, **fields)
                if rid is None:
                    return None, None
                error = {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": POLICY_ERROR_CODE, "message": f"Blocked by MCP policy: {reason}"},
                }
                return None, json.dumps(error)
            self.audit.write("tool_call", decision="allow", **fields)
            if rid is not None:
                with self.state_lock:
                    self.pending_calls[rid] = (tool, time.monotonic())
        return line, None

    # -- server -> client -------------------------------------------------
    def handle_server_message(self, line: str) -> str:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            return line
        if not isinstance(msg, dict) or "id" not in msg or "method" in msg:
            return line
        rid = msg["id"]
        with self.state_lock:
            is_list = rid in self.list_requests
            self.list_requests.discard(rid)
            call = self.pending_calls.pop(rid, None)
        if is_list and isinstance(msg.get("result"), dict) and isinstance(msg["result"].get("tools"), list):
            kept: list[dict[str, Any]] = []
            hidden: list[dict[str, str]] = []
            for raw in msg["result"]["tools"]:
                if not isinstance(raw, dict):
                    continue
                tool = Tool.from_dict(raw)
                ok, reason = self.policy.tool_allowed(tool.name)
                if ok:
                    ok, reason = self.policy.definition_ok(tool)
                    if not ok:
                        self.blocked_definitions.add(tool.name)
                if ok:
                    kept.append(raw)
                else:
                    hidden.append({"tool": tool.name, "reason": reason})
            if hidden:
                self.audit.write("tools_hidden", request_id=rid, tools=hidden)
            msg["result"]["tools"] = kept
            return json.dumps(msg, ensure_ascii=False)
        if call is not None:
            tool, started = call
            result = msg.get("result") if isinstance(msg.get("result"), dict) else {}
            self.audit.write(
                "tool_result",
                request_id=rid,
                tool=tool,
                is_error=bool(result.get("isError")) or "error" in msg,
                duration_ms=round((time.monotonic() - started) * 1000, 1),
            )
        return line

    # -- plumbing ----------------------------------------------------------
    def _write(self, stream: IO[str], line: str) -> None:
        with self.out_lock:
            stream.write(line.rstrip("\n") + "\n")
            stream.flush()

    def run(self, argv: list[str], client_in: IO[str] | None = None, client_out: IO[str] | None = None) -> int:
        client_in = client_in or sys.stdin
        client_out = client_out or sys.stdout
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            self.audit.write("proxy_error", reason=f"cannot start server: {exc}")
            return 127
        self.audit.write("proxy_start", command=argv[0], policy_mode=self.policy.mode)
        assert proc.stdin is not None and proc.stdout is not None
        server_in, server_out = proc.stdin, proc.stdout

        def pump_server() -> None:
            for line in server_out:
                if line.strip():
                    self._write(client_out, self.handle_server_message(line.rstrip("\n")))

        reader = threading.Thread(target=pump_server, daemon=True)
        reader.start()
        try:
            for line in client_in:
                if not line.strip():
                    continue
                forward, answer = self.handle_client_message(line.rstrip("\n"))
                if answer is not None:
                    self._write(client_out, answer)
                if forward is not None:
                    try:
                        server_in.write(forward + "\n")
                        server_in.flush()
                    except (BrokenPipeError, OSError):
                        break
        except KeyboardInterrupt:
            pass
        finally:
            with contextlib.suppress(OSError):
                server_in.close()
        try:
            code = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            code = proc.wait()
        reader.join(timeout=2)
        self.audit.write("proxy_stop", exit_code=code)
        return code
