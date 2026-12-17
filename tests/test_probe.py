from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

import pytest

from mcp_scanner.models import ServerSpec
from mcp_scanner.probe import ProbeError, expand_vars, probe_spec, surface_to_manifest


def spec_for(cmd, env=None):
    return ServerSpec(name="fake", command=cmd[0], args=cmd[1:], env=env or {})


def test_stdio_probe_paginates_and_reads_prompts(fake_server_cmd, monkeypatch):
    monkeypatch.setenv("FAKE_PING", "1")
    monkeypatch.setenv("FAKE_INSTRUCTIONS", "Use read_text_file for files.")
    srv = probe_spec(spec_for(fake_server_cmd), timeout=10)
    assert srv.enumerated and srv.spec is not None
    assert [t.name for t in srv.tools] == ["read_text_file", "write_file", "list_directory"]
    assert srv.prompts[0].name == "summarize"
    assert srv.instructions == "Use read_text_file for files."
    assert srv.server_info["name"] == "fake"
    manifest = surface_to_manifest(srv)
    assert manifest["server"] == "fake" and len(manifest["tools"]) == 3


def test_spec_env_is_passed_and_expanded(fake_server_cmd, tmp_path, monkeypatch):
    tools = tmp_path / "tools.json"
    tools.write_text(json.dumps([{"name": "only_tool", "description": "x"}]))
    monkeypatch.setenv("MY_TOOLS_FILE", str(tools))
    srv = probe_spec(spec_for(fake_server_cmd, {"FAKE_TOOLS": "${env:MY_TOOLS_FILE}"}), timeout=10)
    assert [t.name for t in srv.tools] == ["only_tool"]


def test_stdio_probe_timeout(fake_server_cmd, monkeypatch):
    monkeypatch.setenv("FAKE_HANG", "1")
    with pytest.raises(ProbeError, match="timed out"):
        probe_spec(spec_for(fake_server_cmd), timeout=1)


def test_missing_command():
    with pytest.raises(ProbeError, match="cannot start"):
        probe_spec(ServerSpec(name="x", command="/nonexistent/mcp-server"), timeout=2)


def test_server_that_exits(tmp_path):
    import sys

    with pytest.raises(ProbeError, match=r"exited|closed"):
        probe_spec(ServerSpec(name="x", command=sys.executable, args=["-c", "print('boom')"]), timeout=5)


def test_sse_transport_not_supported():
    with pytest.raises(ProbeError, match="legacy"):
        probe_spec(ServerSpec(name="x", transport="sse", url="https://x/sse"))


def test_expand_vars():
    env = {"A": "1", "B": "two"}
    assert expand_vars("${A}-$B-${env:A}-${input:x}-$MISSING", env) == "1-two-1-${input:x}-$MISSING"


class _Handler(BaseHTTPRequestHandler):
    sse = False
    seen_headers: ClassVar[list[dict[str, str]]] = []

    def log_message(self, *args):  # keep test output quiet
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).seen_headers.append({k.lower(): v for k, v in self.headers.items()})
        if "id" not in body:
            self.send_response(202)
            self.end_headers()
            return
        if body["method"] == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "http-fake"},
            }
        elif body["method"] == "tools/list":
            result = {"tools": [{"name": "remote_tool", "description": "Do a remote thing."}]}
        else:
            result = {}
        payload = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result})
        self.send_response(200)
        self.send_header("Mcp-Session-Id", "sess-123")
        if type(self).sse:
            data = f"event: message\ndata: {payload}\n\n".encode()
            self.send_header("Content-Type", "text/event-stream")
        else:
            data = payload.encode()
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.mark.parametrize("sse", [False, True])
def test_http_probe(sse):
    handler = type("H", (_Handler,), {"sse": sse, "seen_headers": []})
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        os.environ["PROBE_TEST_TOKEN"] = "abc"
        url = f"http://127.0.0.1:{httpd.server_address[1]}/mcp"
        spec = ServerSpec(
            name="remote", transport="http", url=url, headers={"Authorization": "Bearer ${env:PROBE_TEST_TOKEN}"}
        )
        srv = probe_spec(spec, timeout=5)
    finally:
        httpd.shutdown()
        os.environ.pop("PROBE_TEST_TOKEN", None)
    assert [t.name for t in srv.tools] == ["remote_tool"]
    assert handler.seen_headers[0]["authorization"] == "Bearer abc"
    assert handler.seen_headers[-1].get("mcp-session-id") == "sess-123"
    assert handler.seen_headers[-1].get("mcp-protocol-version") == "2025-06-18"


def test_http_rejects_other_schemes():
    with pytest.raises(ProbeError, match="only http"):
        probe_spec(ServerSpec(name="x", transport="http", url="file:///etc/passwd"))


def test_http_unreachable():
    with pytest.raises(ProbeError, match="cannot reach"):
        probe_spec(ServerSpec(name="x", transport="http", url="http://127.0.0.1:9/mcp"), timeout=2)
