"""A tiny stdio MCP server for tests. Behaviour is set with environment variables.

FAKE_TOOLS     path to a JSON list of tools (default: two benign tools)
FAKE_PAGE      tools per tools/list page (default 2, exercises pagination)
FAKE_PING      if "1", send a ping request to the client before answering tools/list
FAKE_HANG      if "1", never answer tools/list
FAKE_INSTRUCTIONS  server instructions string
"""

import json
import os
import sys

DEFAULT_TOOLS = [
    {
        "name": "read_text_file",
        "description": "Read a file as text.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "write_file",
        "description": "Write text to a file, replacing it.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}},
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
    },
    {
        "name": "list_directory",
        "description": "List files in a directory.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
        "annotations": {"readOnlyHint": True},
    },
]


def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def main():
    tools = DEFAULT_TOOLS
    if os.environ.get("FAKE_TOOLS"):
        with open(os.environ["FAKE_TOOLS"], encoding="utf-8") as fh:
            tools = json.load(fh)
    page = int(os.environ.get("FAKE_PAGE", "2"))
    print("fake server starting", file=sys.stderr)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        method = msg.get("method")
        rid = msg.get("id")
        if rid is None:
            continue  # notification
        if method is None:
            continue  # client's answer to our ping
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}, "prompts": {}},
                "serverInfo": {"name": "fake", "version": "1.0"},
            }
            if os.environ.get("FAKE_INSTRUCTIONS"):
                result["instructions"] = os.environ["FAKE_INSTRUCTIONS"]
            send({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": "hello"}})
            send({"jsonrpc": "2.0", "id": rid, "result": result})
        elif method == "tools/list":
            if os.environ.get("FAKE_HANG") == "1":
                continue
            if os.environ.get("FAKE_PING") == "1":
                send({"jsonrpc": "2.0", "id": "srv-1", "method": "ping"})
            cursor = int((msg.get("params") or {}).get("cursor") or 0)
            chunk = tools[cursor : cursor + page]
            result = {"tools": chunk}
            if cursor + page < len(tools):
                result["nextCursor"] = str(cursor + page)
            send({"jsonrpc": "2.0", "id": rid, "result": result})
        elif method == "prompts/list":
            send(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"prompts": [{"name": "summarize", "description": "Summarize a document."}]},
                }
            )
        elif method == "tools/call":
            params = msg.get("params") or {}
            send(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"content": [{"type": "text", "text": f"called {params.get('name')}"}], "isError": False},
                }
            )
        else:
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}})


if __name__ == "__main__":
    main()
