from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from mcp_scanner.models import Server, ServerSpec, Tool

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
FAKE_SERVER = Path(__file__).resolve().parent / "fixtures" / "fake_server.py"


def tool(name: str, description: str = "", props: dict[str, Any] | None = None, **annotations: Any) -> Tool:
    return Tool(
        name=name,
        description=description,
        input_schema={"type": "object", "properties": props or {}},
        annotations=dict(annotations),
    )


def server(name: str = "srv", tools: list[Tool] | None = None, spec: ServerSpec | None = None, **kw: Any) -> Server:
    return Server(name=name, spec=spec, tools=tools or [], enumerated=tools is not None, **kw)


def stdio(name: str = "srv", command: str = "node", args: list[str] | None = None, **kw: Any) -> ServerSpec:
    return ServerSpec(name=name, command=command, args=args or [], **kw)


@pytest.fixture
def write_json(tmp_path: Path):
    def _write(name: str, data: Any) -> Path:
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data), encoding="utf-8")
        return p

    return _write


@pytest.fixture
def fake_server_cmd() -> list[str]:
    return [sys.executable, "-I", str(FAKE_SERVER)]
