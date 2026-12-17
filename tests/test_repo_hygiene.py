"""Checks on the repository itself: pinned actions, least-privilege workflows."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_FILES = [*sorted((ROOT / ".github" / "workflows").glob("*.yml")), ROOT / "action.yml"]
USES = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.M)


@pytest.mark.parametrize("path", WORKFLOW_FILES, ids=lambda p: p.name)
def test_actions_pinned_to_full_sha(path):
    refs = USES.findall(path.read_text(encoding="utf-8"))
    for ref in refs:
        if ref.startswith("./"):
            continue
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref), f"{path.name}: {ref} is not pinned to a commit SHA"


@pytest.mark.parametrize("path", sorted((ROOT / ".github" / "workflows").glob("*.yml")), ids=lambda p: p.name)
def test_workflows_have_least_privilege(path):
    text = path.read_text(encoding="utf-8")
    assert re.search(r"^permissions:\s*\n\s+contents:\s*read", text, re.M), "top-level permissions must be read-only"
    assert "pull_request_target" not in text
    if "actions/checkout@" in text:
        assert "persist-credentials: false" in text


def test_no_runtime_dependencies():
    import tomllib

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project.get("dependencies", []) == []
