"""A string holding ``://`` keeps its 1.3.10 reading in every door.

Since 1.3.10 such a string is a path when the text before its first ``/`` names a directory
or a link where the door reads relative paths (``xy://creds`` opens ``xy:/creds`` beside a
link ``xy:``), and a URL when it names none. A door whose host names no directory reads it
as a URL under a key that names no path, and refuses it as a relative path under one that
does; ``airlock permission-prompt`` reads it under the server's own directory. These tests
hold that reading for every shape of the text before ``://``.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock._base_dir import reading_under
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.filesystem import FilesystemPolicy

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no ':' in a Windows name")

#: Each shape of the text before ``://``: a scheme word, other single tokens, and prose.
_VALUES = [
    "xy://creds",
    "https://creds",
    "x_y://creds",
    "1x://creds",
    "xy:://creds",
    "sub/xy://creds",
    " xy://creds",
    "a b://creds",
]


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    """The roots: ``xy:`` is a link out of them; ``elsewhere`` lies beside them."""
    ws = (tmp_path / "ws").resolve()
    outside = (tmp_path / "outside").resolve()
    ws.mkdir()
    outside.mkdir()
    (tmp_path / "elsewhere").mkdir()
    (outside / "creds").write_text("s\n")
    os.symlink(outside, ws / "xy:")
    return ws


def _engine(tmp_path: Path, ws: Path) -> DecisionEngine:
    fs = FilesystemPolicy(allowed_roots=[ws], deny_patterns=[".env"])
    return DecisionEngine(
        SecurityPolicy(allowed_tools=["*"]),
        config=AirlockConfig(filesystem_policy=fs, audit_log_path=tmp_path / "audit.jsonl"),
        state_dir=tmp_path / "state",
    )


def _serve(engine: DecisionEngine, arguments: dict[str, Any]) -> tuple[str, Any]:
    properties = {name: {} for name in arguments}
    request = {
        "schema": "airlock.check/v1",
        "tool": {"name": "get_" + "_".join(arguments), "input_schema": {
            "type": "object", "properties": properties}},
        "arguments": arguments,
    }  # fmt: skip
    with reading_under(""):
        verdict = engine.check(request)
    return str(verdict.decision), verdict.rule_id


def _hook_code(engine: DecisionEngine, arguments: dict[str, Any]) -> int:
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__fs__get_" + "_".join(arguments),
        "tool_input": arguments,
    }
    return decide_hook(engine, HOSTS["claude-code"], json.loads(json.dumps(payload))).exit_code


def _litellm(engine: DecisionEngine, arguments: dict[str, Any]) -> str:
    from agent_airlock.integrations.litellm_guardrail import AirlockGuardrail

    schema = {"type": "object", "properties": {name: {} for name in arguments}}
    data = {
        "mcp_tool_name": "get_" + "_".join(arguments),
        "mcp_arguments": arguments,
        "mcp_input_schema": schema,
    }
    guardrail = SimpleNamespace(airlock_engine=engine)
    return str(AirlockGuardrail._verdict(guardrail, data).decision)


def _prompt(engine: DecisionEngine, arguments: dict[str, Any]) -> str:
    from agent_airlock.mcp.permission_prompt import decide

    policy = SecurityPolicy(allowed_tools=["*"])
    tool = "mcp__fs__get_" + "_".join(arguments)
    answer = asyncio.run(decide(policy, tool, arguments, "toolu_1", engine=engine))
    return str(answer["behavior"])


class TestADoorThatNamesNoDirectory:
    @pytest.mark.parametrize("value", _VALUES)
    def test_under_a_key_naming_no_path_it_is_a_url(
        self, tmp_path: Path, ws: Path, value: str
    ) -> None:
        engine = _engine(tmp_path, ws)
        assert _serve(engine, {"document": value}) == ("allow", None)
        assert _hook_code(engine, {"document": value}) == 0
        assert _litellm(engine, {"document": value}) == "allow"

    @pytest.mark.parametrize("value", _VALUES)
    def test_under_a_path_named_key_it_is_a_relative_path(
        self, tmp_path: Path, ws: Path, value: str
    ) -> None:
        engine = _engine(tmp_path, ws)
        assert _serve(engine, {"path": value}) == ("deny", "relative_path")
        assert _hook_code(engine, {"path": value}) == 2
        assert _litellm(engine, {"path": value}) == "deny"


class TestThePermissionPromptServer:
    @pytest.mark.parametrize("value", _VALUES)
    def test_it_reads_under_its_own_directory(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch, value: str
    ) -> None:
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(tmp_path / "elsewhere")  # holds nothing of that name: a URL
        assert _prompt(engine, {"document": value}) == "allow"

    def test_beside_an_entry_of_that_name_it_is_a_path(
        self, tmp_path: Path, ws: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = _engine(tmp_path, ws)
        monkeypatch.chdir(ws)  # holds the link ``xy:``, which leads out of the roots
        assert _prompt(engine, {"document": "xy://creds"}) == "deny"
        assert _prompt(engine, {"document": " xy://creds"}) == "deny"  # as trimmed
        assert _prompt(engine, {"document": "x_y://creds"}) == "allow"
