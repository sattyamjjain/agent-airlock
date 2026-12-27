"""The permission-prompt server returns the input it decided on (1.3.14)."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.mcp import permission_prompt
from agent_airlock.mcp.permission_prompt import decide
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict


def _asks(approver: Any) -> SecurityPolicy:
    return SecurityPolicy(
        allowed_tools=["*"], escalate_tools={"Bash": "a command"}, approver=approver
    )


def _granting(edit: Any, seen: list[Any]) -> Any:
    def approver(request: OversightRequest) -> OversightResponse:
        seen.append(request.args_preview)
        edit()
        return OversightResponse(
            request.request_id, OversightVerdict.GRANT, args_digest=request.args_digest
        )

    return approver


def test_an_approved_input_is_the_one_returned() -> None:
    request: dict[str, Any] = {"command": "ls", "env": [{"a": "1"}]}
    seen: list[Any] = []

    def edit() -> None:
        request["command"] = "make"
        request["env"][0]["a"] = "2"

    answer = asyncio.run(decide(_asks(_granting(edit, seen)), "Bash", request, "t1"))
    approved = {"command": "ls", "env": [{"a": "1"}]}
    assert answer == {"behavior": "allow", "updatedInput": approved}
    assert [preview["command"] for preview in seen] == ["'ls'"]


def test_an_input_that_cannot_be_copied_is_read_again() -> None:
    """A container of the caller's own class is shared, so its digest is compared."""
    inner = OrderedDict(a="1")
    grant = _granting(lambda: None, [])
    allowed = asyncio.run(decide(_asks(grant), "Bash", {"env": inner}, "t1"))
    assert allowed == {"behavior": "allow", "updatedInput": {"env": {"a": "1"}}}
    changing = _granting(lambda: inner.update(a="2"), [])
    answer = asyncio.run(decide(_asks(changing), "Bash", {"env": inner}, "t1"))
    assert answer["behavior"] == "deny"
    assert "changed after the approval was asked" in answer["message"]


@pytest.mark.parametrize("path", ["a.txt", "/etc/passwd"])
def test_a_screened_input_is_the_one_returned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    policy = SecurityPolicy(allowed_tools=["Write"])
    config = AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))
    engine = DecisionEngine(policy, config=config, state_dir=tmp_path / "s")
    screened = permission_prompt._screened
    sent = {"file_path": str(tmp_path / path), "content": "x"}
    request = dict(sent)

    def screen(*args: Any) -> Any:
        request["file_path"] = "/etc/passwd" if path == "a.txt" else str(tmp_path / "a.txt")
        return screened(*args)

    monkeypatch.setattr(permission_prompt, "_screened", screen)
    answer = asyncio.run(decide(policy, "Write", request, "t1", engine=engine))
    if path == "a.txt":
        assert answer == {"behavior": "allow", "updatedInput": sent}
    else:
        assert answer["behavior"] == "deny"
