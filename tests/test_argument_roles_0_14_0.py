"""What each argument of a tool is: argument roles (0.14.0, ``agent_airlock.roles``).

The value gates decide by shape which string names a path or a URL or reaches a shell. A
file-writing tool's text looks like all of them, so it was checked as all of them; a path
argument that does not look like a path was not checked at all. A role says what the
argument is.
"""

from __future__ import annotations

import pickle
import tempfile
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy, argument_roles
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.guards import GuardCall, GuardResult
from agent_airlock.mcp_spec.eval_rce_guard import EvalRCEGuard
from agent_airlock.network import EndpointPolicy
from agent_airlock.roles import roles_of, root_argument
from agent_airlock.safe_types import UnsafeDeserializationGuard
from agent_airlock.tool_arg_sink_guard import ToolArgSinkGuard

ROOT = Path(tempfile.mkdtemp()).resolve()
CONTENT = "see /etc/passwd and https://evil.example/x ; rm -rf $HOME\n__import__('os')"


def _config(**extra: Any) -> AirlockConfig:
    return AirlockConfig(
        enable_audit_log=False,
        filesystem_policy=FilesystemPolicy(allowed_roots=[ROOT]),
        **extra,
    )


def _write_tool(policy: SecurityPolicy, config: AirlockConfig | None = None) -> Any:
    @Airlock(policy=policy, config=config or _config())
    @argument_roles(file_path="path", content="free_text")
    def write_file(file_path: str, content: str) -> str:
        return "wrote"

    return write_file


class TestTheDecorator:
    def test_roles_are_recorded(self) -> None:
        @argument_roles(a="path", b="url")
        def tool(a: str, b: str) -> None: ...

        assert roles_of(tool) == {"a": "path", "b": "url"}

    def test_an_unknown_role_is_refused(self) -> None:
        with pytest.raises(ValueError, match="roles are"):
            argument_roles(a="shell")  # type: ignore[arg-type]

    def test_root_argument(self) -> None:
        assert root_argument("edits[0].old_string") == "edits"
        assert root_argument("config.output") == "config"
        assert root_argument("content") == "content"


class TestFreeText:
    def test_free_text_passes_the_shell_screen(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], tool_arg_sink_guard=ToolArgSinkGuard(screen_all_str_args=True)
        )
        assert _write_tool(policy)(file_path=str(ROOT / "a.txt"), content=CONTENT) == "wrote"

    def test_free_text_is_not_a_path_or_url(self) -> None:
        config = _config(
            endpoint_policies={"write_file": EndpointPolicy(allowed_endpoints=["example.com"])}
        )
        result = _write_tool(SecurityPolicy(allowed_tools=["*"]), config)(
            file_path=str(ROOT / "a.txt"), content=CONTENT
        )
        assert result == "wrote"

    def test_free_text_is_not_a_deserialization_payload(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], deserialization_guard=UnsafeDeserializationGuard()
        )
        text = "data = pickle.loads(blob)"
        assert _write_tool(policy)(file_path=str(ROOT / "a.py"), content=text) == "wrote"

    def test_adapted_guards_skip_free_text(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], guards=(EvalRCEGuard(),))
        assert _write_tool(policy)(file_path=str(ROOT / "a.py"), content=CONTENT) == "wrote"

    def test_free_text_is_still_screened_for_secrets(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard())
        refused = _write_tool(policy)(
            file_path=str(ROOT / "a.txt"), content="key AKIAIOSFODNN7EXAMPLE"
        )
        assert refused["block_reason"] == "argument_secret"

    def test_without_a_role_the_same_text_is_refused(self) -> None:
        @Airlock(
            policy=SecurityPolicy(
                allowed_tools=["*"], tool_arg_sink_guard=ToolArgSinkGuard(screen_all_str_args=True)
            ),
            config=_config(),
        )
        def write_file(file_path: str, content: str) -> str:
            return "wrote"

        assert write_file(file_path=str(ROOT / "a.txt"), content=CONTENT)["success"] is False


class TestForcedChecks:
    def test_a_path_role_checks_a_value_that_does_not_look_like_a_path(self) -> None:
        refused = _write_tool(SecurityPolicy(allowed_tools=["*"]))(file_path="notes", content="x")
        assert refused["block_reason"] == "path_violation"

    def test_a_url_role_checks_a_value_that_does_not_look_like_a_url(self) -> None:
        @Airlock(
            config=AirlockConfig(
                enable_audit_log=False,
                endpoint_policies={"fetch": EndpointPolicy(allowed_endpoints=["example.com"])},
            )
        )
        @argument_roles(target="url")
        def fetch(target: str) -> str:
            return "fetched"

        assert fetch(target="evil.example/path")["success"] is False

    def test_secret_ok_skips_the_secrets_screen(self) -> None:
        @Airlock(
            policy=SecurityPolicy(allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard()),
            config=AirlockConfig(enable_audit_log=False),
        )
        @argument_roles(password="secret_ok")
        def login(user: str, password: str) -> str:
            return "in"

        assert login(user="a", password="AKIAIOSFODNN7EXAMPLE") == "in"

    def test_a_command_is_not_screened_for_shell_syntax(self) -> None:
        @Airlock(
            policy=SecurityPolicy(
                allowed_tools=["*"], tool_arg_sink_guard=ToolArgSinkGuard(screen_all_str_args=True)
            ),
            config=AirlockConfig(enable_audit_log=False),
        )
        @argument_roles(command="command")
        def bash(command: str) -> str:
            return "ran"

        assert bash(command="ls | wc -l") == "ran"


class TestGuardsSeeRoles:
    def test_guard_call_carries_roles(self) -> None:
        seen: list[GuardCall] = []

        class Spy:
            def check_call(self, call: GuardCall) -> GuardResult:
                seen.append(call)
                return GuardResult.allow()

        _write_tool(SecurityPolicy(allowed_tools=["*"], guards=(Spy(),)))(
            file_path=str(ROOT / "a"), content="x"
        )
        assert dict(seen[0].roles) == {"file_path": "path", "content": "free_text"}
        assert "content" not in seen[0].screened_arguments()

    def test_deserialization_still_reads_other_arguments(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], deserialization_guard=UnsafeDeserializationGuard()
        )

        @Airlock(policy=policy, config=AirlockConfig(enable_audit_log=False))
        @argument_roles(note="free_text")
        def upload(blob: bytes, note: str) -> str:
            return "ok"

        assert upload(blob=pickle.dumps(1), note="x")["success"] is False
