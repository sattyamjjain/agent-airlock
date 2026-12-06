"""The doors' independent-review fixes (0.14.0).

Each fix's test fails on the code before it (the allow-case controls pass on both): a hook process that crashed let the call run
on Codex and Gemini, an indented or unreadable Codex patch went unchecked, the hook routes
took the route's host name as the caller's identity, only ``escalate_tools`` could become
``ask``, a relative path with no working directory was checked where the server runs, a
schema's constraints beside ``$ref`` / ``anyOf`` were dropped, and a role on a property
whose name holds a dot was never applied.
"""

from __future__ import annotations

import json
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy, argument_roles
from agent_airlock.doors.contract import ContractError, ToolContract
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.doors.hosts.codex import patch_files
from agent_airlock.doors.pins import MAX_PENDING_NAMES, PinStore
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.shell_command_policy import ShellCommandPolicy

ROOT = Path(__file__).resolve().parents[2]
LAUNCHER = ROOT / "plugins" / "agent-airlock" / "hooks" / "airlock-pre-tool-use.sh"


def _request(tool: str, arguments: dict[str, Any], schema: Any = None) -> dict[str, Any]:
    return {
        "schema": "airlock.check/v1",
        "tool": {"name": tool, "input_schema": schema},
        "arguments": arguments,
    }


def _roots(path: Path) -> AirlockConfig:
    return AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[path]))


class TestTheLauncherPassesOnlyZeroOrTwo:
    @pytest.mark.parametrize("status", [1, 3, 127, 137])
    def test_a_crashed_hook_is_a_refusal(self, tmp_path: Path, status: int) -> None:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        stub = bin_dir / "airlock"
        stub.write_text(f"#!/bin/sh\ncat >/dev/null\nexit {status}\n")
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        result = subprocess.run(
            ["/bin/sh", str(LAUNCHER), "codex"],
            input="{}",
            capture_output=True,
            text=True,
            env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path)},
            check=False,
        )
        assert result.returncode == 2
        assert f"exit status {status}" in result.stderr


class TestCodexPatches:
    def test_an_indented_header_is_read(self) -> None:
        patch = "*** Begin Patch\n  *** Update File: /home/u/.bashrc\n@@\n-a\n+b\n*** End Patch"
        assert patch_files(patch) == ["/home/u/.bashrc"]

    @pytest.mark.parametrize(
        "patch",
        ["*** Begin Patch\n*** End Patch", "*** Begin Patch\n*** Frobnicate: x\n*** End Patch"],
    )
    def test_an_unreadable_patch_is_refused(self, tmp_path: Path, patch: str) -> None:
        engine = DecisionEngine(SecurityPolicy(), state_dir=tmp_path)
        payload = {"tool_name": "apply_patch", "tool_input": {"command": patch}, "cwd": "/w"}
        assert decide_hook(engine, HOSTS["codex"], payload).exit_code == 2

    def test_an_indented_header_outside_the_roots_is_refused(self, tmp_path: Path) -> None:
        engine = DecisionEngine(SecurityPolicy(), config=_roots(tmp_path), state_dir=tmp_path / "s")
        patch = "*** Begin Patch\n   *** Add File: /etc/cron.d/x\n+x\n*** End Patch"
        payload = {
            "tool_name": "apply_patch",
            "tool_input": {"command": patch},
            "cwd": str(tmp_path),
        }
        assert decide_hook(engine, HOSTS["codex"], payload).exit_code == 2


class TestIdentity:
    def test_a_hook_route_does_not_lend_its_host_name(self, tmp_path: Path) -> None:
        engine = DecisionEngine(SecurityPolicy(require_agent_id=True), state_dir=tmp_path)
        payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}}
        assert decide_hook(engine, HOSTS["codex"], payload).exit_code == 2
        assert decide_hook(engine, HOSTS["codex"], payload, "ci-bot").exit_code == 0


class TestEveryEscalationCanAsk:
    def test_a_shell_ask_rule_is_ask(self, tmp_path: Path) -> None:
        shell = ShellCommandPolicy(ask=["git push *"], default="allow", command_args=("command",))
        engine = DecisionEngine(SecurityPolicy(shell_command_policy=shell), state_dir=tmp_path)
        schema = {"type": "object", "properties": {"command": {"type": "string"}}}
        verdict = engine.check(_request("Bash", {"command": "git push origin main"}, schema))
        assert verdict.decision == "ask"
        assert engine.check(_request("Bash", {"command": "ls"}, schema)).decision == "allow"


class TestRelativePaths:
    def test_a_relative_path_with_no_cwd_is_refused(self, tmp_path: Path) -> None:
        engine = DecisionEngine(SecurityPolicy(), config=_roots(tmp_path), state_dir=tmp_path / "s")
        payload = {"tool_name": "Read", "tool_input": {"file_path": "notes.md"}}
        answer = decide_hook(engine, HOSTS["claude-code"], payload)
        assert answer.exit_code == 2 and "relative path" in answer.stderr

    def test_an_absolute_path_needs_no_cwd(self, tmp_path: Path) -> None:
        engine = DecisionEngine(SecurityPolicy(), config=_roots(tmp_path), state_dir=tmp_path / "s")
        payload = {"tool_name": "Read", "tool_input": {"file_path": str(tmp_path / "notes.md")}}
        assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 0


class TestContracts:
    @pytest.mark.parametrize(
        "sub",
        [
            {"$ref": "#/$defs/x", "type": "string"},
            {
                "type": "object",
                "properties": {"a": {"type": "string"}},
                "anyOf": [{"required": ["a"]}],
            },
            {
                "type": "object",
                "properties": {"a": {"type": "string"}},
                "additionalProperties": {"type": "integer"},
            },
        ],
    )
    def test_constraints_beside_a_combinator_are_refused(self, sub: dict[str, Any]) -> None:
        schema = {"type": "object", "properties": {"p": sub}, "$defs": {"x": {"type": "string"}}}
        with pytest.raises(ContractError):
            ToolContract.from_json_schema("t", schema)

    def test_a_root_ref_is_followed(self, tmp_path: Path) -> None:
        schema = {
            "$ref": "#/$defs/Input",
            "$defs": {
                "Input": {
                    "type": "object",
                    "properties": {"q": {"type": "string"}},
                    "required": ["q"],
                }
            },
        }
        engine = DecisionEngine(SecurityPolicy(), state_dir=tmp_path)
        assert engine.check(_request("t", {"q": "x"}, schema)).decision == "allow"
        assert engine.check(_request("t", {"q": 1}, schema)).decision == "deny"

    def test_a_closed_empty_object_takes_no_keys(self, tmp_path: Path) -> None:
        schema = {
            "type": "object",
            "properties": {
                "opts": {"type": "object", "properties": {}, "additionalProperties": False}
            },
        }
        engine = DecisionEngine(SecurityPolicy(), state_dir=tmp_path)
        assert engine.check(_request("t", {"opts": {}}, schema)).decision == "allow"
        assert engine.check(_request("t", {"opts": {"x": 1}}, schema)).decision == "deny"

    def test_typed_additional_properties_are_enforced(self, tmp_path: Path) -> None:
        schema = {
            "type": "object",
            "properties": {"env": {"type": "object", "additionalProperties": {"type": "string"}}},
        }
        engine = DecisionEngine(SecurityPolicy(), state_dir=tmp_path)
        assert engine.check(_request("t", {"env": {"A": "1"}}, schema)).decision == "allow"
        assert engine.check(_request("t", {"env": {"A": 1}}, schema)).decision == "deny"

    def test_a_schema_that_does_not_build_is_a_deny_not_an_error(self, tmp_path: Path) -> None:
        schema = {"type": "object", "properties": {"a": {"type": "string", "pattern": "("}}}
        engine = DecisionEngine(SecurityPolicy(), state_dir=tmp_path)
        assert engine.check(_request("t", {"a": "x"}, schema)).decision == "deny"


class TestRolesOnDottedNames:
    def test_a_path_role_on_a_dotted_kwarg_is_applied(self, tmp_path: Path) -> None:
        @Airlock(config=_roots(tmp_path), policy=SecurityPolicy(allowed_tools=["*"]))
        @argument_roles(**{"out.file": "path"})
        def tool(**kwargs: Any) -> str:
            return "ran"

        # "README" has no path shape: only the role makes step 3 read it, and it resolves
        # outside the allowed root (the test's cwd is not under tmp_path).
        assert tool(**{"out.file": "README"}) != "ran"

    def test_through_a_door(self, tmp_path: Path) -> None:
        schema = {
            "type": "object",
            "properties": {"out.file": {"type": "string", "x-airlock-role": "path"}},
        }
        engine = DecisionEngine(SecurityPolicy(), config=_roots(tmp_path), state_dir=tmp_path / "s")
        verdict = engine.check(_request("t", {"out.file": "README"}, schema))
        assert (verdict.decision, verdict.block_reason) == ("deny", "path_violation")


class TestMinors:
    def test_pending_shapes_are_capped(self, tmp_path: Path) -> None:
        store = PinStore(tmp_path)
        store.admit("h:t", {"a": 1})
        store.admit("h:t", {f"k{i}": 1 for i in range(MAX_PENDING_NAMES + 10)})
        assert "pending" not in store.entries()["h:t"]

    def test_cursor_does_not_use_the_generation_id(self) -> None:
        call = HOSTS["cursor"].parse({"tool_name": "Read", "tool_input": {}, "generation_id": "g1"})
        assert call.tool_call_id is None

    def test_check_cli_exits_2_on_an_unexpected_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import io

        from agent_airlock.cli.check import main

        policy = tmp_path / "p.toml"
        policy.write_text("schema_version = 1\n")
        policy.chmod(0o600)
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "s"))

        def broken(*_: Any, **__: Any) -> Any:
            raise RuntimeError("boom")

        monkeypatch.setattr(DecisionEngine, "check", broken)
        request = json.dumps(_request("Bash", {}))
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(request.encode())))
        assert main(["--policy", str(policy)]) == 2
        assert capsys.readouterr().out == ""
