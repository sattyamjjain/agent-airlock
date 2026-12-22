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
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]), config=_roots(tmp_path), state_dir=tmp_path / "s"
        )
        patch = "*** Begin Patch\n   *** Add File: /etc/cron.d/x\n+x\n*** End Patch"
        payload = {
            "tool_name": "apply_patch",
            "tool_input": {"command": patch},
            "cwd": str(tmp_path),
        }
        assert decide_hook(engine, HOSTS["codex"], payload).exit_code == 2


class TestIdentity:
    def test_a_hook_route_does_not_lend_its_host_name(self, tmp_path: Path) -> None:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], require_agent_id=True), state_dir=tmp_path
        )
        payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}}
        assert decide_hook(engine, HOSTS["codex"], payload).exit_code == 2
        assert decide_hook(engine, HOSTS["codex"], payload, "ci-bot").exit_code == 0


class TestEveryEscalationCanAsk:
    def test_a_shell_ask_rule_is_ask(self, tmp_path: Path) -> None:
        shell = ShellCommandPolicy(ask=["git push *"], default="allow", command_args=("command",))
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], shell_command_policy=shell), state_dir=tmp_path
        )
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
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]), config=_roots(tmp_path), state_dir=tmp_path / "s"
        )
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
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path)
        assert engine.check(_request("t", {"q": "x"}, schema)).decision == "allow"
        assert engine.check(_request("t", {"q": 1}, schema)).decision == "deny"

    def test_a_closed_empty_object_takes_no_keys(self, tmp_path: Path) -> None:
        schema = {
            "type": "object",
            "properties": {
                "opts": {"type": "object", "properties": {}, "additionalProperties": False}
            },
        }
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path)
        assert engine.check(_request("t", {"opts": {}}, schema)).decision == "allow"
        assert engine.check(_request("t", {"opts": {"x": 1}}, schema)).decision == "deny"

    def test_typed_additional_properties_are_enforced(self, tmp_path: Path) -> None:
        schema = {
            "type": "object",
            "properties": {"env": {"type": "object", "additionalProperties": {"type": "string"}}},
        }
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path)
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
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]), config=_roots(tmp_path), state_dir=tmp_path / "s"
        )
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


class TestASecondReview:
    """The silent-failure review's findings (0.14.0)."""

    def test_a_reloaded_airlock_table_applies(self, tmp_path: Path) -> None:
        from agent_airlock.policy_file import PolicyFile

        work = tmp_path / "work"
        work.mkdir()
        path = tmp_path / "policy.toml"
        path.write_text(
            f'schema_version = 1\nallowed_tools = ["*"]\n\n[airlock.filesystem]\n'
            f'allowed_roots = ["{work}"]\n'
        )
        path.chmod(0o600)
        engine = DecisionEngine(PolicyFile(path, check_interval=0), state_dir=tmp_path / "s")
        payload = {"tool_name": "Read", "tool_input": {"file_path": "a.txt"}, "cwd": str(work)}
        assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 0
        path.write_text(
            f'schema_version = 1\nallowed_tools = ["*"]\n\n[airlock.filesystem]\n'
            f'allowed_roots = ["{work}"]\ndeny_patterns = ["*.txt"]\n'
        )
        # 1.3.10: a save written in place a moment ago loads once it settles, one check on
        assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 0
        assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 2

    def test_a_pinned_tools_relative_path_is_read_where_the_host_is(self, tmp_path: Path) -> None:
        inside, outside = tmp_path / "in", tmp_path / "out"
        inside.mkdir()
        outside.mkdir()
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]), config=_roots(inside), state_dir=tmp_path / "s"
        )
        call = {"tool_name": "mcp__fs__read_file", "tool_input": {"path": "id_rsa.txt"}}
        host = HOSTS["claude-code"]
        assert decide_hook(engine, host, {**call, "cwd": str(inside)}).exit_code == 0
        assert decide_hook(engine, host, {**call, "cwd": str(outside)}).exit_code == 2
        assert decide_hook(engine, host, call).exit_code == 2

    def test_without_a_filesystem_policy_nothing_is_anchored(self, tmp_path: Path) -> None:
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path)
        call = {"tool_name": "mcp__github__get_repo", "tool_input": {"repo": "owner/name"}}
        assert decide_hook(engine, HOSTS["claude-code"], call).exit_code == 0

    def test_an_anchored_path_goes_back_as_it_was_sent(self, tmp_path: Path) -> None:
        from agent_airlock.argument_secret_guard import ArgumentSecretGuard

        policy = SecurityPolicy(
            allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard(mode="mask")
        )
        engine = DecisionEngine(policy, config=_roots(tmp_path), state_dir=tmp_path / "s")
        payload = {
            "tool_name": "mcp__x__save",
            "tool_input": {"path": "out/a.txt", "body": "AKIAIOSFODNN7EXAMPLE"},
            "cwd": str(tmp_path),
        }
        answer = decide_hook(engine, HOSTS["claude-code"], payload)
        update = json.loads(answer.stdout)["hookSpecificOutput"]["updatedInput"]
        assert update["path"] == "out/a.txt" and "AKIAIOSFODNN7EXAMPLE" not in update["body"]

    def test_alternating_policies_keep_their_buckets(self, tmp_path: Path) -> None:
        tight = SecurityPolicy(allowed_tools=["*"], rate_limits={"*": "2/hour"})
        loose = SecurityPolicy(allowed_tools=["*"], rate_limits={"*": "100/hour"})

        def resolver(context: Any) -> SecurityPolicy:
            return tight if context is not None and context.session_id == "a" else loose

        engine = DecisionEngine(resolver, state_dir=tmp_path)
        schema = {"type": "object", "properties": {}}

        def call(session: str) -> str:
            request = {**_request("t", {}, schema), "context": {"session_id": session}}
            return engine.check(request).decision

        assert [call(s) for s in ("a", "b", "a", "b", "a")] == [
            "allow",
            "allow",
            "allow",
            "allow",
            "deny",
        ]

    @pytest.mark.parametrize(
        "command",
        [
            "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: /etc/cron.d/x\n+x\n*** End Patch\nEOF",
            ["apply_patch", "*** Begin Patch\n*** Add File: /etc/cron.d/x\n+x\n*** End Patch"],
        ],
    )
    def test_a_patch_through_codexs_shell_is_path_checked(
        self, tmp_path: Path, command: Any
    ) -> None:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]), config=_roots(tmp_path), state_dir=tmp_path / "s"
        )
        payload = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(tmp_path)}
        assert decide_hook(engine, HOSTS["codex"], payload).exit_code == 2

    @pytest.mark.parametrize(
        "schema",
        [
            {"type": "object", "properties": {"n": {"type": "integer", "minimum": "5"}}},
            {"type": "object", "properties": {"s": {"type": "string", "maxLength": True}}},
            {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["b"]},
        ],
    )
    def test_a_malformed_constraint_is_refused(self, schema: dict[str, Any]) -> None:
        with pytest.raises(ContractError):
            ToolContract.from_json_schema("t", schema)

    def test_an_empty_update_is_not_the_original_input(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import asyncio

        from agent_airlock.doors.schema import Verdict
        from agent_airlock.mcp import permission_prompt

        engine = DecisionEngine(SecurityPolicy(), state_dir=tmp_path)
        stripped = Verdict(request_id="r", decision="allow", updated_arguments={}, input_digest="d")
        monkeypatch.setattr("agent_airlock.doors.hosts.hook_verdict", lambda *a, **k: stripped)
        answer = asyncio.run(
            permission_prompt.decide(SecurityPolicy(), "t", {"x": "secret"}, None, engine=engine)
        )
        assert answer == {"behavior": "allow", "updatedInput": {}}

    def test_the_deferring_approver_denies_outside_a_check(self) -> None:
        from agent_airlock.doors.engine import _DeferToHost
        from agent_airlock.oversight import OversightRequest, OversightVerdict

        request = OversightRequest(
            request_id="r",
            tool_name="t",
            args={},
            channel="x",
            timeout_seconds=1,
            requested_at="now",
        )
        assert _DeferToHost()(request).verdict is OversightVerdict.DENY

    def test_the_client_timeout_stays_under_the_hooks(self) -> None:
        from airlock_hook_client import HookClientError, resolve_timeout

        assert resolve_timeout("25") == 25
        with pytest.raises(HookClientError):
            resolve_timeout("26")

    @pytest.mark.timing
    def test_a_slow_in_process_decision_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import io
        import time

        from agent_airlock.cli import hook

        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path))
        monkeypatch.delenv("AIRLOCK_SERVE_URL", raising=False)
        monkeypatch.setattr(hook, "_in_process", lambda *_: time.sleep(5) or (0, "", ""))
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"{}")))
        started = time.monotonic()
        code = hook.main(["--host", "gemini", "--policy", "unused", "--timeout", "0.3"])
        assert code == 2 and time.monotonic() - started < 3
        assert "took over" in capsys.readouterr().err

    def test_the_hook_log_is_owner_only(self, tmp_path: Path) -> None:
        from agent_airlock.doors.wire import logs_to_file

        logs_to_file(tmp_path / "hook.log")
        assert stat.S_IMODE((tmp_path / "hook.log").stat().st_mode) == 0o600

    def test_a_nested_value_does_not_take_a_dotted_propertys_role(self, tmp_path: Path) -> None:
        schema = {
            "type": "object",
            "properties": {
                "a.b": {"type": "string", "x-airlock-role": "free_text"},
                "a": {"type": "object"},
            },
        }
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]), config=_roots(tmp_path), state_dir=tmp_path / "s"
        )
        verdict = engine.check(_request("t", {"a": {"b": "/etc/passwd"}}, schema))
        assert (verdict.decision, verdict.block_reason) == ("deny", "path_violation")

    def test_cursor_falls_back_to_its_workspace_root(self) -> None:
        call = HOSTS["cursor"].parse(
            {"tool_name": "Read", "tool_input": {}, "workspace_roots": ["/w/project"]}
        )
        assert call.cwd == "/w/project"
