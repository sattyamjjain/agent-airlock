"""``airlock hook`` and the host adapters (0.14.0): each host's payload is read, each
verdict answered in the shape that host enforces, and what a host cannot do is a refusal."""

from __future__ import annotations

import io
import json
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.cli.hook import main as hook_main
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook, host_schemas
from agent_airlock.doors.hosts.codex import patch_files
from agent_airlock.doors.pins import PinError, PinStore
from agent_airlock.doors.schema import Verdict
from agent_airlock.filesystem import FilesystemPolicy
from airlock_hook_client import refusal, state_dir

CLAUDE = HOSTS["claude-code"]


def _engine(tmp_path: Path, policy: SecurityPolicy | None = None, **kwargs: Any) -> DecisionEngine:
    return DecisionEngine(
        policy or SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path / "state", **kwargs
    )


def _claude(tool: str, tool_input: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input, **extra}


def _roots(tmp_path: Path) -> AirlockConfig:
    return AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))


def _refused(adapter: Any, answer: Any) -> bool:
    """Whether ``answer`` refuses in ``adapter``'s shape: exit 2 for a coding agent, an
    error result on stdout for the Docker MCP Gateway (whose non-zero exit is an error)."""
    if adapter.name == "docker-mcp":
        return answer.exit_code == 0 and json.loads(answer.stdout)["isError"] is True
    return bool(answer.exit_code == 2)


class TestRendering:
    """Golden answers per host for allow, deny, ask and a changed call."""

    @staticmethod
    def _verdict(decision: str, **extra: Any) -> Verdict:
        return Verdict(request_id="r", decision=decision, input_digest="d", **extra)  # type: ignore[arg-type]

    def test_claude_code(self) -> None:
        call = CLAUDE.parse(_claude("Bash", {"command": "ls"}))
        assert CLAUDE.render(self._verdict("allow"), call).as_dict() == {
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
        }
        denied = CLAUDE.render(
            self._verdict("deny", reason="AIRLOCK_BLOCK: no", rule_id="secret"), call
        )
        assert (denied.exit_code, denied.stdout) == (2, "") and "secret" not in denied.stderr
        asked = json.loads(CLAUDE.render(self._verdict("ask", reason="why"), call).stdout)
        assert asked["hookSpecificOutput"]["permissionDecision"] == "ask"
        changed = CLAUDE.render(self._verdict("allow", updated_arguments={"command": "x"}), call)
        output = json.loads(changed.stdout)["hookSpecificOutput"]
        assert output["permissionDecision"] == "ask" and output["updatedInput"] == {"command": "x"}

    @pytest.mark.parametrize("host", ["codex", "copilot", "cursor", "gemini"])
    @pytest.mark.parametrize("decision", ["ask", "changed", "deny"])
    def test_other_hosts_refuse_what_they_cannot_do(self, host: str, decision: str) -> None:
        adapter = HOSTS[host]
        call = adapter.parse({"tool_name": "Bash", "tool_input": {"command": "ls"}})
        verdict = (
            self._verdict("allow", updated_arguments={"command": "x"})
            if decision == "changed"
            else self._verdict(decision, reason="AIRLOCK_BLOCK: no")
        )
        answer = adapter.render(verdict, call)
        assert answer.exit_code == 2 and "AIRLOCK_BLOCK" in answer.stderr
        if host == "copilot":
            assert json.loads(answer.stdout)["permissionDecision"] == "deny"
        if host == "cursor":
            assert json.loads(answer.stdout)["permission"] == "deny"

    @pytest.mark.parametrize(
        ("host", "stdout"),
        [("codex", ""), ("copilot", ""), ("cursor", '{"permission": "allow"}'), ("gemini", "{}")],
    )
    def test_allow(self, host: str, stdout: str) -> None:
        adapter = HOSTS[host]
        call = adapter.parse({"tool_name": "Bash", "tool_input": {}})
        assert adapter.render(self._verdict("allow"), call).as_dict() == {
            "exit_code": 0,
            "stdout": stdout,
            "stderr": "",
        }

    @pytest.mark.parametrize("host", sorted(HOSTS))
    def test_the_thin_clients_refusal_matches_the_adapters(self, host: str) -> None:
        answer = HOSTS[host].deny("AIRLOCK_BLOCK: x")
        assert refusal(host, "AIRLOCK_BLOCK: x") == (answer.exit_code, answer.stdout, answer.stderr)


class TestParsing:
    def test_copilot_reads_both_forms(self) -> None:
        camel = HOSTS["copilot"].parse({"toolName": "bash", "toolArgs": '{"command": "ls"}'})
        snake = HOSTS["copilot"].parse(
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}}
        )
        assert camel.arguments == snake.arguments == {"command": "ls"}

    def test_cursor_events(self) -> None:
        cursor = HOSTS["cursor"]
        shell = cursor.parse(
            {"hook_event_name": "beforeShellExecution", "command": "ls", "cwd": "/w"}
        )
        assert (shell.tool, shell.arguments) == ("Shell", {"command": "ls"})
        mcp = cursor.parse(
            {
                "hook_event_name": "beforeMCPExecution",
                "tool_name": "q",
                "tool_input": '{"a": 1}',
                "mcp_server_name": "db",
            }
        )
        assert (mcp.tool, mcp.arguments) == ("mcp__db__q", {"a": 1})

    def test_codex_reads_the_files_a_patch_touches(self) -> None:
        patch = "*** Begin Patch\n*** Update File: a.py\n@@\n*** Add File: b/c.py\n*** Move to: d.py\n*** End Patch"
        assert patch_files(patch) == ["a.py", "b/c.py", "d.py"]

    @pytest.mark.parametrize(
        "payload",
        [
            [],
            {"tool_input": {}},
            {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {}},
            {"tool_name": "Bash", "tool_input": "[1]"},
            {"tool_name": 5},
        ],
    )
    def test_an_unreadable_payload_is_refused(self, tmp_path: Path, payload: Any) -> None:
        for adapter in HOSTS.values():
            assert _refused(adapter, decide_hook(_engine(tmp_path), adapter, payload))


class TestDecisions:
    def test_relative_paths_are_checked_against_cwd(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path, config=_roots(tmp_path))
        inside = _claude("Read", {"file_path": "notes.txt"}, cwd=str(tmp_path))
        outside = _claude("Read", {"file_path": "../../../etc/passwd"}, cwd=str(tmp_path))
        assert decide_hook(engine, CLAUDE, inside).exit_code == 0
        assert decide_hook(engine, CLAUDE, outside).exit_code == 2

    def test_free_text_is_not_path_checked(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path, config=_roots(tmp_path))
        payload = _claude(
            "Write", {"file_path": str(tmp_path / "a.md"), "content": "see /etc/passwd"}
        )
        assert decide_hook(engine, CLAUDE, payload).exit_code == 0

    def test_a_codex_patch_outside_the_roots_is_refused(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path, config=_roots(tmp_path))
        patch = "*** Begin Patch\n*** Add File: ../../outside.py\n+x\n*** End Patch"
        payload = {
            "tool_name": "apply_patch",
            "tool_input": {"command": patch},
            "cwd": str(tmp_path),
        }
        answer = decide_hook(engine, HOSTS["codex"], payload)
        assert answer.exit_code == 2 and "outside" not in answer.stdout

    def test_a_masked_secret_is_asked_about_on_claude_and_refused_elsewhere(
        self, tmp_path: Path
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard(mode="mask")
        )
        payload = _claude("Bash", {"command": "echo AKIAIOSFODNN7EXAMPLE"})
        answer = decide_hook(_engine(tmp_path, policy), CLAUDE, payload)
        update = json.loads(answer.stdout)["hookSpecificOutput"]["updatedInput"]
        assert "AKIAIOSFODNN7EXAMPLE" not in update["command"]
        assert decide_hook(_engine(tmp_path, policy), HOSTS["gemini"], payload).exit_code == 2

    def test_an_engine_failure_is_a_refusal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = _engine(tmp_path)

        def broken(*_: Any, **__: Any) -> Any:
            raise RuntimeError("boom")

        monkeypatch.setattr(engine, "check", broken)
        for adapter in HOSTS.values():
            answer = decide_hook(engine, adapter, _claude("Bash", {"command": "ls"}))
            assert _refused(adapter, answer)

    def test_an_engine_identity_is_the_callers(self, tmp_path: Path) -> None:
        engine = _engine(
            tmp_path,
            SecurityPolicy(allowed_tools=["*"], require_agent_id=True),
            agent_id="claude-code",
        )
        assert decide_hook(engine, CLAUDE, _claude("Bash", {"command": "ls"})).exit_code == 0

    def test_every_snapshot_schema_builds(self) -> None:
        from agent_airlock.doors.contract import ToolContract

        for tools in host_schemas().values():
            for name, schema in tools.items():
                ToolContract.from_json_schema(name, schema)


class TestPins:
    def test_first_use_then_a_changed_shape_waits_for_approval(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        call = _claude("mcp__db__query", {"sql": "select 1"})
        assert decide_hook(engine, CLAUDE, call).exit_code == 0
        assert decide_hook(engine, CLAUDE, call).exit_code == 0
        changed = _claude("mcp__db__query", {"sql": "select 1", "admin": True})
        answer = decide_hook(engine, CLAUDE, changed)
        assert answer.exit_code == 2 and "pins approve" in answer.stderr
        store = PinStore(engine.state_dir)
        assert store.entries()["claude-code:mcp__db__query"]["pending"] == {
            "admin": ["boolean"],
            "sql": ["string"],
        }
        store.approve("claude-code:mcp__db__query")
        assert decide_hook(engine, CLAUDE, changed).exit_code == 0
        retyped = _claude("mcp__db__query", {"sql": 5})
        assert decide_hook(engine, CLAUDE, retyped).exit_code == 2
        assert store.revoke("claude-code:mcp__db__query")
        assert decide_hook(engine, CLAUDE, retyped).exit_code == 0

    def test_the_store_is_owner_only(self, tmp_path: Path) -> None:
        store = PinStore(tmp_path)
        store.admit("h:t", {"a": 1})
        assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
        store.path.chmod(0o666)
        with pytest.raises(PinError):
            store.admit("h:t", {"a": 1})

    def test_approve_from_a_schema(self, tmp_path: Path) -> None:
        store = PinStore(tmp_path)
        shape = store.approve(
            "h:t", {"properties": {"n": {"type": "integer"}, "s": {"type": ["string", "null"]}}}
        )
        assert shape == {"n": ["number"], "s": ["null", "string"]}


class TestHookCli:
    def _run(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        argv: list[str],
        payload: Any,
    ) -> tuple[int, str, str]:
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data)))
        code = hook_main(argv)
        out, err = capsys.readouterr()
        return code, out, err

    def _policy(self, tmp_path: Path, text: str) -> str:
        path = tmp_path / "policy.toml"
        path.write_text(text)
        path.chmod(0o600)
        return str(path)

    @pytest.fixture(autouse=True)
    def _state(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
        monkeypatch.delenv("AIRLOCK_SERVE_URL", raising=False)
        monkeypatch.delenv("AIRLOCK_POLICY_FILE", raising=False)

    def test_in_process(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        policy = self._policy(
            tmp_path, 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["Bash"]\n'
        )
        argv = ["--host", "claude-code", "--policy", policy]
        code, out, err = self._run(
            monkeypatch, capsys, argv, _claude("Read", {"file_path": "/tmp/x"})
        )
        assert (code, out, err) == (0, "", "")
        code, _, err = self._run(monkeypatch, capsys, argv, _claude("Bash", {"command": "ls"}))
        assert code == 2 and err.startswith("AIRLOCK_BLOCK")
        assert (tmp_path / "state" / "hook.log").exists()

    def test_in_process_the_host_is_the_default_identity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        policy = self._policy(
            tmp_path, 'schema_version = 1\nallowed_tools = ["*"]\nrequire_agent_id = true\n'
        )
        argv = ["--host", "claude-code", "--policy", policy]
        code, _, _ = self._run(monkeypatch, capsys, argv, _claude("Bash", {"command": "ls"}))
        assert code == 0

    def test_no_policy_and_no_server_refuses(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, out, _ = self._run(monkeypatch, capsys, ["--host", "copilot"], {"toolName": "x"})
        assert code == 2 and json.loads(out)["permissionDecision"] == "deny"

    def test_a_stateful_policy_needs_serve(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        policy = self._policy(
            tmp_path,
            'schema_version = 1\nallowed_tools = ["*"]\nrate_limits = { Bash = "5/minute" }\n',
        )
        argv = ["--host", "gemini", "--policy", policy]
        code, _, err = self._run(monkeypatch, capsys, argv, {"tool_name": "x", "tool_input": {}})
        assert code == 2 and "airlock serve" in err
        code, _, _ = self._run(
            monkeypatch, capsys, [*argv, "--stateless-ok"], {"tool_name": "x", "tool_input": {}}
        )
        assert code == 0

    def test_an_unreachable_server_refuses(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        argv = ["--host", "cursor", "--serve", "http://127.0.0.1:1", "--token-file", "/nonexistent"]
        code, out, _ = self._run(monkeypatch, capsys, argv, {"tool_name": "x", "tool_input": {}})
        assert code == 2 and json.loads(out)["permission"] == "deny"

    def test_pins_cli(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        PinStore(tmp_path / "state").admit("codex:mcp__a__b", {"x": 1})
        assert hook_main(["pins", "list"]) == 0
        assert "codex:mcp__a__b: x [first use]" in capsys.readouterr().out
        assert hook_main(["pins", "revoke", "--host", "codex", "mcp__a__b"]) == 0
        assert hook_main(["pins", "revoke", "--host", "codex", "mcp__a__b"]) == 1


class TestThinClient:
    def test_it_imports_only_the_standard_library(self) -> None:
        code = (
            "import sys; import airlock_hook_client; "
            "print(sorted(m for m in sys.modules if m.split('.')[0] in ('agent_airlock', 'pydantic')))"
        )
        result = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, check=True
        )
        assert result.stdout.strip() == "[]"

    def test_state_dir_matches_the_engines(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.doors.engine import default_state_dir

        monkeypatch.delenv("AIRLOCK_STATE_DIR", raising=False)
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
        assert state_dir() == default_state_dir()

    @pytest.mark.parametrize(
        "env", [{"AIRLOCK_HOOK_TIMEOUT": "soon"}, {"AIRLOCK_SERVE_URL": "ftp://x"}]
    )
    def test_bad_configuration_refuses(self, tmp_path: Path, env: dict[str, str]) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "airlock_hook_client", "--host", "gemini"],
            input=b"{}",
            capture_output=True,
            env={"PATH": "/usr/bin:/bin", "AIRLOCK_STATE_DIR": str(tmp_path), **env},
            check=False,
            cwd=tmp_path,
        )
        assert result.returncode == 2 and result.stderr.startswith(b"AIRLOCK_BLOCK")
