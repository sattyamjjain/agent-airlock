"""A door refuses a policy that sets ``data_flow_policy``, which no door can apply.

The source-to-sink gate (``@Airlock`` step 2.4) reads the ``@source`` / ``@sink`` tags on
the tool's own Python function. A door checks a call through a proxy built from the tool's
JSON Schema, which carries no such tag, so under a door the gate never ran and a policy
that set it was accepted without a word. Every door now refuses such a policy: at start,
and on a policy-file reload that adds it.
"""

from __future__ import annotations

import io
import json
import os
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, DataFlowPolicy, SecurityPolicy
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.doors import DecisionEngine, DoorPolicyError
from agent_airlock.doors.wire import stateful_features
from agent_airlock.policy_file import PolicyFile

PLAIN = 'schema_version = 1\nallowed_tools = ["*"]\n'
WITH_DATA_FLOW = PLAIN + '\n[data_flow_policy]\non_sink_after_source = "deny"\n'
SCHEMA = {"type": "object", "properties": {"to": {"type": "string"}}, "required": ["to"]}


def _policy_file(tmp_path: Path, text: str, name: str = "policy.toml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _request(tool: str = "send_email") -> dict[str, Any]:
    return {
        "schema": "airlock.check/v1",
        "tool": {"name": tool, "input_schema": SCHEMA},
        "arguments": {"to": "bob@example.com"},
    }


def _names_the_setting(text: str) -> None:
    assert "data_flow_policy" in text
    assert "no door applies" in text


@pytest.fixture(autouse=True)
def _state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("AIRLOCK_SERVE_URL", raising=False)
    monkeypatch.delenv("AIRLOCK_POLICY_FILE", raising=False)


class TestTheEngine:
    def test_a_policy_that_sets_it_is_refused_at_construction(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        with pytest.raises(DoorPolicyError) as raised:
            DecisionEngine(policy, state_dir=tmp_path)
        _names_the_setting(str(raised.value))
        assert "@source" in str(raised.value) and "@sink" in str(raised.value)
        assert raised.value.settings == ("data_flow_policy",)

    def test_the_error_is_not_a_value_error(self) -> None:
        """LiteLLM starts the proxy without a guardrail whose constructor raises
        ``ValueError`` or ``TypeError``, so the refusal must be neither."""
        assert not issubclass(DoorPolicyError, (ValueError, TypeError))

    def test_a_policy_file_that_sets_it_is_refused_at_construction(self, tmp_path: Path) -> None:
        resolver = PolicyFile(_policy_file(tmp_path, WITH_DATA_FLOW))
        with pytest.raises(DoorPolicyError):
            DecisionEngine(resolver, state_dir=tmp_path)

    def test_a_reload_that_adds_it_refuses_every_call_until_it_is_gone(
        self, tmp_path: Path
    ) -> None:
        path = _policy_file(tmp_path, PLAIN)
        audit = tmp_path / "audit.jsonl"
        engine = DecisionEngine(
            PolicyFile(path, check_interval=0),
            config=AirlockConfig(audit_log_path=audit),
            state_dir=tmp_path,
        )
        assert engine.check(_request()).decision == "allow"

        path.write_text(WITH_DATA_FLOW, encoding="utf-8")
        refused = engine.check(_request())
        assert refused.decision == "deny"
        assert refused.rule_id == "policy_resolver_error"
        assert [r.get("blocked") for r in iter_audit_records(audit)] == [False, True]

        path.write_text(PLAIN + "# fixed\n", encoding="utf-8")
        assert engine.check(_request()).decision == "allow"

    def test_a_resolver_that_returns_one_refuses_the_call(self, tmp_path: Path) -> None:
        policies = {
            "plain": SecurityPolicy(allowed_tools=["*"]),
            "flow": SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy()),
        }
        current = ["plain"]
        engine = DecisionEngine(lambda _ctx: policies[current[0]], state_dir=tmp_path)
        assert engine.check(_request()).decision == "allow"
        current[0] = "flow"
        assert engine.check(_request()).decision == "deny"

    def test_the_standards_sibling_refuses_it_too(self, tmp_path: Path) -> None:
        policies = [SecurityPolicy(allowed_tools=["*"])]
        engine = DecisionEngine(lambda _ctx: policies[0], state_dir=tmp_path).without_deferral()
        policies[0] = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        assert engine.check(_request()).decision == "deny"

    def test_it_is_not_a_setting_that_counts_across_calls(self) -> None:
        """A one-shot door must not advise ``airlock serve`` for it: serve refuses it too."""
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        assert "data_flow_policy" not in stateful_features(policy)


class TestTheInProcessAdapters:
    def test_the_tool_call_gate_refuses_it(self, tmp_path: Path) -> None:
        from agent_airlock.integrations._engine_hooks import ToolCallGate

        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        with pytest.raises(DoorPolicyError):
            ToolCallGate(policy, host="strands", config=AirlockConfig(audit_log_path=None))

    def test_the_permission_prompt_server_refuses_it_without_an_engine(self) -> None:
        from agent_airlock.mcp.permission_prompt import permission_prompt_server

        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        with pytest.raises(DoorPolicyError):
            permission_prompt_server(policy)


class TestTheCommands:
    def _stdin(self, monkeypatch: pytest.MonkeyPatch, data: bytes) -> None:
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data)))

    @pytest.mark.parametrize("extra", [[], ["--stateless-ok"]], ids=["plain", "stateless-ok"])
    def test_check(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        extra: list[str],
    ) -> None:
        from agent_airlock.cli.check import main

        self._stdin(monkeypatch, json.dumps(_request()).encode())
        policy = _policy_file(tmp_path, WITH_DATA_FLOW)
        code = main(["--policy", str(policy), *extra])
        out, err = capsys.readouterr()
        assert (code, out) == (2, "")
        _names_the_setting(json.loads(err)["error"])

    @pytest.mark.parametrize("extra", [[], ["--stateless-ok"]], ids=["plain", "stateless-ok"])
    def test_hook_in_process(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        extra: list[str],
    ) -> None:
        from agent_airlock.cli.hook import main

        payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(tmp_path)}
        self._stdin(monkeypatch, json.dumps(payload).encode())
        policy = _policy_file(tmp_path, WITH_DATA_FLOW)
        code = main(["--host", "claude-code", "--policy", str(policy), *extra])
        _, err = capsys.readouterr()
        assert code == 2 and err.startswith("AIRLOCK_BLOCK")
        _names_the_setting(err)

    @pytest.mark.parametrize("extra", [[], ["--stateless-ok"]], ids=["plain", "stateless-ok"])
    def test_hook_self_test(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        extra: list[str],
    ) -> None:
        from agent_airlock.cli.hook import main

        self._stdin(monkeypatch, b"")
        policy = _policy_file(tmp_path, WITH_DATA_FLOW)
        code = main(["--host", "opencode", "--policy", str(policy), "--self-test", *extra])
        out, err = capsys.readouterr()
        assert (code, out) == (2, "")
        assert err.startswith("AIRLOCK: the self-test failed")
        _names_the_setting(err)

    def test_serve_will_not_start(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from agent_airlock.cli import serve
        from agent_airlock.doors import server

        built: list[Any] = []

        def never(*args: Any, **kwargs: Any) -> Any:
            built.append(args)
            raise OSError("the server was built")

        monkeypatch.setattr(server, "DoorServer", never)
        sock = tmp_path / "sock"
        sock.mkdir(mode=0o700)
        policy = _policy_file(tmp_path, WITH_DATA_FLOW)
        code = serve.main(["--policy", str(policy), "--socket", str(sock / "s.sock")])
        assert code == 2 and built == []
        _names_the_setting(capsys.readouterr().err)

    def test_run_does_not_start_the_server(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from agent_airlock.cli import run as run_cli

        started: list[Any] = []

        def never(*args: Any, **kwargs: Any) -> Any:
            started.append(args)
            raise OSError("the server was started")

        monkeypatch.setattr(run_cli.subprocess, "Popen", never)
        policy = _policy_file(tmp_path, WITH_DATA_FLOW)
        argv = ["--policy", str(policy), "--no-package-check", "--", "python3", "server.py"]
        assert run_cli.main(argv) == 2 and started == []
        _names_the_setting(capsys.readouterr().err)

    @pytest.mark.parametrize("extra", [[], ["--no-screen-input"]], ids=["screened", "by-name"])
    def test_permission_prompt(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        extra: list[str],
    ) -> None:
        from agent_airlock.cli import permission_prompt

        served: list[Any] = []

        class _Server:  # stands in for FastMCP: a server that ran would read the test's stdin
            def __init__(self, name: str) -> None:
                self.name = name

            def tool(self, *args: Any, **kwargs: Any) -> Any:
                return None

            def run(self) -> None:
                served.append(self.name)

        monkeypatch.setitem(sys.modules, "fastmcp", types.SimpleNamespace(FastMCP=_Server))
        policy = _policy_file(tmp_path, WITH_DATA_FLOW)
        assert permission_prompt.main(["--policy", str(policy), *extra]) == 2 and served == []
        _names_the_setting(capsys.readouterr().err)

    def test_contextforge_plugin(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        from agent_airlock.cli import contextforge_plugin

        policy = _policy_file(tmp_path, WITH_DATA_FLOW)
        assert contextforge_plugin.main(["--policy", str(policy)]) == 2
        _names_the_setting(capsys.readouterr().err)

    def test_ext_mcp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from agent_airlock.cli import ext_mcp
        from agent_airlock.doors import ext_mcp as ext_mcp_door

        listened: list[Any] = []

        def never(*args: Any, **kwargs: Any) -> Any:
            listened.append(args)
            raise RuntimeError("the service listened")

        monkeypatch.setattr(ext_mcp_door, "serve_ext_mcp", never)
        policy = _policy_file(tmp_path, WITH_DATA_FLOW)
        assert ext_mcp.main(["--policy", str(policy)]) == 2 and listened == []
        _names_the_setting(capsys.readouterr().err)

    def test_red_team(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        from agent_airlock.cli import red_team

        tools = tmp_path / "tools.json"
        tools.write_text(json.dumps({"tools": [{"name": "send_email", "inputSchema": SCHEMA}]}))
        policy = _policy_file(tmp_path, WITH_DATA_FLOW)
        assert red_team.main([str(tools), "--policy", str(policy)]) == 2
        _names_the_setting(capsys.readouterr().err)
