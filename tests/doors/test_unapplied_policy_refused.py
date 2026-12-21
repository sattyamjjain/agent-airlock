"""A door refuses a policy that sets what no door can apply.

``data_flow_policy`` (``@Airlock`` step 2.4) reads the ``@source`` / ``@sink`` tags on the
tool's own Python function, and ``capability_policy`` (step 4, on the policy or in the
``[airlock]`` table) its ``@requires`` capabilities. A door checks a call through a proxy
built from the tool's JSON Schema, which carries none of them, so under a door both gates
never ran and a policy that set them was accepted without a word.

Every door now refuses such a policy. A door whose host runs on without it when it fails to
start (the ContextForge plug-in, Claude Code's permission-prompt server) starts and refuses
every call with the reason; every other door refuses to start. A reload that adds one
refuses every call, with the reason and an audit record, until the file drops it, and the
contract a self-test reads is refused meanwhile.
"""

from __future__ import annotations

import asyncio
import http.client
import io
import json
import os
import sys
import threading
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import airlock_hook_client
from agent_airlock import AirlockConfig, DataFlowPolicy, SecurityPolicy
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.capabilities import Capability, CapabilityPolicy
from agent_airlock.doors import DecisionEngine, DoorPolicyError
from agent_airlock.doors.server import DoorServer, ServeOptions
from agent_airlock.doors.wire import stateful_features
from agent_airlock.policy_file import PolicyFile

PLAIN = 'schema_version = 1\nallowed_tools = ["*"]\n'
WITH_DATA_FLOW = PLAIN + '\n[data_flow_policy]\non_sink_after_source = "deny"\n'
WITH_CAPABILITY = PLAIN + '\n[capability_policy]\ndenied = ["PROCESS_SHELL"]\n'
WITH_AIRLOCK_CAPABILITIES = PLAIN + '\n[airlock.capabilities]\ndenied = ["PROCESS_SHELL"]\n'
SCHEMA = {"type": "object", "properties": {"to": {"type": "string"}}, "required": ["to"]}
TOKEN = "t" * 40

VARIANTS = [
    pytest.param("data_flow_policy", WITH_DATA_FLOW, id="data_flow_policy"),
    pytest.param("capability_policy", WITH_CAPABILITY, id="capability_policy"),
    pytest.param("capability_policy", WITH_AIRLOCK_CAPABILITIES, id="airlock-capabilities"),
]
STATELESS = pytest.mark.parametrize(
    "extra", [[], ["--stateless-ok"]], ids=["plain", "stateless-ok"]
)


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


def _names_the_setting(text: str, name: str = "data_flow_policy") -> None:
    assert name in text
    assert "no door applies" in text


def _audit(tmp_path: Path) -> list[dict[str, Any]]:
    return list(iter_audit_records(tmp_path / "state" / "audit.jsonl"))


@pytest.fixture(autouse=True)
def _state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("AIRLOCK_AUDIT_LOG_PATH", raising=False)
    monkeypatch.delenv("AIRLOCK_SERVE_URL", raising=False)
    monkeypatch.delenv("AIRLOCK_POLICY_FILE", raising=False)


@pytest.fixture
def fake_fastmcp(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """FastMCP stand-in: records each server, the tool it registers and whether it ran."""
    servers: list[Any] = []

    class _Server:
        def __init__(self, name: str) -> None:
            self.name, self.tools, self.ran = name, [], False
            servers.append(self)

        def tool(self, fn: Any = None, **kwargs: Any) -> Any:
            if fn is None:
                return lambda inner: self.tools.append(inner)
            self.tools.append(fn)
            return None

        def run(self) -> None:
            self.ran = True

    monkeypatch.setitem(sys.modules, "fastmcp", types.SimpleNamespace(FastMCP=_Server))
    return servers


def _ask(server: Any, tool: str = "Bash") -> dict[str, Any]:
    (prompt,) = server.tools
    answer: dict[str, Any] = json.loads(
        asyncio.run(prompt(tool_name=tool, input={"command": "ls"}, tool_use_id="tu-1"))
    )
    return answer


class TestTheEngine:
    @pytest.mark.parametrize(
        ("name", "policy", "config"),
        [
            ("data_flow_policy", SecurityPolicy(data_flow_policy=DataFlowPolicy()), None),
            (
                "capability_policy",
                SecurityPolicy(capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)),
                None,
            ),
            (
                "capability_policy",
                SecurityPolicy(),
                AirlockConfig(capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)),
            ),
        ],
        ids=["data_flow_policy", "capability_policy", "config-capability_policy"],
    )
    def test_a_policy_that_sets_one_is_refused_at_construction(
        self, tmp_path: Path, name: str, policy: SecurityPolicy, config: AirlockConfig | None
    ) -> None:
        policy = SecurityPolicy(**{**policy._public_kwargs(), "allowed_tools": ["*"]})
        with pytest.raises(DoorPolicyError) as raised:
            DecisionEngine(policy, config=config, state_dir=tmp_path)
        _names_the_setting(str(raised.value), name)
        assert raised.value.settings == (name,)

    def test_both_are_named_together(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            data_flow_policy=DataFlowPolicy(),
            capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL),
        )
        with pytest.raises(DoorPolicyError) as raised:
            DecisionEngine(policy, state_dir=tmp_path)
        assert raised.value.settings == ("data_flow_policy", "capability_policy")

    def test_the_error_is_not_a_value_error(self) -> None:
        """LiteLLM starts the proxy without a guardrail whose constructor raises
        ``ValueError`` or ``TypeError``, so the refusal must be neither."""
        assert not issubclass(DoorPolicyError, (ValueError, TypeError))

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_a_policy_file_that_sets_one_is_refused_at_construction(
        self, tmp_path: Path, name: str, text: str
    ) -> None:
        resolver = PolicyFile(_policy_file(tmp_path, text))
        with pytest.raises(DoorPolicyError) as raised:
            DecisionEngine(resolver, state_dir=tmp_path / "state")
        _names_the_setting(str(raised.value), name)

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_a_reload_that_adds_one_refuses_every_call_with_the_reason(
        self, tmp_path: Path, name: str, text: str
    ) -> None:
        path = _policy_file(tmp_path, PLAIN)
        engine = DecisionEngine(PolicyFile(path, check_interval=0), state_dir=tmp_path / "state")
        assert engine.check(_request()).decision == "allow"

        path.write_text(text, encoding="utf-8")
        refused = engine.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "door_policy_unapplied")
        _names_the_setting(refused.reason, name)
        assert [r.get("blocked") for r in _audit(tmp_path)] == [False, True]
        with pytest.raises(DoorPolicyError):
            engine.policy_digest()  # what /v1/contract and a self-test read

        path.write_text(PLAIN + "# fixed\n", encoding="utf-8")
        assert engine.check(_request()).decision == "allow"
        assert isinstance(engine.policy_digest(), str)

    def test_an_engine_started_anyway_refuses_every_call_with_the_reason(
        self, tmp_path: Path
    ) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        engine = DecisionEngine(policy, state_dir=tmp_path / "state", refuse_at_start=False)
        refused = engine.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "door_policy_unapplied")
        _names_the_setting(refused.reason)
        assert [(r["tool_name"], r["blocked"]) for r in _audit(tmp_path)] == [("send_email", True)]

    def test_a_resolver_that_returns_one_refuses_the_call(self, tmp_path: Path) -> None:
        policies = {
            "plain": SecurityPolicy(allowed_tools=["*"]),
            "flow": SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy()),
        }
        current = ["plain"]
        engine = DecisionEngine(lambda _ctx: policies[current[0]], state_dir=tmp_path)
        assert engine.check(_request()).decision == "allow"
        current[0] = "flow"
        refused = engine.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "door_policy_unapplied")

    def test_a_resolvers_own_policy_attribute_is_not_judged(self, tmp_path: Path) -> None:
        """Only a ``PolicyFile``'s last load is judged at construction: another resolver's
        ``.policy`` may be anything, or raise, and its calls are judged one by one."""

        class _Resolver:
            policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())

            def __call__(self, _ctx: Any) -> SecurityPolicy:
                return SecurityPolicy(allowed_tools=["*"])

        class _Raising(_Resolver):
            @property  # type: ignore[override]
            def policy(self) -> SecurityPolicy:
                raise RuntimeError("not a policy file")

        for resolver in (_Resolver(), _Raising()):
            engine = DecisionEngine(resolver, state_dir=tmp_path)
            assert engine.check(_request()).decision == "allow"

    def test_the_standards_sibling_built_after_a_reload_refuses_per_call(
        self, tmp_path: Path
    ) -> None:
        path = _policy_file(tmp_path, PLAIN)
        resolver = PolicyFile(path, check_interval=3600)
        engine = DecisionEngine(resolver, state_dir=tmp_path / "state")
        path.write_text(WITH_DATA_FLOW, encoding="utf-8")
        assert resolver.reload()  # SIGHUP, before the first AuthZEN or ACS request
        sibling = engine.without_deferral()  # built lazily, after the reload
        refused = sibling.check(_request())
        assert (refused.decision, refused.rule_id) == ("deny", "door_policy_unapplied")

    def test_neither_is_a_setting_that_counts_across_calls(self) -> None:
        """A one-shot door must not advise ``airlock serve`` for them: serve refuses both."""
        policy = SecurityPolicy(
            allowed_tools=["*"],
            data_flow_policy=DataFlowPolicy(),
            capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL),
        )
        assert stateful_features(policy) == []


class TestTheInProcessAdapters:
    def test_the_tool_call_gate_refuses_it(self, tmp_path: Path) -> None:
        from agent_airlock.integrations._engine_hooks import ToolCallGate

        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        with pytest.raises(DoorPolicyError):
            ToolCallGate(policy, host="strands", config=AirlockConfig(audit_log_path=None))

    @pytest.mark.parametrize("screen_input", [True, False], ids=["screened", "by-name"])
    def test_the_permission_prompt_server_serves_and_denies_every_request(
        self, fake_fastmcp: list[Any], screen_input: bool
    ) -> None:
        from agent_airlock.mcp.permission_prompt import permission_prompt_server

        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        permission_prompt_server(policy, screen_input=screen_input)
        answer = _ask(fake_fastmcp[0])
        assert answer["behavior"] == "deny"
        _names_the_setting(answer["message"])

    def test_decide_by_name_denies_under_it(self) -> None:
        from agent_airlock.mcp.permission_prompt import decide

        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        answer = asyncio.run(decide(policy, "Bash", {"command": "ls"}))
        assert answer["behavior"] == "deny"
        _names_the_setting(answer["message"])


@pytest.fixture
def serving(tmp_path: Path) -> Iterator[tuple[DoorServer, Path, PolicyFile]]:
    path = _policy_file(tmp_path, PLAIN)
    resolver = PolicyFile(path, check_interval=3600)
    engine = DecisionEngine(resolver, state_dir=tmp_path / "state")
    door = DoorServer(engine, ServeOptions(port=0, tokens={TOKEN: "alice"}), reload=resolver.reload)
    threading.Thread(target=door.serve_forever, daemon=True).start()
    yield door, path, resolver
    door.shutdown()


def _call(door: DoorServer, path: str, body: Any = None) -> tuple[int, dict[str, Any]]:
    port = int(door.server.server_address[1])  # type: ignore[index]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Authorization": f"Bearer {TOKEN}"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    conn.request("GET" if body is None else "POST", path, body=data, headers=headers)
    response = conn.getresponse()
    answer = json.loads(response.read() or b"{}")
    conn.close()
    return response.status, answer


class TestServeAfterAReload:
    """``airlock serve`` reloads a policy file on SIGHUP; a reload that adds a setting no
    door applies refuses every route's calls with their usual deny, before the AuthZEN /
    ACS engine was ever built too, and the contract is refused meanwhile."""

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_every_route_denies_and_the_contract_is_refused(
        self,
        tmp_path: Path,
        serving: tuple[DoorServer, Path, PolicyFile],
        name: str,
        text: str,
    ) -> None:
        door, path, resolver = serving
        path.write_text(text, encoding="utf-8")
        assert resolver.reload()

        status, body = _call(door, "/v1/check", _request())
        assert (status, body["decision"], body["rule_id"]) == (200, "deny", "door_policy_unapplied")
        evaluation = {
            "subject": {"type": "identity", "id": "alice@example.com"},
            "action": {"name": "tools/call"},
            "resource": {
                "type": "tool",
                "id": "send_email",
                "properties": {"input_schema": SCHEMA},
            },
            "context": {"arguments": {"to": "bob@example.com"}},
        }
        status, body = _call(door, "/access/v1/evaluation", evaluation)
        assert (status, body["decision"]) == (200, False)
        hello = {
            "jsonrpc": "2.0", "id": "0", "method": "handshake/hello",
            "params": {"acs_version": "0.1.0", "request_id": "r0", "payload": {
                "acs_versions_supported": ["0.1.0"], "methods_implemented": ["steps/toolCallRequest"],
                "transports_supported": ["http"], "provenance_producer": "none"}},
        }  # fmt: skip
        status, body = _call(door, "/v1/acs", hello)
        assert status == 200 and body["result"]["payload"]["on_decision_failure"] == "deny"
        step = {
            "jsonrpc": "2.0", "id": "1", "method": "steps/toolCallRequest",
            "params": {
                "acs_version": "0.1.0", "request_id": "b3e1c9f0-3b21-4b7a-9f2e-6a6d2e6a9a11",
                "timestamp": "2026-12-07T10:00:00Z",
                "metadata": {"agent_id": "a", "session_id": "5b7a6e2a-6a2e-4b7a-9f2e-6a6d2e6a9a22"},
                "payload": {"tool": {"name": "send_email", "input_schema": SCHEMA},
                            "arguments": {"to": {"value": "bob@example.com"}}},
            },
        }  # fmt: skip
        status, body = _call(door, "/v1/acs", step)
        assert status == 200 and body["result"]["decision"] == "deny"
        assert [r["blocked"] for r in _audit(tmp_path)] == [True, True, True]

        status, body = _call(door, "/v1/contract")
        assert status == 503
        _names_the_setting(body["error"], name)
        port = int(door.server.server_address[1])  # type: ignore[index]
        with pytest.raises(airlock_hook_client.HookClientError) as raised:
            airlock_hook_client.self_test("opencode", f"http://127.0.0.1:{port}", TOKEN, 5.0)
        _names_the_setting(str(raised.value), name)


class TestTheCommands:
    def _stdin(self, monkeypatch: pytest.MonkeyPatch, data: bytes) -> None:
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(data)))

    @STATELESS
    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_check(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        extra: list[str],
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli.check import main

        self._stdin(monkeypatch, json.dumps(_request()).encode())
        code = main(["--policy", str(_policy_file(tmp_path, text)), *extra])
        out, err = capsys.readouterr()
        assert (code, out) == (2, "")
        _names_the_setting(json.loads(err)["error"], name)

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_check_names_it_before_advising_serve(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        name: str,
        text: str,
    ) -> None:
        """A policy that also counts across calls is not sent to ``airlock serve``, which
        would refuse it too."""
        from agent_airlock.cli.check import main

        self._stdin(monkeypatch, json.dumps(_request()).encode())
        counted = text.replace(PLAIN, PLAIN + 'rate_limits = { "*" = "5/hour" }\n')
        assert main(["--policy", str(_policy_file(tmp_path, counted))]) == 2
        error = json.loads(capsys.readouterr().err)["error"]
        _names_the_setting(error, name)
        assert "airlock serve" not in error

    @STATELESS
    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_hook_in_process(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        extra: list[str],
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli.hook import main

        payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(tmp_path)}
        self._stdin(monkeypatch, json.dumps(payload).encode())
        policy = _policy_file(tmp_path, text)
        code = main(["--host", "claude-code", "--policy", str(policy), *extra])
        _, err = capsys.readouterr()
        assert code == 2 and err.startswith("AIRLOCK_BLOCK")
        _names_the_setting(err, name)

    @pytest.mark.parametrize("self_test", [[], ["--self-test"]], ids=["call", "self-test"])
    def test_hook_names_it_before_advising_serve(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        self_test: list[str],
    ) -> None:
        from agent_airlock.cli.hook import main

        payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(tmp_path)}
        self._stdin(monkeypatch, b"" if self_test else json.dumps(payload).encode())
        counted = WITH_DATA_FLOW.replace(PLAIN, PLAIN + 'rate_limits = { "*" = "5/hour" }\n')
        policy = _policy_file(tmp_path, counted)
        host = "opencode" if self_test else "claude-code"
        assert main(["--host", host, "--policy", str(policy), *self_test]) == 2
        err = capsys.readouterr().err
        _names_the_setting(err)
        assert "airlock serve" not in err

    @STATELESS
    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_hook_self_test(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        extra: list[str],
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli.hook import main

        self._stdin(monkeypatch, b"")
        policy = _policy_file(tmp_path, text)
        code = main(["--host", "opencode", "--policy", str(policy), "--self-test", *extra])
        out, err = capsys.readouterr()
        assert (code, out) == (2, "")
        assert err.startswith("AIRLOCK: the self-test failed")
        _names_the_setting(err, name)

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_serve_will_not_start(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        name: str,
        text: str,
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
        policy = _policy_file(tmp_path, text)
        code = serve.main(["--policy", str(policy), "--socket", str(sock / "s.sock")])
        assert code == 2 and built == []
        _names_the_setting(capsys.readouterr().err, name)

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_run_does_not_start_the_server(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli import run as run_cli

        started: list[Any] = []

        def never(*args: Any, **kwargs: Any) -> Any:
            started.append(args)
            raise OSError("the server was started")

        monkeypatch.setattr(run_cli.subprocess, "Popen", never)
        policy = _policy_file(tmp_path, text)
        argv = ["--policy", str(policy), "--no-package-check", "--", "python3", "server.py"]
        assert run_cli.main(argv) == 2 and started == []
        _names_the_setting(capsys.readouterr().err, name)

    @pytest.mark.parametrize("extra", [[], ["--no-screen-input"]], ids=["screened", "by-name"])
    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_permission_prompt_serves_and_denies_every_request(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        fake_fastmcp: list[Any],
        extra: list[str],
        name: str,
        text: str,
    ) -> None:
        """Whether Claude Code runs on when its permission-prompt server exits is not
        verified, so the server starts and refuses every request instead."""
        from agent_airlock.cli import permission_prompt

        policy = _policy_file(tmp_path, text)
        assert permission_prompt.main(["--policy", str(policy), *extra]) == 0
        (server,) = fake_fastmcp
        assert server.ran
        _names_the_setting(capsys.readouterr().err, name)
        answer = _ask(server)
        assert answer["behavior"] == "deny"
        _names_the_setting(answer["message"], name)

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_contextforge_plugin_starts_and_refuses_every_call(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        name: str,
        text: str,
    ) -> None:
        """ContextForge skips a plug-in that fails to start unless told not to, and runs
        on without it, so the plug-in starts and refuses every call instead."""
        from agent_airlock.cli import contextforge_plugin
        from agent_airlock.doors import contextforge

        engines: list[DecisionEngine] = []

        class _Served:
            ran = False

            def run(self) -> None:
                self.ran = True

        served = _Served()

        def serve(engine: DecisionEngine, plugin_name: str = "AirlockPolicy") -> Any:
            engines.append(engine)
            return served

        monkeypatch.setattr(contextforge, "contextforge_server", serve)
        policy = _policy_file(tmp_path, text)
        assert contextforge_plugin.main(["--policy", str(policy)]) == 0
        assert served.ran
        _names_the_setting(capsys.readouterr().err, name)
        payload = {"name": "send_email", "args": {"to": "bob@example.com"}}
        context = {"global_context": {"metadata": {"tool": {"input_schema": SCHEMA}}}}
        answer = contextforge.invoke_hook(
            engines[0], "tool_pre_invoke", "AirlockPolicy", payload, context
        )
        result = answer["result"]
        assert result["continue_processing"] is False
        _names_the_setting(result["violation"]["reason"], name)
        assert [r["blocked"] for r in _audit(tmp_path)] == [True]

    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_ext_mcp(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli import ext_mcp
        from agent_airlock.doors import ext_mcp as ext_mcp_door

        listened: list[Any] = []

        def never(*args: Any, **kwargs: Any) -> Any:
            listened.append(args)
            raise RuntimeError("the service listened")

        monkeypatch.setattr(ext_mcp_door, "serve_ext_mcp", never)
        policy = _policy_file(tmp_path, text)
        assert ext_mcp.main(["--policy", str(policy)]) == 2 and listened == []
        _names_the_setting(capsys.readouterr().err, name)

    @pytest.mark.parametrize("output", ["text", "json", "sarif"])
    @pytest.mark.parametrize(("name", "text"), VARIANTS)
    def test_red_team_runs_and_says_what_it_did_not_exercise(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        output: str,
        name: str,
        text: str,
    ) -> None:
        from agent_airlock.cli import red_team

        tools = tmp_path / "tools.json"
        tools.write_text(json.dumps({"tools": [{"name": "send_email", "inputSchema": SCHEMA}]}))
        policy = _policy_file(tmp_path, text)
        code = red_team.main([str(tools), "--policy", str(policy), "--output", output])
        out, err = capsys.readouterr()
        assert code in (0, 1)
        shown = err if output == "sarif" else out
        notes = [line for line in shown.splitlines() if "single-call" in line]
        assert len(notes) == 1 and name in notes[0]
        if output == "json":
            assert any(name in warning for warning in json.loads(out)["warnings"])
        if output == "sarif":
            assert json.loads(out)["version"] == "2.1.0"


@pytest.mark.parametrize("in_config", [False, True], ids=["policy", "config"])
def test_the_python_red_team_runs_without_them(tmp_path: Path, in_config: bool) -> None:
    from agent_airlock.red_team import red_team

    caps = CapabilityPolicy(denied=Capability.PROCESS_SHELL)
    policy = SecurityPolicy(
        allowed_tools=["*"],
        data_flow_policy=DataFlowPolicy(),
        capability_policy=None if in_config else caps,
    )
    config = AirlockConfig(capability_policy=caps) if in_config else None
    report = red_team([{"name": "send_email", "inputSchema": SCHEMA}], policy=policy, config=config)
    assert report.tools and report.tools[0].baseline_allowed
    (note,) = [w for w in report.warnings if "single-call" in w]
    assert "data_flow_policy, capability_policy" in note
    with pytest.raises(DoorPolicyError):  # the door engine itself still refuses the policy
        DecisionEngine(policy, state_dir=tmp_path)
